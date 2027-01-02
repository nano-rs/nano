// SPDX-License-Identifier: AGPL-3.0-or-later

//! Real `nanosiem-core` nPL AST → `nano-spool` Two-Gear Plan Compiler & Fail-Closed RBAC Adapter.
//!
//! Compiles real NanoSIEM UI queries parsed by [`nanosiem_core::query::parse_query`] into
//! optimized [`nano_spool::query::npl::OptimizedNplPlan`]s ready for Tier-A header-only,
//! Tier-B Gear-1 Pure Rust, or Gear-2 Embedded DuckDB execution — with transparent UDM↔OCSF
//! field mapping, time-bound injection, and fail-closed [`ScopeSet`] → [`RbacScope`] translation.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};

use chrono::{DateTime, Datelike, Duration as ChronoDuration, TimeZone, Timelike, Utc};
use nano_spool::ingest::deterministic_source_type_id;
use nano_spool::query::npl::{
    compile_cached_rex_regex, compile_len_cmp_filter, extract_rex_capture_names, is_ip_field,
    is_native_eval_function, optimize_plan, parse_ip_cidr, parse_npl, AggFunc as NocsfAggFunc,
    AggSpec, BinOp, BinSpec, ClassUidSet, EvalAggKind, EvalExpr, NplPlan, OptimizedNplPlan,
    PipeStage, PrevalenceStageCondition, PrevalenceStageField, PrevalenceStageOp,
    PrevalenceStageThreshold, SortKey, UnaryOp, PREVALENCE_OUTPUT_COLS,
};
use nano_spool::storage::dremel::{
    COL_SOURCE_TYPE, COL_SOURCE_TYPE_ID, UNMAPPED_TAIL_COLUMN, UNMAPPED_TAIL_SPILLED_ROOT_KEY,
};
use nano_spool::storage::live_store::SegmentMetaRef;
use nano_spool::storage::{
    read_stripe_records, union_shredded_unmapped_paths, ArrayStructStripe, MemoryByteReader,
    SegmentReader, StreamingSegmentWriter, WriterConfig,
};
use nano_spool::types::{
    CmpOp, FilterExpr, RbacScope, SegmentRowMask, SegmentRowMaskMap, StripeRowMask,
};
use nanosiem_core::auth::{deny_bind_values, is_reserved_source_type, ScopeSet};
use nanosiem_core::query::{
    parse_query, round_span_for_bins, AggFunc as CoreAggFunc, Aggregation, BinSpan, BinaryOperator,
    Command, Comparator, EvalExpression, PrevalenceCondition, PrevalenceField, PrevalenceOperator,
    PrevalenceThreshold, Query, RexMode, SearchExpr, TimeRange, Value as CoreValue, WindowType,
};
use nanosiem_core::search::{DisplayType, TimeRangeInput};

use std::time::Duration as StdDuration;

use super::duckdb_pushdown::{
    command_pushable_to_duckdb, search_expr_pushable_to_duckdb, MAX_DUCKDB_SUBSEARCH_BRANCHES,
};
use super::fields::{map_udm_to_ocsf_field_for_class, udm_filter_candidate_fields};
use super::pipes::{
    aggregations_need_post_pipeline, command_needs_post_pipeline, eval_expr_needs_post_pipeline,
    LookupTableProvider, PostPipeStage,
};

/// Metadata extracted during pre-parse normalization and carried through compilation.
#[derive(Debug, Clone, Default)]
pub struct QueryPreprocessMeta {
    /// Positional target field captured for each `| prevalence [field]` pipe stage in order.
    pub prevalence_fields: Vec<Option<String>>,
    /// Optional `max_match=N` captured for each `| rex` pipe stage in order.
    pub rex_max_matches: Vec<Option<usize>>,
    /// Optional `maxpause=<dur>` captured for each `| transaction` pipe stage in order.
    pub transaction_maxpauses: Vec<Option<StdDuration>>,
    /// `true` for each `| anomaly` pipe stage (in order) that explicitly requested `method=iqr`.
    pub anomaly_iqr_flags: Vec<bool>,
    /// `true` when the query ended with a bare `| risk` entity risk rollup directive (no `score=`).
    pub is_risk_rollup_view: bool,
}

/// Result of compiling a NanoSIEM UI nPL query against `nano-spool`'s Two-Gear engine
/// plus optional Gear-2 DuckDB SQL pushdown stages (`duckdb_pushdown.rs`) and composable
/// pure-Rust post-pipeline stages (`pipes.rs`).
#[derive(Debug, Clone)]
pub struct CompiledUiQuery {
    pub plan: OptimizedNplPlan,
    /// Pipe stages compiled into Embedded MIT DuckDB SQL (streaming hot + cold `_scan`,
    /// ZERO `Head(50_000)` pre-truncation) for rich SIEM functions, field-to-field predicates,
    /// and extended `stats`/`timechart`/`eventstats` aggregations.
    pub duckdb_stages: Vec<Command>,
    /// Deferred base-search predicate that could not be folded into `plan.scan_filter` (e.g.
    /// field-to-field comparison or computed predicate), preserved so multi-branch DuckDB
    /// subsearch fallback stages never drop base-search filtering when `duckdb_stages` is empty.
    pub deferred_base_where: Option<SearchExpr>,
    pub post_stages: Vec<PostPipeStage>,
    /// 0-based indices into `post_stages` whose `Command::Anomaly` stage requested `method=iqr`
    /// (Tukey IQR fencing), preserved cleanly without rewriting `nanosiem-core`'s AST.
    pub anomaly_iqr_stages: HashSet<usize>,
    pub class_uid_hint: Option<u32>,
    /// Sound superset of OCSF `class_uid` values that may match this query (`T1.3`), combining
    /// literal `class_uid` hints, dataset restrictions, and inferred OCSF `activity_name` /
    /// single-domain positive field predicates. `None` means all classes may match (0% FN).
    pub class_uid_set: Option<ClassUidSet>,
    pub display_type: DisplayType,
    pub is_aggregation: bool,
    pub has_explicit_sort: bool,
    pub has_explicit_limit: bool,
    pub raw_query: String,
    pub dataset: Option<String>,
    pub is_risk_rollup_view: bool,
}

/// Resolve an optional [`TimeRangeInput`] into `(start_ms, end_ms)` epoch-millisecond bounds.
///
/// Validates that `start <= end`. For string presets (`"15m"`, `"1h"`, `"24h"`, `"7d"`, `"30d"`,
/// `"all"`, or absolute RFC3339 timestamps), see [`parse_time_range_preset_ms`] and
/// [`resolve_time_bounds_from_str`].
pub fn resolve_time_range_ms(
    tr: Option<&TimeRangeInput>,
    _now_ms: i64,
) -> Result<(Option<i64>, Option<i64>), String> {
    let Some(range) = tr else {
        return Ok((None, None));
    };
    let start_ms = range.start.timestamp_millis();
    let end_ms = range.end.timestamp_millis();
    if start_ms > end_ms {
        return Err(format!(
            "Invalid time range: start ({}) must be before or equal to end ({})",
            range.start.to_rfc3339(),
            range.end.to_rfc3339()
        ));
    }
    Ok((Some(start_ms), Some(end_ms)))
}

/// Parse a relative time preset (`"15m"`, `"1h"`, `"24h"`, `"7d"`, `"30d"`, `"all"`, `"-24h"`)
/// or an explicit `"<start>..<end>"` / single RFC3339 string into `(start_ms, end_ms)`.
pub fn parse_time_range_preset_ms(
    spec: &str,
    now_ms: i64,
) -> Result<(Option<i64>, Option<i64>), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") || trimmed == "*" {
        return Ok((None, None));
    }
    if let Some((lhs, rhs)) = trimmed.split_once("..") {
        let start = if lhs.trim().is_empty() {
            None
        } else {
            Some(parse_timestamp_spec_ms(lhs.trim(), now_ms)?)
        };
        let end = if rhs.trim().is_empty() {
            None
        } else {
            Some(parse_timestamp_spec_ms(rhs.trim(), now_ms)?)
        };
        if let (Some(s), Some(e)) = (start, end) {
            if s > e {
                return Err(format!("Invalid time range `{spec}`: start > end"));
            }
        }
        return Ok((start, end));
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok((Some(dt.timestamp_millis()), Some(now_ms)));
    }
    // Relative duration preset: `"15m"`, `"1h"`, `"24h"`, `"7d"`, `"30d"`, or `"-24h"`.
    let dur_spec = trimmed.strip_prefix('-').unwrap_or(trimmed);
    let dur_ms = parse_duration_ms(dur_spec)
        .ok_or_else(|| format!("Invalid time range preset `{spec}`"))?;
    let start_ms = now_ms.saturating_sub(dur_ms);
    Ok((Some(start_ms), Some(now_ms)))
}

/// Resolve optional start/end timestamp or relative preset strings into `(start_ms, end_ms)`.
pub fn resolve_time_bounds_from_str(
    start: Option<&str>,
    end: Option<&str>,
    now_ms: i64,
) -> Result<(Option<i64>, Option<i64>), String> {
    let start_ms = match start.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("all") => None,
        Some(s) => Some(parse_timestamp_spec_ms(s, now_ms)?),
    };
    let end_ms = match end.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("all") => None,
        Some(s) => Some(parse_timestamp_spec_ms(s, now_ms)?),
    };
    if let (Some(s), Some(e)) = (start_ms, end_ms) {
        if s > e {
            return Err("Invalid time range: start must be before or equal to end".to_string());
        }
    }
    Ok((start_ms, end_ms))
}

/// Parse a single timestamp specification (RFC3339, epoch ms, `"now"`, relative offset like
/// `"-15m"` / `"24h"`, or UTC snap like `"-7d@d"` / `"@d"`) anchored at `now_ms`.
pub fn parse_timestamp_spec_ms(spec: &str, now_ms: i64) -> Result<i64, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("Empty timestamp specification".to_string());
    }
    if trimmed.eq_ignore_ascii_case("now") {
        return Ok(now_ms);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.timestamp_millis());
    }
    if let Ok(epoch_ms) = trimmed.parse::<i64>() {
        // Treat 10-digit values as seconds, 13+ digits as milliseconds.
        return if epoch_ms.abs() < 10_000_000_000 {
            Ok(epoch_ms.saturating_mul(1_000))
        } else {
            Ok(epoch_ms)
        };
    }

    // Relative offset with optional UTC snap (`-7d@d`, `-15m`, `24h`, `@h`).
    let (rel_part, snap_part) = match trimmed.split_once('@') {
        Some((r, s)) => (r, Some(s.to_ascii_lowercase())),
        None => (trimmed, None),
    };

    let delta_ms: i64 = if rel_part.is_empty() && snap_part.is_some()
        || rel_part.eq_ignore_ascii_case("now")
    {
        0
    } else {
        let (sign, mag_str) = if let Some(rest) = rel_part.strip_prefix('-') {
            (-1i64, rest)
        } else if let Some(rest) = rel_part.strip_prefix('+') {
            (1i64, rest)
        } else {
            // Bare relative preset like `"15m"` or `"24h"` means `now - duration`.
            (-1i64, rel_part)
        };
        let dur_ms = parse_duration_ms(mag_str)
            .ok_or_else(|| format!("Invalid timestamp or relative time `{spec}`"))?;
        sign.saturating_mul(dur_ms)
    };

    let base_ms = now_ms.saturating_add(delta_ms);
    let Some(snap) = snap_part else {
        return Ok(base_ms);
    };

    let dt = DateTime::<Utc>::from_timestamp_millis(base_ms)
        .ok_or_else(|| format!("Timestamp out of range for `{spec}`"))?;
    let date = dt.date_naive();
    let midnight = || {
        date.and_hms_opt(0, 0, 0)
            .map(|d| Utc.from_utc_datetime(&d))
            .ok_or_else(|| format!("Invalid UTC snap `{spec}`"))
    };
    let snapped = match snap.as_str() {
        "s" => dt
            .with_nanosecond(0)
            .ok_or_else(|| format!("Invalid UTC snap `{spec}`"))?,
        "m" => dt
            .with_second(0)
            .and_then(|t| t.with_nanosecond(0))
            .ok_or_else(|| format!("Invalid UTC snap `{spec}`"))?,
        "h" => dt
            .with_minute(0)
            .and_then(|t| t.with_second(0))
            .and_then(|t| t.with_nanosecond(0))
            .ok_or_else(|| format!("Invalid UTC snap `{spec}`"))?,
        "d" => midnight()?,
        "mon" => date
            .with_day(1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|d| Utc.from_utc_datetime(&d))
            .ok_or_else(|| format!("Invalid UTC snap `{spec}`"))?,
        "y" => Utc
            .with_ymd_and_hms(dt.year(), 1, 1, 0, 0, 0)
            .single()
            .ok_or_else(|| format!("Invalid UTC snap `{spec}`"))?,
        "w" | "w0" | "w1" | "w2" | "w3" | "w4" | "w5" | "w6" => {
            let target = snap.as_bytes().get(1).map_or(0, |b| (b - b'0') as i64);
            let days = (dt.weekday().num_days_from_sunday() as i64 - target).rem_euclid(7);
            midnight()?
                .checked_sub_signed(ChronoDuration::days(days))
                .ok_or_else(|| format!("Invalid UTC snap `{spec}`"))?
        }
        _ => return Err(format!("Unsupported UTC snap `@{snap}` in `{spec}`")),
    };
    Ok(snapped.timestamp_millis())
}

fn parse_duration_ms(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(v) = s.strip_suffix("ms") {
        let n = v.parse::<i64>().ok()?;
        return (n >= 0).then_some(n);
    }
    let last = s.chars().last()?;
    let num_str = &s[..s.len() - last.len_utf8()];
    let n = num_str.parse::<i64>().ok()?;
    if n < 0 {
        return None;
    }
    let mult = match last {
        's' | 'S' => 1_000i64,
        'm' => 60_000,
        'h' | 'H' => 3_600_000,
        'd' | 'D' => 86_400_000,
        'w' | 'W' => 604_800_000,
        'M' => 2_592_000_000,
        'y' | 'Y' => 31_536_000_000,
        _ => return None,
    };
    n.checked_mul(mult)
}

/// Compile a NanoSIEM UI nPL query string via [`nanosiem_core::query::parse_query`] into a
/// Two-Gear [`OptimizedNplPlan`] plus optional pure-Rust post-pipeline stages, with time-bound
/// injection and dataset routing.
pub fn compile_core_query(
    query_str: &str,
    time_range: Option<&TimeRangeInput>,
    now_ms: i64,
) -> Result<CompiledUiQuery, String> {
    compile_core_query_with_dataset(query_str, None, time_range, now_ms)
}

/// Custom OCSF `class_uid` for materialized pre-Top-K single-source Behavioral Deviations
/// (`dataset="deviations"`), strictly `nano/spool`-only and excluded from default `dataset="logs"`.
pub const DEVIATION_CLASS_UID: u32 = nano_spool::storage::DEVIATION_CLASS_UID;

/// Returns `true` if a dataset selector token names the `nano/spool`-only `deviations` dataset
/// (accepting both plural `"deviations"` and singular `"deviation"`, matching
/// `nanosiem_core::query::Dataset::from_selector_strict`).
#[inline]
pub(crate) fn is_deviations_dataset_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed.eq_ignore_ascii_case("deviations") || trimmed.eq_ignore_ascii_case("deviation")
}

/// Returns `true` if `dataset` or a leading inline `dataset=deviations` / `dataset=deviation`
/// token targets the `nano/spool`-native `deviations` dataset.
pub fn is_deviations_dataset_request(query_str: &str, explicit_dataset: Option<&str>) -> bool {
    if explicit_dataset.is_some_and(is_deviations_dataset_name) {
        return true;
    }
    let trimmed = query_str.trim_start();
    if let Some(rest) = trimmed
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("dataset="))
        .map(|_| &trimmed[8..])
    {
        let name_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let (name, tail) = rest.split_at(name_len);
        if is_deviations_dataset_name(name)
            && (tail.is_empty() || tail.starts_with(char::is_whitespace) || tail.starts_with('|'))
        {
            return explicit_dataset
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none_or(is_deviations_dataset_name);
        }
    }
    false
}

/// Resolve leading `dataset=<name>` or explicit `explicit_dataset` for `nano/spool`, supporting
/// `"deviations"` / `"deviation"` seamlessly while delegating all other datasets to
/// `resolve_dataset_selector`.
pub fn resolve_spool_dataset_selector(
    query_str: &str,
    explicit_dataset: Option<&str>,
) -> Result<(String, Option<String>), String> {
    let trimmed = query_str.trim_start();
    if let Some(rest) = trimmed
        .get(..8)
        .filter(|p| p.eq_ignore_ascii_case("dataset="))
        .map(|_| &trimmed[8..])
    {
        let name_len = rest
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(rest.len());
        let (name, tail) = rest.split_at(name_len);
        if is_deviations_dataset_name(name)
            && (tail.is_empty() || tail.starts_with(char::is_whitespace) || tail.starts_with('|'))
        {
            let explicit_clean = explicit_dataset.map(str::trim).filter(|s| !s.is_empty());
            if explicit_clean.is_none_or(is_deviations_dataset_name) {
                let tail_trimmed = tail.trim();
                let rewritten = if tail_trimmed.is_empty() {
                    "*".to_string()
                } else {
                    tail_trimmed.to_string()
                };
                return Ok((rewritten, Some("deviations".to_string())));
            }
        }
    }
    let (rewritten, resolved) =
        nanosiem_core::search::query_processing::resolve_dataset_selector(
            query_str,
            explicit_dataset,
        )
        .map_err(|e| e.to_string())?;
    let normalized = resolved.map(|ds| {
        if is_deviations_dataset_name(&ds) {
            "deviations".to_string()
        } else {
            ds
        }
    });
    Ok((rewritten, normalized))
}

/// Preprocess and parse an nPL query string along with optional explicit `dataset` selector.
///
/// Returns `(parsed_ast, earliest_ms, latest_ms, resolved_dataset, preprocess_meta)`.
pub fn preprocess_and_parse_query(
    query_str: &str,
    explicit_dataset: Option<&str>,
    now_ms: i64,
) -> Result<(Query, Option<i64>, Option<i64>, Option<String>, QueryPreprocessMeta), String> {
    let (without_dataset, resolved_dataset) =
        resolve_spool_dataset_selector(query_str, explicit_dataset)?;

    let trimmed = without_dataset.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("search *") {
        return Ok((
            Query::Search(SearchExpr::Keyword("*".to_string())),
            None,
            None,
            resolved_dataset,
            QueryPreprocessMeta::default(),
        ));
    }

    let pre = preprocess_query(trimmed, now_ms)?;
    let query_to_parse = if pre.normalized_query.trim().is_empty() {
        "*".to_string()
    } else {
        pre.normalized_query
    };
    let ast = parse_query(&query_to_parse).map_err(|e| e.message)?;
    Ok((ast, pre.earliest_ms, pre.latest_ms, resolved_dataset, pre.meta))
}

/// Compile a NanoSIEM UI nPL query with an optional dataset selector (`logs`, `deviations`, `signals`, `risk`).
pub fn compile_core_query_with_dataset(
    query_str: &str,
    explicit_dataset: Option<&str>,
    time_range: Option<&TimeRangeInput>,
    now_ms: i64,
) -> Result<CompiledUiQuery, String> {
    let (mut start_ms, mut end_ms) = resolve_time_range_ms(time_range, now_ms)?;
    let (without_dataset, resolved_dataset) =
        resolve_spool_dataset_selector(query_str, explicit_dataset)?;
    let trimmed = without_dataset.trim();

    // Fast path for empty / match-all queries (`""`, `"*"`, `"search *"`).
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("search *") {
        let base = dataset_base_filter(resolved_dataset.as_deref());
        let scan = inject_time_bounds(base, start_ms, end_ms);
        let mut plan = optimize_plan(NplPlan {
            search: scan,
            stages: Vec::new(),
        });
        ensure_raw_event_id_column(&mut plan);
        let display_type = if resolved_dataset
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case("risk"))
        {
            DisplayType::Table
        } else {
            DisplayType::Events
        };
        let mut dataset_class_hint = match resolved_dataset
            .as_deref()
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("signals") | Some("risk") => Some(2004u32),
            Some("deviations" | "deviation") => Some(DEVIATION_CLASS_UID),
            _ => None,
        };
        let mut class_uid_set =
            combine_class_uid_set(dataset_class_hint, plan.class_uid_set.as_ref());
        enforce_dataset_class_isolation(
            resolved_dataset.as_deref(),
            &mut dataset_class_hint,
            &mut class_uid_set,
            &mut plan,
        );
        return Ok(CompiledUiQuery {
            plan,
            duckdb_stages: Vec::new(),
            deferred_base_where: None,
            post_stages: Vec::new(),
            anomaly_iqr_stages: HashSet::new(),
            class_uid_hint: dataset_class_hint,
            class_uid_set,
            display_type,
            is_aggregation: false,
            has_explicit_sort: false,
            has_explicit_limit: false,
            raw_query: query_str.to_string(),
            dataset: resolved_dataset,
            is_risk_rollup_view: false,
        });
    }

    let pre = preprocess_query(trimmed, now_ms)?;
    if let Some(s) = pre.earliest_ms {
        start_ms = Some(s);
    }
    if let Some(e) = pre.latest_ms {
        end_ms = Some(e);
    }
    if let (Some(s), Some(e)) = (start_ms, end_ms) {
        if s > e {
            return Err(format!(
                "Invalid time range: start ({s}) must be before or equal to end ({e})"
            ));
        }
    }

    let query_to_parse = if pre.normalized_query.trim().is_empty() {
        "*".to_string()
    } else {
        pre.normalized_query
    };

    let ast = match parse_query(&query_to_parse) {
        Ok(ast) => ast,
        Err(e) => {
            if query_uses_native_spool_syntax(&query_to_parse) {
                let (compiled, _, _, _) = try_compile_native_npl_fallback_for_scope(
                    query_str,
                    explicit_dataset,
                    start_ms,
                    end_ms,
                    now_ms,
                    false,
                    &e.message,
                )?;
                return Ok(compiled);
            }
            return Err(e.message);
        }
    };
    compile_parsed_query(
        &ast,
        start_ms,
        end_ms,
        now_ms,
        resolved_dataset,
        pre.meta,
        query_str.to_string(),
    )
}

/// Returns `true` when `query` uses native `nano-spool` nPL syntax that `nanosiem-core`'s legacy
/// parser does not yet recognize (`elem(...)` correlated array-of-struct predicates or the
/// `icontains` operator), scanning strictly outside quoted literals so string values never trigger
/// the native parser fallback.
pub fn query_uses_native_spool_syntax(query: &str) -> bool {
    let bytes = query.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i < len {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let close = nanosiem_core::query::scan_npl_quoted_end(bytes, i);
            i = if close < len { close + 1 } else { len };
            continue;
        }
        let word_start = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'.');
        if word_start {
            if i + 4 <= len && bytes[i..i + 4].eq_ignore_ascii_case(b"elem") {
                let mut j = i + 4;
                while j < len && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && bytes[j] == b'(' {
                    return true;
                }
            }
            if i + 9 <= len && bytes[i..i + 9].eq_ignore_ascii_case(b"icontains") {
                let after_ok = i + 9 == len
                    || !(bytes[i + 9].is_ascii_alphanumeric()
                        || bytes[i + 9] == b'_'
                        || bytes[i + 9] == b'.');
                if after_ok {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Compile a query using `nano-spool`'s native nPL parser (`parse_npl`) when `nanosiem-core`'s
/// parser rejects native-only constructs such as `elem(evidences, actor.user.name=*)` or
/// `icontains`. Preserves dataset resolution, `earliest`/`latest` time modifiers, `signals_denied`
/// RBAC exclusion, time-bound injection, and eval-function validation.
///
/// Queries that do not contain native-only syntax immediately return `Err(core_err)` so malformed
/// core-nPL queries keep their exact existing parse diagnostics.
#[allow(clippy::too_many_arguments)]
pub fn try_compile_native_npl_fallback_for_scope(
    query_str: &str,
    explicit_dataset: Option<&str>,
    mut start_ms: Option<i64>,
    mut end_ms: Option<i64>,
    now_ms: i64,
    signals_denied: bool,
    core_err: &str,
) -> Result<(CompiledUiQuery, Option<i64>, Option<i64>, Option<String>), String> {
    let (without_dataset, resolved_dataset) =
        resolve_spool_dataset_selector(query_str, explicit_dataset)?;

    // Derived datasets (`signals`, `risk`, `spans`, `metrics`) have dedicated backend paths and
    // must not fall through into raw OCSF native nPL execution.
    if let Some(ds) = resolved_dataset.as_deref() {
        if matches!(
            ds.to_ascii_lowercase().as_str(),
            "signals" | "risk" | "spans" | "span" | "traces" | "trace" | "metrics" | "metric"
        ) {
            return Err(core_err.to_string());
        }
    }

    let trimmed = without_dataset.trim();
    let pre = preprocess_query(trimmed, now_ms)?;
    if pre.meta.is_risk_rollup_view {
        return Err(core_err.to_string());
    }
    let query_to_parse = pre.normalized_query.trim();
    if query_to_parse.is_empty() || !query_uses_native_spool_syntax(query_to_parse) {
        return Err(core_err.to_string());
    }
    if let Some(s) = pre.earliest_ms {
        start_ms = Some(s);
    }
    if let Some(e) = pre.latest_ms {
        end_ms = Some(e);
    }
    if let (Some(s), Some(e)) = (start_ms, end_ms) {
        if s > e {
            return Err(format!(
                "Invalid time range: start ({s}) must be before or equal to end ({e})"
            ));
        }
    }

    let mut raw = parse_npl(query_to_parse)
        .map_err(|native_err| format!("{core_err} (native nPL parser: {native_err})"))?;
    raw.validate_eval_functions()
        .map_err(|eval_err| eval_err.to_string())?;

    let base_filter = dataset_base_filter_for_scope(resolved_dataset.as_deref(), signals_denied);
    let combined_search = match (base_filter, raw.search) {
        (FilterExpr::True, s) => s,
        (b, FilterExpr::True) => b,
        (b, s) => FilterExpr::And(vec![b, s]),
    };
    raw.search = inject_time_bounds(combined_search, start_ms, end_ms);

    let is_aggregation = raw.stages.iter().any(|s| {
        matches!(
            s,
            PipeStage::Stats { .. }
                | PipeStage::Timechart { .. }
                | PipeStage::Top { .. }
                | PipeStage::Rare { .. }
        )
    });
    let has_explicit_sort = raw
        .stages
        .iter()
        .any(|s| matches!(s, PipeStage::Sort(_)));
    let has_explicit_limit = raw.stages.iter().any(|s| {
        matches!(
            s,
            PipeStage::Head(_) | PipeStage::Top { .. } | PipeStage::Rare { .. }
        )
    });
    let mut display_type = DisplayType::Events;
    for stage in &raw.stages {
        match stage {
            PipeStage::Timechart { .. } => display_type = DisplayType::Timechart,
            PipeStage::Top { .. } | PipeStage::Rare { .. } => {
                display_type = DisplayType::RankedBar;
            }
            PipeStage::Stats { .. } | PipeStage::Table(_) => {
                display_type = DisplayType::Table;
            }
            _ => {}
        }
    }

    let mut plan = optimize_plan(raw);
    if !is_aggregation {
        ensure_raw_event_id_column(&mut plan);
    }
    let mut class_uid_hint = plan.class_uid_hint;
    let mut class_uid_set = combine_class_uid_set(class_uid_hint, plan.class_uid_set.as_ref());
    enforce_dataset_class_isolation(
        resolved_dataset.as_deref(),
        &mut class_uid_hint,
        &mut class_uid_set,
        &mut plan,
    );

    Ok((
        CompiledUiQuery {
            plan,
            duckdb_stages: Vec::new(),
            deferred_base_where: None,
            post_stages: Vec::new(),
            anomaly_iqr_stages: HashSet::new(),
            class_uid_hint,
            class_uid_set,
            display_type,
            is_aggregation,
            has_explicit_sort,
            has_explicit_limit,
            raw_query: query_str.to_string(),
            dataset: resolved_dataset.clone(),
            is_risk_rollup_view: false,
        },
        start_ms,
        end_ms,
        resolved_dataset,
    ))
}

/// Compile an already-parsed (and optionally subsearch-resolved) `Query` AST into a
/// hybrid Two-Gear [`CompiledUiQuery`].
pub fn compile_parsed_query(
    ast: &Query,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    now_ms: i64,
    dataset: Option<String>,
    meta: QueryPreprocessMeta,
    raw_query: String,
) -> Result<CompiledUiQuery, String> {
    compile_parsed_query_for_scope(
        ast,
        start_ms,
        end_ms,
        now_ms,
        dataset,
        meta,
        raw_query,
        false,
    )
}

/// Compile an already-parsed `Query` AST with explicit `signals_denied` enforcement (P0-9),
/// excluding `class_uid = 2004` on non-signals queries when the caller lacks `detections:view`.
#[allow(clippy::too_many_arguments)]
pub fn compile_parsed_query_for_scope(
    ast: &Query,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    now_ms: i64,
    dataset: Option<String>,
    meta: QueryPreprocessMeta,
    raw_query: String,
    signals_denied: bool,
) -> Result<CompiledUiQuery, String> {
    let _exact_ints = ExactIntLiteralsGuard::install(lossy_int_literals(&raw_query)?);
    let (base_search, commands) = unwind_query_spine(ast);
    let display_type = if meta.is_risk_rollup_view
        || dataset
            .as_deref()
            .is_some_and(|d| d.eq_ignore_ascii_case("risk"))
    {
        DisplayType::Table
    } else {
        determine_display_type(ast)
    };
    let is_aggregation = has_aggregation_in_commands(&commands);

    let dataset_class_hint = match dataset.as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("signals") | Some("risk") => Some(2004u32),
        Some("deviations" | "deviation") => Some(DEVIATION_CLASS_UID),
        _ => None,
    };
    let mut class_uid_hint = extract_core_class_uid_hint(base_search).or(dataset_class_hint);

    let mut ctx = CompileCtx {
        now_ms,
        start_ms,
        end_ms,
        class_uid_hint,
        derived_fields: HashSet::new(),
        agg_alias_by_call: HashMap::new(),
        time_bucket_aliases: HashSet::new(),
        prevalence_fields: meta.prevalence_fields,
        prevalence_idx: 0,
        rex_max_matches: meta.rex_max_matches,
        rex_idx: 0,
        transaction_maxpauses: meta.transaction_maxpauses,
        transaction_idx: 0,
        anomaly_iqr_flags: meta.anomaly_iqr_flags,
        anomaly_idx: 0,
        post_aggregation: false,
        field_cmp_evals: std::cell::RefCell::new(Vec::new()),
        field_cmp_idx: std::cell::Cell::new(0),
    };

    let (base_filter, deferred_base_where) = ctx.compile_base_search_hybrid(base_search)?;
    let with_ds = combine_and(vec![
        dataset_base_filter_for_scope(dataset.as_deref(), signals_denied),
        base_filter,
    ]);
    let search = inject_time_bounds(with_ds, start_ms, end_ms);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PipeCompileMode {
        Native,
        DuckDb,
        Post,
    }

    fn is_view_marker_cmd(cmd: &Command) -> bool {
        matches!(
            cmd,
            Command::Output { .. }
                | Command::Asset { .. }
                | Command::Tree { .. }
                | Command::Cloud { .. }
                | Command::Lateral { .. }
                | Command::Retro { .. }
                | Command::Baseline { .. }
                | Command::Services
                | Command::Service { .. }
                | Command::Trace { .. }
                | Command::Metric { .. }
        )
    }

    fn note_sort_limit_flags(
        cmd: &Command,
        has_explicit_sort: &mut bool,
        has_explicit_limit: &mut bool,
    ) {
        match cmd {
            Command::Sort { limit, .. } => {
                *has_explicit_sort = true;
                if limit.is_some() {
                    *has_explicit_limit = true;
                }
            }
            Command::Head { .. }
            | Command::Tail { .. }
            | Command::Sample { .. }
            | Command::Top { .. }
            | Command::Rare { .. } => {
                *has_explicit_limit = true;
            }
            Command::Reverse => {
                *has_explicit_sort = true;
            }
            _ => {}
        }
    }

    /// Split aggregation-first `| anomaly <agg>(<field>) by <fields>` into a pushdown
    /// `Command::Stats { _anomaly_metric by <fields> }` plus a rewritten post-stage
    /// `Command::Anomaly { field: "_anomaly_metric", by_fields: [] }` matching
    /// `pipes::apply_anomaly_stage` (`score_group_by = Vec::new()`).
    fn try_split_inline_agg_anomaly(cmd: &Command) -> Option<(Command, Command)> {
        let Command::Anomaly {
            field,
            by_fields,
            threshold,
            method,
        } = cmd
        else {
            return None;
        };
        let (agg_func, inner_arg) = super::pipes::parse_inline_agg_call(field)?;
        // Non-count aggregations require a concrete field argument; leave e.g. `sum()`
        // on the post-pipeline path rather than failing native stats compilation.
        if !matches!(agg_func, CoreAggFunc::Count)
            && (inner_arg.is_empty() || inner_arg == "*")
        {
            return None;
        }
        let stats_cmd = Command::Stats {
            aggregations: vec![Aggregation {
                func: agg_func,
                field: (!inner_arg.is_empty()).then(|| inner_arg.to_string()),
                alias: Some("_anomaly_metric".to_string()),
                condition: None,
                field_expr: None,
            }],
            group_by: (!by_fields.is_empty()).then(|| by_fields.clone()),
        };
        let rewritten_anomaly = Command::Anomaly {
            field: "_anomaly_metric".to_string(),
            by_fields: Vec::new(),
            threshold: *threshold,
            method: *method,
        };
        Some((stats_cmd, rewritten_anomaly))
    }

    fn count_subsearch_branches_in_expr(expr: &SearchExpr) -> usize {
        match expr {
            SearchExpr::InSubsearch { subsearch, .. } => {
                1usize.saturating_add(count_subsearch_branches_in_query(subsearch))
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => count_subsearch_branches_in_expr(l)
                .saturating_add(count_subsearch_branches_in_expr(r)),
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
                count_subsearch_branches_in_expr(inner)
            }
            _ => 0,
        }
    }

    fn count_subsearch_branches_in_cmd(cmd: &Command) -> usize {
        match cmd {
            Command::Where { condition } => count_subsearch_branches_in_expr(condition),
            Command::Join { subsearch, .. } => {
                1usize.saturating_add(count_subsearch_branches_in_query(subsearch))
            }
            _ => 0,
        }
    }

    fn count_subsearch_branches_in_query(query: &Query) -> usize {
        match query {
            Query::Search(expr) => count_subsearch_branches_in_expr(expr),
            Query::Piped { source, command } => count_subsearch_branches_in_query(source)
                .saturating_add(count_subsearch_branches_in_cmd(command)),
        }
    }

    fn command_eligible_for_duckdb_stage(cmd: &Command) -> bool {
        if let Command::Join { fields, .. } = cmd {
            if fields.is_empty() {
                return false;
            }
        }
        command_pushable_to_duckdb(cmd)
    }

    let mut stages = Vec::with_capacity(commands.len());
    let mut native_source_cmds: Vec<Command> = Vec::with_capacity(commands.len());
    let mut native_prefix_duckdb_compatible = true;
    let mut duckdb_stages: Vec<Command> = Vec::new();
    let mut duckdb_subsearch_branches: usize = 0;
    let mut post_stages: Vec<PostPipeStage> = Vec::new();
    let mut anomaly_iqr_stages: HashSet<usize> = HashSet::new();
    let mut mode = PipeCompileMode::Native;

    let mut has_explicit_sort = false;
    let mut has_explicit_limit = false;

    let mut deferred_base_where_saved = deferred_base_where.clone();
    if let Some(deferred_expr) = deferred_base_where {
        let where_cmd = Command::Where {
            condition: deferred_expr.clone(),
        };
        if ctx.try_compile_command_native(
            &where_cmd,
            &mut stages,
            &mut has_explicit_sort,
            &mut has_explicit_limit,
        )? {
            if search_expr_pushable_to_duckdb(&deferred_expr) {
                native_source_cmds.push(where_cmd);
            } else {
                native_prefix_duckdb_compatible = false;
            }
        } else {
            let deferred_branches = count_subsearch_branches_in_expr(&deferred_expr);
            if search_expr_pushable_to_duckdb(&deferred_expr)
                && deferred_branches <= MAX_DUCKDB_SUBSEARCH_BRANCHES
            {
                mode = PipeCompileMode::DuckDb;
                duckdb_subsearch_branches =
                    duckdb_subsearch_branches.saturating_add(deferred_branches);
                duckdb_stages.push(where_cmd);
            } else {
                mode = PipeCompileMode::Post;
                lower_deferred_where_to_post(&deferred_expr, &mut post_stages);
            }
        }
    }

    let mut i = 0;
    while i < commands.len() {
        let cmd = commands[i];

        if mode == PipeCompileMode::Native {
            if is_view_marker_cmd(cmd) {
                i += 1;
                continue;
            }

            // Fuse `| bin span=<dur> | stats ... by time_bucket` directly into `PipeStage::Timechart`
            // when natively supported, OR promote into Gear-2 DuckDB pushdown when extended aggs
            // (`median`, `perc95`, `values`, `count(eval(...))`, etc.) are requested!
            if let Command::Bin {
                span: BinSpan::Time(dur),
                alias,
                ..
            } = cmd
            {
                if let Some(stats_cmd @ Command::Stats {
                    aggregations,
                    group_by,
                }) = commands.get(i + 1)
                {
                    let bucket_col = alias.as_deref().unwrap_or("time_bucket");
                    let has_bucket_group = group_by.as_ref().is_some_and(|gb| {
                        gb.iter()
                            .any(|g| g == bucket_col || g == "_time" || g == "timestamp")
                    });
                    if has_bucket_group {
                        if !aggregations_need_post_pipeline(aggregations) {
                            let span_ms = (dur.as_millis() as i64).max(1_000);
                            let aggs = ctx.compile_aggregations(aggregations)?;
                            let by: Vec<String> = group_by
                                .as_ref()
                                .into_iter()
                                .flatten()
                                .filter(|g| {
                                    g.as_str() != bucket_col
                                        && *g != "_time"
                                        && *g != "timestamp"
                                })
                                .map(|g| ctx.resolve_field(g))
                                .collect();
                            ctx.register_timechart_outputs(&aggs, &by, Some(bucket_col));
                            stages.push(PipeStage::Timechart { span_ms, aggs, by });
                            native_source_cmds.push(cmd.clone());
                            native_source_cmds.push((*stats_cmd).clone());
                            i += 2;
                            continue;
                        } else if native_prefix_duckdb_compatible
                            && command_pushable_to_duckdb(cmd)
                            && command_pushable_to_duckdb(stats_cmd)
                        {
                            stages.clear();
                            duckdb_stages = std::mem::take(&mut native_source_cmds);
                            duckdb_stages.push(cmd.clone());
                            duckdb_stages.push((*stats_cmd).clone());
                            mode = PipeCompileMode::DuckDb;
                            i += 2;
                            continue;
                        }
                    }
                }
            }

            // Push down aggregation-first `| anomaly <agg>(...) by <fields>` into native Gear-1/2
            // `PipeStage::Stats` (or Gear-2 DuckDB `duckdb_stages`) so `backend.rs` executes the
            // aggregation directly over segments (`prefix_is_agg = true`, zero 50k raw-event scan)
            // and runs only outlier scoring on the compact `_anomaly_metric` group rows in `pipes.rs`.
            if let Some((stats_cmd, rewritten_anomaly)) = try_split_inline_agg_anomaly(cmd) {
                let stats_native = if !command_needs_post_pipeline(&stats_cmd) {
                    ctx.try_compile_command_native(
                        &stats_cmd,
                        &mut stages,
                        &mut has_explicit_sort,
                        &mut has_explicit_limit,
                    )?
                } else {
                    false
                };
                if stats_native {
                    mode = PipeCompileMode::Post;
                    let stage_idx = post_stages.len();
                    let (post_stage, is_iqr) = ctx.lower_to_post_stage(&rewritten_anomaly);
                    if is_iqr {
                        anomaly_iqr_stages.insert(stage_idx);
                    }
                    post_stages.push(post_stage);
                    i += 1;
                    continue;
                } else if native_prefix_duckdb_compatible
                    && command_pushable_to_duckdb(&stats_cmd)
                {
                    stages.clear();
                    duckdb_stages = std::mem::take(&mut native_source_cmds);
                    duckdb_stages.push(stats_cmd);
                    mode = PipeCompileMode::Post;
                    let stage_idx = post_stages.len();
                    let (post_stage, is_iqr) = ctx.lower_to_post_stage(&rewritten_anomaly);
                    if is_iqr {
                        anomaly_iqr_stages.insert(stage_idx);
                    }
                    post_stages.push(post_stage);
                    i += 1;
                    continue;
                }
            }

            let compiled_native = if !command_needs_post_pipeline(cmd) {
                ctx.try_compile_command_native(
                    cmd,
                    &mut stages,
                    &mut has_explicit_sort,
                    &mut has_explicit_limit,
                )?
            } else {
                false
            };

            if compiled_native {
                if command_eligible_for_duckdb_stage(cmd) {
                    native_source_cmds.push(cmd.clone());
                } else {
                    native_prefix_duckdb_compatible = false;
                }
                i += 1;
                continue;
            }

            // Cannot run in native Gear-1/2 `PipeStage`: promote to Gear-2 DuckDB SQL pushdown
            // (zero `Head(50_000)` cap!) whenever the prefix and this command are SQL-expressible
            // and stay within `MAX_DUCKDB_SUBSEARCH_BRANCHES`.
            let prefix_branches: usize = native_source_cmds
                .iter()
                .map(count_subsearch_branches_in_cmd)
                .sum();
            let cmd_branches = count_subsearch_branches_in_cmd(cmd);
            let total_branches = prefix_branches.saturating_add(cmd_branches);
            if native_prefix_duckdb_compatible
                && command_eligible_for_duckdb_stage(cmd)
                && total_branches <= MAX_DUCKDB_SUBSEARCH_BRANCHES
            {
                stages.clear();
                duckdb_stages = std::mem::take(&mut native_source_cmds);
                note_sort_limit_flags(cmd, &mut has_explicit_sort, &mut has_explicit_limit);
                duckdb_subsearch_branches = total_branches;
                duckdb_stages.push(cmd.clone());
                mode = PipeCompileMode::DuckDb;
                i += 1;
                continue;
            }

            mode = PipeCompileMode::Post;
        }

        if mode == PipeCompileMode::DuckDb {
            if is_view_marker_cmd(cmd) {
                i += 1;
                continue;
            }
            if let Some((stats_cmd, rewritten_anomaly)) = try_split_inline_agg_anomaly(cmd) {
                if command_eligible_for_duckdb_stage(&stats_cmd) {
                    duckdb_stages.push(stats_cmd);
                    mode = PipeCompileMode::Post;
                    let stage_idx = post_stages.len();
                    let (post_stage, is_iqr) = ctx.lower_to_post_stage(&rewritten_anomaly);
                    if is_iqr {
                        anomaly_iqr_stages.insert(stage_idx);
                    }
                    post_stages.push(post_stage);
                    i += 1;
                    continue;
                }
            }
            let cmd_branches = count_subsearch_branches_in_cmd(cmd);
            if command_eligible_for_duckdb_stage(cmd)
                && duckdb_subsearch_branches.saturating_add(cmd_branches)
                    <= MAX_DUCKDB_SUBSEARCH_BRANCHES
            {
                note_sort_limit_flags(cmd, &mut has_explicit_sort, &mut has_explicit_limit);
                duckdb_subsearch_branches =
                    duckdb_subsearch_branches.saturating_add(cmd_branches);
                duckdb_stages.push(cmd.clone());
                i += 1;
                continue;
            }
            mode = PipeCompileMode::Post;
        }

        // Once in post-pipeline, every remaining stage executes sequentially in `pipes.rs`.
        note_sort_limit_flags(cmd, &mut has_explicit_sort, &mut has_explicit_limit);
        let stage_idx = post_stages.len();
        let (post_stage, is_iqr) = ctx.lower_to_post_stage(cmd);
        if is_iqr {
            anomaly_iqr_stages.insert(stage_idx);
        }
        post_stages.push(post_stage);
        i += 1;
    }

    rewrite_exact_ints_in_commands(&mut duckdb_stages);
    if let Some(ref mut w) = deferred_base_where_saved {
        rewrite_exact_ints_in_search_expr(w);
    }

    let mut plan = optimize_plan(NplPlan { search, stages });
    ensure_raw_event_id_column(&mut plan);
    let mut class_uid_set = combine_class_uid_set(class_uid_hint, plan.class_uid_set.as_ref());
    enforce_dataset_class_isolation(
        dataset.as_deref(),
        &mut class_uid_hint,
        &mut class_uid_set,
        &mut plan,
    );

    let mut compiled = CompiledUiQuery {
        plan,
        duckdb_stages,
        deferred_base_where: deferred_base_where_saved,
        post_stages,
        anomaly_iqr_stages,
        class_uid_hint,
        class_uid_set,
        display_type,
        is_aggregation,
        has_explicit_sort,
        has_explicit_limit,
        raw_query,
        dataset,
        is_risk_rollup_view: meta.is_risk_rollup_view,
    };
    hoist_post_head_limit_into_compiled(&mut compiled);
    Ok(compiled)
}

/// Push down a trailing `| head N` past leading strictly 1:1 row-preserving `post_stages`
/// (e.g., `| resolve_identity src_endpoint.ip | table ... | head 20`) into the native
/// `nano-spool` prefix when `duckdb_stages` is empty so Gear-1 stops scanning after `N` rows
/// BEFORE invoking `resolve_identity` or other post-pipeline stages!
///
/// Called both at the end of `compile_parsed_query_for_scope` AND after runtime post-stage
/// splitting in `compile_with_runtime_post_stages` (`backend.rs`).
pub(crate) fn hoist_post_head_limit_into_compiled(compiled: &mut CompiledUiQuery) {
    if !compiled.duckdb_stages.is_empty() || compiled.post_stages.is_empty() {
        return;
    }
    let Some(hoisted_head) = find_hoistable_post_head_limit(&compiled.post_stages) else {
        return;
    };
    let mut stages = compiled.plan.stages.clone();
    // Deduplicate existing `PipeStage::Head` in place whenever a trailing `Head` is followed
    // only by 1:1 row-preserving stages (e.g. `[Sort, Head(N), Table]` from an earlier hoist
    // pass), so double-calling `hoist_post_head_limit_into_compiled` is strictly idempotent
    // and never pushes a duplicate trailing `PipeStage::Head` (`CRE P2-13` / `Fable P3`).
    if let Some(head_idx) = stages.iter().rposition(|s| matches!(s, PipeStage::Head(_))) {
        let trailing_is_one_to_one = stages[head_idx + 1..].iter().all(|s| {
            matches!(
                s,
                PipeStage::Table(_) | PipeStage::Rename(_) | PipeStage::Eval { .. }
            ) || matches!(s, PipeStage::Prevalence { conditions, .. } if conditions.is_empty())
        });
        if trailing_is_one_to_one {
            let mut changed = false;
            if let PipeStage::Head(existing) = &mut stages[head_idx] {
                let tightened = (*existing).min(hoisted_head);
                if tightened != *existing {
                    *existing = tightened;
                    changed = true;
                }
            }
            if changed {
                let mut plan = optimize_plan(NplPlan {
                    search: compiled.plan.scan_filter.clone(),
                    stages,
                });
                ensure_raw_event_id_column(&mut plan);
                compiled.plan = plan;
            }
            compiled.has_explicit_limit = true;
            return;
        }
    }

    let prefix_has_sort = stages.iter().any(|s| matches!(s, PipeStage::Sort(_)));
    let prefix_has_head = stages.iter().any(|s| matches!(s, PipeStage::Head(_)));
    let prefix_has_table = stages.iter().any(|s| matches!(s, PipeStage::Table(_)));
    // Check native `stages` ONLY (never `compiled.is_aggregation`, which may be true due to
    // a trailing post-stage `| stats ...` AFTER `| head N`, e.g.
    // `... | resolve_identity ip | head 20 | stats count`).
    let prefix_is_agg = stages.iter().any(|s| {
        matches!(
            s,
            PipeStage::Stats { .. }
                | PipeStage::Timechart { .. }
                | PipeStage::Top { .. }
                | PipeStage::Rare { .. }
        )
    });
    let stages_allow_leading_topn = !prefix_is_agg
        && stages.iter().all(|s| {
            matches!(s, PipeStage::Table(_) | PipeStage::Rename(_))
                || matches!(s, PipeStage::Prevalence { conditions, .. } if conditions.is_empty())
        });
    if !prefix_has_sort && !prefix_has_head && stages_allow_leading_topn {
        let mut topn = Vec::with_capacity(stages.len() + 2);
        topn.push(PipeStage::Sort(vec![
            SortKey {
                field: "event_time_ms".to_string(),
                descending: true,
            },
            SortKey {
                field: "_id".to_string(),
                descending: true,
            },
        ]));
        topn.push(PipeStage::Head(hoisted_head));
        topn.extend(stages);
        stages = topn;
    } else if !prefix_is_agg && !prefix_has_sort && !prefix_has_head && !prefix_has_table {
        // Fable R2 P3-A: Preserve rc.2 newest-first ordering even when non-topN-safe
        // 1:1 native stages (e.g., `| eval x=1`) precede `| resolve_identity | head N`.
        stages.push(PipeStage::Sort(vec![
            SortKey {
                field: "event_time_ms".to_string(),
                descending: true,
            },
            SortKey {
                field: "_id".to_string(),
                descending: true,
            },
        ]));
        stages.push(PipeStage::Head(hoisted_head));
    } else {
        stages.push(PipeStage::Head(hoisted_head));
    }
    let mut plan = optimize_plan(NplPlan {
        search: compiled.plan.scan_filter.clone(),
        stages,
    });
    ensure_raw_event_id_column(&mut plan);
    compiled.plan = plan;
    compiled.has_explicit_limit = true;
}

/// Returns `true` if `duckdb_stages` is non-empty and every stage completes cleanly before
/// the outer DuckDB `LIMIT` (`push_limit`) with no row-expanding/sampling mismatch, so a
/// hoistable trailing `| head N` in `post_stages` can safely cap `push_limit`.
pub(crate) fn duckdb_stages_safe_for_post_head_cap(duckdb_stages: &[Command]) -> bool {
    !duckdb_stages.is_empty()
        && duckdb_stages.iter().all(|cmd| {
            matches!(
                cmd,
                Command::Eval { .. }
                    | Command::Rename { .. }
                    | Command::Table { .. }
                    | Command::Fields { .. }
                    | Command::Bin { .. }
                    | Command::Sort { .. }
                    | Command::Head { .. }
                    | Command::Tail { .. }
                    | Command::Reverse
                    | Command::Where { .. }
                    | Command::Dedup { .. }
                    | Command::Stats { .. }
                    | Command::Chart { .. }
                    | Command::Timechart { .. }
                    | Command::EventStats { .. }
                    | Command::Top { .. }
                    | Command::Rare { .. }
                    | Command::Join { .. }
            )
        })
}

/// If `post_stages` begins with zero or more strictly 1:1 row-preserving stages
/// (`ResolveIdentity`, `Table`, `Rename`, `Fields`, `Eval`, `Fillnull`) followed by `Head { count }`,
/// return `Some(count)` so the spool prefix scan (or DuckDB `push_limit`) can short-circuit early.
/// Returns `None` if any filtering, reordering, aggregating, or row-expanding stage precedes `Head`.
pub(crate) fn find_hoistable_post_head_limit(post_stages: &[PostPipeStage]) -> Option<usize> {
    for stage in post_stages {
        match stage {
            PostPipeStage::Command(Command::Head { count }) => return Some(*count),
            PostPipeStage::Command(
                Command::ResolveIdentity { .. }
                | Command::Table { .. }
                | Command::Rename { .. }
                | Command::Fields { .. }
                | Command::Eval { .. }
                | Command::Fillnull { .. },
            ) => continue,
            _ => return None,
        }
    }
    None
}

fn combine_class_uid_set(
    class_uid_hint: Option<u32>,
    plan_set: Option<&ClassUidSet>,
) -> Option<ClassUidSet> {
    match (class_uid_hint.map(ClassUidSet::from_single), plan_set) {
        (Some(a), Some(b)) => Some(a.intersect(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b.clone()),
        (None, None) => None,
    }
}

/// Enforce strict dataset isolation for `DEVIATION_CLASS_UID` (`2099`):
/// - `dataset="deviations"` (or `"deviation"`) may ONLY scan `class_uid = 2099`.
/// - All other datasets (`logs`, `signals`, `risk`, etc.) MUST NEVER scan `class_uid = 2099`,
///   even if the caller explicitly wrote `class_uid=2099` or `class_uid IN (6003, 2099)`.
fn enforce_dataset_class_isolation(
    dataset: Option<&str>,
    class_uid_hint: &mut Option<u32>,
    class_uid_set: &mut Option<ClassUidSet>,
    plan: &mut OptimizedNplPlan,
) {
    if dataset.is_some_and(is_deviations_dataset_name) {
        let dev_only = ClassUidSet::from_single(DEVIATION_CLASS_UID);
        let intersect_dev = |opt: Option<ClassUidSet>| -> Option<ClassUidSet> {
            Some(match opt {
                Some(set) => set.intersect(&dev_only),
                None => dev_only.clone(),
            })
        };
        *class_uid_set = intersect_dev(class_uid_set.take());
        plan.class_uid_set = intersect_dev(plan.class_uid_set.take());
        if class_uid_hint.is_some_and(|c| c != DEVIATION_CLASS_UID) {
            *class_uid_hint = None;
            *class_uid_set = Some(ClassUidSet::empty());
        } else {
            *class_uid_hint = Some(DEVIATION_CLASS_UID);
        }
        if plan
            .class_uid_hint
            .is_some_and(|c| c != DEVIATION_CLASS_UID)
        {
            plan.class_uid_hint = None;
            plan.class_uid_set = Some(ClassUidSet::empty());
        } else {
            plan.class_uid_hint = Some(DEVIATION_CLASS_UID);
        }
        return;
    }

    let explicitly_2099 = *class_uid_hint == Some(DEVIATION_CLASS_UID)
        || plan.class_uid_hint == Some(DEVIATION_CLASS_UID);
    if *class_uid_hint == Some(DEVIATION_CLASS_UID) {
        *class_uid_hint = None;
    }
    if plan.class_uid_hint == Some(DEVIATION_CLASS_UID) {
        plan.class_uid_hint = None;
    }
    *class_uid_set = match class_uid_set.take() {
        Some(set) => Some(set.without(DEVIATION_CLASS_UID)),
        None if explicitly_2099 => Some(ClassUidSet::empty()),
        None => None,
    };
    plan.class_uid_set = match plan.class_uid_set.take() {
        Some(set) => Some(set.without(DEVIATION_CLASS_UID)),
        None if explicitly_2099 => Some(ClassUidSet::empty()),
        None => None,
    };
}

fn dataset_base_filter(dataset: Option<&str>) -> FilterExpr {
    dataset_base_filter_for_scope(dataset, false)
}

fn signals_denied_exclusion_filter() -> FilterExpr {
    let mut preds: Vec<FilterExpr> = UNAMBIGUOUS_DETECTION_FINDING_SOURCE_NAMES
        .iter()
        .map(|name| FilterExpr::Compare {
            field: "source_type".to_string(),
            op: CmpOp::Neq,
            value: (*name).to_string(),
        })
        .collect();
    // Scope class-ambiguous names (`findings`, `nanosiem_detection`, `signal`) strictly to
    // `class_uid = 2004` so customer non-2004 telemetry (e.g. a `class_uid = 4001` source named
    // `"signal"`) is never hidden while internal `2004` findings remain blocked even at filter level.
    let class_2004_extra: Vec<FilterExpr> = CLASS_2004_ONLY_DETECTION_FINDING_SOURCE_NAMES
        .iter()
        .map(|name| FilterExpr::Compare {
            field: "source_type".to_string(),
            op: CmpOp::Eq,
            value: (*name).to_string(),
        })
        .collect();
    if !class_2004_extra.is_empty() {
        preds.push(FilterExpr::Not(Box::new(FilterExpr::And(vec![
            FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: "2004".to_string(),
            },
            FilterExpr::Or(class_2004_extra),
        ]))));
    }
    combine_and(preds)
}

fn dataset_base_filter_for_scope(dataset: Option<&str>, signals_denied: bool) -> FilterExpr {
    match dataset.map(str::to_ascii_lowercase).as_deref() {
        Some("deviations" | "deviation") => FilterExpr::Compare {
            field: "class_uid".to_string(),
            op: CmpOp::Eq,
            value: DEVIATION_CLASS_UID.to_string(),
        },
        Some("signals") | Some("risk") => {
            let class_2004 = FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: "2004".to_string(),
            };
            if signals_denied {
                combine_and(vec![class_2004, signals_denied_exclusion_filter()])
            } else {
                class_2004
            }
        }
        _ if signals_denied => signals_denied_exclusion_filter(),
        // Default `logs` dataset leaves `scan_filter` as `FilterExpr::True` so Tier-A
        // header-only fast paths stay active, while `NanoOcsfBackend` prunes `class_uid == 2099`
        // deviation segments at segment-selection time via `class_uid_allowed_for_query`.
        _ => FilterExpr::True,
    }
}

/// Compile ONLY the base scan filter (including pushed-down `where` predicates and time bounds)
/// for companion histograms and sidebar field statistics.
pub fn build_scan_filter_only(
    query_str: &str,
    time_range: Option<&TimeRangeInput>,
    now_ms: i64,
) -> Result<FilterExpr, String> {
    let compiled = compile_core_query(query_str, time_range, now_ms)?;
    Ok(compiled.plan.scan_filter)
}

/// Unambiguous internal NanoSIEM detection-finding/signal `source_type` names that are denied
/// class-agnostically when `scope.signals_denied()` is true.
pub(crate) const UNAMBIGUOUS_DETECTION_FINDING_SOURCE_NAMES: &[&str] = &[
    "detection_finding",
    "detection_finding_ocsf",
    "detection_findings",
    "signals",
];

/// Additional internal NanoSIEM detection-finding `source_type` names (including reserved
/// `"findings"` preserved across ClickHouse -> `nano/spool` migrations and warn-only `"signal"`)
/// that MUST ONLY be treated as internal signals on `class_uid = 2004` segments/rows so customer
/// non-2004 sources (e.g. a `class_uid = 4001` network feed named `"signal"`) are never hidden.
pub(crate) const CLASS_2004_ONLY_DETECTION_FINDING_SOURCE_NAMES: &[&str] = &[
    "findings",
    "nanosiem_detection",
    "signal",
];

/// Canonical lowercased `source_type` names emitted by NanoSIEM's internal `class_uid = 2004`
/// detection-finding / signal pipeline. Always pair with `class_uid == 2004`!
pub(crate) const DETECTION_FINDING_SOURCE_NAMES: &[&str] = &[
    "detection_finding",
    "detection_finding_ocsf",
    "detection_findings",
    "findings",
    "nanosiem_detection",
    "signal",
    "signals",
];

/// Returns `true` if `name_lower` is an unambiguous internal signal/detection-finding source name
/// (safe for class-agnostic RBAC denial without colliding with customer non-2004 sources).
#[inline]
pub(crate) fn is_unambiguous_detection_finding_source_name(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "detection_finding" | "detection_finding_ocsf" | "detection_findings" | "signals"
    )
}

/// Returns `true` if `source_type` is an internal OCSF `class_uid = 2004` detection finding/signal
/// source. Callers MUST gate on `class_uid == 2004` (use [`is_unambiguous_detection_finding_source_name`]
/// when `class_uid` is unknown or non-2004).
#[inline]
pub(crate) fn is_detection_finding_source_name(name_lower: &str) -> bool {
    matches!(
        name_lower,
        "detection_finding"
            | "detection_finding_ocsf"
            | "detection_findings"
            | "findings"
            | "nanosiem_detection"
            | "signal"
            | "signals"
    )
}

/// Convert NanoSIEM's [`ScopeSet`] deny-list into a fail-closed `nano-spool` [`RbacScope`].
///
/// Matches every denied source name against BOTH `deterministic_source_type_id(name)` (and its
/// `_ocsf` / stripped counterpart) AND every matching `source_type_names` entry across loaded
/// segments. When `scope.signals_denied()` is `true` (caller lacks `detections:view`), denies:
/// - deterministic IDs for unambiguous internal names (`detection_finding*`, `signals`), and
/// - `class_uid == 2004` segment IDs matching [`is_detection_finding_source_name`] (including
///   `"findings"`, `"signal"`, `"nanosiem_detection"`) ONLY when no non-2004 segment shares that
///   `source_type_id` (otherwise class-2004 filtering drops the `2004` segment/rows without hiding
///   customer non-2004 telemetry).
/// For any restricted caller, unattributed/unknown `source_type_id` entries (`0` or reserved
/// sentinels) are also denied fail-closed.
pub fn scope_set_to_rbac<S: SegmentMetaRef>(scope: &ScopeSet, segments: &[S]) -> RbacScope {
    let empty = HashSet::new();
    scope_set_to_rbac_with_extra_non_2004_ids(scope, segments, &empty, None)
}

pub(crate) fn scope_set_to_rbac_with_extra_non_2004_ids<S: SegmentMetaRef>(
    scope: &ScopeSet,
    segments: &[S],
    extra_non_2004_source_type_ids: &HashSet<u16>,
    tenant_filter: Option<&str>,
) -> RbacScope {
    let signals_denied = scope.signals_denied();
    if !scope.is_restricted() && !signals_denied {
        return RbacScope::unrestricted();
    }

    let denied_names: BTreeSet<String> = scope
        .deny_set()
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    if denied_names.is_empty() && !signals_denied {
        return RbacScope::unrestricted();
    }

    let denied_bases: BTreeSet<&str> = denied_names
        .iter()
        .map(|s| s.strip_suffix("_ocsf").unwrap_or(s.as_str()))
        .collect();

    let mut denied_ids: BTreeSet<u16> = BTreeSet::new();

    // P0-9: callers lacking `detections:view` (`signals_denied`) must never read unambiguous
    // internal `detection_finding`/`signals` rows. Class-ambiguous names (`findings`, `signal`,
    // `nanosiem_detection`) are gated strictly to `class_uid == 2004` below and in 2004 scope
    // filtering so customer non-2004 sources are never hidden.
    if signals_denied {
        for &finding_name in UNAMBIGUOUS_DETECTION_FINDING_SOURCE_NAMES {
            let fid = deterministic_source_type_id(finding_name);
            if fid != 0 {
                denied_ids.insert(fid);
            }
        }
    }

    // 1. Deterministic source_type_ids (exact, + `_ocsf`, and stripped `_ocsf`).
    for name in &denied_names {
        let id = deterministic_source_type_id(name);
        if id != 0 {
            denied_ids.insert(id);
        }
        if let Some(stripped) = name.strip_suffix("_ocsf") {
            let sid = deterministic_source_type_id(stripped);
            if sid != 0 {
                denied_ids.insert(sid);
            }
        } else {
            let oid = deterministic_source_type_id(&format!("{name}_ocsf"));
            if oid != 0 {
                denied_ids.insert(oid);
            }
        }
    }

    // Collect `source_type_id`s that appear in any non-2004 segment belonging to this tenant
    // (hot, cold, or Multi-VM) so class-2004-only detection names (`findings`, `signal`,
    // `nanosiem_detection`) never add a shared ID into class-agnostic `denied_source_type_ids`
    // and hide customer non-2004 telemetry, while preventing another tenant from relaxing this
    // tenant's `RbacScope`.
    let mut non_2004_source_type_ids: HashSet<u16> = extra_non_2004_source_type_ids.clone();
    if signals_denied {
        for seg in segments {
            let meta = seg.segment_meta();
            if tenant_filter.is_some_and(|t| !meta.tenant_id.eq_ignore_ascii_case(t)) {
                continue;
            }
            if meta.class_uid != 2004 {
                non_2004_source_type_ids.extend(meta.source_type_ids.iter().copied());
                non_2004_source_type_ids.extend(meta.source_type_names.keys().copied());
            }
        }
    }

    // 2. Scan every loaded segment's `source_type_names` for exact/normalized matches and
    //    fail-closed unresolved/unknown source attribution.
    //
    // RC3 WS3 P0: Gate fail-closed denial of `source_type_id == 0`, `"unknown"`, empty, and
    // unattributed legacy `source_type_id`s strictly on REAL per-source RBAC restrictions
    // (`scope.is_artifact_restricted()` / `!scope.artifact_deny_set().is_empty()`), NOT the
    // admin-only `audit:view` row-filter gate or `detections:view` (`signals_denied`)!
    // - Internal `"audit"` always has a deterministic non-zero `source_type_id` and explicit
    //   `"audit"`/`"audit_ocsf"` source attribution, so `has_row_denies` still blocks 100% of
    //   `"audit"` rows without hiding unparsed (`0`) / `"unknown"` customer telemetry.
    // - `signals_denied` only gates unambiguous internal signal sources and `class_uid == 2004`
    //   detection findings, so unattributed non-2004 customer segments remain visible.
    let has_row_denies = !denied_names.is_empty();
    let per_source_restricted = scope.is_artifact_restricted();
    for seg in segments {
        let meta = seg.segment_meta();
        if tenant_filter.is_some_and(|t| !meta.tenant_id.eq_ignore_ascii_case(t)) {
            continue;
        }
        for (&st_id, seg_name) in &meta.source_type_names {
            let seg_lc = seg_name.trim().to_ascii_lowercase();
            let seg_base = seg_lc.strip_suffix("_ocsf").unwrap_or(seg_lc.as_str());
            let denied_by_signals = signals_denied
                && (is_unambiguous_detection_finding_source_name(&seg_lc)
                    || (meta.class_uid == 2004
                        && (seg_lc.is_empty() || is_detection_finding_source_name(&seg_lc))
                        && !non_2004_source_type_ids.contains(&st_id)));
            let is_denied_name = denied_by_signals
                || (has_row_denies
                    && (denied_names.contains(&seg_lc)
                        || denied_bases.contains(seg_base)
                        || is_reserved_source_type(&seg_lc)))
                || (per_source_restricted && (seg_lc.is_empty() || seg_lc == "unknown"));

            if is_denied_name {
                denied_ids.insert(st_id);
            }
        }
        // Fail-closed (Carbon-15 P1-4): if a segment contains ANY source_type_id without a
        // valid attribution in `source_type_names`, deny that ID when genuine per-source RBAC
        // restrictions are active (or on `class_uid == 2004` segments under `signals_denied`,
        // unless that ID is also used by a non-2004 segment in this tenant).
        if per_source_restricted {
            for &st_id in &meta.source_type_ids {
                if !meta.source_type_names.contains_key(&st_id) {
                    denied_ids.insert(st_id);
                }
            }
        } else if signals_denied && meta.class_uid == 2004 {
            for &st_id in &meta.source_type_ids {
                if !meta.source_type_names.contains_key(&st_id)
                    && !non_2004_source_type_ids.contains(&st_id)
                {
                    denied_ids.insert(st_id);
                }
            }
        }
    }

    // Default fail-closed for unattributed/unparsed events (`source_type_id == 0`, mirror of
    // `UNRESOLVED_SOURCE_SENTINEL`) whenever genuine per-source RBAC restrictions are active.
    // Fable P1 #4: NEVER exempt `0` based on a segment's `source_type_names[0]` entry because
    // `SegmentWriter` keeps only the first source name for shared ID `0` (a segment with
    // `vendor_x` rows followed by `hr_audit` rows all under ID `0` would otherwise leak!).
    if per_source_restricted {
        denied_ids.insert(0);
    }

    RbacScope {
        tenant_id: None,
        allowed_source_type_ids: None,
        denied_source_type_ids: denied_ids.into_iter().collect(),
        segment_row_masks: None,
    }
}

/// Canonical fail-closed source-type deny predicate shared across all `nano_ocsf` modules
/// (Carbon-15 P1-7) when `class_uid` is unknown/non-2004: enforces case-insensitive matching,
/// `_ocsf` base-name equivalence, `signals_denied` for unambiguous internal detection findings,
/// and fail-closed denial of empty / `"unknown"` source names strictly for per-source-restricted
/// callers (`scope.is_artifact_restricted()`), while always blocking reserved sentinels and
/// explicit row denies (including `"audit"`). Call [`scope_denies_source_name_for_class`] whenever
/// `class_uid` is available so `class_uid == 2004` `"findings"`/`"signal"`/`"nanosiem_detection"`
/// are also denied under `signals_denied` without hiding non-2004 customer sources.
pub(crate) fn scope_denies_source_name(scope: &ScopeSet, source_type: &str) -> bool {
    scope_denies_source_name_for_class(scope, source_type, 0)
}

/// Class-aware counterpart to [`scope_denies_source_name`]: applies class-2004-only internal
/// detection names (`findings`, `signal`, `nanosiem_detection`) strictly when `class_uid == 2004`.
pub(crate) fn scope_denies_source_name_for_class(
    scope: &ScopeSet,
    source_type: &str,
    class_uid: u32,
) -> bool {
    let lc = source_type.trim().to_ascii_lowercase();
    let signals_denied = scope.signals_denied();
    if signals_denied
        && (is_unambiguous_detection_finding_source_name(&lc)
            || (class_uid == 2004 && (lc.is_empty() || is_detection_finding_source_name(&lc)))
            || (class_uid == 0 && lc.is_empty()))
    {
        return true;
    }
    if !scope.is_restricted() {
        return false;
    }
    if is_reserved_source_type(&lc)
        || (scope.is_artifact_restricted() && (lc.is_empty() || lc == "unknown"))
    {
        return true;
    }
    let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
    scope.deny_set().iter().any(|raw| {
        let d = raw.trim().to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        let d_base = d.strip_suffix("_ocsf").unwrap_or(d.as_str());
        d == lc || d_base == base
    })
}

/// Returns `true` ONLY when a caller is permitted to read the global `PrevalenceSnapshot`
/// directly without falling back to RBAC-filtered segment scans (`W10-P2-2`).
///
/// Fail-closed: checks ALL THREE scope dimensions:
/// 1. Per-source artifact denies (`ArtifactScope::from_scope(scope).is_unrestricted()`)
/// 2. Live row denies including the `"audit"` gate (`!scope.is_restricted()`)
/// 3. Missing `detections:view` (`!scope.signals_denied()`)
///
/// // COORDINATOR MERGE HOOK (W12-ARTIFACT-SCOPE): `ArtifactScope::from_scope` itself lives in
/// // `nanosiem-core/src/auth/artifact_provenance.rs:138` (read-only for Wave 12 Track 2); if
/// // desired across ClickHouse paths too, also check `scope.signals_denied()` there.
pub fn prevalence_snapshot_direct_read_allowed(scope: &ScopeSet) -> bool {
    nanosiem_core::auth::ArtifactScope::from_scope(scope).is_unrestricted()
        && !scope.is_restricted()
        && !scope.signals_denied()
}

/// Mythos f041: the native Gear-1/Gear-2 `PipeStage::Prevalence` annotates rows from the
/// engine's GLOBAL `PrevalenceSnapshot` (host counts / first-seen aggregated over every source),
/// so for a source- or artifact-restricted caller it discloses activity from sources the caller
/// cannot read — and the post-pipeline `| prevalence` already refuses such callers the snapshot
/// (`PostPipeContext::prevalence = None`). Apply the same rule to the native stage: unless
/// [`prevalence_snapshot_direct_read_allowed`], every native prevalence stage is removed so no
/// `prevalence_*` column is computed from the global snapshot; a following prevalence condition
/// (`| where prevalence_host_count < N`) then compares an absent value and keeps nothing
/// (fail closed). Returns the number of stages removed.
fn lower_prevalence_condition(c: &PrevalenceCondition) -> PrevalenceStageCondition {
    let field = match c.field {
        PrevalenceField::HashPrevalence => PrevalenceStageField::HashPrevalence,
        PrevalenceField::HashFirstSeen => PrevalenceStageField::HashFirstSeen,
        PrevalenceField::DomainPrevalence => PrevalenceStageField::DomainPrevalence,
        PrevalenceField::DomainFirstSeen => PrevalenceStageField::DomainFirstSeen,
        PrevalenceField::RegisteredDomainPrevalence => {
            PrevalenceStageField::RegisteredDomainPrevalence
        }
        PrevalenceField::RegisteredDomainFirstSeen => {
            PrevalenceStageField::RegisteredDomainFirstSeen
        }
        PrevalenceField::IpPrevalence => PrevalenceStageField::IpPrevalence,
        PrevalenceField::IpFirstSeen => PrevalenceStageField::IpFirstSeen,
        PrevalenceField::SrcIpPrevalence => PrevalenceStageField::SrcIpPrevalence,
        PrevalenceField::SrcIpFirstSeen => PrevalenceStageField::SrcIpFirstSeen,
        PrevalenceField::WebSrcIpPrevalence => PrevalenceStageField::WebSrcIpPrevalence,
        PrevalenceField::WebSrcIpFirstSeen => PrevalenceStageField::WebSrcIpFirstSeen,
        PrevalenceField::ProcessPrevalence => PrevalenceStageField::ProcessPrevalence,
        PrevalenceField::ProcessFirstSeen => PrevalenceStageField::ProcessFirstSeen,
        PrevalenceField::ParentChildPrevalence => PrevalenceStageField::ParentChildPrevalence,
        PrevalenceField::ParentChildFirstSeen => PrevalenceStageField::ParentChildFirstSeen,
    };
    let op = match c.operator {
        PrevalenceOperator::Lt => PrevalenceStageOp::Lt,
        PrevalenceOperator::Lte => PrevalenceStageOp::Lte,
        PrevalenceOperator::Gt => PrevalenceStageOp::Gt,
        PrevalenceOperator::Gte => PrevalenceStageOp::Gte,
        PrevalenceOperator::Eq => PrevalenceStageOp::Eq,
        PrevalenceOperator::Ne => PrevalenceStageOp::Ne,
    };
    let threshold = match &c.threshold {
        PrevalenceThreshold::Count(n) => PrevalenceStageThreshold::Count(*n),
        PrevalenceThreshold::Duration(d) => {
            PrevalenceStageThreshold::DurationMs(d.as_millis().min(i64::MAX as u128) as i64)
        }
    };
    PrevalenceStageCondition {
        field,
        op,
        threshold,
    }
}

pub fn enforce_native_prevalence_scope_on_plan(
    plan: &mut OptimizedNplPlan,
    scope: &ScopeSet,
) -> usize {
    if prevalence_snapshot_direct_read_allowed(scope) {
        return 0;
    }
    let mut removed = 0usize;
    let old_stages = std::mem::take(&mut plan.stages);
    let mut new_stages = Vec::with_capacity(old_stages.len());
    for stage in old_stages {
        match stage {
            PipeStage::Prevalence { conditions, .. } => {
                removed += 1;
                if !conditions.is_empty() {
                    // Fail closed when a filtered `| prevalence <conditions>` stage is withheld
                    // from a restricted caller, matching `PostPipeStage::Prevalence` semantics.
                    new_stages.push(PipeStage::Where(FilterExpr::Not(Box::new(FilterExpr::True))));
                }
            }
            other => new_stages.push(other),
        }
    }
    plan.stages = new_stages;
    removed
}

pub fn enforce_native_prevalence_scope(compiled: &mut CompiledUiQuery, scope: &ScopeSet) -> usize {
    enforce_native_prevalence_scope_on_plan(&mut compiled.plan, scope)
}

/// Fail-closed provenance visibility check for OCSF `class_uid = 2004` (`Detection Finding`)
/// JSON payloads under a caller's [`ScopeSet`] (P0-9).
///
/// Detection Findings carry outer `source_type = "detection_finding"` and embed raw `matched_rows`
/// inside `evidences`, recording origin sources in `unmapped.origin_source_types` /
/// `unmapped.origin_source_types_csv`. For ANY source-restricted caller (`scope.is_restricted()`):
/// - Findings lacking attributable origin provenance are hidden (fail-closed).
/// - Findings touching ANY denied or reserved origin (including `evidences[].data.source_type`)
///   are hidden.
pub fn finding_origin_visible_payload(payload: &serde_json::Value, scope: &ScopeSet) -> bool {
    if !scope.is_restricted() {
        return true;
    }
    let origins = extract_payload_origin_source_types(payload);
    origins_visible_under_scope(&origins, scope)
}

/// Fail-closed provenance visibility check for an OCSF `class_uid = 2004` record with its outer
/// `source_type` label (P0-9).
///
/// - When explicit origin provenance (`unmapped.origin_source_types*` / `evidences`) is present,
///   ALL listed origins MUST be visible under `scope`.
/// - When explicit origin provenance is absent:
///   - Internal NanoSIEM findings (`source_type = "detection_finding"` / empty) FAIL CLOSED.
///   - Direct third-party OCSF `2004` sources (e.g. `aws_guardduty`) fall back to checking their
///     own outer `source_type` against `scope`.
pub fn finding_origin_visible_record(
    outer_source_type: &str,
    payload: &serde_json::Value,
    scope: &ScopeSet,
) -> bool {
    if !scope.is_restricted() {
        return true;
    }
    let origins = extract_payload_origin_source_types(payload);
    if !origins.is_empty() {
        return origins_visible_under_scope(&origins, scope);
    }
    let st = outer_source_type.trim().to_ascii_lowercase();
    if st.is_empty() || is_detection_finding_source_name(&st) {
        return false;
    }
    origins_visible_under_scope(&[st], scope)
}

/// Fail-closed provenance visibility check for a flattened segment/query row map (`class_uid = 2004`).
pub fn finding_origin_visible_row(
    row: &BTreeMap<String, serde_json::Value>,
    scope: &ScopeSet,
) -> bool {
    if !scope.is_restricted() {
        return true;
    }
    let origins = extract_row_origin_source_types_map(row);
    if !origins.is_empty() {
        return origins_visible_under_scope(&origins, scope);
    }
    let outer_st = row
        .get("source_type")
        .and_then(serde_json::Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if outer_st.is_empty() || is_detection_finding_source_name(&outer_st) {
        return false;
    }
    origins_visible_under_scope(&[outer_st], scope)
}

fn origins_visible_under_scope(origins: &[String], scope: &ScopeSet) -> bool {
    if origins.is_empty() {
        return false;
    }
    let denied_values: HashSet<String> = deny_bind_values(scope.deny_set())
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let denied_bases: HashSet<&str> = denied_values
        .iter()
        .map(|s| s.strip_suffix("_ocsf").unwrap_or(s.as_str()))
        .collect();
    for origin in origins {
        let lc = origin.trim().to_ascii_lowercase();
        if lc.is_empty() || lc == "unknown" || is_reserved_source_type(&lc) {
            return false;
        }
        let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
        if denied_values.contains(&lc) || denied_bases.contains(base) {
            return false;
        }
    }
    true
}

fn collect_origin_strings(val: &serde_json::Value, out: &mut BTreeSet<String>) {
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let lc = s.trim().to_ascii_lowercase();
                    if !lc.is_empty() {
                        out.insert(lc);
                    }
                }
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('[') {
                if let Ok(serde_json::Value::Array(arr)) =
                    serde_json::from_str::<serde_json::Value>(trimmed)
                {
                    collect_origin_strings(&serde_json::Value::Array(arr), out);
                    return;
                }
            }
            for part in trimmed.split(',') {
                let lc = part.trim().to_ascii_lowercase();
                if !lc.is_empty() {
                    out.insert(lc);
                }
            }
        }
        _ => {}
    }
}

fn extract_payload_origin_source_types(payload: &serde_json::Value) -> Vec<String> {
    let mut out = BTreeSet::new();
    if let Some(obj) = payload.as_object() {
        // Canonical OCSF 1.10.0 provenance (`NAN-6085` zero-unmapped signals) FIRST:
        if let Some(v) = obj.get("finding_info.data_sources") {
            collect_origin_strings(v, &mut out);
        }
        if let Some(fi) = obj.get("finding_info").and_then(serde_json::Value::as_object) {
            if let Some(v) = fi.get("data_sources") {
                collect_origin_strings(v, &mut out);
            }
        }
        if let Some(v) = obj.get("unmapped.origin_source_types") {
            collect_origin_strings(v, &mut out);
        }
        if let Some(v) = obj.get("unmapped.origin_source_types_csv") {
            collect_origin_strings(v, &mut out);
        }
        if let Some(unmapped) = obj.get("unmapped").and_then(serde_json::Value::as_object) {
            if let Some(v) = unmapped.get("origin_source_types") {
                collect_origin_strings(v, &mut out);
            }
            if let Some(v) = unmapped.get("origin_source_types_csv") {
                collect_origin_strings(v, &mut out);
            }
        }
        if let Some(tail_str) = obj
            .get("unmapped_tail")
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            if let Ok(serde_json::Value::Object(tail)) =
                serde_json::from_str::<serde_json::Value>(tail_str)
            {
                if let Some(v) = tail.get("origin_source_types") {
                    collect_origin_strings(v, &mut out);
                }
                if let Some(v) = tail.get("origin_source_types_csv") {
                    collect_origin_strings(v, &mut out);
                }
            }
        }
        // Defense-in-depth: also inspect embedded `evidences[].data.source_type` so a finding
        // carrying denied-source evidence can never bypass provenance filtering.
        if let Some(evidences) = obj.get("evidences").and_then(serde_json::Value::as_array) {
            for ev in evidences {
                if let Some(st) = ev
                    .get("data")
                    .and_then(|d| d.get("source_type"))
                    .and_then(serde_json::Value::as_str)
                {
                    let lc = st.trim().to_ascii_lowercase();
                    if !lc.is_empty() && !is_detection_finding_source_name(&lc) {
                        out.insert(lc);
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

fn collect_evidence_source_types(val: &serde_json::Value, out: &mut BTreeSet<String>) {
    match val {
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_evidence_source_types(item, out);
            }
        }
        serde_json::Value::Object(ev) => {
            if let Some(st) = ev
                .get("data")
                .and_then(|d| d.get("source_type"))
                .and_then(serde_json::Value::as_str)
            {
                let lc = st.trim().to_ascii_lowercase();
                if !lc.is_empty() && !is_detection_finding_source_name(&lc) {
                    out.insert(lc);
                }
            }
        }
        serde_json::Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('[') || trimmed.starts_with('{') {
                if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) {
                    collect_evidence_source_types(&parsed, out);
                }
            }
        }
        _ => {}
    }
}

fn collect_object_origin_fields(
    val: &serde_json::Value,
    keys: &[&str],
    out: &mut BTreeSet<String>,
) {
    match val {
        serde_json::Value::Object(map) => {
            for &k in keys {
                if let Some(v) = map.get(k) {
                    collect_origin_strings(v, out);
                }
            }
        }
        serde_json::Value::String(s) if s.trim().starts_with('{') => {
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(s.trim())
            {
                for &k in keys {
                    if let Some(v) = map.get(k) {
                        collect_origin_strings(v, out);
                    }
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn extract_row_origin_source_types_map(row: &BTreeMap<String, serde_json::Value>) -> Vec<String> {
    let mut out = BTreeSet::new();
    // Canonical OCSF 1.10.0 provenance (`NAN-6085` zero-unmapped signals) FIRST:
    if let Some(v) = row.get("finding_info.data_sources") {
        collect_origin_strings(v, &mut out);
    }
    if let Some(fi) = row.get("finding_info") {
        collect_object_origin_fields(fi, &["data_sources"], &mut out);
    }
    if let Some(v) = row.get("unmapped.origin_source_types_csv") {
        collect_origin_strings(v, &mut out);
    }
    if let Some(v) = row.get("unmapped.origin_source_types") {
        collect_origin_strings(v, &mut out);
    }
    if let Some(unmapped) = row.get("unmapped") {
        collect_object_origin_fields(
            unmapped,
            &["origin_source_types", "origin_source_types_csv"],
            &mut out,
        );
    }
    if let Some(tail) = row.get("unmapped_tail") {
        collect_object_origin_fields(
            tail,
            &["origin_source_types", "origin_source_types_csv"],
            &mut out,
        );
    }
    // Defense-in-depth: inspect both narrow leaf `evidences.data.source_type` AND whole
    // `evidences` (array, single unwrapped cold-Parquet object, or JSON string).
    if let Some(v) = row.get("evidences.data.source_type") {
        let mut ev_origins = BTreeSet::new();
        collect_origin_strings(v, &mut ev_origins);
        for st in ev_origins {
            if !is_detection_finding_source_name(&st) {
                out.insert(st);
            }
        }
    }
    if let Some(evidences) = row.get("evidences") {
        collect_evidence_source_types(evidences, &mut out);
    }
    out.into_iter().collect()
}

const FILTERED_2004_MAX_ENTRIES: usize = 2048;
const FILTERED_2004_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
const FILTERED_2004_SMALL_MAX_TOTAL_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const FILTERED_2004_MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of on-disk spilled `class_uid == 2004` readers retained in `Filtered2004Cache`.
const FILTERED_2004_MAX_SPILLED_ENTRIES: usize = 64;
/// Maximum cumulative on-disk bytes across spilled `class_uid == 2004` readers in `Filtered2004Cache` (`1 GiB`).
const FILTERED_2004_MAX_SPILLED_DISK_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum cumulative in-memory rewritten `class_uid == 2004` `.seg` buffer bytes retained
/// across one query's scoped segment list before spilling subsequent rewritten segments to
/// private (`0600`) RAII temp files via [`nano_spool::storage::LiveSegment::from_temp_segment_bytes`].
const MAX_QUERY_RESIDENT_2004_BYTES: usize = 32 * 1024 * 1024;

#[inline]
fn filtered_2004_max_total_bytes_for_mem_mib(mem_mib: u64) -> usize {
    if mem_mib <= 5_120 {
        FILTERED_2004_SMALL_MAX_TOTAL_BYTES
    } else {
        FILTERED_2004_MAX_TOTAL_BYTES
    }
}

#[inline]
fn filtered_2004_max_total_bytes() -> usize {
    filtered_2004_max_total_bytes_for_mem_mib(
        nano_spool::sizing::effective_container_memory_mib(),
    )
}

#[inline]
fn rewrite_2004_max_concurrent_for_mem_mib(mem_mib: u64) -> usize {
    if mem_mib <= 5_120 {
        1
    } else if mem_mib <= 10_240 {
        2
    } else {
        4
    }
}

struct Rewrite2004Semaphore {
    state: Mutex<usize>,
    cvar: Condvar,
    limit: usize,
}

fn rewrite_2004_semaphore() -> &'static Rewrite2004Semaphore {
    static SEM: OnceLock<Rewrite2004Semaphore> = OnceLock::new();
    SEM.get_or_init(|| Rewrite2004Semaphore {
        state: Mutex::new(0),
        cvar: Condvar::new(),
        limit: rewrite_2004_max_concurrent_for_mem_mib(
            nano_spool::sizing::effective_container_memory_mib(),
        ),
    })
}

/// RAII permit bounding process-wide concurrent `class_uid == 2004` segment rewrites across
/// both hot `.seg` and cold `.parquet` paths (`1` on `<= 5 GiB`, `2` on `<= 10 GiB`, `4` above).
pub(crate) struct Rewrite2004Permit {
    sem: &'static Rewrite2004Semaphore,
}

impl Drop for Rewrite2004Permit {
    fn drop(&mut self) {
        let mut active = self.sem.state.lock().unwrap_or_else(|e| e.into_inner());
        *active = active.saturating_sub(1);
        self.sem.cvar.notify_one();
    }
}

/// Acquire a process-wide `class_uid == 2004` rewrite permit (blocking until a slot is free);
/// returns `None` if `cancel` fires while waiting for a rewrite permit.
pub(crate) fn acquire_rewrite_2004_permit_with_cancel(
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Option<Rewrite2004Permit> {
    let sem = rewrite_2004_semaphore();
    let mut active = sem.state.lock().unwrap_or_else(|e| e.into_inner());
    while *active >= sem.limit {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            sem.cvar.notify_one();
            return None;
        }
        let (guard, _) = sem
            .cvar
            .wait_timeout(active, StdDuration::from_millis(25))
            .unwrap_or_else(|e| e.into_inner());
        active = guard;
    }
    if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
        sem.cvar.notify_one();
        return None;
    }
    *active += 1;
    Some(Rewrite2004Permit { sem })
}

#[inline]
fn classify_2004_max_parallel_workers() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let mem_mib = nano_spool::sizing::effective_container_memory_mib();
    let mem_cap = if mem_mib <= 5_120 { 4 } else { 8 };
    cpus.clamp(1, mem_cap)
}

#[inline]
fn classify_2004_process_concurrency_limit() -> usize {
    let mem_mib = nano_spool::sizing::effective_container_memory_mib();
    if mem_mib <= 5_120 {
        4
    } else {
        8
    }
}

fn classify_2004_semaphore() -> &'static Rewrite2004Semaphore {
    static SEM: OnceLock<Rewrite2004Semaphore> = OnceLock::new();
    SEM.get_or_init(|| Rewrite2004Semaphore {
        state: Mutex::new(0),
        cvar: Condvar::new(),
        limit: classify_2004_process_concurrency_limit(),
    })
}

fn acquire_classify_2004_permit_with_cancel(
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Option<Rewrite2004Permit> {
    let sem = classify_2004_semaphore();
    let mut active = sem.state.lock().unwrap_or_else(|e| e.into_inner());
    while *active >= sem.limit {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            sem.cvar.notify_one();
            return None;
        }
        let (guard, _) = sem
            .cvar
            .wait_timeout(active, StdDuration::from_millis(25))
            .unwrap_or_else(|e| e.into_inner());
        active = guard;
    }
    if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
        sem.cvar.notify_one();
        return None;
    }
    *active += 1;
    Some(Rewrite2004Permit { sem })
}

/// Cached outcome for one `(segment, scope)` pair in `Filtered2004Cache`.
///
/// Storing an explicit [`Self::AllVisible`] marker avoids pinning full [`SegmentReader`]s and
/// open file descriptors in the global LRU cache when 100% of a `class_uid == 2004` segment is
/// visible unmodified — letting lazy wave callers keep the original lazy [`LiveSegment`]!
/// Partially visible hot `.seg` files store a compact [`Self::Masked`] per-stripe row bitset
/// (`~22 KiB` per 180k-row L2 segment, zero `.seg` rewrites, zero temp files, zero pinned FDs).
#[derive(Clone)]
pub(crate) enum Cached2004Segment {
    /// Confirmed 0 visible rows (or fail-closed skip). Stores 0 bytes and 0 readers.
    Empty,
    /// Confirmed 100% of rows in the original segment are visible unmodified. Stores 0 bytes and 0 readers.
    AllVisible,
    /// Subset of rows survived in a hot `.seg` file, represented by a compact per-stripe row
    /// bitset (`~22 KiB`) attached onto [`RbacScope::segment_row_masks`] with zero `.seg` rewrites.
    Masked(Arc<SegmentRowMask>),
    /// Subset of rows survived and was rewritten into an in-memory scoped `.seg` reader.
    Rewritten {
        reader: Arc<SegmentReader>,
        mem_bytes: usize,
    },
    /// Subset of rows survived and exceeded `FILTERED_2004_MAX_ENTRY_BYTES` (`16 MiB`); backed by
    /// an unlinked disk FD (`LocalFileReader` via [`open_reader_from_spilled_temp`]) so concurrent
    /// singleflight waiters share the exact same `Arc<SegmentReader>` with zero `.seg` byte buffer
    /// in RAM (only footer heap bytes) and zero rewrite stampede.
    Spilled {
        reader: Arc<SegmentReader>,
        disk_bytes: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Filtered2004CacheKey {
    segment_id: String,
    file_len: u64,
    sha256: [u8; 32],
    deny_signals: bool,
    denied_sources: Vec<String>,
    rbac_tenant_id: Option<String>,
    rbac_allowed_ids: Option<Vec<u16>>,
    rbac_denied_ids: Vec<u16>,
}

struct Filtered2004CacheEntry {
    value: Cached2004Segment,
    mem_bytes: usize,
    disk_bytes: u64,
    is_spilled: bool,
    last_seq: u64,
}

#[derive(Default)]
struct Filtered2004Cache {
    entries: HashMap<Filtered2004CacheKey, Filtered2004CacheEntry>,
    total_bytes: usize,
    total_spilled_entries: usize,
    total_spilled_disk_bytes: u64,
    next_seq: u64,
}

impl Filtered2004Cache {
    fn get(&mut self, key: &Filtered2004CacheKey) -> Option<Cached2004Segment> {
        let entry = self.entries.get_mut(key)?;
        self.next_seq = self.next_seq.wrapping_add(1);
        entry.last_seq = self.next_seq;
        Some(entry.value.clone())
    }

    fn evict_entry(&mut self, key: &Filtered2004CacheKey) {
        if let Some(removed) = self.entries.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.mem_bytes);
            if removed.is_spilled {
                self.total_spilled_entries = self.total_spilled_entries.saturating_sub(1);
                self.total_spilled_disk_bytes = self
                    .total_spilled_disk_bytes
                    .saturating_sub(removed.disk_bytes);
            }
        }
    }

    fn insert(&mut self, key: Filtered2004CacheKey, value: Cached2004Segment) {
        let (mem_bytes, disk_bytes, is_spilled) = match &value {
            Cached2004Segment::Empty | Cached2004Segment::AllVisible => (0, 0, false),
            Cached2004Segment::Masked(mask) => (mask.estimated_heap_bytes(), 0, false),
            Cached2004Segment::Rewritten { reader, mem_bytes } => {
                (mem_bytes.saturating_add(reader.estimated_heap_bytes()), 0, false)
            }
            Cached2004Segment::Spilled { reader, disk_bytes } => {
                (reader.estimated_heap_bytes(), *disk_bytes, true)
            }
        };
        let max_total_bytes = filtered_2004_max_total_bytes();
        if mem_bytes > FILTERED_2004_MAX_ENTRY_BYTES || mem_bytes > max_total_bytes {
            return;
        }
        if is_spilled && disk_bytes > FILTERED_2004_MAX_SPILLED_DISK_BYTES {
            return;
        }
        self.evict_entry(&key);
        while self.entries.len() >= FILTERED_2004_MAX_ENTRIES
            || self.total_bytes.saturating_add(mem_bytes) > max_total_bytes
        {
            let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_seq)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            self.evict_entry(&oldest_key);
        }
        if is_spilled {
            while self.total_spilled_entries >= FILTERED_2004_MAX_SPILLED_ENTRIES
                || self.total_spilled_disk_bytes.saturating_add(disk_bytes)
                    > FILTERED_2004_MAX_SPILLED_DISK_BYTES
            {
                let Some(oldest_spilled_key) = self
                    .entries
                    .iter()
                    .filter(|(_, v)| v.is_spilled)
                    .min_by_key(|(_, v)| v.last_seq)
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                self.evict_entry(&oldest_spilled_key);
            }
        }
        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.total_bytes = self.total_bytes.saturating_add(mem_bytes);
        if is_spilled {
            self.total_spilled_entries = self.total_spilled_entries.saturating_add(1);
            self.total_spilled_disk_bytes =
                self.total_spilled_disk_bytes.saturating_add(disk_bytes);
        }
        self.entries.insert(
            key,
            Filtered2004CacheEntry {
                value,
                mem_bytes,
                disk_bytes,
                is_spilled,
                last_seq: seq,
            },
        );
    }
}

#[derive(Clone)]
enum Filtered2004InflightOutcome {
    Done(Cached2004Segment),
    /// Segment exceeded cacheable bounds (e.g. cold 2004 Parquet >250k rows or >16 MiB);
    /// callers should fall back to an uncached spill / time-windowed read without poisoning cache.
    Uncacheable,
    /// Transient I/O / parse / rewrite / spill error: never cached in LRU; propagated to leader
    /// AND singleflight waiters so every caller records the failure / fails closed.
    TransientError,
    Retry,
}

type Filtered2004InflightSlot = Arc<(Mutex<Option<Filtered2004InflightOutcome>>, Condvar)>;

fn filtered_2004_seg_cache() -> &'static Mutex<Filtered2004Cache> {
    static CACHE: OnceLock<Mutex<Filtered2004Cache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Filtered2004Cache::default()))
}

#[cfg(test)]
pub(crate) fn filtered_2004_cache_inspect_entry(segment_id: &str) -> (usize, usize) {
    let guard = filtered_2004_seg_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut matching_entries = 0usize;
    let mut pinned_readers = 0usize;
    for (k, v) in &guard.entries {
        if k.segment_id == segment_id {
            matching_entries += 1;
            if matches!(
                v.value,
                Cached2004Segment::Rewritten { .. } | Cached2004Segment::Spilled { .. }
            ) {
                pinned_readers += 1;
            }
        }
    }
    (matching_entries, pinned_readers)
}

/// Non-blocking, zero-I/O cache peek into `Filtered2004Cache` (used by `EXPLAIN` to reuse
/// cached `Empty` / `AllVisible` / `Rewritten` / `Spilled` verdicts without opening or rewriting).
pub(crate) fn peek_cached_2004_segment(
    segment_id: &str,
    file_len: u64,
    sha256: [u8; 32],
    rbac: &RbacScope,
    scope: &ScopeSet,
    deny_signals: bool,
) -> Option<Cached2004Segment> {
    let cache_key =
        build_filtered_2004_cache_key_parts(segment_id, file_len, sha256, rbac, scope, deny_signals);
    filtered_2004_seg_cache()
        .lock()
        .ok()
        .and_then(|mut guard| guard.get(&cache_key))
}

fn filtered_2004_inflight() -> &'static Mutex<HashMap<Filtered2004CacheKey, Filtered2004InflightSlot>> {
    static INFLIGHT: OnceLock<Mutex<HashMap<Filtered2004CacheKey, Filtered2004InflightSlot>>> =
        OnceLock::new();
    INFLIGHT.get_or_init(|| Mutex::new(HashMap::new()))
}

fn build_filtered_2004_cache_key_parts(
    segment_id: &str,
    file_len: u64,
    sha256: [u8; 32],
    rbac: &RbacScope,
    scope: &ScopeSet,
    deny_signals: bool,
) -> Filtered2004CacheKey {
    let mut rbac_allowed_ids = rbac.allowed_source_type_ids.clone();
    if let Some(ref mut ids) = rbac_allowed_ids {
        ids.sort_unstable();
        ids.dedup();
    }
    let mut rbac_denied_ids = rbac.denied_source_type_ids.clone();
    rbac_denied_ids.sort_unstable();
    rbac_denied_ids.dedup();
    Filtered2004CacheKey {
        segment_id: segment_id.to_string(),
        file_len,
        sha256,
        deny_signals,
        denied_sources: scope.deny_set().iter().cloned().collect(),
        rbac_tenant_id: rbac.tenant_id.clone(),
        rbac_allowed_ids,
        rbac_denied_ids,
    }
}

/// Result of a singleflight leader build inside [`get_or_build_cached_2004_segment`].
pub(crate) enum Build2004Outcome {
    /// Successfully evaluated the segment (`Empty`, `AllVisible`, or `Rewritten`).
    Built(Cached2004Segment),
    /// Segment could not be cached whole (e.g. truncated full-segment scan or >16 MiB rebuilt size);
    /// wake waiters without poisoning the LRU cache so callers run a spilled / windowed fallback.
    Uncacheable,
    /// Transient I/O / parse error: fail closed for this caller without poisoning the LRU cache.
    TransientError,
    /// Caller cancelled mid-build: wake waiters with `Retry` so non-cancelled callers proceed cleanly.
    Cancelled,
}

/// Outcome returned by [`get_or_build_cached_2004_segment`].
pub(crate) enum Cached2004Result {
    /// Resolved from LRU cache or singleflight build.
    Hit(Cached2004Segment),
    /// Full-segment build exceeded cacheable bounds; caller should run a spilled / windowed fallback.
    Uncacheable,
    /// Transient I/O / parse / rewrite / spill error (not cached in LRU); callers must account for
    /// the degraded segment or fail closed instead of treating it as an empty segment.
    TransientError,
}

/// Shared singleflight + bounded LRU cache (`FILTERED_2004_MAX_TOTAL_BYTES` = 64 MiB,
/// `FILTERED_2004_MAX_ENTRIES` = 512) for BOTH hot `.seg` and cold `.parquet` `class_uid == 2004`
/// scope-filtered readers (`CP-3` + `FP-5C`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn get_or_build_cached_2004_segment<F>(
    segment_id: &str,
    file_len: u64,
    sha256: [u8; 32],
    rbac: &RbacScope,
    scope: &ScopeSet,
    deny_signals: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    mut build_fn: F,
) -> Result<Cached2004Result, crate::error::SearchError>
where
    F: FnMut() -> Build2004Outcome,
{
    let cache_key =
        build_filtered_2004_cache_key_parts(segment_id, file_len, sha256, rbac, scope, deny_signals);
    loop {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(crate::error::SearchError::Cancelled);
        }
        if let Ok(mut guard) = filtered_2004_seg_cache().lock() {
            if let Some(cached) = guard.get(&cache_key) {
                return Ok(Cached2004Result::Hit(cached));
            }
        }

        // Keyed singleflight (`FP-5C`): coalesce concurrent cache misses for the same
        // `(segment_id, sha256, scope)` key so only 1 thread decodes & re-encodes.
        let (slot, is_leader) = {
            let mut inflight = filtered_2004_inflight()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = inflight.get(&cache_key) {
                (Arc::clone(existing), false)
            } else {
                let s: Filtered2004InflightSlot = Arc::new((Mutex::new(None), Condvar::new()));
                inflight.insert(cache_key.clone(), Arc::clone(&s));
                (s, true)
            }
        };

        if !is_leader {
            let (lock, cvar) = &*slot;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while guard.is_none() {
                if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
                    return Err(crate::error::SearchError::Cancelled);
                }
                let (g, _) = cvar
                    .wait_timeout(guard, StdDuration::from_millis(25))
                    .unwrap_or_else(|e| e.into_inner());
                guard = g;
            }
            match guard.as_ref() {
                Some(Filtered2004InflightOutcome::Done(val)) => {
                    return Ok(Cached2004Result::Hit(val.clone()));
                }
                Some(Filtered2004InflightOutcome::Uncacheable) => {
                    return Ok(Cached2004Result::Uncacheable);
                }
                Some(Filtered2004InflightOutcome::TransientError) => {
                    return Ok(Cached2004Result::TransientError);
                }
                Some(Filtered2004InflightOutcome::Retry) | None => {
                    continue;
                }
            }
        }

        struct Filtered2004LeaderGuard {
            key: Filtered2004CacheKey,
            slot: Filtered2004InflightSlot,
            finished: bool,
        }
        impl Drop for Filtered2004LeaderGuard {
            fn drop(&mut self) {
                if let Ok(mut map) = filtered_2004_inflight().lock() {
                    if map
                        .get(&self.key)
                        .is_some_and(|existing| Arc::ptr_eq(existing, &self.slot))
                    {
                        map.remove(&self.key);
                    }
                }
                if !self.finished {
                    let (lock, cvar) = &*self.slot;
                    if let Ok(mut guard) = lock.lock() {
                        *guard = Some(Filtered2004InflightOutcome::Retry);
                    }
                    cvar.notify_all();
                }
            }
        }
        let mut leader_guard = Filtered2004LeaderGuard {
            key: cache_key.clone(),
            slot: Arc::clone(&slot),
            finished: false,
        };

        // Re-check cache after claiming leadership.
        if let Ok(mut guard) = filtered_2004_seg_cache().lock() {
            if let Some(cached) = guard.get(&cache_key) {
                if let Ok(mut map) = filtered_2004_inflight().lock() {
                    if map
                        .get(&cache_key)
                        .is_some_and(|ex| Arc::ptr_eq(ex, &slot))
                    {
                        map.remove(&cache_key);
                    }
                }
                let (lock, cvar) = &*slot;
                if let Ok(mut g) = lock.lock() {
                    *g = Some(Filtered2004InflightOutcome::Done(cached.clone()));
                }
                leader_guard.finished = true;
                cvar.notify_all();
                return Ok(Cached2004Result::Hit(cached));
            }
        }

        let (inflight_outcome, ret_outcome) = match build_fn() {
            Build2004Outcome::Cancelled => {
                // Dropping `leader_guard` without `finished = true` wakes waiters with `Retry`.
                return Err(crate::error::SearchError::Cancelled);
            }
            Build2004Outcome::Uncacheable => (
                Filtered2004InflightOutcome::Uncacheable,
                Cached2004Result::Uncacheable,
            ),
            Build2004Outcome::TransientError => (
                // Fail-closed without poisoning the LRU cache AND propagate `TransientError` to
                // both leader and singleflight waiters so every caller accounts for the degraded
                // segment or fails closed instead of silently undercounting as an empty segment.
                Filtered2004InflightOutcome::TransientError,
                Cached2004Result::TransientError,
            ),
            Build2004Outcome::Built(val) => {
                if let Ok(mut guard) = filtered_2004_seg_cache().lock() {
                    guard.insert(cache_key.clone(), val.clone());
                }
                (
                    Filtered2004InflightOutcome::Done(val.clone()),
                    Cached2004Result::Hit(val),
                )
            }
        };

        if let Ok(mut map) = filtered_2004_inflight().lock() {
            if map
                .get(&cache_key)
                .is_some_and(|ex| Arc::ptr_eq(ex, &slot))
            {
                map.remove(&cache_key);
            }
        }
        {
            let (lock, cvar) = &*slot;
            if let Ok(mut g) = lock.lock() {
                *g = Some(inflight_outcome);
            }
            leader_guard.finished = true;
            cvar.notify_all();
        }
        return Ok(ret_outcome);
    }
}

#[inline]
fn segment_ranges_are_pure_signal_2004(seg: &SegmentReader) -> bool {
    let meta = seg.meta();
    let ranges = seg.source_type_ranges();
    let ranges_cover_all = !ranges.is_empty()
        && !ranges.iter().any(|r| r.source_type_id == 0)
        && ranges
            .iter()
            .map(|r| r.row_end.saturating_sub(r.row_start) as u64)
            .sum::<u64>()
            == meta.row_count;
    ranges_cover_all
        && ranges.iter().all(|r| {
            let lc = r.source_type.trim().to_ascii_lowercase();
            lc.is_empty() || is_detection_finding_source_name(&lc)
        })
}

const PROVENANCE_SCALAR_COLS: &[&str] = &[
    "finding_info.data_sources",
    "finding_info",
    "unmapped.origin_source_types",
    "unmapped.origin_source_types_csv",
    "unmapped",
    UNMAPPED_TAIL_COLUMN,
    "evidences",
    nano_spool::storage::dremel::COL_JSON_META,
];

#[inline]
fn is_provenance_scalar_col(name: &str) -> bool {
    PROVENANCE_SCALAR_COLS.contains(&name)
}

#[inline]
fn is_active_provenance_scalar_col(name: &str, unmapped_tail_all_null: bool) -> bool {
    if name == UNMAPPED_TAIL_COLUMN && unmapped_tail_all_null {
        return false;
    }
    is_provenance_scalar_col(name)
}

#[inline]
fn is_provenance_array_path(path: &str) -> bool {
    path == "finding_info.data_sources"
        || path.starts_with("finding_info.data_sources[")
        || path == "unmapped.origin_source_types"
        || path.starts_with("unmapped.origin_source_types[")
        || path == "evidences"
        || path.starts_with("evidences[")
}

/// Precomputed lowercased deny sets for row-level `class_uid == 2004` provenance filtering so
/// hot loops never rebuild `HashSet<String>` per row.
struct PrecomputedScopeDeny {
    denied_values: HashSet<String>,
    denied_bases: HashSet<String>,
}

impl PrecomputedScopeDeny {
    fn from_scope(scope: &ScopeSet) -> Self {
        let denied_values: HashSet<String> = deny_bind_values(scope.deny_set())
            .into_iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let denied_bases: HashSet<String> = denied_values
            .iter()
            .map(|s| s.strip_suffix("_ocsf").unwrap_or(s.as_str()).to_string())
            .collect();
        Self {
            denied_values,
            denied_bases,
        }
    }

    #[inline]
    fn single_origin_allowed(&self, origin: &str) -> bool {
        let lc = origin.trim().to_ascii_lowercase();
        if lc.is_empty() || lc == "unknown" || is_reserved_source_type(&lc) {
            return false;
        }
        let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
        !self.denied_values.contains(&lc) && !self.denied_bases.contains(base)
    }

    #[inline]
    fn origins_visible(&self, origins: &BTreeSet<String>) -> bool {
        !origins.is_empty() && origins.iter().all(|o| self.single_origin_allowed(o))
    }

    #[inline]
    fn outer_source_visible(&self, outer_source_type: &str) -> bool {
        let lc = outer_source_type.trim().to_ascii_lowercase();
        if lc.is_empty() || is_detection_finding_source_name(&lc) {
            return false;
        }
        self.single_origin_allowed(&lc)
    }
}

enum StripeVisibilityMask {
    AllVisible,
    AllHidden,
    Partial(Vec<bool>),
}

enum SegmentVisibilityPlan {
    Empty,
    AllVisible,
    Partial(Vec<StripeVisibilityMask>),
}

fn segment_visibility_plan_to_row_mask(
    seg: &SegmentReader,
    masks: &[StripeVisibilityMask],
) -> Arc<SegmentRowMask> {
    let mut stripes = Vec::with_capacity(masks.len());
    let mut visible_rows: u64 = 0;
    for (s_idx, m) in masks.iter().enumerate() {
        let row_count = seg
            .stripe_dir(s_idx as u32)
            .map_or(0usize, |d| d.row_count as usize);
        match m {
            StripeVisibilityMask::AllHidden => {
                stripes.push(StripeRowMask::AllHidden);
            }
            StripeVisibilityMask::AllVisible => {
                visible_rows = visible_rows.saturating_add(row_count as u64);
                stripes.push(StripeRowMask::AllVisible);
            }
            StripeVisibilityMask::Partial(bools) => {
                let sm = StripeRowMask::from_bools(bools);
                match &sm {
                    StripeRowMask::AllHidden => {}
                    StripeRowMask::AllVisible => {
                        visible_rows = visible_rows.saturating_add(bools.len() as u64);
                    }
                    StripeRowMask::Bitset { visible_count, .. } => {
                        visible_rows = visible_rows.saturating_add(*visible_count as u64);
                    }
                }
                stripes.push(sm);
            }
        }
    }
    let mut mask = SegmentRowMask {
        stripes,
        visible_rows,
        visible_columns: None,
    };
    if mask.visible_rows > 0 {
        mask.visible_columns = Some(Arc::new(seg.compute_visible_columns_for_row_mask(&mask)));
    }
    Arc::new(mask)
}

fn row_mask_to_visibility_masks(
    seg: &SegmentReader,
    mask: &SegmentRowMask,
) -> Vec<StripeVisibilityMask> {
    let stripe_count = seg.stripe_count() as usize;
    let mut out = Vec::with_capacity(stripe_count);
    for s_idx in 0..stripe_count {
        let row_count = seg
            .stripe_dir(s_idx as u32)
            .map_or(0usize, |d| d.row_count as usize);
        match mask.stripe(s_idx as u32) {
            StripeRowMask::AllHidden => out.push(StripeVisibilityMask::AllHidden),
            StripeRowMask::AllVisible => out.push(StripeVisibilityMask::AllVisible),
            sm @ StripeRowMask::Bitset { .. } => {
                let mut bools = Vec::with_capacity(row_count);
                for r in 0..row_count {
                    bools.push(sm.is_visible(r as u32));
                }
                out.push(StripeVisibilityMask::Partial(bools));
            }
        }
    }
    out
}

pub(crate) struct TempPathGuard(Option<std::path::PathBuf>);

impl TempPathGuard {
    pub(crate) fn new(path: std::path::PathBuf) -> Self {
        Self(Some(path))
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        self.0.as_deref().expect("TempPathGuard path still owned")
    }

    pub(crate) fn disarm(&mut self) -> std::path::PathBuf {
        self.0.take().expect("TempPathGuard already disarmed")
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

enum Streamed2004Rewrite {
    /// Output fits within `FILTERED_2004_MAX_ENTRY_BYTES` (`16 MiB`) and can be cached in LRU.
    InMemory(Vec<u8>),
    /// Output exceeded `FILTERED_2004_MAX_ENTRY_BYTES`; kept as a private (`0600`) RAII temp file.
    SpilledFile { guard: TempPathGuard, disk_bytes: u64 },
}

fn collect_origin_str_value(s: &str, out: &mut BTreeSet<String>) {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.starts_with('[') {
        if let Ok(serde_json::Value::Array(arr)) =
            serde_json::from_str::<serde_json::Value>(trimmed)
        {
            collect_origin_strings(&serde_json::Value::Array(arr), out);
            return;
        }
    }
    for part in trimmed.split(',') {
        let lc = part.trim().to_ascii_lowercase();
        if !lc.is_empty() {
            out.insert(lc);
        }
    }
}

fn collect_array_origin_strings_for_row(
    arr: &ArrayStructStripe,
    row_idx: usize,
    out: &mut BTreeSet<String>,
) {
    let range = arr.row_leaf_range(row_idx);
    if range.is_empty() {
        return;
    }
    if arr.columns.len() == 1 {
        if let Some(val_col) = arr.columns.get("$value") {
            for idx in range {
                if let Some(s) = val_col.as_str(idx) {
                    let lc = s.trim().to_ascii_lowercase();
                    if !lc.is_empty() {
                        out.insert(lc);
                    }
                }
            }
            return;
        }
    }
    let val = arr.reconstruct_row(row_idx);
    collect_origin_strings(&val, out);
}

fn collect_evidences_origins_for_row(
    arr: &ArrayStructStripe,
    row_idx: usize,
    out: &mut BTreeSet<String>,
) {
    let range = arr.row_leaf_range(row_idx);
    if range.is_empty() {
        return;
    }
    if let Some(st_col) = arr.columns.get("data.source_type") {
        for idx in range.clone() {
            if let Some(s) = st_col.as_str(idx) {
                let lc = s.trim().to_ascii_lowercase();
                if !lc.is_empty() && !is_detection_finding_source_name(&lc) {
                    out.insert(lc);
                }
            }
        }
    }
    if let Some(data_col) = arr.columns.get("data") {
        for idx in range.clone() {
            if let Some(raw) = data_col.as_str(idx) {
                if raw.contains("source_type") {
                    if let Ok(serde_json::Value::Object(map)) =
                        serde_json::from_str::<serde_json::Value>(raw.trim())
                    {
                        if let Some(st) = map.get("source_type").and_then(serde_json::Value::as_str)
                        {
                            let lc = st.trim().to_ascii_lowercase();
                            if !lc.is_empty() && !is_detection_finding_source_name(&lc) {
                                out.insert(lc);
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(meta_col) = arr.columns.get(nano_spool::storage::dremel::COL_JSON_META) {
        for idx in range {
            if let Some(raw) = meta_col.as_str(idx) {
                if raw.contains("source_type") {
                    let trimmed = raw.trim();
                    let json_str = trimmed.strip_prefix("__json__").unwrap_or(trimmed);
                    if let Ok(val) = serde_json::from_str::<serde_json::Value>(json_str) {
                        if let Some(st) = val
                            .get("data.source_type")
                            .and_then(serde_json::Value::as_str)
                        {
                            let lc = st.trim().to_ascii_lowercase();
                            if !lc.is_empty() && !is_detection_finding_source_name(&lc) {
                                out.insert(lc);
                            }
                        }
                        collect_evidence_source_types(&serde_json::Value::Array(vec![val]), out);
                    }
                }
            }
        }
    }
}

/// Zero-open `class_uid == 2004` visibility classification helper for `EXPLAIN` (never opens or
/// rewrites `.seg` files). Returns `Some(true)` if 100% visible, `Some(false)` if 100% hidden
/// (e.g. pure-signal segment under `signals_denied`), or `None` if stripe inspection is needed.
pub(crate) fn classify_live_2004_for_explain(
    live: &nano_spool::storage::LiveSegment,
    rbac: &RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
) -> Option<bool> {
    let deny_signals = enforce_signals_denied && scope.signals_denied();
    let restricted = scope.is_restricted();
    if !deny_signals && !restricted {
        return Some(true);
    }
    let deny = PrecomputedScopeDeny::from_scope(scope);
    classify_live_2004_without_opening(live, rbac, &deny, deny_signals, restricted)
}

/// Zero-file-open classification on a lazy `class_uid == 2004` [`LiveSegment`] when its resident
/// interned schema has no provenance columns/arrays and its header source-type inventory is
/// complete. Returns `Some(true)` for AllVisible, `Some(false)` for Empty, or `None` when the
/// segment must be opened for stripe-level inspection.
fn classify_live_2004_without_opening(
    live: &nano_spool::storage::LiveSegment,
    rbac: &RbacScope,
    deny: &PrecomputedScopeDeny,
    deny_signals: bool,
    restricted: bool,
) -> Option<bool> {
    let meta = live.meta();
    if meta.row_count == 0 {
        return Some(false);
    }
    if deny_signals && segment_meta_is_pure_signal_2004(meta) {
        return Some(false);
    }
    let schema = live.cached_schema()?;
    if schema.stripe_columns.is_empty()
        && schema.scalar_columns.is_empty()
        && schema.array_paths.is_empty()
    {
        return None;
    }
    if restricted
        && (schema
            .stripe_columns
            .iter()
            .any(|(c, _)| is_active_provenance_scalar_col(c, schema.unmapped_tail_all_null))
            || schema
                .scalar_columns
                .iter()
                .any(|c| is_active_provenance_scalar_col(c, schema.unmapped_tail_all_null))
            || schema
                .array_paths
                .iter()
                .any(|a| is_provenance_array_path(a)))
    {
        return None;
    }
    if meta.source_type_ids.is_empty()
        || meta.source_type_ids.contains(&0)
        || !meta
            .source_type_ids
            .iter()
            .all(|id| meta.source_type_names.contains_key(id))
    {
        return None;
    }
    let mut all_visible = true;
    let mut all_hidden = true;
    for id in &meta.source_type_ids {
        let name = meta
            .source_type_names
            .get(id)
            .map(String::as_str)
            .unwrap_or("");
        let lc = name.trim().to_ascii_lowercase();
        let vis = rbac.allows(*id)
            && !(deny_signals && (lc.is_empty() || is_detection_finding_source_name(&lc)))
            && (!restricted || deny.outer_source_visible(&lc));
        if vis {
            all_hidden = false;
        } else {
            all_visible = false;
        }
        if !all_visible && !all_hidden {
            return None;
        }
    }
    if all_hidden {
        Some(false)
    } else if all_visible {
        Some(true)
    } else {
        None
    }
}

/// Columnar, stripe-by-stripe `class_uid == 2004` visibility classifier.
///
/// Decodes **only** the tiny provenance columns actually present in each stripe (never full
/// `OcsfRecord` payloads / `raw_data` / `message` / `evidences[].data.raw_event`), keeping peak
/// RAM strictly bounded (~1–5 MiB even on 550 MiB L2 segments) and short-circuiting `AllVisible`
/// and `Empty` segments with zero `OcsfRecord` materialization and zero rewrites.
fn classify_2004_segment_visibility(
    seg: &SegmentReader,
    rbac: &RbacScope,
    deny: &PrecomputedScopeDeny,
    deny_signals: bool,
    restricted: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Result<Option<SegmentVisibilityPlan>, ()> {
    let meta = seg.meta();
    if meta.row_count == 0 {
        return Ok(Some(SegmentVisibilityPlan::Empty));
    }

    let stripe_count = seg.stripe_count();
    let has_any_provenance_col = restricted
        && (0..stripe_count).any(|s_idx| {
            seg.stripe_dir(s_idx).is_some_and(|s_dir| {
                let tail_all_null = s_dir
                    .columns
                    .get(UNMAPPED_TAIL_COLUMN)
                    .is_none_or(|c| c.null_count == Some(s_dir.row_count));
                s_dir
                    .columns
                    .keys()
                    .any(|c| is_active_provenance_scalar_col(c, tail_all_null))
                    || s_dir.arrays.keys().any(|a| is_provenance_array_path(a))
            })
        });

    // 0-I/O range fast path when row visibility depends purely on `(source_type_id, source_type)`.
    if !has_any_provenance_col {
        let ranges = seg.source_type_ranges();
        let ranges_cover_all = !ranges.is_empty()
            && !ranges.iter().any(|r| r.source_type_id == 0)
            && ranges
                .iter()
                .map(|r| r.row_end.saturating_sub(r.row_start) as u64)
                .sum::<u64>()
                == meta.row_count;
        if ranges_cover_all {
            let mut all_visible = true;
            let mut all_hidden = true;
            for r in ranges {
                let lc = r.source_type.trim().to_ascii_lowercase();
                let vis = rbac.allows(r.source_type_id)
                    && !(deny_signals && (lc.is_empty() || is_detection_finding_source_name(&lc)))
                    && (!restricted || deny.outer_source_visible(&lc));
                if vis {
                    all_hidden = false;
                } else {
                    all_visible = false;
                }
            }
            if all_hidden {
                return Ok(Some(SegmentVisibilityPlan::Empty));
            }
            if all_visible {
                return Ok(Some(SegmentVisibilityPlan::AllVisible));
            }
        }
    }

    let mut masks = Vec::with_capacity(stripe_count as usize);
    let mut total_visible: usize = 0;
    let mut total_rows: usize = 0;
    let mut origins = BTreeSet::<String>::new();

    for s_idx in 0..stripe_count {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Ok(None);
        }
        let Some(s_dir) = seg.stripe_dir(s_idx) else {
            masks.push(StripeVisibilityMask::AllHidden);
            continue;
        };
        let row_count = s_dir.row_count as usize;
        if row_count == 0 {
            masks.push(StripeVisibilityMask::AllHidden);
            continue;
        }
        total_rows += row_count;

        let mut req_cols: Vec<&str> = Vec::with_capacity(10);
        if s_dir.columns.contains_key(COL_SOURCE_TYPE_ID) {
            req_cols.push(COL_SOURCE_TYPE_ID);
        }
        if s_dir.columns.contains_key(COL_SOURCE_TYPE) {
            req_cols.push(COL_SOURCE_TYPE);
        }
        if restricted {
            let tail_all_null = s_dir
                .columns
                .get(UNMAPPED_TAIL_COLUMN)
                .is_none_or(|c| c.null_count == Some(s_dir.row_count));
            for &col in PROVENANCE_SCALAR_COLS {
                if col == UNMAPPED_TAIL_COLUMN && tail_all_null {
                    continue;
                }
                if s_dir.columns.contains_key(col) {
                    req_cols.push(col);
                }
            }
        }

        let batch = seg.read_stripe_columns(s_idx, &req_cols).map_err(|_| ())?;

        let mut origin_arrays: Vec<ArrayStructStripe> = Vec::new();
        let mut evidences_arr: Option<ArrayStructStripe> = None;
        if restricted {
            for (arr_path, arr_dir) in &s_dir.arrays {
                if arr_path == "finding_info.data_sources"
                    || arr_path.starts_with("finding_info.data_sources[")
                    || arr_path == "unmapped.origin_source_types"
                    || arr_path.starts_with("unmapped.origin_source_types[")
                {
                    let arr = seg
                        .read_array_struct_stripe(s_idx, arr_path)
                        .map_err(|_| ())?;
                    origin_arrays.push(arr);
                } else if arr_path == "evidences" {
                    let mut ev_cols: Vec<&str> = Vec::with_capacity(3);
                    if arr_dir.columns.contains_key("data.source_type") {
                        ev_cols.push("data.source_type");
                    }
                    if arr_dir.columns.contains_key("data") {
                        ev_cols.push("data");
                    }
                    if arr_dir
                        .columns
                        .contains_key(nano_spool::storage::dremel::COL_JSON_META)
                    {
                        ev_cols.push(nano_spool::storage::dremel::COL_JSON_META);
                    }
                    if !ev_cols.is_empty() {
                        let arr = seg
                            .read_array_struct_columns(s_idx, "evidences", &ev_cols)
                            .map_err(|_| ())?;
                        evidences_arr = Some(arr);
                    }
                }
            }
        }

        let fi_ds_col = batch.column("finding_info.data_sources");
        let fi_col = batch.column("finding_info");
        let unm_ost_col = batch.column("unmapped.origin_source_types");
        let unm_ost_csv_col = batch.column("unmapped.origin_source_types_csv");
        let unm_col = batch.column("unmapped");
        let tail_col = batch.column(UNMAPPED_TAIL_COLUMN);
        let ev_scalar_col = batch.column("evidences");
        let json_meta_col = batch.column(nano_spool::storage::dremel::COL_JSON_META);

        let mut stripe_mask = Vec::with_capacity(row_count);
        let mut stripe_visible: usize = 0;

        for r in 0..row_count {
            if r & 1023 == 0
                && cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled)
            {
                return Ok(None);
            }
            let st_id = batch.get_u64(COL_SOURCE_TYPE_ID, r).unwrap_or(0) as u16;
            if !rbac.allows(st_id) {
                stripe_mask.push(false);
                continue;
            }
            let outer_st = batch.get_str(COL_SOURCE_TYPE, r);
            if deny_signals {
                let st_lc = outer_st.trim().to_ascii_lowercase();
                if st_lc.is_empty() || is_detection_finding_source_name(&st_lc) {
                    stripe_mask.push(false);
                    continue;
                }
            }

            let vis = if !restricted {
                true
            } else {
                origins.clear();
                if let Some(col) = fi_ds_col {
                    if let Some(s) = col.as_str(r) {
                        collect_origin_str_value(s, &mut origins);
                    }
                }
                if let Some(col) = fi_col {
                    if let Some(val) = col.to_json_value(r) {
                        collect_object_origin_fields(&val, &["data_sources"], &mut origins);
                    }
                }
                if let Some(col) = unm_ost_col {
                    if let Some(s) = col.as_str(r) {
                        collect_origin_str_value(s, &mut origins);
                    }
                }
                if let Some(col) = unm_ost_csv_col {
                    if let Some(s) = col.as_str(r) {
                        collect_origin_str_value(s, &mut origins);
                    }
                }
                if let Some(col) = unm_col {
                    if let Some(val) = col.to_json_value(r) {
                        collect_object_origin_fields(
                            &val,
                            &["origin_source_types", "origin_source_types_csv"],
                            &mut origins,
                        );
                    }
                }
                if let Some(col) = tail_col {
                    if let Some(tail_str) = col.as_str(r) {
                        if !tail_str.is_empty()
                            && (tail_str.contains("origin_source_types")
                                || tail_str.contains(UNMAPPED_TAIL_SPILLED_ROOT_KEY))
                        {
                            if let Ok(serde_json::Value::Object(tail)) =
                                serde_json::from_str::<serde_json::Value>(tail_str)
                            {
                                if let Some(v) = tail.get("origin_source_types") {
                                    collect_origin_strings(v, &mut origins);
                                }
                                if let Some(v) = tail.get("origin_source_types_csv") {
                                    collect_origin_strings(v, &mut origins);
                                }
                                if let Some(spilled) = tail.get(UNMAPPED_TAIL_SPILLED_ROOT_KEY) {
                                    for o in extract_payload_origin_source_types(spilled) {
                                        origins.insert(o);
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(col) = ev_scalar_col {
                    if let Some(val) = col.to_json_value(r) {
                        collect_evidence_source_types(&val, &mut origins);
                    }
                }
                if let Some(col) = json_meta_col {
                    if let Some(meta_str) = col.as_str(r) {
                        if !meta_str.is_empty()
                            && (meta_str.contains("finding_info")
                                || meta_str.contains("unmapped")
                                || meta_str.contains("evidences"))
                        {
                            if let Ok(meta_val) = serde_json::from_str::<serde_json::Value>(meta_str)
                            {
                                for o in extract_payload_origin_source_types(&meta_val) {
                                    origins.insert(o);
                                }
                            }
                        }
                    }
                }
                for arr in &origin_arrays {
                    collect_array_origin_strings_for_row(arr, r, &mut origins);
                }
                if let Some(ref ev_arr) = evidences_arr {
                    collect_evidences_origins_for_row(ev_arr, r, &mut origins);
                }

                if !origins.is_empty() {
                    deny.origins_visible(&origins)
                } else {
                    deny.outer_source_visible(outer_st)
                }
            };

            if vis {
                stripe_visible += 1;
            }
            stripe_mask.push(vis);
        }

        total_visible += stripe_visible;
        if stripe_visible == 0 {
            masks.push(StripeVisibilityMask::AllHidden);
        } else if stripe_visible == row_count {
            masks.push(StripeVisibilityMask::AllVisible);
        } else {
            masks.push(StripeVisibilityMask::Partial(stripe_mask));
        }
    }

    if total_visible == 0 {
        Ok(Some(SegmentVisibilityPlan::Empty))
    } else if total_visible == total_rows {
        Ok(Some(SegmentVisibilityPlan::AllVisible))
    } else {
        Ok(Some(SegmentVisibilityPlan::Partial(masks)))
    }
}

/// Rewrite a partially visible `class_uid == 2004` segment **one stripe at a time** into a private
/// (`0600`) temporary file via [`StreamingSegmentWriter`], skipping `AllHidden` stripes completely
/// and keeping peak RAM bounded to a single stripe regardless of total segment size.
///
/// Globally bounded by [`acquire_rewrite_2004_permit_with_cancel`] (`1` concurrent rewrite on
/// `<= 5 GiB`, `2` on `<= 10 GiB`, `4` above).
fn rewrite_2004_segment_streaming(
    seg: &SegmentReader,
    masks: &[StripeVisibilityMask],
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Result<Option<Streamed2004Rewrite>, ()> {
    let Some(_rewrite_permit) = acquire_rewrite_2004_permit_with_cancel(cancel) else {
        return Ok(None);
    };
    let temp_path =
        nano_spool::storage::LiveSegment::allocate_private_temp_segment_path().map_err(|_| ())?;
    let temp_guard = TempPathGuard::new(temp_path);

    let meta = seg.meta();
    let cfg = WriterConfig {
        segment_id: format!("{}_scoped", meta.segment_id),
        tenant_id: meta.tenant_id.clone(),
        parser_revisions: seg.footer().parser_revisions.clone(),
        enrichment_provenance: seg.footer().meta.enrichment_provenance.clone(),
        ..Default::default()
    };
    let shredded = union_shredded_unmapped_paths([seg.shredded_unmapped_paths()]);
    let mut writer =
        StreamingSegmentWriter::create(temp_guard.path(), cfg, shredded, false).map_err(|_| ())?;

    for (s_idx, mask) in masks.iter().enumerate() {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Ok(None);
        }
        if matches!(mask, StripeVisibilityMask::AllHidden) {
            continue;
        }
        let recs = read_stripe_records(seg, s_idx as u32).map_err(|_| ())?;
        match mask {
            StripeVisibilityMask::AllVisible => {
                for (i, rec) in recs.into_iter().enumerate() {
                    if i & 1023 == 0
                        && cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled)
                    {
                        return Ok(None);
                    }
                    writer.push(rec).map_err(|_| ())?;
                }
            }
            StripeVisibilityMask::Partial(bits) => {
                for (i, (rec, keep)) in recs.into_iter().zip(bits.iter().copied()).enumerate() {
                    if i & 1023 == 0
                        && cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled)
                    {
                        return Ok(None);
                    }
                    if keep {
                        writer.push(rec).map_err(|_| ())?;
                    }
                }
            }
            StripeVisibilityMask::AllHidden => unreachable!(),
        }
    }

    writer.finish().map_err(|_| ())?;
    let out_len = std::fs::metadata(temp_guard.path())
        .map(|m| m.len())
        .map_err(|_| ())?;
    if out_len <= FILTERED_2004_MAX_ENTRY_BYTES as u64 {
        let bytes = std::fs::read(temp_guard.path()).map_err(|_| ())?;
        drop(temp_guard);
        Ok(Some(Streamed2004Rewrite::InMemory(bytes)))
    } else {
        Ok(Some(Streamed2004Rewrite::SpilledFile {
            guard: temp_guard,
            disk_bytes: out_len,
        }))
    }
}

/// Open a [`SegmentReader`] over a streamed temp `.seg` file and immediately unlink its path on
/// Unix (the open file descriptor inside `LocalFileReader` keeps the inode alive until dropped).
pub(crate) fn open_reader_from_spilled_temp(guard: TempPathGuard) -> Result<Arc<SegmentReader>, ()> {
    #[cfg(unix)]
    {
        let reader = SegmentReader::open_local(guard.path()).map_err(|_| ())?;
        // Unlink immediately: `LocalFileReader` holds the open `File` handle via `pread`.
        drop(guard);
        Ok(Arc::new(reader))
    }
    #[cfg(not(unix))]
    {
        let bytes = std::fs::read(guard.path()).map_err(|_| ())?;
        drop(guard);
        SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes)))
            .map(Arc::new)
            .map_err(|_| ())
    }
}

/// Spill an in-memory rewritten [`SegmentReader`] to an unlinked private (`0600`) temp file so
/// eager callers stay within `MAX_QUERY_RESIDENT_2004_BYTES` (`32 MiB`) across many 2004 segments.
fn spill_reader_to_unlinked_temp(reader: &SegmentReader) -> Result<Arc<SegmentReader>, ()> {
    let raw_len = usize::try_from(reader.file_len()).map_err(|_| ())?;
    let raw = reader.read_raw_range(0, raw_len).map_err(|_| ())?;
    let temp_path =
        nano_spool::storage::LiveSegment::allocate_private_temp_segment_path().map_err(|_| ())?;
    let guard = TempPathGuard::new(temp_path);
    std::fs::write(guard.path(), &raw).map_err(|_| ())?;
    drop(raw);
    open_reader_from_spilled_temp(guard)
}

/// Count visible rows in a `class_uid == 2004` segment using the columnar provenance classifier
/// (**0 `OcsfRecord` allocations, 0 rewrites, bounded ~1–5 MiB/stripe RAM**). Returns `Ok(None)`
/// if cancelled.
pub(crate) fn count_visible_2004_rows_reader(
    seg: &SegmentReader,
    rbac: &RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Result<Option<u64>, ()> {
    let deny_signals = enforce_signals_denied && scope.signals_denied();
    let restricted = scope.is_restricted();
    if !deny_signals && !restricted {
        let m = seg.meta();
        if m.source_type_counts.is_empty() {
            return Ok(Some(m.row_count));
        }
        let sum: u64 = m
            .source_type_counts
            .iter()
            .filter(|(id, _)| rbac.allows(**id))
            .map(|(_, c)| *c)
            .sum();
        return Ok(Some(sum));
    }
    if deny_signals && segment_ranges_are_pure_signal_2004(seg) {
        return Ok(Some(0));
    }
    let deny = PrecomputedScopeDeny::from_scope(scope);
    let Some(plan) =
        classify_2004_segment_visibility(seg, rbac, &deny, deny_signals, restricted, cancel)?
    else {
        return Ok(None);
    };
    let count = match plan {
        SegmentVisibilityPlan::Empty => 0,
        SegmentVisibilityPlan::AllVisible => seg.meta().row_count,
        SegmentVisibilityPlan::Partial(masks) => masks
            .iter()
            .enumerate()
            .map(|(s_idx, mask)| match mask {
                StripeVisibilityMask::AllHidden => 0u64,
                StripeVisibilityMask::AllVisible => {
                    seg.stripe_dir(s_idx as u32).map_or(0, |d| d.row_count as u64)
                }
                StripeVisibilityMask::Partial(bits) => {
                    bits.iter().filter(|&&b| b).count() as u64
                }
            })
            .sum(),
    };
    Ok(Some(count))
}

/// Zero-open (when possible) + columnar visible row counter for a lazy `class_uid == 2004`
/// [`LiveSegment`] (**0 rewrites, 0 `OcsfRecord` materialization**).
pub(crate) fn count_visible_2004_rows_live(
    live: &nano_spool::storage::LiveSegment,
    rbac: &RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
    scan_resistant: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Result<Option<u64>, ()> {
    let deny_signals = enforce_signals_denied && scope.signals_denied();
    let restricted = scope.is_restricted();
    let deny = PrecomputedScopeDeny::from_scope(scope);
    if let Some(keep_all) =
        classify_live_2004_without_opening(live, rbac, &deny, deny_signals, restricted)
    {
        return Ok(Some(if keep_all { live.meta().row_count } else { 0 }));
    }
    let seg = if scan_resistant {
        live.open_uncached()
    } else {
        live.open()
    }
    .map_err(|_| ())?;
    count_visible_2004_rows_reader(&seg, rbac, scope, enforce_signals_denied, cancel)
}

/// Enforce `detections:view` (`!scope.signals_denied()`) and row-level `finding_origin_visible`
/// provenance filtering on any `class_uid == 2004` segments before query execution (P0-9).
///
/// Scopes `signals_denied` to internal NanoSIEM detection signals (`source_type` matching
/// [`is_detection_finding_source_name`] or unattributed empty source on `class_uid == 2004`) so
/// third-party OCSF `2004` logs (e.g. AWS GuardDuty, CrowdStrike, Defender) remain visible
/// subject to normal RBAC.
///
/// Results for immutable segments are memoized in a bounded LRU cache keyed by exact segment
/// content identity `(segment_id, file_len, sha256)` + full caller scope `(deny_signals,
/// denied_sources, rbac)`. Fully visible segments store [`Cached2004Segment::AllVisible`]
/// (0 bytes, 0 pinned readers/FDs). Transient read errors are never cached.
pub(crate) fn filter_2004_segments_for_scope(
    segments: &[Arc<SegmentReader>],
    rbac: &RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
) -> Vec<Arc<SegmentReader>> {
    filter_2004_segments_for_scope_with_cancel(segments, rbac, scope, enforce_signals_denied, None)
        .unwrap_or_default()
}

/// Cancellable, singleflight-deduplicated variant of [`filter_2004_segments_for_scope`]
/// (`FP-5C` + `FP-11`): concurrent restricted queries hitting the same uncached `class_uid=2004`
/// segment coalesce onto a single rebuild instead of repeating decompression & re-encoding, and
/// abandoned queries stop cleanly between segments / every 1,024 rows.
pub(crate) fn filter_2004_segments_for_scope_with_cancel(
    segments: &[Arc<SegmentReader>],
    rbac: &RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Result<Vec<Arc<SegmentReader>>, crate::error::SearchError> {
    filter_2004_segments_for_scope_inner(segments, rbac, scope, enforce_signals_denied, cancel, false)
}

fn filter_2004_segments_for_scope_inner(
    segments: &[Arc<SegmentReader>],
    rbac: &RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    fail_closed_on_error: bool,
) -> Result<Vec<Arc<SegmentReader>>, crate::error::SearchError> {
    if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
        return Err(crate::error::SearchError::Cancelled);
    }
    let deny_signals = enforce_signals_denied && scope.signals_denied();
    let restricted = scope.is_restricted();
    if !deny_signals && !restricted {
        return Ok(segments.to_vec());
    }
    if !segments.iter().any(|s| s.meta().class_uid == 2004) {
        return Ok(segments.to_vec());
    }

    let deny = PrecomputedScopeDeny::from_scope(scope);
    let mut out = Vec::with_capacity(segments.len());
    let mut cumulative_resident_bytes: usize = 0;
    for seg in segments {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(crate::error::SearchError::Cancelled);
        }
        let meta = seg.meta();
        if meta.class_uid != 2004 {
            out.push(Arc::clone(seg));
            continue;
        }
        if deny_signals
            && (segment_meta_is_pure_signal_2004(meta) || segment_ranges_are_pure_signal_2004(seg))
        {
            continue;
        }

        match get_or_build_cached_2004_segment(
            &meta.segment_id,
            seg.file_len(),
            seg.expected_sha256(),
            rbac,
            scope,
            deny_signals,
            cancel,
            || {
                let plan = match classify_2004_segment_visibility(
                    seg,
                    rbac,
                    &deny,
                    deny_signals,
                    restricted,
                    cancel,
                ) {
                    Ok(Some(p)) => p,
                    Ok(None) => return Build2004Outcome::Cancelled,
                    Err(()) => return Build2004Outcome::TransientError,
                };
                match plan {
                    SegmentVisibilityPlan::Empty => {
                        Build2004Outcome::Built(Cached2004Segment::Empty)
                    }
                    SegmentVisibilityPlan::AllVisible => {
                        Build2004Outcome::Built(Cached2004Segment::AllVisible)
                    }
                    SegmentVisibilityPlan::Partial(masks) => {
                        match rewrite_2004_segment_streaming(seg, &masks, cancel) {
                            Ok(None) => Build2004Outcome::Cancelled,
                            Err(()) => Build2004Outcome::TransientError,
                            Ok(Some(Streamed2004Rewrite::InMemory(bytes))) => {
                                let mem_bytes = bytes.len();
                                match SegmentReader::open_header(Arc::new(MemoryByteReader::new(
                                    bytes,
                                ))) {
                                    Ok(reader) => {
                                        Build2004Outcome::Built(Cached2004Segment::Rewritten {
                                            reader: Arc::new(reader),
                                            mem_bytes,
                                        })
                                    }
                                    Err(_) => Build2004Outcome::TransientError,
                                }
                            }
                            Ok(Some(Streamed2004Rewrite::SpilledFile { guard, disk_bytes })) => {
                                match open_reader_from_spilled_temp(guard) {
                                    Ok(reader) => {
                                        Build2004Outcome::Built(Cached2004Segment::Spilled {
                                            reader,
                                            disk_bytes,
                                        })
                                    }
                                    Err(()) => Build2004Outcome::TransientError,
                                }
                            }
                        }
                    }
                }
            },
        )? {
            Cached2004Result::Hit(Cached2004Segment::Empty) => {}
            Cached2004Result::Hit(Cached2004Segment::AllVisible) => {
                out.push(Arc::clone(seg));
            }
            Cached2004Result::Hit(Cached2004Segment::Rewritten { reader, mem_bytes }) => {
                let effective_bytes = mem_bytes.saturating_add(reader.estimated_heap_bytes());
                if cumulative_resident_bytes.saturating_add(effective_bytes)
                    <= MAX_QUERY_RESIDENT_2004_BYTES
                {
                    cumulative_resident_bytes =
                        cumulative_resident_bytes.saturating_add(effective_bytes);
                    out.push(reader);
                } else {
                    match spill_reader_to_unlinked_temp(&reader) {
                        Ok(spilled) => {
                            drop(reader);
                            out.push(spilled);
                        }
                        Err(()) if fail_closed_on_error => {
                            return Err(crate::error::SearchError::InternalError(format!(
                                "Segment storage unavailable: failed spilling scoped class_uid=2004 segment {} to temp file",
                                meta.segment_id
                            )));
                        }
                        Err(()) => {
                            tracing::warn!(
                                segment_id = %meta.segment_id,
                                "class_uid=2004 eager temp spill failed; segment skipped fail-closed"
                            );
                        }
                    }
                }
            }
            Cached2004Result::Hit(Cached2004Segment::Spilled { reader, .. }) => {
                // Already backed by an unlinked disk FD (`LocalFileReader`) with 0 `.seg` RAM buffer.
                out.push(reader);
            }
            Cached2004Result::Hit(Cached2004Segment::Masked(mask)) => {
                if mask.visible_rows == 0 {
                    continue;
                }
                let vis_masks = row_mask_to_visibility_masks(seg, &mask);
                match rewrite_2004_segment_streaming(seg, &vis_masks, cancel) {
                    Ok(None) => return Err(crate::error::SearchError::Cancelled),
                    Ok(Some(Streamed2004Rewrite::InMemory(bytes))) => {
                        let mem_bytes = bytes.len();
                        match SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))) {
                            Ok(reader) => {
                                let reader = Arc::new(reader);
                                let effective =
                                    mem_bytes.saturating_add(reader.estimated_heap_bytes());
                                if cumulative_resident_bytes.saturating_add(effective)
                                    <= MAX_QUERY_RESIDENT_2004_BYTES
                                {
                                    cumulative_resident_bytes =
                                        cumulative_resident_bytes.saturating_add(effective);
                                    out.push(reader);
                                } else {
                                    match spill_reader_to_unlinked_temp(&reader) {
                                        Ok(spilled) => out.push(spilled),
                                        Err(()) if fail_closed_on_error => {
                                            return Err(crate::error::SearchError::InternalError(
                                                format!(
                                                    "Segment storage unavailable: failed spilling masked class_uid=2004 segment {} under caller scope",
                                                    meta.segment_id
                                                ),
                                            ));
                                        }
                                        Err(()) => {}
                                    }
                                }
                            }
                            Err(_) if fail_closed_on_error => {
                                return Err(crate::error::SearchError::InternalError(format!(
                                    "Segment storage unavailable: failed opening rewritten class_uid=2004 segment {} under caller scope",
                                    meta.segment_id
                                )));
                            }
                            Err(_) => {}
                        }
                    }
                    Ok(Some(Streamed2004Rewrite::SpilledFile { guard, .. })) => {
                        match open_reader_from_spilled_temp(guard) {
                            Ok(reader) => out.push(reader),
                            Err(()) if fail_closed_on_error => {
                                return Err(crate::error::SearchError::InternalError(format!(
                                    "Segment storage unavailable: failed opening spilled class_uid=2004 segment {} under caller scope",
                                    meta.segment_id
                                )));
                            }
                            Err(()) => {}
                        }
                    }
                    Err(()) if fail_closed_on_error => {
                        return Err(crate::error::SearchError::InternalError(format!(
                            "Segment storage unavailable: failed rewriting masked class_uid=2004 segment {} under caller scope",
                            meta.segment_id
                        )));
                    }
                    Err(()) => {}
                }
            }
            Cached2004Result::TransientError => {
                if fail_closed_on_error {
                    return Err(crate::error::SearchError::InternalError(format!(
                        "Segment storage unavailable: failed filtering class_uid=2004 segment {} under caller scope",
                        meta.segment_id
                    )));
                }
                tracing::warn!(
                    segment_id = %meta.segment_id,
                    "class_uid=2004 scope filtering failed transiently; segment skipped fail-closed"
                );
            }
            Cached2004Result::Uncacheable => {
                // Fallback for any uncacheable build: stream a bounded-RAM rewrite.
                let plan = match classify_2004_segment_visibility(
                    seg,
                    rbac,
                    &deny,
                    deny_signals,
                    restricted,
                    cancel,
                ) {
                    Ok(Some(p)) => p,
                    Ok(None) => return Err(crate::error::SearchError::Cancelled),
                    Err(()) if fail_closed_on_error => {
                        return Err(crate::error::SearchError::InternalError(format!(
                            "Segment storage unavailable: failed reading oversized class_uid=2004 segment {} under caller scope",
                            meta.segment_id
                        )));
                    }
                    Err(()) => continue,
                };
                match plan {
                    SegmentVisibilityPlan::Empty => {}
                    SegmentVisibilityPlan::AllVisible => out.push(Arc::clone(seg)),
                    SegmentVisibilityPlan::Partial(masks) => {
                        match rewrite_2004_segment_streaming(seg, &masks, cancel) {
                            Ok(None) => return Err(crate::error::SearchError::Cancelled),
                            Ok(Some(Streamed2004Rewrite::InMemory(bytes))) => {
                                let mem_bytes = bytes.len();
                                match SegmentReader::open_header(Arc::new(MemoryByteReader::new(
                                    bytes,
                                ))) {
                                    Ok(reader) => {
                                        let reader = Arc::new(reader);
                                        let effective =
                                            mem_bytes.saturating_add(reader.estimated_heap_bytes());
                                        if cumulative_resident_bytes.saturating_add(effective)
                                            <= MAX_QUERY_RESIDENT_2004_BYTES
                                        {
                                            cumulative_resident_bytes =
                                                cumulative_resident_bytes.saturating_add(effective);
                                            out.push(reader);
                                        } else {
                                            match spill_reader_to_unlinked_temp(&reader) {
                                                Ok(spilled) => out.push(spilled),
                                                Err(()) if fail_closed_on_error => {
                                                    return Err(
                                                        crate::error::SearchError::InternalError(
                                                            format!(
                                                                "Segment storage unavailable: failed spilling rewritten class_uid=2004 segment {} under caller scope",
                                                                meta.segment_id
                                                            ),
                                                        ),
                                                    );
                                                }
                                                Err(()) => {}
                                            }
                                        }
                                    }
                                    Err(_) if fail_closed_on_error => {
                                        return Err(crate::error::SearchError::InternalError(
                                            format!(
                                                "Segment storage unavailable: failed opening rewritten class_uid=2004 segment {} under caller scope",
                                                meta.segment_id
                                            ),
                                        ));
                                    }
                                    Err(_) => {}
                                }
                            }
                            Ok(Some(Streamed2004Rewrite::SpilledFile { guard, .. })) => {
                                match open_reader_from_spilled_temp(guard) {
                                    Ok(reader) => out.push(reader),
                                    Err(()) if fail_closed_on_error => {
                                        return Err(crate::error::SearchError::InternalError(
                                            format!(
                                                "Segment storage unavailable: failed opening spilled class_uid=2004 segment {} under caller scope",
                                                meta.segment_id
                                            ),
                                        ));
                                    }
                                    Err(()) => {}
                                }
                            }
                            Err(()) if fail_closed_on_error => {
                                return Err(crate::error::SearchError::InternalError(format!(
                                    "Segment storage unavailable: failed rewriting oversized class_uid=2004 segment {} under caller scope",
                                    meta.segment_id
                                )));
                            }
                            Err(()) => {}
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Returns `true` iff `meta` is a `class_uid == 2004` segment whose complete, non-empty
/// `source_type_ids` / `source_type_names` inventory proves every row belongs to nano's
/// detection-finding/signal stream.
///
/// Fail-closed: returns `false` when `source_type_ids` is empty, contains quarantine catch-all
/// `0`, omits any ID from `source_type_names` (legacy or incomplete header inventory), or
/// contains any non-signal source name (third-party alert or mixed segment) so callers inspect
/// those segments row-by-row instead of assuming.
#[inline]
pub(crate) fn segment_meta_is_pure_signal_2004(meta: &nano_spool::types::SegmentMeta) -> bool {
    meta.class_uid == 2004
        && !meta.source_type_ids.is_empty()
        && !meta.source_type_ids.contains(&0)
        && !meta.source_type_names.is_empty()
        && meta
            .source_type_ids
            .iter()
            .all(|id| meta.source_type_names.contains_key(id))
        && meta.source_type_names.values().all(|n| {
            let lc = n.trim().to_ascii_lowercase();
            lc.is_empty() || is_detection_finding_source_name(&lc)
        })
}

/// Spill an oversized or over-budget rewritten `class_uid == 2004` [`LiveSegment`] to a private
/// (`0600`) RAII temp file via streaming stripe-by-stripe rewrite so peak memory stays bounded to
/// a single stripe regardless of segment size.
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
fn build_spilled_2004_live_segment(
    live: &Arc<nano_spool::storage::LiveSegment>,
    scan_resistant: bool,
    rbac: &RbacScope,
    deny: &PrecomputedScopeDeny,
    deny_signals: bool,
    restricted: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    failures: &mut nano_spool::query::LiveSegmentOpenFailures,
) -> Result<Option<Arc<nano_spool::storage::LiveSegment>>, crate::error::SearchError> {
    let open_res = if scan_resistant {
        live.open_uncached()
    } else {
        live.open()
    };
    let seg = match open_res {
        Ok(r) => r,
        Err(_) => {
            failures.record_failure(live.meta().segment_id.clone());
            return Ok(None);
        }
    };
    if deny_signals && segment_ranges_are_pure_signal_2004(&seg) {
        failures.record_opened();
        return Ok(None);
    }
    let plan = match classify_2004_segment_visibility(
        &seg,
        rbac,
        deny,
        deny_signals,
        restricted,
        cancel,
    ) {
        Ok(Some(p)) => p,
        Ok(None) => return Err(crate::error::SearchError::Cancelled),
        Err(()) => {
            failures.record_failure(live.meta().segment_id.clone());
            return Ok(None);
        }
    };
    match plan {
        SegmentVisibilityPlan::Empty => {
            failures.record_opened();
            Ok(None)
        }
        SegmentVisibilityPlan::AllVisible => {
            failures.record_opened();
            Ok(Some(Arc::clone(live)))
        }
        SegmentVisibilityPlan::Partial(masks) => {
            let rewritten = match rewrite_2004_segment_streaming(&seg, &masks, cancel) {
                Ok(Some(r)) => r,
                Ok(None) => return Err(crate::error::SearchError::Cancelled),
                Err(()) => {
                    failures.record_failure(live.meta().segment_id.clone());
                    return Ok(None);
                }
            };
            drop(seg);
            let handle = match rewritten {
                Streamed2004Rewrite::InMemory(bytes) => {
                    nano_spool::storage::LiveSegment::from_temp_segment_bytes(&bytes)
                }
                Streamed2004Rewrite::SpilledFile { mut guard, .. } => {
                    let path = guard.disarm();
                    nano_spool::storage::LiveSegment::from_temp_segment_path(path)
                }
            }
            .map_err(|e| {
                crate::error::SearchError::InternalError(format!(
                    "Failed spilling scoped class_uid=2004 segment {} to temp file: {e}",
                    live.meta().segment_id
                ))
            })?;
            failures.record_opened();
            Ok(Some(handle))
        }
    }
}

/// Bounded-RAM wave-safe counterpart to [`filter_2004_segments_for_scope_with_cancel`] over lazy
/// [`nano_spool::storage::LiveSegment`] handles:
/// - Non-2004 segments pass through untouched with **0 file opens**.
/// - Pure-signal `class_uid == 2004` segments (verified via [`segment_meta_is_pure_signal_2004`])
///   and segments whose resident schema carries no provenance columns are classified with **0 file
///   opens** whenever possible.
/// - Remaining mixed/third-party/restricted `2004` segments probe `Filtered2004Cache` by cached
///   `(segment_id, file_len, expected_sha256)` BEFORE opening any `.seg` file (0 opens on warm
///   cache hit!).
/// - Cache misses classify visibility stripe-by-stripe using ONLY provenance columns (never
///   materializing full `OcsfRecord` payloads for `AllVisible` / `Empty` segments).
/// - Partial rewrites stream one stripe at a time via [`StreamingSegmentWriter`] into a private
///   (`0600`) temp file so peak RAM never exceeds a single stripe even on multi-hundred-MiB L2
///   `c2004` segments.
#[cfg(test)]
pub(crate) fn filter_2004_live_segments_for_scope_in_waves(
    live_segments: Vec<Arc<nano_spool::storage::LiveSegment>>,
    rbac: &RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Result<
    (
        Vec<Arc<nano_spool::storage::LiveSegment>>,
        nano_spool::query::LiveSegmentOpenFailures,
    ),
    crate::error::SearchError,
> {
    if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
        return Err(crate::error::SearchError::Cancelled);
    }
    let deny_signals = enforce_signals_denied && scope.signals_denied();
    let restricted = scope.is_restricted();
    if (!deny_signals && !restricted)
        || !live_segments.iter().any(|s| s.meta().class_uid == 2004)
    {
        return Ok((live_segments, nano_spool::query::LiveSegmentOpenFailures::default()));
    }

    let deny = PrecomputedScopeDeny::from_scope(scope);
    let pending_2004_count = live_segments
        .iter()
        .filter(|s| {
            s.meta().class_uid == 2004
                && classify_live_2004_without_opening(s, rbac, &deny, deny_signals, restricted)
                    .is_none()
        })
        .count();
    let scan_resistant = pending_2004_count > nano_spool::query::LIVE_SEGMENT_WAVE_THRESHOLD;

    let mut out = Vec::with_capacity(live_segments.len());
    let mut failures = nano_spool::query::LiveSegmentOpenFailures::default();
    let mut cumulative_resident_bytes: usize = 0;

    for live in live_segments {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(crate::error::SearchError::Cancelled);
        }
        let meta = live.meta();
        if meta.class_uid != 2004 {
            out.push(live);
            continue;
        }
        if let Some(keep_all) =
            classify_live_2004_without_opening(&live, rbac, &deny, deny_signals, restricted)
        {
            if keep_all {
                out.push(live);
            }
            continue;
        }

        let mut opened_this_seg = false;
        let mut preopened_seg: Option<Arc<SegmentReader>> = None;
        let sha256 = match live.cached_expected_sha256() {
            Some(sha) => sha,
            None => {
                let open_res = if scan_resistant {
                    live.open_uncached()
                } else {
                    live.open()
                };
                let Ok(seg) = open_res else {
                    failures.record_failure(&meta.segment_id);
                    continue;
                };
                opened_this_seg = true;
                let sha = seg.expected_sha256();
                preopened_seg = Some(seg);
                sha
            }
        };

        let cache_res = get_or_build_cached_2004_segment(
            &meta.segment_id,
            live.file_len(),
            sha256,
            rbac,
            scope,
            deny_signals,
            cancel,
            || {
                let seg = if let Some(seg) = preopened_seg.take() {
                    seg
                } else {
                    let open_res = if scan_resistant {
                        live.open_uncached()
                    } else {
                        live.open()
                    };
                    let Ok(seg) = open_res else {
                        return Build2004Outcome::TransientError;
                    };
                    opened_this_seg = true;
                    seg
                };
                if deny_signals && segment_ranges_are_pure_signal_2004(&seg) {
                    return Build2004Outcome::Built(Cached2004Segment::Empty);
                }
                let plan = match classify_2004_segment_visibility(
                    &seg,
                    rbac,
                    &deny,
                    deny_signals,
                    restricted,
                    cancel,
                ) {
                    Ok(Some(p)) => p,
                    Ok(None) => return Build2004Outcome::Cancelled,
                    Err(()) => return Build2004Outcome::TransientError,
                };
                match plan {
                    SegmentVisibilityPlan::Empty => {
                        Build2004Outcome::Built(Cached2004Segment::Empty)
                    }
                    SegmentVisibilityPlan::AllVisible => {
                        Build2004Outcome::Built(Cached2004Segment::AllVisible)
                    }
                    SegmentVisibilityPlan::Partial(masks) => {
                        let rewritten = match rewrite_2004_segment_streaming(&seg, &masks, cancel) {
                            Ok(Some(r)) => r,
                            Ok(None) => return Build2004Outcome::Cancelled,
                            Err(()) => return Build2004Outcome::TransientError,
                        };
                        drop(seg);
                        match rewritten {
                            Streamed2004Rewrite::InMemory(bytes) => {
                                let mem_bytes = bytes.len();
                                match SegmentReader::open_header(Arc::new(MemoryByteReader::new(
                                    bytes,
                                ))) {
                                    Ok(reader) => {
                                        Build2004Outcome::Built(Cached2004Segment::Rewritten {
                                            reader: Arc::new(reader),
                                            mem_bytes,
                                        })
                                    }
                                    Err(_) => Build2004Outcome::TransientError,
                                }
                            }
                            Streamed2004Rewrite::SpilledFile { guard, disk_bytes } => {
                                match open_reader_from_spilled_temp(guard) {
                                    Ok(reader) => {
                                        Build2004Outcome::Built(Cached2004Segment::Spilled {
                                            reader,
                                            disk_bytes,
                                        })
                                    }
                                    Err(()) => Build2004Outcome::TransientError,
                                }
                            }
                        }
                    }
                }
            },
        )?;

        match cache_res {
            Cached2004Result::TransientError => {
                failures.record_failure(meta.segment_id.clone());
            }
            Cached2004Result::Hit(Cached2004Segment::Empty) => {
                if opened_this_seg {
                    failures.record_opened();
                } else {
                    failures.record_cache_hit();
                }
            }
            Cached2004Result::Hit(Cached2004Segment::AllVisible) => {
                if opened_this_seg {
                    failures.record_opened();
                } else {
                    failures.record_cache_hit();
                }
                // Keep the original lazy `LiveSegment` handle (0 pinned readers, 0 FDs!).
                out.push(live);
            }
            Cached2004Result::Hit(Cached2004Segment::Spilled { reader, .. }) => {
                if opened_this_seg {
                    failures.record_opened();
                } else {
                    failures.record_cache_hit();
                }
                // Backed by an unlinked disk FD (`LocalFileReader`) with 0 `.seg` RAM buffer,
                // shared across all concurrent singleflight waiters without rewrite stampedes.
                out.push(nano_spool::storage::LiveSegment::resident(reader));
            }
            Cached2004Result::Hit(Cached2004Segment::Masked(mask)) => {
                if mask.visible_rows == 0 {
                    failures.record_cache_hit();
                    continue;
                }
                let open_res = if scan_resistant {
                    live.open_uncached()
                } else {
                    live.open()
                };
                let Ok(seg) = open_res else {
                    failures.record_failure(meta.segment_id.clone());
                    continue;
                };
                let vis_masks = row_mask_to_visibility_masks(&seg, &mask);
                let rewritten = match rewrite_2004_segment_streaming(&seg, &vis_masks, cancel) {
                    Ok(Some(r)) => r,
                    Ok(None) => return Err(crate::error::SearchError::Cancelled),
                    Err(()) => {
                        failures.record_failure(meta.segment_id.clone());
                        continue;
                    }
                };
                drop(seg);
                let handle = match rewritten {
                    Streamed2004Rewrite::InMemory(bytes) => {
                        let mem_bytes = bytes.len();
                        match SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))) {
                            Ok(reader) => {
                                let reader = Arc::new(reader);
                                let effective =
                                    mem_bytes.saturating_add(reader.estimated_heap_bytes());
                                if cumulative_resident_bytes.saturating_add(effective)
                                    <= MAX_QUERY_RESIDENT_2004_BYTES
                                {
                                    cumulative_resident_bytes =
                                        cumulative_resident_bytes.saturating_add(effective);
                                    nano_spool::storage::LiveSegment::resident(reader)
                                } else {
                                    match spill_reader_to_unlinked_temp(&reader) {
                                        Ok(spilled) => {
                                            nano_spool::storage::LiveSegment::resident(spilled)
                                        }
                                        Err(()) => {
                                            failures.record_failure(meta.segment_id.clone());
                                            continue;
                                        }
                                    }
                                }
                            }
                            Err(_) => {
                                failures.record_failure(meta.segment_id.clone());
                                continue;
                            }
                        }
                    }
                    Streamed2004Rewrite::SpilledFile { mut guard, .. } => {
                        let path = guard.disarm();
                        match nano_spool::storage::LiveSegment::from_temp_segment_path(path) {
                            Ok(h) => h,
                            Err(_) => {
                                failures.record_failure(meta.segment_id.clone());
                                continue;
                            }
                        }
                    }
                };
                failures.record_opened();
                out.push(handle);
            }
            Cached2004Result::Hit(Cached2004Segment::Rewritten { reader, mem_bytes }) => {
                if opened_this_seg {
                    failures.record_opened();
                } else {
                    failures.record_cache_hit();
                }
                let effective_bytes = mem_bytes.saturating_add(reader.estimated_heap_bytes());
                if cumulative_resident_bytes.saturating_add(effective_bytes)
                    <= MAX_QUERY_RESIDENT_2004_BYTES
                {
                    cumulative_resident_bytes =
                        cumulative_resident_bytes.saturating_add(effective_bytes);
                    out.push(nano_spool::storage::LiveSegment::resident(reader));
                } else {
                    // Spill excess rewritten segments past the 32 MiB query resident cap to a
                    // private RAII temp file so 114+ large rewritten c2004 segments stay <= 32 MiB!
                    let raw_len = usize::try_from(reader.file_len()).map_err(|_| {
                        crate::error::SearchError::InternalError(format!(
                            "Scoped class_uid=2004 segment {} exceeds addressable size",
                            meta.segment_id
                        ))
                    })?;
                    let raw = reader.read_raw_range(0, raw_len).map_err(|e| {
                        crate::error::SearchError::InternalError(format!(
                            "Failed reading scoped class_uid=2004 segment {} for temp spill: {e}",
                            meta.segment_id
                        ))
                    })?;
                    drop(reader);
                    let handle =
                        nano_spool::storage::LiveSegment::from_temp_segment_bytes(&raw).map_err(
                            |e| {
                                crate::error::SearchError::InternalError(format!(
                                    "Failed spilling scoped class_uid=2004 segment {} to temp file: {e}",
                                    meta.segment_id
                                ))
                            },
                        )?;
                    out.push(handle);
                }
            }
            Cached2004Result::Uncacheable => {
                if let Some(handle) = build_spilled_2004_live_segment(
                    &live,
                    scan_resistant,
                    rbac,
                    &deny,
                    deny_signals,
                    restricted,
                    cancel,
                    &mut failures,
                )? {
                    out.push(handle);
                }
            }
        }
    }

    Ok((out, failures))
}

/// Zero-rewrite, compact bitset-masked counterpart to
/// [`filter_2004_live_segments_for_scope_in_waves`] over lazy [`nano_spool::storage::LiveSegment`]s:
/// - Non-2004 segments pass through untouched with **0 file opens**.
/// - Pure-signal / no-provenance `class_uid == 2004` segments classify with **0 file opens**.
/// - Warm `Filtered2004Cache` hits (`Empty`, `AllVisible`, `Masked`) resolve in **0 file opens**
///   and `< 1 ms` across 100+ segments (`~22 KiB` per 180k-row L2 segment instead of 10+ MiB
///   `.seg` rewrites).
/// - Cold misses classify provenance columns stripe-by-stripe in bounded parallel scoped threads
///   (capped process-wide by `classify_2004_semaphore`, singleflight-deduplicated via
///   [`get_or_build_cached_2004_segment`]) and attach compact [`SegmentRowMask`] bitsets onto
///   `rbac` with **0 `.seg` rewrites** and **0 `/tmp` temp files**.
pub(crate) fn filter_2004_live_segments_with_masks(
    live_segments: Vec<Arc<nano_spool::storage::LiveSegment>>,
    rbac: &mut RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
) -> Result<
    (
        Vec<Arc<nano_spool::storage::LiveSegment>>,
        nano_spool::query::LiveSegmentOpenFailures,
    ),
    crate::error::SearchError,
> {
    if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
        return Err(crate::error::SearchError::Cancelled);
    }
    let deny_signals = enforce_signals_denied && scope.signals_denied();
    let restricted = scope.is_restricted();
    if (!deny_signals && !restricted)
        || !live_segments.iter().any(|s| s.meta().class_uid == 2004)
    {
        return Ok((live_segments, nano_spool::query::LiveSegmentOpenFailures::default()));
    }

    let deny = PrecomputedScopeDeny::from_scope(scope);
    let base_rbac = rbac.clone();
    let mut mask_map: SegmentRowMaskMap = rbac
        .segment_row_masks
        .as_deref()
        .cloned()
        .unwrap_or_default();

    let total = live_segments.len();
    let mut slots: Vec<Option<Arc<nano_spool::storage::LiveSegment>>> = vec![None; total];
    // `(slot_idx, live_seg, force_mask)`: when `force_mask == true`, Pass 1 saw a heavy legacy
    // `Cached2004Segment::Rewritten` entry that would exceed `MAX_QUERY_RESIDENT_2004_BYTES`, so
    // Pass 2 bypasses the `Rewritten` hit, builds a compact `SegmentRowMask`, and upgrades the
    // LRU cache entry in place (reclaiming the heavy rewritten reader RAM).
    let mut misses: Vec<(usize, Arc<nano_spool::storage::LiveSegment>, bool)> = Vec::new();
    let mut failures = nano_spool::query::LiveSegmentOpenFailures::default();
    let mut cumulative_resident_bytes: usize = 0;

    // Pass 1: 0-open metadata classification + non-blocking warm LRU cache peek.
    for (idx, live) in live_segments.into_iter().enumerate() {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(crate::error::SearchError::Cancelled);
        }
        let meta = live.meta();
        if meta.class_uid != 2004 {
            slots[idx] = Some(live);
            continue;
        }
        if let Some(keep_all) =
            classify_live_2004_without_opening(&live, &base_rbac, &deny, deny_signals, restricted)
        {
            if keep_all {
                slots[idx] = Some(live);
            }
            continue;
        }
        let file_len = live.file_len();
        let Some(sha256) = live.cached_expected_sha256() else {
            misses.push((idx, live, false));
            continue;
        };
        if let Some(cached) = peek_cached_2004_segment(
            &meta.segment_id,
            file_len,
            sha256,
            &base_rbac,
            scope,
            deny_signals,
        ) {
            match cached {
                Cached2004Segment::Empty => {
                    failures.record_cache_hit();
                }
                Cached2004Segment::AllVisible => {
                    failures.record_cache_hit();
                    slots[idx] = Some(live);
                }
                Cached2004Segment::Masked(mask) => {
                    failures.record_cache_hit();
                    if mask.visible_rows > 0 {
                        mask_map.insert(meta.segment_id.clone(), (file_len, sha256, mask));
                        slots[idx] = Some(live);
                    }
                }
                Cached2004Segment::Spilled { reader, .. } => {
                    failures.record_cache_hit();
                    slots[idx] = Some(nano_spool::storage::LiveSegment::resident(reader));
                }
                Cached2004Segment::Rewritten { reader, mem_bytes } => {
                    let effective = mem_bytes.saturating_add(reader.estimated_heap_bytes());
                    if cumulative_resident_bytes.saturating_add(effective)
                        <= MAX_QUERY_RESIDENT_2004_BYTES
                    {
                        cumulative_resident_bytes =
                            cumulative_resident_bytes.saturating_add(effective);
                        failures.record_cache_hit();
                        slots[idx] = Some(nano_spool::storage::LiveSegment::resident(reader));
                    } else {
                        misses.push((idx, live, true));
                    }
                }
            }
            continue;
        }
        misses.push((idx, live, false));
    }

    // Pass 2: Bounded parallel cold provenance classification (singleflight-deduplicated).
    if !misses.is_empty() {
        let scan_resistant = misses.len() > nano_spool::query::LIVE_SEGMENT_WAVE_THRESHOLD;
        let worker_count = misses.len().min(classify_2004_max_parallel_workers());
        let next_miss = AtomicUsize::new(0);
        let cancelled_flag = AtomicBool::new(false);

        enum MissOutcome {
            Keep {
                idx: usize,
                live: Arc<nano_spool::storage::LiveSegment>,
                mask: Option<(String, (u64, [u8; 32], Arc<SegmentRowMask>))>,
                opened: bool,
            },
            Drop {
                opened: bool,
            },
            Failed(String),
        }

        let worker_fn = |local_out: &mut Vec<MissOutcome>| {
            loop {
                if cancelled_flag.load(Ordering::Acquire)
                    || cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled)
                {
                    cancelled_flag.store(true, Ordering::Release);
                    break;
                }
                let m_idx = next_miss.fetch_add(1, Ordering::Relaxed);
                if m_idx >= misses.len() {
                    break;
                }
                let (slot_idx, ref live, force_mask) = misses[m_idx];
                let meta = live.meta();
                let file_len = live.file_len();
                let mut opened_this_seg = false;
                let mut preopened_seg: Option<Arc<SegmentReader>> = None;
                let sha256 = match live.cached_expected_sha256() {
                    Some(sha) => sha,
                    None => {
                        let Some(_permit) = acquire_classify_2004_permit_with_cancel(cancel) else {
                            cancelled_flag.store(true, Ordering::Release);
                            break;
                        };
                        let open_res = if scan_resistant {
                            live.open_uncached()
                        } else {
                            live.open()
                        };
                        let Ok(seg) = open_res else {
                            local_out.push(MissOutcome::Failed(meta.segment_id.clone()));
                            continue;
                        };
                        opened_this_seg = true;
                        let sha = seg.expected_sha256();
                        preopened_seg = Some(seg);
                        sha
                    }
                };

                let mut classify_into_mask = || -> Build2004Outcome {
                    let Some(_permit) = acquire_classify_2004_permit_with_cancel(cancel) else {
                        return Build2004Outcome::Cancelled;
                    };
                    let seg = if let Some(seg) = preopened_seg.take() {
                        seg
                    } else {
                        let open_res = if scan_resistant {
                            live.open_uncached()
                        } else {
                            live.open()
                        };
                        let Ok(seg) = open_res else {
                            return Build2004Outcome::TransientError;
                        };
                        opened_this_seg = true;
                        seg
                    };
                    if deny_signals && segment_ranges_are_pure_signal_2004(&seg) {
                        drop(seg);
                        return Build2004Outcome::Built(Cached2004Segment::Empty);
                    }
                    let plan = match classify_2004_segment_visibility(
                        &seg,
                        &base_rbac,
                        &deny,
                        deny_signals,
                        restricted,
                        cancel,
                    ) {
                        Ok(Some(p)) => p,
                        Ok(None) => return Build2004Outcome::Cancelled,
                        Err(()) => return Build2004Outcome::TransientError,
                    };
                    let built = match plan {
                        SegmentVisibilityPlan::Empty => Cached2004Segment::Empty,
                        SegmentVisibilityPlan::AllVisible => Cached2004Segment::AllVisible,
                        SegmentVisibilityPlan::Partial(masks) => {
                            Cached2004Segment::Masked(segment_visibility_plan_to_row_mask(
                                &seg, &masks,
                            ))
                        }
                    };
                    drop(seg);
                    Build2004Outcome::Built(built)
                };

                let cache_res = if force_mask {
                    match classify_into_mask() {
                        Build2004Outcome::Built(built) => {
                            let key = build_filtered_2004_cache_key_parts(
                                &meta.segment_id,
                                file_len,
                                sha256,
                                &base_rbac,
                                scope,
                                deny_signals,
                            );
                            if let Ok(mut guard) = filtered_2004_seg_cache().lock() {
                                guard.insert(key, built.clone());
                            }
                            Cached2004Result::Hit(built)
                        }
                        Build2004Outcome::Cancelled => {
                            cancelled_flag.store(true, Ordering::Release);
                            break;
                        }
                        Build2004Outcome::TransientError => Cached2004Result::TransientError,
                        Build2004Outcome::Uncacheable => Cached2004Result::Uncacheable,
                    }
                } else {
                    match get_or_build_cached_2004_segment(
                        &meta.segment_id,
                        file_len,
                        sha256,
                        &base_rbac,
                        scope,
                        deny_signals,
                        cancel,
                        &mut classify_into_mask,
                    ) {
                        Ok(res) => res,
                        Err(crate::error::SearchError::Cancelled) => {
                            cancelled_flag.store(true, Ordering::Release);
                            break;
                        }
                        Err(_) => {
                            local_out.push(MissOutcome::Failed(meta.segment_id.clone()));
                            continue;
                        }
                    }
                };

                match cache_res {
                    Cached2004Result::TransientError | Cached2004Result::Uncacheable => {
                        local_out.push(MissOutcome::Failed(meta.segment_id.clone()));
                    }
                    Cached2004Result::Hit(Cached2004Segment::Empty) => {
                        local_out.push(MissOutcome::Drop {
                            opened: opened_this_seg,
                        });
                    }
                    Cached2004Result::Hit(Cached2004Segment::AllVisible) => {
                        local_out.push(MissOutcome::Keep {
                            idx: slot_idx,
                            live: Arc::clone(live),
                            mask: None,
                            opened: opened_this_seg,
                        });
                    }
                    Cached2004Result::Hit(Cached2004Segment::Masked(mask)) => {
                        if mask.visible_rows == 0 {
                            local_out.push(MissOutcome::Drop {
                                opened: opened_this_seg,
                            });
                        } else {
                            local_out.push(MissOutcome::Keep {
                                idx: slot_idx,
                                live: Arc::clone(live),
                                mask: Some((meta.segment_id.clone(), (file_len, sha256, mask))),
                                opened: opened_this_seg,
                            });
                        }
                    }
                    Cached2004Result::Hit(
                        Cached2004Segment::Rewritten { reader, .. }
                        | Cached2004Segment::Spilled { reader, .. },
                    ) => {
                        local_out.push(MissOutcome::Keep {
                            idx: slot_idx,
                            live: nano_spool::storage::LiveSegment::resident(reader),
                            mask: None,
                            opened: opened_this_seg,
                        });
                    }
                }
            }
        };

        let mut all_outcomes: Vec<MissOutcome> = Vec::with_capacity(misses.len());
        let mut worker_panicked = false;
        if worker_count <= 1 {
            worker_fn(&mut all_outcomes);
        } else {
            let mut per_worker: Vec<Vec<MissOutcome>> = (0..worker_count)
                .map(|_| Vec::with_capacity(misses.len() / worker_count + 1))
                .collect();
            std::thread::scope(|s| {
                let (first, rest) = per_worker.split_first_mut().expect("worker_count >= 2");
                let mut handles = Vec::with_capacity(rest.len());
                for buf in rest {
                    handles.push(s.spawn(move || worker_fn(buf)));
                }
                worker_fn(first);
                for h in handles {
                    if h.join().is_err() {
                        worker_panicked = true;
                    }
                }
            });
            for buf in per_worker {
                all_outcomes.extend(buf);
            }
        }

        if worker_panicked {
            return Err(crate::error::SearchError::InternalError(
                "class_uid=2004 provenance classification worker panicked".to_string(),
            ));
        }

        if cancelled_flag.load(Ordering::Acquire) {
            return Err(crate::error::SearchError::Cancelled);
        }

        for outcome in all_outcomes {
            match outcome {
                MissOutcome::Keep {
                    idx,
                    live,
                    mask,
                    opened,
                } => {
                    if opened {
                        failures.record_opened();
                    } else {
                        failures.record_cache_hit();
                    }
                    if let Some((seg_id, entry)) = mask {
                        mask_map.insert(seg_id, entry);
                    }
                    slots[idx] = Some(live);
                }
                MissOutcome::Drop { opened } => {
                    if opened {
                        failures.record_opened();
                    } else {
                        failures.record_cache_hit();
                    }
                }
                MissOutcome::Failed(seg_id) => {
                    failures.record_failure(seg_id);
                }
            }
        }
    }

    rbac.set_segment_row_masks(mask_map);
    let out: Vec<Arc<nano_spool::storage::LiveSegment>> = slots.into_iter().flatten().collect();
    Ok((out, failures))
}

/// Zero-rewrite, compact bitset-masked counterpart to [`filter_2004_segments_for_scope_inner`]
/// over already-open `&[Arc<SegmentReader>]` slices (Multi-VM & eager paths): attaches compact
/// per-segment [`SegmentRowMask`] bitsets onto `rbac` without rewriting `.seg` files or creating
/// temporary files on disk.
pub(crate) fn filter_2004_segments_with_masks(
    segments: &[Arc<SegmentReader>],
    rbac: &mut RbacScope,
    scope: &ScopeSet,
    enforce_signals_denied: bool,
    cancel: Option<&super::agentlane::AgentLaneCancelToken>,
    fail_closed_on_error: bool,
) -> Result<Vec<Arc<SegmentReader>>, crate::error::SearchError> {
    if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
        return Err(crate::error::SearchError::Cancelled);
    }
    let deny_signals = enforce_signals_denied && scope.signals_denied();
    let restricted = scope.is_restricted();
    if (!deny_signals && !restricted) || !segments.iter().any(|s| s.meta().class_uid == 2004) {
        return Ok(segments.to_vec());
    }

    let deny = PrecomputedScopeDeny::from_scope(scope);
    let base_rbac = rbac.clone();
    let mut mask_map: SegmentRowMaskMap = rbac
        .segment_row_masks
        .as_deref()
        .cloned()
        .unwrap_or_default();

    let total = segments.len();
    let mut slots: Vec<Option<Arc<SegmentReader>>> = vec![None; total];
    let mut misses: Vec<(usize, Arc<SegmentReader>, bool)> = Vec::new();
    let mut cumulative_resident_bytes: usize = 0;

    for (idx, seg) in segments.iter().enumerate() {
        if cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled) {
            return Err(crate::error::SearchError::Cancelled);
        }
        let meta = seg.meta();
        if meta.class_uid != 2004 {
            slots[idx] = Some(Arc::clone(seg));
            continue;
        }
        if deny_signals
            && (segment_meta_is_pure_signal_2004(meta) || segment_ranges_are_pure_signal_2004(seg))
        {
            continue;
        }
        let file_len = seg.file_len();
        let sha256 = seg.expected_sha256();
        if let Some(cached) = peek_cached_2004_segment(
            &meta.segment_id,
            file_len,
            sha256,
            &base_rbac,
            scope,
            deny_signals,
        ) {
            match cached {
                Cached2004Segment::Empty => {}
                Cached2004Segment::AllVisible => {
                    slots[idx] = Some(Arc::clone(seg));
                }
                Cached2004Segment::Masked(mask) => {
                    if mask.visible_rows > 0 {
                        mask_map.insert(meta.segment_id.clone(), (file_len, sha256, mask));
                        slots[idx] = Some(Arc::clone(seg));
                    }
                }
                Cached2004Segment::Spilled { reader, .. } => {
                    slots[idx] = Some(reader);
                }
                Cached2004Segment::Rewritten { reader, mem_bytes } => {
                    let effective = mem_bytes.saturating_add(reader.estimated_heap_bytes());
                    if cumulative_resident_bytes.saturating_add(effective)
                        <= MAX_QUERY_RESIDENT_2004_BYTES
                    {
                        cumulative_resident_bytes =
                            cumulative_resident_bytes.saturating_add(effective);
                        slots[idx] = Some(reader);
                    } else {
                        misses.push((idx, Arc::clone(seg), true));
                    }
                }
            }
            continue;
        }
        misses.push((idx, Arc::clone(seg), false));
    }

    if !misses.is_empty() {
        let worker_count = misses.len().min(classify_2004_max_parallel_workers());
        let next_miss = AtomicUsize::new(0);
        let cancelled_flag = AtomicBool::new(false);

        enum MissOutcome {
            Keep {
                idx: usize,
                seg: Arc<SegmentReader>,
                mask: Option<(String, (u64, [u8; 32], Arc<SegmentRowMask>))>,
            },
            Drop,
            Failed(String),
        }

        let worker_fn = |local_out: &mut Vec<MissOutcome>| {
            loop {
                if cancelled_flag.load(Ordering::Acquire)
                    || cancel.is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled)
                {
                    cancelled_flag.store(true, Ordering::Release);
                    break;
                }
                let m_idx = next_miss.fetch_add(1, Ordering::Relaxed);
                if m_idx >= misses.len() {
                    break;
                }
                let (slot_idx, ref seg, force_mask) = misses[m_idx];
                let meta = seg.meta();
                let file_len = seg.file_len();
                let sha256 = seg.expected_sha256();

                let mut classify_into_mask = || -> Build2004Outcome {
                    let Some(_permit) = acquire_classify_2004_permit_with_cancel(cancel) else {
                        return Build2004Outcome::Cancelled;
                    };
                    let plan = match classify_2004_segment_visibility(
                        seg,
                        &base_rbac,
                        &deny,
                        deny_signals,
                        restricted,
                        cancel,
                    ) {
                        Ok(Some(p)) => p,
                        Ok(None) => return Build2004Outcome::Cancelled,
                        Err(()) => return Build2004Outcome::TransientError,
                    };
                    let built = match plan {
                        SegmentVisibilityPlan::Empty => Cached2004Segment::Empty,
                        SegmentVisibilityPlan::AllVisible => Cached2004Segment::AllVisible,
                        SegmentVisibilityPlan::Partial(masks) => {
                            Cached2004Segment::Masked(segment_visibility_plan_to_row_mask(
                                seg, &masks,
                            ))
                        }
                    };
                    Build2004Outcome::Built(built)
                };

                let cache_res = if force_mask {
                    match classify_into_mask() {
                        Build2004Outcome::Built(built) => {
                            let key = build_filtered_2004_cache_key_parts(
                                &meta.segment_id,
                                file_len,
                                sha256,
                                &base_rbac,
                                scope,
                                deny_signals,
                            );
                            if let Ok(mut guard) = filtered_2004_seg_cache().lock() {
                                guard.insert(key, built.clone());
                            }
                            Cached2004Result::Hit(built)
                        }
                        Build2004Outcome::Cancelled => {
                            cancelled_flag.store(true, Ordering::Release);
                            break;
                        }
                        Build2004Outcome::TransientError => Cached2004Result::TransientError,
                        Build2004Outcome::Uncacheable => Cached2004Result::Uncacheable,
                    }
                } else {
                    match get_or_build_cached_2004_segment(
                        &meta.segment_id,
                        file_len,
                        sha256,
                        &base_rbac,
                        scope,
                        deny_signals,
                        cancel,
                        &mut classify_into_mask,
                    ) {
                        Ok(res) => res,
                        Err(crate::error::SearchError::Cancelled) => {
                            cancelled_flag.store(true, Ordering::Release);
                            break;
                        }
                        Err(_) => {
                            local_out.push(MissOutcome::Failed(meta.segment_id.clone()));
                            continue;
                        }
                    }
                };

                match cache_res {
                    Cached2004Result::TransientError | Cached2004Result::Uncacheable => {
                        local_out.push(MissOutcome::Failed(meta.segment_id.clone()));
                    }
                    Cached2004Result::Hit(Cached2004Segment::Empty) => {
                        local_out.push(MissOutcome::Drop);
                    }
                    Cached2004Result::Hit(Cached2004Segment::AllVisible) => {
                        local_out.push(MissOutcome::Keep {
                            idx: slot_idx,
                            seg: Arc::clone(seg),
                            mask: None,
                        });
                    }
                    Cached2004Result::Hit(Cached2004Segment::Masked(mask)) => {
                        if mask.visible_rows == 0 {
                            local_out.push(MissOutcome::Drop);
                        } else {
                            local_out.push(MissOutcome::Keep {
                                idx: slot_idx,
                                seg: Arc::clone(seg),
                                mask: Some((meta.segment_id.clone(), (file_len, sha256, mask))),
                            });
                        }
                    }
                    Cached2004Result::Hit(
                        Cached2004Segment::Rewritten { reader, .. }
                        | Cached2004Segment::Spilled { reader, .. },
                    ) => {
                        local_out.push(MissOutcome::Keep {
                            idx: slot_idx,
                            seg: reader,
                            mask: None,
                        });
                    }
                }
            }
        };

        let mut all_outcomes: Vec<MissOutcome> = Vec::with_capacity(misses.len());
        let mut worker_panicked = false;
        if worker_count <= 1 {
            worker_fn(&mut all_outcomes);
        } else {
            let mut per_worker: Vec<Vec<MissOutcome>> = (0..worker_count)
                .map(|_| Vec::with_capacity(misses.len() / worker_count + 1))
                .collect();
            std::thread::scope(|s| {
                let (first, rest) = per_worker.split_first_mut().expect("worker_count >= 2");
                let mut handles = Vec::with_capacity(rest.len());
                for buf in rest {
                    handles.push(s.spawn(move || worker_fn(buf)));
                }
                worker_fn(first);
                for h in handles {
                    if h.join().is_err() {
                        worker_panicked = true;
                    }
                }
            });
            for buf in per_worker {
                all_outcomes.extend(buf);
            }
        }

        if worker_panicked {
            return Err(crate::error::SearchError::InternalError(
                "class_uid=2004 provenance classification worker panicked".to_string(),
            ));
        }

        if cancelled_flag.load(Ordering::Acquire) {
            return Err(crate::error::SearchError::Cancelled);
        }

        for outcome in all_outcomes {
            match outcome {
                MissOutcome::Keep { idx, seg, mask } => {
                    if let Some((seg_id, entry)) = mask {
                        mask_map.insert(seg_id, entry);
                    }
                    slots[idx] = Some(seg);
                }
                MissOutcome::Drop => {}
                MissOutcome::Failed(seg_id) => {
                    if fail_closed_on_error {
                        return Err(crate::error::SearchError::InternalError(format!(
                            "Segment storage unavailable: failed filtering class_uid=2004 segment {seg_id} under caller scope"
                        )));
                    }
                    tracing::warn!(
                        segment_id = %seg_id,
                        "class_uid=2004 scope filtering failed transiently; segment skipped fail-closed"
                    );
                }
            }
        }
    }

    rbac.set_segment_row_masks(mask_map);
    Ok(slots.into_iter().flatten().collect())
}

/// Prune `segments` against `plan`'s time/class metadata hints and strip redundant scan-level
/// time predicates when every surviving segment is strictly enclosed inside `[min_ts, max_ts]`.
///
/// This allows Tier-A `< 1 ms` header-only queries (such as `* | stats count by class_uid`)
/// to execute with zero column decompression even when the UI sends a `TimeRangeInput`
/// covering all loaded segments.
pub fn narrow_plan_for_segments(
    plan: &OptimizedNplPlan,
    segments: &[Arc<SegmentReader>],
) -> (OptimizedNplPlan, Vec<Arc<SegmentReader>>) {
    let (min_ts, max_ts) = plan.time_range_hint;
    let filtered: Vec<Arc<SegmentReader>> = segments
        .iter()
        .filter(|seg| {
            let m = seg.meta();
            if let Some(cls) = plan.class_uid_hint {
                if m.class_uid != cls {
                    return false;
                }
            }
            if let Some(ref set) = plan.class_uid_set {
                if !set.matches(m.class_uid) {
                    return false;
                }
            }
            if let Some(lo) = min_ts {
                if m.max_event_time_ms < lo {
                    return false;
                }
            }
            if let Some(hi) = max_ts {
                if m.min_event_time_ms > hi {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();

    if min_ts.is_none() && max_ts.is_none() {
        return (plan.clone(), filtered);
    }

    let all_strictly_inside = filtered.iter().all(|seg| {
        let m = seg.meta();
        let lo_ok = min_ts.is_none_or(|lo| m.min_event_time_ms >= lo);
        let hi_ok = max_ts.is_none_or(|hi| m.max_event_time_ms <= hi);
        lo_ok && hi_ok
    });

    if !all_strictly_inside {
        return (plan.clone(), filtered);
    }

    let stripped_filter = strip_top_level_time_bounds(&plan.scan_filter, min_ts, max_ts);
    let mut next_plan = plan.clone();
    next_plan.scan_filter = stripped_filter;
    (next_plan, filtered)
}

pub(crate) fn strip_top_level_time_bounds(
    expr: &FilterExpr,
    min_ts: Option<i64>,
    max_ts: Option<i64>,
) -> FilterExpr {
    fn is_tautological_time_bound(e: &FilterExpr, min_ts: Option<i64>, max_ts: Option<i64>) -> bool {
        let FilterExpr::Compare { field, op, value } = e else {
            return false;
        };
        if field != "event_time_ms" && field != "time" {
            return false;
        }
        let Ok(v) = value.trim().parse::<i64>() else {
            return false;
        };
        match op {
            CmpOp::Gte => min_ts == Some(v),
            CmpOp::Lte => max_ts == Some(v),
            _ => false,
        }
    }
    match expr {
        e if is_tautological_time_bound(e, min_ts, max_ts) => FilterExpr::True,
        FilterExpr::And(parts) => {
            let kept: Vec<FilterExpr> = parts
                .iter()
                .map(|p| strip_top_level_time_bounds(p, min_ts, max_ts))
                .filter(|p| !matches!(p, FilterExpr::True))
                .collect();
            combine_and(kept)
        }
        other => other.clone(),
    }
}

/// Ensure raw event scans (`select_all_fields == true`) also request `_id` so Gear-1/Gear-2
/// always emit canonical RFC 9562 UUIDv8 event IDs for `/api/search/log` reconstruction.
fn ensure_raw_event_id_column(plan: &mut OptimizedNplPlan) {
    if plan.select_all_fields {
        plan.required_columns.insert("_id".to_string());
        plan.pre_join_columns.insert("_id".to_string());
    }
}

// ============================================================================
// Pre-Parse Normalizer (bare `| prevalence`, `EXISTS(f)`, outer `earliest=/latest=`)
// ============================================================================

struct PreprocessedQuery {
    normalized_query: String,
    earliest_ms: Option<i64>,
    latest_ms: Option<i64>,
    meta: QueryPreprocessMeta,
}

fn preprocess_query(input: &str, now_ms: i64) -> Result<PreprocessedQuery, String> {
    let stages = split_top_level_pipes(input);
    let mut earliest_ms = None;
    let mut latest_ms = None;
    let mut meta = QueryPreprocessMeta::default();
    let mut rebuilt = Vec::with_capacity(stages.len());

    for (idx, raw_stage) in stages.iter().enumerate() {
        let mut stage = rewrite_exists_calls(raw_stage);
        stage = rewrite_stddev_calls(&stage);
        if idx == 0 {
            let (cleaned, e_ms, l_ms) = extract_outer_time_modifiers(&stage, now_ms)?;
            if e_ms.is_some() {
                earliest_ms = e_ms;
            }
            if l_ms.is_some() {
                latest_ms = l_ms;
            }
            stage = cleaned;
        } else {
            let trimmed = stage.trim();
            if trimmed.eq_ignore_ascii_case("tree") {
                stage = "tree parent=process.parent_process.pid child=process.pid label=process.name detail=process.cmd_line".to_string();
            } else if trimmed.eq_ignore_ascii_case("risk") {
                meta.is_risk_rollup_view = true;
                continue;
            } else if let Some(rewritten) =
                normalize_prevalence_stage(trimmed, &mut meta.prevalence_fields)
            {
                stage = rewritten;
            } else if starts_with_cmd_ci(trimmed, "rex") {
                let (cleaned_rex, mm) = extract_rex_max_match(trimmed);
                meta.rex_max_matches.push(mm);
                stage = cleaned_rex;
            } else if starts_with_cmd_ci(trimmed, "transaction") {
                let (cleaned_txn, mp) = extract_transaction_maxpause(trimmed)?;
                meta.transaction_maxpauses.push(mp);
                stage = cleaned_txn;
            } else if starts_with_cmd_ci(trimmed, "sequence")
                || starts_with_cmd_ci(trimmed, "funnel")
            {
                stage = normalize_step_arrows(trimmed);
            } else if starts_with_cmd_ci(trimmed, "anomaly") {
                let (cleaned_anom, is_iqr) = extract_anomaly_iqr_method(trimmed);
                meta.anomaly_iqr_flags.push(is_iqr);
                stage = cleaned_anom;
            }
        }
        rebuilt.push(stage);
    }

    if rebuilt.first().is_some_and(|s| s.trim().is_empty()) && rebuilt.len() > 1 {
        rebuilt[0] = "*".to_string();
    }

    Ok(PreprocessedQuery {
        normalized_query: rebuilt.join(" | "),
        earliest_ms,
        latest_ms,
        meta,
    })
}

fn starts_with_cmd_ci(trimmed: &str, kw: &str) -> bool {
    let kw_bytes = kw.as_bytes();
    let Some(prefix) = trimmed.as_bytes().get(..kw_bytes.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(kw_bytes) {
        return false;
    }
    trimmed.len() == kw_bytes.len()
        || trimmed
            .get(kw_bytes.len()..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(char::is_whitespace)
}

/// Rewrite `stddev(` → `stdev(` outside quotes so both spellings parse into `AggFunc::Stdev`.
fn rewrite_stddev_calls(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let close = nanosiem_core::query::scan_npl_quoted_end(bytes, i);
            let end = if close < bytes.len() { close + 1 } else { bytes.len() };
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        let prev_ok = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'.');
        if prev_ok
            && i + 7 <= bytes.len()
            && bytes[i..i + 6].eq_ignore_ascii_case(b"stddev")
        {
            let mut j = i + 6;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                out.push_str("stdev");
                i += 6;
                continue;
            }
        }
        out.push(ch);
        i += ch_len;
    }
    out
}

/// Extract and strip optional `max_match=N` from ANY position in a `rex` stage outside quotes
/// so both `rex field=x max_match=0 "pat"` and `rex field=x "pat" max_match=0` parse cleanly.
fn extract_rex_max_match(stage: &str) -> (String, Option<usize>) {
    let bytes = stage.as_bytes();
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let close = nanosiem_core::query::scan_npl_quoted_end(bytes, i);
            let end = if close < bytes.len() { close + 1 } else { bytes.len() };
            cur.push_str(&stage[i..end]);
            i = end;
            continue;
        }
        let ch = stage[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
        i += ch.len_utf8();
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    let mut kept = Vec::with_capacity(tokens.len());
    let mut max_match = None;
    for tok in tokens {
        if let Some((k, v)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case("max_match") {
                if let Ok(n) = v.trim().parse::<usize>() {
                    max_match = Some(n);
                    continue;
                }
            }
        }
        kept.push(tok);
    }
    (kept.join(" "), max_match)
}

/// Strip optional `->` arrows between bracket steps (`[step1] -> [step2]`) in `sequence`/`funnel`
/// outside quotes and brackets so both `[a] [b]` and `[a] -> [b]` parse cleanly.
fn normalize_step_arrows(stage: &str) -> String {
    let chars: Vec<char> = stage.chars().collect();
    let mut out = String::with_capacity(stage.len());
    let mut i = 0usize;
    let mut quote: Option<char> = None;
    let mut bracket_depth = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            out.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                out.push(ch);
            }
            '[' => {
                bracket_depth += 1;
                out.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                out.push(ch);
            }
            '-' if bracket_depth == 0 && chars.get(i + 1) == Some(&'>') => {
                out.push(' ');
                i += 2;
                continue;
            }
            _ => out.push(ch),
        }
        i += 1;
    }
    out
}

/// Detect `method=iqr` in an `anomaly` stage, preserving the IQR flag in `QueryPreprocessMeta`
/// (and `CompiledUiQuery::anomaly_iqr_stages`) while passing a `nanosiem-core`-parseable token so
/// `pipes.rs` can execute true Tukey IQR fencing without modifying `nanosiem-core`'s AST.
fn extract_anomaly_iqr_method(stage: &str) -> (String, bool) {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in stage.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
                cur.push(ch);
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    let mut is_iqr = false;
    for tok in &mut tokens {
        if let Some((k, v)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case("method") && v.trim().eq_ignore_ascii_case("iqr") {
                is_iqr = true;
                // Keep `nanosiem_core::query::parse_query` succeeding (`AnomalyMethod` only
                // parses `zscore | mad`), while `CompiledUiQuery::anomaly_iqr_stages` preserves IQR!
                *tok = "method=mad".to_string();
            }
        }
    }
    (tokens.join(" "), is_iqr)
}

/// Extract and strip optional `maxpause=<duration>` from a `transaction` stage outside quotes.
fn extract_transaction_maxpause(stage: &str) -> Result<(String, Option<StdDuration>), String> {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut paren_depth = 0usize;
    let mut tokens = Vec::new();
    let mut cur = String::new();
    for ch in stage.chars() {
        if let Some(q) = quote {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                quote = Some(ch);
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
            c if c.is_whitespace() && paren_depth == 0 => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    let mut kept = Vec::with_capacity(tokens.len());
    let mut maxpause = None;
    for tok in tokens {
        if let Some((k, v)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case("maxpause") {
                let dur_ms = parse_duration_ms(v.trim().trim_matches('"').trim_matches('\''))
                    .ok_or_else(|| format!("Invalid `maxpause` duration in `{tok}`"))?;
                maxpause = Some(StdDuration::from_millis(dur_ms.max(0) as u64));
                continue;
            }
        }
        kept.push(tok);
    }
    Ok((kept.join(" "), maxpause))
}

fn is_pipe_stage_command_after_bytes(input: &str, pipe_idx: usize) -> bool {
    let bytes = input.as_bytes();
    let mut k = pipe_idx + 1;
    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
        k += 1;
    }
    let start = k;
    while k < bytes.len() && (bytes[k].is_ascii_alphanumeric() || bytes[k] == b'_') {
        k += 1;
    }
    if start == k {
        return false;
    }
    // Must be followed by whitespace or end-of-input (NOT `/` like `/foo | stats/`).
    if k < bytes.len() && !bytes[k].is_ascii_whitespace() {
        return false;
    }
    matches!(
        input[start..k].to_ascii_lowercase().as_str(),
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

/// True iff `bytes[open_slash]` (`b'/'`) opens a complete `/pattern/flags` regex literal
/// rather than an unquoted Unix/URL path such as `/admin | prevalence` or `/api/v1/users | stats`.
fn looks_like_regex_literal_at_bytes(input: &str, open_slash: usize) -> bool {
    let bytes = input.as_bytes();
    if bytes.get(open_slash) != Some(&b'/') {
        return false;
    }
    let mut i = open_slash + 1;
    let mut escaped = false;
    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if escaped {
            escaped = false;
            i += ch_len;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            i += ch_len;
            continue;
        }
        // Only treat `|` as a pipeline stage boundary when preceded by whitespace AND followed by
        // a known nPL pipe command + whitespace/EOF (so regexes like `/error | warning/` stay intact).
        if ch == '|'
            && i > open_slash + 1
            && bytes[i - 1].is_ascii_whitespace()
            && is_pipe_stage_command_after_bytes(input, i)
        {
            return false;
        }
        if ch == '/' {
            // A URL scheme `http://` / `https://` (`://`) is never a closing regex delimiter,
            // while `/error:/` and `/user:|pass:/` (single `/` after `:`) remain valid regexes.
            if i > open_slash + 1 && bytes[i - 1] == b':' && bytes.get(i + 1) == Some(&b'/') {
                return false;
            }
            let content = &input[open_slash + 1..i];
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
            let mut j = i + ch_len;
            let mut flag_count = 0usize;
            while j < bytes.len()
                && matches!(bytes[j], b'i' | b'g' | b'm' | b's' | b'u' | b'y')
            {
                flag_count += 1;
                j += 1;
            }
            if j >= bytes.len() {
                return true;
            }
            let next = input[j..].chars().next().unwrap();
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
        i += ch_len;
    }
    false
}

/// Split a query string on top-level `|` characters, ignoring quotes, `/regex/`, `(...)`, and `[...]`.
fn split_top_level_pipes(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut in_regex = false;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if in_regex {
            cur.push(ch);
            i += ch_len;
            if ch == '\\' && i < bytes.len() {
                let next_ch = input[i..].chars().next().unwrap();
                cur.push(next_ch);
                i += next_ch.len_utf8();
            } else if ch == '/' {
                in_regex = false;
            }
            continue;
        }
        match ch {
            '"' | '\'' => {
                let close = nanosiem_core::query::scan_npl_quoted_end(bytes, i);
                let end = if close < bytes.len() { close + 1 } else { bytes.len() };
                cur.push_str(&input[i..end]);
                i = end;
                continue;
            }
            '/' => {
                let trimmed = cur.trim_end();
                if (matches!(trimmed.chars().last(), Some('=' | '~'))
                    || trimmed.ends_with("<>"))
                    && looks_like_regex_literal_at_bytes(input, i)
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
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(ch);
            }
            '|' if paren_depth == 0 && bracket_depth == 0 => {
                if bytes.get(i + 1) == Some(&b'|') {
                    // Logical OR (`||`) inside eval expressions — NOT a pipe separator!
                    cur.push('|');
                    cur.push('|');
                    i += 2;
                    continue;
                }
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
        i += ch_len;
    }
    out.push(cur);
    out
}

/// Rewrite standalone `EXISTS(field)` / `exists(field)` outside quotes/regexes into
/// `isnotnull(field)` so `nanosiem_core::query::parse_query` parses it into a `BooleanFunction`.
fn rewrite_exists_calls(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len() + 8);
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let close = nanosiem_core::query::scan_npl_quoted_end(bytes, i);
            let end = if close < bytes.len() { close + 1 } else { bytes.len() };
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        // Check for word boundary + `exists(` (case-insensitive).
        let prev_ok = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'.');
        if prev_ok
            && i + 7 <= bytes.len()
            && bytes[i..i + 6].eq_ignore_ascii_case(b"exists")
        {
            let mut j = i + 6;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'(' {
                out.push_str("isnotnull");
                i += 6;
                continue;
            }
        }
        out.push(ch);
        i += ch_len;
    }
    out
}

/// Extract outer `earliest=<val>` / `latest=<val>` tokens from the search head.
fn extract_outer_time_modifiers(
    search_head: &str,
    now_ms: i64,
) -> Result<(String, Option<i64>, Option<i64>), String> {
    let mut earliest_ms = None;
    let mut latest_ms = None;
    let mut kept_parts = Vec::new();

    // Tokenize on whitespace outside quotes/brackets honoring NAN-1157 trailing backslashes.
    let bytes = search_head.as_bytes();
    let mut cur = String::new();
    let mut bracket_depth = 0usize;
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let close = nanosiem_core::query::scan_npl_quoted_end(bytes, i);
            let end = if close < bytes.len() { close + 1 } else { bytes.len() };
            cur.push_str(&search_head[i..end]);
            i = end;
            continue;
        }
        let ch = search_head[i..].chars().next().unwrap();
        match ch {
            '[' => {
                bracket_depth += 1;
                cur.push(ch);
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                cur.push(ch);
            }
            c if c.is_whitespace() && bracket_depth == 0 => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
        i += ch.len_utf8();
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    for tok in tokens {
        if let Some((k, v)) = tok.split_once('=') {
            let val = v.trim().trim_matches('"').trim_matches('\'');
            if k.eq_ignore_ascii_case("earliest") && !val.is_empty() {
                earliest_ms = Some(parse_timestamp_spec_ms(val, now_ms)?);
                continue;
            }
            if k.eq_ignore_ascii_case("latest") && !val.is_empty() {
                latest_ms = Some(parse_timestamp_spec_ms(val, now_ms)?);
                continue;
            }
        }
        kept_parts.push(tok);
    }

    Ok((kept_parts.join(" "), earliest_ms, latest_ms))
}

/// Normalize bare `prevalence` → `prevalence enrich=true` (since `nanosiem-core`'s parser
/// requires at least one argument after `prevalence`) and capture any positional artifact field.
fn normalize_prevalence_stage(
    trimmed: &str,
    captured_fields: &mut Vec<Option<String>>,
) -> Option<String> {
    let lower = trimmed.to_ascii_lowercase();
    if lower == "prevalence" {
        captured_fields.push(None);
        return Some("prevalence enrich=true".to_string());
    }
    let rest = if lower.starts_with("prevalence") {
        let after = &trimmed["prevalence".len()..];
        if after.chars().next().is_some_and(char::is_whitespace) {
            after.trim()
        } else {
            return None;
        }
    } else {
        return None;
    };

    // Determine whether this is positional enrichment (`prevalence dst_endpoint.ip`) vs
    // explicit `enrich=true` or filter conditions (`hash_prevalence < 5`).
    let first_tok = rest
        .split(|c: char| c.is_whitespace() || c == ',')
        .next()
        .unwrap_or("");
    let first_lc = first_tok.to_ascii_lowercase();
    let is_filter_or_kv = first_tok.is_empty()
        || first_tok.contains('=')
        || rest.contains('<')
        || rest.contains('>')
        || matches!(
            first_lc.as_str(),
            "hash_prevalence"
                | "hash_first_seen"
                | "prevalence_file_hash"
                | "prevalence_process_hash"
                | "domain_prevalence"
                | "domain_first_seen"
                | "prevalence_dest_domain"
                | "prevalence_domain"
                | "registered_domain_prevalence"
                | "registered_domain_first_seen"
                | "prevalence_registered_domain"
                | "ip_prevalence"
                | "ip_first_seen"
                | "dst_ip_prevalence"
                | "dst_ip_first_seen"
                | "dest_ip_prevalence"
                | "dest_ip_first_seen"
                | "prevalence_dst_ip"
                | "prevalence_dest_ip"
                | "src_ip_prevalence"
                | "src_ip_first_seen"
                | "prevalence_src_ip"
                | "web_src_ip_prevalence"
                | "web_src_ip_first_seen"
                | "prevalence_web_src_ip"
                | "process_prevalence"
                | "process_first_seen"
                | "process_name_prevalence"
                | "process_name_first_seen"
                | "prevalence_process_name"
                | "parent_child_prevalence"
                | "parent_child_first_seen"
                | "parent_child_process_prevalence"
                | "parent_child_process_first_seen"
                | "prevalence_parent_child"
        );

    if is_filter_or_kv {
        captured_fields.push(None);
    } else {
        captured_fields.push(Some(
            first_tok.trim_matches('"').trim_matches('\'').to_string(),
        ));
    }
    None
}

// ============================================================================
// AST Traversal & DisplayType Derivation
// ============================================================================

fn unwind_query_spine(query: &Query) -> (&SearchExpr, Vec<&Command>) {
    let mut cmds = Vec::new();
    let mut cur = query;
    while let Query::Piped { source, command } = cur {
        cmds.push(command);
        cur = source;
    }
    cmds.reverse();
    match cur {
        Query::Search(expr) => (expr, cmds),
        Query::Piped { .. } => unreachable!(),
    }
}

fn determine_display_type(query: &Query) -> DisplayType {
    let semantic = get_semantic_terminal_command(query);
    match semantic {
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
        | Some(Command::Anomaly { .. })
        | Some(Command::Table { .. }) => DisplayType::Table,
        _ => {
            let (_, cmds) = unwind_query_spine(query);
            if has_aggregation_in_commands(&cmds) {
                DisplayType::Table
            } else {
                DisplayType::Events
            }
        }
    }
}

fn get_semantic_terminal_command(query: &Query) -> Option<&Command> {
    let mut cur = query;
    while let Query::Piped { source, command } = cur {
        if is_formatting_command(command) {
            cur = source;
        } else {
            return Some(command);
        }
    }
    None
}

fn is_formatting_command(command: &Command) -> bool {
    matches!(
        command,
        Command::Sort { .. }
            | Command::Head { .. }
            | Command::Tail { .. }
            | Command::Reverse
            | Command::Dedup { .. }
            | Command::Rename { .. }
            | Command::Fields { .. }
            | Command::Where { .. }
            | Command::Eval { .. }
            | Command::Prevalence { .. }
            | Command::ResolveIdentity { .. }
            | Command::Sample { .. }
            | Command::Fillnull { .. }
            | Command::Output { .. }
            | Command::Ai { .. }
    )
}

fn has_aggregation_in_commands(commands: &[&Command]) -> bool {
    commands.iter().any(|c| {
        matches!(
            c,
            Command::Stats { .. }
                | Command::Chart { .. }
                | Command::Timechart { .. }
                | Command::Top { .. }
                | Command::Rare { .. }
                | Command::Transaction { .. }
                | Command::Sequence { .. }
                | Command::Funnel { .. }
                | Command::Anomaly { .. }
                | Command::Format { .. }
                | Command::Return { .. }
        )
    })
}

fn concept_to_filter_expr(
    concept: nanosiem_core::schema::ocsf_predicates::Concept,
) -> Option<FilterExpr> {
    use nanosiem_core::schema::ocsf_predicates::Concept;
    // Matches `ocsf_predicates::BLOCKED` and `ocsf_predicates::ALLOWED` 1:1.
    // ClickHouse `ocsf_logs.disposition_id` defaults to `0` (`Int32`), whereas in `nano/spool`
    // an absent/null `disposition_id` evaluates as `""`, so treat both `"0"` and `""` as unset
    // on the `action_id` fallback arm (preserving mutual exclusion when `disposition_id` is set).
    let unset_disposition = FilterExpr::Or(vec![
        FilterExpr::Compare {
            field: "disposition_id".to_string(),
            op: CmpOp::Eq,
            value: "0".to_string(),
        },
        FilterExpr::Compare {
            field: "disposition_id".to_string(),
            op: CmpOp::Eq,
            value: String::new(),
        },
    ]);
    let unset_action_id = FilterExpr::Or(vec![
        FilterExpr::Compare {
            field: "action_id".to_string(),
            op: CmpOp::Eq,
            value: "0".to_string(),
        },
        FilterExpr::Compare {
            field: "action_id".to_string(),
            op: CmpOp::Eq,
            value: String::new(),
        },
    ]);
    match concept {
        Concept::Blocked => {
            let blocked_labels: Arc<Vec<String>> = Arc::new(
                [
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
                .collect(),
            );
            Some(FilterExpr::Or(vec![
                FilterExpr::InSet {
                    field: "disposition_id".to_string(),
                    values: Arc::new(
                        ["2", "3", "4", "6", "25", "26"]
                            .into_iter()
                            .map(str::to_string)
                            .collect(),
                    ),
                },
                FilterExpr::And(vec![
                    unset_disposition.clone(),
                    FilterExpr::Compare {
                        field: "action_id".to_string(),
                        op: CmpOp::Eq,
                        value: "2".to_string(),
                    },
                ]),
                // Empirical RC-4: when neither `disposition_id` nor `action_id` is set,
                // match native OCSF `action` or legacy `activity_name` text labels so
                // events with `action="Denied"` (without numeric IDs) are not dropped.
                FilterExpr::And(vec![
                    unset_disposition,
                    unset_action_id,
                    FilterExpr::Or(vec![
                        FilterExpr::InSet {
                            field: "action".to_string(),
                            values: Arc::clone(&blocked_labels),
                        },
                        FilterExpr::InSet {
                            field: "activity_name".to_string(),
                            values: blocked_labels,
                        },
                    ]),
                ]),
            ]))
        }
        Concept::Allowed => {
            let allowed_labels: Arc<Vec<String>> = Arc::new(
                ["allow", "allowed", "permit", "permitted", "accept", "accepted"]
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            );
            Some(FilterExpr::Or(vec![
                FilterExpr::InSet {
                    field: "disposition_id".to_string(),
                    values: Arc::new(["1", "8"].into_iter().map(str::to_string).collect()),
                },
                FilterExpr::And(vec![
                    unset_disposition.clone(),
                    FilterExpr::Compare {
                        field: "action_id".to_string(),
                        op: CmpOp::Eq,
                        value: "1".to_string(),
                    },
                ]),
                FilterExpr::And(vec![
                    unset_disposition,
                    unset_action_id,
                    FilterExpr::Or(vec![
                        FilterExpr::InSet {
                            field: "action".to_string(),
                            values: Arc::clone(&allowed_labels),
                        },
                        FilterExpr::InSet {
                            field: "activity_name".to_string(),
                            values: allowed_labels,
                        },
                    ]),
                ]),
            ]))
        }
        _ => None,
    }
}

fn extract_core_class_uid_hint(expr: &SearchExpr) -> Option<u32> {
    match expr {
        SearchExpr::FieldFilter {
            field,
            op: Comparator::Eq,
            value,
        } if field == "class_uid" => match value {
            CoreValue::Number(n) if *n >= 0.0 && n.fract() == 0.0 => Some(*n as u32),
            CoreValue::String(s) => s.trim().parse::<u32>().ok(),
            _ => None,
        },
        SearchExpr::And(l, r) => {
            extract_core_class_uid_hint(l).or_else(|| extract_core_class_uid_hint(r))
        }
        SearchExpr::Group(inner) => extract_core_class_uid_hint(inner),
        _ => None,
    }
}

// ============================================================================
// Core AST → `nano-spool` Plan Compiler
// ============================================================================

struct CompileCtx {
    now_ms: i64,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    class_uid_hint: Option<u32>,
    derived_fields: HashSet<String>,
    /// Map from SPL function-style sort keys (e.g. `dc(src_host)`) to the emitted agg alias.
    agg_alias_by_call: HashMap<String, String>,
    time_bucket_aliases: HashSet<String>,
    prevalence_fields: Vec<Option<String>>,
    prevalence_idx: usize,
    rex_max_matches: Vec<Option<usize>>,
    rex_idx: usize,
    transaction_maxpauses: Vec<Option<StdDuration>>,
    transaction_idx: usize,
    anomaly_iqr_flags: Vec<bool>,
    anomaly_idx: usize,
    /// `true` once a collapsing aggregation stage (`stats`, `chart`, `timechart`, `top`, `rare`)
    /// has been lowered so downstream projections never inject raw-column legacy coalesces.
    post_aggregation: bool,
    /// R3-a4-6: `Eval` stages for field-to-field comparisons (`bytes_out > bytes_in`) compiled
    /// since the last drain; the filter compares their helper columns.
    field_cmp_evals: std::cell::RefCell<Vec<PipeStage>>,
    field_cmp_idx: std::cell::Cell<usize>,
}

impl CompileCtx {
    fn field_cmp_mark(&self) -> usize {
        self.field_cmp_evals.borrow().len()
    }

    fn field_cmp_rollback(&self, mark: usize) {
        self.field_cmp_evals.borrow_mut().truncate(mark);
    }

    fn take_field_cmp_evals(&self) -> Vec<PipeStage> {
        std::mem::take(&mut *self.field_cmp_evals.borrow_mut())
    }

    /// Compile the base search expression into `(pushable_scan_filter, optional_post_where)`.
    ///
    /// Splits top-level `AND` conjuncts so selective pushable filters (e.g. `class_uid=4001`,
    /// `device.hostname="wks-01"`) STILL prune segments & granules in Gear-1, while computed
    /// predicates (e.g. `bytes_out > bytes_in * 2`, `len(cmd) > 100`, unresolved `IN [...]`)
    /// defer cleanly to a post-pipeline `Where` stage.
    fn compile_base_search_hybrid(
        &self,
        expr: &SearchExpr,
    ) -> Result<(FilterExpr, Option<SearchExpr>), String> {
        let mut conjuncts = Vec::new();
        flatten_search_and(expr, &mut conjuncts);

        let mut pushable = Vec::new();
        let mut deferred = Vec::new();
        for c in conjuncts {
            // Try compiling directly into Gear-1 `FilterExpr` first so `lower(x)="a"`,
            // `upper(x)="A"`, `timestamp > now()-1h`, `cidrmatch(...)`, `is_private_ip(...)`,
            // `match(...)`, `like(...)`, `isnull(...)`, `isnotnull(...)` push straight down
            // into segment/stripe pruning without tripping post-pipeline!
            // A field-to-field comparison (R3-a4-6) needs an eval stage the scan cannot run;
            // it stays deferred like any other computed predicate.
            let mark = self.field_cmp_mark();
            match self.compile_search_expr(c, false) {
                Ok(f) if self.field_cmp_mark() == mark => pushable.push(f),
                _ => {
                    self.field_cmp_rollback(mark);
                    deferred.push(c.clone())
                }
            }
        }

        let scan_filter = combine_and(pushable);
        let deferred_expr = deferred
            .into_iter()
            .reduce(|acc, item| SearchExpr::And(Box::new(acc), Box::new(item)));
        Ok((scan_filter, deferred_expr))
    }

    fn lower_to_post_stage(&mut self, cmd: &Command) -> (PostPipeStage, bool) {
        match cmd {
            Command::Rex {
                field,
                pattern,
                mode,
            } => {
                let max_match = self
                    .rex_max_matches
                    .get(self.rex_idx)
                    .copied()
                    .flatten();
                self.rex_idx += 1;
                (
                    PostPipeStage::Rex {
                        field: field.clone(),
                        pattern: pattern.clone(),
                        mode: mode.clone(),
                        max_match,
                    },
                    false,
                )
            }
            Command::Transaction {
                fields,
                startswith,
                endswith,
                maxspan,
                maxevents,
            } => {
                let maxpause = self
                    .transaction_maxpauses
                    .get(self.transaction_idx)
                    .copied()
                    .flatten();
                self.transaction_idx += 1;
                (
                    PostPipeStage::Transaction {
                        fields: fields.clone(),
                        startswith: startswith.clone(),
                        endswith: endswith.clone(),
                        maxspan: *maxspan,
                        maxpause,
                        maxevents: *maxevents,
                    },
                    false,
                )
            }
            Command::Prevalence { conditions, .. } => {
                let field = self
                    .prevalence_fields
                    .get(self.prevalence_idx)
                    .cloned()
                    .flatten();
                self.prevalence_idx += 1;
                (
                    PostPipeStage::Prevalence {
                        field,
                        conditions: conditions.clone(),
                    },
                    false,
                )
            }
            Command::Anomaly { .. } => {
                let is_iqr = self
                    .anomaly_iqr_flags
                    .get(self.anomaly_idx)
                    .copied()
                    .unwrap_or(false);
                self.anomaly_idx += 1;
                (PostPipeStage::Command(cmd.clone()), is_iqr)
            }
            other => (PostPipeStage::Command(other.clone()), false),
        }
    }
    fn resolve_field(&self, field: &str) -> String {
        if self.time_bucket_aliases.contains(field) {
            return "_time_bucket_ms".to_string();
        }
        if self.derived_fields.contains(field) {
            return field.to_string();
        }
        if let Some(alias) = self.agg_alias_by_call.get(field) {
            return alias.clone();
        }
        map_udm_to_ocsf_field_for_class(field, self.class_uid_hint).into_owned()
    }

    /// When a pre-aggregation projection or grouping references a ClickHouse legacy scalar
    /// prevalence column alias (`prevalence_dest_ip`, `prevalence_dest_domain`,
    /// `prevalence_process_hash`), coalesce the canonical `nano-spool` column with the legacy
    /// column name so legacy/migrated segments never project NULLs while new segments read their
    /// stamped columns directly.
    fn materialize_legacy_prevalence_alias_if_needed(
        &mut self,
        raw_field: &str,
        stages: &mut Vec<PipeStage>,
    ) -> String {
        let trimmed = raw_field.trim();
        let resolved = self.resolve_field(raw_field);
        if !self.post_aggregation
            && !self.derived_fields.contains(trimmed)
            && !self.derived_fields.contains(resolved.as_str())
        {
            if matches!(
                trimmed,
                "prevalence_dest_ip" | "prevalence_dest_domain" | "prevalence_process_hash"
            ) && resolved != trimmed
            {
                stages.push(PipeStage::Eval {
                    target: resolved.clone(),
                    expr: EvalExpr::FuncCall {
                        name: "coalesce".to_string(),
                        args: vec![
                            EvalExpr::Field(resolved.clone()),
                            EvalExpr::Field(trimmed.to_string()),
                        ],
                    },
                });
                self.derived_fields.insert(resolved.clone());
            } else if trimmed.eq_ignore_ascii_case("action") && resolved == "action" {
                // Empirical RC-4: native OCSF `action` takes priority over legacy UDM
                // `activity_name`, while still coalescing `activity_name` for sources that
                // only populate `activity_name` (e.g. `conduit_proxy`, `windows_sysmon`).
                stages.push(PipeStage::Eval {
                    target: resolved.clone(),
                    expr: EvalExpr::FuncCall {
                        name: "coalesce".to_string(),
                        args: vec![
                            EvalExpr::Field("action".to_string()),
                            EvalExpr::Field("activity_name".to_string()),
                        ],
                    },
                });
                self.derived_fields.insert(resolved.clone());
            }
        }
        resolved
    }

    fn materialize_legacy_prevalence_aliases_for_aggs(
        &mut self,
        aggs: &[Aggregation],
        stages: &mut Vec<PipeStage>,
    ) {
        for agg in aggs {
            if let Some(ref f) = agg.field {
                let _ = self.materialize_legacy_prevalence_alias_if_needed(f, stages);
            }
        }
    }

    fn resolve_sort_field(&self, field: &str) -> String {
        if self.time_bucket_aliases.contains(field) {
            return "_time_bucket_ms".to_string();
        }
        if let Some(alias) = self.agg_alias_by_call.get(field) {
            return alias.clone();
        }
        self.resolve_field(field)
    }

    fn resolve_filter_fields<'a>(&self, field: &'a str, in_where: bool) -> Vec<Cow<'a, str>> {
        if self.time_bucket_aliases.contains(field) {
            return vec![Cow::Borrowed("_time_bucket_ms")];
        }
        if in_where && self.derived_fields.contains(field) {
            return vec![Cow::Borrowed(field)];
        }
        if self.derived_fields.contains(field) {
            return vec![Cow::Borrowed(field)];
        }
        if let Some(alias) = self.agg_alias_by_call.get(field) {
            return vec![Cow::Owned(alias.clone())];
        }
        udm_filter_candidate_fields(field, self.class_uid_hint)
    }

    fn register_stats_outputs(&mut self, aggs: &[AggSpec], by: &[String]) {
        for g in by {
            self.derived_fields.insert(g.clone());
        }
        for a in aggs {
            self.derived_fields.insert(a.alias.clone());
        }
    }

    fn register_timechart_outputs(
        &mut self,
        aggs: &[AggSpec],
        by: &[String],
        bucket_alias: Option<&str>,
    ) {
        self.derived_fields.insert("_time_bucket_ms".to_string());
        self.time_bucket_aliases
            .insert("_time_bucket_ms".to_string());
        self.time_bucket_aliases.insert("time_bucket".to_string());
        self.time_bucket_aliases.insert("_time".to_string());
        self.time_bucket_aliases.insert("timestamp".to_string());
        if let Some(alias) = bucket_alias {
            self.time_bucket_aliases.insert(alias.to_string());
        }
        self.register_stats_outputs(aggs, by);
    }

    fn compile_search_expr(
        &self,
        expr: &SearchExpr,
        in_where: bool,
    ) -> Result<FilterExpr, String> {
        match expr {
            SearchExpr::Keyword(kw) => {
                let t = kw.trim();
                if t.is_empty() || t.chars().all(|c| c == '*') {
                    Ok(FilterExpr::True)
                } else {
                    let stripped = t.trim_matches('*');
                    if stripped.is_empty() {
                        Ok(FilterExpr::True)
                    } else if !stripped.contains(['*', '?'])
                        && uuid::Uuid::parse_str(stripped).is_ok()
                    {
                        // Empirical RC-1: match UI-displayed `_id` (UUIDv8) directly alongside
                        // full-text keyword scan so segments whose `metadata.uid` holds a vendor
                        // ID are never pruned when searching a copied event ID.
                        Ok(FilterExpr::Or(vec![
                            FilterExpr::Compare {
                                field: "_id".to_string(),
                                op: CmpOp::Eq,
                                value: stripped.to_string(),
                            },
                            FilterExpr::Keyword(stripped.to_string()),
                        ]))
                    } else {
                        Ok(FilterExpr::Keyword(stripped.to_string()))
                    }
                }
            }
            SearchExpr::FieldFilter { field, op, value } => {
                self.compile_field_filter(field, *op, value, in_where)
            }
            SearchExpr::InList {
                field,
                values,
                negated,
            } => {
                if values.is_empty() {
                    return Ok(if *negated {
                        FilterExpr::True
                    } else {
                        FilterExpr::Not(Box::new(FilterExpr::True))
                    });
                }
                // NAN-5271 E / WS6 Fix 4d: OCSF concept value parity for `action IN (deny, ...)`
                // matching `nanosiem_core::schema::ocsf_predicates::npl_value_concept` 1:1.
                if !self.derived_fields.contains(field) {
                    let mut concepts: Vec<nanosiem_core::schema::ocsf_predicates::Concept> =
                        Vec::new();
                    let mut rest: Vec<&CoreValue> = Vec::new();
                    for val in values {
                        if let CoreValue::String(s) = val {
                            if let Some(concept) =
                                nanosiem_core::schema::ocsf_predicates::npl_value_concept(field, s)
                            {
                                if !concepts.contains(&concept) {
                                    concepts.push(concept);
                                }
                                continue;
                            }
                        }
                        rest.push(val);
                    }
                    if !concepts.is_empty() {
                        let mut branches: Vec<FilterExpr> = concepts
                            .into_iter()
                            .filter_map(concept_to_filter_expr)
                            .collect();
                        if !rest.is_empty() {
                            let candidates = self.resolve_filter_fields(field, in_where);
                            for val in rest {
                                for cand in &candidates {
                                    branches.push(compile_single_field_exact_eq(
                                        cand.as_ref(),
                                        val,
                                    )?);
                                }
                            }
                        }
                        let positive = combine_or(branches);
                        return Ok(if *negated {
                            FilterExpr::Not(Box::new(positive))
                        } else {
                            positive
                        });
                    }
                }
                let candidates = self.resolve_filter_fields(field, in_where);
                let mut branches = Vec::with_capacity(values.len() * candidates.len());
                for val in values {
                    for cand in &candidates {
                        branches.push(compile_single_field_exact_eq(cand.as_ref(), val)?);
                    }
                }
                let positive = combine_or(branches);
                if *negated {
                    Ok(FilterExpr::Not(Box::new(positive)))
                } else {
                    Ok(positive)
                }
            }
            SearchExpr::And(l, r) => {
                let left = self.compile_search_expr(l, in_where)?;
                let right = self.compile_search_expr(r, in_where)?;
                Ok(combine_and(vec![left, right]))
            }
            SearchExpr::Or(l, r) => {
                let left = self.compile_search_expr(l, in_where)?;
                let right = self.compile_search_expr(r, in_where)?;
                Ok(combine_or(vec![left, right]))
            }
            SearchExpr::Not(inner) => {
                let compiled = self.compile_search_expr(inner, in_where)?;
                Ok(FilterExpr::Not(Box::new(compiled)))
            }
            SearchExpr::Group(inner) => self.compile_search_expr(inner, in_where),
            SearchExpr::BooleanFunction(fn_expr) => {
                self.compile_boolean_function(fn_expr, in_where)
            }
            SearchExpr::FunctionFilter {
                function,
                op,
                value,
            } => self.compile_function_filter(function, *op, value, in_where),
            SearchExpr::FieldFunctionFilter {
                field,
                op,
                function,
            } => self.compile_field_function_filter(field, *op, function, in_where),
            SearchExpr::LiteralComparison { left, op, right } => {
                Ok(eval_literal_comparison(left, *op, right))
            }
            SearchExpr::EvalPredicate(eval_expr) => {
                self.compile_eval_predicate(eval_expr, in_where)
            }
            SearchExpr::IocMatch {
                values,
                feed,
                lookup,
            } => {
                let mut resolved_strings: Vec<String> = values
                    .iter()
                    .map(value_to_canonical_string)
                    .filter(|s| !s.is_empty())
                    .collect();
                if resolved_strings.is_empty() {
                    if let Some(fd) = feed {
                        if let Some(dir) = resolve_enrichment_feeds_dir_from_env() {
                            let loaded = load_ioc_values_from_feeds_dir(
                                &dir,
                                &fd.name,
                                &fd.arg,
                            );
                            if !loaded.is_empty() {
                                resolved_strings = loaded;
                            }
                        }
                    }
                }
                if resolved_strings.is_empty() {
                    if lookup.is_some() {
                        // Defer cleanly to post-pipeline / lookup resolution instead of hard-failing.
                        return Err(
                            "IOC lookup source deferred to post-pipeline lookup resolution"
                                .to_string(),
                        );
                    }
                    // Unknown, empty, or rejected (e.g. path-traversal) IOC feed matches 0 rows in
                    // O(1) without ever triggering a full-table scan into post-pipeline!
                    return Ok(FilterExpr::Not(Box::new(FilterExpr::True)));
                }
                Ok(build_ioc_match_filter(resolved_strings))
            }
            SearchExpr::InSubsearch { .. } => {
                Err("Subsearch `IN [...]` requires pre-resolution or post-pipeline".to_string())
            }
        }
    }

    fn compile_field_filter(
        &self,
        field: &str,
        op: Comparator,
        value: &CoreValue,
        in_where: bool,
    ) -> Result<FilterExpr, String> {
        // NAN-5271 E / WS6 Fix 4d: OCSF concept value parity for `action=deny|allow|...`
        // matching ClickHouse `OcsfProfile` (`ocsf_predicates::npl_value_concept`) 1:1.
        if !self.derived_fields.contains(field) {
            if let CoreValue::String(s) = value {
                if let Some(concept) =
                    nanosiem_core::schema::ocsf_predicates::npl_value_concept(field, s)
                {
                    if let Some(pred) = concept_to_filter_expr(concept) {
                        match op {
                            Comparator::Eq => return Ok(pred),
                            Comparator::Ne => return Ok(FilterExpr::Not(Box::new(pred))),
                            _ => {}
                        }
                    }
                }
            }
        }
        let candidates = self.resolve_filter_fields(field, in_where);
        if candidates.len() == 1 {
            return compile_single_field_cmp(candidates[0].as_ref(), op, value);
        }

        let is_negated = matches!(
            op,
            Comparator::Ne
                | Comparator::NotRegex
                | Comparator::NotLike
                | Comparator::NotContains
                | Comparator::NotStartsWith
                | Comparator::NotEndsWith
        );

        let mut parts = Vec::with_capacity(candidates.len());
        for cand in candidates {
            parts.push(compile_single_field_cmp(cand.as_ref(), op, value)?);
        }
        if is_negated {
            Ok(combine_and(parts))
        } else {
            Ok(combine_or(parts))
        }
    }

    fn compile_boolean_function(
        &self,
        expr: &EvalExpression,
        in_where: bool,
    ) -> Result<FilterExpr, String> {
        let EvalExpression::FunctionCall { name, args } = expr else {
            return Err(format!("Unsupported boolean predicate expression: {expr:?}"));
        };
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "isnull" | "is_null" => {
                let field = extract_field_arg(args.first())?;
                let cands = self.resolve_filter_fields(field, in_where);
                let parts = cands
                    .into_iter()
                    .map(|c| FilterExpr::Compare {
                        field: c.into_owned(),
                        op: CmpOp::Eq,
                        value: String::new(),
                    })
                    .collect();
                Ok(combine_and(parts))
            }
            "isnotnull" | "is_not_null" | "exists" => {
                let field = extract_field_arg(args.first())?;
                let cands = self.resolve_filter_fields(field, in_where);
                let parts = cands
                    .into_iter()
                    .map(|c| FilterExpr::Compare {
                        field: c.into_owned(),
                        op: CmpOp::Neq,
                        value: String::new(),
                    })
                    .collect();
                Ok(combine_or(parts))
            }
            "like" => {
                let field = extract_field_arg(args.first())?;
                let pat = extract_string_arg(args.get(1))?;
                self.compile_field_filter(
                    field,
                    Comparator::Like,
                    &CoreValue::String(pat),
                    in_where,
                )
            }
            "match" | "regex_match" => {
                let field = extract_field_arg(args.first())?;
                let pat = extract_string_arg(args.get(1))?;
                // Match ClickHouse `match()`, `docs/user-guide/search.md:449`, Gear-1 eval,
                // and Gear-2 DuckDB: `match(field, "re")` is case-sensitive unless the
                // pattern explicitly opts in with `(?i)`.
                let candidates = self.resolve_filter_fields(field, in_where);
                let mut branches = Vec::with_capacity(candidates.len());
                for c in candidates {
                    branches.push(FilterExpr::Compare {
                        field: c.into_owned(),
                        op: CmpOp::Regex,
                        value: pat.clone(),
                    });
                }
                Ok(if branches.len() == 1 {
                    branches.pop().unwrap()
                } else {
                    FilterExpr::Or(branches)
                })
            }
            "in" => {
                let field = extract_field_arg(args.first())?;
                let vals: Result<Vec<CoreValue>, String> = args[1..]
                    .iter()
                    .map(|a| match a {
                        EvalExpression::Literal(v) => Ok(v.clone()),
                        EvalExpression::Field(f) => Ok(CoreValue::String(f.clone())),
                        other => Err(format!("Unsupported value in `in(...)`: {other:?}")),
                    })
                    .collect();
                let list_expr = SearchExpr::InList {
                    field: field.to_string(),
                    values: vals?,
                    negated: false,
                };
                self.compile_search_expr(&list_expr, in_where)
            }
            "searchmatch" => {
                let text = extract_string_arg(args.first())?;
                let inner = parse_query(&text).map_err(|e| e.message)?;
                match inner {
                    Query::Search(se) => self.compile_search_expr(&se, in_where),
                    Query::Piped { .. } => Err("`searchmatch` cannot contain pipe stages".into()),
                }
            }
            "cidrmatch" | "cidr_match" => {
                // Support both `cidrmatch("10.0.0.0/8", src_ip)` (SPL order) and
                // `cidr_match(src_ip, "10.0.0.0/8", ...)` (`IN CIDR(...)` order).
                if args.len() < 2 {
                    return Err("`cidrmatch` requires at least 2 arguments".to_string());
                }
                let (field, cidrs): (&str, Vec<String>) = match (&args[0], &args[1]) {
                    (EvalExpression::Literal(v), EvalExpression::Field(f)) => {
                        (f.as_str(), vec![value_to_canonical_string(v)])
                    }
                    (EvalExpression::Field(f), _) => {
                        let mut cs = Vec::new();
                        for a in &args[1..] {
                            cs.push(extract_string_arg(Some(a))?);
                        }
                        (f.as_str(), cs)
                    }
                    _ => return Err("Invalid `cidrmatch` arguments".to_string()),
                };
                let target = self.resolve_field(field);
                let mut branches = Vec::new();
                for cidr in cidrs {
                    branches.push(ip_cidr_to_filter(&target, &cidr)?);
                }
                Ok(combine_or(branches))
            }
            "is_private_ip" | "isprivateip" | "is_rfc1918" => {
                let field = self.resolve_field(extract_field_arg(args.first())?);
                let mut branches = vec![
                    ip_cidr_to_filter(&field, "10.0.0.0/8")?,
                    ip_cidr_to_filter(&field, "172.16.0.0/12")?,
                    ip_cidr_to_filter(&field, "192.168.0.0/16")?,
                    ip_cidr_to_filter(&field, "127.0.0.0/8")?,
                ];
                if is_ip_field(&field) {
                    branches.push(ip_cidr_to_filter(&field, "::1/128")?);
                    branches.push(ip_cidr_to_filter(&field, "fc00::/7")?);
                    branches.push(ip_cidr_to_filter(&field, "fe80::/10")?);
                } else {
                    branches.push(FilterExpr::Compare {
                        field,
                        op: CmpOp::RegexIgnoreCase,
                        value: PRIVATE_IPV6_REGEX.to_string(),
                    });
                }
                Ok(combine_or(branches))
            }
            "is_public_ip" | "ispublicip" => {
                let field = self.resolve_field(extract_field_arg(args.first())?);
                if is_ip_field(&field) {
                    Ok(FilterExpr::And(vec![
                        combine_or(vec![
                            ip_cidr_to_filter(&field, "0.0.0.0/0")?,
                            ip_cidr_to_filter(&field, "::/0")?,
                        ]),
                        FilterExpr::Not(Box::new(combine_or(vec![
                            ip_cidr_to_filter(&field, "10.0.0.0/8")?,
                            ip_cidr_to_filter(&field, "172.16.0.0/12")?,
                            ip_cidr_to_filter(&field, "192.168.0.0/16")?,
                            ip_cidr_to_filter(&field, "127.0.0.0/8")?,
                            ip_cidr_to_filter(&field, "169.254.0.0/16")?,
                            ip_cidr_to_filter(&field, "0.0.0.0/8")?,
                            ip_cidr_to_filter(&field, "::1/128")?,
                            ip_cidr_to_filter(&field, "::/128")?,
                            ip_cidr_to_filter(&field, "fc00::/7")?,
                            ip_cidr_to_filter(&field, "fe80::/10")?,
                            ip_cidr_to_filter(&field, "ff00::/8")?,
                            ip_cidr_to_filter(&field, "2001:db8::/32")?,
                        ]))),
                    ]))
                } else {
                    Ok(FilterExpr::And(vec![
                        FilterExpr::Compare {
                            field: field.clone(),
                            op: CmpOp::Neq,
                            value: String::new(),
                        },
                        FilterExpr::Not(Box::new(combine_or(vec![
                            FilterExpr::Compare {
                                field: field.clone(),
                                op: CmpOp::Regex,
                                value: PRIVATE_IPV4_REGEX.to_string(),
                            },
                            FilterExpr::Compare {
                                field,
                                op: CmpOp::RegexIgnoreCase,
                                value: NON_PUBLIC_IPV6_REGEX.to_string(),
                            },
                        ]))),
                    ]))
                }
            }
            "not" => {
                if args.len() != 1 {
                    return Err("`not()` requires 1 argument".to_string());
                }
                Ok(FilterExpr::Not(Box::new(
                    self.compile_eval_predicate(&args[0], in_where)?,
                )))
            }
            "is_loopback" | "isloopback" => {
                let field = self.resolve_field(extract_field_arg(args.first())?);
                if is_ip_field(&field) {
                    Ok(combine_or(vec![
                        ip_cidr_to_filter(&field, "127.0.0.0/8")?,
                        FilterExpr::Compare {
                            field,
                            op: CmpOp::Eq,
                            value: "::1".to_string(),
                        },
                    ]))
                } else {
                    Ok(combine_or(vec![
                        FilterExpr::Compare {
                            field: field.clone(),
                            op: CmpOp::Regex,
                            value: r"^127\.".to_string(),
                        },
                        FilterExpr::Compare {
                            field,
                            op: CmpOp::Eq,
                            value: "::1".to_string(),
                        },
                    ]))
                }
            }
            other => Err(format!(
                "Boolean function `{other}()` deferred to post-pipeline"
            )),
        }
    }

    fn compile_function_filter(
        &self,
        function: &EvalExpression,
        op: Comparator,
        value: &CoreValue,
        in_where: bool,
    ) -> Result<FilterExpr, String> {
        let EvalExpression::FunctionCall { name, args } = function else {
            return Err(format!("Unsupported function filter: {function:?}"));
        };
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "lower" | "upper" => {
                let field = extract_field_arg(args.first())?;
                match op {
                    Comparator::Eq | Comparator::Ne => {
                        // T1.6: Gear-1 `CmpOp::Eq` / `CmpOp::Neq` are already case-insensitive
                        // literal comparisons and restore `BinaryFuse8` + `DictLut` pruning!
                        let s = value_to_canonical_string(value);
                        let s_lower = s.to_lowercase();
                        let is_neg = matches!(op, Comparator::Ne);
                        let candidates = self.resolve_filter_fields(field, in_where);
                        let mut parts = Vec::with_capacity(candidates.len());
                        for cand in candidates {
                            let c = cand.as_ref();
                            if is_ip_field(c) && parse_ip_cidr(&s).is_some() {
                                let pat = format!("(?i)^{}$", escape_regex_literal(&s));
                                let expr = FilterExpr::Compare {
                                    field: c.to_string(),
                                    op: CmpOp::RegexIgnoreCase,
                                    value: pat,
                                };
                                parts.push(if is_neg {
                                    FilterExpr::Not(Box::new(expr))
                                } else {
                                    expr
                                });
                            } else {
                                parts.push(FilterExpr::Compare {
                                    field: c.to_string(),
                                    op: if is_neg { CmpOp::Neq } else { CmpOp::Eq },
                                    value: s_lower.clone(),
                                });
                            }
                        }
                        Ok(if is_neg {
                            combine_and(parts)
                        } else {
                            combine_or(parts)
                        })
                    }
                    Comparator::Contains | Comparator::NotContains => {
                        let s = value_to_canonical_string(value);
                        let is_neg = matches!(op, Comparator::NotContains);
                        let candidates = self.resolve_filter_fields(field, in_where);
                        let mut parts = Vec::with_capacity(candidates.len());
                        for cand in candidates {
                            let expr = FilterExpr::Compare {
                                field: cand.into_owned(),
                                op: CmpOp::ContainsIgnoreCase,
                                value: s.clone(),
                            };
                            parts.push(if is_neg {
                                FilterExpr::Not(Box::new(expr))
                            } else {
                                expr
                            });
                        }
                        Ok(if is_neg {
                            combine_and(parts)
                        } else {
                            combine_or(parts)
                        })
                    }
                    Comparator::StartsWith => {
                        let s = value_to_canonical_string(value);
                        let pat = format!("^{}", escape_regex_literal(&s));
                        self.compile_field_filter(
                            field,
                            Comparator::Regex,
                            &CoreValue::Regex(format!("(?i){pat}")),
                            in_where,
                        )
                    }
                    Comparator::EndsWith => {
                        let s = value_to_canonical_string(value);
                        let pat = format!("{}$", escape_regex_literal(&s));
                        self.compile_field_filter(
                            field,
                            Comparator::Regex,
                            &CoreValue::Regex(format!("(?i){pat}")),
                            in_where,
                        )
                    }
                    _ => Err(format!(
                        "Ordered/pattern filter `{lower}({field}) {} ...` pushed to Gear-2 DuckDB",
                        op.as_str()
                    )),
                }
            }
            "is_private_ip" | "isprivateip" | "is_rfc1918" | "is_public_ip" | "ispublicip"
            | "is_loopback" | "isloopback" | "cidrmatch" | "cidr_match" => {
                let rhs_bool = match value {
                    CoreValue::Bool(b) => Some(*b),
                    CoreValue::Number(n) if (*n - 1.0).abs() < f64::EPSILON => Some(true),
                    CoreValue::Number(n) if *n == 0.0 => Some(false),
                    CoreValue::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                        "true" | "1" => Some(true),
                        "false" | "0" => Some(false),
                        _ => None,
                    },
                    _ => None,
                };
                let Some(rhs) = rhs_bool else {
                    return Err(format!(
                        "Non-boolean comparison `{lower}(...) {} ...` deferred to post-pipeline",
                        op.as_str()
                    ));
                };
                let want_true = match op {
                    Comparator::Eq => rhs,
                    Comparator::Ne => !rhs,
                    _ => {
                        return Err(format!(
                            "Ordered comparison `{lower}(...) {} ...` deferred to post-pipeline",
                            op.as_str()
                        ));
                    }
                };
                let base = self.compile_boolean_function(function, in_where)?;
                Ok(if want_true {
                    base
                } else {
                    FilterExpr::Not(Box::new(base))
                })
            }
            "len" | "length" => {
                if args.len() != 1 {
                    return Err("`len()` requires 1 argument".to_string());
                }
                let field = extract_field_arg(args.first())?;
                let rhs_num = match value {
                    CoreValue::Number(n) if n.is_finite() => *n,
                    CoreValue::String(s) => s
                        .trim()
                        .parse::<f64>()
                        .ok()
                        .filter(|n| n.is_finite())
                        .ok_or_else(|| format!("Non-numeric `len()` comparison `{s}`"))?,
                    _ => {
                        return Err(
                            "Non-numeric `len()` comparison deferred to post-pipeline".to_string()
                        );
                    }
                };
                let cmp_op = match op {
                    Comparator::Eq => CmpOp::Eq,
                    Comparator::Ne => CmpOp::Neq,
                    Comparator::Gt => CmpOp::Gt,
                    Comparator::Gte => CmpOp::Gte,
                    Comparator::Lt => CmpOp::Lt,
                    Comparator::Lte => CmpOp::Lte,
                    _ => {
                        return Err(format!(
                            "Unsupported `len()` comparator `{}` deferred to post-pipeline",
                            op.as_str()
                        ));
                    }
                };
                let candidates = self.resolve_filter_fields(field, in_where);
                let mut parts = Vec::with_capacity(candidates.len());
                for cand in candidates {
                    let f = compile_len_cmp_filter(cand.as_ref(), &cmp_op, rhs_num).ok_or_else(
                        || {
                            format!(
                                "`len({field}) {} {rhs_num}` outside native length filter bound",
                                op.as_str()
                            )
                        },
                    )?;
                    parts.push(f);
                }
                if matches!(op, Comparator::Ne) {
                    Ok(combine_and(parts))
                } else {
                    Ok(combine_or(parts))
                }
            }
            other => Err(format!(
                "Filter function `{other}()` deferred to post-pipeline"
            )),
        }
    }

    fn emit_eval_bool_where_filter(&self, bool_expr: EvalExpr) -> FilterExpr {
        let idx = self.field_cmp_idx.get();
        self.field_cmp_idx.set(idx + 1);
        let col = format!("__nano_where_f{idx}");
        self.field_cmp_evals.borrow_mut().push(PipeStage::Eval {
            target: col.clone(),
            expr: EvalExpr::FuncCall {
                name: "if".to_string(),
                args: vec![
                    bool_expr,
                    EvalExpr::StrLit("true".to_string()),
                    EvalExpr::StrLit("false".to_string()),
                ],
            },
        });
        FilterExpr::Compare {
            field: col,
            op: CmpOp::Eq,
            value: "true".to_string(),
        }
    }

    fn compile_field_function_filter(
        &self,
        field: &str,
        op: Comparator,
        function: &EvalExpression,
        in_where: bool,
    ) -> Result<FilterExpr, String> {
        if let Some(ts_ms) = eval_constant_time_expr(function, self.now_ms) {
            return self.compile_field_filter(
                field,
                op,
                &CoreValue::Number(ts_ms as f64),
                in_where,
            );
        }
        if let EvalExpression::Literal(v) = function {
            return self.compile_field_filter(field, op, v, in_where);
        }
        // R3-a4-6 + T2.1: field-to-field (`a > b`, `a = b`) and field-to-expression
        // (`traffic.bytes_out > traffic.bytes_in * 2`) comparisons lower cleanly into an internal
        // `__nano_where_f{idx}` eval + `Where` filter so Gear-1 fused prefix / streaming scan
        // runs them with zero DuckDB / post-pipeline escalation!
        let bin = match op {
            Comparator::Eq => Some(BinOp::Eq),
            Comparator::Ne => Some(BinOp::Neq),
            Comparator::Gt => Some(BinOp::Gt),
            Comparator::Gte => Some(BinOp::Gte),
            Comparator::Lt => Some(BinOp::Lt),
            Comparator::Lte => Some(BinOp::Lte),
            Comparator::Contains => Some(BinOp::Contains),
            Comparator::Like => Some(BinOp::Like),
            _ => None,
        };
        if let Some(bin) = bin {
            if let Ok(rhs_eval) = self.compile_eval_expr(function) {
                let lhs_eval = self.compile_eval_expr(&EvalExpression::Field(field.to_string()))?;
                return Ok(self.emit_eval_bool_where_filter(EvalExpr::Binary {
                    op: bin,
                    left: Box::new(lhs_eval),
                    right: Box::new(rhs_eval),
                }));
            }
        }
        Err(format!(
            "Dynamic right-hand side expression in `{field} {} ...` deferred to post-pipeline",
            op.as_str()
        ))
    }

    fn compile_eval_predicate(
        &self,
        expr: &EvalExpression,
        in_where: bool,
    ) -> Result<FilterExpr, String> {
        match expr {
            EvalExpression::BinaryOp { left, op, right } => match op {
                BinaryOperator::And => Ok(combine_and(vec![
                    self.compile_eval_predicate(left, in_where)?,
                    self.compile_eval_predicate(right, in_where)?,
                ])),
                BinaryOperator::Or => Ok(combine_or(vec![
                    self.compile_eval_predicate(left, in_where)?,
                    self.compile_eval_predicate(right, in_where)?,
                ])),
                BinaryOperator::Eq
                | BinaryOperator::Ne
                | BinaryOperator::Gt
                | BinaryOperator::Lt
                | BinaryOperator::Gte
                | BinaryOperator::Lte
                | BinaryOperator::Contains
                | BinaryOperator::Like => {
                    let cmp = match op {
                        BinaryOperator::Eq => Comparator::Eq,
                        BinaryOperator::Ne => Comparator::Ne,
                        BinaryOperator::Gt => Comparator::Gt,
                        BinaryOperator::Lt => Comparator::Lt,
                        BinaryOperator::Gte => Comparator::Gte,
                        BinaryOperator::Lte => Comparator::Lte,
                        BinaryOperator::Contains => Comparator::Contains,
                        BinaryOperator::Like => Comparator::Like,
                        _ => unreachable!(),
                    };
                    let direct = match (left.as_ref(), right.as_ref()) {
                        (EvalExpression::Field(f), EvalExpression::Literal(v)) => {
                            self.compile_field_filter(f, cmp, v, in_where)
                        }
                        (EvalExpression::Literal(v), EvalExpression::Field(f)) => {
                            let flipped = match cmp {
                                Comparator::Eq => Some(Comparator::Eq),
                                Comparator::Ne => Some(Comparator::Ne),
                                Comparator::Gt => Some(Comparator::Lt),
                                Comparator::Gte => Some(Comparator::Lte),
                                Comparator::Lt => Some(Comparator::Gt),
                                Comparator::Lte => Some(Comparator::Gte),
                                _ => None,
                            };
                            if let Some(fcmp) = flipped {
                                self.compile_field_filter(f, fcmp, v, in_where)
                            } else {
                                Err("Unsupported flipped comparator".to_string())
                            }
                        }
                        (EvalExpression::Field(f), rhs) => {
                            self.compile_field_function_filter(f, cmp, rhs, in_where)
                        }
                        (fn_expr @ EvalExpression::FunctionCall { .. }, EvalExpression::Literal(v)) => {
                            self.compile_function_filter(fn_expr, cmp, v, in_where)
                        }
                        (EvalExpression::Literal(v), fn_expr @ EvalExpression::FunctionCall { .. }) => {
                            let flipped = match cmp {
                                Comparator::Eq => Some(Comparator::Eq),
                                Comparator::Ne => Some(Comparator::Ne),
                                Comparator::Gt => Some(Comparator::Lt),
                                Comparator::Gte => Some(Comparator::Lte),
                                Comparator::Lt => Some(Comparator::Gt),
                                Comparator::Lte => Some(Comparator::Gte),
                                _ => None,
                            };
                            if let Some(fcmp) = flipped {
                                self.compile_function_filter(fn_expr, fcmp, v, in_where)
                            } else {
                                Err("Unsupported flipped function comparator".to_string())
                            }
                        }
                        _ => Err(format!(
                            "Computed eval predicate `{expr:?}` deferred to post-pipeline"
                        )),
                    };
                    if direct.is_ok() {
                        return direct;
                    }
                    // T2.1: General computed `where` comparison (e.g. `bytes_out * 2 > bytes_in`,
                    // `len(a) > len(b)`, `mvcount(x) >= 2`): lower via native `EvalExpr` + `__nano_where_f*`.
                    if in_where {
                        if let Ok(ev) = self.compile_eval_expr(expr) {
                            return Ok(self.emit_eval_bool_where_filter(ev));
                        }
                    }
                    direct
                }
                _ => {
                    if in_where {
                        if let Ok(ev) = self.compile_eval_expr(expr) {
                            return Ok(self.emit_eval_bool_where_filter(ev));
                        }
                    }
                    Err(format!(
                        "Arithmetic predicate `{expr:?}` deferred to post-pipeline"
                    ))
                }
            },
            EvalExpression::FunctionCall { .. } => {
                let direct = self.compile_boolean_function(expr, in_where);
                if direct.is_ok() {
                    return direct;
                }
                if in_where {
                    if let Ok(ev) = self.compile_eval_expr(expr) {
                        return Ok(self.emit_eval_bool_where_filter(ev));
                    }
                }
                direct
            }
            _ => {
                if in_where {
                    if let Ok(ev) = self.compile_eval_expr(expr) {
                        return Ok(self.emit_eval_bool_where_filter(ev));
                    }
                }
                Err(format!(
                    "Eval predicate `{expr:?}` deferred to post-pipeline"
                ))
            }
        }
    }

    /// Try compiling `cmd` into native `nano-spool` Gear-1/Gear-2 `PipeStage`s.
    ///
    /// Returns:
    /// - `Ok(true)` if compiled natively into `stages`
    /// - `Ok(false)` if the command requires pure-Rust post-pipeline execution (`pipes.rs`)
    /// - `Err(msg)` on hard semantic/syntax errors
    fn try_compile_command_native(
        &mut self,
        cmd: &Command,
        stages: &mut Vec<PipeStage>,
        has_explicit_sort: &mut bool,
        has_explicit_limit: &mut bool,
    ) -> Result<bool, String> {
        match cmd {
            Command::Where { condition } => {
                let mark = self.field_cmp_mark();
                match self.compile_search_expr(condition, true) {
                    Ok(expr) => {
                        stages.extend(self.take_field_cmp_evals());
                        if !matches!(expr, FilterExpr::True) {
                            stages.push(PipeStage::Where(expr));
                        }
                    }
                    Err(_) => {
                        self.field_cmp_rollback(mark);
                        return Ok(false);
                    }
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
                if aggregations_need_post_pipeline(aggregations) {
                    return Ok(false);
                }
                self.materialize_legacy_prevalence_aliases_for_aggs(aggregations, stages);
                let by: Vec<String> = group_by
                    .as_ref()
                    .into_iter()
                    .flatten()
                    .map(|g| self.materialize_legacy_prevalence_alias_if_needed(g, stages))
                    .collect();
                let mut disambig = aggregations.clone();
                Aggregation::disambiguate_default_aliases_against(&mut disambig, &by);
                let aggs = self.compile_aggregations(&disambig)?;
                self.register_stats_outputs(&aggs, &by);
                self.post_aggregation = true;
                stages.push(PipeStage::Stats { aggs, by });
            }
            Command::EventStats {
                aggregations,
                group_by,
            } => {
                if aggregations_need_post_pipeline(aggregations) {
                    return Ok(false);
                }
                self.materialize_legacy_prevalence_aliases_for_aggs(aggregations, stages);
                let aggs = self.compile_aggregations(aggregations)?;
                let by: Vec<String> = group_by
                    .as_ref()
                    .into_iter()
                    .flatten()
                    .map(|g| self.materialize_legacy_prevalence_alias_if_needed(g, stages))
                    .collect();
                self.register_stats_outputs(&aggs, &by);
                stages.push(PipeStage::Eventstats { aggs, by });
            }
            Command::Timechart {
                span,
                bins,
                aggregations,
                split_by,
                ..
            } => {
                if aggregations_need_post_pipeline(aggregations) {
                    return Ok(false);
                }
                self.materialize_legacy_prevalence_aliases_for_aggs(aggregations, stages);
                let span_ms = self.resolve_timechart_span_ms(*span, *bins);
                let aggs = self.compile_aggregations(aggregations)?;
                let by: Vec<String> = split_by
                    .iter()
                    .map(|g| self.materialize_legacy_prevalence_alias_if_needed(g, stages))
                    .collect();
                self.register_timechart_outputs(&aggs, &by, None);
                self.post_aggregation = true;
                stages.push(PipeStage::Timechart { span_ms, aggs, by });
            }
            Command::Top {
                field,
                limit,
                by_fields,
                show_percent,
                ..
            } => {
                let mut fields = Vec::with_capacity(1 + by_fields.len());
                fields.push(self.materialize_legacy_prevalence_alias_if_needed(field, stages));
                for bf in by_fields {
                    fields.push(self.materialize_legacy_prevalence_alias_if_needed(bf, stages));
                }
                for f in &fields {
                    self.derived_fields.insert(f.clone());
                }
                self.derived_fields.insert("count".to_string());
                if *show_percent {
                    self.derived_fields.insert("percent".to_string());
                }
                *has_explicit_limit = true;
                self.post_aggregation = true;
                stages.push(PipeStage::Top {
                    limit: *limit,
                    fields,
                    show_percent: *show_percent,
                });
            }
            Command::Rare {
                field,
                limit,
                by_fields,
                ..
            } => {
                let mut fields = Vec::with_capacity(1 + by_fields.len());
                fields.push(self.materialize_legacy_prevalence_alias_if_needed(field, stages));
                for bf in by_fields {
                    fields.push(self.materialize_legacy_prevalence_alias_if_needed(bf, stages));
                }
                for f in &fields {
                    self.derived_fields.insert(f.clone());
                }
                self.derived_fields.insert("count".to_string());
                self.derived_fields.insert("percent".to_string());
                *has_explicit_limit = true;
                self.post_aggregation = true;
                stages.push(PipeStage::Rare {
                    limit: *limit,
                    fields,
                });
            }
            Command::Dedup { fields, .. } => {
                let mapped: Vec<String> = fields
                    .iter()
                    .map(|f| self.materialize_legacy_prevalence_alias_if_needed(f, stages))
                    .collect();
                stages.push(PipeStage::Dedup { fields: mapped });
            }
            Command::Sort { fields, limit } => {
                *has_explicit_sort = true;
                let keys: Vec<SortKey> = fields
                    .iter()
                    .map(|sf| {
                        let _ =
                            self.materialize_legacy_prevalence_alias_if_needed(&sf.field, stages);
                        SortKey {
                            field: self.resolve_sort_field(&sf.field),
                            descending: sf.descending,
                        }
                    })
                    .collect();
                stages.push(PipeStage::Sort(keys));
                if let Some(n) = limit {
                    *has_explicit_limit = true;
                    stages.push(PipeStage::Head(*n));
                }
            }
            Command::Head { count } => {
                *has_explicit_limit = true;
                stages.push(PipeStage::Head(*count));
            }
            Command::Tail { count } => {
                *has_explicit_limit = true;
                if let Some(PipeStage::Sort(keys)) = stages.last_mut() {
                    for k in keys.iter_mut() {
                        k.descending = !k.descending;
                    }
                } else {
                    *has_explicit_sort = true;
                    stages.push(PipeStage::Sort(vec![SortKey {
                        field: "event_time_ms".to_string(),
                        descending: false,
                    }]));
                }
                stages.push(PipeStage::Head(*count));
            }
            Command::Reverse => {
                if let Some(PipeStage::Sort(keys)) = stages.last_mut() {
                    for k in keys.iter_mut() {
                        k.descending = !k.descending;
                    }
                } else {
                    *has_explicit_sort = true;
                    stages.push(PipeStage::Sort(vec![SortKey {
                        field: "event_time_ms".to_string(),
                        descending: false,
                    }]));
                }
            }
            Command::Sample { limit } => {
                *has_explicit_limit = true;
                stages.push(PipeStage::Head(*limit));
            }
            Command::Table { fields } => {
                if fields.len() == 1 && fields[0].name == "*" {
                    return Ok(true);
                }
                let mut renames = Vec::new();
                let mut projected = Vec::with_capacity(fields.len());
                for tf in fields {
                    if tf.name == "*" {
                        continue;
                    }
                    if tf.name.contains('*') {
                        return Ok(false);
                    }
                    let src =
                        self.materialize_legacy_prevalence_alias_if_needed(&tf.name, stages);
                    if let Some(alias) = &tf.alias {
                        if alias != &src {
                            renames.push((src, alias.clone()));
                        }
                        self.derived_fields.insert(alias.clone());
                        projected.push(alias.clone());
                    } else {
                        projected.push(src);
                    }
                }
                if !renames.is_empty() {
                    stages.push(PipeStage::Rename(renames));
                }
                if !projected.is_empty() {
                    stages.push(PipeStage::Table(projected));
                }
            }
            Command::Fields { fields, keep } => {
                if fields.iter().any(|f| f.contains('*')) {
                    return Ok(false);
                }
                let cols: Vec<String> = if *keep {
                    fields
                        .iter()
                        .map(|f| self.materialize_legacy_prevalence_alias_if_needed(f, stages))
                        .collect()
                } else {
                    fields.iter().map(|f| self.resolve_field(f)).collect()
                };
                if !cols.is_empty() {
                    if *keep {
                        stages.push(PipeStage::Table(cols));
                    } else {
                        stages.push(PipeStage::DropColumns(cols));
                    }
                }
            }
            Command::Fillnull { value, fields } => {
                let mapped: Vec<String> = fields
                    .as_ref()
                    .map(|fs| fs.iter().map(|f| self.resolve_field(f)).collect())
                    .unwrap_or_default();
                for f in &mapped {
                    self.derived_fields.insert(f.clone());
                }
                stages.push(PipeStage::FillNull {
                    value: value.clone(),
                    fields: mapped,
                });
            }
            Command::Bin {
                span,
                field,
                alias,
                window_type,
            } => {
                if !matches!(window_type, WindowType::Tumbling) {
                    return Ok(false);
                }
                let (src_field, bin_spec, is_time_bin) = match span {
                    BinSpan::Time(dur) => {
                        let f = field
                            .as_deref()
                            .map(|f| self.resolve_field(f))
                            .unwrap_or_else(|| "event_time_ms".to_string());
                        let ms = (dur.as_millis() as i64).max(1_000);
                        (f, BinSpec::TimeMs(ms), true)
                    }
                    BinSpan::Bins(n) => {
                        let f = field
                            .as_deref()
                            .map(|f| self.resolve_field(f))
                            .unwrap_or_else(|| "event_time_ms".to_string());
                        let ms = self.resolve_timechart_span_ms(
                            std::time::Duration::from_secs(3600),
                            Some(*n),
                        );
                        (f, BinSpec::TimeMs(ms), true)
                    }
                    BinSpan::Numeric(step) => {
                        if !step.is_finite() || *step <= 0.0 {
                            return Ok(false);
                        }
                        let Some(raw_f) = field.as_deref() else {
                            return Ok(false);
                        };
                        (self.resolve_field(raw_f), BinSpec::Numeric(*step), false)
                    }
                };
                let out_col = alias.clone().unwrap_or_else(|| {
                    if is_time_bin
                        && matches!(
                            src_field.as_str(),
                            "event_time_ms" | "time" | "_time" | "timestamp"
                        )
                    {
                        "time_bucket".to_string()
                    } else {
                        src_field.clone()
                    }
                });
                self.derived_fields.insert(out_col.clone());
                if is_time_bin
                    && matches!(
                        src_field.as_str(),
                        "event_time_ms" | "time" | "_time" | "timestamp"
                    )
                {
                    self.time_bucket_aliases.insert(out_col.clone());
                }
                stages.push(PipeStage::Bin {
                    field: src_field,
                    span: bin_spec,
                    alias: alias.clone(),
                });
            }
            Command::Rex {
                field,
                pattern,
                mode,
            } => {
                let src_field = field
                    .as_deref()
                    .map(|f| self.resolve_field(f))
                    .unwrap_or_else(|| "message".to_string());
                let (effective_pat, sed_replacement) = match mode {
                    RexMode::Extract => (pattern.as_str(), None),
                    RexMode::Sed {
                        pattern: sed_pat,
                        replacement,
                    } => (sed_pat.as_str(), Some(replacement.clone())),
                };
                // Enforce the exact same ReDoS length + quantifier + 1 MiB RegexBuilder guards as `pipes.rs`!
                super::pipes::validate_rex_pattern_safety(effective_pat)?;
                compile_cached_rex_regex(effective_pat).map_err(|e| format!("Invalid `rex` regex: {e}"))?;

                let max_match = self
                    .rex_max_matches
                    .get(self.rex_idx)
                    .copied()
                    .flatten()
                    .unwrap_or(1);
                self.rex_idx += 1;

                if sed_replacement.is_some() {
                    self.derived_fields.insert(src_field.clone());
                } else {
                    let cap_names = extract_rex_capture_names(effective_pat);
                    if cap_names.is_empty() {
                        self.derived_fields.insert("rex_matches".to_string());
                    } else {
                        for name in cap_names {
                            self.derived_fields.insert(name);
                        }
                    }
                }
                stages.push(PipeStage::Rex {
                    field: src_field,
                    pattern: effective_pat.to_string(),
                    sed_replacement,
                    max_match,
                });
            }
            Command::Rename { mappings } => {
                let mut pairs = Vec::with_capacity(mappings.len());
                for m in mappings {
                    let from = self.resolve_field(&m.from);
                    let to = m.to.clone();
                    self.derived_fields.insert(to.clone());
                    pairs.push((from, to));
                }
                if !pairs.is_empty() {
                    stages.push(PipeStage::Rename(pairs));
                }
            }
            Command::Eval { assignments } => {
                if assignments
                    .iter()
                    .any(|a| eval_expr_needs_post_pipeline(&a.expression))
                {
                    return Ok(false);
                }
                let mut compiled_evals = Vec::with_capacity(assignments.len());
                let mut newly_derived: Vec<String> = Vec::new();
                for a in assignments {
                    match self.compile_eval_expr(&a.expression) {
                        Ok(expr) => {
                            if self.derived_fields.insert(a.field.clone()) {
                                newly_derived.push(a.field.clone());
                            }
                            compiled_evals.push((a.field.clone(), expr));
                        }
                        Err(_) => {
                            for name in newly_derived {
                                self.derived_fields.remove(&name);
                            }
                            return Ok(false);
                        }
                    }
                }
                for (target, expr) in compiled_evals {
                    stages.push(PipeStage::Eval { target, expr });
                }
            }
            Command::Prevalence { conditions, .. } => {
                // Lower ALL `| prevalence` forms (bare, positional field, and filtered
                // `| prevalence <conditions>`) directly into native Gear-1
                // `PipeStage::Prevalence { field, conditions }` — zero 50k post-pipeline cap,
                // exact per-kind evaluation across all 8 entity kinds.
                let captured = self
                    .prevalence_fields
                    .get(self.prevalence_idx)
                    .cloned()
                    .flatten();
                self.prevalence_idx += 1;

                let field = captured.map(|explicit| self.resolve_field(&explicit));
                let stage_conditions = conditions
                    .iter()
                    .map(lower_prevalence_condition)
                    .collect::<Vec<_>>();
                stages.push(PipeStage::Prevalence {
                    field,
                    conditions: stage_conditions,
                });

                for &col in PREVALENCE_OUTPUT_COLS {
                    self.derived_fields.insert(col.to_string());
                }
            }
            Command::ResolveIdentity { .. } => {
                // Route `| resolve_identity` / `| resolve-identity` to post-pipeline (`pipes.rs`),
                // where live IP/host/user identity lease resolution runs cleanly without requiring
                // a pre-registered in-memory DuckDB `identity` table.
                return Ok(false);
            }
            Command::Output { .. }
            | Command::Asset { .. }
            | Command::Tree { .. }
            | Command::Cloud { .. }
            | Command::Lateral { .. }
            | Command::Retro { .. }
            | Command::Baseline { .. }
            | Command::Services
            | Command::Service { .. }
            | Command::Trace { .. }
            | Command::Metric { .. } => {
                // Handled by view/marker dispatchers in `backend.rs` + `cutover.rs` (or sink no-op).
            }
            _ => {
                // Delegate every other pipe stage (`streamstats`, `rex`, `spath`, `mvexpand`,
                // `fillnull`, `transaction`, `sequence`, `funnel`, `anomaly`, `join`, `append`,
                // `format`, `return`, `risk`, `lookup`, `inputlookup`, `bin`, `ai`) to `pipes.rs`!
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn resolve_timechart_span_ms(&self, span: std::time::Duration, bins: Option<u32>) -> i64 {
        if let Some(bin_count) = bins {
            if let (Some(s), Some(e)) = (self.start_ms, self.end_ms) {
                if let (Some(sdt), Some(edt)) = (
                    DateTime::<Utc>::from_timestamp_millis(s),
                    DateTime::<Utc>::from_timestamp_millis(e),
                ) {
                    let tr = TimeRange {
                        start: sdt,
                        end: edt,
                    };
                    let dur = round_span_for_bins(&tr, bin_count);
                    return (dur.as_millis() as i64).max(1_000);
                }
            }
        }
        let ms = span.as_millis() as i64;
        if ms <= 0 {
            3_600_000
        } else {
            ms
        }
    }

    fn try_compile_count_eval_filter(&self, expr: &EvalExpression) -> Result<FilterExpr, String> {
        // T2.3: Reuse the full `compile_eval_predicate` compiler so `count(eval(match(...)))`,
        // `count(eval(in(...)))`, `count(eval(cidrmatch(...)))`, `count(eval(len(...) > N))`,
        // `count(eval(is_private_ip(...)))`, and `count(eval(not(...)))` compile directly into
        // Gear-1 `FilterExpr`! Roll back cleanly if it would require a helper eval column so
        // `compile_aggregations` falls back seamlessly to `CountEvalExpr`.
        let mark = self.field_cmp_mark();
        match self.compile_eval_predicate(expr, false) {
            Ok(filter) if self.field_cmp_mark() == mark => Ok(filter),
            _ => {
                self.field_cmp_rollback(mark);
                Err("Conditional aggregation `count(eval(...))` needs eval expression fallback"
                    .to_string())
            }
        }
    }

    fn core_agg_to_eval_kind(func: &CoreAggFunc) -> Result<EvalAggKind, String> {
        match func {
            CoreAggFunc::Count => Ok(EvalAggKind::CountField),
            CoreAggFunc::Dc => Ok(EvalAggKind::DistinctCount),
            CoreAggFunc::EstDc => Ok(EvalAggKind::EstDistinctCount),
            CoreAggFunc::Sum => Ok(EvalAggKind::Sum),
            CoreAggFunc::Avg => Ok(EvalAggKind::Avg),
            CoreAggFunc::Min => Ok(EvalAggKind::Min),
            CoreAggFunc::Max => Ok(EvalAggKind::Max),
            CoreAggFunc::Earliest => Ok(EvalAggKind::Earliest),
            CoreAggFunc::Latest => Ok(EvalAggKind::Latest),
            CoreAggFunc::First => Ok(EvalAggKind::First),
            CoreAggFunc::Last => Ok(EvalAggKind::Last),
            CoreAggFunc::Stdev => Ok(EvalAggKind::Stdev),
            CoreAggFunc::Var => Ok(EvalAggKind::Var),
            CoreAggFunc::Range => Ok(EvalAggKind::Range),
            CoreAggFunc::Values => Ok(EvalAggKind::Values),
            CoreAggFunc::List => Ok(EvalAggKind::List),
            CoreAggFunc::Median => Ok(EvalAggKind::Percentile(5_000)),
            CoreAggFunc::Perc95 => Ok(EvalAggKind::Percentile(9_500)),
            CoreAggFunc::Percentile(p) | CoreAggFunc::HistogramQuantile(p) => {
                Ok(EvalAggKind::Percentile(((*p).min(100) as u16) * 100))
            }
            other => Err(format!(
                "Aggregation `{}()` deferred to post-pipeline",
                other.as_str()
            )),
        }
    }

    fn compile_aggregations(&mut self, aggs: &[Aggregation]) -> Result<Vec<AggSpec>, String> {
        let mut out = Vec::with_capacity(aggs.len());
        for agg in aggs {
            let alias = agg.alias.clone().unwrap_or_else(|| agg.output_alias());

            // 1. Bare expression argument (e.g. `sum(bytes_out + bytes_in)`), optionally filtered.
            if let Some(ref field_expr) = agg.field_expr {
                let kind = Self::core_agg_to_eval_kind(&agg.func)?;
                let compiled_expr = self.compile_eval_expr(field_expr)?;
                let func = if let Some(ref cond) = agg.condition {
                    if let Ok(filter) = self.try_compile_count_eval_filter(cond) {
                        NocsfAggFunc::Filtered {
                            inner: Box::new(NocsfAggFunc::EvalArg {
                                kind,
                                expr: Box::new(compiled_expr),
                            }),
                            filter: Box::new(filter),
                        }
                    } else {
                        let cond_ev = self.compile_eval_expr(cond)?;
                        NocsfAggFunc::EvalArg {
                            kind,
                            expr: Box::new(EvalExpr::FuncCall {
                                name: "if".to_string(),
                                args: vec![
                                    cond_ev,
                                    compiled_expr,
                                    EvalExpr::FuncCall {
                                        name: "null".to_string(),
                                        args: Vec::new(),
                                    },
                                ],
                            }),
                        }
                    }
                } else {
                    NocsfAggFunc::EvalArg {
                        kind,
                        expr: Box::new(compiled_expr),
                    }
                };
                out.push(AggSpec { func, alias });
                continue;
            }

            // 2. Conditional `func(eval(...))` (AST sets `condition: Some(expr)`).
            if let Some(ref cond) = agg.condition {
                if matches!(agg.func, CoreAggFunc::Count) && agg.field.is_none() {
                    let func = match self.try_compile_count_eval_filter(cond) {
                        Ok(filter) => NocsfAggFunc::CountEval(Box::new(filter)),
                        Err(_) => NocsfAggFunc::CountEvalExpr(Box::new(
                            self.compile_eval_expr(cond)?,
                        )),
                    };
                    out.push(AggSpec { func, alias });
                    continue;
                }
                let kind = Self::core_agg_to_eval_kind(&agg.func)?;
                if let Some(ref raw_f) = agg.field {
                    // Explicit field + condition (`agg(field) FILTER (WHERE cond)`):
                    let mapped = self.resolve_field(raw_f);
                    let inner = Self::compile_base_agg_func(&agg.func, Some(mapped.clone()))?;
                    let func = match self.try_compile_count_eval_filter(cond) {
                        Ok(filter) => NocsfAggFunc::Filtered {
                            inner: Box::new(inner),
                            filter: Box::new(filter),
                        },
                        Err(_) => {
                            let cond_ev = self.compile_eval_expr(cond)?;
                            let field_ev =
                                self.compile_eval_expr(&EvalExpression::Field(raw_f.clone()))?;
                            NocsfAggFunc::EvalArg {
                                kind,
                                expr: Box::new(EvalExpr::FuncCall {
                                    name: "if".to_string(),
                                    args: vec![
                                        cond_ev,
                                        field_ev,
                                        EvalExpr::FuncCall {
                                            name: "null".to_string(),
                                            args: Vec::new(),
                                        },
                                    ],
                                }),
                            }
                        }
                    };
                    out.push(AggSpec { func, alias });
                    continue;
                }
                // `sum(eval(if(status_id=2, 1, 0)))`, `dc(eval(if(action="deny", src_ip, null())))`, etc.
                let compiled_expr = self.compile_eval_expr(cond)?;
                out.push(AggSpec {
                    func: NocsfAggFunc::EvalArg {
                        kind,
                        expr: Box::new(compiled_expr),
                    },
                    alias,
                });
                continue;
            }

            // 3. Standard & extended field aggregations (T2.3 native Gear-1!).
            let mapped_field = agg.field.as_deref().map(|f| self.resolve_field(f));
            let func = Self::compile_base_agg_func(&agg.func, mapped_field)?;
            let spec = AggSpec { func, alias };
            // Record both SPL call forms (`dc(src_host)`, `dc(device.hostname)`) AND ClickHouse-style
            // underscore aliases (`sum_total_bytes`) so downstream `| sort -sum_total_bytes` or
            // `| sort -dc(src_host)` resolves cleanly to the emitted alias!
            if let Some(raw_field) = &agg.field {
                let raw_call = format!("{}({})", agg.func.as_str(), raw_field);
                self.agg_alias_by_call.insert(raw_call, spec.alias.clone());
                let raw_uscore = format!("{}_{}", agg.func.as_str(), raw_field.replace('.', "_"));
                self.agg_alias_by_call
                    .entry(raw_uscore)
                    .or_insert_with(|| spec.alias.clone());
            }
            if let Some(in_f) = spec.input_field() {
                let ocsf_call = format!("{}({})", agg.func.as_str(), in_f);
                self.agg_alias_by_call.insert(ocsf_call, spec.alias.clone());
                let ocsf_uscore = format!("{}_{}", agg.func.as_str(), in_f.replace('.', "_"));
                self.agg_alias_by_call
                    .entry(ocsf_uscore)
                    .or_insert_with(|| spec.alias.clone());
            }
            out.push(spec);
        }
        Ok(out)
    }

    fn compile_base_agg_func(
        func: &CoreAggFunc,
        mapped_field: Option<String>,
    ) -> Result<NocsfAggFunc, String> {
        let req = |name: &str| {
            mapped_field
                .clone()
                .ok_or_else(|| format!("`{name}()` requires a field argument"))
        };
        match func {
            CoreAggFunc::Count => match mapped_field {
                None => Ok(NocsfAggFunc::Count),
                Some(f) if f == "*" => Ok(NocsfAggFunc::Count),
                Some(f) => Ok(NocsfAggFunc::CountField(f)),
            },
            CoreAggFunc::Dc => Ok(NocsfAggFunc::DistinctCount(req("dc")?)),
            CoreAggFunc::EstDc => Ok(NocsfAggFunc::EstDistinctCount(req("estdc")?)),
            CoreAggFunc::Sum => Ok(NocsfAggFunc::Sum(req("sum")?)),
            CoreAggFunc::Avg => Ok(NocsfAggFunc::Avg(req("avg")?)),
            CoreAggFunc::Min => Ok(NocsfAggFunc::Min(req("min")?)),
            CoreAggFunc::Max => Ok(NocsfAggFunc::Max(req("max")?)),
            CoreAggFunc::Earliest => match mapped_field {
                None => Ok(NocsfAggFunc::Min("event_time_ms".to_string())),
                Some(ref f)
                    if matches!(
                        f.as_str(),
                        "event_time_ms" | "time" | "_time" | "timestamp"
                    ) =>
                {
                    Ok(NocsfAggFunc::Min("event_time_ms".to_string()))
                }
                Some(f) => Ok(NocsfAggFunc::Earliest(f)),
            },
            CoreAggFunc::Latest => match mapped_field {
                None => Ok(NocsfAggFunc::Max("event_time_ms".to_string())),
                Some(ref f)
                    if matches!(
                        f.as_str(),
                        "event_time_ms" | "time" | "_time" | "timestamp"
                    ) =>
                {
                    Ok(NocsfAggFunc::Max("event_time_ms".to_string()))
                }
                Some(f) => Ok(NocsfAggFunc::Latest(f)),
            },
            CoreAggFunc::First => Ok(NocsfAggFunc::First(req("first")?)),
            CoreAggFunc::Last => Ok(NocsfAggFunc::Last(req("last")?)),
            CoreAggFunc::Stdev => Ok(NocsfAggFunc::Stdev(req("stdev")?)),
            CoreAggFunc::Var => Ok(NocsfAggFunc::Var(req("var")?)),
            CoreAggFunc::Range => Ok(NocsfAggFunc::Range(req("range")?)),
            CoreAggFunc::Values => Ok(NocsfAggFunc::Values(req("values")?)),
            CoreAggFunc::List => Ok(NocsfAggFunc::List(req("list")?)),
            CoreAggFunc::Median => Ok(NocsfAggFunc::Median(req("median")?)),
            CoreAggFunc::Perc95 => Ok(NocsfAggFunc::Percentile(req("perc95")?, 9_500)),
            CoreAggFunc::Percentile(p) | CoreAggFunc::HistogramQuantile(p) => {
                Ok(NocsfAggFunc::Percentile(
                    req("percentile")?,
                    ((*p).min(100) as u16) * 100,
                ))
            }
            other => Err(format!(
                "Aggregation `{}()` deferred to post-pipeline",
                other.as_str()
            )),
        }
    }

    /// Maximum `EvalExpression` tree depth lowered into native Gear-1/Gear-2 `EvalExpr`
    /// (matches `nano_spool::query::npl::EvalExpr::MAX_EVAL_DEPTH = 128` and Gear-2's
    /// `MAX_EVAL_SQL_DEPTH = 128`). Deeper expressions return `Err(...)` so they route cleanly
    /// to `stacker`-guarded `pipes.rs` instead of overflowing Gear-1 worker stacks.
    const MAX_NATIVE_EVAL_DEPTH: usize = 128;

    fn compile_eval_expr(&self, expr: &EvalExpression) -> Result<EvalExpr, String> {
        let compiled = self.compile_eval_expr_depth(expr, 0)?;
        if eval_expr_needs_post_pipeline(expr) {
            return Err(
                "Eval expression requires post-pipeline execution; routing out of native Gear-1/2"
                    .to_string(),
            );
        }
        Ok(compiled)
    }

    fn compile_eval_expr_depth(
        &self,
        expr: &EvalExpression,
        depth: usize,
    ) -> Result<EvalExpr, String> {
        if depth > Self::MAX_NATIVE_EVAL_DEPTH {
            return Err(format!(
                "Eval expression nesting depth exceeds native Gear-1/2 limit ({}); routing to post-processing",
                Self::MAX_NATIVE_EVAL_DEPTH
            ));
        }
        let next_depth = depth + 1;
        match expr {
            EvalExpression::Field(f) => {
                // R3-a4-7: a legacy name with several OCSF paths reads the first non-empty one,
                // exactly as Tier-0 / npl.rs resolve it.
                let own = self.time_bucket_aliases.contains(f.as_str())
                    || self.derived_fields.contains(f.as_str())
                    || self.agg_alias_by_call.contains_key(f.as_str());
                if !own {
                    if let Some(paths) =
                        nano_spool::detection::legacy_alias_candidates(f, self.class_uid_hint)
                    {
                        if paths.len() > 1 {
                            return Ok(EvalExpr::FuncCall {
                                name: "coalesce".to_string(),
                                args: paths
                                    .into_iter()
                                    .map(|p| EvalExpr::Field(p.to_string()))
                                    .collect(),
                            });
                        }
                    }
                }
                Ok(EvalExpr::Field(self.resolve_field(f)))
            }
            EvalExpression::Literal(v) => match v {
                CoreValue::String(s) => Ok(EvalExpr::StrLit(s.clone())),
                CoreValue::Number(n) => Ok(EvalExpr::NumLit(*n)),
                CoreValue::Bool(b) => Ok(EvalExpr::BoolLit(*b)),
                CoreValue::Ip(ip) => Ok(EvalExpr::StrLit(ip.to_string())),
                CoreValue::Regex(p) => Ok(EvalExpr::StrLit(p.clone())),
                CoreValue::Interval(d, _) => Ok(EvalExpr::NumLit(d.as_secs_f64())),
            },
            EvalExpression::FunctionCall { name, args } => {
                if !is_native_eval_function(name) {
                    return Err(format!(
                        "Eval function `{name}()` is not in native allowlist; routing out of native Gear-1/2"
                    ));
                }
                let compiled_args: Result<Vec<EvalExpr>, String> = args
                    .iter()
                    .map(|a| self.compile_eval_expr_depth(a, next_depth))
                    .collect();
                let compiled_args = compiled_args?;
                // `nanosiem-core`'s eval parser lowers unary `NOT expr` to `not(expr)`.
                if name.eq_ignore_ascii_case("not") && compiled_args.len() == 1 {
                    return Ok(EvalExpr::Unary {
                        op: UnaryOp::Not,
                        expr: Box::new(compiled_args.into_iter().next().unwrap()),
                    });
                }
                Ok(EvalExpr::FuncCall {
                    name: name.clone(),
                    args: compiled_args,
                })
            }
            EvalExpression::BinaryOp { left, op, right } => {
                let l = Box::new(self.compile_eval_expr_depth(left, next_depth)?);
                let r = Box::new(self.compile_eval_expr_depth(right, next_depth)?);
                let bin_op = match op {
                    BinaryOperator::Add => BinOp::Add,
                    BinaryOperator::Sub => BinOp::Sub,
                    BinaryOperator::Mul => BinOp::Mul,
                    BinaryOperator::Div => BinOp::Div,
                    BinaryOperator::Mod => BinOp::Mod,
                    BinaryOperator::Concat => BinOp::Concat,
                    BinaryOperator::Eq => BinOp::Eq,
                    BinaryOperator::Ne => BinOp::Neq,
                    BinaryOperator::Lt => BinOp::Lt,
                    BinaryOperator::Lte => BinOp::Lte,
                    BinaryOperator::Gt => BinOp::Gt,
                    BinaryOperator::Gte => BinOp::Gte,
                    BinaryOperator::And => BinOp::And,
                    BinaryOperator::Or => BinOp::Or,
                    BinaryOperator::Contains => BinOp::Contains,
                    BinaryOperator::Like => BinOp::Like,
                };
                Ok(EvalExpr::Binary {
                    op: bin_op,
                    left: l,
                    right: r,
                })
            }
        }
    }
}

// ============================================================================
// Filter & Pattern Helpers
// ============================================================================

const PRIVATE_IPV4_REGEX: &str =
    r"^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.)";
const PRIVATE_IPV6_REGEX: &str = r"^(::1$|(0{1,4}:){7}0{0,3}1$|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:|::ffff:(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.))";
const NON_PUBLIC_IPV6_REGEX: &str = r"^(::1?$|(0{1,4}:){7}0{0,3}[01]$|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:|ff[0-9a-f]{2}:|2001:0?db8:|::ffff:(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|0\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|192\.0\.0\.|192\.0\.2\.|198\.1[89]\.|198\.51\.100\.|203\.0\.113\.|22[4-9]\.|2[3-5][0-9]\.))";

/// Hostname fields that support short-hostname equality matching against FQDNs
/// (`device.hostname="ws-fin-011"` matches both `"ws-fin-011"` and `"ws-fin-011.corp.local"`),
/// mirroring ClickHouse `hostname_equality_expands` (NAN-2361).
pub(super) fn is_hostname_equality_field(field: &str) -> bool {
    matches!(
        field,
        "device.hostname"
            | "src_endpoint.hostname"
            | "dst_endpoint.hostname"
            | "observer.hostname"
            | "actor.device.hostname"
            | "endpoint.hostname"
            | "hostname"
            | "host"
            | "src_host"
            | "dest_host"
            | "dvc"
            | "dvc_host"
    )
}

pub(super) fn short_hostname_equality_expands(field: &str, literal: &str) -> bool {
    !literal.is_empty()
        && !literal.contains(['.', '*', '?', ' ', '\t', '\n', '\r'])
        && literal.parse::<std::net::IpAddr>().is_err()
        && is_hostname_equality_field(field)
}

fn expand_short_hostname_positive(field: &str, raw_val: &str) -> Option<FilterExpr> {
    if !short_hostname_equality_expands(field, raw_val) {
        return None;
    }
    Some(combine_or(vec![
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: raw_val.to_string(),
        },
        FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::RegexIgnoreCase,
            value: format!("^{}\\.", escape_regex_literal(raw_val)),
        },
    ]))
}

/// Expand parser `match_values` aliases (`okta_system_log` -> `okta`, `zeek_dns` -> `zeek` +
/// `class_uid=4003`, `slack_access` -> `slack_access_log`, `*_ocsf` -> base slug) when filtering
/// `source_type` / `_source_type` / `metadata.log_source` (`FP-10`), because ingest canonicalizes
/// multi-alias parsers via `canonical_log_source_slug`.
pub fn expand_source_type_alias_positive(field: &str, raw_val: &str) -> Option<FilterExpr> {
    if !matches!(
        field,
        "source_type" | "_source_type" | "metadata.log_source"
    ) {
        return None;
    }
    let lower = raw_val.trim().to_ascii_lowercase();
    if lower.is_empty() || is_detection_finding_source_name(&lower) {
        return None;
    }
    let eq_val = |v: &str| FilterExpr::Compare {
        field: field.to_string(),
        op: CmpOp::Eq,
        value: v.to_string(),
    };
    let zeek_class = |cls: u32| {
        combine_or(vec![
            eq_val(raw_val),
            combine_and(vec![
                eq_val("zeek"),
                FilterExpr::Compare {
                    field: "class_uid".to_string(),
                    op: CmpOp::Eq,
                    value: cls.to_string(),
                },
            ]),
        ])
    };
    let zeek_class_and_log = |cls: u32, log_name: &str| {
        combine_or(vec![
            eq_val(raw_val),
            combine_and(vec![
                eq_val("zeek"),
                FilterExpr::Compare {
                    field: "class_uid".to_string(),
                    op: CmpOp::Eq,
                    value: cls.to_string(),
                },
                FilterExpr::Compare {
                    field: "metadata.log_name".to_string(),
                    op: CmpOp::Eq,
                    value: log_name.to_string(),
                },
            ]),
        ])
    };
    match lower.as_str() {
        "okta_system_log" | "okta_system" | "okta_logs" | "okta_ocsf" => {
            Some(combine_or(vec![eq_val(raw_val), eq_val("okta")]))
        }
        "slack_access" | "slack_access_ocsf" => {
            Some(combine_or(vec![eq_val(raw_val), eq_val("slack_access_log")]))
        }
        "netskope_events"
        | "netskope_alert"
        | "netskope_application"
        | "netskope_network"
        | "netskope_audit"
        | "netskope_page"
        | "netskope_connection"
        | "netskope_incident"
        | "netskope_infrastructure"
        | "netskope_endpoint"
        | "netskope_ocsf" => Some(combine_or(vec![eq_val(raw_val), eq_val("netskope")])),
        "google_workspace" | "google_workspace_ocsf" => Some(combine_or(vec![
            eq_val(raw_val),
            eq_val("gws_login"),
            eq_val("gws_admin"),
            eq_val("gws_token"),
            eq_val("gws_drive"),
        ])),
        "zeek_dns" => Some(zeek_class(4003)),
        "zeek_http" => Some(zeek_class(4002)),
        "zeek_dhcp" => Some(zeek_class(4004)),
        "zeek_rdp" => Some(zeek_class(4005)),
        "zeek_smb" => Some(zeek_class(4006)),
        "zeek_ssh" => Some(zeek_class(4007)),
        "zeek_ftp" => Some(zeek_class(4008)),
        "zeek_smtp" => Some(zeek_class(4009)),
        "zeek_kerberos" => Some(zeek_class(3002)),
        "zeek_notice" => Some(zeek_class(2004)),
        "zeek_conn" => Some(zeek_class_and_log(4001, "conn")),
        "zeek_ssl" => Some(zeek_class_and_log(4001, "ssl")),
        "zeek_files" => Some(zeek_class_and_log(4001, "files")),
        "zeek_ocsf" => Some(combine_or(vec![eq_val(raw_val), eq_val("zeek")])),
        _ => {
            if let Some(stripped) = lower.strip_suffix("_ocsf") {
                if !stripped.is_empty() && !is_detection_finding_source_name(stripped) {
                    return Some(combine_or(vec![eq_val(raw_val), eq_val(stripped)]));
                }
            }
            None
        }
    }
}

/// Exact literal equality for `SearchExpr::InList` (P0-4): NEVER expands `"*"` to field
/// existence or `*`/`?` to wildcards so `nplExactEquals` / `field IN ("*")` matches literal `"*"`.
fn compile_single_field_exact_eq(field: &str, value: &CoreValue) -> Result<FilterExpr, String> {
    let raw_val = canonical_value_for_field(field, value);
    match value {
        CoreValue::Regex(pat) => Ok(regex_to_compare(field, pat)),
        _ => {
            if let Some(expanded) = expand_source_type_alias_positive(field, &raw_val) {
                return Ok(expanded);
            }
            if let Some(expanded) = expand_short_hostname_positive(field, &raw_val) {
                return Ok(expanded);
            }
            Ok(FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::Eq,
                value: raw_val,
            })
        }
    }
}

fn compile_single_field_cmp(
    field: &str,
    op: Comparator,
    value: &CoreValue,
) -> Result<FilterExpr, String> {
    // Handle `field=*` (existence) and `field!=*` (non-existence).
    if let CoreValue::String(s) = value {
        if s == "*" {
            return match op {
                Comparator::Eq => Ok(FilterExpr::Compare {
                    field: field.to_string(),
                    op: CmpOp::Neq,
                    value: String::new(),
                }),
                Comparator::Ne => Ok(FilterExpr::Compare {
                    field: field.to_string(),
                    op: CmpOp::Eq,
                    value: String::new(),
                }),
                _ => Ok(FilterExpr::True),
            };
        }

        // Wildcards in `=` / `!=` (e.g. `process.cmd_line=*powershell*`, `host=web*`).
        if matches!(op, Comparator::Eq | Comparator::Ne) && (s.contains('*') || s.contains('?')) {
            let positive = glob_to_filter(field, s);
            return Ok(if op == Comparator::Ne {
                FilterExpr::Not(Box::new(positive))
            } else {
                positive
            });
        }
    }

    let raw_val = canonical_value_for_field(field, value);

    match op {
        Comparator::Eq => match value {
            CoreValue::Regex(pat) => Ok(regex_to_compare(field, pat)),
            _ => {
                if let Some(expanded) = expand_source_type_alias_positive(field, &raw_val) {
                    return Ok(expanded);
                }
                if let Some(expanded) = expand_short_hostname_positive(field, &raw_val) {
                    return Ok(expanded);
                }
                Ok(FilterExpr::Compare {
                    field: field.to_string(),
                    op: CmpOp::Eq,
                    value: raw_val,
                })
            }
        },
        Comparator::Ne => match value {
            CoreValue::Regex(pat) => Ok(FilterExpr::Not(Box::new(regex_to_compare(field, pat)))),
            _ => {
                if let Some(expanded) = expand_source_type_alias_positive(field, &raw_val) {
                    return Ok(FilterExpr::Not(Box::new(expanded)));
                }
                if let Some(expanded) = expand_short_hostname_positive(field, &raw_val) {
                    return Ok(FilterExpr::Not(Box::new(expanded)));
                }
                Ok(FilterExpr::Compare {
                    field: field.to_string(),
                    op: CmpOp::Neq,
                    value: raw_val,
                })
            }
        },
        Comparator::Gt => Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Gt,
            value: raw_val,
        }),
        Comparator::Gte => Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Gte,
            value: raw_val,
        }),
        Comparator::Lt => Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Lt,
            value: raw_val,
        }),
        Comparator::Lte => Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Lte,
            value: raw_val,
        }),
        Comparator::Regex => Ok(regex_to_compare(field, &raw_val)),
        Comparator::NotRegex => Ok(FilterExpr::Not(Box::new(regex_to_compare(field, &raw_val)))),
        Comparator::Contains => Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::ContainsIgnoreCase,
            value: raw_val,
        }),
        Comparator::NotContains => Ok(FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::ContainsIgnoreCase,
            value: raw_val,
        }))),
        Comparator::StartsWith => Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::RegexIgnoreCase,
            value: format!("^{}", escape_regex_literal(&raw_val)),
        }),
        Comparator::NotStartsWith => Ok(FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::RegexIgnoreCase,
            value: format!("^{}", escape_regex_literal(&raw_val)),
        }))),
        Comparator::EndsWith => Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::RegexIgnoreCase,
            value: format!("{}$", escape_regex_literal(&raw_val)),
        }),
        Comparator::NotEndsWith => Ok(FilterExpr::Not(Box::new(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::RegexIgnoreCase,
            value: format!("{}$", escape_regex_literal(&raw_val)),
        }))),
        Comparator::Like => Ok(like_to_filter(field, &raw_val)),
        Comparator::NotLike => Ok(FilterExpr::Not(Box::new(like_to_filter(field, &raw_val)))),
    }
}

/// nPL regex comparisons are case-insensitive by default (same as the nano-ocsf `npl.rs`
/// parser and the ClickHouse path); an inline `(?-i)` in the pattern opts back into a
/// case-sensitive match. A leading `(?i)` is redundant and dropped.
fn regex_to_compare(field: &str, pattern: &str) -> FilterExpr {
    FilterExpr::Compare {
        field: field.to_string(),
        op: CmpOp::RegexIgnoreCase,
        value: pattern.strip_prefix("(?i)").unwrap_or(pattern).to_string(),
    }
}

/// Convert a glob pattern (`*foo*`, `foo*`, `*foo`, `web-?-01`) into either a fast
/// `ContainsIgnoreCase` (for `*literal*`) or an anchored `RegexIgnoreCase`.
fn glob_to_filter(field: &str, glob: &str) -> FilterExpr {
    // Fast path: `*literal*` with no interior wildcards → SIMD `ContainsIgnoreCase`.
    if glob.len() >= 2 && glob.starts_with('*') && glob.ends_with('*') {
        let inner = &glob[1..glob.len() - 1];
        if !inner.contains('*') && !inner.contains('?') {
            if inner.is_empty() {
                return FilterExpr::Compare {
                    field: field.to_string(),
                    op: CmpOp::Neq,
                    value: String::new(),
                };
            }
            return FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::ContainsIgnoreCase,
                value: inner.to_string(),
            };
        }
    }

    let mut re = String::with_capacity(glob.len() + 12);
    re.push_str("(?s)^");
    for ch in glob.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            c => push_escaped_regex_char(&mut re, c),
        }
    }
    re.push('$');
    FilterExpr::Compare {
        field: field.to_string(),
        op: CmpOp::RegexIgnoreCase,
        value: re,
    }
}

/// Convert a SQL `LIKE` pattern (`%` / `_`, with `\%`, `\_`, `\\` escapes) into `ContainsIgnoreCase`
/// or anchored dotall `RegexIgnoreCase`, preserving lone Windows backslashes literally.
fn like_to_filter(field: &str, pattern: &str) -> FilterExpr {
    if pattern.len() >= 2 && pattern.starts_with('%') && pattern.ends_with('%') {
        let inner = &pattern[1..pattern.len() - 1];
        if !inner.contains('%') && !inner.contains('_') && !inner.contains('\\') {
            if inner.is_empty() {
                return FilterExpr::Compare {
                    field: field.to_string(),
                    op: CmpOp::Neq,
                    value: String::new(),
                };
            }
            return FilterExpr::Compare {
                field: field.to_string(),
                op: CmpOp::ContainsIgnoreCase,
                value: inner.to_string(),
            };
        }
    }

    let mut re = String::with_capacity(pattern.len() + 12);
    re.push_str("(?s)^");
    let mut chars = pattern.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                if let Some(&next) = chars.peek() {
                    if matches!(next, '%' | '_' | '\\') {
                        chars.next();
                        push_escaped_regex_char(&mut re, next);
                    } else {
                        re.push_str(r"\\");
                    }
                } else {
                    re.push_str(r"\\");
                }
            }
            '%' => re.push_str(".*"),
            '_' => re.push('.'),
            c => push_escaped_regex_char(&mut re, c),
        }
    }
    re.push('$');
    FilterExpr::Compare {
        field: field.to_string(),
        op: CmpOp::RegexIgnoreCase,
        value: re,
    }
}

fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        push_escaped_regex_char(&mut out, ch);
    }
    out
}

fn push_escaped_regex_char(out: &mut String, ch: char) {
    if matches!(
        ch,
        '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
    ) {
        out.push('\\');
    }
    out.push(ch);
}

fn canonical_value_for_field(field: &str, value: &CoreValue) -> String {
    if field == "event_time_ms" {
        if let CoreValue::String(s) = value {
            if let Ok(dt) = DateTime::parse_from_rfc3339(s.trim()) {
                return dt.timestamp_millis().to_string();
            }
        }
    }
    value_to_canonical_string(value)
}

// R3-a4-5: `nanosiem-core` parses every number literal into an `f64`, so an integer past 2^53
// (`tb=9007199254740993`) reached the plan as `9007199254740992` and matched a different event.
// The core AST is shared with the ClickHouse generator, so instead of changing it the adapter
// recovers the exact digits from the query text: each integer token whose `f64` is not exact is
// remembered by the bits of that `f64`, and the number is written back as those digits.
thread_local! {
    static EXACT_INT_LITERALS: std::cell::RefCell<HashMap<u64, String>> =
        std::cell::RefCell::new(HashMap::new());
}

/// Integer tokens in `text` (outside quotes and regex literals) that an `f64` cannot hold
/// exactly, keyed by the bits of the `f64` the core parser makes of them. `Err` when two
/// different integers round to the same `f64` (the plan could not tell them apart).
fn lossy_int_literals(text: &str) -> Result<HashMap<u64, String>, String> {
    let b = text.as_bytes();
    let mut out: HashMap<u64, String> = HashMap::new();
    let mut exact_bits: HashSet<u64> = HashSet::new();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c == b'"' || c == b'\'' {
            let close = nanosiem_core::query::scan_npl_quoted_end(b, i);
            i = if close < b.len() { close + 1 } else { b.len() };
            continue;
        }
        let prev_ident = i > 0 && (b[i - 1].is_ascii_alphanumeric() || matches!(b[i - 1], b'_' | b'.'));
        if c.is_ascii_digit() && !prev_ident {
            let start = if i > 0 && b[i - 1] == b'-' { i - 1 } else { i };
            let mut j = i;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            let ends_token = j >= b.len() || !(b[j].is_ascii_alphanumeric() || matches!(b[j], b'_' | b'.'));
            if ends_token {
                let tok = &text[start..j];
                if let (Ok(exact), Ok(f)) = (tok.parse::<i128>(), tok.parse::<f64>()) {
                    let bits = f.to_bits();
                    let canon = exact.to_string();
                    if (f as i128) == exact && f.abs() < 1.7e38 {
                        exact_bits.insert(bits);
                    } else if let Some(prev) = out.get(&bits) {
                        if *prev != canon {
                            return Err(format!(
                                "the integers {prev} and {canon} are too close to compare exactly in one query; quote one of them"
                            ));
                        }
                    } else {
                        out.insert(bits, canon);
                    }
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    if let Some(bits) = out.keys().find(|k| exact_bits.contains(k)) {
        return Err(format!(
            "the integer {} is too close to another integer in this query to compare exactly; quote one of them",
            out[bits]
        ));
    }
    Ok(out)
}

/// Restores the previous exact-literal table when a compile finishes (compiles may nest).
struct ExactIntLiteralsGuard(Option<HashMap<u64, String>>);

impl ExactIntLiteralsGuard {
    fn install(table: HashMap<u64, String>) -> Self {
        Self(Some(EXACT_INT_LITERALS.with(|t| std::mem::replace(&mut *t.borrow_mut(), table))))
    }
}

impl Drop for ExactIntLiteralsGuard {
    fn drop(&mut self) {
        if let Some(prev) = self.0.take() {
            EXACT_INT_LITERALS.with(|t| *t.borrow_mut() = prev);
        }
    }
}

pub(super) fn exact_int_literal(n: f64) -> Option<String> {
    if n.fract() != 0.0 || n.abs() < 9_007_199_254_740_992.0 {
        return None;
    }
    EXACT_INT_LITERALS.with(|t| t.borrow().get(&n.to_bits()).cloned())
}

/// Preserve exact >2^53 integer literals (e.g. `9007199254740993`) in `duckdb_stages` and
/// `deferred_base_where` before `ExactIntLiteralsGuard` drops at the end of query compilation
/// (Empirical RC-5a). Comparison operands in `Where`/`Search` are converted to their exact digit
/// strings so DuckDB compiles exact `HUGEINT` comparisons instead of lossy `DOUBLE` casts.
fn rewrite_exact_ints_in_value(val: &mut CoreValue) {
    if let CoreValue::Number(n) = val {
        if let Some(exact) = exact_int_literal(*n) {
            *val = CoreValue::String(exact);
        }
    }
}

fn rewrite_exact_ints_in_eval_expr(expr: &mut EvalExpression) {
    match expr {
        EvalExpression::Field(_) | EvalExpression::Literal(_) => {}
        EvalExpression::BinaryOp { left, op, right } => {
            if matches!(
                op,
                BinaryOperator::Eq
                    | BinaryOperator::Ne
                    | BinaryOperator::Lt
                    | BinaryOperator::Lte
                    | BinaryOperator::Gt
                    | BinaryOperator::Gte
            ) {
                if let EvalExpression::Literal(v) = left.as_mut() {
                    rewrite_exact_ints_in_value(v);
                }
                if let EvalExpression::Literal(v) = right.as_mut() {
                    rewrite_exact_ints_in_value(v);
                }
            }
            rewrite_exact_ints_in_eval_expr(left);
            rewrite_exact_ints_in_eval_expr(right);
        }
        EvalExpression::FunctionCall { name, args } => {
            if name.eq_ignore_ascii_case("in") {
                for a in args.iter_mut().skip(1) {
                    if let EvalExpression::Literal(v) = a {
                        rewrite_exact_ints_in_value(v);
                    }
                }
            }
            for a in args {
                rewrite_exact_ints_in_eval_expr(a);
            }
        }
    }
}

fn rewrite_exact_ints_in_search_expr(expr: &mut SearchExpr) {
    match expr {
        SearchExpr::FieldFilter { value, .. } | SearchExpr::FunctionFilter { value, .. } => {
            rewrite_exact_ints_in_value(value);
        }
        SearchExpr::InList { values, .. } | SearchExpr::IocMatch { values, .. } => {
            for v in values {
                rewrite_exact_ints_in_value(v);
            }
        }
        SearchExpr::FieldFunctionFilter { function, .. }
        | SearchExpr::BooleanFunction(function)
        | SearchExpr::EvalPredicate(function) => {
            rewrite_exact_ints_in_eval_expr(function);
        }
        SearchExpr::LiteralComparison { right, .. } => rewrite_exact_ints_in_value(right),
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            rewrite_exact_ints_in_search_expr(l);
            rewrite_exact_ints_in_search_expr(r);
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            rewrite_exact_ints_in_search_expr(inner);
        }
        SearchExpr::Keyword(_) | SearchExpr::InSubsearch { .. } => {}
    }
}

fn rewrite_exact_ints_in_commands(cmds: &mut [Command]) {
    let has_any = EXACT_INT_LITERALS.with(|t| !t.borrow().is_empty());
    if !has_any {
        return;
    }
    for cmd in cmds {
        match cmd {
            Command::Where { condition } => rewrite_exact_ints_in_search_expr(condition),
            Command::Eval { assignments } => {
                for a in assignments {
                    rewrite_exact_ints_in_eval_expr(&mut a.expression);
                }
            }
            _ => {}
        }
    }
}

fn value_to_canonical_string(value: &CoreValue) -> String {
    match value {
        CoreValue::String(s) => s.clone(),
        CoreValue::Number(n) => {
            if let Some(exact) = exact_int_literal(*n) {
                exact
            } else if n.fract() == 0.0 && *n >= i64::MIN as f64 && *n <= i64::MAX as f64 {
                (*n as i64).to_string()
            } else {
                n.to_string()
            }
        }
        CoreValue::Bool(b) => b.to_string(),
        CoreValue::Ip(ip) => ip.to_string(),
        CoreValue::Regex(p) => p.clone(),
        CoreValue::Interval(dur, _) => dur.as_millis().to_string(),
    }
}

fn eval_constant_time_expr(expr: &EvalExpression, now_ms: i64) -> Option<i64> {
    match expr {
        EvalExpression::FunctionCall { name, args }
            if name.eq_ignore_ascii_case("now") && args.is_empty() =>
        {
            Some(now_ms)
        }
        EvalExpression::BinaryOp { left, op, right } => {
            let lhs = eval_constant_time_expr(left, now_ms)?;
            let rhs_ms = match right.as_ref() {
                EvalExpression::Literal(CoreValue::Interval(dur, _)) => dur.as_millis() as i64,
                EvalExpression::Literal(CoreValue::Number(n)) => (*n as i64).saturating_mul(1_000),
                _ => return None,
            };
            match op {
                BinaryOperator::Sub => Some(lhs.saturating_sub(rhs_ms)),
                BinaryOperator::Add => Some(lhs.saturating_add(rhs_ms)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn eval_literal_comparison(left: &str, op: Comparator, right: &CoreValue) -> FilterExpr {
    let rhs = value_to_canonical_string(right);
    let truth = match op {
        Comparator::Eq => rhs == "*" || left == rhs,
        Comparator::Ne => rhs != "*" && left != rhs,
        Comparator::Contains => left.to_ascii_lowercase().contains(&rhs.to_ascii_lowercase()),
        Comparator::NotContains => !left.to_ascii_lowercase().contains(&rhs.to_ascii_lowercase()),
        _ => left == rhs,
    };
    if truth {
        FilterExpr::True
    } else {
        FilterExpr::Not(Box::new(FilterExpr::True))
    }
}

fn ip_cidr_to_filter(field: &str, cidr: &str) -> Result<FilterExpr, String> {
    let trimmed = cidr.trim();
    if is_ip_field(field) && parse_ip_cidr(trimmed).is_some() {
        return Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: trimmed.to_string(),
        });
    }
    ipv4_cidr_to_filter(field, trimmed)
}

fn ipv4_cidr_to_filter(field: &str, cidr: &str) -> Result<FilterExpr, String> {
    let Some((ip_str, prefix_str)) = cidr.trim().split_once('/') else {
        return Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: cidr.trim().to_string(),
        });
    };
    let ip: std::net::Ipv4Addr = ip_str
        .trim()
        .parse()
        .map_err(|_| format!("Invalid IPv4 CIDR `{cidr}`"))?;
    let prefix: u32 = prefix_str
        .trim()
        .parse()
        .map_err(|_| format!("Invalid CIDR prefix length in `{cidr}`"))?;
    if prefix > 32 {
        return Err(format!("CIDR prefix length out of range in `{cidr}`"));
    }
    if prefix == 0 {
        return Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Neq,
            value: String::new(),
        });
    }
    if prefix == 32 {
        return Ok(FilterExpr::Compare {
            field: field.to_string(),
            op: CmpOp::Eq,
            value: ip.to_string(),
        });
    }

    let octets = ip.octets();
    let regex = match prefix {
        8 => format!(r"^{}\.", octets[0]),
        16 => format!(r"^{}\.{}\.", octets[0], octets[1]),
        24 => format!(r"^{}\.{}\.{}\.", octets[0], octets[1], octets[2]),
        p => {
            // General octet-level exact regex for arbitrary IPv4 prefix lengths.
            let mask: u32 = !0u32 << (32 - p);
            let base = u32::from(ip) & mask;
            let end = base | !mask;
            let b = base.to_be_bytes();
            let e = end.to_be_bytes();
            let mut segs = Vec::with_capacity(4);
            for idx in 0..4 {
                if b[idx] == e[idx] {
                    segs.push(b[idx].to_string());
                } else if b[idx] == 0 && e[idx] == 255 {
                    segs.push(r"[0-9]{1,3}".to_string());
                } else {
                    let alts: Vec<String> = (b[idx]..=e[idx]).map(|n| n.to_string()).collect();
                    segs.push(format!("({})", alts.join("|")));
                }
            }
            format!("^{}$", segs.join(r"\."))
        }
    };
    Ok(FilterExpr::Compare {
        field: field.to_string(),
        op: CmpOp::Regex,
        value: regex,
    })
}

fn extract_field_arg(arg: Option<&EvalExpression>) -> Result<&str, String> {
    match arg {
        Some(EvalExpression::Field(f)) => Ok(f.as_str()),
        Some(EvalExpression::Literal(CoreValue::String(s))) => Ok(s.as_str()),
        _ => Err("Expected a field name argument".to_string()),
    }
}

fn extract_string_arg(arg: Option<&EvalExpression>) -> Result<String, String> {
    match arg {
        Some(EvalExpression::Literal(v)) => Ok(value_to_canonical_string(v)),
        Some(EvalExpression::Field(f)) => Ok(f.clone()),
        _ => Err("Expected a string literal argument".to_string()),
    }
}

fn inject_time_bounds(
    base: FilterExpr,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> FilterExpr {
    let mut parts = Vec::with_capacity(3);
    if !matches!(base, FilterExpr::True) {
        parts.push(base);
    }
    if let Some(s) = start_ms {
        parts.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Gte,
            value: s.to_string(),
        });
    }
    if let Some(e) = end_ms {
        parts.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Lte,
            value: e.to_string(),
        });
    }
    combine_and(parts)
}

fn combine_and(parts: Vec<FilterExpr>) -> FilterExpr {
    let mut flat = Vec::new();
    for p in parts {
        match p {
            FilterExpr::True => {}
            FilterExpr::And(cs) => flat.extend(cs),
            other => flat.push(other),
        }
    }
    match flat.len() {
        0 => FilterExpr::True,
        1 => flat.pop().unwrap(),
        _ => FilterExpr::And(flat),
    }
}

fn flatten_search_and<'a>(expr: &'a SearchExpr, out: &mut Vec<&'a SearchExpr>) {
    match expr {
        SearchExpr::And(l, r) => {
            flatten_search_and(l, out);
            flatten_search_and(r, out);
        }
        SearchExpr::Group(inner) => flatten_search_and(inner, out),
        other => out.push(other),
    }
}

const IOC_OBSERVABLE_COLS: &[&str] = &[
    "src_endpoint.ip",
    "dst_endpoint.ip",
    "device.ip",
    "src_endpoint.hostname",
    "dst_endpoint.hostname",
    "query.hostname",
    "http_request.url.hostname",
    "http_request.url.url_string",
    "file.hashes.value",
    "process.file.hashes.value",
    "user.email_addr",
    "actor.user.email_addr",
    "email.from",
    "email.to",
];

const IOC_IP_COLS: &[&str] = &["src_endpoint.ip", "dst_endpoint.ip", "device.ip"];
const IOC_HOSTNAME_COLS: &[&str] = &[
    "src_endpoint.hostname",
    "dst_endpoint.hostname",
    "query.hostname",
    "http_request.url.hostname",
];
const IOC_URL_COLS: &[&str] = &["http_request.url.url_string"];
const IOC_HASH_COLS: &[&str] = &["file.hashes.value", "process.file.hashes.value"];
const IOC_EMAIL_COLS: &[&str] = &[
    "user.email_addr",
    "actor.user.email_addr",
    "email.from",
    "email.to",
];

fn parse_bare_ip_or_cidr(s: &str) -> bool {
    if s.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        if let (Ok(ip), Ok(prefix)) = (ip_part.parse::<std::net::IpAddr>(), prefix_part.parse::<u8>()) {
            return match ip {
                std::net::IpAddr::V4(_) => prefix <= 32,
                std::net::IpAddr::V6(_) => prefix <= 128,
            };
        }
    }
    false
}

/// Extract `(bare_ip, port)` from `ip:port` (e.g. ThreatFox `1.2.3.4:4444` or `[2001:db8::1]:4444`).
pub(crate) fn extract_ip_and_port(s: &str) -> Option<(&str, u16)> {
    if s.contains("://")
        || s.contains('/')
        || s.contains('@')
        || s.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    if s.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let (host, port_str) = s.rsplit_once(':')?;
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port_str.parse::<u16>().ok()?;
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        if inner.parse::<std::net::Ipv6Addr>().is_ok() {
            return Some((inner, port));
        }
        return None;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        Some((host, port))
    } else {
        None
    }
}

/// Extract bare IP from `ip:port` (e.g. ThreatFox `1.2.3.4:4444` or `[2001:db8::1]:4444`).
pub(crate) fn extract_ip_from_ip_port(s: &str) -> Option<&str> {
    extract_ip_and_port(s).map(|(ip, _)| ip)
}

/// Returns `true` when `s` is a bare email address (`local@domain.tld`) and NOT a URL with userinfo.
pub(crate) fn is_email_indicator(s: &str) -> bool {
    if s.contains("://") || s.contains('/') || s.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

fn is_canonical_hex_hash(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64 | 128) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Lower a resolved IOC indicator list into compact, type-partitioned `FilterExpr::InSet` branches
/// sharing `Arc<Vec<String>>` buffers (at most `IOC_OBSERVABLE_COLS.len()` AST nodes even for
/// 150k+ ThreatFox indicators, instead of `150k × 14 = 2.1M` `FilterExpr::Compare` nodes).
fn build_ioc_match_filter(resolved_strings: Vec<String>) -> FilterExpr {
    let mut ips: Vec<String> = Vec::new();
    let mut hostnames: Vec<String> = Vec::new();
    let mut urls: Vec<String> = Vec::new();
    let mut hashes: Vec<String> = Vec::new();
    let mut emails: Vec<String> = Vec::new();

    for raw in resolved_strings {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        if parse_bare_ip_or_cidr(s) {
            ips.push(s.to_string());
            hostnames.push(s.to_string());
        } else if let Some(bare_ip) = extract_ip_from_ip_port(s) {
            ips.push(bare_ip.to_string());
            hostnames.push(bare_ip.to_string());
            urls.push(s.to_string());
        } else if s.contains("://") {
            urls.push(s.to_string());
        } else if is_email_indicator(s) {
            emails.push(s.to_ascii_lowercase());
        } else if is_canonical_hex_hash(s) {
            hashes.push(s.to_string());
        } else if s.contains('.') && !s.contains('/') && !s.chars().any(char::is_whitespace) {
            hostnames.push(s.to_string());
        } else {
            // Untyped/custom observable: match across hostname, URL, hash, and email columns cleanly.
            hostnames.push(s.to_string());
            urls.push(s.to_string());
            hashes.push(s.to_string());
            emails.push(s.to_ascii_lowercase());
        }
    }

    let mut ors: Vec<FilterExpr> = Vec::with_capacity(IOC_OBSERVABLE_COLS.len());
    let mut push_bucket = |cols: &[&str], vals: Vec<String>| {
        if vals.is_empty() {
            return;
        }
        if vals.len() == 1 {
            let only = vals.into_iter().next().unwrap();
            for &col in cols {
                ors.push(FilterExpr::Compare {
                    field: col.to_string(),
                    op: CmpOp::Eq,
                    value: only.clone(),
                });
            }
        } else {
            let shared = Arc::new(vals);
            for &col in cols {
                ors.push(FilterExpr::InSet {
                    field: col.to_string(),
                    values: Arc::clone(&shared),
                });
            }
        }
    };

    push_bucket(IOC_IP_COLS, ips);
    push_bucket(IOC_HOSTNAME_COLS, hostnames);
    push_bucket(IOC_URL_COLS, urls);
    push_bucket(IOC_HASH_COLS, hashes);
    push_bucket(IOC_EMAIL_COLS, emails);

    if ors.is_empty() {
        FilterExpr::Not(Box::new(FilterExpr::True))
    } else {
        combine_or(ors)
    }
}

const MAX_CACHED_IOC_FEED_FILES: usize = 16;

/// Minimum IOC JSON file size floor (`256 MiB`) so small hosts (<5 GiB RAM)
/// never reject 128–256 MiB IOC feeds that previously loaded.
const MIN_IOC_FEED_FILE_BYTES: usize = 256 * 1024 * 1024;

#[inline]
fn configured_max_ioc_feed_file_bytes() -> u64 {
    nano_budget::RuntimeResourceBudget::detect()
        .ioc_json_max_file_bytes()
        .max(MIN_IOC_FEED_FILE_BYTES) as u64
}

#[inline]
fn configured_max_cached_ioc_feed_total_bytes() -> usize {
    nano_budget::RuntimeResourceBudget::detect()
        .ioc_json_max_file_bytes()
        .max(MIN_IOC_FEED_FILE_BYTES)
}

#[inline]
fn configured_max_ioc_feed_load_indicators() -> usize {
    nano_budget::RuntimeResourceBudget::detect().ioc_feed_max_indicators()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IocFeedFileStamp {
    len: u64,
    mtime_nanos: u128,
    inode: u64,
}

#[derive(Debug, Clone)]
struct CachedIocRow {
    indicator: String,
    tags_lower: Vec<String>,
    expires_at: Option<DateTime<Utc>>,
}

impl CachedIocRow {
    fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.indicator.capacity()
            + self.tags_lower.capacity() * std::mem::size_of::<String>()
            + self.tags_lower.iter().map(String::capacity).sum::<usize>()
    }

    #[inline]
    fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| exp <= now)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedFeedExpiry {
    None,
    Future(DateTime<Utc>),
    Expired,
    Malformed,
}

fn parse_feed_expires_at(raw: Option<&str>, now: DateTime<Utc>) -> ParsedFeedExpiry {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return ParsedFeedExpiry::None;
    };
    match DateTime::parse_from_rfc3339(s) {
        Ok(dt) => {
            let utc = dt.with_timezone(&Utc);
            if utc <= now {
                ParsedFeedExpiry::Expired
            } else {
                ParsedFeedExpiry::Future(utc)
            }
        }
        Err(_) => ParsedFeedExpiry::Malformed,
    }
}

#[derive(Debug)]
struct CachedIocFeedFile {
    stamp: IocFeedFileStamp,
    is_shared: bool,
    /// Entries indexed by normalized provider/feed name.
    by_provider: HashMap<String, Vec<CachedIocRow>>,
    all_rows: Vec<CachedIocRow>,
    approx_bytes: usize,
    last_used_seq: std::sync::atomic::AtomicU64,
}

static IOC_FEED_CACHE_LRU_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

fn canonicalize_ioc_feed_provider(raw: &str) -> String {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    match norm.as_str() {
        "tor" | "tor_exit" | "tor_exits" | "tor_exit_node" => "tor_exit_nodes".to_string(),
        _ => norm,
    }
}

fn stat_ioc_feed_file_detailed(
    path: &std::path::Path,
) -> Result<Option<IocFeedFileStamp>, String> {
    let meta = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "failed to stat IOC feed file"
            );
            return Err(format!("failed to stat IOC feed {}: {e}", path.display()));
        }
    };
    let max_ioc_file_bytes = configured_max_ioc_feed_file_bytes();
    if meta.len() > max_ioc_file_bytes {
        tracing::warn!(
            path = %path.display(),
            bytes = meta.len(),
            max_bytes = max_ioc_file_bytes,
            "IOC feed file exceeds safety size cap; skipping feed load"
        );
        return Err(format!(
            "IOC feed {} exceeds safety size cap ({} > {} bytes)",
            path.display(),
            meta.len(),
            max_ioc_file_bytes
        ));
    }
    let mtime_nanos = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt as _;
        meta.ino()
    };
    #[cfg(not(unix))]
    let inode = 0u64;
    Ok(Some(IocFeedFileStamp {
        len: meta.len(),
        mtime_nanos,
        inode,
    }))
}

fn parse_ioc_feed_file_detailed(
    path: &std::path::Path,
    stamp: IocFeedFileStamp,
    is_shared: bool,
) -> Result<Option<CachedIocFeedFile>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "failed to read IOC feed file"
            );
            return Err(format!("failed to read IOC feed {}: {e}", path.display()));
        }
    };
    let now = Utc::now();
    let mut doc_expires_raw: Option<String> = None;
    let mut records: Vec<serde_json::Value> = Vec::new();
    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) {
        match parsed {
            serde_json::Value::Array(arr) => records = arr,
            serde_json::Value::Object(mut obj) => {
                doc_expires_raw = obj
                    .get("expires_at")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if let Some(serde_json::Value::Array(arr)) = obj
                    .remove("indicators")
                    .or_else(|| obj.remove("entries"))
                    .or_else(|| obj.remove("items"))
                    .or_else(|| obj.remove("records"))
                {
                    records = arr;
                } else {
                    records.push(serde_json::Value::Object(obj));
                }
            }
            _ => {}
        }
    } else {
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(t) {
                records.push(v);
            } else {
                records.push(serde_json::Value::String(t.to_string()));
            }
        }
    }

    let mut by_provider: HashMap<String, Vec<CachedIocRow>> = HashMap::new();
    let mut all_rows: Vec<CachedIocRow> = Vec::new();

    let doc_expiry = parse_feed_expires_at(doc_expires_raw.as_deref(), now);
    match doc_expiry {
        ParsedFeedExpiry::Malformed => {
            tracing::warn!(
                path = %path.display(),
                "IOC feed file has malformed document-level expires_at; failing closed with 0 entries"
            );
        }
        ParsedFeedExpiry::Expired => {
            tracing::warn!(
                path = %path.display(),
                "IOC feed file document-level expires_at has passed; dropping entries without an explicit future expires_at"
            );
        }
        ParsedFeedExpiry::None | ParsedFeedExpiry::Future(_) => {}
    }

    if doc_expiry != ParsedFeedExpiry::Malformed {
        for rec in records {
            match rec {
                serde_json::Value::String(s) => {
                    if doc_expiry == ParsedFeedExpiry::Expired {
                        continue;
                    }
                    let doc_expires_at = match doc_expiry {
                        ParsedFeedExpiry::Future(dt) => Some(dt),
                        _ => None,
                    };
                    let v = s.trim();
                    if !v.is_empty() && !is_shared {
                        all_rows.push(CachedIocRow {
                            indicator: v.to_string(),
                            tags_lower: Vec::new(),
                            expires_at: doc_expires_at,
                        });
                    }
                }
                serde_json::Value::Object(map) => {
                    let row_expires_raw = map.get("expires_at").and_then(|v| v.as_str());
                    let expires_at =
                        match (parse_feed_expires_at(row_expires_raw, now), doc_expiry) {
                            (ParsedFeedExpiry::Malformed | ParsedFeedExpiry::Expired, _) => {
                                continue
                            }
                            (ParsedFeedExpiry::None, ParsedFeedExpiry::Expired) => continue,
                            (ParsedFeedExpiry::Future(a), ParsedFeedExpiry::Future(b)) => {
                                Some(a.min(b))
                            }
                            (ParsedFeedExpiry::Future(a), _) => Some(a),
                            (ParsedFeedExpiry::None, ParsedFeedExpiry::Future(b)) => Some(b),
                            (ParsedFeedExpiry::None, ParsedFeedExpiry::None) => None,
                            (_, ParsedFeedExpiry::Malformed) => continue,
                        };
                    let ind_val = [
                        "indicator",
                        "value",
                        "ioc",
                        "ip",
                        "domain",
                        "hostname",
                        "url",
                        "hash",
                        "sha256",
                    ]
                    .iter()
                    .filter_map(|k| map.get(*k).and_then(|v| v.as_str()))
                    .map(str::trim)
                    .find(|s| !s.is_empty());
                    let Some(ind) = ind_val else {
                        continue;
                    };
                    let mut tags_lower = Vec::new();
                    for k in [
                        "type",
                        "ioc_type",
                        "indicator_type",
                        "threat_type",
                        "malware",
                        "category",
                        "tag",
                        "severity",
                    ] {
                        if let Some(s) = map.get(k).and_then(|v| v.as_str()) {
                            let t = s.trim().to_ascii_lowercase();
                            if !t.is_empty() {
                                tags_lower.push(t);
                            }
                        }
                    }
                    if let Some(arr) = map.get("tags").and_then(|v| v.as_array()) {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                let t = s.trim().to_ascii_lowercase();
                                if !t.is_empty() && !tags_lower.contains(&t) {
                                    tags_lower.push(t);
                                }
                            }
                        }
                    }
                    let row = CachedIocRow {
                        indicator: ind.to_string(),
                        tags_lower,
                        expires_at,
                    };
                    if is_shared {
                        let mut providers: Vec<String> = Vec::new();
                        for k in ["feed", "feed_name", "source", "provider", "list", "name"] {
                            if let Some(s) = map.get(k).and_then(|v| v.as_str()) {
                                let p = canonicalize_ioc_feed_provider(s);
                                if !p.is_empty() && !providers.contains(&p) {
                                    providers.push(p);
                                }
                            }
                        }
                        if let Some(list_name) = map
                            .get("data")
                            .and_then(|d| d.get("ioc_list"))
                            .and_then(|v| v.as_str())
                        {
                            let p = canonicalize_ioc_feed_provider(list_name);
                            if !p.is_empty() && !providers.contains(&p) {
                                providers.push(p);
                            }
                        }
                        for p in providers {
                            by_provider.entry(p).or_default().push(row.clone());
                        }
                    } else {
                        all_rows.push(row);
                    }
                }
                _ => {}
            }
        }
    }

    let approx_bytes = all_rows.iter().map(CachedIocRow::approx_bytes).sum::<usize>()
        + by_provider
            .iter()
            .map(|(k, v)| k.capacity() + v.iter().map(CachedIocRow::approx_bytes).sum::<usize>())
            .sum::<usize>()
        + std::mem::size_of::<CachedIocFeedFile>();
    let seq = IOC_FEED_CACHE_LRU_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    Ok(Some(CachedIocFeedFile {
        stamp,
        is_shared,
        by_provider,
        all_rows,
        approx_bytes,
        last_used_seq: std::sync::atomic::AtomicU64::new(seq),
    }))
}

fn load_cached_ioc_feed_file_detailed(
    path: &std::path::Path,
    is_shared: bool,
) -> Result<Option<Arc<CachedIocFeedFile>>, String> {
    use std::sync::atomic::Ordering;
    static CACHE: OnceLock<std::sync::Mutex<HashMap<std::path::PathBuf, Arc<CachedIocFeedFile>>>> =
        OnceLock::new();
    let Some(stamp) = stat_ioc_feed_file_detailed(path)? else {
        return Ok(None);
    };
    let cache = CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(existing) = guard.get(path) {
            if existing.stamp == stamp && existing.is_shared == is_shared {
                let seq = IOC_FEED_CACHE_LRU_SEQ.fetch_add(1, Ordering::Relaxed);
                existing.last_used_seq.store(seq, Ordering::Relaxed);
                return Ok(Some(Arc::clone(existing)));
            }
        }
    }
    let Some(parsed_raw) = parse_ioc_feed_file_detailed(path, stamp, is_shared)? else {
        return Ok(None);
    };
    let parsed = Arc::new(parsed_raw);
    let max_ioc_cache_bytes = configured_max_cached_ioc_feed_total_bytes();
    if parsed.approx_bytes <= max_ioc_cache_bytes {
        if let Ok(mut guard) = cache.lock() {
            guard.remove(path);
            let mut total_bytes: usize = guard.values().map(|v| v.approx_bytes).sum();
            while (guard.len() >= MAX_CACHED_IOC_FEED_FILES
                || total_bytes.saturating_add(parsed.approx_bytes) > max_ioc_cache_bytes)
                && !guard.is_empty()
            {
                let Some(lru_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.last_used_seq.load(Ordering::Relaxed))
                    .map(|(k, _)| k.clone())
                else {
                    break;
                };
                if let Some(evicted) = guard.remove(&lru_key) {
                    total_bytes = total_bytes.saturating_sub(evicted.approx_bytes);
                }
            }
            guard.insert(path.to_path_buf(), Arc::clone(&parsed));
        }
    }
    Ok(Some(parsed))
}

/// Resolve the pod-local enrichment feeds directory from env (checking explicit override,
/// shared volume path, Multi-VM object-store cache dir, explicit file parent dirs, and
/// `{NANO_OCSF_DATA_DIR}/enrichment_feeds` fallback in priority order; D30-7).
pub(crate) fn resolve_enrichment_feeds_dir_from_env() -> Option<std::path::PathBuf> {
    for var in [
        "NANO_OCSF_ENRICHMENT_FEEDS_DIR",
        "NANO_ENRICHMENT_FEEDS_DIR",
        "NANO_ENRICHMENT_FEEDS_CACHE_DIR",
    ] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(std::path::PathBuf::from(trimmed));
            }
        }
    }
    for file_var in ["NANO_OCSF_IOC_JSON", "NANO_OCSF_IPINFO_MMDB"] {
        if let Ok(val) = std::env::var(file_var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                if let Some(parent) = std::path::Path::new(trimmed).parent() {
                    if !parent.as_os_str().is_empty() {
                        return Some(parent.to_path_buf());
                    }
                }
            }
        }
    }
    if let Ok(data_dir) = std::env::var("NANO_OCSF_DATA_DIR") {
        let trimmed = data_dir.trim();
        if !trimmed.is_empty() {
            return Some(
                std::path::PathBuf::from(trimmed)
                    .join(nanosiem_core::enrichment::nano_feeds::NANO_ENRICHMENT_FEEDS_SUBDIR),
            );
        }
    }
    None
}

pub(crate) const MAX_IOC_FEED_LOAD_INDICATORS: usize = 250_000;

/// Load indicator values for `ioc in feed("<name>")` or `ioc in <provider>("<subfilter>")` from
/// `feeds_dir` (checking `<name>.json`, `custom_<name>.json`, and cached `ioc.json`).
/// Handles both:
/// - `ioc in feed("tor_exit_nodes")` / `ioc in feed("threatfox")` / `ioc in feed("threatfox:botnet_cc")`
///   (where the nPL parser passes `feed_name = "feed"`, `feed_arg = "<actual_feed>"`), AND
/// - `ioc in threatfox("botnet_cc")` / `ioc in misp("domain")`.
pub fn load_ioc_values_from_feeds_dir(
    feeds_dir: &std::path::Path,
    feed_name: &str,
    feed_arg: &str,
) -> Vec<String> {
    load_ioc_values_from_feeds_dir_with_truncation(feeds_dir, feed_name, feed_arg).0
}

/// Same as [`load_ioc_values_from_feeds_dir`], also returning `true` when the underlying feed
/// contained more than [`MAX_IOC_FEED_LOAD_INDICATORS`] unique active indicators so callers
/// never silently truncate.
pub fn load_ioc_values_from_feeds_dir_with_truncation(
    feeds_dir: &std::path::Path,
    feed_name: &str,
    feed_arg: &str,
) -> (Vec<String>, bool) {
    let (vals, truncated, _err) =
        load_ioc_values_from_feeds_dir_detailed(feeds_dir, feed_name, feed_arg);
    (vals, truncated)
}

/// Load indicator values for `ioc in feed(...)` from `feeds_dir`, returning
/// `(values, truncated, source_error)` so callers can surface I/O or size-cap failures
/// as `RETRO_INDICATOR_SOURCE_UNAVAILABLE` instead of silently presenting a clean `"not_seen"`.
pub fn load_ioc_values_from_feeds_dir_detailed(
    feeds_dir: &std::path::Path,
    feed_name: &str,
    feed_arg: &str,
) -> (Vec<String>, bool, Option<String>) {
    // Unwrap `feed("<name>")` (and optional `feed("<name>:<subfilter>")`) produced by `ioc_filter`
    // in `nanosiem-core/src/query/parser/search_expr.rs`!
    let (effective_name, effective_arg): (&str, &str) =
        if feed_name.trim().eq_ignore_ascii_case("feed") {
            let trimmed_arg = feed_arg.trim();
            if let Some((p, sub)) = trimmed_arg.split_once(':') {
                (p.trim(), sub.trim())
            } else {
                (trimmed_arg, "")
            }
        } else {
            (feed_name.trim(), feed_arg.trim())
        };

    // Security (Opus 5.5 HIGH): reject any raw feed name containing path separators or traversal
    // tokens before building file candidates, and derive ALL file names solely from `safe_name`.
    if effective_name.contains('/') || effective_name.contains('\\') || effective_name.contains("..") {
        return (Vec::new(), false, None);
    }
    let safe_name: String = effective_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect();
    if safe_name.is_empty() {
        return (Vec::new(), false, None);
    }
    let safe_provider = canonicalize_ioc_feed_provider(effective_name);
    let safe_name_provider = canonicalize_ioc_feed_provider(&safe_name);
    let want_arg = effective_arg.to_ascii_lowercase();
    let now = Utc::now();

    let mut candidates = vec![
        feeds_dir.join(format!("{safe_name}.json")),
        feeds_dir.join(format!("custom_{safe_name}.json")),
        feeds_dir.join(format!("bulk_ioc_{safe_name}.json")),
    ];
    if safe_name_provider != safe_name.to_ascii_lowercase() {
        candidates.push(feeds_dir.join(format!("{safe_name_provider}.json")));
    }
    candidates.push(feeds_dir.join("ioc_lists.json"));
    candidates.push(feeds_dir.join("platform_ioc.json"));
    candidates.push(feeds_dir.join("ioc.json"));

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut truncated = false;
    let mut first_error: Option<String> = None;

    for path in candidates {
        // Defense-in-depth containment check: every candidate MUST remain a direct child of `feeds_dir`.
        if path.parent() != Some(feeds_dir) {
            continue;
        }
        let is_shared_ioc_file = path
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| {
                n.eq_ignore_ascii_case("ioc.json")
                    || n.eq_ignore_ascii_case("ioc_lists.json")
                    || n.eq_ignore_ascii_case("platform_ioc.json")
            });
        let cached = match load_cached_ioc_feed_file_detailed(&path, is_shared_ioc_file) {
            Ok(Some(c)) => c,
            Ok(None) => continue,
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
                continue;
            }
        };
        let slice: &[CachedIocRow] = if is_shared_ioc_file {
            match cached
                .by_provider
                .get(&safe_provider)
                .or_else(|| cached.by_provider.get(&safe_name_provider))
            {
                Some(v) => v.as_slice(),
                None => continue,
            }
        } else {
            cached.all_rows.as_slice()
        };

        for row in slice {
            if row.is_expired_at(now) {
                continue;
            }
            if !want_arg.is_empty() && !row.tags_lower.iter().any(|t| t == &want_arg) {
                continue;
            }
            let max_indicators = configured_max_ioc_feed_load_indicators();
            if seen.insert(row.indicator.to_ascii_lowercase()) {
                if out.len() >= max_indicators {
                    truncated = true;
                    tracing::warn!(
                        feed = %safe_provider,
                        subfilter = %want_arg,
                        limit = max_indicators,
                        "IOC feed indicator list reached safety cap; truncating remaining entries"
                    );
                    break;
                }
                out.push(row.indicator.clone());
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    (out, truncated, first_error)
}

/// Pre-resolve every `ioc in lookup(...)` and `ioc in feed(...)` term in `query` into concrete
/// `IocMatch::values` using `lookup_provider` and `feeds_dir` (defaulting to
/// `NANO_OCSF_ENRICHMENT_FEEDS_DIR` when `None`).
pub fn resolve_ioc_sources_in_query(
    query: &mut Query,
    lookup_provider: Option<&dyn LookupTableProvider>,
    feeds_dir: Option<&std::path::Path>,
) -> Result<(), String> {
    resolve_ioc_sources_in_query_for_tenant(query, "default", lookup_provider, feeds_dir)
}

pub fn resolve_ioc_sources_in_query_for_tenant(
    query: &mut Query,
    tenant_id: &str,
    lookup_provider: Option<&dyn LookupTableProvider>,
    feeds_dir: Option<&std::path::Path>,
) -> Result<(), String> {
    fn resolve_expr(
        expr: &mut SearchExpr,
        tenant_id: &str,
        lookup_provider: Option<&dyn LookupTableProvider>,
        feeds_dir: Option<&std::path::Path>,
    ) -> Result<(), String> {
        match expr {
            SearchExpr::IocMatch {
                values,
                feed,
                lookup,
            } => {
                if values.is_empty() {
                    if let Some(lkp) = lookup.as_ref() {
                        if let Some(provider) = lookup_provider {
                            if let Some(indexed) = provider.get_indexed_table(tenant_id, &lkp.table)
                            {
                                let default_col = indexed.primary_key();
                                let mut seen = HashSet::new();
                                for row in indexed.rows() {
                                    let Some(obj) = row.as_object() else {
                                        continue;
                                    };
                                    let cell = if let Some(ref col) = lkp.column {
                                        obj.get(col)
                                    } else if let Some(pk) = default_col {
                                        obj.get(pk)
                                    } else {
                                        ["indicator", "value", "ioc", "ip", "domain", "hash"]
                                            .iter()
                                            .find_map(|k| obj.get(*k))
                                            .or_else(|| obj.values().next())
                                    };
                                    let s_opt = match cell {
                                        Some(serde_json::Value::String(s)) => {
                                            Some(s.trim().to_string())
                                        }
                                        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
                                        Some(serde_json::Value::Bool(b)) => Some(b.to_string()),
                                        _ => None,
                                    };
                                    if let Some(s) = s_opt {
                                        if !s.is_empty() && seen.insert(s.to_ascii_lowercase()) {
                                            values.push(CoreValue::String(s));
                                            if values.len() >= 50_000 {
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            // Unknown lookup table on an active provider resolves to empty (`Not(True)`)
                            // instead of deferring an unfiltered full-table scan to post-pipeline (Opus 5.5 MEDIUM).
                            *lookup = None;
                        }
                    } else if let Some(fd) = feed.as_ref() {
                        let env_dir = feeds_dir
                            .map(|p| p.to_path_buf())
                            .or_else(resolve_enrichment_feeds_dir_from_env);
                        if let Some(dir) = env_dir {
                            let loaded = load_ioc_values_from_feeds_dir(&dir, &fd.name, &fd.arg);
                            for v in loaded {
                                values.push(CoreValue::String(v));
                            }
                            *feed = None;
                        }
                    }
                }
            }
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
                resolve_expr(l, tenant_id, lookup_provider, feeds_dir)?;
                resolve_expr(r, tenant_id, lookup_provider, feeds_dir)?;
            }
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
                resolve_expr(inner, tenant_id, lookup_provider, feeds_dir)?;
            }
            SearchExpr::InSubsearch { subsearch, .. } => {
                resolve_ioc_sources_in_query_for_tenant(
                    subsearch,
                    tenant_id,
                    lookup_provider,
                    feeds_dir,
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    match query {
        Query::Search(expr) => resolve_expr(expr, tenant_id, lookup_provider, feeds_dir),
        Query::Piped { source, command } => {
            resolve_ioc_sources_in_query_for_tenant(source, tenant_id, lookup_provider, feeds_dir)?;
            match command {
                Command::Where { condition } => {
                    resolve_expr(condition, tenant_id, lookup_provider, feeds_dir)?;
                }
                Command::Transaction {
                    startswith,
                    endswith,
                    ..
                } => {
                    if let Some(expr) = startswith {
                        resolve_expr(expr, tenant_id, lookup_provider, feeds_dir)?;
                    }
                    if let Some(expr) = endswith {
                        resolve_expr(expr, tenant_id, lookup_provider, feeds_dir)?;
                    }
                }
                Command::Sequence { conditions, .. } => {
                    for cond in conditions {
                        resolve_expr(cond, tenant_id, lookup_provider, feeds_dir)?;
                    }
                }
                Command::Funnel { steps, .. } => {
                    for (_, cond) in steps {
                        resolve_expr(cond, tenant_id, lookup_provider, feeds_dir)?;
                    }
                }
                Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                    resolve_ioc_sources_in_query_for_tenant(
                        subsearch,
                        tenant_id,
                        lookup_provider,
                        feeds_dir,
                    )?;
                }
                _ => {}
            }
            Ok(())
        }
    }
}

/// Returns `true` when `query` contains any `ioc in feed(...)` or `ioc in lookup(...)` expression
/// whose concrete IOC value list has not yet been resolved.
pub(crate) fn query_contains_unresolved_ioc(query: &Query) -> bool {
    fn expr_has(expr: &SearchExpr) -> bool {
        match expr {
            SearchExpr::IocMatch {
                values,
                feed,
                lookup,
            } => values.is_empty() && (feed.is_some() || lookup.is_some()),
            SearchExpr::And(l, r) | SearchExpr::Or(l, r) => expr_has(l) || expr_has(r),
            SearchExpr::Not(inner) | SearchExpr::Group(inner) => expr_has(inner),
            SearchExpr::InSubsearch { subsearch, .. } => query_contains_unresolved_ioc(subsearch),
            _ => false,
        }
    }

    match query {
        Query::Search(expr) => expr_has(expr),
        Query::Piped { source, command } => {
            if query_contains_unresolved_ioc(source) {
                return true;
            }
            match command {
                Command::Where { condition } => expr_has(condition),
                Command::Transaction {
                    startswith,
                    endswith,
                    ..
                } => {
                    startswith.as_ref().is_some_and(expr_has)
                        || endswith.as_ref().is_some_and(expr_has)
                }
                Command::Sequence { conditions, .. } => conditions.iter().any(expr_has),
                Command::Funnel { steps, .. } => steps.iter().any(|(_, cond)| expr_has(cond)),
                Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                    query_contains_unresolved_ioc(subsearch)
                }
                _ => false,
            }
        }
    }
}

/// Translate deferred base-search conjuncts into post-pipeline stages, lowering any unresolved
/// `ioc in lookup("table"[, "col"])` into composable `Command::Lookup` + `Command::Where` stages
/// so `pipes.rs` resolves the table live against `PostPipeContext::lookup_provider`.
fn lower_deferred_where_to_post(expr: &SearchExpr, post_stages: &mut Vec<PostPipeStage>) {
    let mut conjuncts = Vec::new();
    flatten_search_and(expr, &mut conjuncts);
    let mut remaining_where: Vec<SearchExpr> = Vec::new();

    for c in conjuncts {
        if let SearchExpr::IocMatch {
            values,
            lookup: Some(lkp),
            ..
        } = c
        {
            if values.is_empty() {
                // Empty string signals `apply_lookup_stage` to resolve the table's
                // actual `primary_key` / first column from lookup metadata instead of
                // hardcoding `"indicator"`.
                let key_col = lkp.column.clone().unwrap_or_default();
                let mut temp_cols = Vec::with_capacity(IOC_OBSERVABLE_COLS.len());
                for (idx, &obs_col) in IOC_OBSERVABLE_COLS.iter().enumerate() {
                    let marker = format!("__ioc_lkp_{idx}");
                    post_stages.push(PostPipeStage::Command(Command::Lookup {
                        table_name: lkp.table.clone(),
                        event_field: obs_col.to_string(),
                        key_field: key_col.clone(),
                        output_fields: Some(vec![key_col.clone()]),
                        output_renames: vec![nanosiem_core::query::FieldRename {
                        from: key_col.clone(),
                        to: marker.clone(),
                    }],
                        output_new: false,
                        case_insensitive: true,
                    }));
                    temp_cols.push(marker);
                }
                let cond = temp_cols
                    .iter()
                    .map(|m| {
                        SearchExpr::BooleanFunction(EvalExpression::FunctionCall {
                            name: "isnotnull".to_string(),
                            args: vec![EvalExpression::Field(m.clone())],
                        })
                    })
                    .reduce(|acc, item| SearchExpr::Or(Box::new(acc), Box::new(item)))
                    .unwrap();
                post_stages.push(PostPipeStage::Command(Command::Where { condition: cond }));
                post_stages.push(PostPipeStage::Command(Command::Fields {
                    fields: temp_cols,
                    keep: false,
                }));
                continue;
            }
        }
        remaining_where.push(c.clone());
    }

    if let Some(cond) = remaining_where
        .into_iter()
        .reduce(|acc, item| SearchExpr::And(Box::new(acc), Box::new(item)))
    {
        post_stages.push(PostPipeStage::Command(Command::Where { condition: cond }));
    }
}

fn combine_or(parts: Vec<FilterExpr>) -> FilterExpr {
    let mut flat = Vec::new();
    for p in parts {
        match p {
            FilterExpr::Or(cs) => flat.extend(cs),
            other => flat.push(other),
        }
    }
    match flat.len() {
        0 => FilterExpr::True,
        1 => flat.pop().unwrap(),
        _ => FilterExpr::Or(flat),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nano_spool::query::npl::ExecutionGear;
    use nano_spool::storage::{ByteRangeReader, MemoryByteReader, SegmentWriter, WriterConfig};
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use serde_json::json;

    const NOW_MS: i64 = 1_787_083_200_000; // 2026-08-18T20:00:00Z

    fn make_range(start: &str, end: &str) -> TimeRangeInput {
        TimeRangeInput::new(start.parse().unwrap(), end.parse().unwrap())
    }

    fn build_test_segment(source_type: &str, source_type_id: u16, class_uid: u32) -> Arc<SegmentReader> {
        let rec = OcsfRecord {
            id: mint_uuidv8(NOW_MS - 60_000, class_uid, 1, 42),
            event_time_ms: NOW_MS - 60_000,
            ingest_time_ms: NOW_MS,
            class_uid,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id,
            source_type: source_type.to_string(),
            payload: json!({
                "class_uid": class_uid,
                "time": NOW_MS - 60_000,
                "device": { "hostname": "wks-01" },
                "message": "test event"
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let (buf, _meta) = SegmentWriter::write_to_vec(vec![rec], WriterConfig::default())
            .expect("write in-memory segment");
        let reader: Arc<dyn ByteRangeReader> = Arc::new(MemoryByteReader::new(buf));
        Arc::new(SegmentReader::open_header(reader).expect("open segment header"))
    }

    #[test]
    fn compiles_match_all_and_empty_queries() {
        for q in ["", "   ", "*", "search *"] {
            let compiled = compile_core_query(q, None, NOW_MS).unwrap();
            assert_eq!(compiled.display_type, DisplayType::Events);
            assert!(!compiled.is_aggregation);
            assert!(!compiled.has_explicit_sort);
            assert!(!compiled.has_explicit_limit);
            assert_eq!(compiled.plan.gear, ExecutionGear::Gear1PureRust);
            assert!(matches!(compiled.plan.scan_filter, FilterExpr::True));
            assert!(compiled.plan.select_all_fields);
            assert!(compiled.plan.required_columns.contains("_id"));
        }
    }

    #[test]
    fn compiles_sysmon_wildcard_filter_to_contains_ignore_case() {
        let compiled = compile_core_query(
            "source_type=windows_sysmon process.cmd_line=*powershell*",
            None,
            NOW_MS,
        )
        .unwrap();
        assert_eq!(compiled.display_type, DisplayType::Events);
        assert_eq!(compiled.plan.gear, ExecutionGear::Gear1PureRust);

        match &compiled.plan.scan_filter {
            FilterExpr::And(parts) => {
                assert_eq!(parts.len(), 2);
                assert!(matches!(
                    &parts[0],
                    FilterExpr::Compare { field, op: CmpOp::Eq, value }
                        if field == "source_type" && value == "windows_sysmon"
                ));
                assert!(matches!(
                    &parts[1],
                    FilterExpr::Compare { field, op: CmpOp::ContainsIgnoreCase, value }
                        if field == "process.cmd_line" && value == "powershell"
                ));
            }
            other => panic!("expected FilterExpr::And, got {other:?}"),
        }
    }

    #[test]
    fn compiles_ocsf_or_stats_dc_sort_head_query() {
        let q = r#"src_endpoint.ip="10.0.0.1" OR dst_endpoint.ip=8.8.8.8 | stats count, dc(device.hostname) by actor.user.name | sort -count | head 20"#;
        let compiled = compile_core_query(q, None, NOW_MS).unwrap();
        assert_eq!(compiled.display_type, DisplayType::Table);
        assert!(compiled.is_aggregation);
        assert!(compiled.has_explicit_sort);
        assert!(compiled.has_explicit_limit);
        assert_eq!(compiled.plan.gear, ExecutionGear::Gear1PureRust);

        // Scan filter preserves native OCSF paths verbatim.
        match &compiled.plan.scan_filter {
            FilterExpr::Or(parts) => {
                assert_eq!(parts.len(), 2);
                assert!(matches!(
                    &parts[0],
                    FilterExpr::Compare { field, op: CmpOp::Eq, value }
                        if field == "src_endpoint.ip" && value == "10.0.0.1"
                ));
                assert!(matches!(
                    &parts[1],
                    FilterExpr::Compare { field, op: CmpOp::Eq, value }
                        if field == "dst_endpoint.ip" && value == "8.8.8.8"
                ));
            }
            other => panic!("expected Or filter, got {other:?}"),
        }

        // Pipe stages: Stats, Sort, Head
        assert_eq!(compiled.plan.stages.len(), 3);
        match &compiled.plan.stages[0] {
            PipeStage::Stats { aggs, by } => {
                assert_eq!(by, &vec!["actor.user.name".to_string()]);
                assert_eq!(aggs.len(), 2);
                assert_eq!(aggs[0].func, NocsfAggFunc::Count);
                assert_eq!(aggs[0].alias, "count");
                assert_eq!(
                    aggs[1].func,
                    NocsfAggFunc::DistinctCount("device.hostname".to_string())
                );
                assert_eq!(aggs[1].alias, "dc");
            }
            other => panic!("expected Stats stage, got {other:?}"),
        }
        assert!(matches!(
            &compiled.plan.stages[1],
            PipeStage::Sort(keys) if keys.len() == 1 && keys[0].field == "count" && keys[0].descending
        ));
        assert!(matches!(&compiled.plan.stages[2], PipeStage::Head(20)));
    }

    #[test]
    fn compiles_native_ocsf_timechart_top_and_prevalence() {
        let tc = compile_core_query(
            r#"dst_endpoint.location.country_name="United States" | timechart span=5m count"#,
            None,
            NOW_MS,
        )
        .unwrap();
        assert_eq!(tc.display_type, DisplayType::Timechart);
        assert!(tc.is_aggregation);
        assert_eq!(tc.plan.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &tc.plan.scan_filter,
            FilterExpr::Compare { field, op: CmpOp::Eq, value }
                if field == "dst_endpoint.location.country_name" && value == "United States"
        ));
        assert!(matches!(
            &tc.plan.stages[0],
            PipeStage::Timechart { span_ms: 300_000, aggs, by }
                if aggs.len() == 1 && aggs[0].func == NocsfAggFunc::Count && by.is_empty()
        ));

        let top = compile_core_query("* | top 10 process.name", None, NOW_MS).unwrap();
        assert_eq!(top.display_type, DisplayType::RankedBar);
        assert!(top.is_aggregation);
        assert!(top.has_explicit_limit);
        assert_eq!(top.plan.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &top.plan.stages[0],
            PipeStage::Top { limit: 10, fields, show_percent: true }
                if fields == &vec!["process.name".to_string()]
        ));

        let prev = compile_core_query("* | prevalence", None, NOW_MS).unwrap();
        assert_eq!(prev.display_type, DisplayType::Events);
        assert!(!prev.is_aggregation);
        assert_eq!(prev.plan.gear, ExecutionGear::Gear1PureRust);
        assert!(prev.post_stages.is_empty());
        assert!(matches!(
            &prev.plan.stages[0],
            PipeStage::Prevalence {
                field: None,
                conditions,
            } if conditions.is_empty()
        ));

        let prev_field =
            compile_core_query("* | prevalence dst_endpoint.ip", None, NOW_MS).unwrap();
        assert!(prev_field.post_stages.is_empty());
        assert!(matches!(
            &prev_field.plan.stages[0],
            PipeStage::Prevalence {
                field: Some(f),
                conditions,
            } if f == "dst_endpoint.ip" && conditions.is_empty()
        ));

        // ALL filtered `| prevalence <conditions>` queries compile natively into Gear-1
        // `PipeStage::Prevalence { field: None, conditions }` (zero 50k post-pipeline cap, exact
        // per-kind evaluation across all 8 entity kinds).
        for (q, expected_len) in [
            ("* | prevalence registered_domain_prevalence < 5", 1),
            ("* | prevalence domain_prevalence < 5", 1),
            ("* | prevalence hash_prevalence < 5", 1),
            ("* | prevalence dst_ip_prevalence < 5", 1),
            ("* | prevalence src_ip_prevalence < 5", 1),
            ("* | prevalence process_prevalence < 5", 1),
            ("* | prevalence web_src_ip_prevalence < 5", 1),
            ("* | prevalence parent_child_prevalence <= 2", 1),
            (
                "* | prevalence hash_prevalence < 5 AND process_prevalence < 3",
                2,
            ),
            (
                "* | prevalence hash_first_seen > now() - 24h",
                1,
            ),
        ] {
            let compiled = compile_core_query(q, None, NOW_MS).unwrap();
            assert_eq!(
                compiled.plan.gear,
                ExecutionGear::Gear1PureRust,
                "expected Gear-1 PureRust for `{q}`"
            );
            assert!(
                compiled.post_stages.is_empty(),
                "expected zero post_stages (no 50k cap) for `{q}`, got {:?}",
                compiled.post_stages
            );
            assert!(
                compiled.plan.stages.iter().any(|s| matches!(
                    s,
                    PipeStage::Prevalence {
                        field: None,
                        conditions,
                    } if conditions.len() == expected_len
                )),
                "expected native Gear-1 PipeStage::Prevalence with {expected_len} condition(s) for `{q}`"
            );
        }
    }

    /// Mythos f041: the native prevalence stage never reads the global snapshot for a
    /// source-restricted, artifact-restricted, or detections-denied caller — and filtered
    /// `| prevalence <conditions>` fails closed rather than passing rows unfiltered.
    #[test]
    fn f041_native_prevalence_stage_is_removed_for_restricted_scopes() {
        let q = "* | prevalence dst_endpoint.ip | where prevalence_host_count < 5";
        let restricted =
            ScopeSet::from_denied(["hr_payroll".to_string()].into_iter().collect());
        let no_detections = ScopeSet::unrestricted().with_signals_denied(true);
        for scope in [&restricted, &no_detections] {
            let mut compiled = compile_core_query(q, None, NOW_MS).unwrap();
            assert!(compiled
                .plan
                .stages
                .iter()
                .any(|s| matches!(s, PipeStage::Prevalence { .. })));
            assert_eq!(enforce_native_prevalence_scope(&mut compiled, scope), 1);
            assert!(!compiled
                .plan
                .stages
                .iter()
                .any(|s| matches!(s, PipeStage::Prevalence { .. })));

            let mut filtered =
                compile_core_query("* | prevalence hash_prevalence < 5", None, NOW_MS).unwrap();
            assert_eq!(enforce_native_prevalence_scope(&mut filtered, scope), 1);
            assert!(!filtered
                .plan
                .stages
                .iter()
                .any(|s| matches!(s, PipeStage::Prevalence { .. })));
            assert!(
                filtered.plan.stages.iter().any(|s| matches!(
                    s,
                    PipeStage::Where(FilterExpr::Not(inner)) if matches!(inner.as_ref(), FilterExpr::True)
                )),
                "filtered prevalence must fail closed when restricted"
            );
        }
    }

    #[test]
    fn f041_unrestricted_caller_keeps_native_prevalence() {
        let mut compiled = compile_core_query("* | prevalence", None, NOW_MS).unwrap();
        assert_eq!(
            enforce_native_prevalence_scope(&mut compiled, &ScopeSet::unrestricted()),
            0
        );
        assert!(matches!(
            &compiled.plan.stages[0],
            PipeStage::Prevalence {
                field: None,
                conditions,
            } if conditions.is_empty()
        ));
    }

    #[test]
    fn compiles_ocsf_auth_3002_and_exists_and_in_and_regex() {
        let auth = compile_core_query(r#"class_uid=3002 user.name="alice""#, None, NOW_MS).unwrap();
        assert_eq!(auth.plan.class_uid_hint, Some(3002));
        match &auth.plan.scan_filter {
            FilterExpr::And(parts) => {
                assert!(parts.iter().any(|p| matches!(
                    p,
                    FilterExpr::Compare { field, op: CmpOp::Eq, value }
                        if field == "user.name" && value == "alice"
                )));
            }
            other => panic!("expected And filter, got {other:?}"),
        }

        // `EXISTS(src_endpoint.ip)`, `dst_endpoint.ip=*`, `IN (...)`, regex `/.../i`
        let complex = compile_core_query(
            r#"EXISTS(src_endpoint.ip) AND dst_endpoint.ip=* AND http_response.code IN (200, 404) AND process.name=/^cmd\.exe$/i"#,
            None,
            NOW_MS,
        )
        .unwrap();
        match &complex.plan.scan_filter {
            FilterExpr::And(parts) => {
                assert_eq!(parts.len(), 4);
                assert!(matches!(
                    &parts[0],
                    FilterExpr::Compare { field, op: CmpOp::Neq, value }
                        if field == "src_endpoint.ip" && value.is_empty()
                ));
                assert!(matches!(
                    &parts[1],
                    FilterExpr::Compare { field, op: CmpOp::Neq, value }
                        if field == "dst_endpoint.ip" && value.is_empty()
                ));
                assert!(matches!(&parts[2], FilterExpr::Or(in_parts) if in_parts.len() == 2));
                assert!(matches!(
                    &parts[3],
                    FilterExpr::Compare { field, op: CmpOp::RegexIgnoreCase, value }
                        if field == "process.name" && value == r"^cmd\.exe$"
                ));
            }
            other => panic!("expected 4-way And, got {other:?}"),
        }
    }

    /// Wave 4B P1: live `/api/search` returned 0 for `cloud.provider=/vercel/` and
    /// `=~"vercel"` but 16 for `/Vercel/`. Regex is case-insensitive by default on every
    /// path; an inline `(?-i)` opts back into a case-sensitive match.
    #[test]
    fn regex_comparisons_are_case_insensitive_unless_pattern_opts_out() {
        use nano_spool::query::filter_eval::CompiledOp;
        let compare = |q: &str| -> (CmpOp, String) {
            let compiled = compile_core_query(q, None, NOW_MS).unwrap();
            let mut found = None;
            fn walk(e: &FilterExpr, out: &mut Option<(CmpOp, String)>) {
                match e {
                    FilterExpr::Compare { field, op, value } if field == "cloud.provider" => {
                        *out = Some((op.clone(), value.clone()));
                    }
                    FilterExpr::And(v) | FilterExpr::Or(v) => v.iter().for_each(|x| walk(x, out)),
                    FilterExpr::Not(x) => walk(x, out),
                    _ => {}
                }
            }
            walk(&compiled.plan.scan_filter, &mut found);
            found.unwrap_or_else(|| panic!("no cloud.provider compare for {q}"))
        };
        for q in [
            "cloud.provider=/vercel/",
            r#"cloud.provider=~"vercel""#,
            "cloud.provider=/Vercel/",
            "cloud.provider=/(?i)VERCEL/",
        ] {
            let (op, value) = compare(q);
            assert_eq!(op, CmpOp::RegexIgnoreCase, "{q}");
            assert!(
                CompiledOp::compile_for_field("cloud.provider", &op, &value).unwrap().eval_str("Vercel"),
                "{q} must match Vercel"
            );
        }
        let (op, value) = compare("cloud.provider=/(?-i)vercel/");
        let cs = CompiledOp::compile_for_field("cloud.provider", &op, &value).unwrap();
        assert!(!cs.eval_str("Vercel"), "(?-i) is case-sensitive");
        assert!(cs.eval_str("vercel"));
    }

    #[test]
    fn compiles_all_remaining_pipe_commands_and_gear2_dispatch() {
        let q = r#"* | where src_endpoint.ip="10.0.0.1" | eval host_lc=lower(device.hostname) | rename host_lc as h | dedup h | resolve_identity field=src_endpoint.ip | fields h, src_endpoint.ip | tail 15"#;
        let compiled = compile_core_query(q, None, NOW_MS).unwrap();
        // `resolve_identity` routes cleanly to post-pipeline (`pipes.rs`) while prefix stages
        // push `where src_endpoint.ip="10.0.0.1"` down into `scan_filter`!
        assert!(compiled
            .post_stages
            .iter()
            .any(|s| matches!(s, PostPipeStage::Command(Command::ResolveIdentity { .. }))));
        assert!(compiled.has_explicit_limit);
        assert_eq!(compiled.plan.pushed_down_predicates, 1);

        // T2.1: two-pass bounded raw `eventstats` now targets Gear-1 Pure Rust!
        let ev = compile_core_query("* | eventstats count by device.hostname", None, NOW_MS).unwrap();
        assert_eq!(ev.plan.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &ev.plan.stages[0],
            PipeStage::Eventstats { by, .. } if by == &vec!["device.hostname".to_string()]
        ));

        // Explicit `sort -device.hostname | head 10001` (> bounded non-time Top-K cap) dispatches cleanly to Gear-2 DuckDB.
        let g2 = compile_core_query("* | sort -device.hostname | head 10001", None, NOW_MS).unwrap();
        assert_eq!(g2.plan.gear, ExecutionGear::Gear2DuckDb);

        let rare = compile_core_query("* | rare 5 process.name", None, NOW_MS).unwrap();
        assert_eq!(rare.display_type, DisplayType::RankedBar);
        assert_eq!(rare.plan.gear, ExecutionGear::Gear1PureRust);
        assert!(matches!(
            &rare.plan.stages[0],
            PipeStage::Rare { limit: 5, fields } if fields == &vec!["process.name".to_string()]
        ));
    }

    #[test]
    fn resolves_relative_and_absolute_time_ranges_and_injects_bounds() {
        let (s15, e15) = parse_time_range_preset_ms("15m", NOW_MS).unwrap();
        assert_eq!(s15, Some(NOW_MS - 15 * 60_000));
        assert_eq!(e15, Some(NOW_MS));

        let (s24, e24) = parse_time_range_preset_ms("24h", NOW_MS).unwrap();
        assert_eq!(s24, Some(NOW_MS - 86_400_000));
        assert_eq!(e24, Some(NOW_MS));

        let (sall, eall) = parse_time_range_preset_ms("all", NOW_MS).unwrap();
        assert_eq!((sall, eall), (None, None));

        let abs = make_range("2026-08-19T18:00:00Z", "2026-08-19T20:00:00Z");
        let (sa, ea) = resolve_time_range_ms(Some(&abs), NOW_MS).unwrap();
        assert_eq!(sa, Some(abs.start.timestamp_millis()));
        assert_eq!(ea, Some(abs.end.timestamp_millis()));

        let invalid = make_range("2026-08-19T21:00:00Z", "2026-08-19T20:00:00Z");
        assert!(resolve_time_range_ms(Some(&invalid), NOW_MS).is_err());

        // Injects `event_time_ms >= start AND event_time_ms <= end` into `scan_filter` and `time_range_hint`.
        let compiled = compile_core_query("class_uid=1007", Some(&abs), NOW_MS).unwrap();
        assert_eq!(compiled.plan.time_range_hint, (sa, ea));

        // Companion `build_scan_filter_only` matches the compiled `scan_filter` bounds!
        let scan_only = build_scan_filter_only(
            "class_uid=1007 | stats count by device.hostname",
            Some(&abs),
            NOW_MS,
        )
        .unwrap();
        assert!(matches!(scan_only, FilterExpr::And(ref cs) if cs.len() == 3));
    }

    #[test]
    fn narrow_plan_strips_redundant_time_bounds_for_header_only_stats() {
        let seg = build_test_segment(
            "windows_sysmon_ocsf",
            deterministic_source_type_id("windows_sysmon_ocsf"),
            1007,
        );
        let abs = make_range("2026-08-18T19:00:00Z", "2026-08-18T20:00:00Z");
        let compiled = compile_core_query("* | stats count by class_uid", Some(&abs), NOW_MS).unwrap();
        // Before narrowing, time bounds are present in scan_filter.
        assert!(!matches!(compiled.plan.scan_filter, FilterExpr::True));

        let (narrowed, kept) = narrow_plan_for_segments(&compiled.plan, &[seg]);
        assert_eq!(kept.len(), 1);
        // Because the segment sits strictly inside `[19:00, 20:00]`, scan_filter simplifies to
        // `FilterExpr::True` so Tier-A header-only stats execute with 0 column reads!
        assert!(matches!(narrowed.scan_filter, FilterExpr::True));

        // Verify actual Tier-A header-only execution on `QueryEngine`!
        let engine = nano_spool::query::QueryEngine::default();
        let (res, _stats) = engine
            .execute_plan(&narrowed, &kept, &RbacScope::unrestricted())
            .expect("execute header-only plan");
        assert_eq!(res.executed_gear, nano_spool::query::EXECUTED_GEAR_HEADER_ONLY);
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0]["class_uid"], json!(1007));
        assert_eq!(res.rows[0]["count"], json!(1));
    }

    #[test]
    fn executes_compiled_udm_ocsf_and_rbac_queries_end_to_end() {
        use crate::nano_ocsf::fields::format_ocsf_row_for_ui;
        use nano_spool::query::QueryEngine;

        let sysmon_id = deterministic_source_type_id("windows_sysmon_ocsf");
        let okta_id = deterministic_source_type_id("okta_ocsf");

        let r1_id = mint_uuidv8(NOW_MS - 120_000, 1007, 1, 101);
        let r1 = OcsfRecord {
            id: r1_id,
            event_time_ms: NOW_MS - 120_000,
            ingest_time_ms: NOW_MS,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: sysmon_id,
            source_type: "windows_sysmon_ocsf".to_string(),
            payload: json!({
                "class_uid": 1007,
                "time": NOW_MS - 120_000,
                "device": { "hostname": "WKS-01" },
                "src_endpoint": { "ip": "10.0.0.1" },
                "dst_endpoint": { "ip": "8.8.8.8", "location": { "country": "US" } },
                "actor": { "user": { "name": "alice" } },
                "process": { "name": "powershell.exe", "cmd_line": "powershell.exe -enc AAAA" },
                "message": "Sysmon process launch"
            }),
            wire_bytes: 256,
            matched_rule_ids: Vec::new(),
        };

        let r2_id = mint_uuidv8(NOW_MS - 60_000, 3002, 1, 202);
        let r2 = OcsfRecord {
            id: r2_id,
            event_time_ms: NOW_MS - 60_000,
            ingest_time_ms: NOW_MS,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: okta_id,
            source_type: "okta_ocsf".to_string(),
            payload: json!({
                "class_uid": 3002,
                "time": NOW_MS - 60_000,
                "device": { "hostname": "OKTA-IDP" },
                "src_endpoint": { "ip": "198.51.100.7" },
                "user": { "name": "bob" },
                "status": "Success",
                "message": "Okta SSO login"
            }),
            wire_bytes: 200,
            matched_rule_ids: Vec::new(),
        };

        let (b1, _) = SegmentWriter::write_to_vec(vec![r1], WriterConfig::default()).unwrap();
        let (b2, _) = SegmentWriter::write_to_vec(vec![r2], WriterConfig::default()).unwrap();
        let segs = vec![
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(b1))).unwrap()),
            Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(b2))).unwrap()),
        ];
        let engine = QueryEngine::default();
        let open = RbacScope::unrestricted();

        // 1. Raw `*` carries canonical UUIDv8 `_id` -> top-level `id` in UI row.
        let raw_plan = compile_core_query("*", None, NOW_MS).unwrap();
        let (raw_res, _) = engine.execute_plan(&raw_plan.plan, &segs, &open).unwrap();
        assert_eq!(raw_res.rows.len(), 2);
        let ui_rows: Vec<serde_json::Value> = raw_res
            .rows
            .iter()
            .map(|r| format_ocsf_row_for_ui(r, true))
            .collect();
        let sysmon_ui = ui_rows
            .iter()
            .find(|r| r["source_type"] == "windows_sysmon_ocsf")
            .unwrap();
        assert_eq!(sysmon_ui["id"], uuid::Uuid::from_bytes(r1_id).to_string());
        assert_eq!(sysmon_ui["actor.user.name"], "alice");
        assert_eq!(sysmon_ui["src_endpoint.ip"], "10.0.0.1");
        assert_eq!(sysmon_ui["process.name"], "powershell.exe");
        assert!(sysmon_ui.get("src_ip").is_none());
        assert!(sysmon_ui.get("user").is_none());

        // 2. Native OCSF 3002 auth query on `user.name` finds Okta event directly!
        let auth_plan = compile_core_query(r#"user.name="bob""#, None, NOW_MS).unwrap();
        let (auth_res, _) = engine.execute_plan(&auth_plan.plan, &segs, &open).unwrap();
        assert_eq!(auth_res.rows.len(), 1);
        assert_eq!(auth_res.rows[0]["user.name"], "bob");

        // 3. Virtual ISO country name + `stats` + `top` work seamlessly!
        let geo_plan = compile_core_query(
            r#"dst_endpoint.location.country_name="United States" | top 5 process.name"#,
            None,
            NOW_MS,
        )
        .unwrap();
        let (geo_res, _) = engine.execute_plan(&geo_plan.plan, &segs, &open).unwrap();
        assert_eq!(geo_res.rows.len(), 1);
        assert_eq!(geo_res.rows[0]["process.name"], "powershell.exe");
        assert_eq!(geo_res.rows[0]["count"], json!(1));

        // 4. Fail-closed RBAC denying `okta` hides the Okta segment completely!
        let mut denied = BTreeSet::new();
        denied.insert("okta".to_string());
        let rbac = scope_set_to_rbac(&ScopeSet::from_denied(denied), &segs);
        let (scoped_res, _) = engine.execute_plan(&raw_plan.plan, &segs, &rbac).unwrap();
        assert_eq!(scoped_res.rows.len(), 1);
        assert_eq!(scoped_res.rows[0]["source_type"], "windows_sysmon_ocsf");
    }

    #[test]
    fn converts_scope_set_to_fail_closed_rbac_scope() {
        let sysmon_id = deterministic_source_type_id("windows_sysmon_ocsf");
        let secret_id = 4242u16; // Custom segment-assigned ID that differs from hash!
        let seg_sysmon = build_test_segment("windows_sysmon_ocsf", sysmon_id, 1007);
        let seg_secret = build_test_segment("hr_audit_ocsf", secret_id, 3002);
        let segs = vec![Arc::clone(&seg_sysmon), Arc::clone(&seg_secret)];

        // Unrestricted scope allows everything.
        let open = scope_set_to_rbac(&ScopeSet::unrestricted(), &segs);
        assert!(!open.is_source_restricted());
        assert!(open.allows(sysmon_id));
        assert!(open.allows(secret_id));
        assert!(open.allows(0));

        // Restricted scope denying `"hr_audit"` (without `_ocsf` suffix!) MUST block:
        // - `secret_id` (matched from segment `source_type_names`!)
        // - `deterministic_source_type_id("hr_audit")` AND `deterministic_source_type_id("hr_audit_ocsf")`
        // - `0` (fail-closed on unattributed unknown events!)
        // while still allowing `sysmon_id`.
        let mut denied = BTreeSet::new();
        denied.insert("hr_audit".to_string());
        let rbac = scope_set_to_rbac(&ScopeSet::from_denied(denied), &segs);
        assert!(rbac.is_source_restricted());
        assert!(!rbac.allows(secret_id));
        assert!(!rbac.allows(deterministic_source_type_id("hr_audit")));
        assert!(!rbac.allows(deterministic_source_type_id("hr_audit_ocsf")));
        assert!(!rbac.allows(0));
        assert!(rbac.allows(sysmon_id));

        // RC3 WS3 P0: Non-admin analyst WITHOUT `audit:view` (and even WITHOUT `detections:view`)
        // who has ZERO per-source RBAC restrictions (`compose_viewer_scope(&unrestricted, false)`)
        // MUST STILL see `source_type_id == 0` ("unknown"/unparsed) and unattributed non-2004
        // segments, while NEVER seeing `"audit"` logs or internal detection findings!
        let audit_id = deterministic_source_type_id("audit");
        let seg_audit = build_test_segment("audit", audit_id, 6003);
        let seg_unknown = build_test_segment("unknown", 0, 0);
        let segs_with_audit = vec![seg_sysmon, seg_secret, seg_audit, seg_unknown];

        let non_admin_no_per_source =
            nanosiem_core::auth::compose_viewer_scope(&ScopeSet::unrestricted(), false)
                .with_signals_denied(true);
        assert!(non_admin_no_per_source.is_restricted());
        assert!(!non_admin_no_per_source.is_artifact_restricted());

        let non_admin_rbac = scope_set_to_rbac(&non_admin_no_per_source, &segs_with_audit);
        assert!(
            non_admin_rbac.allows(0),
            "non-admin without per-source restrictions must see source_type_id == 0 ('unknown')"
        );
        assert!(
            !scope_denies_source_name_for_class(&non_admin_no_per_source, "unknown", 0),
            "non-admin without per-source restrictions must see 'unknown' source name"
        );
        assert!(
            !non_admin_rbac.allows(audit_id),
            "non-admin without audit:view MUST NEVER see 'audit' logs"
        );
        assert!(
            !non_admin_rbac.allows(deterministic_source_type_id("audit_ocsf")),
            "non-admin without audit:view MUST NEVER see 'audit_ocsf' logs"
        );
        assert!(
            scope_denies_source_name_for_class(&non_admin_no_per_source, "audit", 6003),
            "non-admin without audit:view MUST deny 'audit' source name"
        );
        assert!(
            !non_admin_rbac.allows(deterministic_source_type_id("detection_finding")),
            "caller without detections:view MUST NEVER see internal detection findings"
        );

        // Non-admin WITH genuine per-source restriction (`hr_audit`) MUST STILL fail closed on 0 & unknown!
        let non_admin_with_per_source = nanosiem_core::auth::compose_viewer_scope(
            &ScopeSet::from_denied(BTreeSet::from(["hr_audit".to_string()])),
            false,
        );
        assert!(non_admin_with_per_source.is_artifact_restricted());
        let restricted_rbac = scope_set_to_rbac(&non_admin_with_per_source, &segs_with_audit);
        assert!(!restricted_rbac.allows(0), "genuine per-source deny MUST fail closed on 0");
        assert!(!restricted_rbac.allows(secret_id));
        assert!(!restricted_rbac.allows(audit_id));
        assert!(restricted_rbac.allows(sysmon_id));

        // Fable P1 #4: even when a segment maps `source_type_id == 0` to an allowed hint
        // (`"vendor_x"`), genuine per-source RBAC MUST STILL deny `0` fail-closed because
        // `SegmentWriter` stores only the first source name for shared unparsed ID `0`.
        let seg_zero_vendor = build_test_segment("vendor_x", 0, 1007);
        let restricted_zero_rbac =
            scope_set_to_rbac(&non_admin_with_per_source, &[seg_zero_vendor]);
        assert!(
            !restricted_zero_rbac.allows(0),
            "per-source restricted caller MUST fail closed on st_id=0 even when segment names 0 as an allowed hint"
        );
    }

    #[test]
    fn rarity_in_window_observation_eval_if_and_functions_execute_end_to_end() {
        use nano_spool::query::{QueryEngine, EXECUTED_GEAR_GEAR1_RUST};
        use nano_spool::storage::reader::{MemoryByteReader, SegmentReader};
        use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, RbacScope};

        let http_id = deterministic_source_type_id("http_proxy_ocsf");
        let make_http = |offset_ms: i64, seq: u64, src_host: &str, src_ip: &str, dev_host: &str, url_host: &str, status: i64| {
            let ts = NOW_MS - offset_ms;
            OcsfRecord {
                id: mint_uuidv8(ts, 4002, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: NOW_MS,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: http_id,
                source_type: "http_proxy_ocsf".to_string(),
                payload: json!({
                    "class_uid": 4002,
                    "time": ts,
                    "src_endpoint": { "hostname": src_host, "ip": src_ip },
                    "device": { "hostname": dev_host },
                    "http_request": { "url": { "hostname": url_host } },
                    "http_response": { "code": status },
                    "message": format!("req-{seq}")
                }),
                wire_bytes: 256,
                matched_rule_ids: Vec::new(),
            }
        };

        let recs = vec![
            // Branch 1: src_endpoint.hostname != ""
            make_http(500_000, 1, "ws-alpha", "10.0.0.1", "dev-1", "example.com", 200),
            // Duplicate of ws-alpha -> dc(__h) must deduplicate!
            make_http(400_000, 2, "ws-alpha", "10.0.0.9", "dev-9", "example.com", 404),
            // Branch 2: src_endpoint.hostname == "" -> falls back to src_endpoint.ip
            make_http(300_000, 3, "", "10.0.0.5", "dev-2", "example.com", 500),
            // Branch 3: src_endpoint.hostname == "" & src_endpoint.ip == "" -> falls back to device.hostname
            make_http(200_000, 4, "", "", "dev-gamma", "example.com", 200),
            // Branch 4: all three empty -> falls back to "unknown"
            make_http(100_000, 5, "", "", "", "example.com", 503),
            // Different domain -> filtered out by pushdown
            make_http(50_000, 6, "ws-other", "10.0.0.8", "dev-8", "ignored.test", 200),
        ];
        let (bytes, _) = SegmentWriter::write_to_vec(recs, WriterConfig::default()).unwrap();
        let segs = vec![Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap(),
        )];
        let engine = QueryEngine::default();
        let open = RbacScope::unrestricted();

        // 1. T2.1: Exact Rarity `inWindowObservation.ts` query (`eval __h=if(...) | stats dc(__h)`)
        //    now executes natively in Gear-1 Pure Rust via fused pre-agg columnar scratch!
        let rarity_query = r#"http_request.url.hostname="example.com" | eval __h=if(src_endpoint.hostname!="", src_endpoint.hostname, if(src_endpoint.ip!="", src_endpoint.ip, if(device.hostname!="", device.hostname, "unknown"))) | stats dc(__h) as hosts, count as events, min(timestamp) as first_in_window by http_request.url.hostname"#;
        let compiled = compile_core_query(rarity_query, None, NOW_MS)
            .expect("Rarity inWindowObservation query must compile cleanly");
        let (res, _) = engine
            .execute_plan(&compiled.plan, &segs, &open)
            .expect("Rarity query must execute cleanly on Gear-1 Pure Rust");
        assert_eq!(res.executed_gear, EXECUTED_GEAR_GEAR1_RUST);
        assert_eq!(res.rows.len(), 1);
        assert_eq!(res.rows[0]["http_request.url.hostname"], json!("example.com"));
        assert_eq!(res.rows[0]["hosts"], json!(4));
        assert_eq!(res.rows[0]["events"], json!(5));
        assert_eq!(res.rows[0]["first_in_window"], json!(NOW_MS - 500_000));

        // 2. `case()`, `isnull()`, `isnotnull()`, `coalesce()`, `replace()`, `round()`, `abs()`,
        //    `tostring()`, `tonumber()`, comparisons & `AND`/`OR`/`NOT` through `compile_core_query`!
        let parity_query = r#"http_request.url.hostname="example.com" | eval sev=case(http_response.code >= 500, "err", http_response.code >= 400 AND http_response.code < 500, "warn", "ok"), no_src_host=isnull(src_endpoint.hostname), has_ip=isnotnull(src_endpoint.ip), fallback_h=coalesce(src_endpoint.hostname, src_endpoint.ip, device.hostname, "unknown"), msg_clean=replace(message, "req-", "r#"), abs_diff=abs(http_response.code - 300), code_str=tostring(http_response.code), code_back=tonumber(tostring(http_response.code)), not_ok=not(http_response.code == 200) | sort event_time_ms | table sev, no_src_host, has_ip, fallback_h, msg_clean, abs_diff, code_str, code_back, not_ok"#;
        let compiled_p = compile_core_query(parity_query, None, NOW_MS)
            .expect("full EvalExpr parity query must compile cleanly");
        let (res_p, _) = engine
            .execute_plan(&compiled_p.plan, &segs, &open)
            .expect("full EvalExpr parity query must execute on Gear-2 DuckDB");
        assert_eq!(res_p.rows.len(), 5);
        assert_eq!(res_p.rows[0]["sev"], json!("ok"));
        assert_eq!(res_p.rows[0]["no_src_host"], json!(false));
        assert_eq!(res_p.rows[0]["has_ip"], json!(true));
        assert_eq!(res_p.rows[0]["fallback_h"], json!("ws-alpha"));
        assert_eq!(res_p.rows[0]["msg_clean"], json!("r#1"));
        assert_eq!(res_p.rows[0]["abs_diff"], json!(100.0));
        assert_eq!(res_p.rows[0]["code_str"], json!("200"));
        assert_eq!(res_p.rows[0]["code_back"], json!(200.0));
        assert_eq!(res_p.rows[0]["not_ok"], json!(false));

        assert_eq!(res_p.rows[1]["sev"], json!("warn"));
        assert_eq!(res_p.rows[1]["not_ok"], json!(true));
        assert_eq!(res_p.rows[2]["sev"], json!("err"));
        assert_eq!(res_p.rows[2]["fallback_h"], json!("10.0.0.5"));
        assert_eq!(res_p.rows[3]["fallback_h"], json!("dev-gamma"));
        assert_eq!(res_p.rows[4]["fallback_h"], json!("unknown"));
    }

    #[test]
    fn compiles_every_tier_a_and_tier_b_pipe_command_without_not_supported_errors() {
        let queries: &[(&str, Option<&str>, DisplayType, bool)] = &[
            (
                "class_uid=1007 | streamstats current=true window=5 count, sum(traffic.bytes_out) by device.hostname",
                None,
                DisplayType::Events,
                true,
            ),
            (
                r#"class_uid=1007 | rex field=process.cmd_line max_match=0 "(?P<flag>-[a-z]+)""#,
                None,
                DisplayType::Events,
                false,
            ),
            (
                r#"* | rex field=message mode=sed "s/secret/REDACTED/g""#,
                None,
                DisplayType::Events,
                false,
            ),
            (
                "* | spath input=message path=auth.user output=actor",
                None,
                DisplayType::Events,
                true,
            ),
            (
                "* | mvexpand unmapped.tags limit=10",
                None,
                DisplayType::Events,
                true,
            ),
            (
                r#"* | fillnull value="N/A" actor.user.name, dst_endpoint.ip"#,
                None,
                DisplayType::Events,
                false,
            ),
            (
                r#"class_uid=3002 | transaction user.name maxspan=10m maxpause=30s startswith=(activity_name="Logon")"#,
                None,
                DisplayType::Transaction,
                true,
            ),
            (
                r#"* | sequence by device.hostname maxspan=5m [class_uid=1007] -> [class_uid=4001]"#,
                None,
                DisplayType::Flow,
                true,
            ),
            (
                r#"* | funnel by device.hostname window=10m [class_uid=3002] -> [class_uid=1007]"#,
                None,
                DisplayType::Flow,
                true,
            ),
            (
                "* | anomaly traffic.bytes_out threshold=3.0 method=iqr",
                None,
                DisplayType::Table,
                true,
            ),
            (
                r#"device.hostname="wkstn-01" | baseline window=7d"#,
                None,
                DisplayType::Baseline,
                false,
            ),
            (
                // Gear-2 DuckDB native cross-family join (zero post_stages).
                "* | join type=left device.hostname [class_uid=3002 | stats count by device.hostname]",
                None,
                DisplayType::Events,
                false,
            ),
            (
                "class_uid=1007 | append [class_uid=4001 | head 10]",
                None,
                DisplayType::Events,
                true,
            ),
            (
                // Gear-2 DuckDB native cross-family IN [subsearch] (zero post_stages).
                "device.hostname IN [class_uid=3002 | table device.hostname]",
                None,
                DisplayType::Events,
                false,
            ),
            (
                r#"class_uid=4001 | stats values(dst_endpoint.ip), list(src_endpoint.ip), median(traffic.bytes_out), perc95(traffic.bytes_out), p99(traffic.bytes_out), stddev(traffic.bytes_out), earliest(dst_endpoint.ip), latest(dst_endpoint.ip), count(eval(traffic.bytes_out > 1000)), sum(eval(if(traffic.bytes_out > 0, traffic.bytes_out, 0))) by device.hostname"#,
                None,
                DisplayType::Table,
                false,
            ),
            (
                "class_uid=4001 | where traffic.bytes_out > traffic.bytes_in * 2 AND len(device.hostname) > 3",
                None,
                DisplayType::Events,
                false,
            ),
            (
                "* | format",
                None,
                DisplayType::Table,
                true,
            ),
            (
                "* | return 10 src_endpoint.ip",
                None,
                DisplayType::Table,
                true,
            ),
            (
                "* | lookup threat_iocs ip AS dst_endpoint.ip OUTPUT severity",
                None,
                DisplayType::Events,
                true,
            ),
            (
                "* | inputlookup threat_iocs",
                None,
                DisplayType::Events,
                true,
            ),
            (
                "class_uid=1007 | tree",
                None,
                DisplayType::Tree,
                false,
            ),
            (
                r#"device.hostname="wkstn-01" | lateral"#,
                None,
                DisplayType::Lateral,
                false,
            ),
            (
                "class_uid=6003 | cloud",
                None,
                DisplayType::Cloud,
                false,
            ),
            (
                "class_uid=2004 | risk",
                None,
                DisplayType::Table,
                false,
            ),
            (
                "class_uid=1007 | risk score=35 entity=actor.user.name",
                None,
                DisplayType::Events,
                true,
            ),
            (
                r#"ioc="198.51.100.77" | retro"#,
                None,
                DisplayType::Retro,
                false,
            ),
            (
                "dataset=signals | stats count by severity",
                None,
                DisplayType::Table,
                false,
            ),
            (
                "dataset=risk | sort -score_24h | head 10",
                None,
                DisplayType::Table,
                false,
            ),
            (
                "* | stats count by severity",
                Some("signals"),
                DisplayType::Table,
                false,
            ),
            (
                "*",
                Some("risk"),
                DisplayType::Table,
                false,
            ),
        ];

        for &(q, ds, expected_dt, expect_post) in queries {
            let compiled = compile_core_query_with_dataset(q, ds, None, NOW_MS)
                .unwrap_or_else(|e| panic!("query `{q}` (dataset={ds:?}) failed to compile: {e}"));
            assert_eq!(
                compiled.display_type, expected_dt,
                "unexpected DisplayType for `{q}`"
            );
            assert_eq!(
                !compiled.post_stages.is_empty(),
                expect_post,
                "unexpected post_stages presence for `{q}`: {:?}",
                compiled.post_stages
            );
        }

        // T2.3: `rex` now compiles natively into Gear-1 `PipeStage::Rex` (preserving `max_match=0`
        // + hybrid Gear-1 scan filter pushdown `class_uid=1007` with zero post-pipeline cliff!).
        let rex_c = compile_core_query(
            r#"class_uid=1007 | rex field=process.cmd_line max_match=0 "(?P<t>\w+)""#,
            None,
            NOW_MS,
        )
        .unwrap();
        assert_eq!(rex_c.plan.class_uid_hint, Some(1007));
        assert_eq!(rex_c.plan.gear, ExecutionGear::Gear1PureRust);
        assert!(rex_c.post_stages.is_empty());
        assert!(rex_c.duckdb_stages.is_empty());
        assert!(matches!(
            rex_c.plan.stages.first(),
            Some(PipeStage::Rex { max_match: 0, sed_replacement: None, .. })
        ));

        let tx_c = compile_core_query(
            "class_uid=3002 | transaction user.name maxspan=10m maxpause=30s",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(matches!(
            tx_c.post_stages.first(),
            Some(PostPipeStage::Transaction { maxpause: Some(d), .. }) if d.as_secs() == 30
        ));

        let risk_rollup = compile_core_query("class_uid=2004 | risk", None, NOW_MS).unwrap();
        assert!(risk_rollup.is_risk_rollup_view);
    }

    #[test]
    fn wave_a_allowlist_iqr_bin_alias_resolve_identity_and_ioc_lookup() {
        // 1. Unknown eval functions MUST route out of Native Gear-1/2 (never silently pass through!)
        let bogus = compile_core_query(
            "* | eval x = bogus_unknown_fn(device.hostname)",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(bogus.plan.stages.is_empty());
        assert!(bogus.duckdb_stages.is_empty());
        assert_eq!(bogus.post_stages.len(), 1);

        // Native allowlisted security/time functions compile cleanly into Native Gear-1/2
        let native_eval = compile_core_query(
            r#"class_uid=1007 | eval e=entropy(process.cmd_line), b=base64_encode(process.name), ip4=ip_version(src_endpoint.ip), priv=is_rfc1918(src_endpoint.ip)"#,
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(native_eval.post_stages.is_empty());
        assert_eq!(native_eval.plan.stages.len(), 4);

        // 2. `Anomaly method=iqr` preserved cleanly in `anomaly_iqr_stages`
        let anom = compile_core_query(
            "* | anomaly traffic.bytes_out threshold=3.0 method=iqr",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(anom.anomaly_iqr_stages.contains(&0));
        let anom_mad = compile_core_query(
            "* | anomaly traffic.bytes_out threshold=3.0 method=mad",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(anom_mad.anomaly_iqr_stages.is_empty());

        // 3. `bin timestamp span=5m | stats count() as events by timestamp | sort -events | head 10 | eval peak_time = tostring(timestamp)`
        //    must resolve `timestamp` -> `_time_bucket_ms` (not `event_time_ms`)!
        let bin_eval = compile_core_query(
            "* | bin timestamp span=5m | stats count() as events by timestamp | sort -events | head 10 | eval peak_time = tostring(timestamp)",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(bin_eval.post_stages.is_empty());
        let has_bucket_eval = bin_eval.plan.stages.iter().any(|s| {
            matches!(
                s,
                PipeStage::Eval { target, expr: EvalExpr::FuncCall { args, .. } }
                    if target == "peak_time"
                        && matches!(args.first(), Some(EvalExpr::Field(f)) if f == "_time_bucket_ms")
            )
        });
        assert!(has_bucket_eval, "downstream eval must reference _time_bucket_ms: {:?}", bin_eval.plan.stages);

        // 4. `stats sum(total_bytes) by src_ip | sort -sum_total_bytes` resolves to emitted agg alias
        let agg_sort = compile_core_query(
            "* | eval total_bytes = traffic.bytes_in + traffic.bytes_out | stats sum(total_bytes) by src_endpoint.ip | sort -sum_total_bytes",
            None,
            NOW_MS,
        )
        .unwrap();
        let sort_ok = agg_sort.plan.stages.iter().any(|s| {
            matches!(s, PipeStage::Sort(keys) if keys.first().is_some_and(|k| k.field == "sum"))
        });
        assert!(sort_ok, "sort -sum_total_bytes must resolve to `sum`: {:?}", agg_sort.plan.stages);

        // 5. `| resolve_identity` routes to Post `pipes.rs` instead of unregistered DuckDB `identity` join
        let rid = compile_core_query("* | resolve_identity src_endpoint.ip", None, NOW_MS).unwrap();
        assert!(rid.plan.stages.is_empty());
        assert_eq!(rid.post_stages.len(), 1);

        // 6. `ioc in lookup("bad_ips", "ip")` translates cleanly to post-pipeline lookup stages (no hard error!)
        let ioc_lkp = compile_core_query(r#"class_uid=4001 AND ioc in lookup("bad_ips", "ip")"#, None, NOW_MS).unwrap();
        assert_eq!(ioc_lkp.plan.class_uid_hint, Some(4001));
        assert!(ioc_lkp.post_stages.iter().any(|s| matches!(s, PostPipeStage::Command(Command::Lookup { table_name, .. }) if table_name == "bad_ips")));

        // 7. `resolve_ioc_sources_in_query` resolves both lookup tables and local feed files
        let mut lkp_tables = HashMap::new();
        lkp_tables.insert(
            "bad_ips".to_string(),
            vec![json!({ "ip": "198.51.100.42" })],
        );
        let provider = super::super::pipes::InMemoryLookupProvider::from_map(lkp_tables);
        let (mut parsed_q, _, _, _, _) =
            preprocess_and_parse_query(r#"ioc in lookup("bad_ips", "ip")"#, None, NOW_MS).unwrap();
        resolve_ioc_sources_in_query(&mut parsed_q, Some(&provider), None).unwrap();
        let compiled_resolved = compile_parsed_query(
            &parsed_q,
            None,
            None,
            NOW_MS,
            None,
            QueryPreprocessMeta::default(),
            r#"ioc in lookup("bad_ips", "ip")"#.to_string(),
        )
        .unwrap();
        assert!(compiled_resolved.post_stages.is_empty());

        // Feed file resolution test
        let tmp_dir = std::env::temp_dir().join(format!(
            "nano_ioc_feed_test_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        std::fs::write(
            tmp_dir.join("misp.json"),
            r#"[{"indicator": "evil.example.com", "type": "domain"}]"#,
        )
        .unwrap();
        let (mut feed_q, _, _, _, _) =
            preprocess_and_parse_query(r#"ioc in feed("misp")"#, None, NOW_MS).unwrap();
        resolve_ioc_sources_in_query(&mut feed_q, None, Some(tmp_dir.as_path())).unwrap();
        match &feed_q {
            Query::Search(SearchExpr::IocMatch { values, feed, .. }) => {
                assert!(feed.is_none());
                assert!(
                    values.iter().any(|v| value_to_canonical_string(v) == "evil.example.com"),
                    "ioc in feed(\"misp\") must load indicator from misp.json, got {values:?}"
                );
            }
            other => panic!("unexpected query AST: {other:?}"),
        }
        // Also verify shared multi-provider `ioc.json` with `feed("tor_exit_nodes")`,
        // `feed("tor")`, `feed("threatfox")`, `feed("threatfox:botnet_cc")`, `threatfox("elf.mirai")`.
        std::fs::write(
            tmp_dir.join("ioc.json"),
            r#"{"revision":"r1","entries":[
                {"indicator":"100.42.29.161","ioc_type":"ip","provider":"tor_exit_nodes","threat_type":"tor_exit"},
                {"indicator":"000.hikvision-cctv.su","ioc_type":"domain","provider":"threatfox","threat_type":"botnet_cc","malware":"elf.mirai"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            load_ioc_values_from_feeds_dir(tmp_dir.as_path(), "feed", "tor_exit_nodes"),
            vec!["100.42.29.161"]
        );
        assert_eq!(
            load_ioc_values_from_feeds_dir(tmp_dir.as_path(), "feed", "tor"),
            vec!["100.42.29.161"]
        );
        assert_eq!(
            load_ioc_values_from_feeds_dir(tmp_dir.as_path(), "feed", "threatfox"),
            vec!["000.hikvision-cctv.su"]
        );
        assert_eq!(
            load_ioc_values_from_feeds_dir(tmp_dir.as_path(), "feed", "threatfox:botnet_cc"),
            vec!["000.hikvision-cctv.su"]
        );
        assert_eq!(
            load_ioc_values_from_feeds_dir(tmp_dir.as_path(), "threatfox", "elf.mirai"),
            vec!["000.hikvision-cctv.su"]
        );
        // Updating `ioc.json` invalidates the stamp cache cleanly.
        std::fs::write(
            tmp_dir.join("ioc.json"),
            r#"{"revision":"r2","entries":[
                {"indicator":"198.51.100.77","ioc_type":"ip","provider":"tor_exit_nodes","threat_type":"tor_exit"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            load_ioc_values_from_feeds_dir(tmp_dir.as_path(), "feed", "tor_exit_nodes"),
            vec!["198.51.100.77"]
        );
        // Security regression (Opus 5.5 HIGH): path traversal & absolute paths MUST be blocked!
        let parent_secret = tmp_dir.parent().unwrap().join(format!(
            "nano_secret_traversal_{}.json",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&parent_secret, r#"[{"url":"postgres://leaked:secret@db/app"}]"#).unwrap();
        let secret_stem = parent_secret
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap()
            .to_string();
        assert!(
            load_ioc_values_from_feeds_dir(tmp_dir.as_path(), "feed", &format!("../{secret_stem}"))
                .is_empty(),
            "relative path traversal via feed(...) MUST be blocked"
        );
        let abs_stem = parent_secret.with_extension("");
        assert!(
            load_ioc_values_from_feeds_dir(
                tmp_dir.as_path(),
                "feed",
                abs_stem.to_str().unwrap()
            )
            .is_empty(),
            "absolute path traversal via feed(...) MUST be blocked"
        );
        let _ = std::fs::remove_file(&parent_secret);
        let _ = std::fs::remove_dir_all(&tmp_dir);
        let compiled_feed = compile_parsed_query(
            &feed_q,
            None,
            None,
            NOW_MS,
            None,
            QueryPreprocessMeta::default(),
            r#"ioc in feed("misp")"#.to_string(),
        )
        .unwrap();
        assert!(compiled_feed.post_stages.is_empty());

        // 8. Canonical OCSF 1.10.0 `finding_info.data_sources` origin provenance (zero `unmapped`!)
        //    and `signals_denied` scoped to internal signals/detection_finding (preserving third-party 2004 logs!)
        let restricted = ScopeSet::from_denied(BTreeSet::from(["hr_secret".to_string()]));
        let canon_ok = json!({
            "class_uid": 2004,
            "finding_info": { "data_sources": ["okta_ocsf"] }
        });
        let canon_denied = json!({
            "class_uid": 2004,
            "finding_info": { "data_sources": ["okta_ocsf", "hr_secret"] }
        });
        assert!(finding_origin_visible_record("signals", &canon_ok, &restricted));
        assert!(!finding_origin_visible_record("signals", &canon_denied, &restricted));
        let mut flat_row = BTreeMap::new();
        flat_row.insert("source_type".to_string(), json!("signals"));
        flat_row.insert("finding_info.data_sources".to_string(), json!(["okta_ocsf"]));
        assert!(finding_origin_visible_row(&flat_row, &restricted));
        flat_row.insert("finding_info.data_sources".to_string(), json!(["hr_secret"]));
        assert!(!finding_origin_visible_row(&flat_row, &restricted));

        let no_signals_filter = dataset_base_filter_for_scope(None, true);
        let f_str = format!("{no_signals_filter:?}");
        assert!(
            f_str.contains("signals")
                && f_str.contains("detection_finding")
                && f_str.contains("findings")
                && f_str.contains("signal")
                && f_str.contains("nanosiem_detection")
        );
        assert!(
            !f_str.contains("op: Neq, value: \"2004\""),
            "signals_denied must not blanket-block third-party class_uid=2004 logs: {f_str}"
        );
        // Verify semantic evaluation: third-party class_uid=2004 AND customer non-2004 `"signal"`
        // / `"findings"` rows remain allowed, while class_uid=2004 internal detection sources are denied!
        let compiled = nano_spool::query::npl::CiCompiledFilter::compile(&no_signals_filter)
            .expect("compile signals_denied dataset filter");
        let eval_ds = |cls: u32, st: &str| -> bool {
            let doc = json!({ "class_uid": cls, "source_type": st });
            compiled.eval_json(&doc)
        };
        assert!(
            eval_ds(2004, "aws_guardduty"),
            "third-party class_uid=2004 must remain visible"
        );
        assert!(
            eval_ds(4001, "signal"),
            "customer non-2004 source named 'signal' must remain visible (Fable P1-1)"
        );
        assert!(
            eval_ds(4001, "findings"),
            "customer non-2004 source named 'findings' must remain visible (Fable P1-1)"
        );
        assert!(!eval_ds(2004, "findings"));
        assert!(!eval_ds(2004, "signal"));
        assert!(!eval_ds(2004, "signals"));
        assert!(!eval_ds(2004, "nanosiem_detection"));
        assert!(!eval_ds(2004, "detection_finding"));
        assert!(!eval_ds(2004, "detection_finding_ocsf"));
    }

    #[test]
    fn test_v5_filter_2004_segments_cache_hit_and_scope_isolation() {
        use nano_spool::storage::IoTelemetry;
        use nano_spool::types::{OcsfRecord, OcsfVersion};
        use serde_json::json;

        let base_ts = 1_760_000_000_000i64;
        let records = vec![
            OcsfRecord {
                id: [1u8; 16],
                event_time_ms: base_ts,
                ingest_time_ms: base_ts,
                class_uid: 2004,
                source_type_id: 11,
                source_type: "detection_finding".to_string(),
                ocsf_version: OcsfVersion::V1_9,
                payload: json!({
                    "class_uid": 2004,
                    "finding_info": { "data_sources": ["okta_ocsf"] }
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: [2u8; 16],
                event_time_ms: base_ts + 1_000,
                ingest_time_ms: base_ts + 1_000,
                class_uid: 2004,
                source_type_id: 12,
                source_type: "detection_finding".to_string(),
                ocsf_version: OcsfVersion::V1_9,
                payload: json!({
                    "class_uid": 2004,
                    "finding_info": { "data_sources": ["hr_secret"] }
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: [3u8; 16],
                event_time_ms: base_ts + 2_000,
                ingest_time_ms: base_ts + 2_000,
                class_uid: 2004,
                source_type_id: 13,
                source_type: "aws_guardduty".to_string(),
                ocsf_version: OcsfVersion::V1_9,
                payload: json!({
                    "class_uid": 2004,
                    "message": "guardduty finding"
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
        ];
        let cfg = WriterConfig {
            segment_id: format!("seg_2004_cache_test_{}", uuid::Uuid::new_v4()),
            tenant_id: "default".to_string(),
            ..Default::default()
        };
        let (bytes, _) = SegmentWriter::write_to_vec(records, cfg).unwrap();
        let telemetry = IoTelemetry::new();
        let reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(
                bytes,
                Arc::clone(&telemetry),
            )))
            .unwrap(),
        );
        let segs = vec![reader];

        // Scope A: denies `hr_secret` (sees okta finding + guardduty = 2 rows)
        let scope_a = ScopeSet::from_denied(BTreeSet::from(["hr_secret".to_string()]));
        let rbac = RbacScope::unrestricted();
        let before_cold = telemetry.get_count();
        let out_a1 = filter_2004_segments_for_scope(&segs, &rbac, &scope_a, true);
        let after_cold = telemetry.get_count();
        assert_eq!(out_a1.len(), 1);
        assert_eq!(out_a1[0].meta().row_count, 2);
        assert!(after_cold > before_cold, "cold call should read segment");

        // Repeat call with identical Scope A -> MUST hit cache with ZERO extra reads!
        let out_a2 = filter_2004_segments_for_scope(&segs, &rbac, &scope_a, true);
        assert_eq!(telemetry.get_count(), after_cold, "warm call must hit 2004 cache with 0 reads");
        assert_eq!(out_a2.len(), 1);
        assert_eq!(out_a2[0].meta().row_count, 2);

        // Scope B: denies `audit` ONLY -> all 3 records visible (fast path returns original Arc!)
        let scope_b = ScopeSet::from_denied(BTreeSet::from(["audit".to_string()]));
        let out_b = filter_2004_segments_for_scope(&segs, &rbac, &scope_b, true);
        assert_eq!(out_b.len(), 1);
        assert_eq!(out_b[0].meta().row_count, 3);
        assert!(
            Arc::ptr_eq(&out_b[0], &segs[0]),
            "all-visible 2004 segment must reuse original Arc without re-compression"
        );

        // Scope C: signals_denied + denies `aws_guardduty` -> 0 rows visible (cached as None!)
        let scope_c = ScopeSet::from_denied(BTreeSet::from(["aws_guardduty".to_string()]))
            .with_signals_denied(true);
        let out_c1 = filter_2004_segments_for_scope(&segs, &rbac, &scope_c, true);
        assert!(out_c1.is_empty());
        let after_c1 = telemetry.get_count();
        let out_c2 = filter_2004_segments_for_scope(&segs, &rbac, &scope_c, true);
        assert!(out_c2.is_empty());
        assert_eq!(telemetry.get_count(), after_c1, "empty 2004 result must stay cached (0 reads)");

        // Scope D: RBAC denies source_type_id 13 (`aws_guardduty`) under same Scope A -> 1 row!
        let mut rbac_d = RbacScope::unrestricted();
        rbac_d.denied_source_type_ids = vec![13];
        let out_d = filter_2004_segments_for_scope(&segs, &rbac_d, &scope_a, true);
        assert_eq!(out_d.len(), 1);
        assert_eq!(out_d[0].meta().row_count, 1);
    }

    #[test]
    fn fp10_source_type_alias_expansion_matches_canonical_okta_and_zeek_dns() {
        let now_ms = 1_700_000_000_000i64;
        let okta_compiled = compile_core_query(r#"source_type="okta_system_log""#, None, now_ms)
            .expect("compile okta_system_log query");
        let okta_filter = format!("{:?}", okta_compiled.plan.scan_filter);
        assert!(
            okta_filter.contains("\"okta\"") && okta_filter.contains("\"okta_system_log\""),
            "okta_system_log must expand to match canonical okta slug: {okta_filter}"
        );
        let hint = okta_compiled.plan.source_type_hint.as_deref().unwrap_or(&[]);
        assert!(
            hint.iter().any(|h| h == "okta") && hint.iter().any(|h| h == "okta_system_log"),
            "source_type_hint must retain both canonical okta and okta_system_log: {hint:?}"
        );

        let zeek_compiled = compile_core_query(r#"source_type="zeek_dns""#, None, now_ms)
            .expect("compile zeek_dns query");
        let zeek_filter = format!("{:?}", zeek_compiled.plan.scan_filter);
        assert!(
            zeek_filter.contains("\"zeek\"") && zeek_filter.contains("\"4003\""),
            "zeek_dns must expand to canonical zeek + class_uid=4003: {zeek_filter}"
        );
    }

    #[test]
    fn ioc_feed_lowering_uses_compact_type_partitioned_inset_and_extracts_ip_port() {
        let mut indicators = Vec::with_capacity(2_004);
        for i in 0..1_000u32 {
            indicators.push(format!("10.20.{}.{}:4444", (i >> 8) & 0xff, i & 0xff));
            indicators.push(format!("c2-{i}.evil.example"));
        }
        indicators.push("https://malware.example/drop.bin".to_string());
        indicators.push("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string());
        indicators.push("attacker@evil-test.invalid".to_string());

        let filter = build_ioc_match_filter(indicators);
        let FilterExpr::Or(branches) = filter else {
            panic!("expected FilterExpr::Or of compact InSet/Compare branches, got {filter:?}");
        };
        assert_eq!(
            branches.len(),
            IOC_OBSERVABLE_COLS.len(),
            "mixed IP+domain+URL+hash+email feed must emit exact type-partitioned column branches (3 IP, 4 host, 1 URL, 2 hash, 4 email)"
        );
        let branch_fields: Vec<&str> = branches
            .iter()
            .map(|b| match b {
                FilterExpr::InSet { field, .. } | FilterExpr::Compare { field, .. } => field.as_str(),
                other => panic!("unexpected branch variant: {other:?}"),
            })
            .collect();
        assert_eq!(branch_fields, IOC_OBSERVABLE_COLS);

        let ip_branch = branches
            .iter()
            .find(|b| matches!(b, FilterExpr::InSet { field, .. } if field == "src_endpoint.ip"))
            .expect("expected FilterExpr::InSet on src_endpoint.ip");
        let FilterExpr::InSet { values: ip_vals, .. } = ip_branch else {
            unreachable!();
        };
        assert_eq!(ip_vals.len(), 1_000, "ip bucket must contain only the 1,000 bare IPs");
        assert!(
            ip_vals.iter().any(|v| v == "10.20.0.1"),
            "ip:port ThreatFox indicator must extract bare IP 10.20.0.1"
        );
        assert!(
            !ip_vals.iter().any(|v| v.contains("evil.example") || v.contains("e3b0c442")),
            "domains and hashes must not pollute IP column InSet"
        );

        let hash_branch = branches
            .iter()
            .find(|b| matches!(b, FilterExpr::Compare { field, .. } if field == "file.hashes.value"))
            .expect("expected single hash predicate on file.hashes.value");
        assert!(
            matches!(hash_branch, FilterExpr::Compare { value, .. } if value.starts_with("e3b0c442")),
            "hash bucket must isolate SHA256 hash cleanly: {hash_branch:?}"
        );

        // Security / DoS regression: unknown or path-traversal IOC feed names MUST compile directly
        // to `Not(True)` (0 rows, no deferred post-pipeline full-table scan)!
        let tmp_empty = std::env::temp_dir().join(format!(
            "nano_bad_feed_dos_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_empty).unwrap();
        for bad_q in [
            r#"ioc in feed("../../etc/passwd")"#,
            r#"ioc in feed("nonexistent_feed_xyz")"#,
        ] {
            let (mut parsed_bad, _, _, _, _) =
                preprocess_and_parse_query(bad_q, None, 1_700_000_000_000i64).unwrap();
            resolve_ioc_sources_in_query(&mut parsed_bad, None, Some(tmp_empty.as_path())).unwrap();
            let compiled = compile_parsed_query(
                &parsed_bad,
                None,
                None,
                1_700_000_000_000i64,
                None,
                QueryPreprocessMeta::default(),
                bad_q.to_string(),
            )
            .expect("invalid/unknown feed query must compile cleanly without deferring");
            assert!(
                compiled.post_stages.is_empty(),
                "{bad_q} must NOT defer to post_stages (would trigger full-table scan): {:?}",
                compiled.post_stages
            );
            assert_eq!(
                compiled.plan.scan_filter,
                FilterExpr::Not(Box::new(FilterExpr::True)),
                "{bad_q} must compile to match-zero filter"
            );
        }
        // Negated form (`NOT ioc in feed(...)`) compiles cleanly to `Not(Not(True))` without deferring.
        let neg_compiled =
            compile_core_query(r#"NOT ioc in feed("nonexistent_feed_xyz")"#, None, 1_700_000_000_000i64)
                .expect("negated unknown feed must compile cleanly");
        assert!(neg_compiled.post_stages.is_empty());
        assert_eq!(
            neg_compiled.plan.scan_filter,
            FilterExpr::Not(Box::new(FilterExpr::Not(Box::new(FilterExpr::True))))
        );
        // Unknown lookup table on a live provider also clears `lookup` -> match-zero (Opus 5.5 MEDIUM).
        struct EmptyLookupProvider;
        impl LookupTableProvider for EmptyLookupProvider {
            fn get_table(&self, _name: &str) -> Option<Vec<serde_json::Value>> {
                None
            }
        }
        let (mut parsed_lkp, _, _, _, _) =
            preprocess_and_parse_query(r#"ioc in lookup("does_not_exist")"#, None, 1_700_000_000_000i64)
                .unwrap();
        resolve_ioc_sources_in_query(&mut parsed_lkp, Some(&EmptyLookupProvider), Some(tmp_empty.as_path()))
            .unwrap();
        let compiled_lkp = compile_parsed_query(
            &parsed_lkp,
            None,
            None,
            1_700_000_000_000i64,
            None,
            QueryPreprocessMeta::default(),
            r#"ioc in lookup("does_not_exist")"#.to_string(),
        )
        .unwrap();
        assert!(compiled_lkp.post_stages.is_empty());
        assert_eq!(
            compiled_lkp.plan.scan_filter,
            FilterExpr::Not(Box::new(FilterExpr::True))
        );
        let _ = std::fs::remove_dir_all(&tmp_empty);
    }

    #[test]
    fn ioc_feed_loader_skips_expired_and_resolves_ioc_lists_json_and_lookup_primary_key() {
        let dir = std::env::temp_dir().join(format!(
            "nano_ioc_expiry_test_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or_default()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let past = (Utc::now() - ChronoDuration::hours(2)).to_rfc3339();
        let future = (Utc::now() + ChronoDuration::hours(4)).to_rfc3339();
        let ioc_lists_doc = json!({
            "revision": "ioc-lists-1",
            "provider": "ioc_lists",
            "entries": [
                {
                    "indicator": "198.51.100.1",
                    "ioc_type": "ip",
                    "provider": "APT Blocklist",
                    "threat_type": "c2",
                    "tags": ["apt29", "high"],
                    "expires_at": future
                },
                {
                    "indicator": "198.51.100.2",
                    "ioc_type": "ip",
                    "provider": "APT Blocklist",
                    "threat_type": "c2",
                    "tags": ["apt29"],
                    "expires_at": past
                },
                {
                    "indicator": "198.51.100.3",
                    "ioc_type": "ip",
                    "provider": "APT Blocklist",
                    "threat_type": "c2",
                    "expires_at": "invalid-date"
                }
            ]
        });
        std::fs::write(
            dir.join("ioc_lists.json"),
            serde_json::to_vec(&ioc_lists_doc).unwrap(),
        )
        .unwrap();

        // Resolves list with space in name from ioc_lists.json and excludes expired/malformed entries.
        let loaded = load_ioc_values_from_feeds_dir(&dir, "feed", "APT Blocklist");
        assert_eq!(loaded, vec!["198.51.100.1".to_string()]);
        // Subfilter matches entry `tags` array.
        let tagged = load_ioc_values_from_feeds_dir(&dir, "feed", "APT Blocklist:apt29");
        assert_eq!(tagged, vec!["198.51.100.1".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);

        // `ioc in lookup("<table>")` without explicit column resolves using metadata `primary_key`
        // rather than hardcoding `"indicator"` (even when an `ip` column exists alongside `host_key`!).
        let provider = super::super::pipes::InMemoryLookupProvider::new();
        provider.insert_table_with_primary_key(
            "threat_hosts",
            vec![json!({ "host_key": "evil-c2.example", "ip": "10.0.0.5" })],
            Some("host_key"),
        );
        let (mut parsed_q, _, _, _, _) =
            preprocess_and_parse_query(r#"ioc in lookup("threat_hosts")"#, None, 1_700_000_000_000)
                .unwrap();
        resolve_ioc_sources_in_query(&mut parsed_q, Some(&provider), None).unwrap();
        match parsed_q {
            Query::Search(SearchExpr::IocMatch { values, lookup, .. }) => {
                assert!(lookup.is_none());
                assert_eq!(values, vec![CoreValue::String("evil-c2.example".to_string())]);
            }
            other => panic!("expected resolved IocMatch, got {other:?}"),
        }
    }

    #[test]
    fn ws6_fix4d_action_ocsf_concept_parity_compiles_matching_clickhouse_predicates() {
        let now_ms = 1_750_000_000_000i64;
        let expected_blocked = concept_to_filter_expr(
            nanosiem_core::schema::ocsf_predicates::Concept::Blocked,
        )
        .unwrap();
        let expected_allowed = concept_to_filter_expr(
            nanosiem_core::schema::ocsf_predicates::Concept::Allowed,
        )
        .unwrap();

        for word in [
            "deny", "denied", "block", "blocked", "drop", "dropped", "reject", "rejected",
            "prevented", "DENY",
        ] {
            let q = format!("action={word}");
            let compiled = compile_core_query(&q, None, now_ms).unwrap();
            assert_eq!(
                compiled.plan.scan_filter, expected_blocked,
                "{q} must compile to OCSF Concept::Blocked predicate"
            );
        }

        for word in ["allow", "allowed", "permit", "permitted", "accept", "accepted", "ALLOW"] {
            let q = format!("action={word}");
            let compiled = compile_core_query(&q, None, now_ms).unwrap();
            assert_eq!(
                compiled.plan.scan_filter, expected_allowed,
                "{q} must compile to OCSF Concept::Allowed predicate"
            );
        }

        // Negation wraps the concept predicate in `Not(...)`.
        let neg = compile_core_query("action!=deny", None, now_ms).unwrap();
        assert_eq!(
            neg.plan.scan_filter,
            FilterExpr::Not(Box::new(expected_blocked.clone()))
        );

        // `action IN (deny, Get)` combines Blocked concept OR normal `action=Get` resolution
        // (flattened by `combine_or` into a single `FilterExpr::Or`).
        let in_list = compile_core_query("action IN (deny, Get)", None, now_ms).unwrap();
        let FilterExpr::Or(expected_blocked_parts) = &expected_blocked else {
            panic!("expected Blocked concept to be FilterExpr::Or");
        };
        match &in_list.plan.scan_filter {
            FilterExpr::Or(parts) => {
                for bp in expected_blocked_parts {
                    assert!(
                        parts.contains(bp),
                        "IN list must include Blocked concept arm {bp:?}: {parts:?}"
                    );
                }
                assert!(
                    parts.len() > expected_blocked_parts.len(),
                    "IN list must retain non-concept `Get` branch: {parts:?}"
                );
            }
            other => panic!("expected FilterExpr::Or for action IN (deny, Get), got {other:?}"),
        }

        // Non-concept value (`action=Get`) keeps standard `activity` / `action` resolution.
        let get_compiled = compile_core_query("action=Get", None, now_ms).unwrap();
        assert_ne!(get_compiled.plan.scan_filter, expected_blocked);
        assert_ne!(get_compiled.plan.scan_filter, expected_allowed);
        let debug_str = format!("{:?}", get_compiled.plan.scan_filter);
        assert!(
            !debug_str.contains("disposition_id"),
            "non-concept action=Get must NOT rewrite to disposition_id: {debug_str}"
        );
    }

    #[test]
    fn cf4_compile_eval_expr_rejects_depth_above_128() {
        use nanosiem_core::query::EvalExpression;

        let ctx = CompileCtx {
            now_ms: 1_770_000_000_000,
            start_ms: None,
            end_ms: None,
            class_uid_hint: None,
            derived_fields: HashSet::new(),
            agg_alias_by_call: HashMap::new(),
            time_bucket_aliases: HashSet::new(),
            prevalence_fields: Vec::new(),
            prevalence_idx: 0,
            rex_max_matches: Vec::new(),
            rex_idx: 0,
            transaction_maxpauses: Vec::new(),
            transaction_idx: 0,
            anomaly_iqr_flags: Vec::new(),
            anomaly_idx: 0,
            post_aggregation: false,
            field_cmp_evals: std::cell::RefCell::new(Vec::new()),
            field_cmp_idx: std::cell::Cell::new(0),
        };

        let mut ok_expr =
            EvalExpression::Literal(nanosiem_core::query::Value::String("hello".to_string()));
        for _ in 0..32 {
            ok_expr = EvalExpression::FunctionCall {
                name: "lower".to_string(),
                args: vec![ok_expr],
            };
        }
        assert!(
            ctx.compile_eval_expr(&ok_expr).is_ok(),
            "depth 32 eval expression must compile natively"
        );

        let mut deep_expr =
            EvalExpression::Literal(nanosiem_core::query::Value::String("hello".to_string()));
        for _ in 0..160 {
            deep_expr = EvalExpression::FunctionCall {
                name: "lower".to_string(),
                args: vec![deep_expr],
            };
        }
        let err = ctx
            .compile_eval_expr(&deep_expr)
            .expect_err("depth > 128 eval expression must return Err to route to pipes.rs");
        assert!(err.contains("128"), "unexpected error: {err}");

        while let EvalExpression::FunctionCall { mut args, .. } = deep_expr {
            if let Some(inner) = args.pop() {
                deep_expr = inner;
            } else {
                break;
            }
        }
    }

    #[test]
    fn t1_3_and_t1_6_adapter_lowering_and_corpus_gear1_compilation() {
        let now_ms = 1_785_000_000_000i64;

        // 1. T1.6: `lower(process.name) = "powershell.exe"` compiles to `CmpOp::Eq` (NOT regex!),
        //    restoring BinaryFuse8 + DictLut fast paths!
        let lower_eq =
            compile_core_query(r#"* | where lower(process_name)="powershell.exe""#, None, now_ms)
                .unwrap();
        assert!(lower_eq.duckdb_stages.is_empty());
        assert!(lower_eq.post_stages.is_empty());
        assert_eq!(
            lower_eq.plan.gear,
            nano_spool::query::ExecutionGear::Gear1PureRust
        );
        let lower_dbg = format!("{:?}", lower_eq.plan.scan_filter);
        assert!(
            lower_dbg.contains("Eq") && !lower_dbg.contains("Regex"),
            "lower(f)=\"x\" must compile to CmpOp::Eq without regex, got: {lower_dbg}"
        );

        // 2. T1.6: Direct function filters in `where` (`is_private_ip`, `is_public_ip`,
        //    `cidr_match`, `len`) stay 100% native Gear-1 with zero duckdb/post fallback!
        for q in [
            r#"action=network_connection | where is_private_ip(dest_ip)=false | stats count by src_host"#,
            r#"action=network_connection | where is_public_ip(dest_ip)=true | stats count by src_host"#,
            r#"action=network_connection | where cidr_match(dest_ip, "10.0.0.0/8")=true | stats count by src_host"#,
            r#"action=dns_query | where len(query) >= 30 | stats count by src_host"#,
            r#"action=dns_query | where len(query) < 20 | stats count by src_host"#,
        ] {
            let compiled = compile_core_query(q, None, now_ms).unwrap();
            assert!(
                compiled.duckdb_stages.is_empty(),
                "must not bail to duckdb_stages for `{q}`"
            );
            assert!(
                compiled.post_stages.is_empty(),
                "must not bail to post_stages for `{q}`"
            );
            assert_eq!(
                compiled.plan.gear,
                nano_spool::query::ExecutionGear::Gear1PureRust,
                "expected Gear1PureRust for `{q}`, stages={:?}",
                compiled.plan.stages
            );
        }

        // 3. T1.6 + T1.3: Real SOC IR corpus queries Q68, Q84, Q85, Q87, Q88, Q89 all compile
        //    directly into Gear-1 Pure Rust with inferred `ClassUidSet`!
        let corpus_cases: &[(&str, &str, &[u32])] = &[
            (
                "Q68",
                r#"source_type=windows_sysmon action=network_connection dest_port=53 | eval ext=if(is_private_ip(dest_ip),"internal","external") | where ext="external" | stats count as ext_dns, dc(dest_ip) as resolvers by src_host | sort -resolvers | head 50"#,
                &[4001],
            ),
            (
                "Q84",
                r#"source_type=windows_sysmon action=network_connection | eval priv=is_private_ip(dest_ip) | where priv=false | where dest_port=4444 or dest_port=8443 or dest_port=8080 | stats count by src_host,dest_ip,dest_port | sort -count | head 20"#,
                &[4001],
            ),
            (
                "Q85",
                r#"source_type=windows_sysmon action=network_connection | eval priv=is_private_ip(dest_ip) | where priv=false | timechart span=1h count by dest_port"#,
                &[4001],
            ),
            (
                "Q87",
                r#"source_type=windows_sysmon action=dns_query | eval qlen=len(query) | where qlen >= 30 | stats count by src_host,query,qlen | sort -qlen | head 20"#,
                &[4003],
            ),
            (
                "Q88",
                r#"source_type=windows_sysmon action=network_connection | eval priv=is_private_ip(dest_ip) | where priv=false | stats count by src_host,dest_ip,dest_port | where count >= 3 | sort -count | head 20"#,
                &[4001],
            ),
            (
                "Q89",
                r#"source_type=windows_sysmon action=network_connection | eval priv=is_private_ip(dest_ip) | where priv=false | where dest_port!=443 | where dest_port!=80 | stats count by src_host,dest_ip,dest_port | sort -count | head 20"#,
                &[4001],
            ),
        ];
        for &(qid, q, expected_classes) in corpus_cases {
            let compiled = compile_core_query(q, None, now_ms).unwrap();
            assert!(
                compiled.duckdb_stages.is_empty() && compiled.post_stages.is_empty(),
                "{qid} must compile natively without duckdb/post stages"
            );
            assert_eq!(
                compiled.plan.gear,
                nano_spool::query::ExecutionGear::Gear1PureRust,
                "{qid} must target Gear1PureRust, stages={:?}",
                compiled.plan.stages
            );
            assert!(
                compiled.class_uid_set.is_none(),
                "{qid} uses activity_name only and must not hard-prune class_uid_set (P1-02)"
            );
            assert_eq!(
                nano_spool::query::npl::extract_advisory_class_uid_set(&compiled.plan.scan_filter)
                    .as_ref()
                    .map(|s| s.as_slice()),
                Some(expected_classes),
                "{qid} must infer exact advisory ClassUidSet"
            );
        }

        // 4. T1.2: Q49 (`| table ... | sort -src_host` without explicit `head`) commutes `Sort`
        //    to stages[0], infers advisory `{1007}` without hard-pruning, and stays Gear-1!
        let q49 = compile_core_query(
            r#"source_type=windows_sysmon action=process_create command_line=/(schtasks|at\.exe).*(\/create|\/sc )/i | table src_host,user,process_name,command_line | sort -src_host"#,
            None,
            now_ms,
        )
        .unwrap();
        assert!(q49.duckdb_stages.is_empty() && q49.post_stages.is_empty());
        assert_eq!(
            q49.plan.gear,
            nano_spool::query::ExecutionGear::Gear1PureRust
        );
        assert!(matches!(q49.plan.stages.first(), Some(PipeStage::Sort(_))));
        assert!(q49.class_uid_set.is_none());
        assert_eq!(
            nano_spool::query::npl::extract_advisory_class_uid_set(&q49.plan.scan_filter)
                .as_ref()
                .map(|s| s.as_slice()),
            Some(&[1007u32][..])
        );
    }

    #[test]
    fn t2_5_estdc_compiles_to_est_distinct_count_not_exact_dc() {
        let compiled = compile_core_query(
            "source_type=windows_sysmon | stats dc(src_ip) as exact_ips, estdc(src_ip) as approx_ips by host",
            None,
            1_760_000_000_000,
        )
        .unwrap();
        assert_eq!(
            compiled.plan.gear,
            nano_spool::query::ExecutionGear::Gear1PureRust
        );
        match compiled.plan.stages.first() {
            Some(PipeStage::Stats { aggs, by }) => {
                assert_eq!(by, &vec!["device.hostname".to_string()]);
                assert_eq!(aggs.len(), 2);
                assert_eq!(
                    aggs[0].func,
                    nano_spool::query::AggFunc::DistinctCount("src_endpoint.ip".to_string())
                );
                assert_eq!(
                    aggs[1].func,
                    nano_spool::query::AggFunc::EstDistinctCount("src_endpoint.ip".to_string())
                );
            }
            other => panic!("expected PipeStage::Stats, got {other:?}"),
        }
    }

    #[test]
    fn t2_1_t2_3_soc_ir_corpus_100_percent_gear1_and_streaming_cmds_compile() {
        let now_ms = 1_760_000_000_000i64;
        // 1. Load ALL 94 queries from `benchmarks/results/soc_ir_corpus.json` and assert
        //    94/94 (100%) plan to `ExecutionGear::Gear1PureRust` with zero DuckDB/post fallback!
        let corpus_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../benchmarks/results/soc_ir_corpus.json");
        let raw = std::fs::read_to_string(&corpus_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", corpus_path.display()));
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let domains = parsed["domains"].as_array().expect("corpus domains array");

        let mut total = 0usize;
        let mut gear1_count = 0usize;
        let mut non_gear1: Vec<String> = Vec::new();
        for dom in domains {
            for item in dom["queries"].as_array().expect("domain queries array") {
                total += 1;
                let q = item["query"].as_str().expect("query string");
                let compiled = compile_core_query(q, None, now_ms)
                    .unwrap_or_else(|e| panic!("Q{total:02} failed to compile `{q}`: {e}"));
                let is_g1 = compiled.duckdb_stages.is_empty()
                    && compiled.post_stages.is_empty()
                    && compiled.plan.gear == ExecutionGear::Gear1PureRust;
                if is_g1 {
                    gear1_count += 1;
                } else {
                    non_gear1.push(format!(
                        "Q{total:02} gear={:?} duckdb={} post={} :: {q}",
                        compiled.plan.gear,
                        compiled.duckdb_stages.len(),
                        compiled.post_stages.len()
                    ));
                }
            }
        }
        assert_eq!(total, 94, "expected 94 queries in soc_ir_corpus.json");
        assert!(
            non_gear1.is_empty(),
            "T2.1 target is 100% (94/94) Gear1PureRust in soc_ir_corpus.json; {gear1_count}/{total} passed, misses:\n{}",
            non_gear1.join("\n")
        );

        // 2. Verify T2.3 streaming utility commands (`fields -`, `fillnull`, standalone `bin`,
        //    `rex` extract & sed) + generalized `agg(eval(...))` compile 100% natively into Gear-1!
        for q in [
            r#"class_uid=4001 | fields - raw_data, message"#,
            r#"class_uid=4001 | fillnull value="N/A" actor.user.name, dst_endpoint.ip"#,
            r#"class_uid=4001 | bin span=5m | head 20"#,
            r#"class_uid=4001 | bin span=1000 traffic.bytes_out as bytes_bin | head 20"#,
            r#"class_uid=1007 | rex field=process.cmd_line "(?P<flag>-[a-z]+)" | stats count by flag"#,
            r#"class_uid=4001 | rex field=message mode=sed "s/secret/REDACTED/g" | head 20"#,
            r#"class_uid=1007 | stats count(eval(match(command_line, "powershell"))) as ps, sum(eval(if(status_id=2, 1, 0))) as errs, dc(eval(if(status_id=2, src_ip, null()))) as err_ips, stdev(traffic.bytes_out) as sd, var(traffic.bytes_out) as vr, range(traffic.bytes_out) as rg, median(traffic.bytes_out) as med, perc95(traffic.bytes_out) as p95, values(process_name) as procs, list(user) as users, first(src_host) as f_h, last(src_host) as l_h, earliest(process_name) as e_p, latest(process_name) as l_p by device.hostname"#,
        ] {
            let compiled = compile_core_query(q, None, now_ms)
                .unwrap_or_else(|e| panic!("failed to compile `{q}`: {e}"));
            assert!(
                compiled.duckdb_stages.is_empty() && compiled.post_stages.is_empty(),
                "expected 0 duckdb/post stages for `{q}`, got duckdb={:?} post={:?}",
                compiled.duckdb_stages,
                compiled.post_stages
            );
            assert_eq!(
                compiled.plan.gear,
                ExecutionGear::Gear1PureRust,
                "expected Gear1PureRust for `{q}`, stages={:?}",
                compiled.plan.stages
            );
        }
    }

    #[test]
    fn columnar_2004_filter_matches_naive_origin_predicate_and_streams_multi_stripe() {
        use nano_spool::storage::live_store::{read_all_records_from_segment, LiveSegment};
        use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
        use nano_spool::types::{OcsfRecord, OcsfVersion};

        let make_rec = |idx: u64, st_id: u16, st: &str, payload: serde_json::Value| -> OcsfRecord {
            let mut id = [0u8; 16];
            id[8..16].copy_from_slice(&(idx + 1).to_be_bytes());
            OcsfRecord {
                id,
                event_time_ms: 1_796_500_000_000 + (idx as i64) * 1000,
                ingest_time_ms: 1_796_500_000_000 + (idx as i64) * 1000,
                class_uid: 2004,
                source_type_id: st_id,
                source_type: st.to_string(),
                ocsf_version: OcsfVersion::V1_10,
                payload,
                wire_bytes: 512,
                matched_rule_ids: Vec::new(),
            }
        };

        // Multi-stripe segment with stripe_rows = 3 covering EVERY provenance shape:
        // Stripe 0: all visible (canonical Dremel `finding_info.data_sources`, `unmapped.origin_source_types_csv`, third-party `defender_edr`)
        // Stripe 1: all hidden (`finding_info.data_sources=["audit"]`, unattributed `findings`, `evidences[].data.source_type="audit"` with fat raw_event)
        // Stripe 2: mixed (`evidences[].data.source_type="windows_sysmon"`, `unmapped.origin_source_types=["windows_sysmon", "audit"]`, third-party `audit` denied)
        let records = vec![
            make_rec(0, 10, "findings", serde_json::json!({
                "class_uid": 2004,
                "finding_info": {"uid": "f0", "data_sources": ["windows_sysmon"]},
                "message": "m0"
            })),
            make_rec(1, 10, "findings", serde_json::json!({
                "class_uid": 2004,
                "unmapped": {"origin_source_types_csv": "okta,windows_sysmon"},
                "message": "m1"
            })),
            make_rec(2, 20, "defender_edr", serde_json::json!({
                "class_uid": 2004,
                "finding_info": {"uid": "f2"},
                "message": "m2"
            })),
            make_rec(3, 10, "findings", serde_json::json!({
                "class_uid": 2004,
                "finding_info": {"uid": "f3", "data_sources": ["audit"]},
                "message": "m3"
            })),
            make_rec(4, 10, "findings", serde_json::json!({
                "class_uid": 2004,
                "finding_info": {"uid": "f4"},
                "message": "m4"
            })),
            make_rec(5, 10, "findings", serde_json::json!({
                "class_uid": 2004,
                "evidences": [{"data": {"source_type": "audit", "raw_event": "x".repeat(4096)}}],
                "message": "m5"
            })),
            make_rec(6, 10, "findings", serde_json::json!({
                "class_uid": 2004,
                "evidences": [{"data": {"source_type": "windows_sysmon", "raw_event": "y".repeat(4096)}}],
                "message": "m6"
            })),
            make_rec(7, 10, "findings", serde_json::json!({
                "class_uid": 2004,
                "unmapped": {"origin_source_types": ["windows_sysmon", "audit"]},
                "message": "m7"
            })),
            make_rec(8, 30, "audit", serde_json::json!({
                "class_uid": 2004,
                "finding_info": {"uid": "f8"},
                "message": "m8"
            })),
        ];

        let cfg = WriterConfig {
            segment_id: "col_2004_diff_test".into(),
            stripe_rows: 3,
            ..Default::default()
        };
        let (bytes, _) = SegmentWriter::write_to_vec(records.clone(), cfg).unwrap();
        let reader = Arc::new(SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes.clone()))).unwrap());
        let live = LiveSegment::from_temp_segment_bytes(&bytes).unwrap();

        // Scope matching `path.nano.rs` ordinary analyst / bench API key: `audit` denied via row_filter_only, `detections:view` allowed.
        let scope = ScopeSet::with_row_filter_only(
            BTreeSet::new(),
            ["audit".to_string()].into_iter().collect(),
        );
        let rbac = RbacScope::unrestricted();

        // Reference oracle using naive row-by-row `finding_origin_visible_record`.
        let expected_ids: Vec<[u8; 16]> = read_all_records_from_segment(&reader)
            .unwrap()
            .into_iter()
            .filter(|r| finding_origin_visible_record(&r.source_type, &r.payload, &scope))
            .map(|r| r.id)
            .collect();
        assert_eq!(expected_ids.len(), 4, "expected rows 0, 1, 2, 6 visible");

        // 1. Eager SegmentReader path
        let out_eager = filter_2004_segments_for_scope(&[Arc::clone(&reader)], &rbac, &scope, true);
        assert_eq!(out_eager.len(), 1);
        let got_eager: Vec<[u8; 16]> = read_all_records_from_segment(&out_eager[0])
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(got_eager, expected_ids);

        // 2. Lazy LiveSegment wave path
        let (out_live, _) =
            filter_2004_live_segments_for_scope_in_waves(vec![live], &rbac, &scope, true, None)
                .unwrap();
        assert_eq!(out_live.len(), 1);
        let got_live: Vec<[u8; 16]> = read_all_records_from_segment(&out_live[0].open_uncached().unwrap())
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(got_live, expected_ids);

        // 3. Zero-file-open fast paths on LiveSegment when no provenance columns exist:
        //    (a) unattributed `findings` -> dropped with 0 opens!
        //    (b) third-party `defender_edr` -> kept with 0 opens!
        let findings_no_prov = vec![
            make_rec(100, 10, "findings", serde_json::json!({"class_uid": 2004, "message": "raw finding"})),
            make_rec(101, 10, "findings", serde_json::json!({"class_uid": 2004, "message": "raw finding 2"})),
        ];
        let (f_bytes, _) = SegmentWriter::write_to_vec(
            findings_no_prov,
            WriterConfig { segment_id: "zero_open_findings".into(), ..Default::default() },
        )
        .unwrap();
        let f_live = LiveSegment::from_temp_segment_bytes(&f_bytes).unwrap();

        let edr_no_prov = vec![
            make_rec(200, 20, "defender_edr", serde_json::json!({"class_uid": 2004, "message": "edr alert"})),
        ];
        let (e_bytes, _) = SegmentWriter::write_to_vec(
            edr_no_prov,
            WriterConfig { segment_id: "zero_open_edr".into(), ..Default::default() },
        )
        .unwrap();
        let e_live = LiveSegment::from_temp_segment_bytes(&e_bytes).unwrap();

        let (kept, open_stats) = filter_2004_live_segments_for_scope_in_waves(
            vec![f_live, Arc::clone(&e_live)],
            &rbac,
            &scope,
            true,
            None,
        )
        .unwrap();
        assert_eq!(kept.len(), 1, "unattributed findings dropped, third-party defender_edr kept");
        assert_eq!(kept[0].meta().segment_id, "zero_open_edr");
        assert_eq!(open_stats.opened, 0, "both segments must classify with 0 file opens!");
        assert_eq!(open_stats.failed, 0);
    }

    #[test]
    fn columnar_2004_filter_denies_evidences_source_type_spilled_to_json_meta() {
        use nano_spool::storage::live_store::{read_all_records_from_segment, LiveSegment};
        use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
        use nano_spool::storage::MAX_PROMOTED_NON_UNMAPPED_COLS;
        use nano_spool::types::{OcsfRecord, OcsfVersion};

        let make_rec = |idx: u64, st_id: u16, st: &str, payload: serde_json::Value| -> OcsfRecord {
            let mut id = [0u8; 16];
            id[8..16].copy_from_slice(&(idx + 1).to_be_bytes());
            OcsfRecord {
                id,
                event_time_ms: 1_796_510_000_000 + (idx as i64) * 1000,
                ingest_time_ms: 1_796_510_000_000 + (idx as i64) * 1000,
                class_uid: 2004,
                source_type_id: st_id,
                source_type: st.to_string(),
                ocsf_version: OcsfVersion::V1_10,
                payload,
                wire_bytes: 512,
                matched_rule_ids: Vec::new(),
            }
        };

        // Saturate `evidences` array leaf promotion (> MAX_PROMOTED_NON_UNMAPPED_COLS distinct
        // dynamic keys under `data` on element 0) so element 1's `data.source_type` spills
        // into `evidences._json_meta`.
        let mut wide_data = serde_json::Map::new();
        for k in 0..(MAX_PROMOTED_NON_UNMAPPED_COLS + 16) {
            wide_data.insert(format!("dyn_k{k:04}"), serde_json::json!("v"));
        }
        let wide_elem = serde_json::Value::Object({
            let mut m = serde_json::Map::new();
            m.insert("data".to_string(), serde_json::Value::Object(wide_data));
            m
        });

        let records = vec![
            // Row 0: normal visible finding.
            make_rec(
                0,
                10,
                "findings",
                serde_json::json!({
                    "class_uid": 2004,
                    "finding_info": {"uid": "f0", "data_sources": ["windows_sysmon"]},
                    "message": "visible baseline"
                }),
            ),
            // Row 1: ALSO carries an allowed `data_sources` entry, so ignoring `evidences._json_meta`
            // would actively LEAK this denied `audit` evidence!
            make_rec(
                1,
                10,
                "findings",
                serde_json::json!({
                    "class_uid": 2004,
                    "finding_info": {"uid": "f1", "data_sources": ["windows_sysmon"]},
                    "evidences": [
                        wide_elem.clone(),
                        {"data": {"source_type": "audit", "note": "spilled-denied"}}
                    ],
                    "message": "must be denied via evidences._json_meta"
                }),
            ),
            // Row 2: allowed origin (`windows_sysmon`) carried solely via spilled `evidences._json_meta`.
            make_rec(
                2,
                10,
                "findings",
                serde_json::json!({
                    "class_uid": 2004,
                    "evidences": [
                        wide_elem,
                        {"data": {"source_type": "windows_sysmon", "note": "spilled-allowed"}}
                    ],
                    "message": "must be allowed via evidences._json_meta"
                }),
            ),
        ];

        let cfg = WriterConfig {
            segment_id: "col_2004_ev_json_meta_spill".into(),
            stripe_rows: 16,
            ..Default::default()
        };
        let (bytes, _) = SegmentWriter::write_to_vec(records, cfg).unwrap();
        let reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes.clone()))).unwrap(),
        );
        let live = LiveSegment::from_temp_segment_bytes(&bytes).unwrap();

        // Confirm `data.source_type` genuinely spilled into `evidences._json_meta`.
        let ev_dir = reader
            .stripe_dir(0)
            .expect("stripe 0")
            .arrays
            .get("evidences")
            .expect("evidences array");
        assert!(
            !ev_dir.columns.contains_key("data.source_type"),
            "data.source_type must have spilled past MAX_PROMOTED_NON_UNMAPPED_COLS"
        );
        assert!(
            ev_dir
                .columns
                .contains_key(nano_spool::storage::dremel::COL_JSON_META),
            "evidences._json_meta must hold spilled element metadata"
        );

        let scope = ScopeSet::with_row_filter_only(
            BTreeSet::new(),
            ["audit".to_string()].into_iter().collect(),
        );
        let rbac = RbacScope::unrestricted();

        let expected_ids: Vec<[u8; 16]> = read_all_records_from_segment(&reader)
            .unwrap()
            .into_iter()
            .filter(|r| finding_origin_visible_record(&r.source_type, &r.payload, &scope))
            .map(|r| r.id)
            .collect();
        assert_eq!(
            expected_ids.len(),
            2,
            "oracle must allow rows 0 & 2 and deny row 1 (spilled audit)"
        );

        let out_eager = filter_2004_segments_for_scope(&[Arc::clone(&reader)], &rbac, &scope, true);
        assert_eq!(out_eager.len(), 1);
        let got_eager: Vec<[u8; 16]> = read_all_records_from_segment(&out_eager[0])
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
        assert_eq!(got_eager, expected_ids);

        let (out_live, _) =
            filter_2004_live_segments_for_scope_in_waves(vec![live], &rbac, &scope, true, None)
                .unwrap();
        assert_eq!(out_live.len(), 1);
        let got_live: Vec<[u8; 16]> =
            read_all_records_from_segment(&out_live[0].open_uncached().unwrap())
                .unwrap()
                .into_iter()
                .map(|r| r.id)
                .collect();
        assert_eq!(got_live, expected_ids);

        assert_eq!(
            count_visible_2004_rows_reader(&reader, &rbac, &scope, true, None).unwrap(),
            Some(2)
        );
    }

    #[test]
    fn zero_rewrite_2004_row_masks_match_legacy_and_cache_compact_bitsets() {
        use nano_spool::storage::IoTelemetry;
        use nano_spool::types::{OcsfRecord, OcsfVersion};
        use serde_json::json;

        let base_ts = 1_760_400_000_000i64;
        let records = vec![
            OcsfRecord {
                id: [10u8; 16],
                event_time_ms: base_ts,
                ingest_time_ms: base_ts,
                class_uid: 2004,
                source_type_id: 21,
                source_type: "detection_finding".to_string(),
                ocsf_version: OcsfVersion::V1_10,
                payload: json!({
                    "class_uid": 2004,
                    "finding_info": { "data_sources": ["okta_ocsf"], "title": "ok-okta" },
                    "allowed_only_field": "visible"
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: [11u8; 16],
                event_time_ms: base_ts + 1_000,
                ingest_time_ms: base_ts + 1_000,
                class_uid: 2004,
                source_type_id: 21,
                source_type: "detection_finding".to_string(),
                ocsf_version: OcsfVersion::V1_10,
                payload: json!({
                    "class_uid": 2004,
                    "finding_info": { "data_sources": ["hr_secret"], "title": "denied-hr" },
                    "secret_only_field": "hidden"
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: [12u8; 16],
                event_time_ms: base_ts + 2_000,
                ingest_time_ms: base_ts + 2_000,
                class_uid: 2004,
                source_type_id: 22,
                source_type: "aws_guardduty".to_string(),
                ocsf_version: OcsfVersion::V1_10,
                payload: json!({
                    "class_uid": 2004,
                    "message": "third-party-gd"
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            },
        ];
        let seg_id = format!("seg_2004_mask_test_{}", uuid::Uuid::new_v4());
        let (bytes, _) = SegmentWriter::write_to_vec(
            records,
            WriterConfig {
                segment_id: seg_id.clone(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let telemetry = IoTelemetry::new();
        let reader = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(
                bytes,
                Arc::clone(&telemetry),
            )))
            .unwrap(),
        );
        let live = nano_spool::storage::LiveSegment::resident(Arc::clone(&reader));
        let scope = ScopeSet::from_denied(BTreeSet::from(["hr_secret".to_string()]));

        // 1. Cold `filter_2004_live_segments_with_masks` keeps the original LiveSegment (0 rewrites!),
        //    attaches a compact `SegmentRowMask` onto `rbac`, and populates `Cached2004Segment::Masked`.
        let mut rbac_masked = RbacScope::unrestricted();
        let (kept_live, failures) = filter_2004_live_segments_with_masks(
            vec![Arc::clone(&live)],
            &mut rbac_masked,
            &scope,
            true,
            None,
        )
        .unwrap();
        assert_eq!(failures.failed, 0);
        assert_eq!(kept_live.len(), 1);
        assert!(
            Arc::ptr_eq(&kept_live[0], &live),
            "zero-rewrite mask path must reuse the original LiveSegment Arc"
        );
        let mask = rbac_masked
            .segment_row_mask(&seg_id, reader.file_len(), reader.expected_sha256())
            .expect("SegmentRowMask must be attached onto RbacScope");
        assert_eq!(mask.visible_rows, 2);
        assert!(mask.stripe(0).is_visible(0));
        assert!(!mask.stripe(0).is_visible(1));
        assert!(mask.stripe(0).is_visible(2));

        // 2. Verify cache stores compact `Cached2004Segment::Masked` and warm call does 0 segment reads!
        let cached = peek_cached_2004_segment(
            &seg_id,
            reader.file_len(),
            reader.expected_sha256(),
            &RbacScope::unrestricted(),
            &scope,
            scope.signals_denied(),
        );
        assert!(
            matches!(cached, Some(Cached2004Segment::Masked(ref m)) if m.visible_rows == 2),
            "cache must hold compact Masked entry, not Rewritten/Spilled"
        );
        let reads_after_cold = telemetry.get_count();
        let mut rbac_warm = RbacScope::unrestricted();
        let kept_readers = filter_2004_segments_with_masks(
            &[Arc::clone(&reader)],
            &mut rbac_warm,
            &scope,
            true,
            None,
            true,
        )
        .unwrap();
        assert_eq!(kept_readers.len(), 1);
        assert!(Arc::ptr_eq(&kept_readers[0], &reader));
        assert_eq!(
            telemetry.get_count(),
            reads_after_cold,
            "warm filter_2004_segments_with_masks must hit cache with 0 reads"
        );

        // 3. Execute Gear-1 AND Gear-2 DuckDB queries with `rbac_warm` and assert exact parity
        //    (2 visible rows, 0 value leaks, AND 0 denied-only field name leaks!)
        let engine = nano_spool::query::gear1::QueryEngine::new(Default::default());
        let plan = nano_spool::query::npl::parse_and_optimize("* | head 20").unwrap();
        let (res, _) = engine
            .execute_plan(&plan, &kept_readers, &rbac_warm)
            .unwrap();
        assert_eq!(res.rows.len(), 2);
        assert!(
            !res.columns.contains(&"secret_only_field".to_string()),
            "denied-only field name leaked into Gear-1 QueryResult.columns: {:?}",
            res.columns
        );
        for row in &res.rows {
            assert_ne!(
                row.get("finding_info.title").and_then(|v| v.as_str()),
                Some("denied-hr"),
                "denied 2004 row leaked through masked Gear-1 query"
            );
            assert!(
                row.get("secret_only_field").is_none(),
                "denied-only field key leaked into Gear-1 row: {row:?}"
            );
        }

        let (g2_res, _) = engine
            .execute_plan_forced_gear2(&plan, &kept_readers, &rbac_warm)
            .unwrap();
        assert_eq!(g2_res.rows.len(), 2);
        assert!(
            !g2_res.columns.contains(&"secret_only_field".to_string()),
            "denied-only field name leaked into Gear-2 QueryResult.columns: {:?}",
            g2_res.columns
        );
        for row in &g2_res.rows {
            assert_ne!(
                row.get("finding_info.title").and_then(|v| v.as_str()),
                Some("denied-hr"),
                "denied 2004 row leaked through masked Gear-2 query"
            );
            assert!(
                row.get("secret_only_field").is_none(),
                "denied-only field key leaked into Gear-2 row: {row:?}"
            );
        }
    }

    #[test]
    fn native_npl_fallback_compiles_elem_and_enforces_scope_while_rejecting_malformed() {
        assert!(query_uses_native_spool_syntax(
            r#"elem(evidences, actor.user.name=*) | head 5"#
        ));
        assert!(query_uses_native_spool_syntax(
            r#"class_uid=2004 AND NOT elem(attacks, tactics.name="Persistence")"#
        ));
        assert!(query_uses_native_spool_syntax(r#"message icontains "powershell""#));
        assert!(!query_uses_native_spool_syntax(
            r#"message="elem(evidences, actor.user.name=*)""#
        ));
        assert!(!query_uses_native_spool_syntax("* | stats count by"));
        assert!(!query_uses_native_spool_syntax("foo=(bar"));

        let now_ms = 1_700_000_000_000i64;
        let (compiled, _, _, _) = try_compile_native_npl_fallback_for_scope(
            r#"elem(evidences, actor.user.name="alice") | head 5"#,
            None,
            Some(now_ms - 60_000),
            Some(now_ms),
            now_ms,
            true,
            "core parse err",
        )
        .expect("elem(...) must compile via native nPL fallback");
        assert!(compiled.has_explicit_limit);
        assert!(!compiled.is_aggregation);
        let filter_dbg = format!("{:?}", compiled.plan.scan_filter);
        assert!(
            filter_dbg.contains("ArrayElemMatch") || filter_dbg.contains("evidences"),
            "expected correlated ArrayElemMatch predicate: {filter_dbg}"
        );
        assert!(
            filter_dbg.contains("detection_finding"),
            "signals_denied=true must inject finding exclusion filter: {filter_dbg}"
        );

        // Derived datasets must NOT fall through into raw OCSF native nPL fallback.
        let ds_err = try_compile_native_npl_fallback_for_scope(
            r#"elem(evidences, actor.user.name=*)"#,
            Some("signals"),
            None,
            None,
            now_ms,
            false,
            "core parse err",
        )
        .expect_err("derived dataset must preserve core error");
        assert_eq!(ds_err, "core parse err");

        // Malformed queries without native syntax must preserve exact core_err even if they also
        // contain inverted inline time bounds (P2 #11).
        for bad in [
            "* | stats count by",
            "* | | where ===",
            "foo=(bar",
            "earliest=-1m latest=-1h * | stats count by",
        ] {
            let err = try_compile_native_npl_fallback_for_scope(
                bad,
                None,
                None,
                None,
                now_ms,
                false,
                "core syntax error",
            )
            .expect_err("malformed query must not succeed via native fallback");
            assert_eq!(err, "core syntax error");
        }
    }

    #[test]
    fn anomaly_inline_agg_pushes_down_stats_natively_and_via_duckdb() {
        // 1. `* | anomaly count() by metadata.log_source threshold=2.0` compiles to native
        //    `PipeStage::Stats` (`count as _anomaly_metric by metadata.log_source`) + rewritten
        //    post-stage `Anomaly { field: "_anomaly_metric", by_fields: [] }` (no raw 50k scan!).
        let count_anom = compile_core_query(
            "* | anomaly count() by metadata.log_source threshold=2.0",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(count_anom.duckdb_stages.is_empty());
        assert!(
            !count_anom.plan.select_all_fields,
            "native stats pushdown must not trigger wide select-all raw scan"
        );
        assert_eq!(count_anom.plan.stages.len(), 1);
        match &count_anom.plan.stages[0] {
            PipeStage::Stats { aggs, by } => {
                assert_eq!(by, &vec!["metadata.log_source".to_string()]);
                assert_eq!(aggs.len(), 1);
                assert_eq!(aggs[0].alias, "_anomaly_metric");
                assert!(matches!(aggs[0].func, NocsfAggFunc::Count));
            }
            other => panic!("expected native PipeStage::Stats, got {other:?}"),
        }
        assert_eq!(count_anom.post_stages.len(), 1);
        match &count_anom.post_stages[0] {
            PostPipeStage::Command(Command::Anomaly {
                field,
                by_fields,
                threshold,
                method,
            }) => {
                assert_eq!(field, "_anomaly_metric");
                assert!(by_fields.is_empty());
                assert!((threshold - 2.0).abs() < 1e-9);
                assert_eq!(*method, nanosiem_core::query::AnomalyMethod::ZScore);
            }
            other => panic!("expected rewritten Anomaly post-stage, got {other:?}"),
        }
        assert!(count_anom.anomaly_iqr_stages.is_empty());

        // Downstream commands after pushed-down anomaly (`| sort -anomaly_score | head 20`) stay
        // intact in `post_stages` right after the rewritten anomaly stage.
        let chained = compile_core_query(
            "* | anomaly count() by metadata.log_source threshold=2.0 | sort -anomaly_score | head 20",
            None,
            NOW_MS,
        )
        .unwrap();
        assert_eq!(chained.plan.stages.len(), 1);
        assert!(matches!(chained.plan.stages[0], PipeStage::Stats { .. }));
        assert_eq!(chained.post_stages.len(), 3);
        assert!(chained.has_explicit_sort);
        assert!(chained.has_explicit_limit);

        // 2. `* | anomaly sum(traffic.bytes_out) by src_endpoint.ip method=iqr` pushes `Stats`
        //    natively AND preserves `anomaly_iqr_stages` index 0!
        let sum_iqr = compile_core_query(
            "* | anomaly sum(traffic.bytes_out) by src_endpoint.ip method=iqr",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(sum_iqr.duckdb_stages.is_empty());
        assert_eq!(sum_iqr.plan.stages.len(), 1);
        match &sum_iqr.plan.stages[0] {
            PipeStage::Stats { aggs, by } => {
                assert_eq!(by, &vec!["src_endpoint.ip".to_string()]);
                assert_eq!(aggs.len(), 1);
                assert_eq!(aggs[0].alias, "_anomaly_metric");
                assert!(
                    matches!(&aggs[0].func, NocsfAggFunc::Sum(f) if f == "traffic.bytes_out"),
                    "expected Sum(traffic.bytes_out), got {:?}",
                    aggs[0].func
                );
            }
            other => panic!("expected native PipeStage::Stats, got {other:?}"),
        }
        assert_eq!(sum_iqr.post_stages.len(), 1);
        assert!(matches!(
            &sum_iqr.post_stages[0],
            PostPipeStage::Command(Command::Anomaly { field, by_fields, .. })
                if field == "_anomaly_metric" && by_fields.is_empty()
        ));
        assert!(
            sum_iqr.anomaly_iqr_stages.contains(&0),
            "method=iqr must stay registered at post_stages[0]: {:?}",
            sum_iqr.anomaly_iqr_stages
        );

        // 3. DuckDB mode pushdown: when already in `PipeCompileMode::DuckDb` (e.g. after
        //    `eventstats mode(...)`, which promotes to Gear-2 DuckDB because `mode` is DuckDB-only),
        //    inline-agg `anomaly` appends `Command::Stats` to `duckdb_stages` + `_anomaly_metric`
        //    post-stage + preserves `anomaly_iqr_stages`.
        let duckdb_anom = compile_core_query(
            "* | eventstats mode(device.hostname) as top_host by src_endpoint.ip | anomaly sum(traffic.bytes_out) by src_endpoint.ip method=iqr",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(duckdb_anom.plan.stages.is_empty());
        assert_eq!(duckdb_anom.duckdb_stages.len(), 2);
        assert!(matches!(
            duckdb_anom.duckdb_stages[0],
            Command::EventStats { .. }
        ));
        match &duckdb_anom.duckdb_stages[1] {
            Command::Stats {
                aggregations,
                group_by,
            } => {
                assert_eq!(group_by, &Some(vec!["src_endpoint.ip".to_string()]));
                assert_eq!(aggregations.len(), 1);
                assert_eq!(aggregations[0].func, CoreAggFunc::Sum);
                assert_eq!(
                    aggregations[0].field.as_deref(),
                    Some("traffic.bytes_out")
                );
                assert_eq!(aggregations[0].alias.as_deref(), Some("_anomaly_metric"));
            }
            other => panic!("expected DuckDB Command::Stats, got {other:?}"),
        }
        assert_eq!(duckdb_anom.post_stages.len(), 1);
        assert!(matches!(
            &duckdb_anom.post_stages[0],
            PostPipeStage::Command(Command::Anomaly { field, by_fields, .. })
                if field == "_anomaly_metric" && by_fields.is_empty()
        ));
        assert!(duckdb_anom.anomaly_iqr_stages.contains(&0));

        // 4. Non-agg `* | anomaly severity_id threshold=2.0 method=zscore` stays unchanged in
        //    `post_stages` (no synthetic stats stage).
        let non_agg = compile_core_query(
            "* | anomaly severity_id threshold=2.0 method=zscore",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(non_agg.plan.stages.is_empty());
        assert!(non_agg.duckdb_stages.is_empty());
        assert_eq!(non_agg.post_stages.len(), 1);
        match &non_agg.post_stages[0] {
            PostPipeStage::Command(Command::Anomaly {
                field,
                by_fields,
                threshold,
                method,
            }) => {
                assert_eq!(field, "severity_id");
                assert!(by_fields.is_empty());
                assert!((threshold - 2.0).abs() < 1e-9);
                assert_eq!(*method, nanosiem_core::query::AnomalyMethod::ZScore);
            }
            other => panic!("expected unchanged Anomaly post-stage, got {other:?}"),
        }

        // Empty-arg non-count (`sum()`) falls back cleanly to post-pipeline rather than erroring.
        let empty_sum = compile_core_query(
            "* | anomaly sum() by src_endpoint.ip threshold=2.0",
            None,
            NOW_MS,
        )
        .unwrap();
        assert!(empty_sum.plan.stages.is_empty());
        assert!(empty_sum.duckdb_stages.is_empty());
        assert_eq!(empty_sum.post_stages.len(), 1);
    }

    #[test]
    fn astra_p1_03_unified_eval_capability_check_standalone_and_nested() {
        const NOW_MS: i64 = 1_767_500_000_000;
        // Dynamic `date_trunc` still routes consistently to `post_stages` across standalone `eval`
        // AND nested `stats dc(eval(...))` (DuckDB requires a literal unit for `date_trunc`).
        for q in [
            r#"* | eval bucket=date_trunc(unmapped.unit, event_time_ms)"#,
            r#"* | stats dc(eval(date_trunc(unmapped.unit, event_time_ms))) as n by class_uid"#,
        ] {
            let compiled = compile_core_query(q, None, NOW_MS).unwrap();
            assert!(
                compiled.plan.stages.is_empty() && !compiled.post_stages.is_empty(),
                "dynamic date_trunc must route consistently to post_stages for `{q}` (plan={:?}, duckdb={:?}, post={:?})",
                compiled.plan.stages,
                compiled.duckdb_stages,
                compiled.post_stages,
            );
        }

        // P1-03 R2: Dynamic `cidr_match(src_endpoint.ip, unmapped.network)` (both `""` and `null()`
        // variants, standalone `eval` and nested `dc(eval(...))`) MUST stay 100% native since BOTH
        // Gear-1 AND Gear-2 DuckDB (`nano_cidr_match` UDF) natively support dynamic CIDR args!
        for q in [
            r#"* | eval ok=cidr_match(src_endpoint.ip, unmapped.network)"#,
            r#"* | stats dc(eval(if(cidr_match(src_endpoint.ip, unmapped.network), src_endpoint.ip, ""))) as n by class_uid"#,
            r#"* | stats dc(eval(if(cidr_match(src_endpoint.ip, unmapped.network), src_endpoint.ip, null()))) as n by class_uid"#,
            r#"* | stats dc(eval(if(cidr_match(src_endpoint.ip, "10.0.0.0/8"), src_endpoint.ip, null()))) as n by class_uid"#,
        ] {
            let compiled = compile_core_query(q, None, NOW_MS).unwrap();
            assert!(
                !compiled.plan.stages.is_empty() && compiled.post_stages.is_empty(),
                "cidr_match eval must stay native for `{q}` (plan={:?}, duckdb={:?}, post={:?})",
                compiled.plan.stages,
                compiled.duckdb_stages,
                compiled.post_stages,
            );
        }
    }

    #[tokio::test]
    async fn astra_p1_03_r2_dynamic_cidr_match_dc_eval_end_to_end_adapter_and_post_pipeline() {
        use crate::nano_ocsf::backend::NanoOcsfBackend;
        use crate::nano_ocsf::pipes::{execute_post_pipeline, PostPipeContext, PostPipeStage};
        use chrono::{TimeZone, Utc};
        use nano_spool::storage::{
            ManifestCoordinator, ManifestSegmentEntry, SegmentWriter, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::query::{parse_query, Command, Query};
        use nanosiem_core::{SearchRequest, TimeRangeInput};

        let dir = std::env::temp_dir().join(format!(
            "astra_p1_03_r2_cidr_eval_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let now_ms: i64 = 1_767_550_000_000;

        let recs = vec![
            OcsfRecord {
                id: mint_uuidv8(now_ms - 3_000, 4001, 1, 1),
                event_time_ms: now_ms - 3_000,
                ingest_time_ms: now_ms - 2_990,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "fw".to_string(),
                wire_bytes: 128,
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.42.1.7" },
                    "unmapped": { "network": "10.42.0.0/16" }
                }),
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(now_ms - 2_000, 4001, 1, 2),
                event_time_ms: now_ms - 2_000,
                ingest_time_ms: now_ms - 1_990,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "fw".to_string(),
                wire_bytes: 128,
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "10.42.1.7" },
                    "unmapped": { "network": "10.42.0.0/16" }
                }),
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(now_ms - 1_000, 4001, 1, 3),
                event_time_ms: now_ms - 1_000,
                ingest_time_ms: now_ms - 990,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "fw".to_string(),
                wire_bytes: 128,
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "198.51.100.9" },
                    "unmapped": { "network": "10.42.0.0/16" }
                }),
                matched_rule_ids: Vec::new(),
            },
        ];
        let seg_path = dir.join("seg_p103.seg");
        let meta = SegmentWriter::write_to_file(
            &seg_path,
            recs,
            WriterConfig {
                segment_id: "seg_p103".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_p103.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = std::sync::Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let tr = TimeRangeInput::new(
            Utc.timestamp_millis_opt(now_ms - 60_000).unwrap(),
            Utc.timestamp_millis_opt(now_ms + 60_000).unwrap(),
        );
        let scope = ScopeSet::unrestricted();

        for q in [
            r#"* | stats dc(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,""))) as n by class_uid"#,
            r#"* | stats dc(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,null()))) as n by class_uid"#,
            // Mixed with mode() so it also exercises DuckDB pushdown (`nano_cidr_match`)!
            r#"* | stats mode(source_type) as top_src, dc(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,null()))) as n by class_uid"#,
        ] {
            let req = SearchRequest {
                query: q.to_string(),
                time_range: tr.clone(),
                limit: Some(50),
                offset: Some(0),
                include_sql: Some(false),
                skip_histogram: true,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: None,
                dataset: None,
                deep_scan: None,
            };
            let resp = backend.execute_search(&req, &scope).await.unwrap();
            assert_eq!(resp.results.len(), 1, "expected 1 class_uid group for `{q}`");
            assert_eq!(
                resp.results[0]["n"].as_u64(),
                Some(1),
                "expected n=1 distinct matching IP for `{q}`, got {:?}",
                resp.results[0]
            );
        }

        // Also directly exercise post-processing fallback (`pipes.rs` + `post_processing/eval.rs`)
        // on BOTH `""` and `null()` variants for `dc(eval(...))`, `values(eval(...))`, `list(eval(...))`!
        let post_rows = vec![
            serde_json::json!({
                "class_uid": 4001,
                "src_endpoint.ip": "10.42.1.7",
                "unmapped.network": "10.42.0.0/16"
            }),
            serde_json::json!({
                "class_uid": 4001,
                "src_endpoint.ip": "10.42.1.7",
                "unmapped.network": "10.42.0.0/16"
            }),
            serde_json::json!({
                "class_uid": 4001,
                "src_endpoint.ip": "198.51.100.9",
                "unmapped.network": "10.42.0.0/16"
            }),
        ];
        fn collect_cmds(q: &Query, out: &mut Vec<Command>) {
            if let Query::Piped { source, command } = q {
                collect_cmds(source, out);
                out.push(command.clone());
            }
        }
        let ctx = PostPipeContext::standalone(10_000);
        for q in [
            r#"* | stats dc(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,""))) as n, values(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,""))) as v, list(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,""))) as l by class_uid"#,
            r#"* | stats dc(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,null()))) as n, values(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,null()))) as v, list(eval(if(cidr_match(src_endpoint.ip,unmapped.network),src_endpoint.ip,null()))) as l by class_uid"#,
        ] {
            let parsed = parse_query(q).unwrap();
            let mut commands = Vec::new();
            collect_cmds(&parsed, &mut commands);
            let stages: Vec<PostPipeStage> =
                commands.into_iter().map(PostPipeStage::Command).collect();
            let out = execute_post_pipeline(post_rows.clone(), &stages, &ctx).unwrap();
            assert_eq!(out.rows.len(), 1, "post-processing group count for `{q}`");
            assert_eq!(out.rows[0]["n"], serde_json::json!(1), "post dc for `{q}`");
            assert_eq!(out.rows[0]["v"], serde_json::json!("10.42.1.7"), "post values for `{q}`");
            assert_eq!(
                out.rows[0]["l"],
                serde_json::json!("10.42.1.7, 10.42.1.7"),
                "post list for `{q}`"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn duckdb_join_pushdown_compiles_join_and_trailing_stats_table_head() {
        let q = "class_uid=4009 | join file.hashes.value [class_uid=1007 | rename process.file.hashes.value as file.hashes.value] | stats count by device.hostname";
        let compiled = compile_core_query(q, None, NOW_MS).unwrap();

        assert!(
            compiled.post_stages.is_empty(),
            "expected post_stages to be empty, got {:?}",
            compiled.post_stages
        );
        assert!(
            compiled.plan.stages.is_empty(),
            "expected native plan.stages to be empty when pushed to DuckDB, got {:?}",
            compiled.plan.stages
        );
        assert_eq!(compiled.class_uid_hint, Some(4009));
        assert!(compiled.is_aggregation);
        assert_eq!(compiled.display_type, DisplayType::Table);
        assert_eq!(compiled.duckdb_stages.len(), 2);
        assert!(matches!(
            compiled.duckdb_stages[0],
            Command::Join { ref fields, .. } if fields == &vec!["file.hashes.value".to_string()]
        ));
        assert!(matches!(compiled.duckdb_stages[1], Command::Stats { .. }));

        // Verify native prefix promotion (`eval` before `join`) and trailing `table` + `head`.
        let q_tbl = "class_uid=4009 | eval h = lower(file.hashes.value) | join h [class_uid=1007 | eval h = lower(process.file.hashes.value)] | table device.hostname, h | head 10";
        let compiled_tbl = compile_core_query(q_tbl, None, NOW_MS).unwrap();
        assert!(compiled_tbl.post_stages.is_empty());
        assert!(compiled_tbl.plan.stages.is_empty());
        assert!(!compiled_tbl.is_aggregation);
        assert!(compiled_tbl.has_explicit_limit);
        assert_eq!(compiled_tbl.display_type, DisplayType::Table);
        assert_eq!(compiled_tbl.duckdb_stages.len(), 4);
        assert!(matches!(compiled_tbl.duckdb_stages[0], Command::Eval { .. }));
        assert!(matches!(compiled_tbl.duckdb_stages[1], Command::Join { .. }));
        assert!(matches!(compiled_tbl.duckdb_stages[2], Command::Table { .. }));
        assert!(matches!(compiled_tbl.duckdb_stages[3], Command::Head { count: 10 }));
    }

    #[test]
    fn duckdb_in_subsearch_splits_scan_filter_and_pushes_where_stage() {
        let q = "class_uid=1007 process.file.hashes.value IN [class_uid=4009 | fields file.hashes.value]";
        let compiled = compile_core_query(q, None, NOW_MS).unwrap();

        assert_eq!(compiled.class_uid_hint, Some(1007));
        assert_eq!(compiled.plan.class_uid_hint, Some(1007));
        assert!(
            format!("{:?}", compiled.plan.scan_filter).contains("1007"),
            "class_uid=1007 must stay in Gear-1 scan_filter, got {:?}",
            compiled.plan.scan_filter
        );
        assert!(
            compiled.post_stages.is_empty(),
            "expected post_stages to be empty, got {:?}",
            compiled.post_stages
        );
        assert!(compiled.plan.stages.is_empty());
        assert_eq!(compiled.duckdb_stages.len(), 1);
        assert!(matches!(
            &compiled.duckdb_stages[0],
            Command::Where {
                condition: SearchExpr::InSubsearch { field, negated: false, subsearch_dataset: None, .. }
            } if field == "process.file.hashes.value"
        ));
    }

    #[test]
    fn duckdb_join_fallbacks_for_cross_dataset_non_pushable_empty_keys_and_branch_cap() {
        // 1. Cross-dataset join (`dataset=spans`) cleanly falls back to `post_stages`.
        let q_spans = r#"class_uid=4009 | join device.hostname [dataset=spans service="api"]"#;
        let compiled_spans = compile_core_query(q_spans, None, NOW_MS).unwrap();
        assert!(
            compiled_spans.duckdb_stages.is_empty(),
            "cross-dataset join must not push to DuckDB: {:?}",
            compiled_spans.duckdb_stages
        );
        assert_eq!(compiled_spans.post_stages.len(), 1);
        assert!(matches!(
            compiled_spans.post_stages[0],
            PostPipeStage::Command(Command::Join {
                subsearch_dataset: Some(nanosiem_core::query::Dataset::Spans),
                ..
            })
        ));

        // 2. Non-pushable subsearch (`| prevalence`) cleanly falls back to `post_stages`.
        let q_prev = "class_uid=4009 | join device.hostname [class_uid=1007 | prevalence enrich=true]";
        let compiled_prev = compile_core_query(q_prev, None, NOW_MS).unwrap();
        assert!(
            compiled_prev.duckdb_stages.is_empty(),
            "join with non-pushable prevalence subsearch must fall back to post_stages: {:?}",
            compiled_prev.duckdb_stages
        );
        assert_eq!(compiled_prev.post_stages.len(), 1);
        assert!(matches!(
            compiled_prev.post_stages[0],
            PostPipeStage::Command(Command::Join { .. })
        ));

        // 3. Empty join key list (`fields.is_empty()`) falls back to `post_stages` to preserve
        //    existing `pipes.rs` validation error parity.
        let empty_join_ast = Query::Piped {
            source: Box::new(parse_query("class_uid=4009").unwrap()),
            command: Command::Join {
                join_type: nanosiem_core::query::JoinType::Inner,
                fields: Vec::new(),
                subsearch: Box::new(parse_query("class_uid=1007").unwrap()),
                max: 1,
                overwrite: true,
                maxout: None,
                subsearch_dataset: None,
            },
        };
        let compiled_empty = compile_parsed_query(
            &empty_join_ast,
            None,
            None,
            NOW_MS,
            None,
            QueryPreprocessMeta::default(),
            "class_uid=4009 | join []".to_string(),
        )
        .unwrap();
        assert!(compiled_empty.duckdb_stages.is_empty());
        assert_eq!(compiled_empty.post_stages.len(), 1);
        assert!(matches!(
            compiled_empty.post_stages[0],
            PostPipeStage::Command(Command::Join { ref fields, .. }) if fields.is_empty()
        ));

        // 4. Branch budget overflow (> MAX_DUCKDB_SUBSEARCH_BRANCHES = 16): first 16 joins push
        //    to DuckDB and the 17th cleanly spills to `post_stages` without dropping any stage.
        let mut chained = String::from("class_uid=4009");
        for _ in 0..=MAX_DUCKDB_SUBSEARCH_BRANCHES {
            chained.push_str(" | join device.hostname [class_uid=1007]");
        }
        let compiled_overflow = compile_core_query(&chained, None, NOW_MS).unwrap();
        assert_eq!(
            compiled_overflow.duckdb_stages.len(),
            MAX_DUCKDB_SUBSEARCH_BRANCHES
        );
        assert_eq!(compiled_overflow.post_stages.len(), 1);
        assert!(matches!(
            compiled_overflow.post_stages[0],
            PostPipeStage::Command(Command::Join { .. })
        ));
    }

    #[test]
    fn duckdb_join_hybrid_with_trailing_prevalence_lookup_and_rex() {
        // Hybrid: Join in DuckDB + Prevalence in post_stages.
        let q_prev = "class_uid=4009 | join file.hashes.value [class_uid=1007] | prevalence";
        let c_prev = compile_core_query(q_prev, None, NOW_MS).unwrap();
        assert!(c_prev.plan.stages.is_empty());
        assert_eq!(c_prev.duckdb_stages.len(), 1);
        assert!(matches!(c_prev.duckdb_stages[0], Command::Join { .. }));
        assert_eq!(c_prev.post_stages.len(), 1);
        assert!(matches!(
            c_prev.post_stages[0],
            PostPipeStage::Prevalence { field: None, .. }
        ));

        // Hybrid: Native prefix -> Join in DuckDB -> Lookup in post_stages.
        let q_lkp = "class_uid=4009 | eval h = lower(file.hashes.value) | join h [class_uid=1007 | eval h = lower(process.file.hashes.value)] | lookup assets device.hostname OUTPUT owner";
        let c_lkp = compile_core_query(q_lkp, None, NOW_MS).unwrap();
        assert!(c_lkp.plan.stages.is_empty());
        assert_eq!(c_lkp.duckdb_stages.len(), 2);
        assert!(matches!(c_lkp.duckdb_stages[0], Command::Eval { .. }));
        assert!(matches!(c_lkp.duckdb_stages[1], Command::Join { .. }));
        assert_eq!(c_lkp.post_stages.len(), 1);
        assert!(matches!(
            c_lkp.post_stages[0],
            PostPipeStage::Command(Command::Lookup { ref table_name, .. }) if table_name == "assets"
        ));

        // Hybrid: Join in DuckDB -> Rex in post_stages.
        let q_rex = r#"class_uid=4009 | join file.hashes.value [class_uid=1007] | rex field=message "(?<tok>\w+)""#;
        let c_rex = compile_core_query(q_rex, None, NOW_MS).unwrap();
        assert!(c_rex.plan.stages.is_empty());
        assert_eq!(c_rex.duckdb_stages.len(), 1);
        assert!(matches!(c_rex.duckdb_stages[0], Command::Join { .. }));
        assert_eq!(c_rex.post_stages.len(), 1);
        assert!(matches!(c_rex.post_stages[0], PostPipeStage::Rex { .. }));
    }

    #[test]
    fn resolve_ioc_sources_recurses_into_in_subsearch() {
        let mut lkp_tables = HashMap::new();
        lkp_tables.insert(
            "threat_hashes".to_string(),
            vec![json!({ "hash": "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" })],
        );
        let provider = super::super::pipes::InMemoryLookupProvider::from_map(lkp_tables);

        // 1. Base-search `IN [ ... ioc in lookup(...) ... ]`
        let q_base = r#"class_uid=1007 process.file.hashes.value IN [class_uid=4009 ioc in lookup("threat_hashes", "hash") | fields file.hashes.value]"#;
        let mut ast_base = parse_query(q_base).unwrap();
        assert!(
            query_contains_unresolved_ioc(&ast_base),
            "must detect unresolved IOC lookup inside SearchExpr::InSubsearch"
        );
        resolve_ioc_sources_in_query_for_tenant(&mut ast_base, "default", Some(&provider), None)
            .unwrap();
        assert!(
            !query_contains_unresolved_ioc(&ast_base),
            "IOC lookup inside SearchExpr::InSubsearch must be resolved"
        );
        // Verify concrete IOC value was populated inside the subsearch AST.
        let inner_json = serde_json::to_string(&ast_base).unwrap();
        assert!(
            inner_json.contains("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            "resolved AST must carry concrete indicator inside InSubsearch: {inner_json}"
        );

        // 2. Piped `| where ... IN [ ... ioc in lookup(...) ... ]`
        let q_where = r#"class_uid=1007 | where process.file.hashes.value IN [class_uid=4009 ioc in lookup("threat_hashes", "hash") | fields file.hashes.value]"#;
        let mut ast_where = parse_query(q_where).unwrap();
        assert!(query_contains_unresolved_ioc(&ast_where));
        resolve_ioc_sources_in_query_for_tenant(&mut ast_where, "default", Some(&provider), None)
            .unwrap();
        assert!(!query_contains_unresolved_ioc(&ast_where));
    }

    #[test]
    fn ioc_email_literal_and_feed_produce_email_column_filters_and_exclude_userinfo_urls() {
        // 1. Literal `ioc="attacker@evil-test.invalid"` routes strictly to the email columns.
        let compiled_lit =
            compile_core_query(r#"ioc="Attacker@Evil-Test.Invalid""#, None, 1_700_000_000_000)
                .unwrap();
        let FilterExpr::Or(lit_branches) = compiled_lit.plan.scan_filter else {
            panic!("expected FilterExpr::Or for email IOC literal");
        };
        let lit_fields: Vec<&str> = lit_branches
            .iter()
            .map(|b| match b {
                FilterExpr::Compare { field, op: CmpOp::Eq, value } => {
                    assert_eq!(value, "attacker@evil-test.invalid");
                    field.as_str()
                }
                other => panic!("expected Compare Eq branch, got {other:?}"),
            })
            .collect();
        assert_eq!(lit_fields, IOC_EMAIL_COLS);

        // 2. `ioc in feed("phish_emails")` resolves email entries into compact InSet branches on
        //    email columns (and does NOT misclassify them as hostnames).
        let dir = std::env::temp_dir().join(format!(
            "nano_email_ioc_feed_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("phish_emails.json"),
            serde_json::to_vec(&json!({
                "provider": "phish_emails",
                "entries": [
                    { "indicator": "attacker@evil-test.invalid", "ioc_type": "email" },
                    { "indicator": "dropper@bad-actor.invalid", "ioc_type": "email" }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let (mut parsed_feed, _, _, _, _) = preprocess_and_parse_query(
            r#"ioc in feed("phish_emails")"#,
            None,
            1_700_000_000_000,
        )
        .unwrap();
        resolve_ioc_sources_in_query(&mut parsed_feed, None, Some(dir.as_path())).unwrap();
        let compiled_feed = compile_parsed_query(
            &parsed_feed,
            None,
            None,
            1_700_000_000_000,
            None,
            QueryPreprocessMeta::default(),
            r#"ioc in feed("phish_emails")"#.to_string(),
        )
        .unwrap();
        let FilterExpr::Or(feed_branches) = compiled_feed.plan.scan_filter else {
            panic!("expected FilterExpr::Or for email IOC feed");
        };
        let feed_fields: Vec<&str> = feed_branches
            .iter()
            .map(|b| match b {
                FilterExpr::InSet { field, values } => {
                    assert_eq!(values.len(), 2);
                    assert!(values.iter().any(|v| v == "attacker@evil-test.invalid"));
                    assert!(values.iter().any(|v| v == "dropper@bad-actor.invalid"));
                    field.as_str()
                }
                other => panic!("expected InSet branch, got {other:?}"),
            })
            .collect();
        assert_eq!(feed_fields, IOC_EMAIL_COLS);

        // 3. URL containing userinfo (`https://user@evil-test.invalid/login`) MUST stay in URL
        //    bucket, never treated as an email indicator.
        let url_filter = build_ioc_match_filter(vec![
            "https://user@evil-test.invalid/login".to_string(),
        ]);
        assert!(
            matches!(
                url_filter,
                FilterExpr::Compare { ref field, op: CmpOp::Eq, .. }
                    if field == "http_request.url.url_string"
            ),
            "userinfo URL must route solely to http_request.url.url_string, got {url_filter:?}"
        );
        assert!(!is_email_indicator("https://user@evil-test.invalid/login"));
        assert!(!is_email_indicator("user@evil-test.invalid/path"));
        assert!(is_email_indicator("attacker@evil-test.invalid"));

        // 4. Bare IP indicator includes `device.ip` alongside `src_endpoint.ip` / `dst_endpoint.ip`.
        let ip_filter = build_ioc_match_filter(vec!["198.51.100.77".to_string()]);
        let FilterExpr::Or(ip_branches) = ip_filter else {
            panic!("expected Or branches for bare IP");
        };
        assert!(
            ip_branches
                .iter()
                .any(|b| matches!(b, FilterExpr::Compare { field, .. } if field == "device.ip")),
            "IP IOC filter must include device.ip: {ip_branches:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bulk_feed_simulated_gzipped_spur_e2e_nanoipc1_hotswap_stamping_and_ip_geo_revert() {
        use flate2::write::GzEncoder;
        use flate2::Compression;
        use nano_spool::ingest::enrich::{
            BulkIpCidrSnap, CidrTable, EnrichmentFeedReloader, EnrichmentGrant, IngestEnricher,
            IpinfoSource, BULK_IP_GEO_SNAP_FILENAME,
        };
        use nano_spool::types::{EnrichmentProvenanceEntry, OcsfRecord, OcsfVersion};
        use nanosiem_core::enrichment::bulk_feed::{
            compile_bulk_feed_reader, BulkFeedSpec, CompiledBulkFeed,
        };
        use std::io::Write as _;
        use std::path::PathBuf;
        use std::sync::Arc;

        fn gz(data: &[u8]) -> Vec<u8> {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            enc.write_all(data).unwrap();
            enc.finish().unwrap()
        }

        let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root")
            .to_path_buf();
        let bulk_dir = repo_root.join("nano-connector/bulk_feeds");

        let spec_res = BulkFeedSpec::from_yaml(
            &std::fs::read_to_string(bulk_dir.join("spur_anonymous_residential.yaml")).unwrap(),
        )
        .unwrap();
        let spec_dch = BulkFeedSpec::from_yaml(
            &std::fs::read_to_string(bulk_dir.join("spur_dch.yaml")).unwrap(),
        )
        .unwrap();
        let spec_ipgeo = BulkFeedSpec::from_yaml(
            &std::fs::read_to_string(bulk_dir.join("spur_ip_context.yaml")).unwrap(),
        )
        .unwrap();

        let now = Utc::now();

        // 1. Compile simulated gzipped Spur Anonymous Residential (IPv4 + IPv6).
        let res_ndjson = concat!(
            r#"{"ip":"1.1.1.10","organization":"HomeNet","infrastructure":"RESIDENTIAL","as":{"number":64512,"organization":"HomeNet AS"},"location":{"country":"US","state":"TX","city":"Austin"},"client":{"proxies":["LUMINATI_PROXY"],"behaviors":["TOR_PROXY_USER"],"count":5},"tunnels":[{"operator":"NORDVPN","type":"VPN"}],"risks":["CALLBACK_PROXY"],"services":["OPENVPN"]}"#,
            "\n",
            r#"{"ip":"2606:4700:4700::/48","organization":"V6Proxy","infrastructure":"RESIDENTIAL","as":{"number":13335,"organization":"Cloudflare"},"location":{"country":"DE","city":"Frankfurt"},"client":{"proxies":["SOCKS_PROXY"],"behaviors":["FILE_SHARING"]},"tunnels":[{"operator":"MULLVAD","type":"VPN"}],"risks":["TUNNEL"],"services":["WIREGUARD"]}"#,
            "\n"
        );
        let CompiledBulkFeed::IpCidr {
            zstd_bytes: res_snap_bytes,
            ..
        } = compile_bulk_feed_reader(&spec_res, std::io::Cursor::new(gz(res_ndjson.as_bytes())), now, None)
            .expect("compile spur_anonymous_residential")
        else {
            panic!("expected IpCidr");
        };

        // 2. Compile simulated gzipped Spur DCH (IPv4 + IPv6).
        let dch_ndjson = concat!(
            r#"{"ip":"8.8.4.0/24","organization":"CloudHost Inc","infrastructure":"DATACENTER","as":{"number":15169,"organization":"Google LLC"},"location":{"country":"US","city":"Mountain View"},"risks":["HOSTING"],"services":["SSH"]}"#,
            "\n",
            r#"{"ip":"2001:4860:4860::8844","organization":"CloudHost V6","infrastructure":"DATACENTER","as":{"number":15169,"organization":"Google LLC"},"location":{"country":"NL"},"risks":["HOSTING"]}"#,
            "\n"
        );
        let CompiledBulkFeed::IpCidr {
            zstd_bytes: dch_snap_bytes,
            ..
        } = compile_bulk_feed_reader(&spec_dch, std::io::Cursor::new(gz(dch_ndjson.as_bytes())), now, None)
            .expect("compile spur_dch")
        else {
            panic!("expected IpCidr");
        };

        // 3. Compile simulated gzipped Spur IP Geo + Context (`replaces_slot: ip_geo`, IPv4 + IPv6).
        let ipgeo_ndjson = concat!(
            r#"{"ip":"1.1.1.0/24","organization":"SpurGeoOrg","infrastructure":"RESIDENTIAL","as":{"number":64999,"organization":"Spur Override AS"},"location":{"country":"CA","state":"ON","city":"Toronto"},"risks":["TUNNEL"]}"#,
            "\n",
            r#"{"ip":"2606:4700:4700::/48","organization":"SpurV6Geo","infrastructure":"DATACENTER","as":{"number":64998,"organization":"Spur V6 AS"},"location":{"country":"FR","city":"Paris"}}"#,
            "\n"
        );
        let CompiledBulkFeed::IpCidr {
            zstd_bytes: ipgeo_snap_bytes,
            ..
        } = compile_bulk_feed_reader(
            &spec_ipgeo,
            std::io::Cursor::new(gz(ipgeo_ndjson.as_bytes())),
            now,
            None,
        )
        .expect("compile spur_ip_context")
        else {
            panic!("expected IpCidr");
        };

        // 4. Verify direct cross-crate byte-for-byte decode parity in `nano-spool`.
        let decoded_res = BulkIpCidrSnap::decode_zstd(&res_snap_bytes, 16 * 1024 * 1024).unwrap();
        assert_eq!(decoded_res.slug, "spur_anonymous_residential");
        assert_eq!(decoded_res.namespace, "spur");
        assert_eq!(
            decoded_res
                .lookup("1.1.1.10".parse().unwrap())
                .unwrap()
                .get_str("infrastructure"),
            Some("RESIDENTIAL")
        );
        assert_eq!(
            decoded_res
                .lookup("2606:4700:4700::abcd".parse().unwrap())
                .unwrap()
                .get_str("country"),
            Some("DE")
        );

        // 5. Write `.snap` artifacts into a temp feeds dir and hot-swap via `EnrichmentFeedReloader`!
        let dir = std::env::temp_dir().join(format!(
            "nano_spur_e2e_{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let enricher = Arc::new(IngestEnricher::new_empty());
        // Seed baseline IPinfo Lite CIDR table first (simulating pre-existing `ipinfo_lite`).
        enricher.hot_swap_ipinfo(
            IpinfoSource::CidrTable(CidrTable::builtin_demo()),
            EnrichmentProvenanceEntry {
                feed_id: "ipinfo_lite".to_string(),
                snapshot_sha256: "baseline".to_string(),
                revision: "baseline".to_string(),
                enriched_at_ms: now.timestamp_millis(),
            },
        );
        let baseline_geo = enricher.lookup_ip("1.1.1.10").expect("baseline IPinfo hit");
        assert_eq!(baseline_geo.asn, 13335, "baseline IPinfo Lite owns 1.1.1.0/24");

        let mut reloader = EnrichmentFeedReloader::new(
            Arc::clone(&enricher),
            Some(dir.join("ipinfo.mmdb")),
            Some(dir.join("ioc.json")),
        );

        std::fs::write(
            dir.join("ip_context_spur_anonymous_residential.snap"),
            &res_snap_bytes,
        )
        .unwrap();
        std::fs::write(dir.join("ip_context_spur_dch.snap"), &dch_snap_bytes).unwrap();
        std::fs::write(dir.join(BULK_IP_GEO_SNAP_FILENAME), &ipgeo_snap_bytes).unwrap();

        let outcome = reloader.poll_once();
        assert!(outcome.errors.is_empty(), "unexpected reload errors: {:?}", outcome.errors);
        assert!(outcome.ipinfo_reloaded);
        assert_eq!(enricher.ip_context_slot_count(), 2);

        // 6. Enrich live OCSF batch with BOTH IPv4 and IPv6 endpoints!
        let mut records = vec![
            OcsfRecord {
                id: [1u8; 16],
                event_time_ms: now.timestamp_millis(),
                ingest_time_ms: now.timestamp_millis(),
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "zeek_conn".to_string(),
                wire_bytes: 128,
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "1.1.1.10" },
                    "dst_endpoint": { "ip": "8.8.4.4" }
                }),
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: [2u8; 16],
                event_time_ms: now.timestamp_millis(),
                ingest_time_ms: now.timestamp_millis(),
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "zeek_conn".to_string(),
                wire_bytes: 128,
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": "2606:4700:4700::1234" },
                    "dst_endpoint": { "ip": "2001:4860:4860::8844" }
                }),
                matched_rule_ids: Vec::new(),
            },
        ];

        let stats = enricher.enrich_batch(&mut records, &EnrichmentGrant::all_enabled());
        assert!(stats.geo_stamps_applied >= 2);

        // Verify `replaces_slot: ip_geo` overrode IPinfo Lite (1.1.1.10 now CA / AS64999, IPv6 FR / AS64998)!
        assert_eq!(records[0].payload["src_endpoint"]["location"]["country"], "CA");
        assert_eq!(records[0].payload["src_endpoint"]["autonomous_system"]["number"], 64999);
        assert_eq!(
            records[0].payload["src_endpoint"]["autonomous_system"]["name"],
            "Spur Override AS"
        );
        assert_eq!(records[1].payload["src_endpoint"]["location"]["country"], "FR");
        assert_eq!(records[1].payload["src_endpoint"]["autonomous_system"]["number"], 64998);

        // Verify additive `unmapped.spur` stamping on BOTH IPv4 and IPv6 `src_endpoint` & `dst_endpoint`!
        assert_eq!(
            records[0].payload["src_endpoint"]["unmapped"]["spur"]["infrastructure"],
            "RESIDENTIAL"
        );
        assert_eq!(
            records[0].payload["src_endpoint"]["unmapped"]["spur"]["proxies"],
            serde_json::json!(["LUMINATI_PROXY"])
        );
        assert_eq!(
            records[0].payload["src_endpoint"]["unmapped"]["spur"]["tunnel_operators"],
            serde_json::json!(["NORDVPN"])
        );
        assert_eq!(
            records[0].payload["dst_endpoint"]["unmapped"]["spur"]["infrastructure"],
            "DATACENTER"
        );
        assert_eq!(
            records[0].payload["dst_endpoint"]["unmapped"]["spur"]["organization"],
            "CloudHost Inc"
        );
        assert_eq!(
            records[1].payload["src_endpoint"]["unmapped"]["spur"]["tunnel_operators"],
            serde_json::json!(["MULLVAD"])
        );
        assert_eq!(
            records[1].payload["dst_endpoint"]["unmapped"]["spur"]["infrastructure"],
            "DATACENTER"
        );

        // 7. Remove `ip_geo.snap` and confirm `EnrichmentFeedReloader` cleanly clears the override
        //    (and when `ipinfo.mmdb` is present, reverts back to `ipinfo.mmdb`).
        std::fs::remove_file(dir.join(BULK_IP_GEO_SNAP_FILENAME)).unwrap();
        let revert_outcome = reloader.poll_once();
        assert!(revert_outcome.ipinfo_reloaded);
        assert!(revert_outcome.ipinfo_cleared);
        assert!(!enricher.ipinfo_loaded());

        // Remove ip_context snaps and verify clean clear.
        std::fs::remove_file(dir.join("ip_context_spur_anonymous_residential.snap")).unwrap();
        std::fs::remove_file(dir.join("ip_context_spur_dch.snap")).unwrap();
        let clear_ctx = reloader.poll_once();
        assert!(clear_ctx.ipinfo_reloaded);
        assert_eq!(enricher.ip_context_slot_count(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p3_10_ioc_feed_file_cap_keeps_256_mib_minimum_floor() {
        assert!(
            configured_max_ioc_feed_file_bytes() >= 256 * 1024 * 1024,
            "IOC feed file cap must keep >= 256 MiB floor for small hosts"
        );
        assert!(
            configured_max_cached_ioc_feed_total_bytes() >= 256 * 1024 * 1024,
            "IOC cached total cap must keep >= 256 MiB floor"
        );
    }

    #[test]
    fn v262_rc3_resolve_identity_head_pushdown() {
        let assert_newest_first_topn = |stages: &[PipeStage], expected_head: usize, label: &str| {
            match stages.first() {
                Some(PipeStage::Sort(keys)) => {
                    assert_eq!(
                        keys.len(),
                        2,
                        "{label}: expected 2-key newest-first sort, got {keys:?}"
                    );
                    assert_eq!(keys[0].field, "event_time_ms", "{label}");
                    assert!(keys[0].descending, "{label}");
                    assert_eq!(keys[1].field, "_id", "{label}");
                    assert!(keys[1].descending, "{label}");
                }
                other => panic!("{label}: expected leading newest-first Sort, got {other:?}"),
            }
            assert!(
                matches!(stages.get(1), Some(PipeStage::Head(n)) if *n == expected_head),
                "{label}: expected Head({expected_head}) right after Sort, got {stages:?}"
            );
        };

        // 1. Direct `| resolve_identity ... | head 20` hoists newest-first
        //    `Sort(-event_time_ms, -_id)` + `Head(20)` into the native spool prefix (P2-2),
        //    preserving `rc.2` newest-N ordering while keeping `<= 4`-open ramping lazy waves!
        let c1 = compile_core_query(
            "class_uid=4001 | resolve_identity src_endpoint.ip | head 20",
            None,
            0,
        )
        .unwrap();
        assert!(c1.duckdb_stages.is_empty());
        assert_eq!(c1.plan.stages.len(), 2);
        assert_newest_first_topn(&c1.plan.stages, 20, "c1");
        assert!(c1.has_explicit_limit);
        assert!(c1
            .post_stages
            .iter()
            .any(|s| matches!(s, PostPipeStage::Command(Command::ResolveIdentity { .. }))));

        // 2. Chained 1:1 row-preserving stages (`table`, `rename`, `fillnull`, `eval`, `fields`)
        //    between `resolve_identity` and `head N` STILL hoist newest-first `Sort` + `Head(N)`.
        let c2 = compile_core_query(
            "class_uid=4001 | resolve_identity src_endpoint.ip | table src_endpoint.ip, identity_name | head 20",
            None,
            0,
        )
        .unwrap();
        assert_eq!(c2.plan.stages.len(), 2);
        assert_newest_first_topn(&c2.plan.stages, 20, "c2");
        assert!(c2.has_explicit_limit);

        let c2b = compile_core_query(
            r#"class_uid=4001 | resolve_identity src_endpoint.ip | rename src_host as h | fillnull value="n/a" h | eval tag="ok" | fields src_endpoint.ip, h, tag | head 15"#,
            None,
            0,
        )
        .unwrap();
        assert_eq!(c2b.plan.stages.len(), 2);
        assert_newest_first_topn(&c2b.plan.stages, 15, "c2b");
        assert!(c2b.has_explicit_limit);

        // 2c. Leading native `table` before `resolve_identity ... | head 20` satisfies leading-top-N
        //     safety so newest-first `Sort` + `Head(20)` prepends ahead of `Table`.
        let c2c = compile_core_query(
            "class_uid=4001 | table src_endpoint.ip | resolve_identity src_endpoint.ip | head 20",
            None,
            0,
        )
        .unwrap();
        assert_newest_first_topn(&c2c.plan.stages, 20, "c2c");
        assert!(matches!(c2c.plan.stages.get(2), Some(PipeStage::Table(_))));

        // 3. `| head 20 | resolve_identity ...` continues to compile cleanly with bare `Head(20)`.
        let c3 = compile_core_query(
            "class_uid=4001 | head 20 | resolve_identity src_endpoint.ip",
            None,
            0,
        )
        .unwrap();
        assert!(matches!(c3.plan.stages.last(), Some(PipeStage::Head(20))));
        assert_eq!(c3.plan.early_limit, Some(20));
        assert!(c3.has_explicit_limit);

        // 4. `| sort -event_time_ms | resolve_identity ... | head 20` hoists `Head(20)` right
        //    after the explicit `Sort` with NO duplicate `Sort` stage!
        let c4 = compile_core_query(
            "class_uid=4001 | sort -event_time_ms | resolve_identity src_endpoint.ip | head 20",
            None,
            0,
        )
        .unwrap();
        let c4_sort_count = c4
            .plan
            .stages
            .iter()
            .filter(|s| matches!(s, PipeStage::Sort(_)))
            .count();
        assert_eq!(
            c4_sort_count, 1,
            "explicit `| sort` must NOT be duplicated on head pushdown: {:?}",
            c4.plan.stages
        );
        assert!(matches!(c4.plan.stages.last(), Some(PipeStage::Head(20))));
        assert!(c4.has_explicit_limit);

        // 4b. Non-time explicit `| sort +src_endpoint.ip | resolve_identity ... | head 20` ALSO
        //     must NOT prepend a duplicate newest-first `Sort`!
        let c4b = compile_core_query(
            "class_uid=4001 | sort +src_endpoint.ip | resolve_identity src_endpoint.ip | head 20",
            None,
            0,
        )
        .unwrap();
        let c4b_sort_count = c4b
            .plan
            .stages
            .iter()
            .filter(|s| matches!(s, PipeStage::Sort(_)))
            .count();
        assert_eq!(
            c4b_sort_count, 1,
            "explicit non-time `| sort` must NOT be duplicated on head pushdown: {:?}",
            c4b.plan.stages
        );
        assert!(matches!(c4b.plan.stages.last(), Some(PipeStage::Head(20))));

        // 5. Filtering, reordering, aggregating, or deduplicating stages BEFORE `| head 20` MUST
        //    NOT hoist `Head(20)` into the spool prefix!
        for no_hoist_q in [
            r#"class_uid=4001 | resolve_identity src_endpoint.ip | where identity_name="foo" | head 20"#,
            "class_uid=4001 | resolve_identity src_endpoint.ip | sort identity_name | head 20",
            "class_uid=4001 | resolve_identity src_endpoint.ip | stats count() by identity_name | head 20",
            "class_uid=4001 | resolve_identity src_endpoint.ip | dedup identity_name | head 20",
        ] {
            let compiled = compile_core_query(no_hoist_q, None, 0).unwrap();
            assert!(
                !compiled
                    .plan
                    .stages
                    .iter()
                    .any(|s| matches!(s, PipeStage::Head(_))),
                "must NOT hoist PipeStage::Head for `{no_hoist_q}`, got stages={:?}",
                compiled.plan.stages
            );
            assert_eq!(
                compiled.plan.early_limit, None,
                "must NOT set early_limit for `{no_hoist_q}`"
            );
        }
    }

    #[test]
    fn hoist_post_head_is_idempotent_and_preserves_newest_first_before_post_stats() {
        // 1. Double-calling `hoist_post_head_limit_into_compiled` on `[Sort, Head(20), Table]`
        //    must produce EXACLTY ONE `PipeStage::Head(20)` (no duplicate trailing Head!).
        let mut compiled = compile_core_query(
            "class_uid=4001 | table src_endpoint.ip | resolve_identity src_endpoint.ip | head 20",
            None,
            0,
        )
        .unwrap();
        hoist_post_head_limit_into_compiled(&mut compiled);
        hoist_post_head_limit_into_compiled(&mut compiled);
        let head_stages: Vec<usize> = compiled
            .plan
            .stages
            .iter()
            .filter_map(|s| match s {
                PipeStage::Head(n) => Some(*n),
                _ => None,
            })
            .collect();
        assert_eq!(
            head_stages,
            vec![20],
            "idempotent double-call must keep exactly ONE PipeStage::Head(20), got {:?}",
            compiled.plan.stages
        );
        assert!(matches!(
            compiled.plan.stages.get(2),
            Some(PipeStage::Table(_))
        ));

        // 2. Post-stage `| stats count` after `| resolve_identity ... | head 20` sets
        //    `compiled.is_aggregation = true`, yet native prefix has NO agg -> MUST still
        //    prepend `Sort(-event_time_ms, -_id)` + `Head(20)` to preserve newest-20 semantics!
        let mut post_stats = compile_core_query(
            "class_uid=4001 | resolve_identity src_endpoint.ip | head 20 | stats count",
            None,
            0,
        )
        .unwrap();
        assert!(
            post_stats.is_aggregation,
            "trailing post-stage `| stats count` marks compiled.is_aggregation = true"
        );
        // Also simulate a second hoist pass (as `compile_with_runtime_post_stages` runs).
        hoist_post_head_limit_into_compiled(&mut post_stats);
        match (post_stats.plan.stages.first(), post_stats.plan.stages.get(1)) {
            (Some(PipeStage::Sort(keys)), Some(PipeStage::Head(20))) => {
                assert_eq!(keys.len(), 2, "expected (-event_time_ms, -_id): {keys:?}");
                assert_eq!(keys[0].field, "event_time_ms");
                assert!(keys[0].descending);
                assert_eq!(keys[1].field, "_id");
                assert!(keys[1].descending);
            }
            other => panic!(
                "expected leading Sort(-event_time_ms, -_id) + Head(20) before post-stage `| stats count`, got {other:?} (all={:?})",
                post_stats.plan.stages
            ),
        }
        let post_stats_heads = post_stats
            .plan
            .stages
            .iter()
            .filter(|s| matches!(s, PipeStage::Head(_)))
            .count();
        assert_eq!(post_stats_heads, 1);
    }

    #[test]
    fn rc3_ws2_adapter_scanners_in_list_dotall_like_hostname_and_aliases() {
        let now_ms = 1_770_000_000_000i64;

        // 1. Pre-parse scanners handle trailing-backslash Windows paths and `/admin | prevalence`.
        let (cleaned_q, earliest, _) = extract_outer_time_modifiers(
            r#"file.path="C:\Windows\System32\" earliest=-7d"#,
            now_ms,
        )
        .unwrap();
        assert_eq!(cleaned_q.trim(), r#"file.path="C:\Windows\System32\""#);
        assert!(earliest.is_some(), "earliest=-7d must be extracted after trailing backslash");

        let pipes_win = split_top_level_pipes(r#"file.path="C:\Windows\System32\" | stats count"#);
        assert_eq!(pipes_win.len(), 2, "trailing backslash must not swallow pipe: {pipes_win:?}");

        let pipes_path = split_top_level_pipes("http_request.url.path=/admin | prevalence enrich=true");
        assert_eq!(pipes_path.len(), 2, "unquoted /admin must not swallow pipe: {pipes_path:?}");
        let pipes_path_url =
            split_top_level_pipes(r#"http_request.url.path=/admin | where url="https://example.com""#);
        assert_eq!(
            pipes_path_url.len(),
            2,
            "unquoted /admin followed by https:// must not swallow pipe: {pipes_path_url:?}"
        );
        // Valid regexes containing ` | ` or trailing `:` must NOT be split!
        assert_eq!(
            split_top_level_pipes("message=/error | warning/"),
            vec!["message=/error | warning/"]
        );
        assert_eq!(
            split_top_level_pipes("message=/user:|pass:/"),
            vec!["message=/user:|pass:/"]
        );
        assert_eq!(
            split_top_level_pipes("message=/error:/ | stats count"),
            vec!["message=/error:/ ", " stats count"]
        );

        // 1b. Public/private IPv4-mapped IPv6 (`::ffff:8.8.8.8` vs `::ffff:10.0.0.1`) & anchored `::1`.
        let compiled_pub = compile_core_query("* | where is_public_ip(unmapped.ip)", None, now_ms).unwrap();
        let cf_pub = nano_spool::query::npl::CiCompiledFilter::compile(&compiled_pub.plan.scan_filter).unwrap();
        assert!(cf_pub.eval_json(&serde_json::json!({"unmapped.ip": "::ffff:8.8.8.8"})));
        assert!(!cf_pub.eval_json(&serde_json::json!({"unmapped.ip": "::ffff:10.0.0.1"})));
        assert!(!cf_pub.eval_json(&serde_json::json!({"unmapped.ip": "::1"})));
        assert!(!cf_pub.eval_json(&serde_json::json!({"unmapped.ip": "::"})));
        assert!(!cf_pub.eval_json(&serde_json::json!({"unmapped.ip": "2001:db8::1"})));

        let compiled_priv = compile_core_query("* | where is_private_ip(unmapped.ip)", None, now_ms).unwrap();
        let cf_priv = nano_spool::query::npl::CiCompiledFilter::compile(&compiled_priv.plan.scan_filter).unwrap();
        assert!(cf_priv.eval_json(&serde_json::json!({"unmapped.ip": "::ffff:10.0.0.1"})));
        assert!(!cf_priv.eval_json(&serde_json::json!({"unmapped.ip": "::ffff:8.8.8.8"})));
        assert!(cf_priv.eval_json(&serde_json::json!({"unmapped.ip": "::1"})));

        // 1c. `match()` is case-sensitive by default (honoring `(?i)` opt-in), matching ClickHouse & docs.
        let compiled_match_cs =
            compile_core_query(r#"* | where match(process.name, "WINWORD\\.EXE")"#, None, now_ms).unwrap();
        let cf_match_cs =
            nano_spool::query::npl::CiCompiledFilter::compile(&compiled_match_cs.plan.scan_filter).unwrap();
        assert!(!cf_match_cs.eval_json(&serde_json::json!({"process.name": "winword.exe"})));
        assert!(cf_match_cs.eval_json(&serde_json::json!({"process.name": "WINWORD.EXE"})));
        let compiled_match_ci =
            compile_core_query(r#"* | where match(process.name, "(?i)WINWORD\\.EXE")"#, None, now_ms).unwrap();
        let cf_match_ci =
            nano_spool::query::npl::CiCompiledFilter::compile(&compiled_match_ci.plan.scan_filter).unwrap();
        assert!(cf_match_ci.eval_json(&serde_json::json!({"process.name": "winword.exe"})));

        // 2. P0-4: `SearchExpr::InList` never expands `"*"` or `*`/`?` wildcards.
        let compiled_in = compile_core_query(r#"process.cmd_line IN ("*", "a*b")"#, None, now_ms).unwrap();
        let cf_in = nano_spool::query::npl::CiCompiledFilter::compile(&compiled_in.plan.scan_filter).unwrap();
        assert!(cf_in.eval_json(&serde_json::json!({"process.cmd_line": "*"})));
        assert!(cf_in.eval_json(&serde_json::json!({"process.cmd_line": "a*b"})));
        assert!(!cf_in.eval_json(&serde_json::json!({"process.cmd_line": "powershell.exe"})));
        assert!(!cf_in.eval_json(&serde_json::json!({"process.cmd_line": "axxb"})));

        // 3. P0-3 & P0-6: Multiline `(?s)` dotall globs & LIKE backslash parity.
        let compiled_glob = compile_core_query(r#"message="foo*bar""#, None, now_ms).unwrap();
        let cf_glob = nano_spool::query::npl::CiCompiledFilter::compile(&compiled_glob.plan.scan_filter).unwrap();
        assert!(cf_glob.eval_json(&serde_json::json!({"message": "foo\nline2\nbar"})));

        let compiled_like = compile_core_query(r#"file.path LIKE "C:\Windows\svc\_%""#, None, now_ms).unwrap();
        let cf_like = nano_spool::query::npl::CiCompiledFilter::compile(&compiled_like.plan.scan_filter).unwrap();
        assert!(cf_like.eval_json(&serde_json::json!({"file.path": r"C:\Windows\svc_prod"})));
        assert!(!cf_like.eval_json(&serde_json::json!({"file.path": r"C:\Windows\svcxprod"})));

        // 4. Short-hostname equality expansion in `adapter.rs`.
        let compiled_host = compile_core_query(r#"device.hostname="ws-fin-011""#, None, now_ms).unwrap();
        let cf_host = nano_spool::query::npl::CiCompiledFilter::compile(&compiled_host.plan.scan_filter).unwrap();
        assert!(cf_host.eval_json(&serde_json::json!({"device.hostname": "ws-fin-011"})));
        assert!(cf_host.eval_json(&serde_json::json!({"device.hostname": "ws-fin-011.corp.local"})));
        assert!(!cf_host.eval_json(&serde_json::json!({"device.hostname": "ws-fin-0112.corp.local"})));

        // 5. Class-split `parent_process_name`, `process_name`, `src_host`, `url`, `id`, `action` aliases.
        let compiled_pp = compile_core_query(r#"parent_process_name="winword.exe""#, None, now_ms).unwrap();
        let cf_pp = nano_spool::query::npl::CiCompiledFilter::compile(&compiled_pp.plan.scan_filter).unwrap();
        assert!(cf_pp.eval_json(&serde_json::json!({"process.parent_process.name": "WINWORD.EXE"})));
        assert!(cf_pp.eval_json(&serde_json::json!({"actor.process.name": "winword.exe"})));
        assert!(cf_pp.eval_json(&serde_json::json!({"actor.process.parent_process.name": "winword.exe"})));

        let compiled_act = compile_core_query(r#"action="Denied""#, None, now_ms).unwrap();
        let cf_act = nano_spool::query::npl::CiCompiledFilter::compile(&compiled_act.plan.scan_filter).unwrap();
        assert!(cf_act.eval_json(&serde_json::json!({"action": "Denied", "activity_name": "Traffic"})));
        assert!(cf_act.eval_json(&serde_json::json!({"activity_name": "Denied"})));

        // 6. Empirical RC-10: `stats count by count` disambiguates agg to `count()`.
        let compiled_cnt = compile_core_query("* | stats count by count", None, now_ms).unwrap();
        match &compiled_cnt.plan.stages[0] {
            PipeStage::Stats { aggs, by } => {
                assert_eq!(by, &vec!["count".to_string()]);
                assert_eq!(aggs[0].alias, "count()");
            }
            other => panic!("expected Stats, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn deviations_dataset_isolation_and_clickhouse_capability_guard() {
        use crate::nano_ocsf::backend::{NanoOcsfBackend, SearchServiceDeviationsExt};
        use chrono::TimeZone;
        use nano_spool::storage::live_store::{ManifestCoordinator, ManifestSegmentEntry};
        use nano_spool::storage::{
            BehaviorRelation, DeviationRecord, SegmentWriter, WriterConfig, DEVIATION_CLASS_UID,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::{SearchRequest, SearchService, TimeRangeInput};
        use serde_json::json;

        let now_ms = 1_735_500_000_000i64;

        // 1. Filter compilation: default `logs` preserves `FilterExpr::True` for Tier-A
        //    header-only fast paths (with segment-level 2099 pruning verified in step 2), while
        //    `dataset="deviations"` (both explicit and inline `dataset=deviations`) matches ONLY 2099!
        let logs_q = compile_core_query_with_dataset("*", None, None, now_ms).unwrap();
        assert_eq!(logs_q.plan.scan_filter, FilterExpr::True);

        let explicit_dev_q =
            compile_core_query_with_dataset("*", Some("deviations"), None, now_ms).unwrap();
        assert_eq!(explicit_dev_q.class_uid_hint, Some(DEVIATION_CLASS_UID));
        let dev_cf =
            nano_spool::query::npl::CiCompiledFilter::compile(&explicit_dev_q.plan.scan_filter).unwrap();
        assert!(dev_cf.eval_json(&json!({"class_uid": DEVIATION_CLASS_UID})));
        assert!(!dev_cf.eval_json(&json!({"class_uid": 6003})));

        let inline_dev_q = compile_core_query_with_dataset(
            "dataset=deviations deviation.subject=\"alice\"",
            None,
            None,
            now_ms,
        )
        .unwrap();
        assert_eq!(inline_dev_q.dataset.as_deref(), Some("deviations"));
        assert_eq!(inline_dev_q.class_uid_hint, Some(DEVIATION_CLASS_UID));
        assert!(is_deviations_dataset_request("dataset=deviations *", None));
        assert!(is_deviations_dataset_request("*", Some("deviations")));
        assert!(!is_deviations_dataset_request("*", Some("logs")));
        assert!(!is_deviations_dataset_request("class_uid=6003", None));

        // 2. End-to-end native `.seg` query via NanoOcsfBackend:
        //    - `dataset="logs"` returns raw log ONLY (0 deviations!)
        //    - `dataset="deviations"` returns ONLY `DEVIATION_CLASS_UID` rows!
        //    - Restricted viewer with `denied_sources = ["secret_src"]` sees 0 secret deviations!
        let dir = std::env::temp_dir().join(format!(
            "nano_ocsf_deviations_iso_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();
        let log_rec = OcsfRecord {
            id: mint_uuidv8(now_ms - 5_000, 6003, 1, 1),
            event_time_ms: now_ms - 5_000,
            ingest_time_ms: now_ms - 4_000,
            class_uid: 6003,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "public_src".to_string(),
            payload: json!({
                "class_uid": 6003,
                "time": now_ms - 5_000,
                "actor": {"user": {"name": "alice"}},
                "api": {"operation": "ListBuckets"}
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let pub_dev = DeviationRecord {
            tenant_id: "default".to_string(),
            event_time_ms: now_ms - 3_000,
            ingest_time_ms: now_ms - 2_000,
            relation: BehaviorRelation::CloudPrivilegedOp,
            subject: "alice".to_string(),
            object: "iam:attachrolepolicy".to_string(),
            observed: 1.0,
            expected: 0.01,
            peer_expected: 0.01,
            surprise_bits: 6.64,
            active_days: 5,
            coverage: "warming".to_string(),
            baseline_version: 1,
            shadow: false,
            origin_source_type: "public_src".to_string(),
            parser_quarantined: false,
            fast_lane_ewma: 0.1,
            lexical_perplexity_bits: 0.0,
            privileged_budget_30d: 1,
            exemplar_event_uids: vec!["uid-pub-1".to_string()],
            src_ip: None,
            device_hostname: None,
            source_segment_id: None,
            custom_relation_name: None,
            custom_family: None,
            custom_privileged: None,
            definition_id: None,
            definition_version: None,
            subject_display: None,
        }
        .to_ocsf_record(1, 2);
        let secret_dev = DeviationRecord {
            tenant_id: "default".to_string(),
            event_time_ms: now_ms - 2_000,
            ingest_time_ms: now_ms - 1_000,
            relation: BehaviorRelation::CloudPrivilegedOp,
            subject: "alice".to_string(),
            object: "iam:createaccesskey".to_string(),
            observed: 1.0,
            expected: 0.01,
            peer_expected: 0.01,
            surprise_bits: 7.5,
            active_days: 5,
            coverage: "warming".to_string(),
            baseline_version: 1,
            shadow: false,
            origin_source_type: "secret_src".to_string(),
            parser_quarantined: false,
            fast_lane_ewma: 0.1,
            lexical_perplexity_bits: 0.0,
            privileged_budget_30d: 1,
            exemplar_event_uids: vec!["uid-secret-1".to_string()],
            src_ip: None,
            device_hostname: None,
            source_segment_id: None,
            custom_relation_name: None,
            custom_family: None,
            custom_privileged: None,
            definition_id: None,
            definition_version: None,
            subject_display: None,
        }
        .to_ocsf_record(1, 3);

        let log_meta = SegmentWriter::write_to_file(
            &dir.join("seg_logs.seg"),
            vec![log_rec],
            WriterConfig {
                segment_id: "seg-logs-1".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&log_meta, "seg_logs.seg".into(), "l0"),
                None,
            )
            .unwrap();
        let dev_meta = SegmentWriter::write_to_file(
            &dir.join("seg_devs.seg"),
            vec![pub_dev, secret_dev],
            WriterConfig {
                segment_id: "seg-devs-1".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&dev_meta, "seg_devs.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = std::sync::Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        assert!(
            backend.supports_deviations_dataset(),
            "NanoOcsfBackend must report supports_deviations_dataset() == true"
        );

        let tr = TimeRangeInput::new(
            chrono::Utc.timestamp_millis_opt(now_ms - 60_000).unwrap(),
            chrono::Utc.timestamp_millis_opt(now_ms + 60_000).unwrap(),
        );
        let mk_req = |query: &str, ds: Option<&str>| SearchRequest {
            query: query.to_string(),
            time_range: tr.clone(),
            limit: Some(100),
            offset: None,
            table_view: false,
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            request_id: None,
            async_mode: false,
            dataset: ds.map(str::to_string),
            priority: None,
            deep_scan: None,
        };

        let unrestricted = ScopeSet::unrestricted();
        let logs_resp = backend
            .execute_search(&mk_req("*", Some("logs")), &unrestricted)
            .await
            .unwrap();
        assert_eq!(logs_resp.results.len(), 1, "logs must exclude 2099 deviations");
        assert_eq!(logs_resp.results[0]["class_uid"], json!(6003));

        let default_logs_resp = backend
            .execute_search(&mk_req("*", None), &unrestricted)
            .await
            .unwrap();
        assert_eq!(default_logs_resp.results.len(), 1, "omitted dataset must exclude 2099 deviations");

        let all_devs_resp = backend
            .execute_search(&mk_req("*", Some("deviations")), &unrestricted)
            .await
            .unwrap();
        assert_eq!(all_devs_resp.results.len(), 2, "deviations dataset must return ONLY 2099 rows");
        assert!(all_devs_resp
            .results
            .iter()
            .all(|r| r["class_uid"] == json!(DEVIATION_CLASS_UID)));

        let inline_devs_resp = backend
            .execute_search(&mk_req("dataset=deviations *", None), &unrestricted)
            .await
            .unwrap();
        assert_eq!(inline_devs_resp.results.len(), 2);

        // Restricted viewer denying `secret_src` sees ONLY `public_src` deviation!
        let restricted = ScopeSet::from_denied(["secret_src".to_string()].into_iter().collect());
        let scoped_devs_resp = backend
            .execute_search(&mk_req("*", Some("deviations")), &restricted)
            .await
            .unwrap();
        assert_eq!(
            scoped_devs_resp.results.len(),
            1,
            "denied_sources=[secret_src] must hide secret_src single-source deviation"
        );
        let origin = scoped_devs_resp.results[0]
            .get("deviation.origin_source_type")
            .or_else(|| {
                scoped_devs_resp.results[0]
                    .get("deviation")
                    .and_then(|d| d.get("origin_source_type"))
            })
            .or_else(|| scoped_devs_resp.results[0].get("source_type"))
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        assert_eq!(
            origin,
            json!("public_src"),
            "unexpected surviving deviation row: {:?}",
            scoped_devs_resp.results[0]
        );

        // 3. ClickHouse vs nano/spool capability guard on `SearchService`!
        let dual = nanosiem_core::db::DualPool::new_lazy_standalone("postgres://127.0.0.1:1/test")
            .unwrap();

        let clickhouse_svc = SearchService::with_dual_pool(&dual);
        assert!(
            !clickhouse_svc.supports_deviations_dataset(),
            "ClickHouse SearchService must report supports_deviations_dataset() == false"
        );

        let spool_exec = std::sync::Arc::new(
            crate::nano_ocsf::backend::NanoOcsfCoreSearchExecutor::new(std::sync::Arc::clone(
                &backend,
            )),
        );
        assert!(spool_exec.supports_deviations_dataset());
        let spool_svc = SearchService::with_dual_pool(&dual).with_external_executor(spool_exec);
        assert!(
            spool_svc.supports_deviations_dataset(),
            "nano/spool SearchService must report supports_deviations_dataset() == true"
        );

        // 4. P0-9 + P1-3 hardening checks:
        //    a) Singular `dataset="deviation"` & inline `dataset=deviation` behave identically to `"deviations"`.
        assert!(is_deviations_dataset_request("dataset=deviation *", None));
        assert!(is_deviations_dataset_request("dataset=DEVIATION | head 5", None));
        assert!(is_deviations_dataset_request("*", Some("deviation")));
        let singular_devs_resp = backend
            .execute_search(&mk_req("*", Some("deviation")), &unrestricted)
            .await
            .unwrap();
        assert_eq!(singular_devs_resp.results.len(), 2);
        let inline_singular_resp = backend
            .execute_search(&mk_req("dataset=deviation *", None), &unrestricted)
            .await
            .unwrap();
        assert_eq!(inline_singular_resp.results.len(), 2);

        //    b) `dataset="logs"` MUST NEVER return `class_uid = 2099` even when explicitly requested!
        let logs_explicit_2099 = backend
            .execute_search(&mk_req("class_uid=2099", Some("logs")), &unrestricted)
            .await
            .unwrap();
        assert_eq!(
            logs_explicit_2099.results.len(),
            0,
            "P0-9: dataset=logs with explicit class_uid=2099 MUST return 0 rows!"
        );
        let logs_default_2099 = backend
            .execute_search(&mk_req("class_uid=2099", None), &unrestricted)
            .await
            .unwrap();
        assert_eq!(
            logs_default_2099.results.len(),
            0,
            "P0-9: default dataset with explicit class_uid=2099 MUST return 0 rows!"
        );
        let logs_in_6003_2099 = backend
            .execute_search(
                &mk_req("class_uid IN (6003, 2099)", Some("logs")),
                &unrestricted,
            )
            .await
            .unwrap();
        assert_eq!(
            logs_in_6003_2099.results.len(),
            1,
            "P0-9: dataset=logs with class_uid IN (6003, 2099) MUST exclude 2099 and return only 6003!"
        );
        assert_eq!(logs_in_6003_2099.results[0]["class_uid"], json!(6003));

        //    c) Overview & field-discovery surfaces MUST exclude `class_uid = 2099`!
        let now_dt = chrono::Utc.timestamp_millis_opt(now_ms).unwrap();
        let overview = backend.telemetry_overview(&unrestricted, now_dt);
        assert_eq!(
            overview.total_events, 1,
            "P0-9: telemetry_overview must exclude class_uid=2099 deviations"
        );
        let sys_counts = backend.system_overview_counts(24, now_dt, &unrestricted);
        assert_eq!(
            sys_counts.total_events, 1,
            "P0-9: system_overview_counts must exclude class_uid=2099 deviations"
        );
        let live_fields = backend.discover_live_fields(&unrestricted);
        assert!(
            !live_fields
                .iter()
                .any(|f| f.name.starts_with("deviation.")),
            "P0-9: discover_live_fields must exclude class_uid=2099 deviation fields"
        );

        //    d) `gear2_duckdb::prune_cold_segments` excludes `2099` when `class_uid_hint` is `None`!
        let cold_refs = vec![
            nano_spool::storage::live_store::ColdSegmentRef {
                segment_id: "cold-log".to_string(),
                object_key: "cold/log.parquet".to_string(),
                object_uri: "file:///cold/log.parquet".to_string(),
                provider: Default::default(),
                class_uid: 6003,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 10_000,
                max_event_time_ms: now_ms,
                row_count: 10,
                raw_wire_bytes: 2048,
                bytes: 1024,
                source_type_ids: vec![1],
                source_type_names: std::collections::BTreeMap::new(),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "0".repeat(64),
                trailer_sha256: None,
                tiered_at_ms: now_ms,
            },
            nano_spool::storage::live_store::ColdSegmentRef {
                segment_id: "cold-dev".to_string(),
                object_key: "cold/dev.parquet".to_string(),
                object_uri: "file:///cold/dev.parquet".to_string(),
                provider: Default::default(),
                class_uid: DEVIATION_CLASS_UID,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: now_ms - 10_000,
                max_event_time_ms: now_ms,
                row_count: 2,
                raw_wire_bytes: 1024,
                bytes: 512,
                source_type_ids: vec![1],
                source_type_names: std::collections::BTreeMap::new(),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: "1".repeat(64),
                trailer_sha256: None,
                tiered_at_ms: now_ms,
            },
        ];
        let (pruned_logs, _) = nano_spool::query::prune_cold_segments(
            &cold_refs,
            None,
            (Some(now_ms - 60_000), Some(now_ms + 60_000)),
            &nano_spool::types::RbacScope::unrestricted(),
        );
        assert_eq!(pruned_logs.len(), 1);
        assert_eq!(pruned_logs[0].class_uid, 6003);
        let (pruned_devs, _) = nano_spool::query::prune_cold_segments(
            &cold_refs,
            Some(DEVIATION_CLASS_UID),
            (Some(now_ms - 60_000), Some(now_ms + 60_000)),
            &nano_spool::types::RbacScope::unrestricted(),
        );
        assert_eq!(pruned_devs.len(), 1);
        assert_eq!(pruned_devs[0].class_uid, DEVIATION_CLASS_UID);

        //    e) Field endpoints (`field_inventory`, `field_stats_for_query`, `field_values`) work for
        //       `dataset="deviations"` AND `"deviation"` on `nano/spool` with RBAC enforcement!
        let finv = backend
            .field_inventory_for_tenant(
                &crate::handlers::search::FieldInventoryRequest {
                    query: "*".to_string(),
                    start: tr.start,
                    end: tr.end,
                    bucket: Some(nanosiem_core::search::service::DynamicFieldBucket::Extended),
                    request_id: None,
                    dataset: Some("deviations".to_string()),
                },
                &unrestricted,
                None,
            )
            .await
            .unwrap();
        assert!(
            finv.names.iter().any(|n| n == "deviation.subject" || n == "deviation.relation"),
            "P1-3: field_inventory for dataset=deviations must return deviation fields, got {:?}",
            finv.names
        );

        let fstats = backend
            .field_stats_for_query_for_tenant(
                &crate::handlers::search::FieldStatsRequest {
                    query: "*".to_string(),
                    start: tr.start,
                    end: tr.end,
                    columns: None,
                    request_id: None,
                    dataset: Some("deviation".to_string()),
                },
                &restricted,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            fstats.total_events, 1,
            "P1-3: field_stats_for_query for dataset=deviation must return RBAC-scoped deviation stats"
        );

        let fvals = backend
            .field_values_for_tenant(
                &crate::handlers::search::FieldValuesRequest {
                    field: "deviation.object".to_string(),
                    query: "*".to_string(),
                    start: tr.start,
                    end: tr.end,
                    limit: 10,
                    dataset: Some("deviations".to_string()),
                },
                &restricted,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            fvals.values.len(),
            1,
            "P1-3: field_values for dataset=deviations must return RBAC-scoped values: {:?}",
            fvals.values
        );
        assert_eq!(fvals.values[0].value, "iam:attachrolepolicy");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
