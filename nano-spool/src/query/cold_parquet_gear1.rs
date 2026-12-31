// SPDX-License-Identifier: AGPL-3.0-or-later

//! Native Pure-Rust Gear-1 Cold-Tier Apache Parquet Reader & Hot+Cold Federation (`T3.3`).
//!
//! Eliminates DuckDB C++ buffer-pool allocation and NVMe scratch reservation on 30d–365d cold
//! hunts by streaming Apache Parquet `RecordBatch`es (`batch_size = 8_192`) directly through
//! Pure-Rust row-group statistics pruning, column projection pushdown, fail-closed RBAC
//! enforcement, bounded `64 MiB` `Gear1ByteBudget` aggregation/Top-K execution, and seamless
//! hot `.seg` + cold `.parquet` federation.
//!
//! Safety & fallback guarantees:
//! - **0% false negatives on row-group pruning:** conservatively keeps any row group missing
//!   min/max statistics, containing nulls on nullable predicates, or using non-prunable ops.
//! - **Fail-closed RBAC & tenant isolation:** enforces `tenant_id`, `allowed_source_type_ids`,
//!   `denied_source_type_ids`, `class_uid` / `ClassUidSet`, and `(start_ms, end_ms)` on EVERY
//!   row even if metadata pruning was conservative.
//! - **Bounded memory (`<= 64 MiB` `Gear1ByteBudget` & `<= 65_536` groups):** escalates cleanly
//!   via [`ColdGear1Outcome::FallbackToDuckDb`] on unsupported stages, complex nested Arrow
//!   columns, cardinality overflow, byte-budget exhaustion, or DDSketch overflow.
//! - **100% cold outage fail-closed:** fails with [`ColdStorageUnavailableError`] when every
//!   attempted cold Parquet object fails to fetch/open; reports partial failures in
//!   [`ColdParquetTelemetry`] so callers emit `PARTIAL_RESULTS_DEGRADED`.

use std::borrow::Cow;
use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs::File;
use std::hash::Hash;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, Utc};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ProjectionMask;
use parquet::basic::{ConvertedType, LogicalType, TimeUnit as ParquetTimeUnit};
use parquet::file::metadata::{ParquetMetaData, RowGroupMetaData};
use parquet::file::statistics::Statistics;
use parquet::schema::types::SchemaDescriptor;
use serde_json::{json, Value};

use crate::arrow::array::{
    Array, BooleanArray, Date32Array, Date64Array, DictionaryArray, Float32Array, Float64Array,
    Int16Array, Int32Array, Int64Array, Int8Array, LargeStringArray, StringArray, StringViewArray,
    TimestampMicrosecondArray, TimestampMillisecondArray, TimestampNanosecondArray,
    TimestampSecondArray, UInt16Array, UInt32Array, UInt64Array, UInt8Array,
};
use crate::arrow::datatypes::{
    DataType, Int16Type, Int32Type, Int64Type, Int8Type, Schema, TimeUnit as ArrowTimeUnit,
    UInt16Type, UInt32Type, UInt64Type, UInt8Type,
};
use crate::arrow::record_batch::RecordBatch;

use crate::query::compat::{
    extract_array_elems_owned, extract_json_leaf_strings, extract_json_values_owned,
    find_json_string_parent_col, json_get_path, json_value_to_canonical_string,
    try_parse_json_container_str, try_parse_json_primitive_array_str, CompatAdapter,
    ResolvedField, ValueTransform,
};
use crate::query::filter_eval::{
    parse_finite_f64, split_array_bracket_path, CompiledOp, NumericLit,
};
use crate::query::gear1::{
    configured_post_agg_budget_bytes, configured_values_list_finalize_max_bytes,
    filter_live_segments_for_plan, infer_hot_col_specs_for_federated,
    infer_hot_col_specs_for_live_segments, spawn_hot_arrow_stream_over_live_segments_with_cancel,
    spawn_hot_arrow_stream_with_cancel, SyntheticCells,
    typed_cell_heap_bytes, ColumnarQueryResult,
    ColumnarResultTable, FusedHistogram, HistogramSpec, HotColSpec, LiveColumnarExecutionOutcome,
    LiveSegmentOpenFailures, QueryCancelContext, QueryEngine, QueryTelemetry, ScanStats,
    TypedCell, DEFAULT_LIVE_SEGMENT_BATCH_SIZE,
};
use crate::query::gear1_dc::{
    CompactU32DistinctSet, Gear1ByteBudget, HllSketch, ShardedStringInterner, EMPTY_STR_INTERN_ID,
    GEAR1_DC_INTERNER_MAX_BYTES,
};
use crate::query::gear1_ext_aggs::{
    BoundedDdSketch, BoundedStringSeq, RangeState, ReversibleShardedInterner, WelfordVariance,
};
pub use crate::query::gear2_duckdb::ColdFetchGateTimeout;
use crate::query::gear2_duckdb::{
    ensure_cold_parquet_cached_pinned_gated, prune_cold_segments_for_plan,
    reject_native_seg_in_parquet_path, ColdQueryStats,
    COLD_PARQUET_ARRAY_PATHS_META_KEY, COLD_PARQUET_PROMOTED_COMPLETE_META_KEY,
    DEFAULT_RESULT_LIMIT, EXECUTED_GEAR_GEAR2_DUCKDB,
};
use crate::query::npl::{
    bounded_rex_sed_replace, compile_cached_rex_regex, configured_gear1_max_groups,
    is_gear1_fast_path_eligible, is_pre_agg_prefix_stage, is_single_key_time_sort, AggFunc,
    AggSpec, BinSpec, CiCompiledFilter, CiFilterNode, CiOp, ClassUidSet, EvalAggKind, EvalExpr,
    EvalStringBudget, ExecutionGear, OptimizedNplPlan, PipeStage, SortKey, TypedCellRef,
    GEAR1_MAX_TIME_TOPK_HEAD, GEAR1_MAX_TOPK_HEAD, GEAR1_REX_MAX_MATCHES,
};
use crate::storage::{
    ColdCachePinnedFull, ColdSegmentRef, LiveSegment, NvmeLruCache, ObjectStore,
    PinnedSegmentFile, SegmentReader,
};
use crate::types::{CmpOp, FilterExpr, OcsfVersion, RbacScope};

/// Executed gear telemetry label when a hot+cold query finishes natively inside Pure-Rust Gear-1
/// with streaming Apache Parquet cold-tier reading (zero DuckDB buffer-pool allocation).
pub const EXECUTED_GEAR_GEAR1_COLD_PARQUET: &str = "gear1-rust+cold-parquet";

/// Default streaming Arrow batch size for cold Parquet reading (`8,192` rows).
pub const DEFAULT_COLD_PARQUET_BATCH_SIZE: usize = 8_192;

/// Default strict heap-byte ceiling (`64 MiB`) enforced by [`Gear1ByteBudget`].
pub const DEFAULT_COLD_GEAR1_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Fixed per-entry heap accounting cost (bytes) for integer/fixed-width group entries (e.g.
/// `i64` histogram buckets, `Top`/`Rare` count entries, `Dedup` key-to-slot entries) so byte
/// budgets guard against high-cardinality group OOMs when `max_groups` scales up to 2M (P2-6).
const COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES: usize = 48;

/// Default maximum cold Parquet files pinned simultaneously per bounded fetch wave.
pub const DEFAULT_COLD_FETCH_WAVE_SIZE: usize = 4;

/// Typed fail-closed error returned when cold Parquet objects fail to fetch or read (100% cold
/// outage in degraded-capable UI searches, or ANY cold failure when
/// `ColdGear1Config::fail_closed_on_partial_outage` is enabled), mapping directly to 503 Unavailable.
#[derive(Debug, thiserror::Error)]
#[error("Cold segment storage unavailable: {failed_count} matching cold Parquet segment(s) failed to fetch/read{sample}: {last_error}")]
pub struct ColdStorageUnavailableError {
    pub failed_count: usize,
    pub sample: String,
    pub last_error: String,
}

/// Configuration for [`execute_federated_cold_parquet_gear1`] and direct Parquet execution.
#[derive(Debug, Clone)]
pub struct ColdGear1Config {
    pub batch_size: usize,
    pub max_groups: usize,
    pub max_bytes: usize,
    pub fetch_wave_size: usize,
    pub result_limit: usize,
    /// When `true`, ANY cold segment fetch/open/decode failure fails closed with
    /// [`ColdStorageUnavailableError`] (503) instead of returning partial results. Direct-plan
    /// callers without a `warnings` channel (`risk_audit`, `cutover`, `otel_cutover`, fetch-by-id)
    /// MUST set this to `true` so failed cold segments are never silently omitted.
    pub fail_closed_on_partial_outage: bool,
    /// Optional lock-free per-stripe / per-row-group progress & decompressed-byte telemetry sink
    /// shared with the search UI progress tracker (`NAN-6099`).
    pub query_telemetry: Option<Arc<QueryTelemetry>>,
}

impl Default for ColdGear1Config {
    fn default() -> Self {
        Self {
            batch_size: DEFAULT_COLD_PARQUET_BATCH_SIZE,
            max_groups: configured_gear1_max_groups(),
            max_bytes: DEFAULT_COLD_GEAR1_MAX_BYTES,
            fetch_wave_size: DEFAULT_COLD_FETCH_WAVE_SIZE,
            result_limit: DEFAULT_RESULT_LIMIT,
            // Fail closed by default so any new direct-plan caller without a `warnings` channel
            // can never silently return partial cold results; UI search callers that emit
            // `PARTIAL_RESULTS_DEGRADED` explicitly opt into `false`.
            fail_closed_on_partial_outage: true,
            query_telemetry: None,
        }
    }
}

/// Detailed row-group pruning, cold-skip, and outage telemetry emitted by Native Gear-1 Cold Parquet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ColdParquetTelemetry {
    pub cold_stats: ColdQueryStats,
    pub row_groups_considered: usize,
    pub row_groups_pruned: usize,
    pub row_groups_scanned: usize,
    pub files_skipped_topk_cutoff: usize,
    pub cold_segments_failed: usize,
    pub failed_cold_segment_ids: Vec<String>,
    pub hot_open_failures: LiveSegmentOpenFailures,
}

impl ColdParquetTelemetry {
    pub fn merge_from(&mut self, other: &Self) {
        self.cold_stats.cold_segments_read += other.cold_stats.cold_segments_read;
        self.cold_stats.cold_cache_hits += other.cold_stats.cold_cache_hits;
        self.cold_stats.cold_remote_fetches += other.cold_stats.cold_remote_fetches;
        self.cold_stats.cold_rows_scanned += other.cold_stats.cold_rows_scanned;
        self.cold_stats.cold_rows_matched += other.cold_stats.cold_rows_matched;
        self.cold_stats.truncated |= other.cold_stats.truncated;
        self.row_groups_considered += other.row_groups_considered;
        self.row_groups_pruned += other.row_groups_pruned;
        self.row_groups_scanned += other.row_groups_scanned;
        self.files_skipped_topk_cutoff += other.files_skipped_topk_cutoff;
        self.cold_segments_failed += other.cold_segments_failed;
        for id in &other.failed_cold_segment_ids {
            if self.failed_cold_segment_ids.len() < 5 && !self.failed_cold_segment_ids.contains(id)
            {
                self.failed_cold_segment_ids.push(id.clone());
            }
        }
        self.hot_open_failures.merge(&other.hot_open_failures);
    }

    fn record_failure(&mut self, segment_id: &str) {
        self.cold_segments_failed += 1;
        if self.failed_cold_segment_ids.len() < 5
            && !self.failed_cold_segment_ids.iter().any(|s| s == segment_id)
        {
            self.failed_cold_segment_ids.push(segment_id.to_string());
        }
    }
}

/// Result of attempting Pure-Rust Native Gear-1 execution over hot `.seg` + cold `.parquet`.
#[derive(Debug)]
pub enum ColdGear1Outcome {
    Completed {
        result: ColumnarQueryResult,
        scan_stats: ScanStats,
        telemetry: ColdParquetTelemetry,
    },
    /// Cleanly escalate to existing federated DuckDB path with zero errors.
    FallbackToDuckDb { reason: &'static str },
}

// ============================================================================
// 1. Plan Eligibility Gate
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColdPlanShape {
    /// Pure streaming scan (`Where`/`Rename`/`Eval`/`DropColumns`/`FillNull`/`Bin`/`Rex`/`Head`/`Table`).
    PlainScan { head_k: Option<usize> },
    /// Bounded `Sort + Head(k)` (with optional pre-sort prefix & post-head stages).
    BoundedSortHead {
        core_idx: usize,
        head_idx: usize,
        head_k: usize,
        single_key_time_desc: Option<bool>,
    },
    /// Grouped aggregation (`Stats` / `Timechart` / `Top` / `Rare`) with optional pre-agg prefix
    /// and trailing post-agg relational stages.
    GroupedAgg { core_idx: usize },
}

#[inline]
fn is_wide_payload_logical_col(col: &str) -> bool {
    let base = col.trim_start_matches('_');
    base == "raw_data"
        || base == "evidences"
        || base.starts_with("evidences.")
        || base.starts_with("evidences[")
}

fn classify_cold_plan(plan: &OptimizedNplPlan) -> Option<ColdPlanShape> {
    if plan.has_join || !is_gear1_fast_path_eligible(&plan.stages) {
        return None;
    }
    // Reject stages requiring external tables / prevalence snapshots / joins.
    for s in &plan.stages {
        if matches!(
            s,
            PipeStage::Join { .. } | PipeStage::AsofJoin { .. } | PipeStage::Prevalence { .. }
        ) {
            return None;
        }
    }

    // Check pure streaming scan (no Sort / Stats / Timechart / Top / Rare / Dedup / Eventstats).
    let is_plain_scan = plan.stages.iter().all(|s| {
        matches!(
            s,
            PipeStage::Where(_)
                | PipeStage::Rename(_)
                | PipeStage::Eval { .. }
                | PipeStage::DropColumns(_)
                | PipeStage::FillNull { .. }
                | PipeStage::Bin { .. }
                | PipeStage::Rex { .. }
                | PipeStage::Head(_)
                | PipeStage::Table(_)
        )
    });
    if is_plain_scan {
        let mut saw_head = false;
        let mut min_head: Option<usize> = None;
        for s in &plan.stages {
            match s {
                PipeStage::Head(n) => {
                    saw_head = true;
                    min_head = Some(min_head.map_or(*n, |cur| cur.min(*n)));
                }
                PipeStage::Where(_) if saw_head => return None,
                _ => {}
            }
        }
        return Some(ColdPlanShape::PlainScan { head_k: min_head });
    }

    let core_idx = plan
        .stages
        .iter()
        .position(|s| !is_pre_agg_prefix_stage(s))?;
    match &plan.stages[core_idx] {
        PipeStage::Stats { .. } => Some(ColdPlanShape::GroupedAgg { core_idx }),
        PipeStage::Timechart { span_ms, .. } if *span_ms > 0 => {
            Some(ColdPlanShape::GroupedAgg { core_idx })
        }
        PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. } if !fields.is_empty() => {
            Some(ColdPlanShape::GroupedAgg { core_idx })
        }
        PipeStage::Sort(keys) => {
            let single_key_time_desc = if core_idx == 0 && is_single_key_time_sort(keys) {
                Some(keys[0].descending)
            } else {
                None
            };
            let max_head = if single_key_time_desc.is_some() {
                GEAR1_MAX_TIME_TOPK_HEAD
            } else {
                GEAR1_MAX_TOPK_HEAD
            };
            let mut head_info: Option<(usize, usize)> = None;
            for (rel_idx, s) in plan.stages[core_idx + 1..].iter().enumerate() {
                match s {
                    PipeStage::Head(n) => {
                        if head_info.is_none() {
                            if *n > max_head {
                                return None;
                            }
                            head_info = Some((core_idx + 1 + rel_idx, *n));
                        }
                    }
                    PipeStage::Table(_) | PipeStage::Rename(_) if head_info.is_none() => {}
                    _ if head_info.is_none() => return None,
                    _ => {}
                }
            }
            let (head_idx, head_k) = head_info?;
            // Match `gear1.rs:19754, 19808`: reject wide `select_all_fields && head_k > 1_000`
            // and explicit wide payload columns (`raw_data`, `evidences*`) up front so hot
            // `QueryEngine` never spins up an unleased DuckDB instance.
            if plan.select_all_fields && head_k > 1_000 {
                return None;
            }
            if head_k > 0 {
                let referenced = collect_all_plan_logical_cols(plan);
                if referenced.iter().any(|c| is_wide_payload_logical_col(c)) {
                    return None;
                }
            }
            Some(ColdPlanShape::BoundedSortHead {
                core_idx,
                head_idx,
                head_k,
                single_key_time_desc,
            })
        }
        // Raw Dedup and raw Eventstats cleanly fall back to DuckDB.
        _ => None,
    }
}

/// Conservative eligibility check: returns `true` only when `plan` can execute cleanly inside
/// Pure-Rust streaming Cold Parquet Gear-1 (zero DuckDB spin-up), with automatic runtime
/// fallback to DuckDB if data encounters unsupported nested Parquet columns or hits memory/group caps.
pub fn plan_eligible_for_cold_parquet_gear1(plan: &OptimizedNplPlan) -> bool {
    classify_cold_plan(plan).is_some()
}

// ============================================================================
// 2. Parquet Row-Group Pruning (0-I/O Metadata Pass, 0% False Negatives)
// ============================================================================

#[inline]
fn canonical_system_parquet_col(logical: &str) -> Option<&'static str> {
    match logical {
        "_id" => Some("_id"),
        "event_time_ms" | "_event_time_ms" | "time" => Some("event_time_ms"),
        "ingest_time_ms" | "_ingest_time_ms" => Some("ingest_time_ms"),
        "class_uid" | "_class_uid" => Some("class_uid"),
        "ocsf_version" | "_ocsf_version" => Some("ocsf_version"),
        "tenant_id" => Some("tenant_id"),
        "source_type_id" | "_source_type_id" => Some("source_type_id"),
        "source_type" | "_source_type" => Some("source_type"),
        _ => None,
    }
}

#[inline]
fn cold_single_source_type(cref: Option<&ColdSegmentRef>) -> Option<&str> {
    let c = cref?;
    if c.source_type_ids.len() == 1 && c.source_type_names.len() == 1 {
        let id = c.source_type_ids[0];
        if id == 0 {
            return None;
        }
        let name = c.source_type_names.get(&id)?.as_str();
        (!name.is_empty()).then_some(name)
    } else {
        None
    }
}

/// Build a mapping of flat top-level Parquet column name -> Parquet leaf column index.
/// Nested/repeated columns (`path.len() > 1` or `max_rep_level > 0`) are intentionally excluded
/// so row-group statistics pruning never touches nested leaf indices.
fn build_flat_leaf_col_map(parquet_schema: &SchemaDescriptor) -> HashMap<String, usize> {
    let mut map = HashMap::with_capacity(parquet_schema.num_columns());
    for (leaf_idx, col_desc) in parquet_schema.columns().iter().enumerate() {
        let parts = col_desc.path().parts();
        if parts.len() == 1 && col_desc.max_rep_level() == 0 {
            map.insert(parts[0].clone(), leaf_idx);
        }
    }
    map
}

#[inline]
fn convert_parquet_ts_to_ms(
    raw: i64,
    logical_type: Option<&LogicalType>,
    converted_type: ConvertedType,
) -> Option<i64> {
    match logical_type {
        Some(LogicalType::Timestamp(ts)) => Some(match ts.unit {
            ParquetTimeUnit::MILLIS => raw,
            ParquetTimeUnit::MICROS => raw.div_euclid(1_000),
            ParquetTimeUnit::NANOS => raw.div_euclid(1_000_000),
        }),
        None => match converted_type {
            ConvertedType::TIMESTAMP_MILLIS | ConvertedType::NONE => Some(raw),
            ConvertedType::TIMESTAMP_MICROS => Some(raw.div_euclid(1_000)),
            _ => None,
        },
        _ => None,
    }
}

/// Newest arrival time (`ingest_time_ms`) of any row in a cold Parquet object, read from its
/// footer only. `None` when the footer does not say, so the caller must assume "any time".
pub fn cold_parquet_max_ingest_time_ms(
    store: &dyn ObjectStore,
    cref: &ColdSegmentRef,
) -> Result<Option<i64>> {
    const TAIL_BYTES: u64 = 64 * 1024;
    const TRAILER_BYTES: usize = 8;
    /// A footer larger than this is not worth reading for one number.
    const MAX_FOOTER_BYTES: usize = 16 * 1024 * 1024;
    let size = match cref.bytes {
        0 => store.head(&cref.object_key)?.size,
        known => known,
    };
    let tail_len = size.min(TAIL_BYTES) as usize;
    let mut tail = store.get_range(&cref.object_key, size - tail_len as u64, tail_len)?;
    if tail.len() < TRAILER_BYTES || !tail.ends_with(b"PAR1") {
        bail!("cold object {} has no Parquet footer", cref.segment_id);
    }
    let len_at = tail.len() - TRAILER_BYTES;
    let footer_len = u32::from_le_bytes([
        tail[len_at],
        tail[len_at + 1],
        tail[len_at + 2],
        tail[len_at + 3],
    ]) as usize;
    let needed = footer_len.saturating_add(TRAILER_BYTES);
    if footer_len > MAX_FOOTER_BYTES || needed as u64 > size {
        return Ok(None);
    }
    if needed > tail.len() {
        tail = store.get_range(&cref.object_key, size - needed as u64, needed)?;
        if tail.len() != needed {
            bail!("short read of the Parquet footer of {}", cref.segment_id);
        }
    }
    let from = tail.len() - needed;
    let metadata = parquet::file::metadata::ParquetMetaDataReader::decode_metadata(
        &tail[from..from + footer_len],
    )?;
    let leaves = build_flat_leaf_col_map(metadata.file_metadata().schema_descr());
    let Some(&leaf) = leaves.get("ingest_time_ms") else {
        return Ok(None);
    };
    let mut newest = None;
    for rg in metadata.row_groups() {
        let Some((_, max, true)) = rg_int_min_max(rg, leaf, None, true) else {
            return Ok(None);
        };
        newest = newest.max(i64::try_from(max).ok());
    }
    Ok(newest)
}

fn rg_int_min_max(
    rg: &RowGroupMetaData,
    leaf_idx: usize,
    arrow_dt: Option<&DataType>,
    as_timestamp_ms: bool,
) -> Option<(i128, i128, bool)> {
    let chunk = rg.column(leaf_idx);
    let stats = chunk.statistics()?;
    let all_non_null = stats.null_count_opt() == Some(0);
    let col_descr = chunk.column_descr();
    let logical_ty = col_descr.logical_type_ref();
    let converted_ty = col_descr.converted_type();

    // Never prune Decimal or Time-of-day columns as raw unscaled integers.
    if matches!(
        logical_ty,
        Some(LogicalType::Decimal { .. } | LogicalType::Time { .. })
    ) || matches!(
        converted_ty,
        ConvertedType::DECIMAL | ConvertedType::TIME_MILLIS | ConvertedType::TIME_MICROS
    ) {
        return None;
    }

    let eff_arrow_dt = match arrow_dt {
        Some(DataType::Dictionary(_, v)) => Some(v.as_ref()),
        other => other,
    };

    let is_temporal_arrow = matches!(
        eff_arrow_dt,
        Some(DataType::Timestamp(_, _) | DataType::Date32 | DataType::Date64)
    );
    let is_temporal_pq = matches!(
        logical_ty,
        Some(LogicalType::Timestamp(_) | LogicalType::Date)
    ) || matches!(
        converted_ty,
        ConvertedType::DATE | ConvertedType::TIMESTAMP_MILLIS | ConvertedType::TIMESTAMP_MICROS
    );

    if is_temporal_arrow || is_temporal_pq {
        match (eff_arrow_dt, stats) {
            (Some(DataType::Timestamp(ArrowTimeUnit::Second, _)), Statistics::Int64(s)) => {
                // Arrow stores Timestamp(Second) via `ARROW:schema` metadata with no Parquet
                // Timestamp logical type; bail conservatively if Parquet declares a conflicting
                // temporal type.
                if is_temporal_pq {
                    return None;
                }
                let mn = (*s.min_opt()?).checked_mul(1_000)? as i128;
                let mx = (*s.max_opt()?).checked_mul(1_000)? as i128;
                return (mn <= mx).then_some((mn, mx, all_non_null));
            }
            (Some(DataType::Timestamp(ArrowTimeUnit::Millisecond, _)), Statistics::Int64(s)) => {
                if matches!(logical_ty, Some(LogicalType::Timestamp(ts)) if ts.unit != ParquetTimeUnit::MILLIS)
                    || matches!(logical_ty, Some(LogicalType::Date))
                    || matches!(
                        converted_ty,
                        ConvertedType::TIMESTAMP_MICROS | ConvertedType::DATE
                    )
                {
                    return None;
                }
                let mn = *s.min_opt()? as i128;
                let mx = *s.max_opt()? as i128;
                return (mn <= mx).then_some((mn, mx, all_non_null));
            }
            (Some(DataType::Timestamp(ArrowTimeUnit::Microsecond, _)), Statistics::Int64(s)) => {
                if matches!(logical_ty, Some(LogicalType::Timestamp(ts)) if ts.unit != ParquetTimeUnit::MICROS)
                    || matches!(logical_ty, Some(LogicalType::Date))
                    || matches!(
                        converted_ty,
                        ConvertedType::TIMESTAMP_MILLIS | ConvertedType::DATE
                    )
                {
                    return None;
                }
                let mn = (*s.min_opt()?).div_euclid(1_000) as i128;
                let mx = (*s.max_opt()?).div_euclid(1_000) as i128;
                return (mn <= mx).then_some((mn, mx, all_non_null));
            }
            (Some(DataType::Timestamp(ArrowTimeUnit::Nanosecond, _)), Statistics::Int64(s)) => {
                if matches!(logical_ty, Some(LogicalType::Timestamp(ts)) if ts.unit != ParquetTimeUnit::NANOS)
                    || matches!(logical_ty, Some(LogicalType::Date))
                    || matches!(
                        converted_ty,
                        ConvertedType::TIMESTAMP_MILLIS
                            | ConvertedType::TIMESTAMP_MICROS
                            | ConvertedType::DATE
                    )
                {
                    return None;
                }
                let mn = (*s.min_opt()?).div_euclid(1_000_000) as i128;
                let mx = (*s.max_opt()?).div_euclid(1_000_000) as i128;
                return (mn <= mx).then_some((mn, mx, all_non_null));
            }
            (Some(DataType::Date32), Statistics::Int32(s)) => {
                if matches!(logical_ty, Some(lt) if !matches!(lt, LogicalType::Date)) {
                    return None;
                }
                let mn = (*s.min_opt()? as i64).checked_mul(86_400_000)? as i128;
                let mx = (*s.max_opt()? as i64).checked_mul(86_400_000)? as i128;
                return (mn <= mx).then_some((mn, mx, all_non_null));
            }
            (Some(DataType::Date64), Statistics::Int64(s)) => {
                if matches!(logical_ty, Some(LogicalType::Timestamp(ts)) if ts.unit != ParquetTimeUnit::MILLIS) {
                    return None;
                }
                let mn = *s.min_opt()? as i128;
                let mx = *s.max_opt()? as i128;
                return (mn <= mx).then_some((mn, mx, all_non_null));
            }
            (None, Statistics::Int64(s)) if as_timestamp_ms => {
                let mn =
                    convert_parquet_ts_to_ms(*s.min_opt()?, logical_ty, converted_ty)? as i128;
                let mx =
                    convert_parquet_ts_to_ms(*s.max_opt()?, logical_ty, converted_ty)? as i128;
                return (mn <= mx).then_some((mn, mx, all_non_null));
            }
            (None, Statistics::Int32(s))
                if as_timestamp_ms
                    && (matches!(logical_ty, Some(LogicalType::Date))
                        || converted_ty == ConvertedType::DATE) =>
            {
                let mn = (*s.min_opt()? as i64).checked_mul(86_400_000)? as i128;
                let mx = (*s.max_opt()? as i64).checked_mul(86_400_000)? as i128;
                return (mn <= mx).then_some((mn, mx, all_non_null));
            }
            // Arrow/Parquet temporal type disagreement -> skip pruning conservatively (0% FN).
            _ => return None,
        }
    }

    let pq_is_unsigned = matches!(logical_ty, Some(LogicalType::Integer(int)) if !int.is_signed)
        || matches!(
            converted_ty,
            ConvertedType::UINT_8
                | ConvertedType::UINT_16
                | ConvertedType::UINT_32
                | ConvertedType::UINT_64
        );
    let pq_is_signed = matches!(logical_ty, Some(LogicalType::Integer(int)) if int.is_signed)
        || matches!(
            converted_ty,
            ConvertedType::INT_8
                | ConvertedType::INT_16
                | ConvertedType::INT_32
                | ConvertedType::INT_64
        );
    let arrow_is_unsigned = matches!(
        eff_arrow_dt,
        Some(DataType::UInt8 | DataType::UInt16 | DataType::UInt32 | DataType::UInt64)
    );
    let arrow_is_signed = matches!(
        eff_arrow_dt,
        Some(DataType::Int8 | DataType::Int16 | DataType::Int32 | DataType::Int64)
    );
    if eff_arrow_dt.is_some() && !arrow_is_unsigned && !arrow_is_signed {
        return None;
    }
    if (pq_is_unsigned && arrow_is_signed) || (pq_is_signed && arrow_is_unsigned) {
        return None;
    }
    let is_unsigned = pq_is_unsigned || arrow_is_unsigned;

    match stats {
        Statistics::Int64(s) => {
            let (mn, mx) = if is_unsigned {
                (
                    (*s.min_opt()? as u64) as i128,
                    (*s.max_opt()? as u64) as i128,
                )
            } else {
                (*s.min_opt()? as i128, *s.max_opt()? as i128)
            };
            (mn <= mx).then_some((mn, mx, all_non_null))
        }
        Statistics::Int32(s) => {
            let (mn, mx) = if is_unsigned {
                (
                    (*s.min_opt()? as u32) as i128,
                    (*s.max_opt()? as u32) as i128,
                )
            } else {
                (*s.min_opt()? as i128, *s.max_opt()? as i128)
            };
            (mn <= mx).then_some((mn, mx, all_non_null))
        }
        _ => None,
    }
}

fn rg_f64_min_max(rg: &RowGroupMetaData, leaf_idx: usize) -> Option<(f64, f64, bool)> {
    let chunk = rg.column(leaf_idx);
    let stats = chunk.statistics()?;
    let all_non_null = stats.null_count_opt() == Some(0);
    match stats {
        Statistics::Double(s) => {
            let mn = *s.min_opt()?;
            let mx = *s.max_opt()?;
            if mn.is_finite() && mx.is_finite() && mn <= mx {
                Some((mn, mx, all_non_null))
            } else {
                None
            }
        }
        Statistics::Float(s) => {
            let mn = *s.min_opt()? as f64;
            let mx = *s.max_opt()? as f64;
            if mn.is_finite() && mx.is_finite() && mn <= mx {
                Some((mn, mx, all_non_null))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn rg_bytes_min_max<'a>(
    rg: &'a RowGroupMetaData,
    leaf_idx: usize,
) -> Option<(&'a [u8], &'a [u8], bool)> {
    let chunk = rg.column(leaf_idx);
    let stats = chunk.statistics()?;
    let all_non_null = stats.null_count_opt() == Some(0);
    match stats {
        Statistics::ByteArray(s) => {
            let mn = s.min_bytes_opt()?;
            let mx = s.max_bytes_opt()?;
            if mn <= mx {
                Some((mn, mx, all_non_null))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn rg_bool_min_max(rg: &RowGroupMetaData, leaf_idx: usize) -> Option<(bool, bool, bool)> {
    let chunk = rg.column(leaf_idx);
    let stats = chunk.statistics()?;
    let all_non_null = stats.null_count_opt() == Some(0);
    match stats {
        Statistics::Boolean(s) => {
            let mn = *s.min_opt()?;
            let mx = *s.max_opt()?;
            Some((mn, mx, all_non_null))
        }
        _ => None,
    }
}

#[inline]
fn numeric_lit_to_f64(n: NumericLit) -> Option<f64> {
    match n {
        NumericLit::Int(i) => Some(i as f64),
        NumericLit::Float(f) if f.is_finite() => Some(f),
        _ => None,
    }
}

/// Sound (0% FN) check whether an ASCII case-insensitive equality literal `rhs_lower` can match
/// any UTF-8 byte sequence in `[rg_min, rg_max]`.
///
/// Proof:
/// - For ASCII letters, `'A'..='Z'` (`0x41..=0x5A`) < `'a'..='z'` (`0x61..=0x7A`), and every
///   non-ASCII UTF-8 leading byte is `>= 0x80 > 0x5A`. Thus EVERY string that case-folds to
///   ASCII `rhs_lower` is bytewise `>= rhs_lower.to_ascii_uppercase()`. So `rg_max < upper`
///   guarantees 0 matches even in the presence of Unicode!
/// - The ONLY two ASCII letters with non-ASCII Unicode lowercase foldings (`> 0x7F`) are `'k'`
///   (`\u{212A}`) and `'s'` (`\u{017F}`). When `rhs_lower` contains neither `'k'` nor `'s'`,
///   every case-variant is ALSO bytewise `<= rhs_lower`, so `rg_min > rhs_lower` guarantees 0
///   matches unconditionally!
#[inline]
fn ascii_ci_eq_may_match_bytes_range(rhs_lower: &str, rg_min: &[u8], rg_max: &[u8]) -> bool {
    if rg_min == rg_max {
        if let Ok(exact) = std::str::from_utf8(rg_min) {
            return exact.to_lowercase() == rhs_lower;
        }
    }
    if rhs_lower.is_empty() || !rhs_lower.is_ascii() {
        return true;
    }
    let upper = rhs_lower.to_ascii_uppercase();
    if rg_max < upper.as_bytes() {
        return false;
    }
    let has_unicode_fold_letter = rhs_lower.bytes().any(|b| b == b'k' || b == b's');
    if !has_unicode_fold_letter && rg_min > rhs_lower.as_bytes() {
        return false;
    }
    // Sound first-byte interval check: for any string `s` in `[rg_min, rg_max]`, `s[0]` MUST lie
    // in `[rg_min[0], rg_max[0]]`. When `rhs_lower[0]` is neither `'k'` nor `'s'`, every matching
    // string must start with either `lo0` or `lo0.to_ascii_uppercase()`.
    if let (Some(&lo0), Some(&min0), Some(&max0)) =
        (rhs_lower.as_bytes().first(), rg_min.first(), rg_max.first())
    {
        if lo0 != b'k' && lo0 != b's' {
            let hi0 = lo0.to_ascii_uppercase();
            let lo0_in_range = lo0 >= min0 && lo0 <= max0;
            let hi0_in_range = hi0 >= min0 && hi0 <= max0;
            if !lo0_in_range && !hi0_in_range {
                return false;
            }
        }
    }
    true
}

/// Check whether Parquet row-group column `leaf_idx` is guaranteed non-null (and non-empty for
/// ByteArray strings) on EVERY row in `rg`, meaning fallback OCSF compat aliases and `_ocsf_json`
/// can never override this primary promoted column for any row in `rg`.
fn rg_leaf_always_populated(rg: &RowGroupMetaData, leaf_idx: usize) -> bool {
    let Some(stats) = rg.column(leaf_idx).statistics() else {
        return false;
    };
    if stats.null_count_opt() != Some(0) {
        return false;
    }
    match stats {
        Statistics::Int32(_)
        | Statistics::Int64(_)
        | Statistics::Float(_)
        | Statistics::Double(_)
        | Statistics::Boolean(_) => true,
        Statistics::ByteArray(s) => s.min_bytes_opt().is_some_and(|b| !b.is_empty()),
        _ => false,
    }
}

fn resolve_prunable_parquet_leaf(
    rg: &RowGroupMetaData,
    field: &str,
    cref: Option<&ColdSegmentRef>,
    leaf_map: &HashMap<String, usize>,
) -> Option<usize> {
    if let Some(sys) = canonical_system_parquet_col(field) {
        return leaf_map.get(sys).copied();
    }
    if field == "metadata.uid" {
        // metadata.uid falls back to _id when empty; do not prune conservatively.
        return None;
    }
    let version = cref.map_or(OcsfVersion::V1_10, |c| c.ocsf_version);
    let class_uid = cref.map_or(0, |c| c.class_uid);
    let resolved =
        CompatAdapter::resolve_field(field, version, class_uid, cold_single_source_type(cref));
    // P0-3: Never row-group-prune a column that has a JSON-string parent column in this Parquet
    // file (mixed-shape), OR any ByteArray/string column in the `unmapped` / `ext` / bare-unmapped
    // namespace (which may hold JSON-encoded primitive arrays like `["system:masters"]` whose
    // min/max bytes start with `[` (0x5B) and would falsely refute element matches!).
    // Native numeric/bool Parquet leaves (Int32/Int64/Float/Double/Boolean, e.g. `big_u32`)
    // cannot hold JSON strings and keep full min/max zone-map pruning when always populated.
    if resolved.candidates.iter().any(|c| {
        find_json_string_parent_col(&c.physical_path, |p| leaf_map.contains_key(p)).is_some()
    }) {
        return None;
    }
    let may_hold_json_prim_array = field == "unmapped"
        || field.starts_with("unmapped.")
        || field == "ext"
        || field.starts_with("ext.")
        || CompatAdapter::is_bare_unmapped_fallback_eligible(field)
        || resolved.needs_unmapped_tail
        || resolved.candidates.iter().any(|c| {
            c.may_be_in_unmapped_tail
                || c.physical_path == "unmapped"
                || c.physical_path.starts_with("unmapped.")
                || c.physical_path == "ext"
                || c.physical_path.starts_with("ext.")
        });
    let leaf_is_byte_array = |leaf_idx: usize| -> bool {
        matches!(
            rg.column(leaf_idx).column_descr().physical_type(),
            parquet::basic::Type::BYTE_ARRAY | parquet::basic::Type::FIXED_LEN_BYTE_ARRAY
        )
    };
    if resolved.candidates.len() == 1
        && matches!(resolved.candidates[0].transform, ValueTransform::Identity)
        && resolved.candidates[0].source_type_hint.is_none()
        && !resolved.needs_unmapped_tail
    {
        return leaf_map
            .get(&resolved.candidates[0].physical_path)
            .copied()
            .filter(|&idx| !(may_hold_json_prim_array && leaf_is_byte_array(idx)));
    }
    // Multi-candidate OCSF compat resolution: pruning on candidate 0 is 100% sound (0% FN) when
    // candidate 0 is an unconditional `Identity` physical column AND either:
    // (a) no fallback JSON column and no secondary physical candidate exist in this Parquet file, OR
    // (b) every row in this row group has a non-null (and non-empty for strings) value in
    //     candidate 0, so fallback aliases / `_ocsf_json` are never consulted for any row in `rg`.
    if let Some(cand0) = resolved.candidates.first() {
        if matches!(cand0.transform, ValueTransform::Identity) && cand0.source_type_hint.is_none() {
            if let Some(&cand0_leaf) = leaf_map.get(&cand0.physical_path) {
                if may_hold_json_prim_array && leaf_is_byte_array(cand0_leaf) {
                    return None;
                }
                let has_json = leaf_map.contains_key("_ocsf_json")
                    || leaf_map.contains_key("unmapped_tail")
                    || leaf_map.contains_key("unmapped");
                let has_other_phys = resolved.candidates[1..]
                    .iter()
                    .any(|c| leaf_map.contains_key(&c.physical_path));
                if (!has_json && !has_other_phys) || rg_leaf_always_populated(rg, cand0_leaf) {
                    return Some(cand0_leaf);
                }
            }
        }
    }
    None
}

fn rg_compare_may_match(
    rg: &RowGroupMetaData,
    leaf_idx: usize,
    arrow_dt: Option<&DataType>,
    op: &CiOp,
    as_timestamp_ms: bool,
) -> bool {
    let chunk = rg.column(leaf_idx);
    let Some(stats) = chunk.statistics() else {
        return true;
    };
    const F64_EXACT_INT_LIMIT: i128 = 1i128 << 53;
    match stats {
        Statistics::Int32(_) | Statistics::Int64(_) => {
            let Some((mn, mx, all_non_null)) =
                rg_int_min_max(rg, leaf_idx, arrow_dt, as_timestamp_ms)
            else {
                return true;
            };
            let f64_exact = mn >= -F64_EXACT_INT_LIMIT && mx <= F64_EXACT_INT_LIMIT;
            match op {
                CiOp::EqCi {
                    rhs_num: Some(n), ..
                } => match *n {
                    NumericLit::Int(v) => v >= mn && v <= mx,
                    NumericLit::Float(f) if f.is_finite() && f64_exact => {
                        f >= (mn as f64) && f <= (mx as f64)
                    }
                    _ => true,
                },
                CiOp::NeqCi {
                    rhs_num: Some(n), ..
                } => {
                    if all_non_null && mn == mx {
                        match *n {
                            NumericLit::Int(v) => mn != v,
                            NumericLit::Float(f) if f.is_finite() && f64_exact => {
                                (mn as f64) != f
                            }
                            _ => true,
                        }
                    } else {
                        true
                    }
                }
                CiOp::InSetCi { set, cidrs, .. } if cidrs.is_empty() => {
                    if set.lower.is_empty() {
                        return false;
                    }
                    // If every member parses numerically and all fall outside [mn, mx], prune!
                    if set.nums.len() == set.lower.len() && !set.nums.is_empty() {
                        set.nums.iter().any(|n| match *n {
                            NumericLit::Int(v) => v >= mn && v <= mx,
                            NumericLit::Float(f) if f.is_finite() && f64_exact => {
                                f >= (mn as f64) && f <= (mx as f64)
                            }
                            _ => true,
                        })
                    } else {
                        true
                    }
                }
                CiOp::Inner(CompiledOp::Gt { num: Some(n), .. }) => match *n {
                    NumericLit::Int(v) => mx > v,
                    NumericLit::Float(f) if f.is_finite() && f64_exact => (mx as f64) > f,
                    _ => true,
                },
                CiOp::Inner(CompiledOp::Gte { num: Some(n), .. }) => match *n {
                    NumericLit::Int(v) => mx >= v,
                    NumericLit::Float(f) if f.is_finite() && f64_exact => (mx as f64) >= f,
                    _ => true,
                },
                CiOp::Inner(CompiledOp::Lt { num: Some(n), .. }) => match *n {
                    NumericLit::Int(v) => mn < v,
                    NumericLit::Float(f) if f.is_finite() && f64_exact => (mn as f64) < f,
                    _ => true,
                },
                CiOp::Inner(CompiledOp::Lte { num: Some(n), .. }) => match *n {
                    NumericLit::Int(v) => mn <= v,
                    NumericLit::Float(f) if f.is_finite() && f64_exact => (mn as f64) <= f,
                    _ => true,
                },
                _ => true,
            }
        }
        Statistics::Float(_) | Statistics::Double(_) => {
            let Some((mn, mx, all_non_null)) = rg_f64_min_max(rg, leaf_idx) else {
                return true;
            };
            match op {
                CiOp::EqCi {
                    rhs_num: Some(n), ..
                } => numeric_lit_to_f64(*n).is_none_or(|v| v >= mn && v <= mx),
                CiOp::NeqCi {
                    rhs_num: Some(n), ..
                } => {
                    if all_non_null && mn == mx {
                        numeric_lit_to_f64(*n).is_none_or(|v| mn != v)
                    } else {
                        true
                    }
                }
                CiOp::Inner(CompiledOp::Gt { num: Some(n), .. }) => {
                    numeric_lit_to_f64(*n).is_none_or(|v| mx > v)
                }
                CiOp::Inner(CompiledOp::Gte { num: Some(n), .. }) => {
                    numeric_lit_to_f64(*n).is_none_or(|v| mx >= v)
                }
                CiOp::Inner(CompiledOp::Lt { num: Some(n), .. }) => {
                    numeric_lit_to_f64(*n).is_none_or(|v| mn < v)
                }
                CiOp::Inner(CompiledOp::Lte { num: Some(n), .. }) => {
                    numeric_lit_to_f64(*n).is_none_or(|v| mn <= v)
                }
                _ => true,
            }
        }
        Statistics::ByteArray(_) => {
            let Some((mn, mx, all_non_null)) = rg_bytes_min_max(rg, leaf_idx) else {
                return true;
            };
            match op {
                CiOp::EqCi {
                    rhs_lower,
                    is_ascii: true,
                    rhs_num: None,
                } => {
                    if rhs_lower.is_empty() {
                        // Nulls normalize to "" so only prune if non-null AND min > ""!
                        !all_non_null || mn.is_empty()
                    } else {
                        ascii_ci_eq_may_match_bytes_range(rhs_lower, mn, mx)
                    }
                }
                CiOp::NeqCi { rhs_lower, .. } => {
                    if all_non_null && mn == mx {
                        if let Ok(s) = std::str::from_utf8(mn) {
                            return op.eval_str(s);
                        }
                    }
                    let _ = rhs_lower;
                    true
                }
                CiOp::InSetCi { set, cidrs, .. }
                    if cidrs.is_empty() && !set.lower.is_empty() && set.lower.len() <= 256 =>
                {
                    if !set.nums.is_empty() {
                        // Numeric strings like "010" vs "10" can differ bytewise; be conservative.
                        return true;
                    }
                    set.lower.iter().any(|m| {
                        if m.is_empty() {
                            !all_non_null || mn.is_empty()
                        } else {
                            ascii_ci_eq_may_match_bytes_range(m, mn, mx)
                        }
                    })
                }
                CiOp::PrefixCi {
                    prefix_lower,
                    is_ascii: true,
                    ..
                } if !prefix_lower.is_empty() => {
                    let upper = prefix_lower.to_ascii_uppercase();
                    if mx < upper.as_bytes() {
                        return false;
                    }
                    true
                }
                _ => true,
            }
        }
        Statistics::Boolean(_) => {
            let Some((mn, mx, all_non_null)) = rg_bool_min_max(rg, leaf_idx) else {
                return true;
            };
            if all_non_null && mn == mx {
                op.eval_str(if mn { "true" } else { "false" })
            } else {
                true
            }
        }
        _ => true,
    }
}

fn rg_filter_node_may_match(
    rg: &RowGroupMetaData,
    arrow_schema: &Schema,
    node: &CiFilterNode,
    cref: Option<&ColdSegmentRef>,
    leaf_map: &HashMap<String, usize>,
) -> bool {
    match node {
        CiFilterNode::True => true,
        CiFilterNode::And(cs) => cs
            .iter()
            .all(|c| rg_filter_node_may_match(rg, arrow_schema, c, cref, leaf_map)),
        CiFilterNode::Or(cs) => cs
            .iter()
            .any(|c| rg_filter_node_may_match(rg, arrow_schema, c, cref, leaf_map)),
        CiFilterNode::Compare { field, op } => {
            let Some(leaf_idx) = resolve_prunable_parquet_leaf(rg, field, cref, leaf_map) else {
                return true;
            };
            let arrow_dt = rg
                .column(leaf_idx)
                .column_descr()
                .path()
                .parts()
                .first()
                .and_then(|name| arrow_schema.field_with_name(name).ok())
                .map(|f| f.data_type());
            let as_ts = matches!(
                canonical_system_parquet_col(field),
                Some("event_time_ms" | "ingest_time_ms")
            );
            rg_compare_may_match(rg, leaf_idx, arrow_dt, op, as_ts)
        }
        // Conservatively keep on Not / Keyword / ArrayElemMatch (0% false negatives).
        CiFilterNode::Not(_)
        | CiFilterNode::Keyword { .. }
        | CiFilterNode::ArrayElemMatch { .. } => true,
    }
}

/// Prune Parquet row groups in **0 column-chunk I/O** using native Parquet footer statistics
/// (`event_time_ms`, `tenant_id`, `source_type_id`, `class_uid`, and `plan.scan_filter`).
///
/// Returns `(surviving_row_group_indices, pruned_count)`. Guaranteed **0% false negatives**.
#[allow(clippy::too_many_arguments)]
pub fn prune_parquet_row_groups(
    metadata: &ParquetMetaData,
    arrow_schema: &Schema,
    cref: Option<&ColdSegmentRef>,
    plan: &OptimizedNplPlan,
    compiled: &CiCompiledFilter,
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_bounds: (Option<i64>, Option<i64>),
) -> (Vec<usize>, usize) {
    let num_rgs = metadata.num_row_groups();
    if num_rgs == 0 {
        return (Vec::new(), 0);
    }
    let leaf_map = build_flat_leaf_col_map(metadata.file_metadata().schema_descr());
    let ts_leaf = leaf_map.get("event_time_ms").copied();
    let ts_arrow_dt = arrow_schema
        .field_with_name("event_time_ms")
        .ok()
        .map(|f| f.data_type());
    let tenant_leaf = leaf_map.get("tenant_id").copied();
    let st_id_leaf = leaf_map.get("source_type_id").copied();
    let st_id_arrow_dt = arrow_schema
        .field_with_name("source_type_id")
        .ok()
        .map(|f| f.data_type());
    let class_leaf = leaf_map.get("class_uid").copied();
    let class_arrow_dt = arrow_schema
        .field_with_name("class_uid")
        .ok()
        .map(|f| f.data_type());

    let effective_lo = match (plan.time_range_hint.0, time_bounds.0) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let effective_hi = match (plan.time_range_hint.1, time_bounds.1) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };

    let mut surviving = Vec::with_capacity(num_rgs);
    let mut pruned = 0usize;

    for rg_idx in 0..num_rgs {
        let rg = metadata.row_group(rg_idx);
        if rg.num_rows() == 0 {
            pruned += 1;
            continue;
        }
        // 1. Fail-closed time-range pruning via `event_time_ms` min/max.
        if let Some(leaf_idx) = ts_leaf {
            if let Some((mn, mx, _)) = rg_int_min_max(rg, leaf_idx, ts_arrow_dt, true) {
                if effective_lo.is_some_and(|lo| mx < lo as i128)
                    || effective_hi.is_some_and(|hi| mn > hi as i128)
                {
                    pruned += 1;
                    continue;
                }
            }
        }
        // 2. Fail-closed tenant_id pruning (case-insensitive safe bound check):
        //    Lowercasing Parquet bytewise min/max does NOT preserve ASCII ordering
        //    (`"A" < "Z" < "a"`), so prune ONLY when the row group is single-tenant
        //    (`mn_b == mx_b`) and does not match `req_tid` ASCII case-insensitively.
        //    Multi-tenant row groups fall through to the case-insensitive row check.
        if let Some(ref req_tid) = rbac.tenant_id {
            if req_tid.is_empty() {
                pruned += 1;
                continue;
            }
            if let Some(leaf_idx) = tenant_leaf {
                if let Some((mn_b, mx_b, _)) = rg_bytes_min_max(rg, leaf_idx) {
                    if mn_b == mx_b && !mn_b.eq_ignore_ascii_case(req_tid.as_bytes()) {
                        pruned += 1;
                        continue;
                    }
                }
            }
        }
        // 3. Fail-closed source_type_id RBAC allow/deny pruning.
        if rbac.is_source_restricted() {
            if let Some(ref allowed) = rbac.allowed_source_type_ids {
                if allowed.is_empty() {
                    pruned += 1;
                    continue;
                }
            }
            if let Some(leaf_idx) = st_id_leaf {
                if let Some((mn, mx, _)) = rg_int_min_max(rg, leaf_idx, st_id_arrow_dt, false) {
                    if let Some(ref allowed) = rbac.allowed_source_type_ids {
                        if !allowed.iter().any(|&id| {
                            let v = id as i128;
                            v >= mn && v <= mx
                        }) {
                            pruned += 1;
                            continue;
                        }
                    }
                    if !rbac.denied_source_type_ids.is_empty()
                        && mn >= 0
                        && mx <= u16::MAX as i128
                        && (mx - mn) <= 64
                        && (mn..=mx).all(|id| rbac.denied_source_type_ids.contains(&(id as u16)))
                    {
                        pruned += 1;
                        continue;
                    }
                }
            }
        }
        // 4. Class UID hint & ClassUidSet pruning.
        if let Some(leaf_idx) = class_leaf {
            if let Some((mn, mx, _)) = rg_int_min_max(rg, leaf_idx, class_arrow_dt, false) {
                if let Some(cls) = plan.class_uid_hint {
                    let c = cls as i128;
                    if c < mn || c > mx {
                        pruned += 1;
                        continue;
                    }
                }
                if let Some(set) = class_uid_set.or(plan.class_uid_set.as_ref()) {
                    if !set.as_slice().iter().any(|&c| {
                        let v = c as i128;
                        v >= mn && v <= mx
                    }) {
                        pruned += 1;
                        continue;
                    }
                }
            }
        }
        // 5. Predicate pushdown over `plan.scan_filter`.
        if !rg_filter_node_may_match(rg, arrow_schema, &compiled.root, cref, &leaf_map) {
            pruned += 1;
            continue;
        }
        surviving.push(rg_idx);
    }

    (surviving, pruned)
}

// ============================================================================
// 3. Arrow Column Abstraction & Logical Field Resolution
// ============================================================================

#[inline]
fn is_supported_scalar_arrow_type(dt: &DataType) -> bool {
    match dt {
        DataType::Utf8
        | DataType::LargeUtf8
        | DataType::Utf8View
        | DataType::Int64
        | DataType::UInt64
        | DataType::Int32
        | DataType::UInt32
        | DataType::Int16
        | DataType::UInt16
        | DataType::Int8
        | DataType::UInt8
        | DataType::Float64
        | DataType::Float32
        | DataType::Boolean
        | DataType::Timestamp(_, _)
        | DataType::Date32
        | DataType::Date64
        | DataType::Null => true,
        DataType::Dictionary(k, v) => {
            matches!(
                k.as_ref(),
                DataType::Int8
                    | DataType::Int16
                    | DataType::Int32
                    | DataType::Int64
                    | DataType::UInt8
                    | DataType::UInt16
                    | DataType::UInt32
                    | DataType::UInt64
            ) && is_supported_scalar_arrow_type(v.as_ref())
        }
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum DictKeys<'a> {
    I8(&'a Int8Array),
    I16(&'a Int16Array),
    I32(&'a Int32Array),
    I64(&'a Int64Array),
    U8(&'a UInt8Array),
    U16(&'a UInt16Array),
    U32(&'a UInt32Array),
    U64(&'a UInt64Array),
}

impl<'a> DictKeys<'a> {
    #[inline]
    fn get_idx(&self, row: usize, values_len: usize) -> Option<usize> {
        let idx = match *self {
            Self::I8(a) => (!a.is_null(row))
                .then(|| usize::try_from(a.value(row)).ok())
                .flatten(),
            Self::I16(a) => (!a.is_null(row))
                .then(|| usize::try_from(a.value(row)).ok())
                .flatten(),
            Self::I32(a) => (!a.is_null(row))
                .then(|| usize::try_from(a.value(row)).ok())
                .flatten(),
            Self::I64(a) => (!a.is_null(row))
                .then(|| usize::try_from(a.value(row)).ok())
                .flatten(),
            Self::U8(a) => (!a.is_null(row)).then(|| usize::from(a.value(row))),
            Self::U16(a) => (!a.is_null(row)).then(|| usize::from(a.value(row))),
            Self::U32(a) => (!a.is_null(row))
                .then(|| usize::try_from(a.value(row)).ok())
                .flatten(),
            Self::U64(a) => (!a.is_null(row))
                .then(|| usize::try_from(a.value(row)).ok())
                .flatten(),
        }?;
        (idx < values_len).then_some(idx)
    }
}

enum BatchCol<'a> {
    Utf8(&'a StringArray),
    /// Hot Dremel array-leaf JSON string column (`""`, `"[]"`, or `"[...]"` from
    /// `spawn_hot_arrow_stream_with_cancel` when `hot_specs[i].is_array_leaf == true`).
    JsonArrayUtf8(&'a StringArray),
    LargeUtf8(&'a LargeStringArray),
    Utf8View(&'a StringViewArray),
    Int64(&'a Int64Array),
    UInt64(&'a UInt64Array),
    Int32(&'a Int32Array),
    UInt32(&'a UInt32Array),
    Int16(&'a Int16Array),
    UInt16(&'a UInt16Array),
    Int8(&'a Int8Array),
    UInt8(&'a UInt8Array),
    Float64(&'a Float64Array),
    Float32(&'a Float32Array),
    Bool(&'a BooleanArray),
    TsSec(&'a TimestampSecondArray),
    TsMs(&'a TimestampMillisecondArray),
    TsUs(&'a TimestampMicrosecondArray),
    TsNs(&'a TimestampNanosecondArray),
    Date32(&'a Date32Array),
    Date64(&'a Date64Array),
    Dict {
        keys: DictKeys<'a>,
        values: Box<BatchCol<'a>>,
        values_len: usize,
    },
    Null,
}

impl<'a> BatchCol<'a> {
    fn from_array(arr: &'a dyn Array) -> Option<Self> {
        match arr.data_type() {
            DataType::Utf8 => arr.as_any().downcast_ref::<StringArray>().map(Self::Utf8),
            DataType::LargeUtf8 => arr
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .map(Self::LargeUtf8),
            DataType::Utf8View => arr
                .as_any()
                .downcast_ref::<StringViewArray>()
                .map(Self::Utf8View),
            DataType::Int64 => arr.as_any().downcast_ref::<Int64Array>().map(Self::Int64),
            DataType::UInt64 => arr.as_any().downcast_ref::<UInt64Array>().map(Self::UInt64),
            DataType::Int32 => arr.as_any().downcast_ref::<Int32Array>().map(Self::Int32),
            DataType::UInt32 => arr.as_any().downcast_ref::<UInt32Array>().map(Self::UInt32),
            DataType::Int16 => arr.as_any().downcast_ref::<Int16Array>().map(Self::Int16),
            DataType::UInt16 => arr.as_any().downcast_ref::<UInt16Array>().map(Self::UInt16),
            DataType::Int8 => arr.as_any().downcast_ref::<Int8Array>().map(Self::Int8),
            DataType::UInt8 => arr.as_any().downcast_ref::<UInt8Array>().map(Self::UInt8),
            DataType::Float64 => arr
                .as_any()
                .downcast_ref::<Float64Array>()
                .map(Self::Float64),
            DataType::Float32 => arr
                .as_any()
                .downcast_ref::<Float32Array>()
                .map(Self::Float32),
            DataType::Boolean => arr.as_any().downcast_ref::<BooleanArray>().map(Self::Bool),
            DataType::Timestamp(ArrowTimeUnit::Second, _) => arr
                .as_any()
                .downcast_ref::<TimestampSecondArray>()
                .map(Self::TsSec),
            DataType::Timestamp(ArrowTimeUnit::Millisecond, _) => arr
                .as_any()
                .downcast_ref::<TimestampMillisecondArray>()
                .map(Self::TsMs),
            DataType::Timestamp(ArrowTimeUnit::Microsecond, _) => arr
                .as_any()
                .downcast_ref::<TimestampMicrosecondArray>()
                .map(Self::TsUs),
            DataType::Timestamp(ArrowTimeUnit::Nanosecond, _) => arr
                .as_any()
                .downcast_ref::<TimestampNanosecondArray>()
                .map(Self::TsNs),
            DataType::Date32 => arr.as_any().downcast_ref::<Date32Array>().map(Self::Date32),
            DataType::Date64 => arr.as_any().downcast_ref::<Date64Array>().map(Self::Date64),
            DataType::Null => Some(Self::Null),
            DataType::Dictionary(k, _) => {
                macro_rules! downcast_dict {
                    ($kty:ty, $variant:ident) => {{
                        let da = arr.as_any().downcast_ref::<DictionaryArray<$kty>>()?;
                        let vals_len = da.values().len();
                        let vals = Self::from_array(da.values().as_ref())?;
                        Some(Self::Dict {
                            keys: DictKeys::$variant(da.keys()),
                            values: Box::new(vals),
                            values_len: vals_len,
                        })
                    }};
                }
                match k.as_ref() {
                    DataType::Int8 => downcast_dict!(Int8Type, I8),
                    DataType::Int16 => downcast_dict!(Int16Type, I16),
                    DataType::Int32 => downcast_dict!(Int32Type, I32),
                    DataType::Int64 => downcast_dict!(Int64Type, I64),
                    DataType::UInt8 => downcast_dict!(UInt8Type, U8),
                    DataType::UInt16 => downcast_dict!(UInt16Type, U16),
                    DataType::UInt32 => downcast_dict!(UInt32Type, U32),
                    DataType::UInt64 => downcast_dict!(UInt64Type, U64),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    #[inline]
    fn is_string_backed(&self) -> bool {
        match self {
            Self::Utf8(_)
            | Self::JsonArrayUtf8(_)
            | Self::LargeUtf8(_)
            | Self::Utf8View(_) => true,
            Self::Dict { values, .. } => values.is_string_backed(),
            _ => false,
        }
    }

    #[inline]
    fn get_i64(&self, r: usize) -> Option<i64> {
        match self {
            Self::Int64(a) => (!a.is_null(r)).then(|| a.value(r)),
            Self::UInt64(a) => (!a.is_null(r)).then(|| a.value(r) as i64),
            Self::Int32(a) => (!a.is_null(r)).then(|| a.value(r) as i64),
            Self::UInt32(a) => (!a.is_null(r)).then(|| a.value(r) as i64),
            Self::Int16(a) => (!a.is_null(r)).then(|| a.value(r) as i64),
            Self::UInt16(a) => (!a.is_null(r)).then(|| a.value(r) as i64),
            Self::Int8(a) => (!a.is_null(r)).then(|| a.value(r) as i64),
            Self::UInt8(a) => (!a.is_null(r)).then(|| a.value(r) as i64),
            Self::TsSec(a) => (!a.is_null(r)).then(|| a.value(r).saturating_mul(1_000)),
            Self::TsMs(a) => (!a.is_null(r)).then(|| a.value(r)),
            Self::TsUs(a) => (!a.is_null(r)).then(|| a.value(r).div_euclid(1_000)),
            Self::TsNs(a) => (!a.is_null(r)).then(|| a.value(r).div_euclid(1_000_000)),
            Self::Date32(a) => (!a.is_null(r)).then(|| (a.value(r) as i64).saturating_mul(86_400_000)),
            Self::Date64(a) => (!a.is_null(r)).then(|| a.value(r)),
            Self::Float64(a) => (!a.is_null(r) && a.value(r).is_finite()).then(|| a.value(r) as i64),
            Self::Float32(a) => (!a.is_null(r) && a.value(r).is_finite()).then(|| a.value(r) as i64),
            Self::Bool(a) => (!a.is_null(r)).then(|| i64::from(a.value(r))),
            Self::Utf8(a) => (!a.is_null(r)).then(|| a.value(r).trim().parse::<i64>().ok()).flatten(),
            Self::LargeUtf8(a) => (!a.is_null(r)).then(|| a.value(r).trim().parse::<i64>().ok()).flatten(),
            Self::Utf8View(a) => (!a.is_null(r)).then(|| a.value(r).trim().parse::<i64>().ok()).flatten(),
            Self::Dict {
                keys,
                values,
                values_len,
            } => keys
                .get_idx(r, *values_len)
                .and_then(|idx| values.get_i64(idx)),
            Self::JsonArrayUtf8(_) | Self::Null => None,
        }
    }

    #[inline]
    fn get_f64(&self, r: usize) -> Option<f64> {
        match self {
            Self::Float64(a) => (!a.is_null(r)).then(|| a.value(r)).filter(|v| v.is_finite()),
            Self::Float32(a) => (!a.is_null(r)).then(|| a.value(r) as f64).filter(|v| v.is_finite()),
            Self::Int64(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::UInt64(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::Int32(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::UInt32(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::Int16(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::UInt16(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::Int8(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::UInt8(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::Bool(a) => (!a.is_null(r)).then(|| if a.value(r) { 1.0 } else { 0.0 }),
            Self::Utf8(a) => (!a.is_null(r)).then(|| parse_finite_f64(a.value(r))).flatten(),
            Self::LargeUtf8(a) => (!a.is_null(r)).then(|| parse_finite_f64(a.value(r))).flatten(),
            Self::Utf8View(a) => (!a.is_null(r)).then(|| parse_finite_f64(a.value(r))).flatten(),
            Self::TsMs(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::TsSec(a) => (!a.is_null(r)).then(|| (a.value(r).saturating_mul(1_000)) as f64),
            Self::TsUs(a) => (!a.is_null(r)).then(|| a.value(r).div_euclid(1_000) as f64),
            Self::TsNs(a) => (!a.is_null(r)).then(|| a.value(r).div_euclid(1_000_000) as f64),
            Self::Date32(a) => {
                (!a.is_null(r)).then(|| (a.value(r) as i64).saturating_mul(86_400_000) as f64)
            }
            Self::Date64(a) => (!a.is_null(r)).then(|| a.value(r) as f64),
            Self::Dict {
                keys,
                values,
                values_len,
            } => keys
                .get_idx(r, *values_len)
                .and_then(|idx| values.get_f64(idx)),
            Self::JsonArrayUtf8(_) | Self::Null => None,
        }
    }

    #[inline]
    fn get_str_cow(&self, r: usize) -> Cow<'a, str> {
        match self {
            Self::Utf8(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Borrowed(a.value(r))
                }
            }
            Self::JsonArrayUtf8(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    let s = a.value(r);
                    if s.is_empty() || s == "[]" {
                        Cow::Borrowed("")
                    } else {
                        Cow::Borrowed(s)
                    }
                }
            }
            Self::LargeUtf8(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Borrowed(a.value(r))
                }
            }
            Self::Utf8View(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Borrowed(a.value(r))
                }
            }
            Self::Int64(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(a.value(r).to_string())
                }
            }
            Self::UInt64(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(a.value(r).to_string())
                }
            }
            Self::Int32(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(a.value(r).to_string())
                }
            }
            Self::UInt32(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(a.value(r).to_string())
                }
            }
            Self::Int16(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(a.value(r).to_string())
                }
            }
            Self::UInt16(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(a.value(r).to_string())
                }
            }
            Self::Int8(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(a.value(r).to_string())
                }
            }
            Self::UInt8(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(a.value(r).to_string())
                }
            }
            Self::Float64(a) => {
                if a.is_null(r) || !a.value(r).is_finite() {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(json_value_to_canonical_string(&json!(a.value(r))))
                }
            }
            Self::Float32(a) => {
                if a.is_null(r) || !a.value(r).is_finite() {
                    Cow::Borrowed("")
                } else {
                    Cow::Owned(json_value_to_canonical_string(&json!(a.value(r) as f64)))
                }
            }
            Self::Bool(a) => {
                if a.is_null(r) {
                    Cow::Borrowed("")
                } else if a.value(r) {
                    Cow::Borrowed("true")
                } else {
                    Cow::Borrowed("false")
                }
            }
            Self::TsSec(_)
            | Self::TsMs(_)
            | Self::TsUs(_)
            | Self::TsNs(_)
            | Self::Date32(_)
            | Self::Date64(_) => match self.get_i64(r) {
                Some(ms) => Cow::Owned(ms.to_string()),
                None => Cow::Borrowed(""),
            },
            Self::Dict {
                keys,
                values,
                values_len,
            } => match keys.get_idx(r, *values_len) {
                Some(idx) => values.get_str_cow(idx),
                None => Cow::Borrowed(""),
            },
            Self::Null => Cow::Borrowed(""),
        }
    }

    #[inline]
    fn get_typed_cell(&self, r: usize) -> TypedCell {
        match self {
            Self::Utf8(a) => {
                if a.is_null(r) {
                    TypedCell::Str(String::new())
                } else {
                    TypedCell::Str(a.value(r).to_owned())
                }
            }
            Self::JsonArrayUtf8(a) => {
                if a.is_null(r) {
                    return TypedCell::StrList(Vec::new());
                }
                let s = a.value(r);
                if s.is_empty() || s == "[]" {
                    return TypedCell::StrList(Vec::new());
                }
                match crate::storage::json_depth::from_stored_str::<Value>(s) {
                    Ok(Value::Array(items)) => {
                        if items.is_empty() {
                            TypedCell::StrList(Vec::new())
                        } else if items.iter().all(Value::is_string) {
                            TypedCell::StrList(
                                items
                                    .into_iter()
                                    .filter_map(|v| match v {
                                        Value::String(st) => Some(st),
                                        _ => None,
                                    })
                                    .collect(),
                            )
                        } else {
                            TypedCell::JsonArray(s.to_owned())
                        }
                    }
                    Ok(Value::Null) => TypedCell::StrList(Vec::new()),
                    Ok(other) => json_to_typed_cell(Some(&other)),
                    Err(_) => TypedCell::Str(s.to_owned()),
                }
            }
            Self::LargeUtf8(a) => {
                if a.is_null(r) {
                    TypedCell::Str(String::new())
                } else {
                    TypedCell::Str(a.value(r).to_owned())
                }
            }
            Self::Utf8View(a) => {
                if a.is_null(r) {
                    TypedCell::Str(String::new())
                } else {
                    TypedCell::Str(a.value(r).to_owned())
                }
            }
            Self::Int64(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    TypedCell::I64(a.value(r))
                }
            }
            Self::UInt64(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    let v = a.value(r);
                    if v <= i64::MAX as u64 {
                        TypedCell::I64(v as i64)
                    } else {
                        TypedCell::U64(v)
                    }
                }
            }
            Self::Int32(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    TypedCell::I64(a.value(r) as i64)
                }
            }
            Self::UInt32(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    TypedCell::I64(a.value(r) as i64)
                }
            }
            Self::Int16(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    TypedCell::I64(a.value(r) as i64)
                }
            }
            Self::UInt16(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    TypedCell::I64(a.value(r) as i64)
                }
            }
            Self::Int8(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    TypedCell::I64(a.value(r) as i64)
                }
            }
            Self::UInt8(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    TypedCell::I64(a.value(r) as i64)
                }
            }
            Self::Float64(a) => {
                if a.is_null(r) || !a.value(r).is_finite() {
                    TypedCell::Null
                } else {
                    TypedCell::F64(a.value(r))
                }
            }
            Self::Float32(a) => {
                if a.is_null(r) || !a.value(r).is_finite() {
                    TypedCell::Null
                } else {
                    TypedCell::F64(a.value(r) as f64)
                }
            }
            Self::Bool(a) => {
                if a.is_null(r) {
                    TypedCell::Null
                } else {
                    TypedCell::Bool(a.value(r))
                }
            }
            Self::TsSec(_)
            | Self::TsMs(_)
            | Self::TsUs(_)
            | Self::TsNs(_)
            | Self::Date32(_)
            | Self::Date64(_) => self.get_i64(r).map_or(TypedCell::Null, TypedCell::I64),
            Self::Dict {
                keys,
                values,
                values_len,
            } => match keys.get_idx(r, *values_len) {
                Some(idx) => values.get_typed_cell(idx),
                None => TypedCell::Null,
            },
            Self::Null => TypedCell::Null,
        }
    }

    #[inline]
    fn eval_ci_op(&self, r: usize, op: &CiOp) -> bool {
        match self {
            Self::Utf8(a) => op.eval_str(if a.is_null(r) { "" } else { a.value(r) }),
            Self::JsonArrayUtf8(_) => {
                let cell = self.get_typed_cell(r);
                eval_typed_cell_ci_op(&cell, op)
            }
            Self::LargeUtf8(a) => op.eval_str(if a.is_null(r) { "" } else { a.value(r) }),
            Self::Utf8View(a) => op.eval_str(if a.is_null(r) { "" } else { a.value(r) }),
            Self::Int64(a) => {
                if a.is_null(r) {
                    op.eval_str("")
                } else {
                    op.eval_typed_cell(TypedCellRef::I64(a.value(r)))
                }
            }
            Self::UInt64(a) => {
                if a.is_null(r) {
                    op.eval_str("")
                } else {
                    op.eval_typed_cell(TypedCellRef::U64(a.value(r)))
                }
            }
            Self::Int32(_)
            | Self::UInt32(_)
            | Self::Int16(_)
            | Self::UInt16(_)
            | Self::Int8(_)
            | Self::UInt8(_)
            | Self::TsSec(_)
            | Self::TsMs(_)
            | Self::TsUs(_)
            | Self::TsNs(_)
            | Self::Date32(_)
            | Self::Date64(_) => match self.get_i64(r) {
                Some(v) => op.eval_typed_cell(TypedCellRef::I64(v)),
                None => op.eval_str(""),
            },
            Self::Float64(a) => {
                if a.is_null(r) || !a.value(r).is_finite() {
                    op.eval_str("")
                } else {
                    op.eval_typed_cell(TypedCellRef::F64(a.value(r)))
                }
            }
            Self::Float32(a) => {
                if a.is_null(r) || !a.value(r).is_finite() {
                    op.eval_str("")
                } else {
                    op.eval_typed_cell(TypedCellRef::F64(a.value(r) as f64))
                }
            }
            Self::Bool(a) => {
                if a.is_null(r) {
                    op.eval_str("")
                } else {
                    op.eval_typed_cell(TypedCellRef::Bool(a.value(r)))
                }
            }
            Self::Dict {
                keys,
                values,
                values_len,
            } => match keys.get_idx(r, *values_len) {
                Some(idx) => values.eval_ci_op(idx, op),
                None => op.eval_str(""),
            },
            Self::Null => op.eval_str(""),
        }
    }
}

/// Evaluate a [`CiOp`] against a [`TypedCell`], preserving multi-value array semantics for
/// `StrList` and `JsonArray` (1:1 parity with DuckDB & `gear1.rs`).
#[inline]
fn eval_typed_cell_ci_op(cell: &TypedCell, op: &CiOp) -> bool {
    match cell {
        TypedCell::StrList(items) => {
            if items.is_empty() {
                op.eval_str("")
            } else if op.is_negated_neq() {
                items.iter().all(|s| op.eval_str(s))
            } else {
                items.iter().any(|s| op.eval_str(s))
            }
        }
        TypedCell::JsonArray(raw) => {
            if let Ok(Value::Array(items)) = crate::storage::json_depth::from_stored_str::<Value>(raw) {
                if items.is_empty() {
                    op.eval_str("")
                } else if op.is_negated_neq() {
                    items
                        .iter()
                        .all(|v| op.eval_str(&json_value_to_canonical_string(v)))
                } else {
                    items
                        .iter()
                        .any(|v| op.eval_str(&json_value_to_canonical_string(v)))
                }
            } else {
                op.eval_str(raw)
            }
        }
        _ => op.eval_typed_cell(cell_as_ref(cell)),
    }
}

#[inline]
fn cell_is_non_empty_for_count_field(cell: &TypedCell) -> bool {
    match cell {
        TypedCell::Null | TypedCell::JsonNull | TypedCell::Absent => false,
        TypedCell::Str(s) => !s.is_empty(),
        TypedCell::StrList(v) => !v.is_empty(),
        TypedCell::JsonArray(s) => !s.is_empty() && s != "[]" && s != "{}",
        TypedCell::I64(_) | TypedCell::U64(_) | TypedCell::F64(_) | TypedCell::Bool(_) => true,
    }
}

#[inline]
fn cell_as_finite_f64(cell: &TypedCell) -> Option<f64> {
    match cell {
        TypedCell::I64(v) => Some(*v as f64),
        TypedCell::U64(v) => Some(*v as f64),
        TypedCell::F64(v) if v.is_finite() => Some(*v),
        TypedCell::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        TypedCell::Str(s) => parse_finite_f64(s),
        _ => None,
    }
}

#[inline]
fn cell_to_canonical_string(cell: &TypedCell) -> String {
    match cell {
        TypedCell::Null | TypedCell::JsonNull | TypedCell::Absent => String::new(),
        TypedCell::Str(s) => s.clone(),
        TypedCell::StrList(v) => {
            if v.is_empty() {
                String::new()
            } else {
                serde_json::to_string(v).unwrap_or_default()
            }
        }
        TypedCell::JsonArray(s) => {
            if s == "[]" {
                String::new()
            } else {
                s.clone()
            }
        }
        TypedCell::I64(v) => v.to_string(),
        TypedCell::U64(v) => v.to_string(),
        TypedCell::F64(v) => {
            if v.is_finite() {
                json_value_to_canonical_string(&json!(*v))
            } else {
                String::new()
            }
        }
        TypedCell::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                "false".to_string()
            }
        }
    }
}

#[inline]
fn cell_as_ref(cell: &TypedCell) -> TypedCellRef<'_> {
    match cell {
        TypedCell::Null | TypedCell::JsonNull | TypedCell::Absent => TypedCellRef::Null,
        TypedCell::Str(s) => TypedCellRef::Str(s.as_str()),
        TypedCell::StrList(v) => TypedCellRef::StrList(v.as_slice()),
        TypedCell::JsonArray(s) => TypedCellRef::JsonArray(s.as_str()),
        TypedCell::I64(v) => TypedCellRef::I64(*v),
        TypedCell::U64(v) => TypedCellRef::U64(*v),
        TypedCell::F64(v) => TypedCellRef::F64(*v),
        TypedCell::Bool(b) => TypedCellRef::Bool(*b),
    }
}

#[inline]
fn cell_heap_bytes(cell: &TypedCell) -> usize {
    match cell {
        TypedCell::Str(s) | TypedCell::JsonArray(s) => s.capacity().saturating_add(24),
        TypedCell::StrList(v) => v
            .iter()
            .map(|s| s.capacity().saturating_add(24))
            .fold(24usize, usize::saturating_add),
        _ => 0,
    }
}

#[inline]
fn f64_to_compact_cell(v: f64) -> TypedCell {
    if v.is_finite()
        && v.fract() == 0.0
        && v >= -(1i64 << 53) as f64
        && v <= (1i64 << 53) as f64
    {
        TypedCell::I64(v as i64)
    } else {
        TypedCell::F64(v)
    }
}

fn json_to_typed_cell(v: Option<&Value>) -> TypedCell {
    match v {
        None => TypedCell::Null,
        Some(Value::Null) => TypedCell::Null,
        Some(Value::Bool(b)) => TypedCell::Bool(*b),
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                TypedCell::I64(i)
            } else if let Some(u) = n.as_u64() {
                if u <= i64::MAX as u64 {
                    TypedCell::I64(u as i64)
                } else {
                    TypedCell::U64(u)
                }
            } else {
                TypedCell::F64(n.as_f64().unwrap_or(0.0))
            }
        }
        Some(Value::String(s)) => TypedCell::Str(s.clone()),
        Some(Value::Array(arr)) => {
            if arr.iter().all(Value::is_string) {
                TypedCell::StrList(
                    arr.iter()
                        .filter_map(|e| e.as_str().map(str::to_string))
                        .collect(),
                )
            } else {
                TypedCell::JsonArray(Value::Array(arr.clone()).to_string())
            }
        }
        Some(Value::Object(m)) => TypedCell::JsonArray(Value::Object(m.clone()).to_string()),
    }
}

/// Normalizes a `TypedCell` for group keys so hot `I64(445)` and cold `F64(445.0)` or
/// `Null` vs `Str("")` (on string columns) hash and compare identically!
#[inline]
fn normalize_group_key_cell(cell: TypedCell, coerce_to_str: bool) -> TypedCell {
    if coerce_to_str {
        return TypedCell::Str(cell_to_canonical_string(&cell));
    }
    match cell {
        TypedCell::JsonNull | TypedCell::Absent => TypedCell::Null,
        TypedCell::F64(v)
            if v.is_finite()
                && v.fract() == 0.0
                && v >= -(1i64 << 53) as f64
                && v <= (1i64 << 53) as f64 =>
        {
            TypedCell::I64(v as i64)
        }
        TypedCell::U64(u) if u <= i64::MAX as u64 => TypedCell::I64(u as i64),
        other => other,
    }
}

/// Normalize a group-key cell and reconcile `TypedCell::Null` -> `TypedCell::Str("")` whenever
/// the key column contains any string cell (`TypedCell::Str(_)`), matching the main grouped path
/// so a missing column (`Null`) in one cold Parquet file and a NULL string cell (`Str("")`) in
/// another coalesce into one group instead of two split rows (Fable P2 #10).
#[inline]
fn normalize_group_key_cell_reconciled(cell: TypedCell, col_has_str: bool) -> TypedCell {
    let norm = normalize_group_key_cell(cell, false);
    if col_has_str && matches!(norm, TypedCell::Null) {
        TypedCell::Str(String::new())
    } else {
        norm
    }
}

fn detect_string_key_cols(
    key_fields: &[String],
    col_idx_map: &HashMap<&str, usize>,
    rows: &[(Vec<TypedCell>, EvalStringBudget)],
) -> Vec<bool> {
    key_fields
        .iter()
        .map(|f| {
            col_idx_map.get(f.as_str()).is_some_and(|&ci| {
                rows.iter()
                    .any(|(r, _)| matches!(r.get(ci), Some(TypedCell::Str(_))))
            })
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ColdGroupKey(Vec<TypedCell>);

impl ColdGroupKey {
    fn cmp_asc_nulls_last(&self, other: &Self) -> CmpOrdering {
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            let ord = a.cmp_sort(b, false);
            if ord != CmpOrdering::Equal {
                return ord;
            }
        }
        self.0.len().cmp(&other.0.len())
    }

    fn heap_bytes(&self) -> usize {
        self.0
            .iter()
            .map(cell_heap_bytes)
            .fold(24usize + self.0.capacity() * 24, usize::saturating_add)
    }
}

// ============================================================================
// 4. Parquet Projection Plan & Per-Batch Row Accessor
// ============================================================================

/// Identifies which JSON column is bound to `ParquetFilePlan::ocsf_json_batch_idx` so full
/// `_ocsf_json` events are NEVER confused with overflow-only `unmapped_tail` or raw `unmapped`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonFallbackKind {
    /// Complete serialized OCSF event JSON (`_ocsf_json`).
    FullOcsfJson,
    /// Overflow-only JSON (`unmapped_tail`) holding unshredded `unmapped.*` and/or
    /// `__spilled_root__` keys; promoted scalar columns remain authoritative.
    UnmappedTail,
    /// Raw `unmapped` JSON object (`{"foo": "bar"}` representing `unmapped.foo`).
    UnmappedObject,
}

#[inline]
fn is_cold_nested_array_object_path(field: &str) -> bool {
    const ROOTS: &[&str] = &[
        "file.hashes",
        "process.file.hashes",
        "actor.process.file.hashes",
        "observables",
        "enrichments",
        "attacks",
        "evidences",
        "resources",
        "findings",
        "vulnerabilities",
        "answers",
        "certificates",
        "software_components",
    ];
    ROOTS.iter().any(|r| {
        field == *r
            || field
                .strip_prefix(*r)
                .is_some_and(|rest| rest.starts_with('.'))
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PromotedCompleteness {
    /// Explicit writer-emitted Parquet `KV_METADATA` (`nano_promoted_complete="1"` + valid JSON
    /// `nano_array_paths`) proves EVERY non-system scalar column from the source segment was
    /// promoted into a physical Parquet column (zero truncation, zero case-folded collisions,
    /// zero `_json_meta` / reserved drops, zero spilled-root risk) and lists EVERY normalized
    /// array-of-struct root present in the segment.
    Complete { array_paths: Vec<String> },
    /// Missing/legacy/external/partial/truncated Parquet file: missing physical columns MUST fall
    /// back to `_ocsf_json` / `unmapped_tail` / `unmapped` for 0% false negatives.
    Partial,
}

impl PromotedCompleteness {
    fn is_known_array_path(&self, field: &str) -> bool {
        if is_cold_nested_array_object_path(field) {
            return true;
        }
        let Self::Complete { array_paths } = self else {
            return false;
        };
        array_paths.iter().any(|arr| {
            field == arr.as_str()
                || field
                    .strip_prefix(arr.as_str())
                    .is_some_and(|rest| rest.starts_with('.'))
        })
    }

    fn has_descendant_path(&self, path: &str, phys_to_root: &HashMap<&str, usize>) -> bool {
        if path.is_empty() {
            return false;
        }
        if phys_to_root
            .keys()
            .any(|col| col.strip_prefix(path).is_some_and(|rest| rest.starts_with('.')))
        {
            return true;
        }
        let Self::Complete { array_paths } = self else {
            return false;
        };
        array_paths
            .iter()
            .any(|arr| arr.strip_prefix(path).is_some_and(|rest| rest.starts_with('.')))
    }

    fn is_provably_absent_scalar(
        &self,
        physical_path: &str,
        phys_to_root: &HashMap<&str, usize>,
    ) -> bool {
        if !matches!(self, Self::Complete { .. }) {
            return false;
        }
        !physical_path.is_empty()
            && !physical_path.starts_with('_')
            && physical_path != "unmapped"
            && !physical_path.starts_with("unmapped.")
            && !physical_path.eq_ignore_ascii_case("unmapped_tail")
            && !self.is_known_array_path(physical_path)
            && !self.has_descendant_path(physical_path, phys_to_root)
    }
}

/// Fail-closed provenance check: ONLY returns [`PromotedCompleteness::Complete`] when the Parquet
/// file explicitly carries BOTH `nano_promoted_complete = "1"` AND a valid JSON array in
/// `nano_array_paths`. Legacy/pre-RC12/external files without explicit metadata always fail closed
/// to [`PromotedCompleteness::Partial`].
fn parquet_promoted_scalars_complete(pq_meta: &ParquetMetaData) -> PromotedCompleteness {
    let Some(kv_list) = pq_meta.file_metadata().key_value_metadata() else {
        return PromotedCompleteness::Partial;
    };
    let mut complete_flag = false;
    let mut array_paths: Option<Vec<String>> = None;
    for kv in kv_list {
        if kv.key == COLD_PARQUET_PROMOTED_COMPLETE_META_KEY {
            complete_flag = kv.value.as_deref() == Some("1");
        } else if kv.key == COLD_PARQUET_ARRAY_PATHS_META_KEY {
            if let Some(raw) = kv.value.as_deref() {
                if let Ok(parsed) = serde_json::from_str::<Vec<String>>(raw) {
                    array_paths = Some(parsed);
                }
            }
        }
    }
    if complete_flag {
        if let Some(array_paths) = array_paths {
            return PromotedCompleteness::Complete { array_paths };
        }
    }
    PromotedCompleteness::Partial
}

#[inline]
fn all_identity_unhinted_candidates(rf: &ResolvedField) -> bool {
    !rf.candidates.is_empty()
        && !rf.needs_unmapped_tail
        && rf
            .candidates
            .iter()
            .all(|c| matches!(c.transform, ValueTransform::Identity) && c.source_type_hint.is_none())
}

struct ParquetFilePlan {
    root_indices: Vec<usize>,
    /// Maps physical Parquet column name -> index inside the projected `RecordBatch`.
    col_name_to_batch_idx: HashMap<String, usize>,
    ocsf_json_batch_idx: Option<(usize, JsonFallbackKind)>,
    version: OcsfVersion,
    class_uid: u32,
    single_source_type: Option<String>,
    resolved_cache: HashMap<String, ResolvedField>,
    /// Logical fields whose entire candidate set is covered by physical columns (every missing
    /// candidate is provably absent under [`PromotedCompleteness::Complete`], non-unmapped,
    /// non-array, and identity/unhinted), so `ArrowBatchView` may short-circuit physical empty
    /// cells without parsing `_ocsf_json`.
    phys_complete_fields: HashSet<String>,
    /// Mapping from logical field name (e.g. `authorization_info.granted`) to
    /// `(parent_phys_col, child_sub_path)` when a promoted Parquet string column holds a
    /// JSON-encoded object/array string (`unmapped.authorization_info`).
    json_string_parent_map: HashMap<String, (String, String)>,
}

impl ParquetFilePlan {
    fn has_any_physical_col_for(&self, logical: &str) -> bool {
        if let Some(sys) = canonical_system_parquet_col(logical) {
            return self.col_name_to_batch_idx.contains_key(sys)
                || (sys == "class_uid" && self.class_uid != 0)
                || sys == "ocsf_version";
        }
        if matches!(logical, "metadata.uid" | "_time" | "timestamp" | "id") {
            return true;
        }
        if let Some(rf) = self.resolved_cache.get(logical) {
            return rf
                .candidates
                .iter()
                .any(|c| self.col_name_to_batch_idx.contains_key(&c.physical_path));
        }
        self.col_name_to_batch_idx.contains_key(logical)
    }
}

/// Build column projection for a Parquet file. Returns `None` if a queried physical column has an
/// unsupported complex nested Arrow type (`List`, `Struct`, `Map`, `Union`) or if `ARROW:schema`
/// root field count/names drift from `parquet_schema`, triggering clean fallback to DuckDB.
#[allow(clippy::too_many_arguments)]
fn build_parquet_projection_plan(
    pq_meta: &ParquetMetaData,
    arrow_schema: &Schema,
    parquet_schema: &SchemaDescriptor,
    cref: Option<&ColdSegmentRef>,
    logical_cols: &BTreeSet<String>,
    need_ocsf_json_explicit: bool,
    rbac: &RbacScope,
    need_class_uid: bool,
    need_event_time: bool,
) -> Option<ParquetFilePlan> {
    // Guard against custom `ARROW:schema` metadata drifting from physical Parquet root schema so
    // `ProjectionMask::roots(parquet_schema, root_indices)` can never panic or shift columns.
    let pq_root_fields = parquet_schema.root_schema().get_fields();
    if arrow_schema.fields().len() != pq_root_fields.len() {
        return None;
    }
    for (af, pf) in arrow_schema.fields().iter().zip(pq_root_fields.iter()) {
        if af.name() != pf.name() {
            return None;
        }
    }

    let version = cref.map_or(OcsfVersion::V1_10, |c| c.ocsf_version);
    let class_uid = cref.map_or(0, |c| c.class_uid);
    let single_source_type = cold_single_source_type(cref).map(str::to_string);

    let mut phys_to_root: HashMap<&str, usize> = HashMap::with_capacity(arrow_schema.fields().len());
    for (idx, f) in arrow_schema.fields().iter().enumerate() {
        phys_to_root.insert(f.name().as_str(), idx);
    }
    let completeness = parquet_promoted_scalars_complete(pq_meta);

    let mut needed_roots: BTreeSet<usize> = BTreeSet::new();
    let mut need_json = need_ocsf_json_explicit;
    let mut resolved_cache: HashMap<String, ResolvedField> = HashMap::new();
    let mut phys_complete_fields: HashSet<String> = HashSet::new();
    let mut json_string_parent_map: HashMap<String, (String, String)> = HashMap::new();

    // Always project RBAC / time / class columns when required and present.
    if need_event_time {
        if let Some(&idx) = phys_to_root.get("event_time_ms") {
            needed_roots.insert(idx);
        }
    }
    if rbac.tenant_id.is_some() {
        if let Some(&idx) = phys_to_root.get("tenant_id") {
            needed_roots.insert(idx);
        }
    }
    if rbac.is_source_restricted() {
        if let Some(&idx) = phys_to_root.get("source_type_id") {
            needed_roots.insert(idx);
        }
    }
    if need_class_uid {
        if let Some(&idx) = phys_to_root.get("class_uid") {
            needed_roots.insert(idx);
        }
    }

    let mut need_source_type_for_compat = false;

    for logical in logical_cols {
        if let Some((arr_path, _)) = split_array_bracket_path(logical) {
            if let Some(&idx) = phys_to_root.get(arr_path) {
                needed_roots.insert(idx);
            } else if CompatAdapter::is_bare_unmapped_fallback_eligible(arr_path) {
                if let Some(&idx) = phys_to_root.get(format!("unmapped.{arr_path}").as_str()) {
                    needed_roots.insert(idx);
                }
            }
            if let Some(root_seg) = arr_path.split('.').next() {
                if let Some(&root_idx) = phys_to_root.get(root_seg) {
                    if !is_supported_scalar_arrow_type(arrow_schema.field(root_idx).data_type()) {
                        return None;
                    }
                }
            }
            need_json = true;
            continue;
        }
        if let Some(sys) = canonical_system_parquet_col(logical) {
            if let Some(&idx) = phys_to_root.get(sys) {
                needed_roots.insert(idx);
            }
            continue;
        }
        if logical == "metadata.uid" {
            if let Some(&idx) = phys_to_root.get("metadata.uid") {
                needed_roots.insert(idx);
            } else if !completeness.is_provably_absent_scalar("metadata.uid", &phys_to_root) {
                need_json = true;
            }
            if let Some(&idx) = phys_to_root.get("_id") {
                needed_roots.insert(idx);
            }
            continue;
        }
        if matches!(logical.as_str(), "_time" | "timestamp") {
            if let Some(&idx) = phys_to_root.get(logical.as_str()) {
                needed_roots.insert(idx);
            } else if let Some(&idx) = phys_to_root.get("event_time_ms") {
                needed_roots.insert(idx);
            }
            continue;
        }
        if logical == "id" {
            if let Some(&idx) = phys_to_root.get("id") {
                needed_roots.insert(idx);
            } else if let Some(&idx) = phys_to_root.get("_id") {
                needed_roots.insert(idx);
            }
            continue;
        }

        let rf = CompatAdapter::resolve_field(
            logical,
            version,
            class_uid,
            single_source_type.as_deref(),
        );
        let mut all_missing_provably_absent = true;
        let mut found_parent_json: Option<(String, String)> = None;
        for cand in &rf.candidates {
            if cand.source_type_hint.is_some() {
                need_source_type_for_compat = true;
            }
            if found_parent_json.is_none() {
                if let Some((parent, sub)) =
                    find_json_string_parent_col(&cand.physical_path, |p| {
                        phys_to_root.contains_key(p)
                    })
                {
                    if let Some(&parent_idx) = phys_to_root.get(parent.as_str()) {
                        needed_roots.insert(parent_idx);
                        all_missing_provably_absent = false;
                        found_parent_json = Some((parent, sub));
                    }
                }
            }
            if let Some(&idx) = phys_to_root.get(cand.physical_path.as_str()) {
                needed_roots.insert(idx);
            } else {
                // If a nested complex Arrow root column (e.g. Struct `actor` for `actor.user.name`)
                // exists in this Parquet file, escalate cleanly to DuckDB rather than returning null.
                if let Some(root_seg) = cand.physical_path.split('.').next() {
                    if let Some(&root_idx) = phys_to_root.get(root_seg) {
                        if !is_supported_scalar_arrow_type(arrow_schema.field(root_idx).data_type())
                        {
                            return None;
                        }
                    }
                }
                let cand_provably_absent = matches!(cand.transform, ValueTransform::Identity)
                    && cand.source_type_hint.is_none()
                    && found_parent_json.is_none()
                    && completeness.is_provably_absent_scalar(&cand.physical_path, &phys_to_root);
                if !cand_provably_absent {
                    all_missing_provably_absent = false;
                }
            }
        }
        if let Some(pair) = found_parent_json {
            json_string_parent_map.insert(logical.clone(), pair);
        }
        let logical_is_unmapped_or_array_or_parent = logical == "unmapped"
            || logical.starts_with("unmapped.")
            || json_string_parent_map.contains_key(logical)
            || completeness.is_known_array_path(logical)
            || completeness.has_descendant_path(logical, &phys_to_root);
        // Only skip `_ocsf_json` (and allow `ArrowBatchView` physical short-circuiting) when EVERY
        // candidate in `rf.candidates` is either physically present OR provably absent under
        // explicit `PromotedCompleteness::Complete` metadata (non-unmapped, non-array, non-parent
        // object, identity, unhinted). Partial/legacy files ALWAYS project `_ocsf_json` when any
        // candidate is absent!
        let all_candidates_covered_physically = !rf.needs_unmapped_tail
            && !logical_is_unmapped_or_array_or_parent
            && all_missing_provably_absent;
        if all_candidates_covered_physically && all_identity_unhinted_candidates(&rf) {
            phys_complete_fields.insert(logical.clone());
        }
        if !all_candidates_covered_physically
            && (phys_to_root.contains_key("_ocsf_json")
                || phys_to_root.contains_key("unmapped_tail")
                || phys_to_root.contains_key("unmapped"))
        {
            need_json = true;
        }
        resolved_cache.insert(logical.clone(), rf);
    }

    if need_source_type_for_compat {
        if let Some(&idx) = phys_to_root.get("source_type") {
            needed_roots.insert(idx);
        }
    }

    if need_json {
        if let Some(&idx) = phys_to_root
            .get("_ocsf_json")
            .or_else(|| phys_to_root.get("unmapped_tail"))
            .or_else(|| phys_to_root.get("unmapped"))
        {
            needed_roots.insert(idx);
        }
    }

    // Ensure at least 1 column is projected (Parquet reader requires non-empty projection to emit
    // row counts on `SELECT COUNT(*) FROM ...` when no filter/RBAC cols were added).
    if needed_roots.is_empty() && !arrow_schema.fields().is_empty() {
        let pick = phys_to_root
            .get("event_time_ms")
            .or_else(|| phys_to_root.get("class_uid"))
            .copied()
            .unwrap_or(0);
        needed_roots.insert(pick);
    }

    // Verify EVERY projected column is a supported scalar Arrow type; escalate cleanly to DuckDB
    // if the query accesses a complex nested Parquet column (List/Struct/Map/Union).
    let root_indices: Vec<usize> = needed_roots.into_iter().collect();
    let mut col_name_to_batch_idx: HashMap<String, usize> =
        HashMap::with_capacity(root_indices.len());
    for (batch_idx, &root_idx) in root_indices.iter().enumerate() {
        let field = arrow_schema.field(root_idx);
        if !is_supported_scalar_arrow_type(field.data_type()) {
            return None;
        }
        col_name_to_batch_idx.insert(field.name().clone(), batch_idx);
    }

    let ocsf_json_batch_idx = col_name_to_batch_idx
        .get("_ocsf_json")
        .map(|&i| (i, JsonFallbackKind::FullOcsfJson))
        .or_else(|| {
            col_name_to_batch_idx
                .get("unmapped_tail")
                .map(|&i| (i, JsonFallbackKind::UnmappedTail))
        })
        .or_else(|| {
            col_name_to_batch_idx
                .get("unmapped")
                .map(|&i| (i, JsonFallbackKind::UnmappedObject))
        });
    Some(ParquetFilePlan {
        root_indices,
        col_name_to_batch_idx,
        ocsf_json_batch_idx,
        version,
        class_uid,
        single_source_type,
        resolved_cache,
        phys_complete_fields,
        json_string_parent_map,
    })
}

/// Extract JSON values from `doc` respecting [`JsonFallbackKind`] so `unmapped` objects strip the
/// `"unmapped."` prefix and `unmapped_tail` handles both direct `unmapped.*` keys and
/// `__spilled_root__` keys cleanly, while also descending into JSON-encoded string containers.
fn extract_json_values_for_kind(
    doc: &Value,
    kind: JsonFallbackKind,
    field: &str,
) -> Vec<Value> {
    match kind {
        JsonFallbackKind::FullOcsfJson => {
            let vals = extract_json_values_owned(doc, field);
            if !vals.is_empty() {
                return vals;
            }
            if CompatAdapter::is_bare_unmapped_fallback_eligible(field) {
                if let Some(unmapped) = doc.get("unmapped") {
                    return extract_json_values_owned(unmapped, field);
                }
            } else if let Some(bare) = field.strip_prefix("unmapped.") {
                if CompatAdapter::is_bare_unmapped_fallback_eligible(bare) {
                    return extract_json_values_owned(doc, bare);
                }
            }
            Vec::new()
        }
        JsonFallbackKind::UnmappedTail => {
            if let Some(sub) = field.strip_prefix("unmapped.") {
                let vals = extract_json_values_owned(doc, sub);
                if !vals.is_empty() {
                    return vals;
                }
                extract_json_values_owned(doc, field)
            } else {
                if let Some(spilled) = doc.get("__spilled_root__") {
                    let vals = extract_json_values_owned(spilled, field);
                    if !vals.is_empty() {
                        return vals;
                    }
                }
                extract_json_values_owned(doc, field)
            }
        }
        JsonFallbackKind::UnmappedObject => {
            if field == "unmapped" {
                vec![doc.clone()]
            } else if let Some(sub) = field.strip_prefix("unmapped.") {
                extract_json_values_owned(doc, sub)
            } else if CompatAdapter::is_bare_unmapped_fallback_eligible(field) {
                extract_json_values_owned(doc, field)
            } else {
                Vec::new()
            }
        }
    }
}

fn json_get_path_for_kind<'j>(
    doc: &'j Value,
    kind: JsonFallbackKind,
    path: &str,
) -> Option<&'j Value> {
    match kind {
        JsonFallbackKind::FullOcsfJson => json_get_path(doc, path).or_else(|| {
            if CompatAdapter::is_bare_unmapped_fallback_eligible(path) {
                doc.get("unmapped")
                    .and_then(|unmapped| json_get_path(unmapped, path))
            } else if let Some(bare) = path.strip_prefix("unmapped.") {
                if CompatAdapter::is_bare_unmapped_fallback_eligible(bare) {
                    json_get_path(doc, bare)
                } else {
                    None
                }
            } else {
                None
            }
        }),
        JsonFallbackKind::UnmappedTail => {
            if let Some(sub) = path.strip_prefix("unmapped.") {
                json_get_path(doc, sub).or_else(|| json_get_path(doc, path))
            } else {
                doc.get("__spilled_root__")
                    .and_then(|sr| json_get_path(sr, path))
                    .or_else(|| json_get_path(doc, path))
            }
        }
        JsonFallbackKind::UnmappedObject => {
            if path == "unmapped" {
                Some(doc)
            } else if let Some(sub) = path.strip_prefix("unmapped.") {
                json_get_path(doc, sub)
            } else if CompatAdapter::is_bare_unmapped_fallback_eligible(path) {
                json_get_path(doc, path)
            } else {
                None
            }
        }
    }
}

/// Columnar view over a single Arrow `RecordBatch` (either from a cold Parquet file or from
/// `spawn_hot_arrow_stream_with_cancel`).
struct ArrowBatchView<'a> {
    cols: Vec<BatchCol<'a>>,
    col_map: &'a HashMap<String, usize>,
    resolved_cache: Option<&'a HashMap<String, ResolvedField>>,
    phys_complete_fields: Option<&'a HashSet<String>>,
    json_string_parent_map: Option<&'a HashMap<String, (String, String)>>,
    ocsf_json_col: Option<(usize, JsonFallbackKind)>,
    version: OcsfVersion,
    class_uid: u32,
    single_source_type: Option<&'a str>,
    /// True when reading directly from `spawn_hot_arrow_stream_with_cancel` (columns already
    /// compat-resolved under logical names!).
    is_hot_logical: bool,
}

impl<'a> ArrowBatchView<'a> {
    fn from_parquet_batch(batch: &'a RecordBatch, fp: &'a ParquetFilePlan) -> Option<Self> {
        let mut cols = Vec::with_capacity(batch.num_columns());
        for c in batch.columns() {
            cols.push(BatchCol::from_array(c.as_ref())?);
        }
        Some(Self {
            cols,
            col_map: &fp.col_name_to_batch_idx,
            resolved_cache: Some(&fp.resolved_cache),
            phys_complete_fields: Some(&fp.phys_complete_fields),
            json_string_parent_map: Some(&fp.json_string_parent_map),
            ocsf_json_col: fp.ocsf_json_batch_idx,
            version: fp.version,
            class_uid: fp.class_uid,
            single_source_type: fp.single_source_type.as_deref(),
            is_hot_logical: false,
        })
    }

    fn from_hot_batch(
        batch: &'a RecordBatch,
        col_map: &'a HashMap<String, usize>,
        array_leaf_flags: &[bool],
    ) -> Option<Self> {
        let mut cols = Vec::with_capacity(batch.num_columns());
        for (i, c) in batch.columns().iter().enumerate() {
            if array_leaf_flags.get(i).copied().unwrap_or(false) {
                if let Some(sa) = c.as_any().downcast_ref::<StringArray>() {
                    cols.push(BatchCol::JsonArrayUtf8(sa));
                    continue;
                }
            }
            cols.push(BatchCol::from_array(c.as_ref())?);
        }
        Some(Self {
            cols,
            col_map,
            resolved_cache: None,
            phys_complete_fields: None,
            json_string_parent_map: None,
            ocsf_json_col: None,
            version: OcsfVersion::V1_10,
            class_uid: 0,
            single_source_type: None,
            is_hot_logical: true,
        })
    }

    #[inline]
    fn is_phys_complete_field(&self, field: &str) -> bool {
        self.phys_complete_fields
            .is_some_and(|set| set.contains(field))
    }

    #[inline]
    fn col(&self, name: &str) -> Option<&BatchCol<'a>> {
        self.col_map.get(name).and_then(|&idx| self.cols.get(idx))
    }

    #[inline]
    fn field_is_string_backed(&self, field: &str) -> bool {
        if self.is_hot_logical {
            return self.col(field).is_some_and(BatchCol::is_string_backed);
        }
        if let Some(sys) = canonical_system_parquet_col(field) {
            return self.col(sys).is_some_and(BatchCol::is_string_backed);
        }
        if let Some(rf) = self.resolved_cache.and_then(|m| m.get(field)) {
            for cand in &rf.candidates {
                if let Some(c) = self.col(&cand.physical_path) {
                    return c.is_string_backed();
                }
            }
        }
        self.col(field).is_some_and(BatchCol::is_string_backed)
    }

    #[inline]
    fn event_time_ms(&self, r: usize) -> Option<i64> {
        self.col("event_time_ms")
            .and_then(|c| c.get_i64(r))
            .or_else(|| self.col("time").and_then(|c| c.get_i64(r)))
    }

    #[inline]
    fn tenant_id_cow(&self, r: usize) -> Option<Cow<'a, str>> {
        self.col("tenant_id").map(|c| c.get_str_cow(r))
    }

    #[inline]
    fn source_type_id(&self, r: usize) -> Option<u16> {
        self.col("source_type_id")
            .and_then(|c| c.get_i64(r))
            .and_then(|v| u16::try_from(v).ok())
    }

    #[inline]
    fn row_class_uid(&self, r: usize) -> u32 {
        self.col("class_uid")
            .and_then(|c| c.get_i64(r))
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(self.class_uid)
    }

    #[inline]
    fn row_source_type_cow(&self, r: usize) -> Option<Cow<'a, str>> {
        self.col("source_type")
            .map(|c| c.get_str_cow(r))
            .filter(|s| !s.is_empty())
            .or_else(|| self.single_source_type.map(Cow::Borrowed))
    }

    /// Lazily parse `_ocsf_json` / `unmapped_tail` / `unmapped` for row `r` at most once into
    /// `json_cache`, returning both the parsed JSON document and its [`JsonFallbackKind`].
    fn get_or_parse_json_with_kind<'j>(
        &self,
        r: usize,
        json_cache: &'j mut Option<Value>,
    ) -> Option<(&'j Value, JsonFallbackKind)> {
        let (idx, kind) = self.ocsf_json_col?;
        if json_cache.is_none() {
            let raw = self.cols.get(idx)?.get_str_cow(r);
            if raw.is_empty() {
                return None;
            }
            let parsed = crate::storage::json_depth::from_stored_str::<Value>(raw.as_ref()).ok()?;
            *json_cache = Some(parsed);
        }
        json_cache.as_ref().map(|v| (v, kind))
    }

    fn resolve_typed_cell(&self, field: &str, r: usize, json_cache: &mut Option<Value>) -> TypedCell {
        if self.is_hot_logical {
            if let Some(c) = self.col(field) {
                return c.get_typed_cell(r);
            }
            if let Some(sys) = canonical_system_parquet_col(field) {
                if let Some(c) = self.col(sys) {
                    return c.get_typed_cell(r);
                }
            }
            return TypedCell::Null;
        }

        if let Some(sys) = canonical_system_parquet_col(field) {
            if let Some(c) = self.col(sys) {
                return c.get_typed_cell(r);
            }
            if sys == "class_uid" && self.class_uid != 0 {
                return TypedCell::I64(self.class_uid as i64);
            }
            if sys == "ocsf_version" {
                return TypedCell::Str(self.version.as_str().to_string());
            }
            return TypedCell::Null;
        }
        if field == "metadata.uid" {
            if let Some(c) = self.col("metadata.uid") {
                let s = c.get_str_cow(r);
                if !s.is_empty() {
                    return TypedCell::Str(s.into_owned());
                }
            } else if let Some((doc, kind)) = self.get_or_parse_json_with_kind(r, json_cache) {
                if let Some(v) = json_get_path_for_kind(doc, kind, "metadata.uid") {
                    let s = json_value_to_canonical_string(v);
                    if !s.is_empty() {
                        return TypedCell::Str(s);
                    }
                }
            }
            return self
                .col("_id")
                .map_or(TypedCell::Null, |c| c.get_typed_cell(r));
        }
        if matches!(field, "_time" | "timestamp") {
            if let Some(c) = self.col(field) {
                return c.get_typed_cell(r);
            }
            if let Some(ms) = self.event_time_ms(r) {
                if let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ms) {
                    return TypedCell::Str(dt.to_rfc3339());
                }
            }
            return TypedCell::Null;
        }
        if field == "id" {
            if let Some(c) = self.col("id") {
                return c.get_typed_cell(r);
            }
            if let Some(c) = self.col("_id") {
                return c.get_typed_cell(r);
            }
        }

        // Direct physical column lookup fast path (covers 99% of OCSF promoted columns!).
        let rf_owned;
        let rf = if let Some(cached) = self.resolved_cache.and_then(|m| m.get(field)) {
            cached
        } else {
            rf_owned = CompatAdapter::resolve_field(
                field,
                self.version,
                self.class_uid,
                self.single_source_type,
            );
            &rf_owned
        };

        if self.is_phys_complete_field(field) && all_identity_unhinted_candidates(rf) {
            let mut saw_phys = false;
            let mut fallback_cell: Option<TypedCell> = None;
            for cand in &rf.candidates {
                if let Some(c) = self.col(&cand.physical_path) {
                    saw_phys = true;
                    let cell = c.get_typed_cell(r);
                    if !cell.is_null_or_empty_str() {
                        return cell;
                    }
                    if fallback_cell.is_none() {
                        fallback_cell = Some(cell);
                    }
                }
            }
            if saw_phys {
                return fallback_cell.unwrap_or(TypedCell::Null);
            }
            // All candidates were provably absent in this file -> NULL without touching JSON!
            return TypedCell::Null;
        }

        // Multi-candidate OCSF compat or JSON fallback path.
        let src = self.row_source_type_cow(r);
        let src_ref = src.as_deref();

        // Try direct typed cell on first matching identity physical candidate first to preserve
        // exact numeric/bool types!
        for cand in &rf.candidates {
            if matches!(cand.transform, ValueTransform::Identity) && cand.source_type_hint.is_none()
            {
                if let Some(c) = self.col(&cand.physical_path) {
                    let cell = c.get_typed_cell(r);
                    if !cell.is_null_or_empty_str() {
                        return cell;
                    }
                }
            }
        }

        let coalesced = rf.coalesce_with(src_ref, |phys| {
            self.col(phys).map(|c| c.get_str_cow(r).into_owned())
        });
        if !coalesced.is_empty() {
            return TypedCell::Str(coalesced);
        }

        // Check promoted parent JSON-encoded string column (e.g. `unmapped.authorization_info`).
        if let Some((parent_col, sub_path)) =
            self.json_string_parent_map.and_then(|m| m.get(field))
        {
            if let Some(c) = self.col(parent_col) {
                let raw = c.get_str_cow(r);
                if let Some(parsed) = try_parse_json_container_str(raw.as_ref()) {
                    let expand =
                        parent_col.starts_with("unmapped.") || parent_col.starts_with("ext.");
                    let vals = extract_json_leaf_strings(&parsed, sub_path, expand);
                    match vals.len() {
                        0 => {}
                        1 => return TypedCell::Str(vals.into_iter().next().unwrap()),
                        _ => return TypedCell::StrList(vals),
                    }
                }
            }
        }

        // Fallback to `_ocsf_json` / `unmapped_tail` / `unmapped`.
        if let Some((doc, kind)) = self.get_or_parse_json_with_kind(r, json_cache) {
            let vals = extract_json_values_for_kind(doc, kind, field);
            if vals.len() == 1 {
                return json_to_typed_cell(Some(&vals[0]));
            } else if vals.len() > 1 {
                let non_null: Vec<Value> = vals
                    .into_iter()
                    .filter(|v| !v.is_null())
                    .collect();
                return match non_null.len() {
                    0 => TypedCell::Null,
                    1 => json_to_typed_cell(Some(&non_null[0])),
                    _ => json_to_typed_cell(Some(&Value::Array(non_null))),
                };
            }
            if kind == JsonFallbackKind::FullOcsfJson {
                let compat = CompatAdapter::extract_values_from_json(
                    doc,
                    field,
                    self.version,
                    self.row_class_uid(r),
                    src_ref,
                );
                return match compat.len() {
                    0 => TypedCell::Null,
                    1 => TypedCell::Str(compat.into_iter().next().unwrap()),
                    _ => TypedCell::StrList(compat),
                };
            }
        }

        TypedCell::Null
    }

    fn resolve_f64(&self, field: &str, r: usize, json_cache: &mut Option<Value>) -> Option<f64> {
        if self.is_hot_logical {
            if let Some(c) = self.col(field) {
                return c.get_f64(r);
            }
        }
        if let Some(sys) = canonical_system_parquet_col(field) {
            if let Some(c) = self.col(sys) {
                return c.get_f64(r);
            }
        }
        if let Some(rf) = self.resolved_cache.and_then(|m| m.get(field)) {
            if self.is_phys_complete_field(field) && all_identity_unhinted_candidates(rf) {
                for cand in &rf.candidates {
                    if let Some(c) = self.col(&cand.physical_path) {
                        let v = c.get_f64(r);
                        if v.is_some() {
                            return v;
                        }
                    }
                }
                return None;
            }
        } else if let Some(c) = self.col(field) {
            return c.get_f64(r);
        }
        let cell = self.resolve_typed_cell(field, r, json_cache);
        cell_as_finite_f64(&cell)
    }

    fn resolve_str_cow(
        &self,
        field: &str,
        r: usize,
        json_cache: &mut Option<Value>,
    ) -> Cow<'a, str> {
        if self.is_hot_logical {
            if let Some(c) = self.col(field) {
                return c.get_str_cow(r);
            }
        }
        if let Some(sys) = canonical_system_parquet_col(field) {
            if let Some(c) = self.col(sys) {
                return c.get_str_cow(r);
            }
        }
        if let Some(rf) = self.resolved_cache.and_then(|m| m.get(field)) {
            if self.is_phys_complete_field(field) && all_identity_unhinted_candidates(rf) {
                for cand in &rf.candidates {
                    if let Some(c) = self.col(&cand.physical_path) {
                        let s = c.get_str_cow(r);
                        if !s.is_empty() {
                            return s;
                        }
                    }
                }
                return Cow::Borrowed("");
            }
        }
        let cell = self.resolve_typed_cell(field, r, json_cache);
        Cow::Owned(cell_to_canonical_string(&cell))
    }

    fn eval_filter_node(
        &self,
        node: &CiFilterNode,
        r: usize,
        json_cache: &mut Option<Value>,
    ) -> bool {
        match node {
            CiFilterNode::True => true,
            CiFilterNode::And(cs) => cs
                .iter()
                .all(|c| self.eval_filter_node(c, r, json_cache)),
            CiFilterNode::Or(cs) => cs
                .iter()
                .any(|c| self.eval_filter_node(c, r, json_cache)),
            CiFilterNode::Not(inner) => !self.eval_filter_node(inner, r, json_cache),
            CiFilterNode::Compare { field, op } => {
                if self.is_hot_logical {
                    if let Some(c) = self.col(field) {
                        return c.eval_ci_op(r, op);
                    }
                    return op.eval_str("");
                }
                if let Some((arr_path, sub_path)) = split_array_bracket_path(field) {
                    let mut elems_owned: Vec<Value> = Vec::new();
                    let col_opt = self.col(arr_path).or_else(|| {
                        CompatAdapter::is_bare_unmapped_fallback_eligible(arr_path)
                            .then(|| format!("unmapped.{arr_path}"))
                            .and_then(|u| self.col(&u))
                    });
                    if let Some(c) = col_opt {
                        let raw = c.get_str_cow(r);
                        if let Some(Value::Array(items)) = try_parse_json_container_str(raw.as_ref())
                        {
                            elems_owned = items;
                        }
                    }
                    if elems_owned.is_empty() {
                        if let Some((doc, kind)) = self.get_or_parse_json_with_kind(r, json_cache) {
                            let extracted = extract_json_values_for_kind(doc, kind, arr_path);
                            for elem in extracted {
                                match elem {
                                    Value::Array(items) => elems_owned.extend(items),
                                    Value::String(ref s) => {
                                        if let Some(Value::Array(items)) =
                                            try_parse_json_container_str(s)
                                        {
                                            elems_owned.extend(items);
                                        } else {
                                            elems_owned.push(elem);
                                        }
                                    }
                                    other => elems_owned.push(other),
                                }
                            }
                        }
                    }
                    if elems_owned.is_empty() {
                        return op.eval_str("");
                    }
                    let mut leaf_vals: Vec<String> = Vec::new();
                    for item in &elems_owned {
                        if sub_path.is_empty() {
                            leaf_vals.push(json_value_to_canonical_string(item));
                        } else {
                            leaf_vals.extend(extract_json_leaf_strings(item, sub_path, false));
                        }
                    }
                    if leaf_vals.is_empty() {
                        return op.eval_str("");
                    }
                    return if op.is_negated_neq() {
                        leaf_vals.iter().all(|v| op.eval_str(v))
                    } else {
                        leaf_vals.iter().any(|v| op.eval_str(v))
                    };
                }
                if let Some(sys) = canonical_system_parquet_col(field) {
                    if let Some(c) = self.col(sys) {
                        return c.eval_ci_op(r, op);
                    }
                    if sys == "class_uid" && self.class_uid != 0 {
                        return op.eval_typed_cell(TypedCellRef::I64(self.class_uid as i64));
                    }
                    if sys == "ocsf_version" {
                        return op.eval_str(self.version.as_str());
                    }
                    return op.eval_str("");
                }
                if let Some(rf) = self.resolved_cache.and_then(|m| m.get(field)) {
                    if self.is_phys_complete_field(field) && all_identity_unhinted_candidates(rf) {
                        let mut first_present: Option<&BatchCol<'a>> = None;
                        let mut present_count = 0usize;
                        for cand in &rf.candidates {
                            if let Some(c) = self.col(&cand.physical_path) {
                                if first_present.is_none() {
                                    first_present = Some(c);
                                }
                                present_count += 1;
                            }
                        }
                        if present_count == 0 {
                            return op.eval_str("");
                        }
                        if present_count == 1 {
                            return first_present.unwrap().eval_ci_op(r, op);
                        }
                    }
                }
                // Check promoted parent JSON-encoded string column (e.g. `unmapped.authorization_info`)
                // only when no direct physical candidate is populated on row `r` (mixed-shape P0-5!).
                let direct_non_empty_present = self
                    .resolved_cache
                    .and_then(|m| m.get(field))
                    .is_some_and(|rf| {
                        rf.candidates.iter().any(|cand| {
                            self.col(&cand.physical_path)
                                .is_some_and(|c| !c.get_typed_cell(r).is_null_or_empty_str())
                        })
                    });
                if !direct_non_empty_present {
                    if let Some((parent_col, sub_path)) =
                        self.json_string_parent_map.and_then(|m| m.get(field))
                    {
                        if let Some(c) = self.col(parent_col) {
                            let raw = c.get_str_cow(r);
                            if let Some(parsed) = try_parse_json_container_str(raw.as_ref()) {
                                let expand = parent_col == "unmapped"
                                    || parent_col.starts_with("unmapped.")
                                    || parent_col == "ext"
                                    || parent_col.starts_with("ext.");
                                let vals = extract_json_leaf_strings(&parsed, sub_path, expand);
                                if !vals.is_empty() {
                                    return if op.is_negated_neq() {
                                        vals.iter().all(|v| op.eval_str(v))
                                    } else {
                                        vals.iter().any(|v| op.eval_str(v))
                                    };
                                }
                            }
                        }
                    }
                }
                // Check multi-candidate / JSON fallback (including multi-valued arrays and
                // JSON-encoded strings inside `_ocsf_json` / `unmapped_tail` / `unmapped`!).
                if let Some((doc, kind)) = self.get_or_parse_json_with_kind(r, json_cache) {
                    let vals = extract_json_values_for_kind(doc, kind, field);
                    if vals.len() > 1 {
                        return if op.is_negated_neq() {
                            vals.iter()
                                .all(|v| op.eval_str(&json_value_to_canonical_string(v)))
                        } else {
                            vals.iter()
                                .any(|v| op.eval_str(&json_value_to_canonical_string(v)))
                        };
                    }
                }
                let cell = self.resolve_typed_cell(field, r, json_cache);
                if let TypedCell::Str(ref s) = cell {
                    if (field.starts_with("unmapped.")
                        || field.starts_with("ext.")
                        || CompatAdapter::is_bare_unmapped_fallback_eligible(field))
                        && s.starts_with('[')
                        && s.ends_with(']')
                    {
                        if let Some(elems) = try_parse_json_primitive_array_str(s) {
                            return if op.is_negated_neq() {
                                elems.iter().all(|v| op.eval_str(v)) && op.eval_str(s)
                            } else {
                                elems.iter().any(|v| op.eval_str(v)) || op.eval_str(s)
                            };
                        }
                    }
                }
                eval_typed_cell_ci_op(&cell, op)
            }
            CiFilterNode::Keyword {
                needle_lower,
                ac,
                glob_re,
            } => {
                if needle_lower.is_empty() {
                    return true;
                }
                let matches_str = |s: &str| -> bool {
                    if s.is_empty() {
                        return false;
                    }
                    if let Some(re) = glob_re {
                        re.is_match(s)
                    } else {
                        match ac {
                            Some(automaton) if s.is_ascii() => automaton.is_match(s),
                            _ => s.to_lowercase().contains(needle_lower.as_str()),
                        }
                    }
                };
                if let Some((doc, _)) = self.get_or_parse_json_with_kind(r, json_cache) {
                    if json_any_leaf_matches(doc, &matches_str) {
                        return true;
                    }
                }
                // Also check physical columns (handles Parquet without `_ocsf_json` or system fields,
                // excluding internal JSON & tenant/RBAC routing columns).
                for (name, &idx) in self.col_map {
                    if matches!(
                        name.as_str(),
                        "_ocsf_json"
                            | "unmapped_tail"
                            | "unmapped"
                            | "tenant_id"
                            | "source_type_id"
                    ) {
                        continue;
                    }
                    let cow = self.cols[idx].get_str_cow(r);
                    if matches_str(cow.as_ref()) {
                        return true;
                    }
                }
                false
            }
            CiFilterNode::ArrayElemMatch {
                array_path,
                predicates,
            } => {
                let mut items: Vec<Value> = Vec::new();
                let col_opt = self.col(array_path).or_else(|| {
                    CompatAdapter::is_bare_unmapped_fallback_eligible(array_path)
                        .then(|| format!("unmapped.{array_path}"))
                        .and_then(|u| self.col(&u))
                });
                if let Some(c) = col_opt {
                    let raw = c.get_str_cow(r);
                    if let Some(Value::Array(arr)) = try_parse_json_container_str(raw.as_ref()) {
                        items = arr;
                    }
                }
                if items.is_empty() {
                    let Some((doc, kind)) = self.get_or_parse_json_with_kind(r, json_cache) else {
                        return false;
                    };
                    items = match kind {
                        JsonFallbackKind::FullOcsfJson => {
                            extract_array_elems_owned(doc, array_path, None)
                        }
                        JsonFallbackKind::UnmappedTail | JsonFallbackKind::UnmappedObject => {
                            let target = array_path.strip_prefix("unmapped.").unwrap_or(array_path);
                            extract_array_elems_owned(doc, target, None)
                        }
                    };
                }
                if items.is_empty() {
                    return false;
                }
                items.iter().any(|elem| {
                    predicates.iter().all(|(sub, op)| {
                        if sub.is_empty() {
                            op.eval_str(&json_value_to_canonical_string(elem))
                        } else {
                            let sub_vals = extract_json_leaf_strings(elem, sub, false);
                            if sub_vals.is_empty() {
                                op.eval_str("")
                            } else if op.is_negated_neq() {
                                sub_vals.iter().all(|v| op.eval_str(v))
                            } else {
                                sub_vals.iter().any(|v| op.eval_str(v))
                            }
                        }
                    })
                })
            }
        }
    }

    /// Fail-closed row-level RBAC + class + time-range check for cold Parquet rows.
    #[inline]
    fn row_passes_cold_rbac_and_bounds(
        &self,
        r: usize,
        rbac: &RbacScope,
        class_uid_hint: Option<u32>,
        class_uid_set: Option<&ClassUidSet>,
        time_lo: Option<i64>,
        time_hi: Option<i64>,
    ) -> bool {
        // 1. Fail-closed tenant isolation.
        if rbac.tenant_id.is_some() {
            let Some(tid) = self.tenant_id_cow(r) else {
                return false;
            };
            if !rbac.allows_tenant(tid.as_ref()) {
                return false;
            }
        }
        // 2. Fail-closed source_type_id RBAC.
        if rbac.is_source_restricted() {
            let Some(st_id) = self.source_type_id(r) else {
                return false;
            };
            if !rbac.allows(st_id) {
                return false;
            }
        }
        // 3. Class UID hint & ClassUidSet.
        if class_uid_hint.is_some() || class_uid_set.is_some() {
            let cls = self.row_class_uid(r);
            if class_uid_hint.is_some_and(|h| cls != h) {
                return false;
            }
            if class_uid_set.is_some_and(|set| !set.matches(cls)) {
                return false;
            }
        }
        // 4. Time range bounds.
        if time_lo.is_some() || time_hi.is_some() {
            let Some(ts) = self.event_time_ms(r) else {
                return false;
            };
            if time_lo.is_some_and(|lo| ts < lo) || time_hi.is_some_and(|hi| ts > hi) {
                return false;
            }
        }
        true
    }
}

fn json_any_leaf_matches(val: &Value, pred: &dyn Fn(&str) -> bool) -> bool {
    match val {
        Value::Null => false,
        Value::String(s) => pred(s),
        Value::Bool(b) => pred(if *b { "true" } else { "false" }),
        Value::Number(n) => pred(&n.to_string()),
        Value::Array(items) => items.iter().any(|v| json_any_leaf_matches(v, pred)),
        Value::Object(map) => map.values().any(|v| json_any_leaf_matches(v, pred)),
    }
}

fn json_any_leaf_matches_excluding(
    val: &Value,
    prefix: &str,
    dropped: &HashSet<String>,
    overridden: &HashMap<String, TypedCell>,
    pred: &dyn Fn(&str) -> bool,
) -> bool {
    if !prefix.is_empty() && (dropped.contains(prefix) || overridden.contains_key(prefix)) {
        return false;
    }
    match val {
        Value::Null => false,
        Value::String(s) => pred(s),
        Value::Bool(b) => pred(if *b { "true" } else { "false" }),
        Value::Number(n) => pred(&n.to_string()),
        Value::Array(items) => items
            .iter()
            .any(|v| json_any_leaf_matches_excluding(v, prefix, dropped, overridden, pred)),
        Value::Object(map) => map.iter().any(|(k, v)| {
            let next = if prefix.is_empty() {
                k.clone()
            } else {
                format!("{prefix}.{k}")
            };
            json_any_leaf_matches_excluding(v, &next, dropped, overridden, pred)
        }),
    }
}

#[inline]
fn is_system_or_internal_fillnull_col(name: &str) -> bool {
    super::gear1::is_system_fillnull_excluded_col(name)
}

// ============================================================================
// 5. Row-Local Pre-Agg Prefix Evaluation (`Eval`/`Where`/`Rename`/`FillNull`/`Bin`/`Rex`)
// ============================================================================

struct CompiledPrefixStage {
    stage: PipeStage,
    compiled_where: Option<CiCompiledFilter>,
    compiled_rex: Option<(Arc<regex::Regex>, Vec<String>)>,
}

fn compile_prefix_stages(stages: &[PipeStage]) -> Result<Vec<CompiledPrefixStage>> {
    let mut out = Vec::with_capacity(stages.len());
    for s in stages {
        let compiled_where = match s {
            PipeStage::Where(expr) => Some(CiCompiledFilter::compile(expr)?),
            _ => None,
        };
        let compiled_rex = match s {
            PipeStage::Rex { pattern, .. } => {
                let re = compile_cached_rex_regex(pattern)?;
                let names = re.capture_names().flatten().map(str::to_string).collect();
                Some((re, names))
            }
            _ => None,
        };
        out.push(CompiledPrefixStage {
            stage: s.clone(),
            compiled_where,
            compiled_rex,
        });
    }
    Ok(out)
}

#[derive(Default)]
struct RowOverlay {
    values: HashMap<String, TypedCell>,
    dropped: HashSet<String>,
}

impl RowOverlay {
    fn clear(&mut self) {
        self.values.clear();
        self.dropped.clear();
    }

    fn resolve_cell(
        &self,
        field: &str,
        view: &ArrowBatchView<'_>,
        r: usize,
        json_cache: &mut Option<Value>,
    ) -> TypedCell {
        if let Some(v) = self.values.get(field) {
            return v.clone();
        }
        if self.dropped.contains(field) {
            return TypedCell::Null;
        }
        view.resolve_typed_cell(field, r, json_cache)
    }

    fn resolve_str(
        &self,
        field: &str,
        view: &ArrowBatchView<'_>,
        r: usize,
        json_cache: &mut Option<Value>,
    ) -> String {
        if let Some(v) = self.values.get(field) {
            return cell_to_canonical_string(v);
        }
        if self.dropped.contains(field) {
            return String::new();
        }
        view.resolve_str_cow(field, r, json_cache).into_owned()
    }

    fn resolve_f64(
        &self,
        field: &str,
        view: &ArrowBatchView<'_>,
        r: usize,
        json_cache: &mut Option<Value>,
    ) -> Option<f64> {
        if let Some(v) = self.values.get(field) {
            return cell_as_finite_f64(v);
        }
        if self.dropped.contains(field) {
            return None;
        }
        view.resolve_f64(field, r, json_cache)
    }

    fn eval_filter_node(
        &self,
        node: &CiFilterNode,
        view: &ArrowBatchView<'_>,
        r: usize,
        json_cache: &mut Option<Value>,
    ) -> bool {
        if self.values.is_empty() && self.dropped.is_empty() {
            return view.eval_filter_node(node, r, json_cache);
        }
        match node {
            CiFilterNode::True => true,
            CiFilterNode::And(cs) => cs
                .iter()
                .all(|c| self.eval_filter_node(c, view, r, json_cache)),
            CiFilterNode::Or(cs) => cs
                .iter()
                .any(|c| self.eval_filter_node(c, view, r, json_cache)),
            CiFilterNode::Not(inner) => !self.eval_filter_node(inner, view, r, json_cache),
            CiFilterNode::Compare { field, op } => {
                if self.values.contains_key(field) || self.dropped.contains(field) {
                    let cell = self.resolve_cell(field, view, r, json_cache);
                    eval_typed_cell_ci_op(&cell, op)
                } else {
                    view.eval_filter_node(node, r, json_cache)
                }
            }
            CiFilterNode::Keyword {
                needle_lower,
                ac,
                glob_re,
            } => {
                if needle_lower.is_empty() {
                    return true;
                }
                let matches_str = |s: &str| -> bool {
                    if s.is_empty() {
                        return false;
                    }
                    if let Some(re) = glob_re {
                        re.is_match(s)
                    } else {
                        match ac {
                            Some(automaton) if s.is_ascii() => automaton.is_match(s),
                            _ => s.to_lowercase().contains(needle_lower.as_str()),
                        }
                    }
                };
                for (k, v) in &self.values {
                    if matches!(k.as_str(), "tenant_id" | "source_type_id") {
                        continue;
                    }
                    match v {
                        TypedCell::StrList(items) => {
                            if items.iter().any(|item| matches_str(item)) {
                                return true;
                            }
                        }
                        _ => {
                            let s = cell_to_canonical_string(v);
                            if matches_str(&s) {
                                return true;
                            }
                        }
                    }
                }
                if let Some((doc, _)) = view.get_or_parse_json_with_kind(r, json_cache) {
                    if json_any_leaf_matches_excluding(
                        doc,
                        "",
                        &self.dropped,
                        &self.values,
                        &matches_str,
                    ) {
                        return true;
                    }
                }
                for (name, &idx) in view.col_map {
                    if matches!(
                        name.as_str(),
                        "_ocsf_json"
                            | "unmapped_tail"
                            | "unmapped"
                            | "tenant_id"
                            | "source_type_id"
                    ) || self.dropped.contains(name)
                        || self.values.contains_key(name)
                    {
                        continue;
                    }
                    let cow = view.cols[idx].get_str_cow(r);
                    if matches_str(cow.as_ref()) {
                        return true;
                    }
                }
                false
            }
            _ => view.eval_filter_node(node, r, json_cache),
        }
    }

    /// Apply pre-agg prefix stages to row `r`; returns `false` if filtered out by `Where`.
    fn apply_prefix(
        &mut self,
        prefix: &[CompiledPrefixStage],
        view: &ArrowBatchView<'_>,
        r: usize,
        json_cache: &mut Option<Value>,
    ) -> bool {
        self.clear();
        if prefix.is_empty() {
            return true;
        }
        let mut budget = EvalStringBudget::per_row();
        for ps in prefix {
            match &ps.stage {
                PipeStage::Where(_) => {
                    if let Some(ref cf) = ps.compiled_where {
                        if !self.eval_filter_node(&cf.root, view, r, json_cache) {
                            return false;
                        }
                    }
                }
                PipeStage::Eval { target, expr } => {
                    let val = expr.eval_to_json_value_with_budget(
                        &|f| {
                            if let Some(v) = self.values.get(f) {
                                cell_to_canonical_string(v)
                            } else if self.dropped.contains(f) {
                                String::new()
                            } else {
                                // Use a fresh local cache if needed (immutable borrow).
                                let mut tmp_json = None;
                                view.resolve_str_cow(f, r, &mut tmp_json).into_owned()
                            }
                        },
                        &mut budget,
                    );
                    self.dropped.remove(target);
                    self.values
                        .insert(target.clone(), json_to_typed_cell(Some(&val)));
                }
                PipeStage::Rename(pairs) => {
                    for (old, new) in pairs {
                        let cell = self.resolve_cell(old, view, r, json_cache);
                        if old != new {
                            self.values.remove(old);
                            self.dropped.insert(old.clone());
                        }
                        self.dropped.remove(new);
                        self.values.insert(new.clone(), cell);
                    }
                }
                PipeStage::DropColumns(cols) => {
                    for c in cols {
                        self.values.remove(c);
                        self.dropped.insert(c.clone());
                    }
                }
                PipeStage::FillNull { value, fields } => {
                    let num_fill = value
                        .trim()
                        .parse::<i64>()
                        .ok()
                        .map(TypedCell::I64)
                        .or_else(|| parse_finite_f64(value).map(TypedCell::F64));
                    let str_fill = TypedCell::Str(value.clone());
                    let target_fields: Vec<String> = if fields.is_empty() {
                        let mut active: BTreeSet<String> = BTreeSet::new();
                        if let Some(rc) = view.resolved_cache {
                            for k in rc.keys() {
                                if !is_system_or_internal_fillnull_col(k)
                                    && !self.dropped.contains(k)
                                {
                                    active.insert(k.clone());
                                }
                            }
                        }
                        for k in view.col_map.keys() {
                            if !is_system_or_internal_fillnull_col(k) && !self.dropped.contains(k) {
                                active.insert(k.clone());
                            }
                        }
                        for k in self.values.keys() {
                            if !is_system_or_internal_fillnull_col(k) && !self.dropped.contains(k) {
                                active.insert(k.clone());
                            }
                        }
                        active.into_iter().collect()
                    } else {
                        fields.clone()
                    };
                    for f in target_fields {
                        let cur = self.resolve_cell(&f, view, r, json_cache);
                        if cur.is_null_or_empty_str() {
                            let is_str_col = matches!(cur, TypedCell::Str(_))
                                || view.field_is_string_backed(&f);
                            let fill_cell = if is_str_col {
                                str_fill.clone()
                            } else {
                                num_fill.clone().unwrap_or_else(|| str_fill.clone())
                            };
                            self.dropped.remove(&f);
                            self.values.insert(f, fill_cell);
                        }
                    }
                }
                PipeStage::Bin { field, span, alias } => {
                    let out_col = alias.clone().unwrap_or_else(|| match span {
                        BinSpec::TimeMs(_)
                            if matches!(
                                field.as_str(),
                                "event_time_ms" | "time" | "_time" | "timestamp"
                            ) =>
                        {
                            "time_bucket".to_string()
                        }
                        _ => field.clone(),
                    });
                    let src_cell = self.resolve_cell(field, view, r, json_cache);
                    let binned = compute_bin_cell(Some(&src_cell), *span);
                    self.dropped.remove(&out_col);
                    self.values.insert(out_col, binned);
                }
                PipeStage::Rex {
                    field,
                    sed_replacement,
                    max_match,
                    ..
                } => {
                    if let Some((ref re, ref names)) = ps.compiled_rex {
                        let src = self.resolve_str(field, view, r, json_cache);
                        if let Some(repl) = sed_replacement {
                            let cell = match bounded_rex_sed_replace(re, &src, repl, &mut budget) {
                                Some(s) => TypedCell::Str(s),
                                None => TypedCell::Null,
                            };
                            self.dropped.remove(field);
                            self.values.insert(field.clone(), cell);
                        } else if names.is_empty() {
                            let cell = eval_rex_unnamed(re, &src, *max_match, &mut budget);
                            self.dropped.remove("rex_matches");
                            self.values.insert("rex_matches".to_string(), cell);
                        } else {
                            let extracted = eval_rex_named(re, names, &src, *max_match, &mut budget);
                            for (name, cell) in names.iter().zip(extracted.into_iter()) {
                                self.dropped.remove(name);
                                self.values.insert(name.clone(), cell);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        true
    }
}

fn compute_bin_cell(cell: Option<&TypedCell>, span: BinSpec) -> TypedCell {
    match span {
        BinSpec::TimeMs(span_ms) => {
            if span_ms <= 0 {
                return TypedCell::Null;
            }
            let ts_ms = cell.and_then(|c| match c {
                TypedCell::I64(v) => Some(*v),
                TypedCell::U64(v) => i64::try_from(*v).ok(),
                TypedCell::F64(v) if v.is_finite() => Some(*v as i64),
                TypedCell::Str(s) => s
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .or_else(|| DateTime::parse_from_rfc3339(s.trim()).ok().map(|dt| dt.timestamp_millis())),
                _ => None,
            });
            let Some(ms) = ts_ms else {
                return TypedCell::Null;
            };
            let bucket = ms.div_euclid(span_ms).saturating_mul(span_ms);
            DateTime::<Utc>::from_timestamp_millis(bucket)
                .map_or(TypedCell::I64(bucket), |dt| TypedCell::Str(dt.to_rfc3339()))
        }
        BinSpec::Numeric(span_n) => {
            if !span_n.is_finite() || span_n <= 0.0 {
                return TypedCell::Null;
            }
            let Some(v) = cell.and_then(cell_as_finite_f64) else {
                return TypedCell::Null;
            };
            let b = (v / span_n).floor() * span_n;
            f64_to_compact_cell(b)
        }
    }
}

fn eval_rex_unnamed(
    re: &regex::Regex,
    src: &str,
    max_match: usize,
    budget: &mut EvalStringBudget,
) -> TypedCell {
    let limit = if max_match <= 1 {
        GEAR1_REX_MAX_MATCHES
    } else {
        max_match.min(GEAR1_REX_MAX_MATCHES)
    };
    let mut matches = Vec::new();
    let mut remaining = budget.remaining();
    for caps in re.captures_iter(src).take(limit) {
        let Some(m) = caps.get(1).or_else(|| caps.get(0)) else {
            continue;
        };
        let cost = m.as_str().len().saturating_add(24);
        if cost > remaining {
            break;
        }
        remaining -= cost;
        matches.push(m.as_str().to_owned());
    }
    TypedCell::StrList(matches)
}

fn eval_rex_named(
    re: &regex::Regex,
    names: &[String],
    src: &str,
    max_match: usize,
    budget: &mut EvalStringBudget,
) -> Vec<TypedCell> {
    if max_match == 1 {
        let caps = re.captures(src);
        let mut out = Vec::with_capacity(names.len());
        let mut remaining = budget.remaining();
        for name in names {
            let text = caps
                .as_ref()
                .and_then(|c| c.name(name.as_str()))
                .map_or("", |m| m.as_str());
            if text.len() <= remaining {
                remaining -= text.len();
                out.push(TypedCell::Str(text.to_owned()));
            } else {
                out.push(TypedCell::Str(String::new()));
            }
        }
        return out;
    }
    let limit = if max_match == 0 {
        GEAR1_REX_MAX_MATCHES
    } else {
        max_match.min(GEAR1_REX_MAX_MATCHES)
    };
    let mut per_name: Vec<Vec<String>> = vec![Vec::new(); names.len()];
    let mut remaining = budget.remaining();
    for caps in re.captures_iter(src).take(limit) {
        for (i, name) in names.iter().enumerate() {
            if let Some(m) = caps.name(name) {
                let s = m.as_str();
                let cost = s.len().saturating_add(24);
                if cost <= remaining {
                    remaining -= cost;
                    per_name[i].push(s.to_owned());
                }
            }
        }
    }
    per_name
        .into_iter()
        .map(|mut vals| match vals.len() {
            0 => TypedCell::Str(String::new()),
            1 => TypedCell::Str(vals.pop().unwrap()),
            _ => TypedCell::StrList(vals),
        })
        .collect()
}

// ============================================================================
// 6. Associative AggSlot Engine (Reusing gear1_dc + gear1_ext_aggs)
// ============================================================================

#[inline]
fn unwrap_filtered_agg(func: &AggFunc) -> &AggFunc {
    match func {
        AggFunc::Filtered { inner, .. } => unwrap_filtered_agg(inner),
        other => other,
    }
}

#[inline]
fn agg_needs_dc_interner(func: &AggFunc) -> bool {
    matches!(
        unwrap_filtered_agg(func),
        AggFunc::DistinctCount(_)
            | AggFunc::EvalArg {
                kind: EvalAggKind::DistinctCount,
                ..
            }
    )
}

#[inline]
fn agg_needs_val_interner(func: &AggFunc) -> bool {
    matches!(
        unwrap_filtered_agg(func),
        AggFunc::Values(_)
            | AggFunc::List(_)
            | AggFunc::EvalArg {
                kind: EvalAggKind::Values | EvalAggKind::List,
                ..
            }
    )
}

#[derive(Debug, Clone)]
enum ColdAggSlot {
    Count(u64),
    CountField(u64),
    Sum(f64),
    Avg { sum: f64, count: u64 },
    Min(Option<TypedCell>),
    Max(Option<TypedCell>),
    /// Exact distinct count backed by `ShardedStringInterner` + `CompactU32DistinctSet` (`gear1_dc`).
    Distinct(CompactU32DistinctSet),
    /// `1 KiB` HyperLogLog++ sketch (`gear1_dc::HllSketch`).
    EstDistinct(HllSketch),
    Earliest(Option<(i64, u64, TypedCell)>),
    Latest(Option<(i64, u64, TypedCell)>),
    First(Option<(u64, TypedCell)>),
    Last(Option<(u64, TypedCell)>),
    Stdev(WelfordVariance),
    Var(WelfordVariance),
    Range(RangeState),
    Values(BoundedStringSeq),
    List(BoundedStringSeq),
    Percentile(Box<BoundedDdSketch>),
}

impl ColdAggSlot {
    fn new(func: &AggFunc, use_val_interner: bool) -> Self {
        match unwrap_filtered_agg(func) {
            AggFunc::Count | AggFunc::CountEval(_) | AggFunc::CountEvalExpr(_) => Self::Count(0),
            AggFunc::CountField(_) => Self::CountField(0),
            AggFunc::Sum(_) => Self::Sum(0.0),
            AggFunc::Avg(_) => Self::Avg { sum: 0.0, count: 0 },
            AggFunc::Min(_) => Self::Min(None),
            AggFunc::Max(_) => Self::Max(None),
            AggFunc::DistinctCount(_) => Self::Distinct(CompactU32DistinctSet::new()),
            AggFunc::EstDistinctCount(_) => Self::EstDistinct(HllSketch::new()),
            AggFunc::Earliest(_) => Self::Earliest(None),
            AggFunc::Latest(_) => Self::Latest(None),
            AggFunc::First(_) => Self::First(None),
            AggFunc::Last(_) => Self::Last(None),
            AggFunc::Stdev(_) => Self::Stdev(WelfordVariance::new()),
            AggFunc::Var(_) => Self::Var(WelfordVariance::new()),
            AggFunc::Range(_) => Self::Range(RangeState::new()),
            AggFunc::Values(_) => {
                if use_val_interner {
                    Self::Values(BoundedStringSeq::new_interned(true))
                } else {
                    Self::Values(BoundedStringSeq::new_direct(true))
                }
            }
            AggFunc::List(_) => {
                if use_val_interner {
                    Self::List(BoundedStringSeq::new_interned(false))
                } else {
                    Self::List(BoundedStringSeq::new_direct(false))
                }
            }
            AggFunc::Median(_) => Self::Percentile(Box::new(BoundedDdSketch::new(5000))),
            AggFunc::Percentile(_, p_x100) => {
                Self::Percentile(Box::new(BoundedDdSketch::new(*p_x100)))
            }
            AggFunc::EvalArg { kind, .. } => match kind {
                EvalAggKind::CountField => Self::CountField(0),
                EvalAggKind::Sum => Self::Sum(0.0),
                EvalAggKind::Avg => Self::Avg { sum: 0.0, count: 0 },
                EvalAggKind::Min => Self::Min(None),
                EvalAggKind::Max => Self::Max(None),
                EvalAggKind::DistinctCount => Self::Distinct(CompactU32DistinctSet::new()),
                EvalAggKind::EstDistinctCount => Self::EstDistinct(HllSketch::new()),
                EvalAggKind::Earliest => Self::Earliest(None),
                EvalAggKind::Latest => Self::Latest(None),
                EvalAggKind::First => Self::First(None),
                EvalAggKind::Last => Self::Last(None),
                EvalAggKind::Stdev => Self::Stdev(WelfordVariance::new()),
                EvalAggKind::Var => Self::Var(WelfordVariance::new()),
                EvalAggKind::Range => Self::Range(RangeState::new()),
                EvalAggKind::Values => {
                    if use_val_interner {
                        Self::Values(BoundedStringSeq::new_interned(true))
                    } else {
                        Self::Values(BoundedStringSeq::new_direct(true))
                    }
                }
                EvalAggKind::List => {
                    if use_val_interner {
                        Self::List(BoundedStringSeq::new_interned(false))
                    } else {
                        Self::List(BoundedStringSeq::new_direct(false))
                    }
                }
                EvalAggKind::Median => Self::Percentile(Box::new(BoundedDdSketch::new(5000))),
                EvalAggKind::Percentile(p) => Self::Percentile(Box::new(BoundedDdSketch::new(*p))),
            },
            AggFunc::Filtered { .. } => unreachable!(),
        }
    }

    fn base_alloc_bytes(&self) -> usize {
        match self {
            Self::EstDistinct(_) => HllSketch::HEAP_BYTES,
            Self::Percentile(_) => std::mem::size_of::<BoundedDdSketch>(),
            _ => 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_from_cell(
        &mut self,
        cell: TypedCell,
        ts_ms: i64,
        row_ord: u64,
        dc_interner: Option<&ShardedStringInterner>,
        val_interner: Option<&ReversibleShardedInterner>,
        budget: &Gear1ByteBudget,
    ) -> bool {
        match self {
            Self::Count(c) | Self::CountField(c) => {
                if cell_is_non_empty_for_count_field(&cell) {
                    *c += 1;
                }
            }
            Self::Sum(s) => {
                if let Some(v) = cell_as_finite_f64(&cell) {
                    *s += v;
                }
            }
            Self::Avg { sum, count } => {
                if let Some(v) = cell_as_finite_f64(&cell) {
                    *sum += v;
                    *count += 1;
                }
            }
            Self::Min(cur) => {
                if !cell.is_null_or_empty_str() {
                    match cur {
                        None => {
                            if !budget.charge(cell_heap_bytes(&cell)) {
                                return false;
                            }
                            *cur = Some(cell);
                        }
                        Some(prev) => {
                            if cell.cmp_sort(prev, false) == CmpOrdering::Less {
                                let delta = cell_heap_bytes(&cell)
                                    .saturating_sub(cell_heap_bytes(prev));
                                if !budget.charge(delta) {
                                    return false;
                                }
                                *prev = cell;
                            }
                        }
                    }
                }
            }
            Self::Max(cur) => {
                if !cell.is_null_or_empty_str() {
                    match cur {
                        None => {
                            if !budget.charge(cell_heap_bytes(&cell)) {
                                return false;
                            }
                            *cur = Some(cell);
                        }
                        Some(prev) => {
                            if cell.cmp_sort(prev, false) == CmpOrdering::Greater {
                                let delta = cell_heap_bytes(&cell)
                                    .saturating_sub(cell_heap_bytes(prev));
                                if !budget.charge(delta) {
                                    return false;
                                }
                                *prev = cell;
                            }
                        }
                    }
                }
            }
            Self::Distinct(set) => {
                if !cell.is_null_or_empty_str() {
                    let s = cell_to_canonical_string(&cell);
                    if !s.is_empty() {
                        let Some(int) = dc_interner else {
                            return false;
                        };
                        let Some(id) = int.intern_one(&s) else {
                            return false;
                        };
                        if id != EMPTY_STR_INTERN_ID {
                            let before = set.estimated_heap_bytes();
                            if set.insert(id) {
                                let after = set.estimated_heap_bytes();
                                if !budget.charge(after.saturating_sub(before)) {
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
            Self::EstDistinct(hll) => {
                if !cell.is_null_or_empty_str() {
                    let s = cell_to_canonical_string(&cell);
                    if !s.is_empty() {
                        hll.insert_bytes(s.as_bytes());
                    }
                }
            }
            Self::Earliest(cur) => {
                if !cell.is_null_or_empty_str() {
                    let wins = match cur {
                        None => true,
                        Some((ct, co, _)) => ts_ms < *ct || (ts_ms == *ct && row_ord < *co),
                    };
                    if wins {
                        let prev_b = cur.as_ref().map_or(0, |(_, _, p)| cell_heap_bytes(p));
                        if !budget.charge(cell_heap_bytes(&cell).saturating_sub(prev_b)) {
                            return false;
                        }
                        *cur = Some((ts_ms, row_ord, cell));
                    }
                }
            }
            Self::Latest(cur) => {
                if !cell.is_null_or_empty_str() {
                    let wins = match cur {
                        None => true,
                        Some((ct, co, _)) => ts_ms > *ct || (ts_ms == *ct && row_ord > *co),
                    };
                    if wins {
                        let prev_b = cur.as_ref().map_or(0, |(_, _, p)| cell_heap_bytes(p));
                        if !budget.charge(cell_heap_bytes(&cell).saturating_sub(prev_b)) {
                            return false;
                        }
                        *cur = Some((ts_ms, row_ord, cell));
                    }
                }
            }
            Self::First(cur) => {
                if !cell.is_null_or_empty_str() {
                    let wins = match cur {
                        None => true,
                        Some((co, _)) => row_ord < *co,
                    };
                    if wins {
                        let prev_b = cur.as_ref().map_or(0, |(_, p)| cell_heap_bytes(p));
                        if !budget.charge(cell_heap_bytes(&cell).saturating_sub(prev_b)) {
                            return false;
                        }
                        *cur = Some((row_ord, cell));
                    }
                }
            }
            Self::Last(cur) => {
                if !cell.is_null_or_empty_str() {
                    let wins = match cur {
                        None => true,
                        Some((co, _)) => row_ord > *co,
                    };
                    if wins {
                        let prev_b = cur.as_ref().map_or(0, |(_, p)| cell_heap_bytes(p));
                        if !budget.charge(cell_heap_bytes(&cell).saturating_sub(prev_b)) {
                            return false;
                        }
                        *cur = Some((row_ord, cell));
                    }
                }
            }
            Self::Stdev(w) | Self::Var(w) => {
                if let Some(v) = cell_as_finite_f64(&cell) {
                    w.update(v);
                }
            }
            Self::Range(rg) => {
                if let Some(v) = cell_as_finite_f64(&cell) {
                    rg.update(v);
                }
            }
            Self::Values(seq) | Self::List(seq) => match cell {
                TypedCell::StrList(items) => {
                    for s in items {
                        if !s.is_empty() {
                            let Some(delta) = seq.push_str(&s, val_interner) else {
                                return false;
                            };
                            if !budget.charge(delta) {
                                return false;
                            }
                        }
                    }
                }
                other if !other.is_null_or_empty_str() => {
                    let s = cell_to_canonical_string(&other);
                    if !s.is_empty() {
                        let Some(delta) = seq.push_str(&s, val_interner) else {
                            return false;
                        };
                        if !budget.charge(delta) {
                            return false;
                        }
                    }
                }
                _ => {}
            },
            Self::Percentile(sk) => {
                if let Some(v) = cell_as_finite_f64(&cell) {
                    let before = sk.estimated_heap_bytes();
                    sk.update(v);
                    if sk.is_overflowed() {
                        return false;
                    }
                    let after = sk.estimated_heap_bytes();
                    if !budget.charge(after.saturating_sub(before)) {
                        return false;
                    }
                }
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn update_row(
        &mut self,
        func: &AggFunc,
        compiled_filter: Option<&CiCompiledFilter>,
        view: &ArrowBatchView<'_>,
        overlay: &RowOverlay,
        r: usize,
        row_ord: u64,
        json_cache: &mut Option<Value>,
        eval_budget: &mut EvalStringBudget,
        dc_interner: Option<&ShardedStringInterner>,
        val_interner: Option<&ReversibleShardedInterner>,
        budget: &Gear1ByteBudget,
    ) -> bool {
        if let AggFunc::Filtered { inner, .. } = func {
            if let Some(cf) = compiled_filter {
                if !overlay.eval_filter_node(&cf.root, view, r, json_cache) {
                    return true;
                }
            }
            return self.update_row(
                inner,
                None,
                view,
                overlay,
                r,
                row_ord,
                json_cache,
                eval_budget,
                dc_interner,
                val_interner,
                budget,
            );
        }
        if let AggFunc::EvalArg { kind, expr } = func {
            let val = expr.eval_to_json_value_with_budget(
                &|f| {
                    let mut tmp = None;
                    overlay.resolve_str(f, view, r, &mut tmp)
                },
                eval_budget,
            );
            let cell = json_to_typed_cell(Some(&val));
            let ts_ms = if matches!(kind, EvalAggKind::Earliest | EvalAggKind::Latest) {
                view.event_time_ms(r).unwrap_or(0)
            } else {
                0
            };
            return self.update_from_cell(cell, ts_ms, row_ord, dc_interner, val_interner, budget);
        }
        match (self, func) {
            (Self::Count(c), AggFunc::Count) => {
                *c += 1;
                true
            }
            (Self::Count(c), AggFunc::CountEval(_)) => {
                if let Some(cf) = compiled_filter {
                    if overlay.eval_filter_node(&cf.root, view, r, json_cache) {
                        *c += 1;
                    }
                }
                true
            }
            (Self::Count(c), AggFunc::CountEvalExpr(expr)) => {
                if expr.eval_to_bool_with_budget(
                    &|f| {
                        let mut tmp = None;
                        overlay.resolve_str(f, view, r, &mut tmp)
                    },
                    eval_budget,
                ) {
                    *c += 1;
                }
                true
            }
            (Self::CountField(c), AggFunc::CountField(f)) => {
                let cell = overlay.resolve_cell(f, view, r, json_cache);
                if cell_is_non_empty_for_count_field(&cell) {
                    *c += 1;
                }
                true
            }
            (Self::Sum(s), AggFunc::Sum(f)) => {
                if let Some(v) = overlay.resolve_f64(f, view, r, json_cache) {
                    *s += v;
                }
                true
            }
            (Self::Avg { sum, count }, AggFunc::Avg(f)) => {
                if let Some(v) = overlay.resolve_f64(f, view, r, json_cache) {
                    *sum += v;
                    *count += 1;
                }
                true
            }
            (Self::Stdev(w), AggFunc::Stdev(f)) | (Self::Var(w), AggFunc::Var(f)) => {
                if let Some(v) = overlay.resolve_f64(f, view, r, json_cache) {
                    w.update(v);
                }
                true
            }
            (Self::Range(rg), AggFunc::Range(f)) => {
                if let Some(v) = overlay.resolve_f64(f, view, r, json_cache) {
                    rg.update(v);
                }
                true
            }
            (Self::Percentile(sk), AggFunc::Median(f))
            | (Self::Percentile(sk), AggFunc::Percentile(f, _)) => {
                if let Some(v) = overlay.resolve_f64(f, view, r, json_cache) {
                    let before = sk.estimated_heap_bytes();
                    sk.update(v);
                    if sk.is_overflowed() {
                        return false;
                    }
                    let after = sk.estimated_heap_bytes();
                    if !budget.charge(after.saturating_sub(before)) {
                        return false;
                    }
                }
                true
            }
            (Self::Distinct(set), AggFunc::DistinctCount(f)) => {
                let s = overlay.resolve_str(f, view, r, json_cache);
                if !s.is_empty() {
                    let Some(int) = dc_interner else {
                        return false;
                    };
                    let Some(id) = int.intern_one(&s) else {
                        return false;
                    };
                    if id != EMPTY_STR_INTERN_ID {
                        let before = set.estimated_heap_bytes();
                        if set.insert(id) {
                            let after = set.estimated_heap_bytes();
                            if !budget.charge(after.saturating_sub(before)) {
                                return false;
                            }
                        }
                    }
                }
                true
            }
            (Self::EstDistinct(hll), AggFunc::EstDistinctCount(f)) => {
                let s = overlay.resolve_str(f, view, r, json_cache);
                if !s.is_empty() {
                    hll.insert_bytes(s.as_bytes());
                }
                true
            }
            (slot, AggFunc::Min(f))
            | (slot, AggFunc::Max(f))
            | (slot, AggFunc::First(f))
            | (slot, AggFunc::Last(f))
            | (slot, AggFunc::Values(f))
            | (slot, AggFunc::List(f)) => {
                let cell = overlay.resolve_cell(f, view, r, json_cache);
                slot.update_from_cell(cell, 0, row_ord, dc_interner, val_interner, budget)
            }
            (slot, AggFunc::Earliest(f)) | (slot, AggFunc::Latest(f)) => {
                let ts_ms = view.event_time_ms(r).unwrap_or(0);
                let cell = overlay.resolve_cell(f, view, r, json_cache);
                slot.update_from_cell(cell, ts_ms, row_ord, dc_interner, val_interner, budget)
            }
            _ => true,
        }
    }

    fn finalize(self, val_interner: Option<&ReversibleShardedInterner>) -> TypedCell {
        match self {
            Self::Count(c) | Self::CountField(c) => TypedCell::I64(c as i64),
            Self::Sum(s) => TypedCell::F64(s),
            Self::Avg { sum, count } => {
                TypedCell::F64(if count == 0 { 0.0 } else { sum / count as f64 })
            }
            Self::Min(opt) | Self::Max(opt) => opt.unwrap_or(TypedCell::Null),
            Self::Earliest(opt) | Self::Latest(opt) => opt.map_or(TypedCell::Null, |(_, _, c)| c),
            Self::First(opt) | Self::Last(opt) => opt.map_or(TypedCell::Null, |(_, c)| c),
            Self::Stdev(w) => w.stdev_pop().map_or(TypedCell::Null, TypedCell::F64),
            Self::Var(w) => w.var_pop().map_or(TypedCell::Null, TypedCell::F64),
            Self::Range(rg) => rg.finalize().map_or(TypedCell::Null, f64_to_compact_cell),
            Self::Values(seq) | Self::List(seq) => TypedCell::StrList(seq.finalize(val_interner)),
            Self::Percentile(sk) => sk.quantile().map_or(TypedCell::Null, f64_to_compact_cell),
            Self::Distinct(set) => TypedCell::I64(set.len() as i64),
            Self::EstDistinct(hll) => TypedCell::I64(hll.estimate() as i64),
        }
    }
}

fn compile_agg_filters(aggs: &[AggSpec]) -> Result<Vec<Option<CiCompiledFilter>>> {
    aggs.iter()
        .map(|a| match &a.func {
            AggFunc::CountEval(expr) | AggFunc::Filtered { filter: expr, .. } => {
                Ok(Some(CiCompiledFilter::compile(expr)?))
            }
            _ => Ok(None),
        })
        .collect()
}

// ============================================================================
// 7. Trailing Post-Agg / Post-Head Stage Pipeline
// ============================================================================

fn apply_trailing_stages_columnar(
    mut cols: Vec<String>,
    rows: Vec<Vec<TypedCell>>,
    trailing: &[PipeStage],
    result_limit: usize,
) -> Result<Option<(ColumnarResultTable, bool)>> {
    let mut rows: Vec<(Vec<TypedCell>, EvalStringBudget)> = rows
        .into_iter()
        .map(|row| (row, EvalStringBudget::per_row()))
        .collect();
    let post_budget = Arc::new(Gear1ByteBudget::new(configured_post_agg_budget_bytes()));
    let mut synthetic = SyntheticCells::per_query();
    let max_values_list_bytes = configured_values_list_finalize_max_bytes();
    let max_groups = configured_gear1_max_groups();
    let mut post_truncated = false;

    for stage in trailing {
        match stage {
            PipeStage::Where(expr) => {
                let cf = CiCompiledFilter::compile(expr)?;
                let col_idx_map: HashMap<&str, usize> = cols
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (c.as_str(), i))
                    .collect();
                rows.retain(|(row, _)| {
                    cf.eval_typed_row(&col_idx_map, row.len(), &|i| cell_as_ref(&row[i]))
                });
            }
            PipeStage::Eval { target, expr } => {
                let target_idx = if let Some(pos) = cols.iter().position(|c| c == target) {
                    pos
                } else {
                    let pos = cols.len();
                    cols.push(target.clone());
                    for (row, _) in &mut rows {
                        row.push(TypedCell::Null);
                    }
                    pos
                };
                for (row, budget) in &mut rows {
                    let val = expr.eval_to_json_value_with_budget(
                        &|f| {
                            cols.iter()
                                .position(|c| c == f)
                                .map(|i| cell_to_canonical_string(&row[i]))
                                .unwrap_or_default()
                        },
                        budget,
                    );
                    let cell = json_to_typed_cell(Some(&val));
                    if !post_budget.charge(typed_cell_heap_bytes(&cell)) {
                        return Ok(None);
                    }
                    row[target_idx] = cell;
                }
            }
            PipeStage::Rename(pairs) => {
                let mut rename_map: BTreeMap<&str, &str> = BTreeMap::new();
                let mut overwritten: BTreeSet<&str> = BTreeSet::new();
                for (old, new) in pairs {
                    rename_map.insert(old.as_str(), new.as_str());
                    if old != new {
                        overwritten.insert(new.as_str());
                    }
                }
                let mut kept: Vec<(String, usize)> = Vec::with_capacity(cols.len());
                for (idx, c) in cols.iter().enumerate() {
                    if let Some(&new_name) = rename_map.get(c.as_str()) {
                        if let Some(slot) = kept.iter_mut().find(|(n, _)| n == new_name) {
                            slot.1 = idx;
                        } else {
                            kept.push((new_name.to_string(), idx));
                        }
                    } else if overwritten.contains(c.as_str()) {
                        continue;
                    } else if !kept.iter().any(|(n, _)| n == c) {
                        kept.push((c.clone(), idx));
                    }
                }
                let next_cols: Vec<String> = kept.iter().map(|(n, _)| n.clone()).collect();
                let src_idxs: Vec<usize> = kept.iter().map(|(_, i)| *i).collect();
                rows = rows
                    .into_iter()
                    .map(|(row, budget)| {
                        (src_idxs.iter().map(|&i| row[i].clone()).collect(), budget)
                    })
                    .collect();
                cols = next_cols;
            }
            PipeStage::DropColumns(drop_cols) => {
                let drop_set: HashSet<&str> = drop_cols.iter().map(String::as_str).collect();
                let keep: Vec<usize> = cols
                    .iter()
                    .enumerate()
                    .filter_map(|(i, c)| (!drop_set.contains(c.as_str())).then_some(i))
                    .collect();
                cols = keep.iter().map(|&i| cols[i].clone()).collect();
                rows = rows
                    .into_iter()
                    .map(|(row, budget)| (keep.iter().map(|&i| row[i].clone()).collect(), budget))
                    .collect();
            }
            PipeStage::FillNull { value, fields } => {
                let num_fill = value
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .map(TypedCell::I64)
                    .or_else(|| parse_finite_f64(value).map(TypedCell::F64));
                let free = synthetic.take_free(if fields.is_empty() { cols.len() } else { fields.len() });
                let new_cols = fields.iter().skip(free).filter(|f| !cols.contains(f)).count();
                if !post_budget.charge(SyntheticCells::slot_bytes(rows.len(), new_cols)) {
                    return Ok(None);
                }
                let target_indices: Vec<usize> = if fields.is_empty() {
                    cols.iter()
                        .enumerate()
                        .filter_map(|(i, c)| {
                            (!is_system_or_internal_fillnull_col(c.as_str())).then_some(i)
                        })
                        .collect()
                } else {
                    let mut idxs = Vec::with_capacity(fields.len());
                    for f in fields {
                        if let Some(pos) = cols.iter().position(|c| c == f) {
                            idxs.push(pos);
                        } else {
                            let pos = cols.len();
                            cols.push(f.clone());
                            for (row, _) in &mut rows {
                                row.push(TypedCell::Null);
                            }
                            idxs.push(pos);
                        }
                    }
                    idxs
                };
                for (n, ci) in target_indices.into_iter().enumerate() {
                    let saw_non_num = rows.iter().any(|(r, _)| {
                        matches!(
                            r[ci],
                            TypedCell::Str(_)
                                | TypedCell::StrList(_)
                                | TypedCell::JsonArray(_)
                                | TypedCell::Bool(_)
                        )
                    });
                    let fill_cell = if !saw_non_num {
                        num_fill
                            .clone()
                            .unwrap_or_else(|| TypedCell::Str(value.clone()))
                    } else {
                        TypedCell::Str(value.clone())
                    };
                    let fill_bytes =
                        SyntheticCells::text_bytes(n < free, typed_cell_heap_bytes(&fill_cell));
                    for (row, _) in &mut rows {
                        if row[ci].is_null_or_empty_str() {
                            if !post_budget.charge(fill_bytes) {
                                return Ok(None);
                            }
                            row[ci] = fill_cell.clone();
                        }
                    }
                }
            }
            PipeStage::Bin { field, span, alias } => {
                let out_col = alias.clone().unwrap_or_else(|| match span {
                    BinSpec::TimeMs(_)
                        if matches!(
                            field.as_str(),
                            "event_time_ms" | "time" | "_time" | "timestamp"
                        ) =>
                    {
                        "time_bucket".to_string()
                    }
                    _ => field.clone(),
                });
                let src_idx = cols.iter().position(|c| c == field).or_else(|| {
                    if matches!(
                        field.as_str(),
                        "timestamp" | "_time" | "time" | "event_time_ms"
                    ) {
                        cols.iter().position(|c| c == "event_time_ms")
                    } else {
                        None
                    }
                });
                let dst_idx = if let Some(pos) = cols.iter().position(|c| c == &out_col) {
                    pos
                } else {
                    let pos = cols.len();
                    cols.push(out_col);
                    for (row, _) in &mut rows {
                        row.push(TypedCell::Null);
                    }
                    pos
                };
                for (row, _) in &mut rows {
                    row[dst_idx] = compute_bin_cell(src_idx.map(|i| &row[i]), *span);
                }
            }
            PipeStage::Rex {
                field,
                pattern,
                sed_replacement,
                max_match,
            } => {
                let re = compile_cached_rex_regex(pattern)?;
                let capture_names: Vec<String> =
                    re.capture_names().flatten().map(str::to_string).collect();
                let src_idx = cols.iter().position(|c| c == field);
                if let Some(repl) = sed_replacement {
                    let dst_idx = if let Some(pos) = src_idx {
                        pos
                    } else {
                        let pos = cols.len();
                        cols.push(field.clone());
                        for (row, _) in &mut rows {
                            row.push(TypedCell::Str(String::new()));
                        }
                        pos
                    };
                    for (row, budget) in &mut rows {
                        let src = src_idx
                            .map(|i| cell_to_canonical_string(&row[i]))
                            .unwrap_or_default();
                        let cell = match bounded_rex_sed_replace(&re, &src, repl, budget) {
                            Some(replaced) => TypedCell::Str(replaced),
                            None => TypedCell::Null,
                        };
                        if !post_budget.charge(typed_cell_heap_bytes(&cell)) {
                            return Ok(None);
                        }
                        row[dst_idx] = cell;
                    }
                } else if capture_names.is_empty() {
                    let dst_idx = if let Some(pos) = cols.iter().position(|c| c == "rex_matches") {
                        pos
                    } else {
                        let pos = cols.len();
                        cols.push("rex_matches".to_string());
                        for (row, _) in &mut rows {
                            row.push(TypedCell::StrList(Vec::new()));
                        }
                        pos
                    };
                    for (row, budget) in &mut rows {
                        let src = src_idx
                            .map(|i| cell_to_canonical_string(&row[i]))
                            .unwrap_or_default();
                        let cell = eval_rex_unnamed(&re, &src, *max_match, budget);
                        if !post_budget.charge(typed_cell_heap_bytes(&cell)) {
                            return Ok(None);
                        }
                        row[dst_idx] = cell;
                    }
                } else {
                    let mut dst_indices = Vec::with_capacity(capture_names.len());
                    for name in &capture_names {
                        if let Some(pos) = cols.iter().position(|c| c == name) {
                            dst_indices.push(pos);
                        } else {
                            let pos = cols.len();
                            cols.push(name.clone());
                            for (row, _) in &mut rows {
                                row.push(TypedCell::Str(String::new()));
                            }
                            dst_indices.push(pos);
                        }
                    }
                    for (row, budget) in &mut rows {
                        let src = src_idx
                            .map(|i| cell_to_canonical_string(&row[i]))
                            .unwrap_or_default();
                        let extracted =
                            eval_rex_named(&re, &capture_names, &src, *max_match, budget);
                        for (dst_i, cell) in dst_indices.iter().zip(extracted.into_iter()) {
                            if !post_budget.charge(typed_cell_heap_bytes(&cell)) {
                                return Ok(None);
                            }
                            row[*dst_i] = cell;
                        }
                    }
                }
            }
            PipeStage::Eventstats { aggs, by }
            | PipeStage::Stats { aggs, by }
            | PipeStage::Timechart {
                span_ms: _,
                aggs,
                by,
            } => {
                let is_eventstats = matches!(stage, PipeStage::Eventstats { .. });
                let tc_span = match stage {
                    PipeStage::Timechart { span_ms, .. } => Some(*span_ms),
                    _ => None,
                };
                let agg_filters = compile_agg_filters(aggs)?;
                let dc_budget = Arc::clone(&post_budget);
                let dc_interners: Vec<Option<ShardedStringInterner>> = aggs
                    .iter()
                    .map(|a| {
                        agg_needs_dc_interner(&a.func).then(|| {
                            ShardedStringInterner::with_shared_budget(
                                GEAR1_DC_INTERNER_MAX_BYTES,
                                Arc::clone(&dc_budget),
                            )
                        })
                    })
                    .collect();
                let col_idx_map: HashMap<&str, usize> = cols
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (c.as_str(), i))
                    .collect();
                let by_col_has_str = detect_string_key_cols(by, &col_idx_map, &rows);
                let build_gk = |row: &[TypedCell]| -> ColdGroupKey {
                    let mut cells = Vec::with_capacity(by.len() + usize::from(tc_span.is_some()));
                    if let Some(span_ms) = tc_span {
                        let ts = col_idx_map
                            .get("_time_bucket_ms")
                            .or_else(|| col_idx_map.get("event_time_ms"))
                            .and_then(|&i| row.get(i))
                            .and_then(|c| match c {
                                TypedCell::I64(v) => Some(*v),
                                TypedCell::U64(v) => i64::try_from(*v).ok(),
                                _ => None,
                            })
                            .unwrap_or(0);
                        let bucket = if span_ms > 0 {
                            ts.div_euclid(span_ms).saturating_mul(span_ms)
                        } else {
                            ts
                        };
                        cells.push(TypedCell::I64(bucket));
                    }
                    for (b, &has_str) in by.iter().zip(by_col_has_str.iter()) {
                        let cell = col_idx_map
                            .get(b.as_str())
                            .and_then(|&i| row.get(i))
                            .cloned()
                            .unwrap_or(TypedCell::Null);
                        cells.push(normalize_group_key_cell_reconciled(cell, has_str));
                    }
                    ColdGroupKey(cells)
                };
                let update_post_slots = |slots: &mut [ColdAggSlot],
                                         row: &[TypedCell],
                                         row_ord: u64,
                                         eval_budget: &mut EvalStringBudget|
                 -> bool {
                    let ts_ms = col_idx_map
                        .get("event_time_ms")
                        .and_then(|&i| row.get(i))
                        .and_then(|c| match c {
                            TypedCell::I64(v) => Some(*v),
                            _ => None,
                        })
                        .unwrap_or(0);
                    for (((slot, spec), cf), dc_int) in slots
                        .iter_mut()
                        .zip(aggs.iter())
                        .zip(agg_filters.iter())
                        .zip(dc_interners.iter())
                    {
                        if let AggFunc::Filtered { inner, .. } = &spec.func {
                            if let Some(f) = cf {
                                if !f.eval_typed_row(&col_idx_map, row.len(), &|i| {
                                    cell_as_ref(&row[i])
                                }) {
                                    continue;
                                }
                            }
                            let cell = inner
                                .clone()
                                .as_ref()
                                .input_field_opt()
                                .and_then(|fnm| col_idx_map.get(fnm))
                                .and_then(|&i| row.get(i))
                                .cloned()
                                .unwrap_or(TypedCell::Null);
                            if matches!(inner.as_ref(), AggFunc::Count) {
                                if let ColdAggSlot::Count(c) = slot {
                                    *c += 1;
                                }
                            } else if !slot.update_from_cell(
                                cell,
                                ts_ms,
                                row_ord,
                                dc_int.as_ref(),
                                None,
                                &dc_budget,
                            ) {
                                return false;
                            }
                            continue;
                        }
                        match &spec.func {
                            AggFunc::Count => {
                                if let ColdAggSlot::Count(c) = slot {
                                    *c += 1;
                                }
                            }
                            AggFunc::CountEval(_) => {
                                if let Some(f) = cf {
                                    if f.eval_typed_row(&col_idx_map, row.len(), &|i| {
                                        cell_as_ref(&row[i])
                                    }) {
                                        if let ColdAggSlot::Count(c) = slot {
                                            *c += 1;
                                        }
                                    }
                                }
                            }
                            AggFunc::CountEvalExpr(expr) => {
                                if expr.eval_to_bool_with_budget(
                                    &|f| {
                                        col_idx_map
                                            .get(f)
                                            .and_then(|&i| row.get(i))
                                            .map(cell_to_canonical_string)
                                            .unwrap_or_default()
                                    },
                                    eval_budget,
                                ) {
                                    if let ColdAggSlot::Count(c) = slot {
                                        *c += 1;
                                    }
                                }
                            }
                            AggFunc::EvalArg { expr, .. } => {
                                let v = expr.eval_to_json_value_with_budget(
                                    &|f| {
                                        col_idx_map
                                            .get(f)
                                            .and_then(|&i| row.get(i))
                                            .map(cell_to_canonical_string)
                                            .unwrap_or_default()
                                    },
                                    eval_budget,
                                );
                                if !slot.update_from_cell(
                                    json_to_typed_cell(Some(&v)),
                                    ts_ms,
                                    row_ord,
                                    dc_int.as_ref(),
                                    None,
                                    &dc_budget,
                                ) {
                                    return false;
                                }
                            }
                            _ => {
                                let cell = spec
                                    .input_field()
                                    .and_then(|fnm| col_idx_map.get(fnm))
                                    .and_then(|&i| row.get(i))
                                    .cloned()
                                    .unwrap_or(TypedCell::Null);
                                if !slot.update_from_cell(
                                    cell,
                                    ts_ms,
                                    row_ord,
                                    dc_int.as_ref(),
                                    None,
                                    &dc_budget,
                                ) {
                                    return false;
                                }
                            }
                        }
                    }
                    !dc_budget.is_exceeded()
                };
                let mut groups: HashMap<ColdGroupKey, Vec<ColdAggSlot>> = HashMap::new();
                if !is_eventstats && by.is_empty() && tc_span.is_none() {
                    let mut slots: Vec<ColdAggSlot> =
                        aggs.iter().map(|a| ColdAggSlot::new(&a.func, false)).collect();
                    for (ord, (row, budget)) in rows.iter_mut().enumerate() {
                        if !update_post_slots(&mut slots, row, ord as u64, budget) {
                            return Ok(None);
                        }
                    }
                    groups.insert(ColdGroupKey(Vec::new()), slots);
                } else {
                    for (ord, (row, budget)) in rows.iter_mut().enumerate() {
                        let gk = build_gk(row);
                        if let Some(slots) = groups.get_mut(&gk) {
                            if !update_post_slots(slots, row, ord as u64, budget) {
                                return Ok(None);
                            }
                        } else if groups.len() < max_groups {
                            let key_bytes = gk
                                .0
                                .iter()
                                .map(typed_cell_heap_bytes)
                                .fold(64usize, usize::saturating_add);
                            if !dc_budget.charge(key_bytes) {
                                return Ok(None);
                            }
                            let mut slots: Vec<ColdAggSlot> =
                                aggs.iter().map(|a| ColdAggSlot::new(&a.func, false)).collect();
                            if !update_post_slots(&mut slots, row, ord as u64, budget) {
                                return Ok(None);
                            }
                            groups.insert(gk, slots);
                        } else {
                            post_truncated = true;
                        }
                    }
                }
                if is_eventstats {
                    let mut values_list_bytes = 0usize;
                    let mut finalized: HashMap<ColdGroupKey, Vec<TypedCell>> =
                        HashMap::with_capacity(groups.len());
                    for (gk, slots) in groups {
                        let mut vals = Vec::with_capacity(slots.len());
                        for s in slots {
                            let is_vl = matches!(s, ColdAggSlot::Values(_) | ColdAggSlot::List(_));
                            let cell = s.finalize(None);
                            if is_vl {
                                values_list_bytes =
                                    values_list_bytes.saturating_add(typed_cell_heap_bytes(&cell));
                                if values_list_bytes > max_values_list_bytes {
                                    return Ok(None);
                                }
                            }
                            vals.push(cell);
                        }
                        finalized.insert(gk, vals);
                    }
                    let mut dst_idxs = Vec::with_capacity(aggs.len());
                    for a in aggs {
                        if let Some(pos) = cols.iter().position(|c| c == &a.alias) {
                            dst_idxs.push(pos);
                        } else {
                            let pos = cols.len();
                            cols.push(a.alias.clone());
                            for (row, _) in &mut rows {
                                row.push(TypedCell::Null);
                            }
                            dst_idxs.push(pos);
                        }
                    }
                    let col_idx_map2: HashMap<&str, usize> = cols
                        .iter()
                        .enumerate()
                        .map(|(i, c)| (c.as_str(), i))
                        .collect();
                    let mut fanout_values_list_bytes = 0usize;
                    for (row, _) in &mut rows {
                        let mut cells = Vec::with_capacity(by.len());
                        for (b, &has_str) in by.iter().zip(by_col_has_str.iter()) {
                            let cell = col_idx_map2
                                .get(b.as_str())
                                .and_then(|&i| row.get(i))
                                .cloned()
                                .unwrap_or(TypedCell::Null);
                            cells.push(normalize_group_key_cell_reconciled(cell, has_str));
                        }
                        if let Some(vals) = finalized.get(&ColdGroupKey(cells)) {
                            for (&dst_i, val) in dst_idxs.iter().zip(vals.iter()) {
                                let val_bytes = typed_cell_heap_bytes(val);
                                if matches!(val, TypedCell::StrList(_)) {
                                    fanout_values_list_bytes =
                                        fanout_values_list_bytes.saturating_add(val_bytes);
                                    if fanout_values_list_bytes > max_values_list_bytes {
                                        return Ok(None);
                                    }
                                }
                                if !post_budget.charge(val_bytes) {
                                    return Ok(None);
                                }
                                row[dst_i] = val.clone();
                            }
                        }
                    }
                } else {
                    let mut entries: Vec<(ColdGroupKey, Vec<ColdAggSlot>)> =
                        groups.into_iter().collect();
                    entries.sort_by(|(ka, _), (kb, _)| ka.cmp_asc_nulls_last(kb));
                    let mut next_cols = Vec::new();
                    if tc_span.is_some() {
                        next_cols.push("_time_bucket_ms".to_string());
                    }
                    next_cols.extend(by.iter().cloned());
                    next_cols.extend(aggs.iter().map(|a| a.alias.clone()));
                    let mut values_list_bytes = 0usize;
                    let mut next_rows = Vec::with_capacity(entries.len());
                    for (gk, slots) in entries {
                        let mut out_row = gk.0;
                        for s in slots {
                            let is_vl = matches!(s, ColdAggSlot::Values(_) | ColdAggSlot::List(_));
                            let cell = s.finalize(None);
                            if is_vl {
                                values_list_bytes =
                                    values_list_bytes.saturating_add(typed_cell_heap_bytes(&cell));
                                if values_list_bytes > max_values_list_bytes {
                                    return Ok(None);
                                }
                            }
                            out_row.push(cell);
                        }
                        next_rows.push((out_row, EvalStringBudget::per_row()));
                    }
                    rows = next_rows;
                    cols = next_cols;
                }
            }
            PipeStage::Top {
                limit,
                fields,
                show_percent: _,
            }
            | PipeStage::Rare { limit, fields } => {
                let (descending, show_pct) = match stage {
                    PipeStage::Top { show_percent, .. } => (true, *show_percent),
                    PipeStage::Rare { .. } => (false, true),
                    _ => unreachable!(),
                };
                let col_idx_map: HashMap<&str, usize> = cols
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (c.as_str(), i))
                    .collect();
                let field_col_has_str = detect_string_key_cols(fields, &col_idx_map, &rows);
                let mut counts: HashMap<ColdGroupKey, u64> = HashMap::new();
                let total = rows.len() as u64;
                for (row, _) in &rows {
                    let cells: Vec<TypedCell> = fields
                        .iter()
                        .zip(field_col_has_str.iter())
                        .map(|(f, &has_str)| {
                            let cell = col_idx_map
                                .get(f.as_str())
                                .and_then(|&i| row.get(i))
                                .cloned()
                                .unwrap_or(TypedCell::Null);
                            normalize_group_key_cell_reconciled(cell, has_str)
                        })
                        .collect();
                    let gk = ColdGroupKey(cells);
                    if let Some(c) = counts.get_mut(&gk) {
                        *c += 1;
                    } else if counts.len() < max_groups {
                        let entry_bytes = gk
                            .heap_bytes()
                            .saturating_add(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES);
                        if !post_budget.charge(entry_bytes) {
                            return Ok(None);
                        }
                        counts.insert(gk, 1);
                    } else {
                        post_truncated = true;
                    }
                }
                let mut entries: Vec<(ColdGroupKey, u64)> = counts.into_iter().collect();
                entries.sort_by(|(ka, ca), (kb, cb)| {
                    let c_ord = if descending { cb.cmp(ca) } else { ca.cmp(cb) };
                    c_ord.then_with(|| ka.cmp_asc_nulls_last(kb))
                });
                entries.truncate(*limit);
                let mut next_cols = fields.clone();
                next_cols.push("count".to_string());
                if show_pct {
                    next_cols.push("percent".to_string());
                }
                let total_f = total as f64;
                rows = entries
                    .into_iter()
                    .map(|(gk, cnt)| {
                        let mut out_row = gk.0;
                        out_row.push(TypedCell::I64(cnt as i64));
                        if show_pct {
                            let pct = if total == 0 {
                                0.0
                            } else {
                                (cnt as f64) * 100.0 / total_f
                            };
                            out_row.push(TypedCell::F64(pct));
                        }
                        (out_row, EvalStringBudget::per_row())
                    })
                    .collect();
                cols = next_cols;
            }
            PipeStage::Dedup { fields } => {
                let col_idx_map: HashMap<&str, usize> = cols
                    .iter()
                    .enumerate()
                    .map(|(i, c)| (c.as_str(), i))
                    .collect();
                let field_col_has_str = detect_string_key_cols(fields, &col_idx_map, &rows);
                let ts_idx = col_idx_map
                    .get("event_time_ms")
                    .or_else(|| col_idx_map.get("time"))
                    .copied();
                let mut key_to_slot: HashMap<ColdGroupKey, usize> = HashMap::new();
                let mut kept: Vec<(i64, (Vec<TypedCell>, EvalStringBudget))> = Vec::new();
                for (row, budget) in rows {
                    let gk = ColdGroupKey(
                        fields
                            .iter()
                            .zip(field_col_has_str.iter())
                            .map(|(f, &has_str)| {
                                let cell = col_idx_map
                                    .get(f.as_str())
                                    .and_then(|&i| row.get(i))
                                    .cloned()
                                    .unwrap_or(TypedCell::Null);
                                normalize_group_key_cell_reconciled(cell, has_str)
                            })
                            .collect(),
                    );
                    let ts = ts_idx
                        .and_then(|i| row.get(i))
                        .and_then(|c| match c {
                            TypedCell::I64(v) => Some(*v),
                            TypedCell::U64(v) => Some(*v as i64),
                            TypedCell::F64(v) if v.is_finite() => Some(*v as i64),
                            _ => None,
                        })
                        .unwrap_or(i64::MIN);
                    if let Some(&slot) = key_to_slot.get(&gk) {
                        if ts > kept[slot].0 {
                            kept[slot] = (ts, (row, budget));
                        }
                    } else if key_to_slot.len() < max_groups {
                        let entry_bytes = gk
                            .heap_bytes()
                            .saturating_add(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES);
                        if !post_budget.charge(entry_bytes) {
                            return Ok(None);
                        }
                        let slot = kept.len();
                        key_to_slot.insert(gk, slot);
                        kept.push((ts, (row, budget)));
                    } else {
                        post_truncated = true;
                    }
                }
                rows = kept.into_iter().map(|(_, pair)| pair).collect();
            }
            PipeStage::Sort(keys) => {
                let resolved_keys: Vec<(Option<usize>, bool)> = keys
                    .iter()
                    .map(|k| (cols.iter().position(|c| c == &k.field), k.descending))
                    .collect();
                rows.sort_by(|(a, _), (b, _)| {
                    for &(col_idx, desc) in &resolved_keys {
                        let Some(ci) = col_idx else {
                            continue;
                        };
                        let ord = a[ci].cmp_sort(&b[ci], desc);
                        if ord != CmpOrdering::Equal {
                            return ord;
                        }
                    }
                    CmpOrdering::Equal
                });
            }
            PipeStage::Head(n) => {
                rows.truncate(*n);
            }
            PipeStage::Table(target_cols) => {
                let col_indices: Vec<Option<usize>> = target_cols
                    .iter()
                    .map(|tc| cols.iter().position(|c| c == tc))
                    .collect();
                if !post_budget
                    .charge(synthetic.table_stage_bytes(rows.iter().map(|(r, _)| r), &col_indices))
                {
                    return Ok(None);
                }
                rows = rows
                    .into_iter()
                    .map(|(row, budget)| {
                        (
                            col_indices
                                .iter()
                                .map(|opt| {
                                    opt.map(|i| row[i].clone())
                                        .unwrap_or_else(|| TypedCell::Str(String::new()))
                                })
                                .collect(),
                            budget,
                        )
                    })
                    .collect();
                cols = target_cols.clone();
            }
            _ => {}
        }
    }

    if cols.iter().any(|c| c.starts_with("__nano_where_")) {
        let keep: Vec<usize> = cols
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (!c.starts_with("__nano_where_")).then_some(i))
            .collect();
        cols = keep.iter().map(|&i| cols[i].clone()).collect();
        rows = rows
            .into_iter()
            .map(|(row, budget)| (keep.iter().map(|&i| row[i].clone()).collect(), budget))
            .collect();
    }

    let truncated = post_truncated || rows.len() > result_limit;
    rows.truncate(result_limit);
    let out_rows = rows.into_iter().map(|(r, _)| r).collect();
    Ok(Some((
        ColumnarResultTable {
            columns: cols,
            rows: out_rows,
        },
        truncated,
    )))
}

trait AggFuncExt {
    fn input_field_opt(&self) -> Option<&str>;
}

impl AggFuncExt for AggFunc {
    fn input_field_opt(&self) -> Option<&str> {
        match self {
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
            AggFunc::Filtered { inner, .. } => inner.input_field_opt(),
            AggFunc::EvalArg { .. } => None,
        }
    }
}

// ============================================================================
// 8. Column Requirement Collection Helpers
// ============================================================================

fn collect_eval_fields(expr: &EvalExpr, out: &mut BTreeSet<String>) {
    match expr {
        EvalExpr::Field(f) => {
            out.insert(f.clone());
        }
        EvalExpr::Unary { expr, .. } => collect_eval_fields(expr, out),
        EvalExpr::Binary { left, right, .. } => {
            collect_eval_fields(left, out);
            collect_eval_fields(right, out);
        }
        EvalExpr::FuncCall { args, .. } => {
            for a in args {
                collect_eval_fields(a, out);
            }
        }
        EvalExpr::StrLit(_) | EvalExpr::NumLit(_) | EvalExpr::BoolLit(_) => {}
    }
}

fn collect_filter_fields(expr: &FilterExpr, out: &mut BTreeSet<String>) {
    match expr {
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            out.insert(field.clone());
        }
        FilterExpr::ArrayElemMatch { array_path, .. } => {
            out.insert(array_path.clone());
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => {
            for c in cs {
                collect_filter_fields(c, out);
            }
        }
        FilterExpr::Not(inner) => collect_filter_fields(inner, out),
        FilterExpr::Keyword(_) | FilterExpr::True => {}
    }
}

fn collect_stage_input_fields(stage: &PipeStage, out: &mut BTreeSet<String>) {
    match stage {
        PipeStage::Stats { aggs, by } | PipeStage::Eventstats { aggs, by } => {
            for b in by {
                out.insert(b.clone());
            }
            let mut dummy_arr = BTreeSet::new();
            for a in aggs {
                a.collect_required_fields(out, &mut dummy_arr);
                for ar in &dummy_arr {
                    out.insert(ar.clone());
                }
            }
        }
        PipeStage::Timechart { aggs, by, .. } => {
            out.insert("event_time_ms".to_string());
            for b in by {
                out.insert(b.clone());
            }
            let mut dummy_arr = BTreeSet::new();
            for a in aggs {
                a.collect_required_fields(out, &mut dummy_arr);
                for ar in &dummy_arr {
                    out.insert(ar.clone());
                }
            }
        }
        PipeStage::Top { fields, .. }
        | PipeStage::Rare { fields, .. }
        | PipeStage::Dedup { fields } => {
            for f in fields {
                out.insert(f.clone());
            }
        }
        PipeStage::Sort(keys) => {
            for k in keys {
                out.insert(k.field.clone());
            }
        }
        PipeStage::Where(expr) => collect_filter_fields(expr, out),
        PipeStage::Eval { expr, .. } => collect_eval_fields(expr, out),
        PipeStage::Rename(pairs) => {
            for (old, _) in pairs {
                out.insert(old.clone());
            }
        }
        PipeStage::Table(fields) | PipeStage::FillNull { fields, .. } => {
            for f in fields {
                out.insert(f.clone());
            }
        }
        PipeStage::Bin { field, .. } | PipeStage::Rex { field, .. } => {
            out.insert(field.clone());
        }
        PipeStage::Head(_)
        | PipeStage::DropColumns(_)
        | PipeStage::Join { .. }
        | PipeStage::AsofJoin { .. }
        | PipeStage::Prevalence { .. } => {}
    }
}

fn collect_required_logical_cols_for_prefix_and_stage(
    plan: &OptimizedNplPlan,
    up_to_stage_inclusive: usize,
) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    collect_filter_fields(&plan.scan_filter, &mut cols);
    for s in plan.stages.iter().take(up_to_stage_inclusive + 1) {
        collect_stage_input_fields(s, &mut cols);
    }
    cols
}

fn collect_all_plan_logical_cols(plan: &OptimizedNplPlan) -> BTreeSet<String> {
    let mut cols: BTreeSet<String> = plan.required_columns.iter().cloned().collect();
    collect_filter_fields(&plan.scan_filter, &mut cols);
    for s in &plan.stages {
        collect_stage_input_fields(s, &mut cols);
    }
    cols
}

fn filter_expr_needs_json_or_array(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Keyword(_) | FilterExpr::ArrayElemMatch { .. } => true,
        FilterExpr::Compare { field, .. } | FilterExpr::InSet { field, .. } => {
            split_array_bracket_path(field).is_some()
        }
        FilterExpr::And(cs) | FilterExpr::Or(cs) => cs.iter().any(filter_expr_needs_json_or_array),
        FilterExpr::Not(inner) => filter_expr_needs_json_or_array(inner),
        FilterExpr::True => false,
    }
}

fn filter_expr_has_keyword(expr: &FilterExpr) -> bool {
    match expr {
        FilterExpr::Keyword(_) => true,
        FilterExpr::And(cs) | FilterExpr::Or(cs) => cs.iter().any(filter_expr_has_keyword),
        FilterExpr::Not(inner) => filter_expr_has_keyword(inner),
        FilterExpr::Compare { .. }
        | FilterExpr::InSet { .. }
        | FilterExpr::ArrayElemMatch { .. }
        | FilterExpr::True => false,
    }
}

fn agg_func_needs_json_or_array(func: &AggFunc) -> bool {
    match func {
        AggFunc::CountEval(expr) => filter_expr_needs_json_or_array(expr),
        AggFunc::Filtered { inner, filter } => {
            filter_expr_needs_json_or_array(filter) || agg_func_needs_json_or_array(inner)
        }
        AggFunc::EvalArg { expr, .. } | AggFunc::CountEvalExpr(expr) => {
            let mut fields = BTreeSet::new();
            collect_eval_fields(expr, &mut fields);
            fields.iter().any(|f| split_array_bracket_path(f).is_some())
        }
        other => other
            .input_field_opt()
            .is_some_and(|f| split_array_bracket_path(f).is_some()),
    }
}

fn agg_func_has_keyword(func: &AggFunc) -> bool {
    match func {
        AggFunc::CountEval(expr) => filter_expr_has_keyword(expr),
        AggFunc::Filtered { inner, filter } => {
            filter_expr_has_keyword(filter) || agg_func_has_keyword(inner)
        }
        _ => false,
    }
}

fn stages_need_json_or_array(stages: &[PipeStage]) -> bool {
    stages.iter().any(|s| match s {
        PipeStage::Where(expr) => filter_expr_needs_json_or_array(expr),
        PipeStage::Stats { aggs, .. }
        | PipeStage::Timechart { aggs, .. }
        | PipeStage::Eventstats { aggs, .. } => {
            aggs.iter().any(|a| agg_func_needs_json_or_array(&a.func))
        }
        _ => false,
    })
}

fn stages_have_keyword(stages: &[PipeStage]) -> bool {
    stages.iter().any(|s| match s {
        PipeStage::Where(expr) => filter_expr_has_keyword(expr),
        PipeStage::Stats { aggs, .. }
        | PipeStage::Timechart { aggs, .. }
        | PipeStage::Eventstats { aggs, .. } => aggs.iter().any(|a| agg_func_has_keyword(&a.func)),
        _ => false,
    })
}

fn stages_have_bare_fillnull(stages: &[PipeStage]) -> bool {
    stages
        .iter()
        .any(|s| matches!(s, PipeStage::FillNull { fields, .. } if fields.is_empty()))
}

/// Iterative heap-byte estimator for arbitrary `serde_json::Value` trees (0 recursion stack risk).
fn json_val_heap_bytes(root: &Value) -> usize {
    let mut total = 0usize;
    let mut stack: Vec<&Value> = Vec::with_capacity(16);
    stack.push(root);
    while let Some(v) = stack.pop() {
        match v {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(s) => {
                total = total.saturating_add(s.capacity());
            }
            Value::Array(items) => {
                total = total.saturating_add(
                    items
                        .capacity()
                        .saturating_mul(std::mem::size_of::<Value>()),
                );
                for item in items {
                    stack.push(item);
                }
            }
            Value::Object(map) => {
                total = total.saturating_add(64);
                for (k, val) in map {
                    total = total.saturating_add(k.capacity()).saturating_add(64);
                    stack.push(val);
                }
            }
        }
    }
    total
}

fn btree_row_heap_bytes(map: &BTreeMap<String, Value>) -> usize {
    map.iter()
        .map(|(k, v)| {
            k.capacity()
                .saturating_add(json_val_heap_bytes(v))
                .saturating_add(64)
        })
        .fold(64usize, usize::saturating_add)
}

fn columnar_table_heap_bytes(table: &ColumnarResultTable) -> usize {
    let mut total = table
        .columns
        .iter()
        .map(|c| c.capacity().saturating_add(24))
        .fold(0usize, usize::saturating_add);
    for row in &table.rows {
        total = total.saturating_add(
            row.capacity()
                .saturating_mul(std::mem::size_of::<TypedCell>())
                .saturating_add(24),
        );
        for cell in row {
            total = total.saturating_add(cell_heap_bytes(cell));
        }
    }
    total
}

/// Compute a safe streaming Arrow `batch_size` (`<= requested_batch_size`) for `rg`'s projected
/// columns within `max_bytes`, shrinking `batch_size` down to `256` on wide row groups instead of
/// prematurely escalating to DuckDB. Returns `None` if even a minimal batch or the row group's
/// projected footprint exceeds safety ceilings (Zstd bomb protection).
fn choose_effective_parquet_batch_size(
    rg: &RowGroupMetaData,
    projected_col_names: &HashMap<String, usize>,
    requested_batch_size: usize,
    max_bytes: usize,
) -> Option<usize> {
    let rg_rows = rg.num_rows();
    if rg_rows <= 0 {
        return Some(requested_batch_size.max(1));
    }
    let mut proj_uncomp: u64 = 0;
    for col_idx in 0..rg.num_columns() {
        let chunk = rg.column(col_idx);
        let parts = chunk.column_descr().path().parts();
        if parts.len() == 1 && projected_col_names.contains_key(&parts[0]) {
            proj_uncomp = proj_uncomp.saturating_add(chunk.uncompressed_size().max(0) as u64);
        }
    }
    let max_b = max_bytes.max(1) as u64;
    // Reject true multi-GB single-row-group Zstd bombs up front.
    if proj_uncomp > max_b.saturating_mul(16) {
        return None;
    }
    let req_bs = requested_batch_size.max(1);
    let batch_rows = (req_bs as u128).min(rg_rows as u128);
    let est_batch_bytes = ((proj_uncomp as u128).saturating_mul(batch_rows))
        .div_ceil(rg_rows as u128);
    if est_batch_bytes <= max_b as u128 {
        return Some(req_bs);
    }
    // Wide row group (e.g. `_ocsf_json` legitimately requested on a 65k-row wide segment):
    // scale batch size down so each Arrow RecordBatch fits comfortably inside `max_bytes / 2`.
    let target_bytes = (max_b / 2).max(1) as u128;
    let avg_row_bytes = (proj_uncomp as u128).div_ceil(rg_rows as u128).max(1);
    let shrunk = (target_bytes / avg_row_bytes) as usize;
    const MIN_SAFE_BATCH_ROWS: usize = 256;
    if shrunk < MIN_SAFE_BATCH_ROWS {
        return None;
    }
    Some(shrunk.min(req_bs))
}

// ============================================================================
// 9. Bounded Cold Wave Fetcher (Respects COLD_FETCH_GATE, Cancel & Outages)
// ============================================================================

enum ColdSource<'a> {
    ObjectStore {
        refs: Vec<&'a ColdSegmentRef>,
        store: &'a Arc<dyn ObjectStore>,
        cache: &'a Arc<NvmeLruCache>,
    },
    LocalFiles {
        files: &'a [(&'a Path, ColdSegmentRef)],
    },
}

struct OpenedColdFile {
    cref: ColdSegmentRef,
    path: std::path::PathBuf,
    _pin: Option<PinnedSegmentFile>,
}

fn is_cancellation_anyhow(err: &anyhow::Error, cancel: Option<&QueryCancelContext>) -> bool {
    if cancel.is_some_and(QueryCancelContext::is_aborted) {
        return true;
    }
    // Only match exact `QueryCancelContext::check()` messages so upstream S3 client deadline
    // timeouts degrade cleanly on UI searches instead of masquerading as user cancellations.
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("query cancelled") || msg.contains("query timed out (deadline exceeded)")
}

fn pin_cold_wave(
    source: &ColdSource<'_>,
    indices: &[usize],
    rbac: &RbacScope,
    cancel: Option<&QueryCancelContext>,
    telemetry: &mut ColdParquetTelemetry,
    last_error: &mut Option<String>,
) -> Result<Vec<(usize, OpenedColdFile)>> {
    let mut opened = Vec::with_capacity(indices.len());
    let cancel_flag = cancel.map(QueryCancelContext::cancel_flag);
    match source {
        ColdSource::ObjectStore { refs, store, cache } => {
            for &idx in indices {
                if let Some(c) = cancel {
                    c.check()?;
                }
                let cref = refs[idx];
                match ensure_cold_parquet_cached_pinned_gated(
                    cref,
                    store.as_ref(),
                    cache.as_ref(),
                    rbac.tenant_id.as_deref(),
                    cancel_flag.map(Arc::as_ref),
                ) {
                    Ok(pin) => {
                        telemetry.cold_stats.cold_segments_read += 1;
                        if pin.cache_hit() {
                            telemetry.cold_stats.cold_cache_hits += 1;
                        } else {
                            telemetry.cold_stats.cold_remote_fetches += 1;
                        }
                        let path = pin.path().to_path_buf();
                        opened.push((
                            idx,
                            OpenedColdFile {
                                cref: cref.clone(),
                                path,
                                _pin: Some(pin),
                            },
                        ));
                    }
                    Err(err) => {
                        if is_cancellation_anyhow(&err, cancel) {
                            return Err(err);
                        }
                        if err.downcast_ref::<ColdCachePinnedFull>().is_some()
                            || err.downcast_ref::<ColdFetchGateTimeout>().is_some()
                        {
                            return Err(err);
                        }
                        tracing::warn!(
                            segment_id = %cref.segment_id,
                            error = %err,
                            "cold Parquet fetch/pin failed during Gear-1 cold scan"
                        );
                        *last_error = Some(err.to_string());
                        telemetry.record_failure(&cref.segment_id);
                    }
                }
            }
        }
        ColdSource::LocalFiles { files } => {
            for &idx in indices {
                if let Some(c) = cancel {
                    c.check()?;
                }
                let (path, ref cref) = files[idx];
                telemetry.cold_stats.cold_segments_read += 1;
                telemetry.cold_stats.cold_cache_hits += 1;
                opened.push((
                    idx,
                    OpenedColdFile {
                        cref: cref.clone(),
                        path: path.to_path_buf(),
                        _pin: None,
                    },
                ));
            }
        }
    }
    Ok(opened)
}

fn check_cold_outage(
    telemetry: &ColdParquetTelemetry,
    last_error: Option<String>,
    fail_closed_on_partial: bool,
) -> Result<()> {
    let should_fail = if fail_closed_on_partial {
        telemetry.cold_segments_failed > 0
    } else {
        telemetry.cold_segments_failed > 0 && telemetry.cold_stats.cold_segments_read == 0
    };
    if should_fail {
        let sample = if telemetry.failed_cold_segment_ids.is_empty() {
            String::new()
        } else {
            format!(" (e.g. {})", telemetry.failed_cold_segment_ids.join(", "))
        };
        return Err(anyhow!(ColdStorageUnavailableError {
            failed_count: telemetry.cold_segments_failed,
            sample,
            last_error: last_error.unwrap_or_else(|| "cold object store unreachable".to_string()),
        }));
    }
    Ok(())
}

// ============================================================================
// 10. Full-Row Materialization from Cold Parquet (`select_all_fields`)
// ============================================================================

fn flatten_json_scalars(prefix: &str, val: &Value, out: &mut BTreeMap<String, Value>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let path = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_json_scalars(&path, v, out);
            }
        }
        Value::Array(items) => {
            if !prefix.is_empty() && !items.is_empty() {
                if items.iter().all(|v| !v.is_object() && !v.is_array()) {
                    out.insert(prefix.to_string(), Value::Array(items.clone()));
                } else {
                    out.insert(prefix.to_string(), Value::Array(items.clone()));
                }
            }
        }
        Value::Null => {}
        other => {
            if !prefix.is_empty() {
                out.insert(prefix.to_string(), other.clone());
            }
        }
    }
}

fn materialize_full_cold_row_map(
    view: &ArrowBatchView<'_>,
    overlay: &RowOverlay,
    r: usize,
    json_cache: &mut Option<Value>,
) -> BTreeMap<String, Value> {
    let mut out_row: BTreeMap<String, Value> = BTreeMap::new();
    match view.get_or_parse_json_with_kind(r, json_cache) {
        Some((doc, JsonFallbackKind::FullOcsfJson)) => {
            let mut raw_flat = BTreeMap::new();
            flatten_json_scalars("", doc, &mut raw_flat);
            if CompatAdapter::is_v2(view.version) {
                for (k, v) in raw_flat {
                    let canonical = CompatAdapter::canonical_column_name(&k);
                    if canonical.as_ref() == k.as_str() {
                        out_row.insert(k, v);
                    } else {
                        out_row.entry(canonical.into_owned()).or_insert(v);
                    }
                }
            } else {
                out_row = raw_flat;
            }
        }
        tail_opt => {
            // Promoted columns are authoritative whenever `_ocsf_json` is absent (including files
            // that only store `unmapped_tail` or `unmapped`).
            for (name, &idx) in view.col_map {
                if matches!(
                    name.as_str(),
                    "_ocsf_json" | "unmapped_tail" | "unmapped" | "tenant_id"
                ) {
                    continue;
                }
                let cell = view.cols[idx].get_typed_cell(r);
                if !cell.is_null() {
                    out_row.insert(name.clone(), cell.into_json_value());
                }
            }
            match tail_opt {
                Some((doc, JsonFallbackKind::UnmappedTail)) => {
                    let mut flat = BTreeMap::new();
                    if let Some(obj) = doc.as_object() {
                        for (k, v) in obj {
                            if k == "__spilled_root__" {
                                flatten_json_scalars("", v, &mut flat);
                            } else if k == "unmapped" || k.starts_with("unmapped.") {
                                flatten_json_scalars(k, v, &mut flat);
                            } else {
                                let prefixed = format!("unmapped.{k}");
                                flatten_json_scalars(&prefixed, v, &mut flat);
                            }
                        }
                    }
                    for (k, v) in flat {
                        out_row.entry(k).or_insert(v);
                    }
                }
                Some((doc, JsonFallbackKind::UnmappedObject)) => {
                    let mut flat = BTreeMap::new();
                    flatten_json_scalars("unmapped", doc, &mut flat);
                    for (k, v) in flat {
                        out_row.entry(k).or_insert(v);
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(c) = view.col("_id") {
        let s = c.get_str_cow(r);
        if !s.is_empty() {
            out_row.insert("_id".to_string(), Value::String(s.into_owned()));
        }
    }
    if let Some(ts) = view.event_time_ms(r) {
        out_row.insert("event_time_ms".to_string(), json!(ts));
    }
    if let Some(ing) = view.col("ingest_time_ms").and_then(|c| c.get_i64(r)) {
        out_row.insert("ingest_time_ms".to_string(), json!(ing));
    }
    out_row.insert("class_uid".to_string(), json!(view.row_class_uid(r)));
    if let Some(st) = view.row_source_type_cow(r) {
        out_row.insert("source_type".to_string(), Value::String(st.into_owned()));
    }
    if let Some(st_id) = view.source_type_id(r) {
        out_row.insert("source_type_id".to_string(), json!(st_id));
    }
    out_row.insert(
        "ocsf_version".to_string(),
        Value::String(view.version.as_str().to_string()),
    );

    // Apply row-local overlay (`Eval` / `Rename` / `DropColumns` / `FillNull` / `Bin` / `Rex`).
    for dropped in &overlay.dropped {
        out_row.remove(dropped);
    }
    for (k, v) in &overlay.values {
        if matches!(v, TypedCell::Absent) {
            out_row.remove(k);
        } else {
            out_row.insert(k.clone(), v.to_json_value());
        }
    }

    out_row
}

// ============================================================================
// 11. Grouped Aggregation Execution (Unified Hot + Cold Associative Accumulator)
// ============================================================================

#[derive(Clone, Copy)]
enum HotSegmentSource<'a> {
    Open(&'a [Arc<SegmentReader>]),
    Lazy {
        segments: &'a [Arc<LiveSegment>],
        batch_size: usize,
    },
}

impl HotSegmentSource<'_> {
    #[inline]
    fn is_empty(&self) -> bool {
        match self {
            Self::Open(s) => s.is_empty(),
            Self::Lazy { segments, .. } => segments.is_empty(),
        }
    }
}

#[inline]
fn is_cold_meta_header_field(field: &str) -> bool {
    matches!(
        field,
        "class_uid" | "_class_uid" | "source_type" | "_source_type"
    )
}

#[inline]
fn is_cold_meta_header_agg(spec: &AggSpec) -> bool {
    match &spec.func {
        AggFunc::Count => true,
        AggFunc::Min(f) | AggFunc::Max(f) if f == "event_time_ms" => true,
        _ => false,
    }
}

fn cold_ref_filter_proven_false(expr: &FilterExpr, cref: &ColdSegmentRef) -> bool {
    match expr {
        FilterExpr::Compare { field, op, value } => {
            if matches!(field.as_str(), "class_uid" | "_class_uid") && cref.class_uid != 0 {
                if let Ok(v) = value.trim().parse::<u32>() {
                    return match op {
                        CmpOp::Eq => cref.class_uid != v,
                        CmpOp::Neq => cref.class_uid == v,
                        CmpOp::Gt => cref.class_uid <= v,
                        CmpOp::Gte => cref.class_uid < v,
                        CmpOp::Lt => cref.class_uid >= v,
                        CmpOp::Lte => cref.class_uid > v,
                        _ => false,
                    };
                }
            }
            matches!(field.as_str(), "source_type" | "_source_type")
                && matches!(op, CmpOp::Eq)
                && !cref.source_type_ids.is_empty()
                && cref.source_type_ids.iter().all(|&id| {
                    id != 0
                        && cref
                            .source_type_names
                            .get(&id)
                            .is_some_and(|n| !n.is_empty() && !n.eq_ignore_ascii_case(value))
                })
        }
        FilterExpr::InSet { field, values } => {
            if matches!(field.as_str(), "class_uid" | "_class_uid") && cref.class_uid != 0 {
                return !values
                    .iter()
                    .any(|v| v.trim().parse::<u32>().ok() == Some(cref.class_uid));
            }
            false
        }
        FilterExpr::Or(cs) => cs.iter().all(|c| cold_ref_filter_proven_false(c, cref)),
        FilterExpr::And(cs) => cs.iter().any(|c| cold_ref_filter_proven_false(c, cref)),
        _ => false,
    }
}

/// Sound (0% false positive) check whether `scan_filter` is provably `true` for 100% of rows in
/// `cref` using only catalog/manifest metadata (`class_uid`, `[min_event_time_ms, max_event_time_ms]`,
/// and `source_type_ids`/`source_type_names`).
fn cold_ref_filter_proven_true(expr: &FilterExpr, cref: &ColdSegmentRef) -> bool {
    match expr {
        FilterExpr::True => true,
        FilterExpr::And(cs) => cs.iter().all(|c| cold_ref_filter_proven_true(c, cref)),
        FilterExpr::Or(cs) => cs.iter().any(|c| cold_ref_filter_proven_true(c, cref)),
        FilterExpr::Not(inner) => cold_ref_filter_proven_false(inner, cref),
        FilterExpr::Compare { field, op, value } => {
            if matches!(field.as_str(), "event_time_ms" | "_event_time_ms" | "time") {
                if cref.min_event_time_ms > cref.max_event_time_ms {
                    return false;
                }
                let Ok(bound) = value.trim().parse::<i64>() else {
                    return false;
                };
                return match op {
                    CmpOp::Gte => cref.min_event_time_ms >= bound,
                    CmpOp::Gt => cref.min_event_time_ms > bound,
                    CmpOp::Lte => cref.max_event_time_ms <= bound,
                    CmpOp::Lt => cref.max_event_time_ms < bound,
                    CmpOp::Eq => {
                        cref.min_event_time_ms == bound && cref.max_event_time_ms == bound
                    }
                    CmpOp::Neq => {
                        cref.max_event_time_ms < bound || cref.min_event_time_ms > bound
                    }
                    _ => false,
                };
            }
            if matches!(field.as_str(), "class_uid" | "_class_uid") {
                if cref.class_uid == 0 {
                    return false;
                }
                let Ok(v) = value.trim().parse::<u32>() else {
                    return false;
                };
                return match op {
                    CmpOp::Eq => cref.class_uid == v,
                    CmpOp::Neq => cref.class_uid != v,
                    CmpOp::Gt => cref.class_uid > v,
                    CmpOp::Gte => cref.class_uid >= v,
                    CmpOp::Lt => cref.class_uid < v,
                    CmpOp::Lte => cref.class_uid <= v,
                    _ => false,
                };
            }
            if matches!(field.as_str(), "source_type" | "_source_type") {
                if cref.source_type_ids.is_empty()
                    || !cref.source_type_ids.iter().all(|&id| {
                        id != 0
                            && cref
                                .source_type_names
                                .get(&id)
                                .is_some_and(|n| !n.is_empty())
                    })
                {
                    return false;
                }
                return match op {
                    CmpOp::Eq => cref.source_type_ids.iter().all(|id| {
                        cref.source_type_names
                            .get(id)
                            .is_some_and(|n| n.eq_ignore_ascii_case(value))
                    }),
                    CmpOp::Neq => cref.source_type_ids.iter().all(|id| {
                        cref.source_type_names
                            .get(id)
                            .is_some_and(|n| !n.eq_ignore_ascii_case(value))
                    }),
                    _ => false,
                };
            }
            false
        }
        FilterExpr::InSet { field, values } => {
            if matches!(field.as_str(), "class_uid" | "_class_uid") && cref.class_uid != 0 {
                return values
                    .iter()
                    .any(|v| v.trim().parse::<u32>().ok() == Some(cref.class_uid));
            }
            if matches!(field.as_str(), "source_type" | "_source_type")
                && !cref.source_type_ids.is_empty()
            {
                return cref.source_type_ids.iter().all(|&id| {
                    id != 0
                        && cref.source_type_names.get(&id).is_some_and(|n| {
                            !n.is_empty() && values.iter().any(|v| n.eq_ignore_ascii_case(v))
                        })
                });
            }
            false
        }
        _ => false,
    }
}

/// Fail-closed check whether EVERY row in `cref` passes tenant RBAC, source-type RBAC, class
/// filters, and `[time_lo, time_hi]` bounds so no per-row filtering is required.
fn cold_ref_time_and_rbac_fully_allowed(
    cref: &ColdSegmentRef,
    rbac: &RbacScope,
    class_uid_hint: Option<u32>,
    class_uid_set: Option<&ClassUidSet>,
    time_lo: Option<i64>,
    time_hi: Option<i64>,
) -> bool {
    if rbac.segment_row_masks.as_ref().is_some_and(|m| !m.is_empty()) {
        return false;
    }
    if let Some(ref tid) = rbac.tenant_id {
        if cref.tenant_ids.is_empty()
            || !cref.tenant_ids.iter().all(|t| t.eq_ignore_ascii_case(tid))
        {
            return false;
        }
    }
    if rbac.is_source_restricted()
        && (cref.source_type_ids.is_empty()
            || !cref
                .source_type_ids
                .iter()
                .all(|&id| id != 0 && rbac.allows(id)))
    {
        return false;
    }
    if let Some(ch) = class_uid_hint {
        if cref.class_uid == 0 || cref.class_uid != ch {
            return false;
        }
    }
    if let Some(cs) = class_uid_set {
        if cref.class_uid == 0 || !cs.matches(cref.class_uid) {
            return false;
        }
    }
    if time_lo.is_some() || time_hi.is_some() {
        if cref.min_event_time_ms > cref.max_event_time_ms {
            return false;
        }
        if let Some(lo) = time_lo {
            if cref.min_event_time_ms < lo {
                return false;
            }
        }
        if let Some(hi) = time_hi {
            if cref.max_event_time_ms > hi {
                return false;
            }
        }
    }
    true
}

/// Attempt to accumulate a whole cold segment directly from [`ColdSegmentRef`] manifest metadata
/// (ZERO GCS fetch, ZERO Parquet open!) for `stats count/min/max(event_time_ms)` (optionally
/// grouped by `class_uid` and/or `source_type`) and single-bucket `timechart span=... count`.
///
/// Returns:
/// - `Ok(Some(rows_added))` when the segment was completely answered from metadata,
/// - `Ok(None)` when the segment must be scanned normally (straddling time/bucket bounds, partial
///   RBAC, non-header filter, unknown class/source metadata),
/// - `Err(fallback_reason)` if inserting the metadata group(s) exceeded `max_groups` or `budget`.
#[allow(clippy::too_many_arguments)]
fn try_accumulate_cold_ref_metadata(
    cref: &ColdSegmentRef,
    plan: &OptimizedNplPlan,
    aggs: &[AggSpec],
    by_cols: &[String],
    tc_span_ms: Option<i64>,
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_lo: Option<i64>,
    time_hi: Option<i64>,
    groups: &mut HashMap<ColdGroupKey, Vec<ColdAggSlot>>,
    max_groups: usize,
    budget: &Gear1ByteBudget,
) -> std::result::Result<Option<u64>, &'static str> {
    if cref.row_count == 0 {
        return Ok(Some(0));
    }
    let needs_time_extrema = aggs
        .iter()
        .any(|a| !matches!(a.func, AggFunc::Count));
    if (needs_time_extrema || tc_span_ms.is_some())
        && cref.min_event_time_ms > cref.max_event_time_ms
    {
        return Ok(None);
    }
    if !cold_ref_time_and_rbac_fully_allowed(
        cref,
        rbac,
        plan.class_uid_hint,
        class_uid_set,
        time_lo,
        time_hi,
    ) {
        return Ok(None);
    }
    if !cold_ref_filter_proven_true(&plan.scan_filter, cref) {
        return Ok(None);
    }

    let tc_bucket: Option<i64> = if let Some(span_ms) = tc_span_ms {
        let lo_b = cref
            .min_event_time_ms
            .div_euclid(span_ms)
            .saturating_mul(span_ms);
        let hi_b = cref
            .max_event_time_ms
            .div_euclid(span_ms)
            .saturating_mul(span_ms);
        if lo_b != hi_b {
            // Segment spans multiple timechart buckets -> scan Parquet `event_time_ms` column.
            return Ok(None);
        }
        Some(lo_b)
    } else {
        None
    };

    let needs_class = by_cols
        .iter()
        .any(|b| matches!(b.as_str(), "class_uid" | "_class_uid"));
    if needs_class && cref.class_uid == 0 {
        return Ok(None);
    }
    let needs_source = by_cols
        .iter()
        .any(|b| matches!(b.as_str(), "source_type" | "_source_type"));

    // Resolve `(source_type_opt, count, can_use_extrema)` slices for this segment.
    let slices: Vec<(Option<&str>, u64, bool)> = if !needs_source {
        vec![(None, cref.row_count, true)]
    } else if let Some(single_name) = cold_single_source_type(Some(cref)) {
        vec![(Some(single_name), cref.row_count, true)]
    } else if !needs_time_extrema && !cref.source_type_counts.is_empty() {
        let mut out = Vec::with_capacity(cref.source_type_counts.len());
        let mut sum = 0u64;
        for (&stid, &cnt) in &cref.source_type_counts {
            if stid == 0 {
                return Ok(None);
            }
            let Some(name) = cref.source_type_names.get(&stid).filter(|n| !n.is_empty()) else {
                return Ok(None);
            };
            sum = sum.saturating_add(cnt);
            if cnt > 0 {
                out.push((Some(name.as_str()), cnt, false));
            }
        }
        if sum != cref.row_count {
            return Ok(None);
        }
        out
    } else {
        return Ok(None);
    };

    let mut total_added = 0u64;
    for (src_name, cnt, can_extrema) in slices {
        if cnt == 0 {
            continue;
        }
        if needs_time_extrema && !can_extrema {
            return Ok(None);
        }
        let mut key_cells = Vec::with_capacity(by_cols.len() + usize::from(tc_bucket.is_some()));
        if let Some(bucket) = tc_bucket {
            key_cells.push(TypedCell::I64(bucket));
        }
        for b in by_cols {
            match b.as_str() {
                "class_uid" | "_class_uid" => {
                    key_cells.push(TypedCell::I64(cref.class_uid as i64));
                }
                "source_type" | "_source_type" => {
                    key_cells.push(TypedCell::Str(src_name.unwrap_or("").to_string()));
                }
                _ => return Ok(None),
            }
        }
        let gk = ColdGroupKey(key_cells);
        let delta_slots: Vec<ColdAggSlot> = aggs
            .iter()
            .map(|a| match &a.func {
                AggFunc::Count => ColdAggSlot::Count(cnt),
                AggFunc::Min(f) if f == "event_time_ms" => {
                    ColdAggSlot::Min(Some(TypedCell::I64(cref.min_event_time_ms)))
                }
                AggFunc::Max(f) if f == "event_time_ms" => {
                    ColdAggSlot::Max(Some(TypedCell::I64(cref.max_event_time_ms)))
                }
                _ => unreachable!("is_cold_meta_header_agg verified above"),
            })
            .collect();

        if let Some(existing) = groups.get_mut(&gk) {
            for (a, b) in existing.iter_mut().zip(delta_slots) {
                let _ = merge_cold_agg_slot(a, b, None);
            }
        } else {
            if groups.len() >= max_groups {
                return Err("max_groups_exceeded");
            }
            let alloc_bytes = gk
                .heap_bytes()
                .saturating_add(delta_slots.len().saturating_mul(64));
            if !budget.charge(alloc_bytes) {
                return Err("byte_budget_exceeded");
            }
            groups.insert(gk, delta_slots);
        }
        total_added = total_added.saturating_add(cnt);
    }

    Ok(Some(total_added))
}

#[allow(clippy::too_many_arguments)]
fn execute_grouped_agg_federated(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    compiled: &CiCompiledFilter,
    core_idx: usize,
    hot_source: HotSegmentSource<'_>,
    cold_source: &ColdSource<'_>,
    cold_refs_meta: &[&ColdSegmentRef],
    cold_count: usize,
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_lo: Option<i64>,
    time_hi: Option<i64>,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
    mut telemetry: ColdParquetTelemetry,
    started_at: Instant,
) -> Result<ColdGear1Outcome> {
    let prefix = compile_prefix_stages(&plan.stages[..core_idx])?;
    let trailing = &plan.stages[core_idx + 1..];

    // Runtime data-aware bypass for broad, high-state grouped `stats` (`dc`, `values`, `list`)
    // across hot + cold segments so multi-million-row analytical queries go directly to DuckDB
    // instead of burning Gear-1 scan time only to spill/escalate.
    if let Some((min_rows, pure_meta)) =
        crate::query::gear1::high_state_agg_bypass_plan(plan, rbac, None)
    {
        let eff_lo = match (
            match (time_lo, plan.time_range_hint.0) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            },
            pure_meta.min_time_ms,
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        let eff_hi = match (
            match (time_hi, plan.time_range_hint.1) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            },
            pure_meta.max_time_ms,
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let has_class_constraint = pure_meta.class_uid.is_some()
            || !pure_meta.excluded_class_uids.is_empty()
            || plan.class_uid_set.is_some();
        let hot_rows = match hot_source {
            HotSegmentSource::Open(segs) => {
                crate::query::gear1::estimate_surviving_open_rows_with_meta(
                    segs, plan, &pure_meta, rbac, min_rows,
                )
            }
            HotSegmentSource::Lazy { segments, .. } => {
                crate::query::gear1::estimate_surviving_live_rows_with_meta(
                    segments, plan, &pure_meta, rbac, false, min_rows,
                )
            }
        };
        let mut cold_rows = 0u64;
        if hot_rows < min_rows {
            for c in cold_refs_meta {
                if c.class_uid == 0 {
                    // Legacy mixed-class cold Parquet file: stay conservative (0) whenever any
                    // class_uid constraint is active so we never over-estimate excluded classes.
                    if has_class_constraint {
                        continue;
                    }
                } else {
                    if !pure_meta.matches_class_uid(c.class_uid) {
                        continue;
                    }
                    if plan
                        .class_uid_set
                        .as_ref()
                        .is_some_and(|set| !set.matches(c.class_uid))
                    {
                        continue;
                    }
                }
                let base_rows = crate::query::gear1::estimate_source_filtered_rows(
                    c.row_count,
                    &c.source_type_ids,
                    &c.source_type_names,
                    &c.source_type_counts,
                    &pure_meta,
                    rbac,
                );
                let est = crate::query::gear1::estimate_time_overlap_rows(
                    base_rows,
                    c.min_event_time_ms,
                    c.max_event_time_ms,
                    (eff_lo, eff_hi),
                );
                cold_rows = cold_rows.saturating_add(est);
                if hot_rows.saturating_add(cold_rows) >= min_rows {
                    break;
                }
            }
        }
        let total_est_rows = hot_rows.saturating_add(cold_rows);
        if total_est_rows >= min_rows {
            crate::query::gear1::record_gear1_high_state_bypass();
            tracing::debug!(
                hot_rows,
                cold_rows,
                total_est_rows,
                min_rows,
                "bypassing federated cold Gear-1 grouped stats directly to Gear-2 DuckDB for high-state multi-agg scan"
            );
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "high_state_agg_direct_gear2",
            });
        }
    }

    enum AggKind<'a> {
        Stats {
            aggs: &'a [AggSpec],
            by: &'a [String],
        },
        Timechart {
            span_ms: i64,
            aggs: &'a [AggSpec],
            by: &'a [String],
        },
        TopRare {
            limit: usize,
            fields: &'a [String],
            show_percent: bool,
            descending: bool,
        },
    }

    let top_rare_agg = [AggSpec {
        func: AggFunc::Count,
        alias: "count".to_string(),
    }];

    let kind = match &plan.stages[core_idx] {
        PipeStage::Stats { aggs, by } => AggKind::Stats { aggs, by },
        PipeStage::Timechart { span_ms, aggs, by } => AggKind::Timechart {
            span_ms: *span_ms,
            aggs,
            by,
        },
        PipeStage::Top {
            limit,
            fields,
            show_percent,
        } => AggKind::TopRare {
            limit: *limit,
            fields,
            show_percent: *show_percent,
            descending: true,
        },
        PipeStage::Rare { limit, fields } => AggKind::TopRare {
            limit: *limit,
            fields,
            show_percent: true,
            descending: false,
        },
        _ => {
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "unsupported_agg_stage",
            });
        }
    };

    let (aggs, by_cols, tc_span_ms): (&[AggSpec], &[String], Option<i64>) = match kind {
        AggKind::Stats { aggs, by } => (aggs, by, None),
        AggKind::Timechart { span_ms, aggs, by } => (aggs, by, Some(span_ms)),
        AggKind::TopRare { fields, .. } => (&top_rare_agg, fields, None),
    };

    let agg_filters = compile_agg_filters(aggs)?;
    let budget = Arc::new(Gear1ByteBudget::new(config.max_bytes));
    let dc_interners: Vec<Option<ShardedStringInterner>> = aggs
        .iter()
        .map(|a| {
            agg_needs_dc_interner(&a.func).then(|| {
                ShardedStringInterner::with_shared_budget(
                    GEAR1_DC_INTERNER_MAX_BYTES.min(config.max_bytes),
                    Arc::clone(&budget),
                )
            })
        })
        .collect();
    let val_interners: Vec<Option<ReversibleShardedInterner>> = aggs
        .iter()
        .map(|a| {
            agg_needs_val_interner(&a.func)
                .then(|| ReversibleShardedInterner::with_shared_budget(Arc::clone(&budget)))
        })
        .collect();

    let mut needed_cols = collect_required_logical_cols_for_prefix_and_stage(plan, core_idx);
    if tc_span_ms.is_some() {
        needed_cols.insert("event_time_ms".to_string());
    }

    let post_stages_need_json_or_array = stages_need_json_or_array(&plan.stages[..=core_idx]);
    // Hot Arrow stream from `spawn_hot_arrow_stream_with_cancel` does not carry `_ocsf_json` or
    // raw Dremel array structs for post-stage `| where "<keyword>"` / `arr[]{...}` / `count(eval(...))`.
    if !hot_source.is_empty() && post_stages_need_json_or_array {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "hot_post_stage_needs_json_or_array",
        });
    }

    let mut groups: HashMap<ColdGroupKey, Vec<ColdAggSlot>> = HashMap::new();
    let mut scan_stats = ScanStats::default();
    let mut row_ord_counter: u64 = 0;
    let mut overlay = RowOverlay::default();
    let mut eval_budget = EvalStringBudget::per_row();
    let by_len = by_cols.len();

    #[allow(clippy::too_many_arguments)]
    let mut feed_batch = |view: &ArrowBatchView<'_>,
                          num_rows: usize,
                          is_cold: bool,
                          target_groups: &mut HashMap<ColdGroupKey, Vec<ColdAggSlot>>,
                          target_charged: &mut usize,
                          stats_out: &mut ScanStats,
                          cold_stats_out: &mut ColdQueryStats|
     -> Result<Option<&'static str>> {
        for r in 0..num_rows {
            if (r & 1023) == 0 {
                if let Some(c) = cancel {
                    c.check()?;
                }
                if budget.is_exceeded() {
                    return Ok(Some("byte_budget_exceeded"));
                }
            }
            let mut json_cache: Option<Value> = None;
            if is_cold {
                cold_stats_out.cold_rows_scanned += 1;
                if !view.row_passes_cold_rbac_and_bounds(
                    r,
                    rbac,
                    plan.class_uid_hint,
                    class_uid_set.or(plan.class_uid_set.as_ref()),
                    time_lo,
                    time_hi,
                ) {
                    continue;
                }
                if !view.eval_filter_node(&compiled.root, r, &mut json_cache) {
                    continue;
                }
                cold_stats_out.cold_rows_matched += 1;
                stats_out.rows_evaluated += 1;
            }

            if !prefix.is_empty() && !overlay.apply_prefix(&prefix, view, r, &mut json_cache) {
                continue;
            }
            if is_cold {
                stats_out.rows_matched += 1;
            }

            // Build group key.
            let mut key_cells = Vec::with_capacity(by_len + usize::from(tc_span_ms.is_some()));
            if let Some(span_ms) = tc_span_ms {
                let ts = view.event_time_ms(r).unwrap_or(0);
                let bucket = ts.div_euclid(span_ms).saturating_mul(span_ms);
                key_cells.push(TypedCell::I64(bucket));
            }
            for b in by_cols {
                let cell = overlay.resolve_cell(b, view, r, &mut json_cache);
                key_cells.push(normalize_group_key_cell(cell, false));
            }
            let gk = ColdGroupKey(key_cells);

            let slots = if let Some(existing) = target_groups.get_mut(&gk) {
                existing
            } else {
                if target_groups.len() >= config.max_groups {
                    return Ok(Some("max_groups_exceeded"));
                }
                let new_slots: Vec<ColdAggSlot> = aggs
                    .iter()
                    .zip(val_interners.iter())
                    .map(|(a, vi)| ColdAggSlot::new(&a.func, vi.is_some()))
                    .collect();
                let alloc_bytes = gk
                    .heap_bytes()
                    .saturating_add(new_slots.len().saturating_mul(64))
                    .saturating_add(
                        new_slots
                            .iter()
                            .map(ColdAggSlot::base_alloc_bytes)
                            .fold(0usize, usize::saturating_add),
                    );
                if !budget.charge(alloc_bytes) {
                    return Ok(Some("byte_budget_exceeded"));
                }
                *target_charged = target_charged.saturating_add(alloc_bytes);
                target_groups.entry(gk).or_insert(new_slots)
            };

            let ord = row_ord_counter;
            row_ord_counter = row_ord_counter.saturating_add(1);
            eval_budget = EvalStringBudget::per_row();
            let used_before = budget.used();
            for ((((slot, spec), cf), dc_i), val_i) in slots
                .iter_mut()
                .zip(aggs.iter())
                .zip(agg_filters.iter())
                .zip(dc_interners.iter())
                .zip(val_interners.iter())
            {
                if !slot.update_row(
                    &spec.func,
                    cf.as_ref(),
                    view,
                    &overlay,
                    r,
                    ord,
                    &mut json_cache,
                    &mut eval_budget,
                    dc_i.as_ref(),
                    val_i.as_ref(),
                    &budget,
                ) {
                    let delta = budget.used().saturating_sub(used_before);
                    *target_charged = target_charged.saturating_add(delta);
                    return Ok(Some("byte_budget_or_sketch_exceeded"));
                }
            }
            let delta = budget.used().saturating_sub(used_before);
            *target_charged = target_charged.saturating_add(delta);
        }
        Ok(None)
    };

    // Phase 1: Stream hot `.seg` segments via Gear-1 Arrow producer (either pre-opened readers or
    // bounded-RAM lazy `LiveSegment` waves <= 48 segments open simultaneously).
    enum ResolvedHotSource<'a> {
        Open(&'a [Arc<SegmentReader>]),
        Lazy {
            segments: Vec<Arc<LiveSegment>>,
            batch_size: usize,
        },
    }
    let resolved_hot = match hot_source {
        HotSegmentSource::Open(hot_segments) => ResolvedHotSource::Open(hot_segments),
        HotSegmentSource::Lazy {
            segments,
            batch_size,
        } => ResolvedHotSource::Lazy {
            segments: filter_live_segments_for_plan(segments, plan, compiled, rbac),
            batch_size,
        },
    };
    let has_surviving_hot = match &resolved_hot {
        ResolvedHotSource::Open(hot_segments) => !hot_segments.is_empty(),
        ResolvedHotSource::Lazy { segments, .. } => !segments.is_empty(),
    };
    let can_meta_fast_path = prefix.is_empty()
        && aggs.iter().all(is_cold_meta_header_agg)
        && by_cols.iter().all(|b| is_cold_meta_header_field(b));
    let mut hot_handled_by_header_fast_path = false;
    if has_surviving_hot && can_meta_fast_path {
        if let Some(eng) = engine {
            let mut hot_core_plan = plan.clone();
            hot_core_plan.stages = vec![match &plan.stages[core_idx] {
                PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. } => {
                    PipeStage::Stats {
                        aggs: vec![AggSpec {
                            func: AggFunc::Count,
                            alias: "count".to_string(),
                        }],
                        by: fields.clone(),
                    }
                }
                other => other.clone(),
            }];
            let hot_outcome = match &resolved_hot {
                ResolvedHotSource::Open(hot_segments) => eng
                    .execute_plan_gear1_only_columnar_with_histogram(
                        &hot_core_plan,
                        hot_segments,
                        rbac,
                        config.query_telemetry.clone(),
                        cancel,
                        None,
                    )?,
                ResolvedHotSource::Lazy {
                    segments,
                    batch_size,
                } => eng.execute_plan_over_live_segments_columnar_with_batch_size(
                    &hot_core_plan,
                    segments,
                    rbac,
                    config.query_telemetry.clone(),
                    cancel,
                    *batch_size,
                    None,
                )?,
            };
            if let LiveColumnarExecutionOutcome::Completed {
                result: hot_res,
                stats: hs,
                open_failures,
            } = hot_outcome
            {
                if !hot_res.truncated && hot_res.executed_gear != EXECUTED_GEAR_GEAR2_DUCKDB {
                    let key_len = by_len + usize::from(tc_span_ms.is_some());
                    let expected_width = key_len + aggs.len();
                    let mut staged_rows: Vec<(ColdGroupKey, Vec<ColdAggSlot>)> =
                        Vec::with_capacity(hot_res.table.rows.len());
                    let mut folded_ok = true;
                    for row in hot_res.table.rows {
                        if row.len() != expected_width {
                            folded_ok = false;
                            break;
                        }
                        let mut key_cells = Vec::with_capacity(key_len);
                        for (ci, cell) in row[..key_len].iter().enumerate() {
                            if ci == 0 && tc_span_ms.is_some() {
                                key_cells.push(cell.clone());
                            } else {
                                key_cells.push(normalize_group_key_cell(cell.clone(), false));
                            }
                        }
                        let mut row_all_zero = true;
                        let mut delta_slots = Vec::with_capacity(aggs.len());
                        for (spec, cell) in aggs.iter().zip(row[key_len..].iter()) {
                            match &spec.func {
                                AggFunc::Count => {
                                    let cnt = match cell {
                                        TypedCell::I64(n) if *n > 0 => *n as u64,
                                        TypedCell::U64(n) => *n,
                                        _ => 0,
                                    };
                                    if cnt > 0 {
                                        row_all_zero = false;
                                    }
                                    delta_slots.push(ColdAggSlot::Count(cnt));
                                }
                                AggFunc::Min(f) if f == "event_time_ms" => {
                                    if !matches!(cell, TypedCell::Null) {
                                        row_all_zero = false;
                                        delta_slots.push(ColdAggSlot::Min(Some(cell.clone())));
                                    } else {
                                        delta_slots.push(ColdAggSlot::Min(None));
                                    }
                                }
                                AggFunc::Max(f) if f == "event_time_ms" => {
                                    if !matches!(cell, TypedCell::Null) {
                                        row_all_zero = false;
                                        delta_slots.push(ColdAggSlot::Max(Some(cell.clone())));
                                    } else {
                                        delta_slots.push(ColdAggSlot::Max(None));
                                    }
                                }
                                _ => {
                                    folded_ok = false;
                                    break;
                                }
                            }
                        }
                        if !folded_ok {
                            break;
                        }
                        if row_all_zero && key_cells.is_empty() {
                            continue;
                        }
                        staged_rows.push((ColdGroupKey(key_cells), delta_slots));
                    }
                    // Commit staged groups, byte budget, `scan_stats`, and `hot_open_failures`
                    // ONLY after every hot row validated cleanly (zero double-counting on fallback!).
                    if folded_ok {
                        for (gk, delta_slots) in staged_rows {
                            if let Some(existing) = groups.get_mut(&gk) {
                                for (a, b) in existing.iter_mut().zip(delta_slots) {
                                    let _ = merge_cold_agg_slot(a, b, None);
                                }
                            } else {
                                if groups.len() >= config.max_groups {
                                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                        reason: "max_groups_exceeded",
                                    });
                                }
                                let alloc_bytes = gk
                                    .heap_bytes()
                                    .saturating_add(delta_slots.len().saturating_mul(64));
                                if !budget.charge(alloc_bytes) {
                                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                        reason: "byte_budget_exceeded",
                                    });
                                }
                                groups.insert(gk, delta_slots);
                            }
                        }
                        telemetry.hot_open_failures.merge(&open_failures);
                        scan_stats.segments_considered += hs.segments_considered;
                        scan_stats.segments_pruned_metadata += hs.segments_pruned_metadata;
                        scan_stats.stripes_considered += hs.stripes_considered;
                        scan_stats.stripes_pruned_metadata += hs.stripes_pruned_metadata;
                        scan_stats.stripes_pruned_fuse += hs.stripes_pruned_fuse;
                        scan_stats.stripes_scanned += hs.stripes_scanned;
                        scan_stats.rows_evaluated += hs.rows_evaluated;
                        scan_stats.rows_matched += hs.rows_matched;
                        hot_handled_by_header_fast_path = true;
                    }
                }
            }
        }
    }

    if has_surviving_hot && !hot_handled_by_header_fast_path {
        let mut hot_cols: Vec<String> = needed_cols.iter().cloned().collect();
        if hot_cols.is_empty() {
            hot_cols.push("event_time_ms".to_string());
        }
        let hot_specs: Vec<HotColSpec> = match &resolved_hot {
            ResolvedHotSource::Open(hot_segments) => {
                infer_hot_col_specs_for_federated(&hot_cols, plan, compiled, hot_segments, rbac)
            }
            ResolvedHotSource::Lazy { segments, .. } => {
                infer_hot_col_specs_for_live_segments(&hot_cols, segments)
            }
        };
        let hot_col_map: HashMap<String, usize> = hot_specs
            .iter()
            .enumerate()
            .map(|(i, s)| (s.name.clone(), i))
            .collect();
        let hot_array_leaf_flags: Vec<bool> = hot_specs.iter().map(|s| s.is_array_leaf).collect();
        let mut handle = match &resolved_hot {
            ResolvedHotSource::Open(hot_segments) => spawn_hot_arrow_stream_with_cancel(
                plan,
                compiled,
                hot_segments,
                None,
                rbac,
                hot_specs,
                Vec::new(),
                false,
                &mut scan_stats,
                config.query_telemetry.clone(),
                cancel,
            )?,
            ResolvedHotSource::Lazy {
                segments,
                batch_size,
            } => spawn_hot_arrow_stream_over_live_segments_with_cancel(
                plan,
                compiled,
                segments,
                *batch_size,
                rbac,
                hot_specs,
                Vec::new(),
                false,
                config.query_telemetry.clone(),
                cancel,
            )?,
        };
        let rx = handle.take_rx();
        let mut hot_fallback: Option<&'static str> = None;
        let mut hot_charged = 0usize;
        for batch_res in rx {
            if let Some(c) = cancel {
                c.check()?;
            }
            let batch = batch_res?;
            if batch.num_rows() == 0 {
                continue;
            }
            let Some(view) =
                ArrowBatchView::from_hot_batch(&batch, &hot_col_map, &hot_array_leaf_flags)
            else {
                hot_fallback = Some("unsupported_hot_arrow_type");
                break;
            };
            if let Some(reason) = feed_batch(
                &view,
                batch.num_rows(),
                false,
                &mut groups,
                &mut hot_charged,
                &mut scan_stats,
                &mut telemetry.cold_stats,
            )? {
                hot_fallback = Some(reason);
                break;
            }
        }
        handle.finish_and_collect_stats_with_open_failures(
            &mut scan_stats,
            &mut telemetry.hot_open_failures,
        )?;
        if let Some(reason) = hot_fallback {
            return Ok(ColdGear1Outcome::FallbackToDuckDb { reason });
        }
    }
    let hot_rows_evaluated = scan_stats.rows_evaluated;

    // Phase 2: Cold Parquet whole-segment metadata fast-path (ZERO GCS fetch, ZERO Parquet open!)
    // for segments wholly inside `[time_lo, time_hi]` (and single bucket for `timechart`), falling
    // back to streaming ONLY the remainder segments in bounded waves (`fetch_wave_size`).
    let eff_class_set = class_uid_set.or(plan.class_uid_set.as_ref());
    let mut remaining_cold_indices: Vec<usize> = Vec::with_capacity(cold_count);
    if can_meta_fast_path && cold_refs_meta.len() == cold_count {
        for (idx, &cref) in cold_refs_meta.iter().enumerate() {
            if let Some(c) = cancel {
                c.check()?;
            }
            match try_accumulate_cold_ref_metadata(
                cref,
                plan,
                aggs,
                by_cols,
                tc_span_ms,
                rbac,
                eff_class_set,
                time_lo,
                time_hi,
                &mut groups,
                config.max_groups,
                &budget,
            ) {
                Ok(Some(rows_added)) => {
                    telemetry.cold_stats.cold_rows_matched = telemetry
                        .cold_stats
                        .cold_rows_matched
                        .saturating_add(rows_added as usize);
                    scan_stats.rows_matched =
                        scan_stats.rows_matched.saturating_add(rows_added as usize);
                    if let Some(ref qt) = config.query_telemetry {
                        qt.record_stripe(rows_added, 0);
                    }
                }
                Ok(None) => remaining_cold_indices.push(idx),
                Err(reason) => {
                    return Ok(ColdGear1Outcome::FallbackToDuckDb { reason });
                }
            }
        }
    } else {
        remaining_cold_indices.extend(0..cold_count);
    }

    let need_json_for_filter = compiled.needs_all_text()
        || !compiled.referenced_array_paths().is_empty()
        || post_stages_need_json_or_array;
    let need_keyword = compiled.needs_all_text() || stages_have_keyword(&plan.stages[..=core_idx]);
    let need_class_uid =
        plan.class_uid_hint.is_some() || class_uid_set.is_some() || plan.class_uid_set.is_some();
    let need_event_time = time_lo.is_some()
        || time_hi.is_some()
        || tc_span_ms.is_some()
        || needed_cols.contains("event_time_ms");

    let wave_sz = config.fetch_wave_size.max(1);
    let mut last_error: Option<String> = None;
    let all_aggs_are_count = aggs.iter().all(|a| matches!(a.func, AggFunc::Count));

    for chunk in remaining_cold_indices.chunks(wave_sz) {
        if let Some(c) = cancel {
            c.check()?;
        }
        let wave_files = pin_cold_wave(
            cold_source,
            chunk,
            rbac,
            cancel,
            &mut telemetry,
            &mut last_error,
        )?;
        for (_file_idx, opened) in wave_files {
            if let Some(c) = cancel {
                c.check()?;
            }
            let file = match File::open(&opened.path) {
                Ok(f) => f,
                Err(e) => {
                    last_error = Some(e.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };
            let builder = match ParquetRecordBatchReaderBuilder::try_new(file) {
                Ok(b) => b,
                Err(e) => {
                    last_error = Some(e.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };
            let num_rgs = builder.metadata().num_row_groups();
            telemetry.row_groups_considered += num_rgs;
            let (surviving_rgs, pruned_rgs) = prune_parquet_row_groups(
                builder.metadata(),
                builder.schema().as_ref(),
                Some(&opened.cref),
                plan,
                compiled,
                rbac,
                class_uid_set,
                (time_lo, time_hi),
            );
            telemetry.row_groups_pruned += pruned_rgs;
            if surviving_rgs.is_empty() {
                continue;
            }
            let has_full_ocsf_json = builder.schema().field_with_name("_ocsf_json").is_ok();
            let mut file_needed = needed_cols.clone();
            if need_keyword && !has_full_ocsf_json {
                for f in builder.schema().fields() {
                    file_needed.insert(f.name().clone());
                }
            }
            let Some(fp) = build_parquet_projection_plan(
                builder.metadata(),
                builder.schema().as_ref(),
                builder.parquet_schema(),
                Some(&opened.cref),
                &file_needed,
                need_json_for_filter,
                rbac,
                need_class_uid,
                need_event_time,
            ) else {
                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "unsupported_nested_parquet_column",
                });
            };

            // Zero-page-decode fast path for heterogeneous classes lacking ALL `by_cols`
            // (e.g. `class_uid=1001/1005/1007` on `* | stats count by src_endpoint.ip`):
            // when `_ocsf_json` is not needed, no physical `by` column exists, the filter is
            // proven true for the whole segment, and RBAC + time bounds allow every row, count
            // all surviving row groups directly from Parquet metadata without decoding a single page!
            if prefix.is_empty()
                && all_aggs_are_count
                && tc_span_ms.is_none()
                && !by_cols.is_empty()
                && fp.ocsf_json_batch_idx.is_none()
                && by_cols.iter().all(|b| !fp.has_any_physical_col_for(b))
                && cold_ref_time_and_rbac_fully_allowed(
                    &opened.cref,
                    rbac,
                    plan.class_uid_hint,
                    eff_class_set,
                    time_lo,
                    time_hi,
                )
                && cold_ref_filter_proven_true(&plan.scan_filter, &opened.cref)
            {
                let mut rg_rows_total = 0u64;
                for &rg_idx in &surviving_rgs {
                    rg_rows_total = rg_rows_total
                        .saturating_add(builder.metadata().row_group(rg_idx).num_rows().max(0) as u64);
                }
                if rg_rows_total > 0 {
                    let gk = ColdGroupKey(vec![TypedCell::Null; by_len]);
                    let delta_slots: Vec<ColdAggSlot> = aggs
                        .iter()
                        .map(|_| ColdAggSlot::Count(rg_rows_total))
                        .collect();
                    if let Some(existing) = groups.get_mut(&gk) {
                        for (a, b) in existing.iter_mut().zip(delta_slots) {
                            let _ = merge_cold_agg_slot(a, b, None);
                        }
                    } else {
                        if groups.len() >= config.max_groups {
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "max_groups_exceeded",
                            });
                        }
                        let alloc_bytes = gk
                            .heap_bytes()
                            .saturating_add(delta_slots.len().saturating_mul(64));
                        if !budget.charge(alloc_bytes) {
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "byte_budget_exceeded",
                            });
                        }
                        groups.insert(gk, delta_slots);
                    }
                }
                telemetry.cold_stats.cold_rows_scanned = telemetry
                    .cold_stats
                    .cold_rows_scanned
                    .saturating_add(rg_rows_total as usize);
                telemetry.cold_stats.cold_rows_matched = telemetry
                    .cold_stats
                    .cold_rows_matched
                    .saturating_add(rg_rows_total as usize);
                scan_stats.rows_evaluated = scan_stats
                    .rows_evaluated
                    .saturating_add(rg_rows_total as usize);
                scan_stats.rows_matched = scan_stats
                    .rows_matched
                    .saturating_add(rg_rows_total as usize);
                if let Some(ref qt) = config.query_telemetry {
                    qt.record_stripe(rg_rows_total, 0);
                }
                continue;
            }

            let mut eff_batch_size = config.batch_size.max(1);
            for &rg_idx in &surviving_rgs {
                let Some(bs) = choose_effective_parquet_batch_size(
                    builder.metadata().row_group(rg_idx),
                    &fp.col_name_to_batch_idx,
                    eff_batch_size,
                    config.max_bytes,
                ) else {
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "projected_row_group_exceeds_budget",
                    });
                };
                eff_batch_size = eff_batch_size.min(bs);
            }
            let mask =
                ProjectionMask::roots(builder.parquet_schema(), fp.root_indices.iter().copied());
            let rg_uncomp_bytes: Vec<u64> = surviving_rgs
                .iter()
                .map(|&idx| builder.metadata().row_group(idx).total_byte_size().max(0) as u64)
                .collect();
            telemetry.row_groups_scanned += surviving_rgs.len();
            if let Some(ref qt) = config.query_telemetry {
                qt.add_stripes_total(surviving_rgs.len() as u64);
            }
            let reader = match builder
                .with_projection(mask)
                .with_row_groups(surviving_rgs)
                .with_batch_size(eff_batch_size)
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    let err = anyhow::Error::from(e).context("build cold Parquet batch reader");
                    if is_cancellation_anyhow(&err, cancel) {
                        return Err(err);
                    }
                    last_error = Some(err.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };

            let mut file_groups: HashMap<ColdGroupKey, Vec<ColdAggSlot>> = HashMap::new();
            let mut file_charged = 0usize;
            let mut file_scan_stats = ScanStats::default();
            let mut file_cold_stats = ColdQueryStats::default();
            let mut file_failed = false;

            for batch_res in reader {
                if let Some(c) = cancel {
                    c.check()?;
                }
                let batch = match batch_res {
                    Ok(b) => b,
                    Err(e) => {
                        let err = anyhow::Error::from(e).context("read cold Parquet RecordBatch");
                        if is_cancellation_anyhow(&err, cancel) {
                            return Err(err);
                        }
                        tracing::warn!(
                            segment_id = %opened.cref.segment_id,
                            error = %err,
                            "mid-file cold Parquet decode error during grouped agg; discarding partial file delta"
                        );
                        last_error = Some(err.to_string());
                        telemetry.record_failure(&opened.cref.segment_id);
                        telemetry.cold_stats.cold_segments_read =
                            telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                        file_failed = true;
                        break;
                    }
                };
                if batch.num_rows() == 0 {
                    continue;
                }
                if batch.get_array_memory_size() > config.max_bytes {
                    budget.release(file_charged);
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "parquet_batch_exceeds_byte_budget",
                    });
                }
                let Some(view) = ArrowBatchView::from_parquet_batch(&batch, &fp) else {
                    budget.release(file_charged);
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "unsupported_parquet_batch_column",
                    });
                };
                if let Some(reason) = feed_batch(
                    &view,
                    batch.num_rows(),
                    true,
                    &mut file_groups,
                    &mut file_charged,
                    &mut file_scan_stats,
                    &mut file_cold_stats,
                )? {
                    budget.release(file_charged);
                    return Ok(ColdGear1Outcome::FallbackToDuckDb { reason });
                }
            }

            if file_failed {
                budget.release(file_charged);
                continue;
            }

            // Transactional commit of completed file into global state.
            telemetry.cold_stats.cold_rows_scanned += file_cold_stats.cold_rows_scanned;
            telemetry.cold_stats.cold_rows_matched += file_cold_stats.cold_rows_matched;
            scan_stats.rows_evaluated += file_scan_stats.rows_evaluated;
            scan_stats.rows_matched += file_scan_stats.rows_matched;
            for (gk, fslots) in file_groups {
                if let Some(existing) = groups.get_mut(&gk) {
                    let redundant_base = gk
                        .heap_bytes()
                        .saturating_add(fslots.len().saturating_mul(64))
                        .saturating_add(
                            fslots
                                .iter()
                                .map(ColdAggSlot::base_alloc_bytes)
                                .fold(0usize, usize::saturating_add),
                        );
                    for ((a, b), vi) in existing
                        .iter_mut()
                        .zip(fslots.into_iter())
                        .zip(val_interners.iter())
                    {
                        if !merge_cold_agg_slot(a, b, vi.as_ref()) {
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "sketch_overflow_on_merge",
                            });
                        }
                    }
                    budget.release(redundant_base);
                } else {
                    if groups.len() >= config.max_groups {
                        return Ok(ColdGear1Outcome::FallbackToDuckDb {
                            reason: "max_groups_exceeded",
                        });
                    }
                    groups.insert(gk, fslots);
                }
            }

            if let Some(ref qt) = config.query_telemetry {
                let file_rows = file_cold_stats.cold_rows_scanned as u64;
                for (i, bytes) in rg_uncomp_bytes.into_iter().enumerate() {
                    qt.record_stripe(if i == 0 { file_rows } else { 0 }, bytes);
                }
            }
        }
    }

    check_cold_outage(&telemetry, last_error, config.fail_closed_on_partial_outage)?;

    // Global `stats` with `by.is_empty()` always produces 1 row (matching DuckDB & Gear-1).
    if matches!(kind, AggKind::Stats { by, .. } if by.is_empty()) && groups.is_empty() {
        let empty_slots = aggs
            .iter()
            .zip(val_interners.iter())
            .map(|(a, vi)| ColdAggSlot::new(&a.func, vi.is_some()))
            .collect();
        groups.insert(ColdGroupKey(Vec::new()), empty_slots);
    }

    // Reconcile any mixed String/Null group-key cells across hot & cold if a `by` column had
    // both `TypedCell::Null` and `TypedCell::Str("")` (DuckDB treats missing string as `""`).
    if !by_cols.is_empty() && groups.len() > 1 {
        let key_offset = usize::from(tc_span_ms.is_some());
        let mut col_has_str = vec![false; by_cols.len()];
        let mut col_has_null = vec![false; by_cols.len()];
        for gk in groups.keys() {
            for i in 0..by_cols.len() {
                match gk.0.get(key_offset + i) {
                    Some(TypedCell::Str(_)) => col_has_str[i] = true,
                    Some(TypedCell::Null) => col_has_null[i] = true,
                    _ => {}
                }
            }
        }
        let need_reconcile = col_has_str
            .iter()
            .zip(col_has_null.iter())
            .any(|(&s, &n)| s && n);
        if need_reconcile {
            let old = std::mem::take(&mut groups);
            for (mut gk, slots) in old {
                for i in 0..by_cols.len() {
                    if col_has_str[i] && matches!(gk.0.get(key_offset + i), Some(TypedCell::Null)) {
                        gk.0[key_offset + i] = TypedCell::Str(String::new());
                    }
                }
                if let Some(existing) = groups.get_mut(&gk) {
                    for ((a, b), vi) in existing
                        .iter_mut()
                        .zip(slots.into_iter())
                        .zip(val_interners.iter())
                    {
                        if !merge_cold_agg_slot(a, b, vi.as_ref()) {
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "sketch_overflow_on_reconcile",
                            });
                        }
                    }
                } else {
                    groups.insert(gk, slots);
                }
            }
        }
    }

    // Finalize into `(init_cols, init_rows)` while enforcing cgroup-scaled `values()`/`list()`
    // cumulative output byte ceiling (P0-4).
    let max_values_list_bytes = configured_values_list_finalize_max_bytes();
    let (init_cols, init_rows): (Vec<String>, Vec<Vec<TypedCell>>) = match kind {
        AggKind::Stats { aggs, by } => {
            let mut entries: Vec<(ColdGroupKey, Vec<ColdAggSlot>)> = groups.into_iter().collect();
            entries.sort_by(|(ka, _), (kb, _)| ka.cmp_asc_nulls_last(kb));
            let mut cols: Vec<String> = by.to_vec();
            cols.extend(aggs.iter().map(|a| a.alias.clone()));
            let mut values_list_bytes = 0usize;
            let mut rows = Vec::with_capacity(entries.len());
            for (gk, slots) in entries {
                let mut row = gk.0;
                for (slot, vi) in slots.into_iter().zip(val_interners.iter()) {
                    let is_vl = matches!(slot, ColdAggSlot::Values(_) | ColdAggSlot::List(_));
                    let cell = slot.finalize(vi.as_ref());
                    if is_vl {
                        values_list_bytes =
                            values_list_bytes.saturating_add(typed_cell_heap_bytes(&cell));
                        if values_list_bytes > max_values_list_bytes {
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "values_list_finalize_budget_exceeded",
                            });
                        }
                    }
                    row.push(cell);
                }
                rows.push(row);
            }
            (cols, rows)
        }
        AggKind::Timechart { aggs, by, .. } => {
            let mut entries: Vec<(ColdGroupKey, Vec<ColdAggSlot>)> = groups.into_iter().collect();
            entries.sort_by(|(ka, _), (kb, _)| ka.cmp_asc_nulls_last(kb));
            let mut cols = vec!["_time_bucket_ms".to_string()];
            cols.extend(by.iter().cloned());
            cols.extend(aggs.iter().map(|a| a.alias.clone()));
            let mut values_list_bytes = 0usize;
            let mut rows = Vec::with_capacity(entries.len());
            for (gk, slots) in entries {
                let mut row = gk.0;
                for (slot, vi) in slots.into_iter().zip(val_interners.iter()) {
                    let is_vl = matches!(slot, ColdAggSlot::Values(_) | ColdAggSlot::List(_));
                    let cell = slot.finalize(vi.as_ref());
                    if is_vl {
                        values_list_bytes =
                            values_list_bytes.saturating_add(typed_cell_heap_bytes(&cell));
                        if values_list_bytes > max_values_list_bytes {
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "values_list_finalize_budget_exceeded",
                            });
                        }
                    }
                    row.push(cell);
                }
                rows.push(row);
            }
            (cols, rows)
        }
        AggKind::TopRare {
            limit,
            fields,
            show_percent,
            descending,
        } => {
            let total: u64 = groups
                .values()
                .map(|slots| match &slots[0] {
                    ColdAggSlot::Count(c) => *c,
                    _ => 0,
                })
                .sum();
            let mut entries: Vec<(ColdGroupKey, u64)> = groups
                .into_iter()
                .map(|(k, slots)| {
                    let c = match &slots[0] {
                        ColdAggSlot::Count(c) => *c,
                        _ => 0,
                    };
                    (k, c)
                })
                .collect();
            entries.sort_by(|(ka, ca), (kb, cb)| {
                let c_ord = if descending { cb.cmp(ca) } else { ca.cmp(cb) };
                c_ord.then_with(|| ka.cmp_asc_nulls_last(kb))
            });
            entries.truncate(limit);
            let mut cols: Vec<String> = fields.to_vec();
            cols.push("count".to_string());
            if show_percent {
                cols.push("percent".to_string());
            }
            let total_f = total as f64;
            let rows = entries
                .into_iter()
                .map(|(gk, cnt)| {
                    let mut row = gk.0;
                    row.push(TypedCell::I64(cnt as i64));
                    if show_percent {
                        let pct = if total == 0 {
                            0.0
                        } else {
                            (cnt as f64) * 100.0 / total_f
                        };
                        row.push(TypedCell::F64(pct));
                    }
                    row
                })
                .collect();
            (cols, rows)
        }
    };

    let Some((table, truncated)) =
        apply_trailing_stages_columnar(init_cols, init_rows, trailing, config.result_limit)?
    else {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "post_agg_byte_budget_exceeded",
        });
    };
    if truncated {
        telemetry.cold_stats.truncated = true;
    }

    Ok(ColdGear1Outcome::Completed {
        result: ColumnarQueryResult {
            table,
            gear: ExecutionGear::Gear1PureRust,
            executed_gear: EXECUTED_GEAR_GEAR1_COLD_PARQUET.to_string(),
            rows_scanned: hot_rows_evaluated.saturating_add(telemetry.cold_stats.cold_rows_scanned),
            elapsed_ms: started_at.elapsed().as_secs_f64() * 1000.0,
            generated_sql: None,
            truncated,
            histogram: None,
        },
        scan_stats,
        telemetry,
    })
}

fn merge_cold_agg_slot(
    a: &mut ColdAggSlot,
    b: ColdAggSlot,
    val_interner: Option<&ReversibleShardedInterner>,
) -> bool {
    match (a, b) {
        (ColdAggSlot::Count(x), ColdAggSlot::Count(y))
        | (ColdAggSlot::CountField(x), ColdAggSlot::CountField(y)) => {
            *x = x.saturating_add(y);
        }
        (ColdAggSlot::Sum(x), ColdAggSlot::Sum(y)) => {
            *x += y;
        }
        (
            ColdAggSlot::Avg { sum: sa, count: ca },
            ColdAggSlot::Avg { sum: sb, count: cb },
        ) => {
            *sa += sb;
            *ca = ca.saturating_add(cb);
        }
        (ColdAggSlot::Min(x), ColdAggSlot::Min(y)) => {
            if let Some(yv) = y {
                match x {
                    None => *x = Some(yv),
                    Some(xv) if yv.cmp_sort(xv, false) == CmpOrdering::Less => *xv = yv,
                    _ => {}
                }
            }
        }
        (ColdAggSlot::Max(x), ColdAggSlot::Max(y)) => {
            if let Some(yv) = y {
                match x {
                    None => *x = Some(yv),
                    Some(xv) if yv.cmp_sort(xv, false) == CmpOrdering::Greater => *xv = yv,
                    _ => {}
                }
            }
        }
        (ColdAggSlot::Distinct(x), ColdAggSlot::Distinct(y)) => {
            x.merge(y);
        }
        (ColdAggSlot::EstDistinct(x), ColdAggSlot::EstDistinct(y)) => {
            x.merge(&y);
        }
        (ColdAggSlot::Earliest(x), ColdAggSlot::Earliest(y)) => {
            if let Some((bt, bo, bv)) = y {
                let wins = match x {
                    None => true,
                    Some((at, ao, _)) => bt < *at || (bt == *at && bo < *ao),
                };
                if wins {
                    *x = Some((bt, bo, bv));
                }
            }
        }
        (ColdAggSlot::Latest(x), ColdAggSlot::Latest(y)) => {
            if let Some((bt, bo, bv)) = y {
                let wins = match x {
                    None => true,
                    Some((at, ao, _)) => bt > *at || (bt == *at && bo > *ao),
                };
                if wins {
                    *x = Some((bt, bo, bv));
                }
            }
        }
        (ColdAggSlot::First(x), ColdAggSlot::First(y)) => {
            if let Some((bo, bv)) = y {
                let wins = match x {
                    None => true,
                    Some((ao, _)) => bo < *ao,
                };
                if wins {
                    *x = Some((bo, bv));
                }
            }
        }
        (ColdAggSlot::Last(x), ColdAggSlot::Last(y)) => {
            if let Some((bo, bv)) = y {
                let wins = match x {
                    None => true,
                    Some((ao, _)) => bo > *ao,
                };
                if wins {
                    *x = Some((bo, bv));
                }
            }
        }
        (ColdAggSlot::Stdev(x), ColdAggSlot::Stdev(y))
        | (ColdAggSlot::Var(x), ColdAggSlot::Var(y)) => x.merge(&y),
        (ColdAggSlot::Range(x), ColdAggSlot::Range(y)) => x.merge(&y),
        (ColdAggSlot::Values(x), ColdAggSlot::Values(y))
        | (ColdAggSlot::List(x), ColdAggSlot::List(y)) => {
            let _ = x.merge(y, val_interner);
        }
        (ColdAggSlot::Percentile(x), ColdAggSlot::Percentile(y)) => {
            x.merge(&y);
            if x.is_overflowed() {
                return false;
            }
        }
        _ => {}
    }
    true
}

// ============================================================================
// 12. Late-Materialized Bounded Sort + Head(k) & Hot-Fills-Top-K Cold-Skip
// ============================================================================

#[derive(Clone)]
struct ColdSortCandidate {
    sort_keys: Vec<TypedCell>,
    descs: Arc<Vec<bool>>,
    /// Deterministic tie-breaker across files & rows.
    ord: u64,
    file_idx: usize,
    rg_idx: usize,
    row_in_rg: usize,
}

impl PartialEq for ColdSortCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.ord == other.ord && self.sort_keys == other.sort_keys
    }
}
impl Eq for ColdSortCandidate {}

/// Max-heap ordering: "greater" means WORSE (evicted first when heap exceeds `head_k`).
impl Ord for ColdSortCandidate {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        for ((a, b), &desc) in self
            .sort_keys
            .iter()
            .zip(other.sort_keys.iter())
            .zip(self.descs.iter())
        {
            let ord = a.cmp_sort(b, desc);
            if ord != CmpOrdering::Equal {
                return ord;
            }
        }
        self.ord.cmp(&other.ord)
    }
}

impl PartialOrd for ColdSortCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

#[inline]
fn cold_ref_has_unknown_bounds(cref: &ColdSegmentRef) -> bool {
    cref.row_count == 0 || cref.min_event_time_ms > cref.max_event_time_ms
}

fn cold_ref_time_cannot_beat(cref: &ColdSegmentRef, cutoff_ts: i64, descending: bool) -> bool {
    if cold_ref_has_unknown_bounds(cref) {
        return false;
    }
    if descending {
        cref.max_event_time_ms < cutoff_ts
    } else {
        cref.min_event_time_ms > cutoff_ts
    }
}

fn extract_row_i64_col(table: &ColumnarResultTable, row_idx: usize, col_name: &str) -> Option<i64> {
    let col_idx = table
        .columns
        .iter()
        .position(|c| c == col_name)
        .or_else(|| {
            if matches!(col_name, "time" | "_event_time_ms") {
                table.columns.iter().position(|c| c == "event_time_ms")
            } else {
                None
            }
        })?;
    match table.rows.get(row_idx)?.get(col_idx)? {
        TypedCell::I64(v) => Some(*v),
        TypedCell::U64(v) => i64::try_from(*v).ok(),
        TypedCell::F64(v) if v.is_finite() => Some(*v as i64),
        TypedCell::Str(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Merge two `ColumnarResultTable`s with potentially different column sets into a single unified
/// `(columns, rows)` table, preserving column order from `hot_table` + any extra columns from `cold_table`.
fn unify_hot_and_cold_tables(
    hot_table: ColumnarResultTable,
    cold_table: ColumnarResultTable,
) -> (Vec<String>, Vec<Vec<TypedCell>>) {
    if hot_table.rows.is_empty() {
        return (cold_table.columns, cold_table.rows);
    }
    if cold_table.rows.is_empty() {
        return (hot_table.columns, hot_table.rows);
    }
    let mut cols = hot_table.columns;
    let mut col_idx: HashMap<String, usize> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| (c.clone(), i))
        .collect();
    let mut cold_mapping = Vec::with_capacity(cold_table.columns.len());
    for c in cold_table.columns {
        if let Some(&pos) = col_idx.get(&c) {
            cold_mapping.push(pos);
        } else {
            let pos = cols.len();
            col_idx.insert(c.clone(), pos);
            cols.push(c);
            cold_mapping.push(pos);
        }
    }
    let width = cols.len();
    let mut rows = Vec::with_capacity(hot_table.rows.len() + cold_table.rows.len());
    for mut r in hot_table.rows {
        if r.len() < width {
            r.resize(width, TypedCell::Absent);
        }
        rows.push(r);
    }
    for cr in cold_table.rows {
        let mut out = vec![TypedCell::Absent; width];
        for (src_i, cell) in cr.into_iter().enumerate() {
            out[cold_mapping[src_i]] = cell;
        }
        rows.push(out);
    }
    (cols, rows)
}

#[allow(clippy::too_many_arguments)]
fn execute_bounded_sort_head_federated(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    compiled: &CiCompiledFilter,
    core_idx: usize,
    head_idx: usize,
    head_k: usize,
    single_key_time_desc: Option<bool>,
    hot_source: HotSegmentSource<'_>,
    cold_source: &ColdSource<'_>,
    cold_refs_meta: &[&ColdSegmentRef],
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_lo: Option<i64>,
    time_hi: Option<i64>,
    histogram_spec: Option<HistogramSpec>,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
    mut telemetry: ColdParquetTelemetry,
    started_at: Instant,
) -> Result<ColdGear1Outcome> {
    let sort_keys: &[SortKey] = match &plan.stages[core_idx] {
        PipeStage::Sort(keys) => keys,
        _ => {
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "expected_sort_stage",
            });
        }
    };
    let prefix = compile_prefix_stages(&plan.stages[..core_idx])?;
    let between_sort_and_head = &plan.stages[core_idx + 1..head_idx];
    let after_head = &plan.stages[head_idx + 1..];

    // Identify explicit output columns if there is a `Table` stage before `Head` (and no `select_all_fields`).
    let mut pre_head_table_cols: Option<Vec<String>> = None;
    for s in between_sort_and_head {
        if let PipeStage::Table(cols) = s {
            pre_head_table_cols = Some(cols.clone());
        }
    }
    let select_all_sort = plan.select_all_fields && pre_head_table_cols.is_none();
    if select_all_sort && stages_have_bare_fillnull(&plan.stages[..core_idx]) {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "bare_fillnull_select_all",
        });
    }

    let mut scan_stats = ScanStats::default();
    let mut fused_hist_buckets: BTreeMap<i64, u64> = BTreeMap::new();
    let mut fused_hist_total: u64 = 0;
    let mut fused_hist_partial = false;
    let mut hot_truncated = false;
    let budget = Gear1ByteBudget::new(config.max_bytes);

    // Step 1: Execute hot segments FIRST using existing hyper-optimized Gear-1 `QueryEngine`!
    // Strip post-Head stages so we can merge Hot Top-K + Cold Top-K cleanly before applying
    // post-Head stages ONCE on the unified Top-K!
    let hot_table: ColumnarResultTable = if !hot_source.is_empty() {
        let mut hot_plan = plan.clone();
        // Keep everything up to `Sort` + `Head(head_k)`, ensuring sort keys remain projected
        // for the merged Top-K sort!
        let mut hot_stages = plan.stages[..=core_idx].to_vec();
        hot_stages.push(PipeStage::Head(head_k));
        hot_plan.stages = hot_stages;
        for k in sort_keys {
            hot_plan.required_columns.insert(k.field.clone());
        }
        // Re-include any columns needed by `between_sort_and_head` and `after_head`.
        for s in between_sort_and_head.iter().chain(after_head.iter()) {
            collect_stage_input_fields(s, &mut hot_plan.required_columns);
        }

        // Execute hot segments strictly inside Pure-Rust Gear-1 (zero unleased DuckDB spin-up!):
        // implicit wide columns (`raw_data`, `evidences`) on `select_all_fields` are handled via
        // late-materialization + `placed_budget` inside `gear1.rs` and escalate cleanly via
        // `EscalateToGear2` only if the winning rows exceed budget.
        if let Some(eng) = engine {
            let hot_outcome = match hot_source {
                HotSegmentSource::Open(hot_segments) => eng
                    .execute_plan_gear1_only_columnar_with_histogram(
                        &hot_plan,
                        hot_segments,
                        rbac,
                        config.query_telemetry.clone(),
                        cancel,
                        histogram_spec,
                    )?,
                HotSegmentSource::Lazy {
                    segments,
                    batch_size,
                } => eng.execute_plan_over_live_segments_columnar_with_batch_size(
                    &hot_plan,
                    segments,
                    rbac,
                    config.query_telemetry.clone(),
                    cancel,
                    batch_size,
                    histogram_spec,
                )?,
            };
            let (mut hot_res, hs) = match hot_outcome {
                LiveColumnarExecutionOutcome::Completed {
                    result,
                    stats,
                    open_failures,
                } => {
                    telemetry.hot_open_failures.merge(&open_failures);
                    (result, stats)
                }
                LiveColumnarExecutionOutcome::EscalateToGear2 { open_failures } => {
                    telemetry.hot_open_failures.merge(&open_failures);
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "hot_escalated_to_gear2",
                    });
                }
            };
            if hot_res.executed_gear == EXECUTED_GEAR_GEAR2_DUCKDB {
                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "hot_escalated_to_gear2",
                });
            }
            hot_truncated = hot_res.truncated;
            scan_stats.segments_considered += hs.segments_considered;
            scan_stats.segments_pruned_metadata += hs.segments_pruned_metadata;
            scan_stats.stripes_considered += hs.stripes_considered;
            scan_stats.stripes_pruned_metadata += hs.stripes_pruned_metadata;
            scan_stats.stripes_pruned_fuse += hs.stripes_pruned_fuse;
            scan_stats.stripes_scanned += hs.stripes_scanned;
            scan_stats.rows_evaluated += hs.rows_evaluated;
            scan_stats.rows_matched += hs.rows_matched;
            if let Some(fh) = hot_res.histogram.take() {
                for (b, c) in fh.buckets {
                    if !fused_hist_buckets.contains_key(&b) {
                        if fused_hist_buckets.len() >= config.max_groups {
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "histogram_buckets_exceeded",
                            });
                        }
                        if !budget.charge(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES) {
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "byte_budget_exceeded",
                            });
                        }
                    }
                    *fused_hist_buckets.entry(b).or_insert(0) += c;
                }
                fused_hist_total = fused_hist_total.saturating_add(fh.total_count);
                fused_hist_partial |= fh.partial;
            } else if histogram_spec.is_some() {
                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "hot_histogram_missing",
                });
            }
            hot_res.table
        } else {
            // Engine not provided: fallback cleanly when hot segments exist.
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "hot_engine_missing_for_sort_merge",
            });
        }
    } else {
        ColumnarResultTable::empty(Vec::new())
    };
    let hot_rows_evaluated = scan_stats.rows_evaluated;
    if !budget.charge(columnar_table_heap_bytes(&hot_table)) {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "byte_budget_exceeded",
        });
    }

    // Step 2: Hot-fills-Top-K Cold-Skip!!
    // When sorting by timestamp (`single_key_time_desc = Some(desc)`), compute the worst hot
    // timestamp if hot already holds `>= head_k` rows.
    let mut active_time_cutoff: Option<i64> = if let Some(desc) = single_key_time_desc {
        if head_k > 0 && hot_table.rows.len() >= head_k {
            // Find the k-th best timestamp in `hot_table` (hot_table is already sorted!).
            let sort_field = &sort_keys[0].field;
            extract_row_i64_col(&hot_table, head_k - 1, sort_field).or_else(|| {
                let mut ts_vals: Vec<i64> = (0..hot_table.rows.len())
                    .filter_map(|i| extract_row_i64_col(&hot_table, i, sort_field))
                    .collect();
                if ts_vals.len() >= head_k {
                    if desc {
                        ts_vals.sort_unstable_by(|a, b| b.cmp(a));
                    } else {
                        ts_vals.sort_unstable();
                    }
                    Some(ts_vals[head_k - 1])
                } else {
                    None
                }
            })
        } else {
            None
        }
    } else {
        None
    };

    // Order cold file indices best-first for time-ordered Top-K! Unknown-bounds segments are ALWAYS
    // sorted first so wave-level monotone early `break` can never skip them.
    let mut cold_order: Vec<usize> = (0..cold_refs_meta.len()).collect();
    if let Some(desc) = single_key_time_desc {
        cold_order.sort_by(|&a, &b| {
            let ca = cold_refs_meta[a];
            let cb = cold_refs_meta[b];
            let ua = cold_ref_has_unknown_bounds(ca);
            let ub = cold_ref_has_unknown_bounds(cb);
            ub.cmp(&ua).then_with(|| {
                if desc {
                    cb.max_event_time_ms
                        .cmp(&ca.max_event_time_ms)
                        .then_with(|| cb.min_event_time_ms.cmp(&ca.min_event_time_ms))
                } else {
                    ca.min_event_time_ms
                        .cmp(&cb.min_event_time_ms)
                        .then_with(|| ca.max_event_time_ms.cmp(&cb.max_event_time_ms))
                }
            })
        });
    }

    // If `histogram_spec` is NONE and `active_time_cutoff` ALREADY beats every cold file ->
    // 0 S3 cold fetches, 0 Parquet opens!!
    if histogram_spec.is_none() {
        if let (Some(desc), Some(cutoff)) = (single_key_time_desc, active_time_cutoff) {
            let before = cold_order.len();
            cold_order.retain(|&idx| !cold_ref_time_cannot_beat(cold_refs_meta[idx], cutoff, desc));
            let skipped = before - cold_order.len();
            telemetry.files_skipped_topk_cutoff += skipped;
            telemetry.cold_stats.cold_segments_pruned_time_or_class += skipped;
        }
    }

    // Step 3: Late-Materialized Pass 1 over surviving cold Parquet files!
    // Project ONLY filter + RBAC + time + pre-sort prefix + sort-key columns (NO `_ocsf_json`,
    // NO `raw_data`, NO wide columns unless required by a filter!).
    let mut pass1_cols = collect_required_logical_cols_for_prefix_and_stage(plan, core_idx);
    if histogram_spec.is_some() || single_key_time_desc.is_some() {
        pass1_cols.insert("event_time_ms".to_string());
    }
    let need_json_pass1 = compiled.needs_all_text()
        || !compiled.referenced_array_paths().is_empty()
        || stages_need_json_or_array(&plan.stages[..=core_idx]);
    let need_keyword_pass1 =
        compiled.needs_all_text() || stages_have_keyword(&plan.stages[..=core_idx]);
    let need_class_uid =
        plan.class_uid_hint.is_some() || class_uid_set.is_some() || plan.class_uid_set.as_ref().is_some();
    let need_event_time =
        time_lo.is_some() || time_hi.is_some() || histogram_spec.is_some() || single_key_time_desc.is_some();

    let descs = Arc::new(sort_keys.iter().map(|k| k.descending).collect::<Vec<bool>>());
    let mut cold_heap: BinaryHeap<ColdSortCandidate> =
        BinaryHeap::with_capacity(head_k.min(16_384).saturating_add(1));
    let mut row_ord_counter: u64 = 0;
    let mut overlay = RowOverlay::default();
    let mut last_error: Option<String> = None;
    let wave_sz = config.fetch_wave_size.max(1);

    let mut idx_pos = 0usize;
    while idx_pos < cold_order.len() {
        if let Some(c) = cancel {
            c.check()?;
        }
        // Check wave-level early cutoff when no histogram is needed!
        if histogram_spec.is_none() {
            if let (Some(desc), Some(cutoff)) = (single_key_time_desc, active_time_cutoff) {
                let first_cref = cold_refs_meta[cold_order[idx_pos]];
                if cold_ref_time_cannot_beat(first_cref, cutoff, desc) {
                    let remaining = cold_order.len() - idx_pos;
                    telemetry.files_skipped_topk_cutoff += remaining;
                    telemetry.cold_stats.cold_segments_pruned_time_or_class += remaining;
                    break;
                }
            }
        }
        let end_pos = (idx_pos + wave_sz).min(cold_order.len());
        let wave_slice = &cold_order[idx_pos..end_pos];
        idx_pos = end_pos;

        let wave_files = pin_cold_wave(
            cold_source,
            wave_slice,
            rbac,
            cancel,
            &mut telemetry,
            &mut last_error,
        )?;

        for (file_idx, opened) in wave_files {
            if let Some(c) = cancel {
                c.check()?;
            }
            // Can this file even beat our Top-K cutoff? If not and we only need histogram, still
            // scan minimal columns for histogram without pushing candidates into `cold_heap`!
            let skip_topk_for_file = match (single_key_time_desc, active_time_cutoff) {
                (Some(desc), Some(cutoff)) => cold_ref_time_cannot_beat(&opened.cref, cutoff, desc),
                _ => false,
            };
            if skip_topk_for_file && histogram_spec.is_none() {
                telemetry.files_skipped_topk_cutoff += 1;
                telemetry.cold_stats.cold_segments_pruned_time_or_class += 1;
                continue;
            }

            let file = match File::open(&opened.path) {
                Ok(f) => f,
                Err(e) => {
                    last_error = Some(e.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };
            let builder = match ParquetRecordBatchReaderBuilder::try_new(file) {
                Ok(b) => b,
                Err(e) => {
                    last_error = Some(e.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };
            let num_rgs = builder.metadata().num_row_groups();
            telemetry.row_groups_considered += num_rgs;
            let eff_lo = if histogram_spec.is_none() {
                match (single_key_time_desc, active_time_cutoff) {
                    (Some(true), Some(cutoff)) => Some(time_lo.map_or(cutoff, |l| l.max(cutoff))),
                    _ => time_lo,
                }
            } else {
                time_lo
            };
            let eff_hi = if histogram_spec.is_none() {
                match (single_key_time_desc, active_time_cutoff) {
                    (Some(false), Some(cutoff)) => Some(time_hi.map_or(cutoff, |h| h.min(cutoff))),
                    _ => time_hi,
                }
            } else {
                time_hi
            };

            let (surviving_rgs, pruned_rgs) = prune_parquet_row_groups(
                builder.metadata(),
                builder.schema().as_ref(),
                Some(&opened.cref),
                plan,
                compiled,
                rbac,
                class_uid_set,
                (eff_lo, eff_hi),
            );
            telemetry.row_groups_pruned += pruned_rgs;
            if surviving_rgs.is_empty() {
                continue;
            }

            let has_full_ocsf_json = builder.schema().field_with_name("_ocsf_json").is_ok();
            let mut file_pass1_cols = pass1_cols.clone();
            if need_keyword_pass1 && !has_full_ocsf_json {
                for f in builder.schema().fields() {
                    file_pass1_cols.insert(f.name().clone());
                }
            }

            let Some(fp) = build_parquet_projection_plan(
                builder.metadata(),
                builder.schema().as_ref(),
                builder.parquet_schema(),
                Some(&opened.cref),
                &file_pass1_cols,
                need_json_pass1,
                rbac,
                need_class_uid,
                need_event_time,
            ) else {
                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "unsupported_nested_parquet_column",
                });
            };
            let mut eff_batch_size = config.batch_size.max(1);
            for &rg_idx in &surviving_rgs {
                let Some(bs) = choose_effective_parquet_batch_size(
                    builder.metadata().row_group(rg_idx),
                    &fp.col_name_to_batch_idx,
                    eff_batch_size,
                    config.max_bytes,
                ) else {
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "projected_row_group_exceeds_budget",
                    });
                };
                eff_batch_size = eff_batch_size.min(bs);
            }
            let mask =
                ProjectionMask::roots(builder.parquet_schema(), fp.root_indices.iter().copied());
            let metadata = Arc::clone(builder.metadata());
            telemetry.row_groups_scanned += surviving_rgs.len();
            if let Some(ref qt) = config.query_telemetry {
                qt.add_stripes_total(surviving_rgs.len() as u64);
            }

            // Read one row group at a time into a per-file transactional buffer so mid-file
            // corrupt Parquet decode/I/O errors never taint `cold_heap` or `fused_hist_buckets`.
            drop(builder);
            let mut file_heap: BinaryHeap<ColdSortCandidate> =
                BinaryHeap::with_capacity(head_k.min(4_096).saturating_add(1));
            let mut file_heap_charged = 0usize;
            let mut file_hist_buckets: BTreeMap<i64, u64> = BTreeMap::new();
            let mut file_hist_total = 0u64;
            let mut file_rows_scanned = 0usize;
            let mut file_rows_matched = 0usize;
            let mut file_eval = 0usize;
            let mut file_matched = 0usize;
            let mut file_rg_progress: Vec<(u64, u64)> = Vec::with_capacity(surviving_rgs.len());
            let mut file_failed = false;

            'rg_loop: for &rg_idx in &surviving_rgs {
                if let Some(c) = cancel {
                    c.check()?;
                }
                let rg_bytes = metadata.row_group(rg_idx).total_byte_size().max(0) as u64;
                let reader = match File::open(&opened.path)
                    .map_err(anyhow::Error::from)
                    .and_then(|f_rg| {
                        ParquetRecordBatchReaderBuilder::try_new(f_rg)
                            .map_err(anyhow::Error::from)
                    })
                    .and_then(|b_rg| {
                        b_rg.with_projection(mask.clone())
                            .with_row_groups(vec![rg_idx])
                            .with_batch_size(eff_batch_size)
                            .build()
                            .map_err(anyhow::Error::from)
                    }) {
                    Ok(r) => r,
                    Err(err) => {
                        if is_cancellation_anyhow(&err, cancel) {
                            return Err(err);
                        }
                        tracing::warn!(
                            segment_id = %opened.cref.segment_id,
                            rg_idx,
                            error = %err,
                            "mid-file cold Parquet open/build error in Sort+Head Pass 1; discarding file delta"
                        );
                        last_error = Some(err.to_string());
                        telemetry.record_failure(&opened.cref.segment_id);
                        telemetry.cold_stats.cold_segments_read =
                            telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                        file_failed = true;
                        break 'rg_loop;
                    }
                };

                let mut rg_row_base = 0usize;
                for batch_res in reader {
                    if let Some(c) = cancel {
                        c.check()?;
                    }
                    let batch = match batch_res {
                        Ok(b) => b,
                        Err(e) => {
                            let err = anyhow::Error::from(e);
                            if is_cancellation_anyhow(&err, cancel) {
                                return Err(err);
                            }
                            tracing::warn!(
                                segment_id = %opened.cref.segment_id,
                                rg_idx,
                                error = %err,
                                "mid-file cold Parquet decode error in Sort+Head Pass 1; discarding file delta"
                            );
                            last_error = Some(err.to_string());
                            telemetry.record_failure(&opened.cref.segment_id);
                            telemetry.cold_stats.cold_segments_read =
                                telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                            file_failed = true;
                            break 'rg_loop;
                        }
                    };
                    let nrows = batch.num_rows();
                    if nrows == 0 {
                        continue;
                    }
                    if batch.get_array_memory_size() > config.max_bytes {
                        budget.release(file_heap_charged);
                        return Ok(ColdGear1Outcome::FallbackToDuckDb {
                            reason: "parquet_batch_exceeds_byte_budget",
                        });
                    }
                    let Some(view) = ArrowBatchView::from_parquet_batch(&batch, &fp) else {
                        budget.release(file_heap_charged);
                        return Ok(ColdGear1Outcome::FallbackToDuckDb {
                            reason: "unsupported_parquet_batch_column",
                        });
                    };
                    for r in 0..nrows {
                        if (r & 1023) == 0 {
                            if let Some(c) = cancel {
                                c.check()?;
                            }
                            if budget.is_exceeded() {
                                budget.release(file_heap_charged);
                                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                    reason: "byte_budget_exceeded",
                                });
                            }
                        }
                        file_rows_scanned += 1;
                        if !view.row_passes_cold_rbac_and_bounds(
                            r,
                            rbac,
                            plan.class_uid_hint,
                            class_uid_set.or(plan.class_uid_set.as_ref()),
                            time_lo,
                            time_hi,
                        ) {
                            continue;
                        }
                        let mut json_cache: Option<Value> = None;
                        if !view.eval_filter_node(&compiled.root, r, &mut json_cache) {
                            continue;
                        }
                        file_rows_matched += 1;
                        file_eval += 1;

                        if !prefix.is_empty()
                            && !overlay.apply_prefix(&prefix, &view, r, &mut json_cache)
                        {
                            continue;
                        }
                        file_matched += 1;

                        if let Some(hspec) = histogram_spec {
                            let ts = view.event_time_ms(r).unwrap_or(0);
                            let bucket = ts.div_euclid(hspec.span_ms).saturating_mul(hspec.span_ms);
                            if !file_hist_buckets.contains_key(&bucket) {
                                if !fused_hist_buckets.contains_key(&bucket)
                                    && fused_hist_buckets
                                        .len()
                                        .saturating_add(file_hist_buckets.len())
                                        >= config.max_groups
                                {
                                    budget.release(file_heap_charged);
                                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                        reason: "histogram_buckets_exceeded",
                                    });
                                }
                                if !budget.charge(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES) {
                                    budget.release(file_heap_charged);
                                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                        reason: "byte_budget_exceeded",
                                    });
                                }
                                file_heap_charged = file_heap_charged
                                    .saturating_add(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES);
                            }
                            *file_hist_buckets.entry(bucket).or_insert(0) += 1;
                            file_hist_total = file_hist_total.saturating_add(1);
                        }

                        if head_k == 0 || skip_topk_for_file {
                            continue;
                        }

                        let mut kvals = Vec::with_capacity(sort_keys.len());
                        for k in sort_keys {
                            kvals.push(overlay.resolve_cell(&k.field, &view, r, &mut json_cache));
                        }
                        let cand = ColdSortCandidate {
                            sort_keys: kvals,
                            descs: Arc::clone(&descs),
                            ord: row_ord_counter,
                            file_idx,
                            rg_idx,
                            row_in_rg: rg_row_base + r,
                        };
                        row_ord_counter = row_ord_counter.saturating_add(1);

                        if file_heap.len() < head_k {
                            let bytes = cand
                                .sort_keys
                                .iter()
                                .map(cell_heap_bytes)
                                .fold(64usize, usize::saturating_add);
                            if !budget.charge(bytes) {
                                budget.release(file_heap_charged);
                                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                    reason: "byte_budget_exceeded",
                                });
                            }
                            file_heap_charged = file_heap_charged.saturating_add(bytes);
                            file_heap.push(cand);
                        } else if let Some(worst) = file_heap.peek() {
                            if cand.cmp(worst) == CmpOrdering::Less {
                                let new_bytes = cand
                                    .sort_keys
                                    .iter()
                                    .map(cell_heap_bytes)
                                    .fold(64usize, usize::saturating_add);
                                let old_bytes = worst
                                    .sort_keys
                                    .iter()
                                    .map(cell_heap_bytes)
                                    .fold(64usize, usize::saturating_add);
                                if new_bytes > old_bytes {
                                    let diff = new_bytes - old_bytes;
                                    if !budget.charge(diff) {
                                        budget.release(file_heap_charged);
                                        return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                            reason: "byte_budget_exceeded",
                                        });
                                    }
                                    file_heap_charged = file_heap_charged.saturating_add(diff);
                                } else {
                                    let diff = old_bytes - new_bytes;
                                    budget.release(diff);
                                    file_heap_charged = file_heap_charged.saturating_sub(diff);
                                }
                                file_heap.pop();
                                file_heap.push(cand);
                            }
                        }
                    }
                    rg_row_base += nrows;
                }
                file_rg_progress.push((rg_row_base as u64, rg_bytes));
            }

            if file_failed {
                budget.release(file_heap_charged);
                continue;
            }

            // Transactional commit of completed file into global heap & histogram.
            telemetry.cold_stats.cold_rows_scanned += file_rows_scanned;
            telemetry.cold_stats.cold_rows_matched += file_rows_matched;
            scan_stats.rows_evaluated += file_eval;
            scan_stats.rows_matched += file_matched;
            for (b, c) in file_hist_buckets {
                if fused_hist_buckets.contains_key(&b) {
                    budget.release(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES);
                } else if fused_hist_buckets.len() >= config.max_groups {
                    budget.release(file_heap_charged);
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "histogram_buckets_exceeded",
                    });
                }
                *fused_hist_buckets.entry(b).or_insert(0) += c;
            }
            fused_hist_total = fused_hist_total.saturating_add(file_hist_total);

            for cand in file_heap.into_vec() {
                let cbytes = cand
                    .sort_keys
                    .iter()
                    .map(cell_heap_bytes)
                    .fold(64usize, usize::saturating_add);
                if cold_heap.len() < head_k {
                    cold_heap.push(cand);
                } else if let Some(worst) = cold_heap.peek() {
                    if cand.cmp(worst) == CmpOrdering::Less {
                        let wbytes = worst
                            .sort_keys
                            .iter()
                            .map(cell_heap_bytes)
                            .fold(64usize, usize::saturating_add);
                        cold_heap.pop();
                        cold_heap.push(cand);
                        budget.release(wbytes);
                    } else {
                        budget.release(cbytes);
                    }
                } else {
                    budget.release(cbytes);
                }
            }
            if let Some(ref qt) = config.query_telemetry {
                for (rows, bytes) in file_rg_progress {
                    qt.record_stripe(rows, bytes);
                }
            }

            // Tighten time cutoff if cold heap alone is full (for single-key time sort).
            if let Some(desc) = single_key_time_desc {
                if cold_heap.len() >= head_k {
                    if let Some(TypedCell::I64(cold_worst)) =
                        cold_heap.peek().and_then(|c| c.sort_keys.first())
                    {
                        active_time_cutoff = Some(match active_time_cutoff {
                            None => *cold_worst,
                            Some(cur) => {
                                if desc {
                                    cur.max(*cold_worst)
                                } else {
                                    cur.min(*cold_worst)
                                }
                            }
                        });
                    }
                }
            }
        }
    }

    check_cold_outage(&telemetry, last_error.clone(), config.fail_closed_on_partial_outage)?;

    // Step 4: Pass 2 Late-Materialization Hydration of ONLY the `<= head_k` winning cold rows!
    let cold_winners: Vec<ColdSortCandidate> = cold_heap.into_sorted_vec();
    let cold_table = if cold_winners.is_empty() {
        ColumnarResultTable::empty(Vec::new())
    } else {
        match hydrate_cold_sort_winners(
            plan,
            &prefix,
            sort_keys,
            pre_head_table_cols.as_deref(),
            after_head,
            cold_source,
            &cold_winners,
            rbac,
            config,
            cancel,
            &budget,
            &mut telemetry,
            &mut last_error,
        )? {
            Some(t) => t,
            None => {
                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "hydration_fallback",
                });
            }
        }
    };

    // Step 5: Merge Hot Top-K (`<= k`) + Cold Top-K (`<= k`), re-sort by `sort_keys`, truncate to `head_k`,
    // then apply `between_sort_and_head` (e.g. `Table`/`Rename`) and `after_head` ONCE!
    let (merged_cols, mut merged_rows) = unify_hot_and_cold_tables(hot_table, cold_table);
    let resolved_sort_keys: Vec<(Option<usize>, bool)> = sort_keys
        .iter()
        .map(|k| {
            let pos = merged_cols.iter().position(|c| c == &k.field).or_else(|| {
                if matches!(k.field.as_str(), "time" | "_event_time_ms") {
                    merged_cols.iter().position(|c| c == "event_time_ms")
                } else {
                    None
                }
            });
            (pos, k.descending)
        })
        .collect();

    merged_rows.sort_by(|a, b| {
        for &(col_idx, desc) in &resolved_sort_keys {
            let Some(ci) = col_idx else {
                continue;
            };
            let ord = a[ci].cmp_sort(&b[ci], desc);
            if ord != CmpOrdering::Equal {
                return ord;
            }
        }
        CmpOrdering::Equal
    });
    merged_rows.truncate(head_k);

    let mut post_stages: Vec<PipeStage> =
        Vec::with_capacity(between_sort_and_head.len() + after_head.len());
    post_stages.extend_from_slice(between_sort_and_head);
    post_stages.extend_from_slice(after_head);
    let Some((table, post_truncated)) =
        apply_trailing_stages_columnar(merged_cols, merged_rows, &post_stages, config.result_limit)?
    else {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "post_agg_byte_budget_exceeded",
        });
    };
    let truncated = hot_truncated || post_truncated;
    if truncated {
        telemetry.cold_stats.truncated = true;
    }

    let histogram = histogram_spec.map(|hspec| FusedHistogram {
        span_ms: hspec.span_ms,
        buckets: fused_hist_buckets.into_iter().collect(),
        total_count: fused_hist_total,
        partial: fused_hist_partial,
    });

    Ok(ColdGear1Outcome::Completed {
        result: ColumnarQueryResult {
            table,
            gear: ExecutionGear::Gear1PureRust,
            executed_gear: EXECUTED_GEAR_GEAR1_COLD_PARQUET.to_string(),
            rows_scanned: hot_rows_evaluated.saturating_add(telemetry.cold_stats.cold_rows_scanned),
            elapsed_ms: started_at.elapsed().as_secs_f64() * 1000.0,
            generated_sql: None,
            truncated,
            histogram,
        },
        scan_stats,
        telemetry,
    })
}

#[allow(clippy::too_many_arguments)]
fn hydrate_cold_sort_winners(
    plan: &OptimizedNplPlan,
    prefix: &[CompiledPrefixStage],
    sort_keys: &[SortKey],
    pre_head_table_cols: Option<&[String]>,
    after_head: &[PipeStage],
    cold_source: &ColdSource<'_>,
    winners: &[ColdSortCandidate],
    rbac: &RbacScope,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
    budget: &Gear1ByteBudget,
    telemetry: &mut ColdParquetTelemetry,
    last_error: &mut Option<String>,
) -> Result<Option<ColumnarResultTable>> {
    // Group winning positions by `(file_idx -> rg_idx -> Vec<(row_in_rg, winner_slot)>)`.
    let mut by_file: BTreeMap<usize, BTreeMap<usize, Vec<(usize, usize)>>> = BTreeMap::new();
    for (slot, w) in winners.iter().enumerate() {
        by_file
            .entry(w.file_idx)
            .or_default()
            .entry(w.rg_idx)
            .or_default()
            .push((w.row_in_rg, slot));
    }

    let select_all = plan.select_all_fields && pre_head_table_cols.is_none();
    let need_json_for_stages = stages_need_json_or_array(&plan.stages);
    let need_keyword_for_stages = stages_have_keyword(&plan.stages);
    let needed_cols: BTreeSet<String> = if select_all {
        let mut s = BTreeSet::new();
        for sys in [
            "_id",
            "event_time_ms",
            "ingest_time_ms",
            "class_uid",
            "source_type",
            "source_type_id",
            "ocsf_version",
        ] {
            s.insert(sys.to_string());
        }
        for k in sort_keys {
            s.insert(k.field.clone());
        }
        for p in prefix {
            collect_stage_input_fields(&p.stage, &mut s);
        }
        s
    } else {
        let mut s = collect_all_plan_logical_cols(plan);
        for k in sort_keys {
            s.insert(k.field.clone());
        }
        if let Some(tcols) = pre_head_table_cols {
            for c in tcols {
                s.insert(c.clone());
            }
        }
        for st in after_head {
            collect_stage_input_fields(st, &mut s);
        }
        s
    };
    let explicit_cols: Vec<String> = needed_cols.iter().cloned().collect();

    let mut hydrated_maps: Vec<Option<BTreeMap<String, Value>>> = vec![None; winners.len()];
    let mut hydrated_typed: Vec<Option<Vec<TypedCell>>> = vec![None; winners.len()];
    let mut overlay = RowOverlay::default();

    for (file_idx, rgs_map) in by_file {
        if let Some(c) = cancel {
            c.check()?;
        }
        let mut dummy_tel = ColdParquetTelemetry::default();
        let mut pinned_one = pin_cold_wave(
            cold_source,
            &[file_idx],
            rbac,
            cancel,
            &mut dummy_tel,
            last_error,
        )?;
        let Some((_, opened)) = pinned_one.pop() else {
            // Re-pin failed after Pass 1: record failure and fail closed if required.
            if let Some(fid) = dummy_tel.failed_cold_segment_ids.first() {
                telemetry.record_failure(fid);
            } else {
                telemetry.cold_segments_failed += 1;
            }
            telemetry.cold_stats.cold_segments_read =
                telemetry.cold_stats.cold_segments_read.saturating_sub(1);
            check_cold_outage(telemetry, last_error.clone(), config.fail_closed_on_partial_outage)?;
            return Ok(None);
        };
        let builder = match File::open(&opened.path)
            .map_err(anyhow::Error::from)
            .and_then(|f| ParquetRecordBatchReaderBuilder::try_new(f).map_err(anyhow::Error::from))
        {
            Ok(b) => b,
            Err(err) => {
                if is_cancellation_anyhow(&err, cancel) {
                    return Err(err);
                }
                *last_error = Some(err.to_string());
                telemetry.record_failure(&opened.cref.segment_id);
                telemetry.cold_stats.cold_segments_read =
                    telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                check_cold_outage(
                    telemetry,
                    last_error.clone(),
                    config.fail_closed_on_partial_outage,
                )?;
                continue;
            }
        };
        // If `select_all` (or keyword search) and `_ocsf_json` is NOT in schema, project ALL physical columns!
        let mut file_needed = needed_cols.clone();
        let has_full_ocsf_json = builder.schema().field_with_name("_ocsf_json").is_ok();
        if (select_all || need_keyword_for_stages) && !has_full_ocsf_json {
            for f in builder.schema().fields() {
                file_needed.insert(f.name().clone());
            }
        }
        let Some(fp) = build_parquet_projection_plan(
            builder.metadata(),
            builder.schema().as_ref(),
            builder.parquet_schema(),
            Some(&opened.cref),
            &file_needed,
            (select_all && has_full_ocsf_json) || need_json_for_stages,
            rbac,
            false,
            true,
        ) else {
            return Ok(None);
        };
        let mut eff_batch_size = config.batch_size.max(1);
        for &rg_idx in rgs_map.keys() {
            let Some(bs) = choose_effective_parquet_batch_size(
                builder.metadata().row_group(rg_idx),
                &fp.col_name_to_batch_idx,
                eff_batch_size,
                config.max_bytes,
            ) else {
                return Ok(None);
            };
            eff_batch_size = eff_batch_size.min(bs);
        }
        let mask = ProjectionMask::roots(builder.parquet_schema(), fp.root_indices.iter().copied());
        drop(builder);

        let mut file_slots_touched: Vec<usize> = Vec::new();
        let mut file_charged = 0usize;
        let mut file_failed = false;

        'pass2_rg: for (rg_idx, mut row_targets) in rgs_map {
            if let Some(c) = cancel {
                c.check()?;
            }
            row_targets.sort_unstable_by_key(|&(row_in_rg, _)| row_in_rg);
            let reader = match File::open(&opened.path)
                .map_err(anyhow::Error::from)
                .and_then(|f_rg| {
                    ParquetRecordBatchReaderBuilder::try_new(f_rg).map_err(anyhow::Error::from)
                })
                .and_then(|b_rg| {
                    b_rg.with_projection(mask.clone())
                        .with_row_groups(vec![rg_idx])
                        .with_batch_size(eff_batch_size)
                        .build()
                        .map_err(anyhow::Error::from)
                }) {
                Ok(r) => r,
                Err(err) => {
                    if is_cancellation_anyhow(&err, cancel) {
                        return Err(err);
                    }
                    *last_error = Some(err.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    file_failed = true;
                    break 'pass2_rg;
                }
            };

            let mut rg_row_base = 0usize;
            let mut tgt_pos = 0usize;
            for batch_res in reader {
                if let Some(c) = cancel {
                    c.check()?;
                }
                if tgt_pos >= row_targets.len() {
                    break;
                }
                let batch = match batch_res {
                    Ok(b) => b,
                    Err(e) => {
                        let err = anyhow::Error::from(e);
                        if is_cancellation_anyhow(&err, cancel) {
                            return Err(err);
                        }
                        tracing::warn!(
                            segment_id = %opened.cref.segment_id,
                            rg_idx,
                            error = %err,
                            "mid-file cold Parquet decode error in Sort+Head Pass 2; discarding file slots"
                        );
                        *last_error = Some(err.to_string());
                        telemetry.record_failure(&opened.cref.segment_id);
                        telemetry.cold_stats.cold_segments_read =
                            telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                        file_failed = true;
                        break 'pass2_rg;
                    }
                };
                if batch.get_array_memory_size() > config.max_bytes {
                    budget.release(file_charged);
                    return Ok(None);
                }
                let nrows = batch.num_rows();
                let batch_end = rg_row_base + nrows;
                if row_targets[tgt_pos].0 >= batch_end {
                    rg_row_base = batch_end;
                    continue;
                }
                let Some(view) = ArrowBatchView::from_parquet_batch(&batch, &fp) else {
                    budget.release(file_charged);
                    return Ok(None);
                };
                while tgt_pos < row_targets.len() && row_targets[tgt_pos].0 < batch_end {
                    if (tgt_pos & 1023) == 0 {
                        if let Some(c) = cancel {
                            c.check()?;
                        }
                    }
                    let (target_row, win_slot) = row_targets[tgt_pos];
                    let r = target_row - rg_row_base;
                    let mut json_cache = None;
                    if !prefix.is_empty() {
                        let _ = overlay.apply_prefix(prefix, &view, r, &mut json_cache);
                    } else {
                        overlay.clear();
                    }
                    if select_all {
                        let map = materialize_full_cold_row_map(&view, &overlay, r, &mut json_cache);
                        let row_bytes = btree_row_heap_bytes(&map);
                        if !budget.charge(row_bytes) {
                            budget.release(file_charged);
                            return Ok(None);
                        }
                        file_charged = file_charged.saturating_add(row_bytes);
                        hydrated_maps[win_slot] = Some(map);
                    } else {
                        let mut row = Vec::with_capacity(explicit_cols.len());
                        let mut row_bytes = 32usize;
                        for col in &explicit_cols {
                            let cell = overlay.resolve_cell(col, &view, r, &mut json_cache);
                            row_bytes = row_bytes.saturating_add(cell_heap_bytes(&cell) + 24);
                            row.push(cell);
                        }
                        if !budget.charge(row_bytes) {
                            budget.release(file_charged);
                            return Ok(None);
                        }
                        file_charged = file_charged.saturating_add(row_bytes);
                        hydrated_typed[win_slot] = Some(row);
                    }
                    file_slots_touched.push(win_slot);
                    tgt_pos += 1;
                }
                rg_row_base = batch_end;
            }
        }

        if file_failed {
            budget.release(file_charged);
            for slot in file_slots_touched {
                hydrated_maps[slot] = None;
                hydrated_typed[slot] = None;
            }
            check_cold_outage(
                telemetry,
                last_error.clone(),
                config.fail_closed_on_partial_outage,
            )?;
        }
    }

    if select_all {
        let maps: Vec<BTreeMap<String, Value>> = hydrated_maps.into_iter().flatten().collect();
        let mut cols_set: BTreeSet<String> = BTreeSet::new();
        for m in &maps {
            for k in m.keys() {
                cols_set.insert(k.clone());
            }
        }
        let matrix_bytes = maps
            .len()
            .saturating_mul(cols_set.len())
            .saturating_mul(std::mem::size_of::<TypedCell>())
            .saturating_add(
                cols_set
                    .iter()
                    .map(|c| c.capacity().saturating_add(24))
                    .fold(0usize, usize::saturating_add),
            );
        if !budget.charge(matrix_bytes) {
            return Ok(None);
        }
        Ok(Some(ColumnarResultTable::from_btree_rows(
            cols_set.into_iter().collect(),
            maps,
        )))
    } else {
        let rows: Vec<Vec<TypedCell>> = hydrated_typed.into_iter().flatten().collect();
        Ok(Some(ColumnarResultTable {
            columns: explicit_cols,
            rows,
        }))
    }
}

// ============================================================================
// 13. Plain Filtered Scan & Early-Stopping `Head(k)`
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn execute_plain_scan_federated(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    compiled: &CiCompiledFilter,
    head_k: Option<usize>,
    hot_source: HotSegmentSource<'_>,
    cold_source: &ColdSource<'_>,
    cold_count: usize,
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_lo: Option<i64>,
    time_hi: Option<i64>,
    histogram_spec: Option<HistogramSpec>,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
    mut telemetry: ColdParquetTelemetry,
    started_at: Instant,
) -> Result<ColdGear1Outcome> {
    let effective_cap = head_k
        .map(|k| k.min(config.result_limit))
        .unwrap_or(config.result_limit);

    // Split `plan.stages` at the FIRST `Table` or `Head` stage so post-`Table` `Rename`/`Eval`/
    // `Where`/`DropColumns`/`FillNull` stages execute in exact pipeline order via
    // `apply_trailing_stages_columnar` rather than being reordered ahead of `Table`!
    let split_idx = plan
        .stages
        .iter()
        .position(|s| matches!(s, PipeStage::Table(_) | PipeStage::Head(_)))
        .unwrap_or(plan.stages.len());
    let pre_stages = &plan.stages[..split_idx];
    let trailing_stages = &plan.stages[split_idx..];
    let trailing_has_where = trailing_stages
        .iter()
        .any(|s| matches!(s, PipeStage::Where(_)));
    if histogram_spec.is_some() && trailing_has_where {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "post_table_where_with_histogram",
        });
    }
    let has_table_in_trailing = trailing_stages
        .iter()
        .any(|s| matches!(s, PipeStage::Table(_)));
    let select_all = plan.select_all_fields && !has_table_in_trailing;
    if select_all && stages_have_bare_fillnull(pre_stages) {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "bare_fillnull_select_all",
        });
    }

    let mut scan_stats = ScanStats::default();
    let mut fused_hist_buckets: BTreeMap<i64, u64> = BTreeMap::new();
    let mut fused_hist_total: u64 = 0;
    let mut fused_hist_partial = false;
    let mut hot_truncated = false;
    let budget = Gear1ByteBudget::new(config.max_bytes);

    // Step 1: Hot segments first via `QueryEngine`.
    let hot_table: ColumnarResultTable = if !hot_source.is_empty() {
        let Some(eng) = engine else {
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "hot_engine_missing_for_plain_scan",
            });
        };
        let hot_outcome = match hot_source {
            HotSegmentSource::Open(hot_segments) => eng
                .execute_plan_gear1_only_columnar_with_histogram(
                    plan,
                    hot_segments,
                    rbac,
                    config.query_telemetry.clone(),
                    cancel,
                    histogram_spec,
                )?,
            HotSegmentSource::Lazy {
                segments,
                batch_size,
            } => eng.execute_plan_over_live_segments_columnar_with_batch_size(
                plan,
                segments,
                rbac,
                config.query_telemetry.clone(),
                cancel,
                batch_size,
                histogram_spec,
            )?,
        };
        let (mut hot_res, hs) = match hot_outcome {
            LiveColumnarExecutionOutcome::Completed {
                result,
                stats,
                open_failures,
            } => {
                telemetry.hot_open_failures.merge(&open_failures);
                (result, stats)
            }
            LiveColumnarExecutionOutcome::EscalateToGear2 { open_failures } => {
                telemetry.hot_open_failures.merge(&open_failures);
                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "hot_escalated_to_gear2",
                });
            }
        };
        if hot_res.executed_gear == EXECUTED_GEAR_GEAR2_DUCKDB {
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "hot_escalated_to_gear2",
            });
        }
        hot_truncated = hot_res.truncated;
        scan_stats.segments_considered += hs.segments_considered;
        scan_stats.segments_pruned_metadata += hs.segments_pruned_metadata;
        scan_stats.stripes_considered += hs.stripes_considered;
        scan_stats.stripes_pruned_metadata += hs.stripes_pruned_metadata;
        scan_stats.stripes_pruned_fuse += hs.stripes_pruned_fuse;
        scan_stats.stripes_scanned += hs.stripes_scanned;
        scan_stats.rows_evaluated += hs.rows_evaluated;
        scan_stats.rows_matched += hs.rows_matched;
        if let Some(fh) = hot_res.histogram.take() {
            for (b, c) in fh.buckets {
                if !fused_hist_buckets.contains_key(&b) {
                    if fused_hist_buckets.len() >= config.max_groups {
                        return Ok(ColdGear1Outcome::FallbackToDuckDb {
                            reason: "histogram_buckets_exceeded",
                        });
                    }
                    if !budget.charge(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES) {
                        return Ok(ColdGear1Outcome::FallbackToDuckDb {
                            reason: "byte_budget_exceeded",
                        });
                    }
                }
                *fused_hist_buckets.entry(b).or_insert(0) += c;
            }
            fused_hist_total = fused_hist_total.saturating_add(fh.total_count);
            fused_hist_partial |= fh.partial;
        } else if histogram_spec.is_some() {
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "hot_histogram_missing",
            });
        }
        hot_res.table
    } else {
        ColumnarResultTable::empty(Vec::new())
    };
    let hot_rows_evaluated = scan_stats.rows_evaluated;
    if !budget.charge(columnar_table_heap_bytes(&hot_table)) {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "byte_budget_exceeded",
        });
    }

    // Early stop if hot already satisfied `Head(k)` and no full histogram needed!
    if histogram_spec.is_none() && head_k.is_some_and(|k| hot_table.rows.len() >= k) {
        telemetry.files_skipped_topk_cutoff += cold_count;
        telemetry.cold_stats.cold_segments_pruned_time_or_class += cold_count;
        let mut table = hot_table;
        let truncated = hot_truncated || table.rows.len() > config.result_limit;
        table.rows.truncate(effective_cap);
        if truncated {
            telemetry.cold_stats.truncated = true;
        }
        return Ok(ColdGear1Outcome::Completed {
            result: ColumnarQueryResult {
                table,
                gear: ExecutionGear::Gear1PureRust,
                executed_gear: EXECUTED_GEAR_GEAR1_COLD_PARQUET.to_string(),
                rows_scanned: hot_rows_evaluated,
                elapsed_ms: started_at.elapsed().as_secs_f64() * 1000.0,
                generated_sql: None,
                truncated,
                histogram: None,
            },
            scan_stats,
            telemetry,
        });
    }

    let remaining_rows_wanted = effective_cap.saturating_sub(hot_table.rows.len());
    let cold_collect_cap = if trailing_has_where {
        config.result_limit
    } else {
        remaining_rows_wanted
    };
    let compiled_prefix = compile_prefix_stages(pre_stages)?;

    let explicit_cols: Vec<String> = if select_all {
        Vec::new()
    } else if let Some(PipeStage::Table(tcols)) = trailing_stages.first() {
        tcols.clone()
    } else {
        let mut s = collect_all_plan_logical_cols(plan);
        for st in pre_stages {
            match st {
                PipeStage::Eval { target, .. } => {
                    s.insert(target.clone());
                }
                PipeStage::Rename(pairs) => {
                    for (_, new_name) in pairs {
                        s.insert(new_name.clone());
                    }
                }
                PipeStage::Bin { field, span, alias } => {
                    let out_col = alias.clone().unwrap_or_else(|| match span {
                        BinSpec::TimeMs(_)
                            if matches!(
                                field.as_str(),
                                "event_time_ms" | "time" | "_time" | "timestamp"
                            ) =>
                        {
                            "time_bucket".to_string()
                        }
                        _ => field.clone(),
                    });
                    s.insert(out_col);
                }
                PipeStage::Rex {
                    field,
                    pattern,
                    sed_replacement,
                    ..
                } => {
                    if sed_replacement.is_some() {
                        s.insert(field.clone());
                    } else if let Ok(re) = compile_cached_rex_regex(pattern) {
                        let names: Vec<String> =
                            re.capture_names().flatten().map(str::to_string).collect();
                        if names.is_empty() {
                            s.insert("rex_matches".to_string());
                        } else {
                            for n in names {
                                s.insert(n);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        s.into_iter().collect()
    };

    let mut needed_cols = collect_all_plan_logical_cols(plan);
    for col in &explicit_cols {
        needed_cols.insert(col.clone());
    }
    if select_all {
        for sys in [
            "_id",
            "event_time_ms",
            "ingest_time_ms",
            "class_uid",
            "source_type",
            "source_type_id",
            "ocsf_version",
        ] {
            needed_cols.insert(sys.to_string());
        }
    }
    if histogram_spec.is_some() {
        needed_cols.insert("event_time_ms".to_string());
    }

    let need_json_for_filter = compiled.needs_all_text()
        || !compiled.referenced_array_paths().is_empty()
        || stages_need_json_or_array(&plan.stages);
    let need_keyword = compiled.needs_all_text() || stages_have_keyword(&plan.stages);
    let need_class_uid =
        plan.class_uid_hint.is_some() || class_uid_set.is_some() || plan.class_uid_set.is_some();
    let need_event_time = time_lo.is_some()
        || time_hi.is_some()
        || histogram_spec.is_some()
        || needed_cols.contains("event_time_ms");

    let mut cold_maps: Vec<BTreeMap<String, Value>> = Vec::new();
    let mut cold_typed_rows: Vec<Vec<TypedCell>> = Vec::new();
    let mut overlay = RowOverlay::default();
    let mut last_error: Option<String> = None;
    let mut exceeded_limit = false;

    let all_indices: Vec<usize> = (0..cold_count).collect();
    let wave_sz = config.fetch_wave_size.max(1);

    'outer: for chunk in all_indices.chunks(wave_sz) {
        if let Some(c) = cancel {
            c.check()?;
        }
        let wave_files = pin_cold_wave(
            cold_source,
            chunk,
            rbac,
            cancel,
            &mut telemetry,
            &mut last_error,
        )?;
        for (_file_idx, opened) in wave_files {
            if let Some(c) = cancel {
                c.check()?;
            }
            let file = match File::open(&opened.path) {
                Ok(f) => f,
                Err(e) => {
                    last_error = Some(e.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };
            let builder = match ParquetRecordBatchReaderBuilder::try_new(file) {
                Ok(b) => b,
                Err(e) => {
                    last_error = Some(e.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };
            telemetry.row_groups_considered += builder.metadata().num_row_groups();
            let (surviving_rgs, pruned_rgs) = prune_parquet_row_groups(
                builder.metadata(),
                builder.schema().as_ref(),
                Some(&opened.cref),
                plan,
                compiled,
                rbac,
                class_uid_set,
                (time_lo, time_hi),
            );
            telemetry.row_groups_pruned += pruned_rgs;
            if surviving_rgs.is_empty() {
                continue;
            }
            let mut file_needed = needed_cols.clone();
            let has_full_ocsf_json = builder.schema().field_with_name("_ocsf_json").is_ok();
            if (select_all || need_keyword) && !has_full_ocsf_json {
                for f in builder.schema().fields() {
                    file_needed.insert(f.name().clone());
                }
            }
            let Some(fp) = build_parquet_projection_plan(
                builder.metadata(),
                builder.schema().as_ref(),
                builder.parquet_schema(),
                Some(&opened.cref),
                &file_needed,
                (select_all && has_full_ocsf_json) || need_json_for_filter,
                rbac,
                need_class_uid,
                need_event_time,
            ) else {
                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "unsupported_nested_parquet_column",
                });
            };
            let mut eff_batch_size = config.batch_size.max(1);
            for &rg_idx in &surviving_rgs {
                let Some(bs) = choose_effective_parquet_batch_size(
                    builder.metadata().row_group(rg_idx),
                    &fp.col_name_to_batch_idx,
                    eff_batch_size,
                    config.max_bytes,
                ) else {
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "projected_row_group_exceeds_budget",
                    });
                };
                eff_batch_size = eff_batch_size.min(bs);
            }
            let mask =
                ProjectionMask::roots(builder.parquet_schema(), fp.root_indices.iter().copied());
            let rg_uncomp_bytes: Vec<u64> = surviving_rgs
                .iter()
                .map(|&idx| builder.metadata().row_group(idx).total_byte_size().max(0) as u64)
                .collect();
            telemetry.row_groups_scanned += surviving_rgs.len();
            if let Some(ref qt) = config.query_telemetry {
                qt.add_stripes_total(surviving_rgs.len() as u64);
            }
            let reader = match builder
                .with_projection(mask)
                .with_row_groups(surviving_rgs)
                .with_batch_size(eff_batch_size)
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    let err = anyhow::Error::from(e);
                    if is_cancellation_anyhow(&err, cancel) {
                        return Err(err);
                    }
                    last_error = Some(err.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };

            let already_collected = if select_all {
                cold_maps.len()
            } else {
                cold_typed_rows.len()
            };
            let mut file_maps: Vec<BTreeMap<String, Value>> = Vec::new();
            let mut file_typed_rows: Vec<Vec<TypedCell>> = Vec::new();
            let mut file_hist_buckets: BTreeMap<i64, u64> = BTreeMap::new();
            let mut file_hist_total = 0u64;
            let mut file_charged = 0usize;
            let mut file_rows_scanned = 0usize;
            let mut file_rows_matched = 0usize;
            let mut file_eval = 0usize;
            let mut file_matched = 0usize;
            let mut file_exceeded_limit = false;
            let mut hit_early_stop = false;
            let mut file_failed = false;

            'batch_loop: for batch_res in reader {
                if let Some(c) = cancel {
                    c.check()?;
                }
                let batch = match batch_res {
                    Ok(b) => b,
                    Err(e) => {
                        let err = anyhow::Error::from(e);
                        if is_cancellation_anyhow(&err, cancel) {
                            return Err(err);
                        }
                        tracing::warn!(
                            segment_id = %opened.cref.segment_id,
                            error = %err,
                            "mid-file cold Parquet decode error in plain scan; discarding file delta"
                        );
                        last_error = Some(err.to_string());
                        telemetry.record_failure(&opened.cref.segment_id);
                        telemetry.cold_stats.cold_segments_read =
                            telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                        file_failed = true;
                        break 'batch_loop;
                    }
                };
                let nrows = batch.num_rows();
                if nrows == 0 {
                    continue;
                }
                if batch.get_array_memory_size() > config.max_bytes {
                    budget.release(file_charged);
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "parquet_batch_exceeds_byte_budget",
                    });
                }
                let Some(view) = ArrowBatchView::from_parquet_batch(&batch, &fp) else {
                    budget.release(file_charged);
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "unsupported_parquet_batch_column",
                    });
                };
                for r in 0..nrows {
                    if (r & 1023) == 0 {
                        if let Some(c) = cancel {
                            c.check()?;
                        }
                        if budget.is_exceeded() {
                            budget.release(file_charged);
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "byte_budget_exceeded",
                            });
                        }
                    }
                    file_rows_scanned += 1;
                    if !view.row_passes_cold_rbac_and_bounds(
                        r,
                        rbac,
                        plan.class_uid_hint,
                        class_uid_set.or(plan.class_uid_set.as_ref()),
                        time_lo,
                        time_hi,
                    ) {
                        continue;
                    }
                    let mut json_cache: Option<Value> = None;
                    if !view.eval_filter_node(&compiled.root, r, &mut json_cache) {
                        continue;
                    }
                    file_rows_matched += 1;
                    file_eval += 1;

                    if !compiled_prefix.is_empty()
                        && !overlay.apply_prefix(&compiled_prefix, &view, r, &mut json_cache)
                    {
                        continue;
                    }
                    file_matched += 1;

                    if let Some(hspec) = histogram_spec {
                        let ts = view.event_time_ms(r).unwrap_or(0);
                        let bucket = ts.div_euclid(hspec.span_ms).saturating_mul(hspec.span_ms);
                        if !file_hist_buckets.contains_key(&bucket) {
                            if !fused_hist_buckets.contains_key(&bucket)
                                && fused_hist_buckets
                                    .len()
                                    .saturating_add(file_hist_buckets.len())
                                    >= config.max_groups
                            {
                                budget.release(file_charged);
                                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                    reason: "histogram_buckets_exceeded",
                                });
                            }
                            if !budget.charge(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES) {
                                budget.release(file_charged);
                                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                    reason: "byte_budget_exceeded",
                                });
                            }
                            file_charged =
                                file_charged.saturating_add(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES);
                        }
                        *file_hist_buckets.entry(bucket).or_insert(0) += 1;
                        file_hist_total = file_hist_total.saturating_add(1);
                    }

                    let collected = already_collected
                        + if select_all {
                            file_maps.len()
                        } else {
                            file_typed_rows.len()
                        };
                    if collected >= cold_collect_cap {
                        if head_k.is_none() || trailing_has_where {
                            file_exceeded_limit = true;
                        }
                        if histogram_spec.is_none() {
                            hit_early_stop = true;
                            break 'batch_loop;
                        }
                        continue;
                    }

                    if select_all {
                        let map =
                            materialize_full_cold_row_map(&view, &overlay, r, &mut json_cache);
                        let row_bytes = btree_row_heap_bytes(&map);
                        if !budget.charge(row_bytes) {
                            budget.release(file_charged);
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "byte_budget_exceeded",
                            });
                        }
                        file_charged = file_charged.saturating_add(row_bytes);
                        file_maps.push(map);
                    } else {
                        let mut row = Vec::with_capacity(explicit_cols.len());
                        let mut bytes = 32usize;
                        for col in &explicit_cols {
                            let cell = overlay.resolve_cell(col, &view, r, &mut json_cache);
                            bytes = bytes.saturating_add(cell_heap_bytes(&cell) + 24);
                            row.push(cell);
                        }
                        if !budget.charge(bytes) {
                            budget.release(file_charged);
                            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                                reason: "byte_budget_exceeded",
                            });
                        }
                        file_charged = file_charged.saturating_add(bytes);
                        file_typed_rows.push(row);
                    }

                    // Early stop as soon as `Head(k)` is filled and no histogram or post-`Table`
                    // `Where` filter is pending!
                    if histogram_spec.is_none() && head_k.is_some() && !trailing_has_where {
                        let now_collected = already_collected
                            + if select_all {
                                file_maps.len()
                            } else {
                                file_typed_rows.len()
                            };
                        if now_collected >= cold_collect_cap {
                            hit_early_stop = true;
                            break 'batch_loop;
                        }
                    }
                }
            }

            if file_failed {
                budget.release(file_charged);
                continue;
            }

            // Transactional commit of completed (or cleanly early-stopped) file.
            telemetry.cold_stats.cold_rows_scanned += file_rows_scanned;
            telemetry.cold_stats.cold_rows_matched += file_rows_matched;
            scan_stats.rows_evaluated += file_eval;
            scan_stats.rows_matched += file_matched;
            exceeded_limit |= file_exceeded_limit;
            for (b, c) in file_hist_buckets {
                if fused_hist_buckets.contains_key(&b) {
                    budget.release(COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES);
                } else if fused_hist_buckets.len() >= config.max_groups {
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "histogram_buckets_exceeded",
                    });
                }
                *fused_hist_buckets.entry(b).or_insert(0) += c;
            }
            fused_hist_total = fused_hist_total.saturating_add(file_hist_total);
            if select_all {
                cold_maps.extend(file_maps);
            } else {
                cold_typed_rows.extend(file_typed_rows);
            }
            if let Some(ref qt) = config.query_telemetry {
                let file_rows = file_rows_scanned as u64;
                for (i, bytes) in rg_uncomp_bytes.into_iter().enumerate() {
                    qt.record_stripe(if i == 0 { file_rows } else { 0 }, bytes);
                }
            }
            if hit_early_stop {
                break 'outer;
            }
        }
    }

    check_cold_outage(&telemetry, last_error, config.fail_closed_on_partial_outage)?;

    let cold_table = if select_all {
        let mut col_set = BTreeSet::new();
        for m in &cold_maps {
            for k in m.keys() {
                col_set.insert(k.clone());
            }
        }
        let matrix_bytes = cold_maps
            .len()
            .saturating_mul(col_set.len())
            .saturating_mul(std::mem::size_of::<TypedCell>())
            .saturating_add(
                col_set
                    .iter()
                    .map(|c| c.capacity().saturating_add(24))
                    .fold(0usize, usize::saturating_add),
            );
        if !budget.charge(matrix_bytes) {
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "byte_budget_exceeded",
            });
        }
        ColumnarResultTable::from_btree_rows(col_set.into_iter().collect(), cold_maps)
    } else {
        ColumnarResultTable {
            columns: explicit_cols,
            rows: cold_typed_rows,
        }
    };

    if trailing_has_where && exceeded_limit {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "post_table_where_exceeded_cap",
        });
    }

    let (cold_table, post_truncated) = if !trailing_stages.is_empty() {
        let Some((t, tr)) = apply_trailing_stages_columnar(
            cold_table.columns,
            cold_table.rows,
            trailing_stages,
            config.result_limit,
        )?
        else {
            return Ok(ColdGear1Outcome::FallbackToDuckDb {
                reason: "post_agg_byte_budget_exceeded",
            });
        };
        (t, tr)
    } else {
        (cold_table, false)
    };

    let (merged_cols, mut merged_rows) = unify_hot_and_cold_tables(hot_table, cold_table);
    let truncated =
        hot_truncated || post_truncated || exceeded_limit || merged_rows.len() > config.result_limit;
    merged_rows.truncate(effective_cap);
    if truncated {
        telemetry.cold_stats.truncated = true;
    }

    let histogram = histogram_spec.map(|hspec| FusedHistogram {
        span_ms: hspec.span_ms,
        buckets: fused_hist_buckets.into_iter().collect(),
        total_count: fused_hist_total,
        partial: fused_hist_partial,
    });

    Ok(ColdGear1Outcome::Completed {
        result: ColumnarQueryResult {
            table: ColumnarResultTable {
                columns: merged_cols,
                rows: merged_rows,
            },
            gear: ExecutionGear::Gear1PureRust,
            executed_gear: EXECUTED_GEAR_GEAR1_COLD_PARQUET.to_string(),
            rows_scanned: hot_rows_evaluated.saturating_add(telemetry.cold_stats.cold_rows_scanned),
            elapsed_ms: started_at.elapsed().as_secs_f64() * 1000.0,
            generated_sql: None,
            truncated,
            histogram,
        },
        scan_stats,
        telemetry,
    })
}

// ============================================================================
// 14. Streaming Cold Parquet Histogram & Total Count (Test-Only Helper)
// ============================================================================

/// Compute exact histogram bucket counts + exact total matching row count over cold Parquet files
/// in a single column-pruned streaming pass (`event_time_ms` + RBAC + filter columns ONLY).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn compute_cold_parquet_histogram_and_total(
    scan_filter: &FilterExpr,
    class_uid_hint: Option<u32>,
    class_uid_set: Option<&ClassUidSet>,
    cold_segments: &[ColdSegmentRef],
    cold_store: &Arc<dyn ObjectStore>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    hist_spec: HistogramSpec,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
) -> Result<Option<(FusedHistogram, ColdParquetTelemetry)>> {
    if hist_spec.span_ms <= 0 {
        bail!("histogram span_ms must be > 0");
    }
    if let Some(c) = cancel {
        c.check()?;
    }
    let mut dummy_plan = crate::query::npl::optimize_plan(crate::query::npl::NplPlan {
        search: scan_filter.clone(),
        stages: Vec::new(),
    });
    let compiled = CiCompiledFilter::compile(scan_filter)?;

    let effective_lo = match (dummy_plan.time_range_hint.0, hist_spec.start_ms) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let effective_hi = match (dummy_plan.time_range_hint.1, hist_spec.end_ms) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let effective_cls = class_uid_hint.or(dummy_plan.class_uid_hint);
    let effective_cls_set_owned: Option<ClassUidSet> =
        class_uid_set.or(dummy_plan.class_uid_set.as_ref()).cloned();
    dummy_plan.time_range_hint = (effective_lo, effective_hi);
    dummy_plan.class_uid_hint = effective_cls;
    dummy_plan.class_uid_set = effective_cls_set_owned.clone();
    let effective_cls_set = effective_cls_set_owned.as_ref();

    reject_native_seg_in_parquet_path(cold_segments)?;
    let (surviving, prune_stats) = prune_cold_segments_for_plan(cold_segments, &dummy_plan, rbac);
    let mut telemetry = ColdParquetTelemetry {
        cold_stats: prune_stats,
        ..Default::default()
    };
    if surviving.is_empty() {
        return Ok(Some((
            FusedHistogram {
                span_ms: hist_spec.span_ms,
                buckets: Vec::new(),
                total_count: 0,
                partial: false,
            },
            telemetry,
        )));
    }

    let cold_count = surviving.len();
    let cold_source = ColdSource::ObjectStore {
        refs: surviving,
        store: cold_store,
        cache: cold_cache,
    };

    let mut needed_cols = BTreeSet::new();
    needed_cols.insert("event_time_ms".to_string());
    collect_filter_fields(scan_filter, &mut needed_cols);
    let need_json = compiled.needs_all_text() || !compiled.referenced_array_paths().is_empty();
    let need_class_uid = effective_cls.is_some() || effective_cls_set.is_some();

    let mut buckets: BTreeMap<i64, u64> = BTreeMap::new();
    let mut total_count = 0u64;
    let mut last_error: Option<String> = None;

    let all_indices: Vec<usize> = (0..cold_count).collect();
    let wave_sz = config.fetch_wave_size.max(1);

    for chunk in all_indices.chunks(wave_sz) {
        if let Some(c) = cancel {
            c.check()?;
        }
        let wave_files = pin_cold_wave(
            &cold_source,
            chunk,
            rbac,
            cancel,
            &mut telemetry,
            &mut last_error,
        )?;
        for (_idx, opened) in wave_files {
            if let Some(c) = cancel {
                c.check()?;
            }
            let file = match File::open(&opened.path) {
                Ok(f) => f,
                Err(e) => {
                    last_error = Some(e.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };
            let builder = match ParquetRecordBatchReaderBuilder::try_new(file) {
                Ok(b) => b,
                Err(e) => {
                    last_error = Some(e.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };
            telemetry.row_groups_considered += builder.metadata().num_row_groups();
            let (surviving_rgs, pruned_rgs) = prune_parquet_row_groups(
                builder.metadata(),
                builder.schema().as_ref(),
                Some(&opened.cref),
                &dummy_plan,
                &compiled,
                rbac,
                effective_cls_set,
                (effective_lo, effective_hi),
            );
            telemetry.row_groups_pruned += pruned_rgs;
            if surviving_rgs.is_empty() {
                continue;
            }
            let Some(fp) = build_parquet_projection_plan(
                builder.metadata(),
                builder.schema().as_ref(),
                builder.parquet_schema(),
                Some(&opened.cref),
                &needed_cols,
                need_json,
                rbac,
                need_class_uid,
                true,
            ) else {
                return Ok(None);
            };
            let mut eff_batch_size = config.batch_size.max(1);
            for &rg_idx in &surviving_rgs {
                let Some(bs) = choose_effective_parquet_batch_size(
                    builder.metadata().row_group(rg_idx),
                    &fp.col_name_to_batch_idx,
                    eff_batch_size,
                    config.max_bytes,
                ) else {
                    return Ok(None);
                };
                eff_batch_size = eff_batch_size.min(bs);
            }
            let mask =
                ProjectionMask::roots(builder.parquet_schema(), fp.root_indices.iter().copied());
            let rg_uncomp_bytes: Vec<u64> = surviving_rgs
                .iter()
                .map(|&idx| builder.metadata().row_group(idx).total_byte_size().max(0) as u64)
                .collect();
            telemetry.row_groups_scanned += surviving_rgs.len();
            if let Some(ref qt) = config.query_telemetry {
                qt.add_stripes_total(surviving_rgs.len() as u64);
            }
            let reader = match builder
                .with_projection(mask)
                .with_row_groups(surviving_rgs)
                .with_batch_size(eff_batch_size)
                .build()
            {
                Ok(r) => r,
                Err(e) => {
                    let err = anyhow::Error::from(e);
                    if is_cancellation_anyhow(&err, cancel) {
                        return Err(err);
                    }
                    last_error = Some(err.to_string());
                    telemetry.record_failure(&opened.cref.segment_id);
                    telemetry.cold_stats.cold_segments_read =
                        telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                    continue;
                }
            };

            let mut file_buckets: BTreeMap<i64, u64> = BTreeMap::new();
            let mut file_total = 0u64;
            let mut file_scanned = 0usize;
            let mut file_matched = 0usize;
            let mut file_failed = false;

            for batch_res in reader {
                if let Some(c) = cancel {
                    c.check()?;
                }
                let batch = match batch_res {
                    Ok(b) => b,
                    Err(e) => {
                        let err = anyhow::Error::from(e);
                        if is_cancellation_anyhow(&err, cancel) {
                            return Err(err);
                        }
                        last_error = Some(err.to_string());
                        telemetry.record_failure(&opened.cref.segment_id);
                        telemetry.cold_stats.cold_segments_read =
                            telemetry.cold_stats.cold_segments_read.saturating_sub(1);
                        file_failed = true;
                        break;
                    }
                };
                let nrows = batch.num_rows();
                if nrows == 0 {
                    continue;
                }
                if batch.get_array_memory_size() > config.max_bytes {
                    return Ok(None);
                }
                let Some(view) = ArrowBatchView::from_parquet_batch(&batch, &fp) else {
                    return Ok(None);
                };
                for r in 0..nrows {
                    if (r & 1023) == 0 {
                        if let Some(c) = cancel {
                            c.check()?;
                        }
                    }
                    file_scanned += 1;
                    if !view.row_passes_cold_rbac_and_bounds(
                        r,
                        rbac,
                        effective_cls,
                        effective_cls_set,
                        effective_lo,
                        effective_hi,
                    ) {
                        continue;
                    }
                    let mut json_cache: Option<Value> = None;
                    if !view.eval_filter_node(&compiled.root, r, &mut json_cache) {
                        continue;
                    }
                    file_matched += 1;
                    let ts = view.event_time_ms(r).unwrap_or(0);
                    let bucket = ts
                        .div_euclid(hist_spec.span_ms)
                        .saturating_mul(hist_spec.span_ms);
                    let max_hist_buckets = config
                        .max_groups
                        .min((config.max_bytes / COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES).max(1));
                    if !file_buckets.contains_key(&bucket)
                        && !buckets.contains_key(&bucket)
                        && buckets.len().saturating_add(file_buckets.len()) >= max_hist_buckets
                    {
                        return Ok(None);
                    }
                    *file_buckets.entry(bucket).or_insert(0) += 1;
                    file_total = file_total.saturating_add(1);
                }
            }
            if file_failed {
                continue;
            }
            telemetry.cold_stats.cold_rows_scanned += file_scanned;
            telemetry.cold_stats.cold_rows_matched += file_matched;
            let max_hist_buckets = config
                .max_groups
                .min((config.max_bytes / COLD_GEAR1_FIXED_GROUP_ENTRY_BYTES).max(1));
            for (b, c) in file_buckets {
                if !buckets.contains_key(&b) && buckets.len() >= max_hist_buckets {
                    return Ok(None);
                }
                *buckets.entry(b).or_insert(0) += c;
            }
            total_count = total_count.saturating_add(file_total);
            if let Some(ref qt) = config.query_telemetry {
                let file_rows = file_scanned as u64;
                for (i, bytes) in rg_uncomp_bytes.into_iter().enumerate() {
                    qt.record_stripe(if i == 0 { file_rows } else { 0 }, bytes);
                }
            }
        }
    }

    check_cold_outage(&telemetry, last_error, config.fail_closed_on_partial_outage)?;

    Ok(Some((
        FusedHistogram {
            span_ms: hist_spec.span_ms,
            buckets: buckets.into_iter().collect(),
            total_count,
            partial: false,
        },
        telemetry,
    )))
}

// ============================================================================
// 15. Public Entry Points (Federated ObjectStore & Direct Local Files)
// ============================================================================

/// Execute an eligible [`OptimizedNplPlan`] across BOTH hot `.seg` segments AND cold `.parquet`
/// segments purely in Rust (ZERO DuckDB buffer-pool allocation, strict `<= 64 MiB` byte budget,
/// row-group statistics pruning, column projection pushdown, fail-closed RBAC, Hot-fills-Top-K
/// cold-skip, and clean fallback via [`ColdGear1Outcome::FallbackToDuckDb`]).
#[allow(clippy::too_many_arguments)]
pub fn execute_federated_cold_parquet_gear1(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_range_override: (Option<i64>, Option<i64>),
    histogram_spec: Option<HistogramSpec>,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
) -> Result<ColdGear1Outcome> {
    execute_federated_cold_parquet_gear1_inner(
        engine,
        plan,
        HotSegmentSource::Open(hot_segments),
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        class_uid_set,
        time_range_override,
        histogram_spec,
        config,
        cancel,
    )
}

/// Bounded-RAM variant of [`execute_federated_cold_parquet_gear1`] that streams local hot
/// [`LiveSegment`]s in `<= 48`-segment waves (dropping each wave's [`SegmentReader`]s before the
/// next wave) so 30d/90d hot+cold queries over 1,000+ hot `.seg` files never open all hot footers
/// into RAM simultaneously.
#[allow(clippy::too_many_arguments)]
pub fn execute_federated_cold_parquet_gear1_over_live_segments(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    hot_live_segments: &[Arc<LiveSegment>],
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_range_override: (Option<i64>, Option<i64>),
    histogram_spec: Option<HistogramSpec>,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
) -> Result<ColdGear1Outcome> {
    execute_federated_cold_parquet_gear1_inner(
        engine,
        plan,
        HotSegmentSource::Lazy {
            segments: hot_live_segments,
            batch_size: DEFAULT_LIVE_SEGMENT_BATCH_SIZE,
        },
        cold_segments,
        cold_store,
        cold_cache,
        rbac,
        class_uid_set,
        time_range_override,
        histogram_spec,
        config,
        cancel,
    )
}

/// Conjoin caller-supplied `time_range_override` and `class_uid_set` overrides directly into
/// `plan.scan_filter` so EVERY hot Gear-1 execution path (including straddling hot segments in
/// the grouped-agg header fast-path and zero-cold shortcut) enforces exact row-level bounds
/// matching the cold Parquet tier.
fn conjoin_overrides_into_plan(
    plan: &mut OptimizedNplPlan,
    time_range_override: (Option<i64>, Option<i64>),
    class_uid_set_override: Option<&ClassUidSet>,
) {
    let mut extra: Vec<FilterExpr> = Vec::new();
    if let Some(lo) = time_range_override.0 {
        extra.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Gte,
            value: lo.to_string(),
        });
        plan.required_columns.insert("event_time_ms".to_string());
    }
    if let Some(hi) = time_range_override.1 {
        extra.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Lte,
            value: hi.to_string(),
        });
        plan.required_columns.insert("event_time_ms".to_string());
    }
    if let Some(cs) = class_uid_set_override {
        let slice = cs.as_slice();
        if slice.len() == 1 {
            extra.push(FilterExpr::Compare {
                field: "class_uid".to_string(),
                op: CmpOp::Eq,
                value: slice[0].to_string(),
            });
        } else {
            extra.push(FilterExpr::InSet {
                field: "class_uid".to_string(),
                values: Arc::new(slice.iter().map(|c| c.to_string()).collect()),
            });
        }
        plan.required_columns.insert("class_uid".to_string());
    }
    if !extra.is_empty() {
        let prev = std::mem::replace(&mut plan.scan_filter, FilterExpr::True);
        plan.scan_filter = match prev {
            FilterExpr::True => {
                if extra.len() == 1 {
                    extra.into_iter().next().unwrap()
                } else {
                    FilterExpr::And(extra)
                }
            }
            FilterExpr::And(mut existing) => {
                existing.extend(extra);
                FilterExpr::And(existing)
            }
            other => {
                let mut all = Vec::with_capacity(1 + extra.len());
                all.push(other);
                all.extend(extra);
                FilterExpr::And(all)
            }
        };
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_federated_cold_parquet_gear1_inner(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    hot_source: HotSegmentSource<'_>,
    cold_segments: &[ColdSegmentRef],
    cold_store: Option<&Arc<dyn ObjectStore>>,
    cold_cache: &Arc<NvmeLruCache>,
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_range_override: (Option<i64>, Option<i64>),
    histogram_spec: Option<HistogramSpec>,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
) -> Result<ColdGear1Outcome> {
    let started_at = Instant::now();
    if let Some(c) = cancel {
        c.check()?;
    }
    let Some(shape) = classify_cold_plan(plan) else {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "plan_not_eligible",
        });
    };

    let effective_lo = match (plan.time_range_hint.0, time_range_override.0) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let effective_hi = match (plan.time_range_hint.1, time_range_override.1) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let effective_cls_set = class_uid_set.or(plan.class_uid_set.as_ref());
    let mut effective_plan = plan.clone();
    effective_plan.time_range_hint = (effective_lo, effective_hi);
    effective_plan.class_uid_set = effective_cls_set.cloned();
    conjoin_overrides_into_plan(&mut effective_plan, time_range_override, class_uid_set);
    let plan = &effective_plan;

    reject_native_seg_in_parquet_path(cold_segments)?;
    let (surviving_cold, prune_stats) = prune_cold_segments_for_plan(cold_segments, plan, rbac);
    let mut telemetry = ColdParquetTelemetry {
        cold_stats: prune_stats,
        ..Default::default()
    };

    // Fast path: 0 surviving cold segments -> run hot Gear-1 directly!
    if surviving_cold.is_empty() {
        if let Some(eng) = engine {
            let outcome = match hot_source {
                HotSegmentSource::Open(hot_segments) => eng
                    .execute_plan_gear1_only_columnar_with_histogram(
                        plan,
                        hot_segments,
                        rbac,
                        config.query_telemetry.clone(),
                        cancel,
                        histogram_spec,
                    )?,
                HotSegmentSource::Lazy {
                    segments,
                    batch_size,
                } => eng.execute_plan_over_live_segments_columnar_with_batch_size(
                    plan,
                    segments,
                    rbac,
                    config.query_telemetry.clone(),
                    cancel,
                    batch_size,
                    histogram_spec,
                )?,
            };
            let (mut res, stats) = match outcome {
                LiveColumnarExecutionOutcome::Completed {
                    result,
                    stats,
                    open_failures,
                } => {
                    telemetry.hot_open_failures.merge(&open_failures);
                    (result, stats)
                }
                LiveColumnarExecutionOutcome::EscalateToGear2 { open_failures } => {
                    telemetry.hot_open_failures.merge(&open_failures);
                    return Ok(ColdGear1Outcome::FallbackToDuckDb {
                        reason: "hot_escalated_to_gear2",
                    });
                }
            };
            if res.executed_gear == crate::query::EXECUTED_GEAR_GEAR2_DUCKDB {
                return Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "hot_escalated_to_gear2",
                });
            }
            res.elapsed_ms = started_at.elapsed().as_secs_f64() * 1000.0;
            return Ok(ColdGear1Outcome::Completed {
                result: res,
                scan_stats: stats,
                telemetry,
            });
        }
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "no_hot_engine_with_zero_cold",
        });
    }

    let Some(store) = cold_store else {
        bail!(
            "query overlaps {} cold Parquet segment(s), but no cold ObjectStore is configured",
            surviving_cold.len()
        );
    };

    let compiled = CiCompiledFilter::compile(&plan.scan_filter)?;
    let cold_refs_meta: Vec<&ColdSegmentRef> = surviving_cold.clone();
    let cold_count = surviving_cold.len();
    let cold_source = ColdSource::ObjectStore {
        refs: surviving_cold,
        store,
        cache: cold_cache,
    };

    dispatch_cold_shape(
        shape,
        engine,
        plan,
        &compiled,
        hot_source,
        &cold_source,
        &cold_refs_meta,
        cold_count,
        rbac,
        effective_cls_set,
        effective_lo,
        effective_hi,
        histogram_spec,
        config,
        cancel,
        telemetry,
        started_at,
    )
}

/// Direct local-file entry point for unit testing and standalone cold Parquet execution over
/// `(&Path, ColdSegmentRef)` pairs without requiring an `ObjectStore` or `NvmeLruCache`.
#[allow(clippy::too_many_arguments)]
pub fn execute_cold_parquet_files_direct(
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    hot_segments: &[Arc<SegmentReader>],
    cold_files: &[(&Path, ColdSegmentRef)],
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_range_override: (Option<i64>, Option<i64>),
    histogram_spec: Option<HistogramSpec>,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
) -> Result<ColdGear1Outcome> {
    let started_at = Instant::now();
    if let Some(c) = cancel {
        c.check()?;
    }
    let Some(shape) = classify_cold_plan(plan) else {
        return Ok(ColdGear1Outcome::FallbackToDuckDb {
            reason: "plan_not_eligible",
        });
    };

    let effective_lo = match (plan.time_range_hint.0, time_range_override.0) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    let effective_hi = match (plan.time_range_hint.1, time_range_override.1) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let effective_cls_set = class_uid_set.or(plan.class_uid_set.as_ref());
    let mut effective_plan = plan.clone();
    effective_plan.time_range_hint = (effective_lo, effective_hi);
    effective_plan.class_uid_set = effective_cls_set.cloned();
    conjoin_overrides_into_plan(&mut effective_plan, time_range_override, class_uid_set);
    let plan = &effective_plan;

    let all_refs: Vec<ColdSegmentRef> = cold_files.iter().map(|(_, c)| c.clone()).collect();
    reject_native_seg_in_parquet_path(&all_refs)?;
    let (surviving_refs, prune_stats) = prune_cold_segments_for_plan(&all_refs, plan, rbac);
    let telemetry = ColdParquetTelemetry {
        cold_stats: prune_stats,
        ..Default::default()
    };
    let surviving_ids: HashSet<&str> = surviving_refs
        .iter()
        .map(|c| c.segment_id.as_str())
        .collect();
    let filtered_files: Vec<(&Path, ColdSegmentRef)> = cold_files
        .iter()
        .filter(|(_, c)| surviving_ids.contains(c.segment_id.as_str()))
        .map(|(p, c)| (*p, c.clone()))
        .collect();

    let compiled = CiCompiledFilter::compile(&plan.scan_filter)?;
    let cold_refs_meta: Vec<&ColdSegmentRef> = filtered_files.iter().map(|(_, c)| c).collect();
    let cold_count = filtered_files.len();
    let cold_source = ColdSource::LocalFiles {
        files: &filtered_files,
    };

    dispatch_cold_shape(
        shape,
        engine,
        plan,
        &compiled,
        HotSegmentSource::Open(hot_segments),
        &cold_source,
        &cold_refs_meta,
        cold_count,
        rbac,
        effective_cls_set,
        effective_lo,
        effective_hi,
        histogram_spec,
        config,
        cancel,
        telemetry,
        started_at,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_cold_shape(
    shape: ColdPlanShape,
    engine: Option<&QueryEngine>,
    plan: &OptimizedNplPlan,
    compiled: &CiCompiledFilter,
    hot_source: HotSegmentSource<'_>,
    cold_source: &ColdSource<'_>,
    cold_refs_meta: &[&ColdSegmentRef],
    cold_count: usize,
    rbac: &RbacScope,
    class_uid_set: Option<&ClassUidSet>,
    time_lo: Option<i64>,
    time_hi: Option<i64>,
    histogram_spec: Option<HistogramSpec>,
    config: &ColdGear1Config,
    cancel: Option<&QueryCancelContext>,
    telemetry: ColdParquetTelemetry,
    started_at: Instant,
) -> Result<ColdGear1Outcome> {
    match shape {
        ColdPlanShape::GroupedAgg { core_idx } => execute_grouped_agg_federated(
            engine,
            plan,
            compiled,
            core_idx,
            hot_source,
            cold_source,
            cold_refs_meta,
            cold_count,
            rbac,
            class_uid_set,
            time_lo,
            time_hi,
            config,
            cancel,
            telemetry,
            started_at,
        ),
        ColdPlanShape::BoundedSortHead {
            core_idx,
            head_idx,
            head_k,
            single_key_time_desc,
        } => execute_bounded_sort_head_federated(
            engine,
            plan,
            compiled,
            core_idx,
            head_idx,
            head_k,
            single_key_time_desc,
            hot_source,
            cold_source,
            cold_refs_meta,
            rbac,
            class_uid_set,
            time_lo,
            time_hi,
            histogram_spec,
            config,
            cancel,
            telemetry,
            started_at,
        ),
        ColdPlanShape::PlainScan { head_k } => execute_plain_scan_federated(
            engine,
            plan,
            compiled,
            head_k,
            hot_source,
            cold_source,
            cold_count,
            rbac,
            class_uid_set,
            time_lo,
            time_hi,
            histogram_spec,
            config,
            cancel,
            telemetry,
            started_at,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use parquet::arrow::ArrowWriter;

    use crate::arrow::array::{ListBuilder, StringBuilder, StructArray};
    use crate::arrow::datatypes::{Field, Fields, Schema};
    use crate::query::gear2_duckdb::{
        cold_parquet_duckdb_pool, execute_federated_plan_with_cache_and_pool_cancel,
        export_segment_to_parquet_bytes, DuckDbConfig,
    };
    use crate::query::npl::{optimize_plan, parse_npl};
    use crate::storage::{
        sha256, ColdTierProvider, InMemoryObjectStore, MemoryByteReader, ObjectMeta,
        Result as StorageResult, SegmentWriter, StorageError, WriterConfig,
    };
    use crate::types::{mint_uuidv8, OcsfRecord};

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "nano_t3_3_{prefix}_{}",
                uuid::Uuid::now_v7()
            ));
            std::fs::create_dir_all(&p).expect("create test temp dir");
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Counting & fault-injecting wrapper around `InMemoryObjectStore`.
    struct TestObjectStore {
        inner: InMemoryObjectStore,
        reads: AtomicUsize,
        fail_all: AtomicBool,
        fail_keys: std::sync::RwLock<HashSet<String>>,
    }

    impl TestObjectStore {
        fn new() -> Self {
            Self {
                inner: InMemoryObjectStore::new(),
                reads: AtomicUsize::new(0),
                fail_all: AtomicBool::new(false),
                fail_keys: std::sync::RwLock::new(HashSet::new()),
            }
        }
        fn read_count(&self) -> usize {
            self.reads.load(Ordering::SeqCst)
        }
        fn reset_reads(&self) {
            self.reads.store(0, Ordering::SeqCst);
        }
        fn set_fail_all(&self, v: bool) {
            self.fail_all.store(v, Ordering::SeqCst);
        }
        fn fail_key(&self, key: &str) {
            self.fail_keys.write().unwrap().insert(key.to_string());
        }
        fn should_fail(&self, key: &str) -> bool {
            self.fail_all.load(Ordering::SeqCst)
                || self.fail_keys.read().unwrap().contains(key)
        }
    }

    impl ObjectStore for TestObjectStore {
        fn head(&self, key: &str) -> StorageResult<ObjectMeta> {
            if self.should_fail(key) {
                return Err(StorageError::Io(std::io::Error::other(format!(
                    "injected S3 outage on head({key})"
                ))));
            }
            self.inner.head(key)
        }
        fn get_range(&self, key: &str, offset: u64, len: usize) -> StorageResult<Vec<u8>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.should_fail(key) {
                return Err(StorageError::Io(std::io::Error::other(format!(
                    "injected S3 outage on get_range({key})"
                ))));
            }
            self.inner.get_range(key, offset, len)
        }
        fn get_all(&self, key: &str) -> StorageResult<Vec<u8>> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if self.should_fail(key) {
                return Err(StorageError::Io(std::io::Error::other(format!(
                    "injected S3 outage on get_all({key})"
                ))));
            }
            self.inner.get_all(key)
        }
        fn put(&self, key: &str, data: &[u8]) -> StorageResult<ObjectMeta> {
            self.inner.put(key, data)
        }
        fn put_if_match(
            &self,
            key: &str,
            data: &[u8],
            expected_etag: Option<&str>,
        ) -> StorageResult<ObjectMeta> {
            self.inner.put_if_match(key, data, expected_etag)
        }
        fn delete(&self, key: &str) -> StorageResult<()> {
            self.inner.delete(key)
        }
        fn list_prefix(&self, prefix: &str) -> StorageResult<Vec<ObjectMeta>> {
            self.inner.list_prefix(prefix)
        }
    }

    fn hex_sha256(bytes: &[u8]) -> String {
        let digest = sha256(bytes);
        let mut s = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }

    fn make_ocsf_record(
        seq: u64,
        ts_ms: i64,
        class_uid: u32,
        class_name: &str,
        source_type_id: u16,
        source_type: &str,
        src_ip: &str,
        dst_ip: &str,
        hostname: &str,
        bytes_out: i64,
    ) -> OcsfRecord {
        let id = mint_uuidv8(ts_ms, class_uid, source_type_id, seq);
        let payload = json!({
            "class_uid": class_uid,
            "class_name": class_name,
            "time": ts_ms,
            "metadata": {
                "uid": uuid::Uuid::from_bytes(id).to_string(),
                "version": "1.1.0",
                "log_source": source_type,
            },
            "src_endpoint": { "ip": src_ip, "port": 50000 + (seq as i64 % 1000) },
            "dst_endpoint": { "ip": dst_ip, "port": 443 },
            "device": { "hostname": hostname },
            "traffic": { "bytes_out": bytes_out, "bytes_in": bytes_out / 2 },
            "message": format!("event-{seq} on {hostname} from {src_ip}"),
        });
        let wire_bytes = payload.to_string().len();
        OcsfRecord {
            id,
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 50,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id,
            source_type: source_type.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    fn build_hot_segment(
        seg_id: &str,
        tenant_id: &str,
        records: Vec<OcsfRecord>,
    ) -> Arc<SegmentReader> {
        let cfg = WriterConfig {
            segment_id: seg_id.to_string(),
            tenant_id: tenant_id.to_string(),
            ..Default::default()
        };
        let (bytes, _meta) = SegmentWriter::write_to_vec(records, cfg).expect("write hot seg");
        Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes)))
                .expect("open hot seg"),
        )
    }

    fn export_cold_segment_to_store(
        seg_id: &str,
        tenant_id: &str,
        records: Vec<OcsfRecord>,
        scratch: &Path,
        store: &dyn ObjectStore,
    ) -> ColdSegmentRef {
        let reader = build_hot_segment(seg_id, tenant_id, records);
        let pq_bytes = export_segment_to_parquet_bytes(&reader, scratch).expect("export parquet");
        let sha = hex_sha256(&pq_bytes);
        let key = format!("cold/{seg_id}.parquet");
        store.put(&key, &pq_bytes).expect("put cold parquet");
        let meta = reader.meta();
        let mut st_names = BTreeMap::new();
        for (&id, name) in &meta.source_type_names {
            st_names.insert(id, name.clone());
        }
        ColdSegmentRef {
            segment_id: seg_id.to_string(),
            object_key: key.clone(),
            object_uri: format!("mem://{key}"),
            provider: ColdTierProvider::Local,
            sha256: sha,
            class_uid: meta.class_uid,
            ocsf_version: meta.ocsf_version,
            min_event_time_ms: meta.min_event_time_ms,
            max_event_time_ms: meta.max_event_time_ms,
            row_count: meta.row_count,
            bytes: pq_bytes.len() as u64,
            raw_wire_bytes: meta.raw_wire_bytes,
            source_type_ids: meta.source_type_ids.clone(),
            source_type_names: st_names,
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec![tenant_id.to_string()],
            tiered_at_ms: meta.max_event_time_ms + 1_000,
            trailer_sha256: None,
        }
    }

    fn json_val_approx_eq(a: &Value, b: &Value, key: &str) -> bool {
        match (a, b) {
            (Value::Number(na), Value::Number(nb)) => {
                let fa = na.as_f64().unwrap_or(f64::NAN);
                let fb = nb.as_f64().unwrap_or(f64::NAN);
                if key.contains("estdc") || key.contains("p95") || key.contains("perc") {
                    // HLL / DDSketch approximate estimators: allow tight relative tolerance.
                    let denom = fb.abs().max(1.0);
                    ((fa - fb).abs() / denom) <= 0.05 || (fa - fb).abs() <= 1.0
                } else {
                    (fa - fb).abs() <= 1e-6 * fb.abs().max(1.0)
                }
            }
            (Value::Array(aa), Value::Array(ab)) => {
                if aa.len() != ab.len() {
                    return false;
                }
                let mut sa: Vec<String> = aa.iter().map(|v| v.to_string()).collect();
                let mut sb: Vec<String> = ab.iter().map(|v| v.to_string()).collect();
                sa.sort();
                sb.sort();
                sa == sb
            }
            (Value::Null, Value::String(s)) | (Value::String(s), Value::Null) => s.is_empty(),
            _ => a == b,
        }
    }

    fn assert_rows_parity(
        label: &str,
        got: &[BTreeMap<String, Value>],
        expected: &[BTreeMap<String, Value>],
        compare_keys: &[&str],
    ) {
        assert_eq!(
            got.len(),
            expected.len(),
            "{label}: row count mismatch (got={}, expected={})\ngot={got:?}\nexpected={expected:?}",
            got.len(),
            expected.len()
        );
        for (idx, (rg, re)) in got.iter().zip(expected.iter()).enumerate() {
            for &k in compare_keys {
                let vg = rg.get(k).unwrap_or(&Value::Null);
                let ve = re.get(k).unwrap_or(&Value::Null);
                assert!(
                    json_val_approx_eq(vg, ve, k),
                    "{label}: row {idx} col `{k}` mismatch: got={vg:?} vs expected={ve:?}\nrow_got={rg:?}\nrow_exp={re:?}"
                );
            }
        }
    }

    #[test]
    fn t3_3_row_group_pruning_time_class_tenant_rbac_and_numeric_bounds() {
        let dir = TestDir::new("rg_prune");
        let pq_path = dir.path().join("multi_rg.parquet");

        let schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("source_type", DataType::Utf8, false),
            Field::new("traffic.bytes_out", DataType::Int64, false),
            Field::new("device.hostname", DataType::Utf8, false),
        ]));

        // 4 distinct row groups (explicit `writer.flush()` after each 4-row batch).
        let file = File::create(&pq_path).unwrap();
        let mut writer = ArrowWriter::try_new(file, Arc::clone(&schema), None).unwrap();

        let specs: [(i64, i64, &str, i64, &str, i64, &str); 4] = [
            (1_000_000, 4001, "tenant-a", 10, "zeek", 100, "web-01"),
            (2_000_000, 1007, "tenant-a", 20, "sysmon", 1_000, "app-02"),
            (3_000_000, 4001, "tenant-b", 10, "zeek", 5_000, "db-03"),
            (4_000_000, 4001, "tenant-a", 30, "okta", 10_000, "auth-04"),
        ];
        for (rg_idx, (t0, cls, tenant, st_id, st_name, b0, host)) in specs.iter().enumerate() {
            let ids: Vec<String> = (0..4).map(|i| format!("rg{rg_idx}-row{i}")).collect();
            let times: Vec<i64> = (0..4).map(|i| t0 + i * 1_000).collect();
            let classes: Vec<i64> = vec![*cls; 4];
            let tenants: Vec<&str> = vec![*tenant; 4];
            let st_ids: Vec<i64> = vec![*st_id; 4];
            let st_names: Vec<&str> = vec![*st_name; 4];
            let bytes: Vec<i64> = (0..4).map(|i| b0 + i * 100).collect();
            let hosts: Vec<&str> = vec![*host; 4];

            let batch = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(ids)),
                    Arc::new(Int64Array::from(times)),
                    Arc::new(Int64Array::from(classes)),
                    Arc::new(StringArray::from(tenants)),
                    Arc::new(Int64Array::from(st_ids)),
                    Arc::new(StringArray::from(st_names)),
                    Arc::new(Int64Array::from(bytes)),
                    Arc::new(StringArray::from(hosts)),
                ],
            )
            .unwrap();
            writer.write(&batch).unwrap();
            writer.flush().unwrap();
        }
        writer.close().unwrap();

        let cref = ColdSegmentRef {
            segment_id: "multi-rg".into(),
            object_key: "cold/multi-rg.parquet".into(),
            object_uri: "file://multi-rg.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "0".repeat(64),
            class_uid: 0,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 1_000_000,
            max_event_time_ms: 4_003_000,
            row_count: 16,
            bytes: std::fs::metadata(&pq_path).unwrap().len(),
            raw_wire_bytes: 1024,
            source_type_ids: vec![10, 20, 30],
            source_type_names: BTreeMap::from([
                (10, "zeek".into()),
                (20, "sysmon".into()),
                (30, "okta".into()),
            ]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["tenant-a".into(), "tenant-b".into()],
            tiered_at_ms: 5_000_000,
            trailer_sha256: None,
        };
        let files = [(pq_path.as_path(), cref.clone())];
        let cfg = ColdGear1Config::default();

        // 1. Time range pruning -> keeps ONLY RG 1!
        let plan_all = optimize_plan(parse_npl("* | table _id, event_time_ms").unwrap());
        let out = execute_cold_parquet_files_direct(
            None,
            &plan_all,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (Some(1_900_000), Some(2_100_000)),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.row_groups_considered, 4);
                assert_eq!(telemetry.row_groups_pruned, 3, "time bounds must prune 3 RGs");
                assert_eq!(telemetry.row_groups_scanned, 1);
                assert_eq!(result.table.rows.len(), 4);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 2. Class UID pruning -> `class_uid=1007` keeps ONLY RG 1!
        let mut cref_1007 = cref.clone();
        cref_1007.class_uid = 1007;
        let files_cls = [(pq_path.as_path(), cref_1007)];
        let plan_cls = optimize_plan(parse_npl("class_uid=1007 | table _id, class_uid").unwrap());
        let out = execute_cold_parquet_files_direct(
            None,
            &plan_cls,
            &[],
            &files_cls,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.row_groups_pruned, 3, "class_uid must prune 3 RGs");
                assert_eq!(telemetry.row_groups_scanned, 1);
                assert_eq!(result.table.rows.len(), 4);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 3. Tenant isolation pruning -> `tenant-b` keeps ONLY RG 2!
        let rbac_b = RbacScope {
            tenant_id: Some("tenant-b".into()),
            ..RbacScope::unrestricted()
        };
        let out = execute_cold_parquet_files_direct(
            None,
            &plan_all,
            &[],
            &files,
            &rbac_b,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.row_groups_pruned, 3, "tenant_id must prune 3 RGs");
                assert_eq!(telemetry.row_groups_scanned, 1);
                assert_eq!(result.table.rows.len(), 4);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 4. RBAC denied source_type_id pruning -> allow [10, 30], deny [30] keeps RGs 0 & 2!
        let rbac_src = RbacScope {
            allowed_source_type_ids: Some(vec![10u16, 30u16]),
            denied_source_type_ids: vec![30u16],
            tenant_id: None,
            segment_row_masks: None,
        };
        let out = execute_cold_parquet_files_direct(
            None,
            &plan_all,
            &[],
            &files,
            &rbac_src,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.row_groups_pruned, 2, "RBAC source_type_id must prune RGs 1 & 3");
                assert_eq!(telemetry.row_groups_scanned, 2);
                assert_eq!(result.table.rows.len(), 8);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 5. Numeric predicate pruning -> `traffic.bytes_out > 9000` prunes RGs 0, 1, 2!
        let plan_num =
            optimize_plan(parse_npl("traffic.bytes_out > 9000 | table _id, traffic.bytes_out").unwrap());
        let out = execute_cold_parquet_files_direct(
            None,
            &plan_num,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.row_groups_pruned, 3, "numeric range must prune 3 RGs");
                assert_eq!(telemetry.row_groups_scanned, 1);
                assert_eq!(result.table.rows.len(), 4);
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 6. Case-insensitive string EqCi must have 0% false negatives (`"WEB-01"` matches `"web-01"`).
        let plan_ci =
            optimize_plan(parse_npl("device.hostname=\"WEB-01\" | table _id, device.hostname").unwrap());
        let out = execute_cold_parquet_files_direct(
            None,
            &plan_ci,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(result.table.rows.len(), 4, "case-insensitive EqCi must match all 4 web-01 rows");
                assert!(telemetry.row_groups_pruned >= 1, "unmatched string RGs should still prune");
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn t3_3_hot_fills_topk_skips_cold_fetches_completely() {
        let dir = TestDir::new("topk_skip");
        let store_impl = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_impl.clone();
        let cache = Arc::new(
            NvmeLruCache::open(dir.path().join("lru"), 64 * 1024 * 1024)
                .unwrap(),
        );
        let engine = QueryEngine::default();

        // Hot segment: 12 newer rows (t = 20_000_000 .. 20_011_000).
        let hot_recs: Vec<OcsfRecord> = (0..12u64)
            .map(|i| {
                make_ocsf_record(
                    100 + i,
                    20_000_000 + (i as i64) * 1_000,
                    4001,
                    "Network Activity",
                    10,
                    "zeek_conn",
                    "10.0.0.1",
                    "198.51.100.1",
                    &format!("hot-{i:02}"),
                    1000 + i as i64,
                )
            })
            .collect();
        let hot_seg = build_hot_segment("hot-newest", "tenant-a", hot_recs);

        // Cold segments: 2 older Parquet files (t = 1_000_000..1_009_000 and 5_000_000..5_009_000).
        let cold1_recs: Vec<OcsfRecord> = (0..10u64)
            .map(|i| {
                make_ocsf_record(
                    200 + i,
                    1_000_000 + (i as i64) * 1_000,
                    4001,
                    "Network Activity",
                    10,
                    "zeek_conn",
                    "10.0.0.1",
                    "198.51.100.2",
                    &format!("cold1-{i:02}"),
                    500 + i as i64,
                )
            })
            .collect();
        let cold2_recs: Vec<OcsfRecord> = (0..10u64)
            .map(|i| {
                make_ocsf_record(
                    300 + i,
                    5_000_000 + (i as i64) * 1_000,
                    4001,
                    "Network Activity",
                    10,
                    "zeek_conn",
                    "10.0.0.1",
                    "198.51.100.3",
                    &format!("cold2-{i:02}"),
                    700 + i as i64,
                )
            })
            .collect();
        let cref1 = export_cold_segment_to_store(
            "cold-old-1",
            "tenant-a",
            cold1_recs,
            dir.path(),
            store.as_ref(),
        );
        let cref2 = export_cold_segment_to_store(
            "cold-old-2",
            "tenant-a",
            cold2_recs,
            dir.path(),
            store.as_ref(),
        );
        store_impl.reset_reads();

        let rbac = RbacScope {
            tenant_id: Some("tenant-a".into()),
            ..RbacScope::unrestricted()
        };
        let cfg = ColdGear1Config::default();

        // 1. `| sort -event_time_ms | head 10` -> hot has 12 newer rows -> ZERO cold fetches!
        let plan_10 = optimize_plan(
            parse_npl("class_uid=4001 | sort -event_time_ms | head 10").unwrap(),
        );
        let out_10 = execute_federated_cold_parquet_gear1(
            Some(&engine),
            &plan_10,
            &[Arc::clone(&hot_seg)],
            &[cref1.clone(), cref2.clone()],
            Some(&store),
            &cache,
            &rbac,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out_10 {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(
                    store_impl.read_count(),
                    0,
                    "Hot-fills-Top-K must issue ZERO S3/ObjectStore reads when hot already fills head 10!"
                );
                assert_eq!(telemetry.files_skipped_topk_cutoff, 2);
                assert_eq!(telemetry.cold_stats.cold_segments_read, 0);
                assert_eq!(result.table.rows.len(), 10);
                let rows = result.table.into_btree_rows();
                assert_eq!(rows[0]["event_time_ms"], json!(20_011_000));
                assert_eq!(rows[9]["event_time_ms"], json!(20_002_000));
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 2. `| sort -event_time_ms | head 15` -> needs 3 cold rows -> fetches ONLY newest cold file (`cold-old-2`) and skips `cold-old-1`!
        let plan_15 = optimize_plan(
            parse_npl("class_uid=4001 | sort -event_time_ms | head 15").unwrap(),
        );
        let out_15 = execute_federated_cold_parquet_gear1(
            Some(&engine),
            &plan_15,
            &[Arc::clone(&hot_seg)],
            &[cref1, cref2],
            Some(&store),
            &cache,
            &rbac,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out_15 {
            ColdGear1Outcome::Completed { result, .. } => {
                assert!(store_impl.read_count() >= 1);
                let rows = result.table.into_btree_rows();
                assert_eq!(rows.len(), 15);
                assert_eq!(rows[0]["event_time_ms"], json!(20_011_000));
                assert_eq!(rows[11]["event_time_ms"], json!(20_000_000));
                assert_eq!(rows[12]["event_time_ms"], json!(5_009_000));
                assert_eq!(rows[14]["event_time_ms"], json!(5_007_000));
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn t3_3_1to1_parity_vs_duckdb_hot_plus_cold_all_query_shapes() {
        let dir = TestDir::new("parity_vs_duckdb");
        let store_impl = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_impl.clone();
        let cache = Arc::new(
            NvmeLruCache::open(dir.path().join("lru"), 64 * 1024 * 1024)
                .unwrap(),
        );
        let engine = QueryEngine::default();

        // Seed multi-tenant, multi-class, multi-source hot + cold dataset!
        let t_base: i64 = 1_760_000_000_000;
        let hour_ms: i64 = 3_600_000;

        // Hot segment 1: tenant-a, class 4001 (zeek_conn), 6 rows across 2 hours.
        let hot_net = build_hot_segment(
            "hot-net-a",
            "tenant-a",
            vec![
                make_ocsf_record(1, t_base + 2 * hour_ms + 10_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "8.8.8.8", "web-01", 100),
                make_ocsf_record(2, t_base + 2 * hour_ms + 20_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "1.1.1.1", "web-02", 400),
                make_ocsf_record(3, t_base + 2 * hour_ms + 30_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.2", "8.8.8.8", "app-01", 900),
                make_ocsf_record(4, t_base + 3 * hour_ms + 10_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.2", "9.9.9.9", "app-02", 1200),
                make_ocsf_record(5, t_base + 3 * hour_ms + 20_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.3", "8.8.8.8", "db-01", 250),
                make_ocsf_record(6, t_base + 3 * hour_ms + 30_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "4.2.2.1", "web-01", 700),
            ],
        );
        // Hot segment 2: tenant-a, class 1007 (sysmon), 2 rows.
        let hot_proc = build_hot_segment(
            "hot-proc-a",
            "tenant-a",
            vec![
                make_ocsf_record(7, t_base + 2 * hour_ms + 40_000, 1007, "Process Activity", 20, "sysmon", "10.0.0.1", "127.0.0.1", "web-01", 50),
                make_ocsf_record(8, t_base + 3 * hour_ms + 40_000, 1007, "Process Activity", 20, "sysmon", "10.0.0.2", "127.0.0.1", "app-01", 80),
            ],
        );
        // Cold segment 1: tenant-a, class 4001 (zeek_conn), 6 older rows across hours 0..1.
        let cold_net_a = export_cold_segment_to_store(
            "cold-net-a",
            "tenant-a",
            vec![
                make_ocsf_record(11, t_base + 10_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "8.8.8.8", "web-01", 200),
                make_ocsf_record(12, t_base + 20_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "9.9.9.9", "web-03", 1500),
                make_ocsf_record(13, t_base + 30_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.2", "1.1.1.1", "app-01", 300),
                make_ocsf_record(14, t_base + hour_ms + 10_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.2", "8.8.4.4", "app-03", 2000),
                make_ocsf_record(15, t_base + hour_ms + 20_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.3", "1.1.1.1", "db-02", 500),
                make_ocsf_record(16, t_base + hour_ms + 30_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "8.8.8.8", "web-02", 600),
            ],
            dir.path(),
            store.as_ref(),
        );
        // Cold segment 2: tenant-a, class 1007 (sysmon), 2 older rows.
        let cold_proc_a = export_cold_segment_to_store(
            "cold-proc-a",
            "tenant-a",
            vec![
                make_ocsf_record(17, t_base + 40_000, 1007, "Process Activity", 20, "sysmon", "10.0.0.1", "127.0.0.1", "web-01", 90),
                make_ocsf_record(18, t_base + hour_ms + 40_000, 1007, "Process Activity", 20, "sysmon", "10.0.0.3", "127.0.0.1", "db-01", 110),
            ],
            dir.path(),
            store.as_ref(),
        );
        // Cold segment 3: tenant-b (must NEVER appear for tenant-a!).
        let cold_net_b = export_cold_segment_to_store(
            "cold-net-b",
            "tenant-b",
            vec![make_ocsf_record(
                99,
                t_base + 50_000,
                4001,
                "Network Activity",
                10,
                "zeek_conn",
                "10.0.0.1",
                "8.8.8.8",
                "secret-b",
                99_999,
            )],
            dir.path(),
            store.as_ref(),
        );

        let hot_segs = vec![hot_net, hot_proc];
        let cold_refs = vec![cold_net_a, cold_proc_a, cold_net_b];
        let rbac = RbacScope {
            tenant_id: Some("tenant-a".into()),
            ..RbacScope::unrestricted()
        };
        let cfg = ColdGear1Config::default();
        let duck_cfg = DuckDbConfig::default();

        let queries: [(&str, &str, &[&str]); 7] = [
            (
                "filtered_scan",
                r#"class_uid=4001 src_endpoint.ip="10.0.0.1" | sort -event_time_ms | table event_time_ms, src_endpoint.ip, dst_endpoint.ip, traffic.bytes_out | head 20"#,
                &["event_time_ms", "src_endpoint.ip", "dst_endpoint.ip", "traffic.bytes_out"],
            ),
            (
                "sort_time_head",
                r#"class_uid=4001 | sort -event_time_ms | table event_time_ms, device.hostname, traffic.bytes_out | head 7"#,
                &["event_time_ms", "device.hostname", "traffic.bytes_out"],
            ),
            (
                "sort_bytes_head",
                r#"class_uid=4001 | sort -traffic.bytes_out | table device.hostname, traffic.bytes_out | head 5"#,
                &["device.hostname", "traffic.bytes_out"],
            ),
            (
                "stats_all_aggs",
                r#"class_uid=4001 | stats count, sum(traffic.bytes_out) as sum_b, avg(traffic.bytes_out) as avg_b, min(traffic.bytes_out) as min_b, max(traffic.bytes_out) as max_b, dc(dst_endpoint.ip) as dc_dst, estdc(dst_endpoint.ip) as estdc_dst, stdev(traffic.bytes_out) as sd_b, values(device.hostname) as hosts, perc95(traffic.bytes_out) as p95_b by src_endpoint.ip | sort src_endpoint.ip"#,
                &["src_endpoint.ip", "count", "sum_b", "avg_b", "min_b", "max_b", "dc_dst", "estdc_dst", "sd_b", "hosts", "p95_b"],
            ),
            (
                "timechart_1h_by_class_name",
                r#"* | timechart span=1h count by class_name"#,
                &["_time_bucket_ms", "class_name", "count"],
            ),
            (
                "top_src_ip",
                r#"* | top 3 src_endpoint.ip"#,
                &["src_endpoint.ip", "count"],
            ),
            (
                "stats_where_sort_head",
                r#"class_uid=4001 | stats count, sum(traffic.bytes_out) as total by src_endpoint.ip | where count >= 3 | sort -total | head 2"#,
                &["src_endpoint.ip", "count", "total"],
            ),
        ];

        for (label, npl, cols) in queries {
            let plan = optimize_plan(parse_npl(npl).unwrap_or_else(|e| panic!("parse {label}: {e}")));
            let g1_out = execute_federated_cold_parquet_gear1(
                Some(&engine),
                &plan,
                &hot_segs,
                &cold_refs,
                Some(&store),
                &cache,
                &rbac,
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap_or_else(|e| panic!("gear1 {label}: {e}"));

            let g1_res = match g1_out {
                ColdGear1Outcome::Completed { result, .. } => {
                    assert_eq!(result.executed_gear, EXECUTED_GEAR_GEAR1_COLD_PARQUET);
                    result.into_query_result()
                }
                ColdGear1Outcome::FallbackToDuckDb { reason } => {
                    panic!("{label}: unexpected fallback to DuckDB ({reason})")
                }
            };

            let (duck_res, _, _) = execute_federated_plan_with_cache_and_pool_cancel(
                &engine,
                &plan,
                &hot_segs,
                &cold_refs,
                Some(&store),
                &cache,
                &rbac,
                &duck_cfg,
                cold_parquet_duckdb_pool(),
                None,
            )
            .unwrap_or_else(|e| panic!("duckdb {label}: {e}"));

            assert_rows_parity(label, &g1_res.rows, &duck_res.rows, cols);
        }

        // Also verify standalone streaming cold histogram & total (`compute_cold_parquet_histogram_and_total`).
        let hist_plan = optimize_plan(parse_npl("class_uid=4001").unwrap());
        let (fh, htel) = compute_cold_parquet_histogram_and_total(
            &hist_plan.scan_filter,
            hist_plan.class_uid_hint,
            hist_plan.class_uid_set.as_ref(),
            &cold_refs,
            &store,
            &cache,
            &rbac,
            HistogramSpec {
                start_ms: None,
                end_ms: None,
                span_ms: hour_ms,
                post_cutoff_deadline: None,
            },
            &cfg,
            None,
        )
        .unwrap()
        .expect("cold histogram should run natively");
        assert_eq!(fh.total_count, 6, "6 tenant-a cold class 4001 rows");
        assert_eq!(fh.buckets.len(), 2, "2 distinct 1h buckets in cold class 4001");
        assert_eq!(htel.cold_stats.cold_segments_read, 1);
    }

    #[test]
    fn t3_3_security_isolation_cancel_budget_nested_and_outages() {
        let dir = TestDir::new("security_and_failures");
        let store_impl = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_impl.clone();
        let cache = Arc::new(
            NvmeLruCache::open(dir.path().join("lru"), 64 * 1024 * 1024)
                .unwrap(),
        );
        let engine = QueryEngine::default();
        let cfg = ColdGear1Config::default();

        // 1. Cross-tenant isolation & denied source_type_id inside the SAME cold Parquet file!
        let mixed_path = dir.path().join("mixed_sec.parquet");
        let sec_schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("source_type", DataType::Utf8, false),
            Field::new("device.hostname", DataType::Utf8, false),
        ]));
        {
            let f = File::create(&mixed_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&sec_schema), None).unwrap();
            let b = RecordBatch::try_new(
                Arc::clone(&sec_schema),
                vec![
                    Arc::new(StringArray::from(vec!["id-1", "id-2", "id-3"])),
                    Arc::new(Int64Array::from(vec![10_000i64, 20_000, 30_000])),
                    Arc::new(Int64Array::from(vec![4001i64, 4001, 4001])),
                    Arc::new(StringArray::from(vec!["tenant-a", "tenant-b", "tenant-a"])),
                    Arc::new(Int64Array::from(vec![10i64, 10, 99])),
                    Arc::new(StringArray::from(vec!["zeek", "zeek", "secret_src"])),
                    Arc::new(StringArray::from(vec!["a-ok", "b-leak", "a-denied-src"])),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        let mixed_ref = ColdSegmentRef {
            segment_id: "mixed-sec".into(),
            object_key: "cold/mixed-sec.parquet".into(),
            object_uri: "file://mixed-sec.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "1".repeat(64),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 10_000,
            max_event_time_ms: 30_000,
            row_count: 3,
            bytes: std::fs::metadata(&mixed_path).unwrap().len(),
            raw_wire_bytes: 512,
            source_type_ids: vec![10, 99],
            source_type_names: BTreeMap::from([(10, "zeek".into()), (99, "secret_src".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["tenant-a".into(), "tenant-b".into()],
            tiered_at_ms: 40_000,
            trailer_sha256: None,
        };
        let rbac_a_deny_99 = RbacScope {
            tenant_id: Some("tenant-a".into()),
            allowed_source_type_ids: None,
            denied_source_type_ids: vec![99u16],
            segment_row_masks: None,
        };
        let plan_hosts = optimize_plan(parse_npl("* | table device.hostname").unwrap());
        let out_sec = execute_cold_parquet_files_direct(
            None,
            &plan_hosts,
            &[],
            &[(mixed_path.as_path(), mixed_ref.clone())],
            &rbac_a_deny_99,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        match out_sec {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows.len(), 1, "only tenant-a allowed source row may survive");
                assert_eq!(rows[0]["device.hostname"], json!("a-ok"));
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // 2. Cooperative cancellation aborts immediately!
        let cancel_flag = Arc::new(AtomicBool::new(true));
        let cancel_ctx = QueryCancelContext::with_cancel_flag(cancel_flag);
        let cancel_err = execute_cold_parquet_files_direct(
            None,
            &plan_hosts,
            &[],
            &[(mixed_path.as_path(), mixed_ref.clone())],
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            Some(&cancel_ctx),
        )
        .expect_err("cancelled context must abort cold Parquet execution");
        assert!(
            cancel_err.to_string().to_ascii_lowercase().contains("cancel"),
            "expected cancellation error, got: {cancel_err}"
        );

        // 3. `Gear1ByteBudget` overflow cleanly falls back to DuckDB (`FallbackToDuckDb`)!
        let tiny_budget_cfg = ColdGear1Config {
            max_bytes: 128,
            ..Default::default()
        };
        let plan_stats = optimize_plan(parse_npl("* | stats count by device.hostname").unwrap());
        let out_budget = execute_cold_parquet_files_direct(
            None,
            &plan_stats,
            &[],
            &[(mixed_path.as_path(), mixed_ref)],
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &tiny_budget_cfg,
            None,
        )
        .unwrap();
        assert!(
            matches!(out_budget, ColdGear1Outcome::FallbackToDuckDb { .. }),
            "byte budget overflow must cleanly return FallbackToDuckDb, got {out_budget:?}"
        );

        // 4. Complex nested Arrow `List` / `Struct` Parquet column -> clean `FallbackToDuckDb`
        //    when queried, while scalar queries ignoring nested columns STILL run natively!
        let nested_path = dir.path().join("nested.parquet");
        let actor_fields = Fields::from(vec![Field::new("name", DataType::Utf8, false)]);
        let nested_schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("device.hostname", DataType::Utf8, false),
            Field::new(
                "tags",
                DataType::List(Arc::new(Field::new("item", DataType::Utf8, true))),
                true,
            ),
            Field::new("actor", DataType::Struct(actor_fields.clone()), false),
        ]));
        {
            let mut list_b = ListBuilder::new(StringBuilder::new());
            list_b.values().append_value("prod");
            list_b.append(true);
            let tags_arr = Arc::new(list_b.finish());
            let actor_arr = Arc::new(StructArray::new(
                actor_fields,
                vec![Arc::new(StringArray::from(vec!["alice"]))],
                None,
            ));
            let b = RecordBatch::try_new(
                Arc::clone(&nested_schema),
                vec![
                    Arc::new(StringArray::from(vec!["n-1"])),
                    Arc::new(Int64Array::from(vec![100_000i64])),
                    Arc::new(Int64Array::from(vec![4001i64])),
                    Arc::new(StringArray::from(vec!["tenant-a"])),
                    Arc::new(Int64Array::from(vec![10i64])),
                    Arc::new(StringArray::from(vec!["nested-host"])),
                    tags_arr,
                    actor_arr,
                ],
            )
            .unwrap();
            let f = File::create(&nested_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&nested_schema), None).unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        let nested_ref = ColdSegmentRef {
            segment_id: "nested-seg".into(),
            object_key: "cold/nested-seg.parquet".into(),
            object_uri: "file://nested-seg.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "2".repeat(64),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 100_000,
            max_event_time_ms: 100_000,
            row_count: 1,
            bytes: std::fs::metadata(&nested_path).unwrap().len(),
            raw_wire_bytes: 256,
            source_type_ids: vec![10],
            source_type_names: BTreeMap::from([(10, "zeek".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["tenant-a".into()],
            tiered_at_ms: 110_000,
            trailer_sha256: None,
        };
        let plan_nested_list = optimize_plan(parse_npl("* | table tags").unwrap());
        let out_list = execute_cold_parquet_files_direct(
            None,
            &plan_nested_list,
            &[],
            &[(nested_path.as_path(), nested_ref.clone())],
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        assert!(
            matches!(out_list, ColdGear1Outcome::FallbackToDuckDb { .. }),
            "querying nested List column must cleanly fall back to DuckDB"
        );
        let plan_nested_struct = optimize_plan(parse_npl("* | table actor.name").unwrap());
        let out_struct = execute_cold_parquet_files_direct(
            None,
            &plan_nested_struct,
            &[],
            &[(nested_path.as_path(), nested_ref.clone())],
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        assert!(
            matches!(out_struct, ColdGear1Outcome::FallbackToDuckDb { .. }),
            "querying nested Struct sub-path must cleanly fall back to DuckDB"
        );
        // Scalar-only query ignoring `tags` & `actor` STILL executes natively via ProjectionMask!
        let out_scalar = execute_cold_parquet_files_direct(
            None,
            &plan_hosts,
            &[],
            &[(nested_path.as_path(), nested_ref)],
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        assert!(
            matches!(out_scalar, ColdGear1Outcome::Completed { .. }),
            "scalar projection ignoring unused nested cols should execute natively in Rust"
        );

        // 5. 100% cold S3 outage -> fail-closed `ColdStorageUnavailableError`, AND partial outage
        //    (1 of 2 files failing) -> healthy rows + `cold_segments_failed == 1`!
        let good_ref = export_cold_segment_to_store(
            "cold-good",
            "tenant-a",
            vec![make_ocsf_record(
                500,
                500_000,
                4001,
                "Network Activity",
                10,
                "zeek_conn",
                "10.1.1.1",
                "8.8.8.8",
                "good-host",
                420,
            )],
            dir.path(),
            store.as_ref(),
        );
        let bad_ref = export_cold_segment_to_store(
            "cold-bad",
            "tenant-a",
            vec![make_ocsf_record(
                501,
                501_000,
                4001,
                "Network Activity",
                10,
                "zeek_conn",
                "10.1.1.2",
                "8.8.8.8",
                "bad-host",
                421,
            )],
            dir.path(),
            store.as_ref(),
        );

        // 100% outage -> fail closed with `ColdStorageUnavailableError`!
        store_impl.set_fail_all(true);
        let outage_err = execute_federated_cold_parquet_gear1(
            Some(&engine),
            &plan_hosts,
            &[],
            &[good_ref.clone(), bad_ref.clone()],
            Some(&store),
            &cache,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .expect_err("100% S3 cold outage must fail closed");
        assert!(
            outage_err.downcast_ref::<ColdStorageUnavailableError>().is_some(),
            "expected ColdStorageUnavailableError, got: {outage_err:#}"
        );

        // Partial outage (only `cold-bad` fails, UI degraded mode `fail_closed_on_partial_outage: false`)
        // -> returns `good-host` + `cold_segments_failed == 1`!
        let degraded_cfg = ColdGear1Config {
            fail_closed_on_partial_outage: false,
            ..Default::default()
        };
        store_impl.set_fail_all(false);
        store_impl.fail_key(&bad_ref.object_key);
        let partial_out = execute_federated_cold_parquet_gear1(
            Some(&engine),
            &plan_hosts,
            &[],
            &[good_ref, bad_ref],
            Some(&store),
            &cache,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &degraded_cfg,
            None,
        )
        .expect("partial S3 cold outage must return healthy rows with failure telemetry");
        match partial_out {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.cold_segments_failed, 1);
                assert_eq!(telemetry.failed_cold_segment_ids, vec!["cold-bad"]);
                let rows = result.table.into_btree_rows();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0]["device.hostname"], json!("good-host"));
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn t3_3_p0_1_unsigned_and_timestamp_second_date32_rg_pruning() {
        let dir = TestDir::new("p0_1_rg_prune");
        let pq_path = dir.path().join("unsigned_temporal.parquet");

        let schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new(
                "event_time_ms",
                DataType::Timestamp(ArrowTimeUnit::Second, None),
                false,
            ),
            Field::new("event_date", DataType::Date32, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("big_u32", DataType::UInt32, false),
            Field::new("big_u64", DataType::UInt64, false),
        ]));

        {
            let f = File::create(&pq_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&schema), None).unwrap();
            // RG 0: earlier timestamp (sec), small unsigned values
            let b0 = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(vec!["u0", "u1"])),
                    Arc::new(TimestampSecondArray::from(vec![1_700_000_000i64, 1_700_000_010])),
                    Arc::new(Date32Array::from(vec![19_600i32, 19_601])),
                    Arc::new(Int64Array::from(vec![4001i64, 4001])),
                    Arc::new(StringArray::from(vec!["tenant-a", "tenant-a"])),
                    Arc::new(Int64Array::from(vec![10i64, 10])),
                    Arc::new(UInt32Array::from(vec![10u32, 20])),
                    Arc::new(UInt64Array::from(vec![100u64, 200])),
                ],
            )
            .unwrap();
            w.write(&b0).unwrap();
            w.flush().unwrap();

            // RG 1: later timestamp (sec), UInt32 > i32::MAX and UInt64 > i64::MAX!
            let b1 = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(vec!["u2", "u3"])),
                    Arc::new(TimestampSecondArray::from(vec![1_760_000_000i64, 1_760_000_010])),
                    Arc::new(Date32Array::from(vec![20_300i32, 20_301])),
                    Arc::new(Int64Array::from(vec![4001i64, 4001])),
                    Arc::new(StringArray::from(vec!["tenant-a", "tenant-a"])),
                    Arc::new(Int64Array::from(vec![10i64, 10])),
                    Arc::new(UInt32Array::from(vec![2_500_000_000u32, 3_000_000_000])),
                    Arc::new(UInt64Array::from(vec![
                        10_000_000_000_000_000_000u64,
                        12_000_000_000_000_000_000,
                    ])),
                ],
            )
            .unwrap();
            w.write(&b1).unwrap();
            w.flush().unwrap();
            w.close().unwrap();
        }

        let cref = ColdSegmentRef {
            segment_id: "unsigned-temporal".into(),
            object_key: "cold/unsigned-temporal.parquet".into(),
            object_uri: "file://unsigned-temporal.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "3".repeat(64),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 1_700_000_000_000,
            max_event_time_ms: 1_760_000_010_000,
            row_count: 4,
            bytes: std::fs::metadata(&pq_path).unwrap().len(),
            raw_wire_bytes: 512,
            source_type_ids: vec![10],
            source_type_names: BTreeMap::from([(10, "zeek".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["tenant-a".into()],
            tiered_at_ms: 1_760_000_020_000,
            trailer_sha256: None,
        };
        let files = [(pq_path.as_path(), cref)];
        let cfg = ColdGear1Config::default();

        // 1. UInt32 > i32::MAX (`big_u32 = 2500000000` and `big_u32 > 100`) must NOT false-negative!
        for (q, exp_rows, exp_pruned) in [
            ("big_u32 = 2500000000 | table _id, big_u32", 1usize, 1usize),
            ("big_u32 > 100 | table _id, big_u32", 2, 1),
            ("big_u32 >= 0 | table _id, big_u32", 4, 0),
            ("big_u64 > 9000000000000000000 | table _id, big_u64", 2, 1),
            // Date32 scaled by 86_400_000: RG0 is ~1_693_440_000_000 ms, RG1 is ~1_753_920_000_000 ms
            ("event_date >= 1753920000000 | table _id", 2, 1),
        ] {
            let plan = optimize_plan(parse_npl(q).unwrap());
            match execute_cold_parquet_files_direct(
                None,
                &plan,
                &[],
                &files,
                &RbacScope::unrestricted(),
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap()
            {
                ColdGear1Outcome::Completed {
                    result, telemetry, ..
                } => {
                    assert_eq!(result.table.rows.len(), exp_rows, "query `{q}` row mismatch");
                    assert_eq!(telemetry.row_groups_pruned, exp_pruned, "query `{q}` prune mismatch");
                }
                other => panic!("query `{q}`: expected Completed, got {other:?}"),
            }
        }

        // 2. Timestamp(Second) time_bounds pruning (`1_750_000_000_000..=1_770_000_000_000`) keeps ONLY RG1!
        let plan_ts = optimize_plan(parse_npl("* | table _id, event_time_ms").unwrap());
        match execute_cold_parquet_files_direct(
            None,
            &plan_ts,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (Some(1_750_000_000_000), Some(1_770_000_000_000)),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.row_groups_pruned, 1, "Timestamp(Second) must prune only RG0");
                assert_eq!(result.table.rows.len(), 2, "Timestamp(Second) must keep RG1 rows");
            }
            other => panic!("Timestamp(Second): expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn t3_3_p0_2_post_filter_keyword_array_elem_match_count_eval_and_hot_dremel_arrays() {
        let dir = TestDir::new("p0_2_post_filter");
        let pq_path = dir.path().join("json_arrays.parquet");

        let schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("device.hostname", DataType::Utf8, false),
            Field::new("_ocsf_json", DataType::Utf8, false),
        ]));

        let doc0 = json!({
            "device": { "hostname": "win-01" },
            "process": { "cmd_line": "powershell.exe -enc AAAA" },
            "observables": [{"type": "IP", "value": "10.0.0.1"}],
            "tags": ["prod", "edge"],
        })
        .to_string();
        let doc1 = json!({
            "device": { "hostname": "lin-02" },
            "process": { "cmd_line": "bash -c echo \u{212A}elvin" },
            "observables": [{"type": "IP", "value": "192.168.1.9"}],
            "tags": ["dev"],
        })
        .to_string();

        {
            let f = File::create(&pq_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&schema), None).unwrap();
            let b = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(vec!["p0", "p1"])),
                    Arc::new(Int64Array::from(vec![100_000i64, 200_000])),
                    Arc::new(Int64Array::from(vec![1007i64, 1007])),
                    Arc::new(StringArray::from(vec!["secret-tenant-token", "secret-tenant-token"])),
                    Arc::new(Int64Array::from(vec![10i64, 10])),
                    Arc::new(StringArray::from(vec!["win-01", "lin-02"])),
                    Arc::new(StringArray::from(vec![doc0, doc1])),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }

        let cref = ColdSegmentRef {
            segment_id: "json-arrays".into(),
            object_key: "cold/json-arrays.parquet".into(),
            object_uri: "file://json-arrays.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "4".repeat(64),
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 100_000,
            max_event_time_ms: 200_000,
            row_count: 2,
            bytes: std::fs::metadata(&pq_path).unwrap().len(),
            raw_wire_bytes: 512,
            source_type_ids: vec![10],
            source_type_names: BTreeMap::from([(10, "sysmon".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["secret-tenant-token".into()],
            tiered_at_ms: 210_000,
            trailer_sha256: None,
        };
        let files = [(pq_path.as_path(), cref.clone())];
        let cfg = ColdGear1Config::default();

        // 1. Genuine post-stage `| eval ... | where "powershell.exe" | stats count by device.hostname`
        //    (verifying `scan_filter == True` so optimizer did NOT push `Where` into `scan_filter`!).
        let p_kw = optimize_plan(
            parse_npl(r#"* | eval tag = "x" | where "powershell.exe" | stats count by device.hostname"#)
                .unwrap(),
        );
        assert!(
            matches!(p_kw.scan_filter, FilterExpr::True),
            "test invariant: post-eval Where must remain a post-stage filter"
        );
        match execute_cold_parquet_files_direct(
            None,
            &p_kw,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0]["device.hostname"], json!("win-01"));
                assert_eq!(rows[0]["count"], json!(1));
            }
            other => panic!("post-filter keyword failed: {other:?}"),
        }

        // 2. Keyword MUST NOT match internal `tenant_id` column, AND MUST match Unicode Kelvin `\u{212A}`!
        let p_tid = optimize_plan(
            parse_npl(r#"* | eval tag = "x" | where "secret-tenant-token" | stats count"#).unwrap(),
        );
        match execute_cold_parquet_files_direct(
            None,
            &p_tid,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows[0]["count"], json!(0), "keyword must not scan internal tenant_id");
            }
            other => panic!("tenant_id exclusion failed: {other:?}"),
        }
        let p_kelvin = optimize_plan(
            parse_npl(r#"* | eval tag = "x" | where "kelvin" | stats count"#).unwrap(),
        );
        match execute_cold_parquet_files_direct(
            None,
            &p_kelvin,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows[0]["count"], json!(1), "non-ASCII Kelvin sign must match `kelvin`");
            }
            other => panic!("kelvin keyword failed: {other:?}"),
        }

        // 3. Genuine post-stage `| where elem(observables, value="10.0.0.1")`, bracketed
        //    `observables[].value="10.0.0.1"`, `elem(tags, ""="prod")` (`sub.is_empty()`),
        //    and `count(eval(...))`!
        for arr_q in [
            r#"* | eval tag = "x" | where tag="nope" OR elem(observables, value="10.0.0.1") | stats count by device.hostname"#,
            r#"* | eval tag = "x" | where tag="nope" OR observables[].value="10.0.0.1" | stats count by device.hostname"#,
        ] {
            let p_arr = optimize_plan(parse_npl(arr_q).unwrap());
            assert!(
                matches!(p_arr.scan_filter, FilterExpr::True),
                "{arr_q}: must remain post-stage"
            );
            match execute_cold_parquet_files_direct(
                None,
                &p_arr,
                &[],
                &files,
                &RbacScope::unrestricted(),
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap()
            {
                ColdGear1Outcome::Completed { result, .. } => {
                    let rows = result.table.into_btree_rows();
                    assert_eq!(rows.len(), 1, "{arr_q}: expected 1 matching host");
                    assert_eq!(rows[0]["device.hostname"], json!("win-01"));
                }
                other => panic!("{arr_q}: post-filter ArrayElemMatch failed: {other:?}"),
            }
        }

        let p_prim_arr = optimize_plan(
            parse_npl(r#"* | eval tag = "x" | where elem(tags, ""="prod") | stats count"#).unwrap(),
        );
        match execute_cold_parquet_files_direct(
            None,
            &p_prim_arr,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows[0]["count"], json!(1), "primitive ArrayElemMatch sub.is_empty() must match");
            }
            other => panic!("primitive ArrayElemMatch failed: {other:?}"),
        }

        let p_ce = optimize_plan(
            parse_npl(
                r#"* | stats count(eval("powershell.exe")) as kw_c, count(eval(elem(observables, value="10.0.0.1"))) as arr_c"#,
            )
            .unwrap(),
        );
        match execute_cold_parquet_files_direct(
            None,
            &p_ce,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows[0]["kw_c"], json!(1));
                assert_eq!(rows[0]["arr_c"], json!(1));
            }
            other => panic!("count(eval(...)) failed: {other:?}"),
        }

        // 4. Hot Dremel array leaves (`BatchCol::JsonArrayUtf8`) + hot post-stage fallback!
        let mk_arr_rec = |seq: u64, ts: i64, host: &str, obs: Value| -> OcsfRecord {
            let id = mint_uuidv8(ts, 1007, 10, seq);
            let payload = json!({
                "class_uid": 1007,
                "time": ts,
                "device": { "hostname": host },
                "observables": obs,
            });
            let wire_bytes = payload.to_string().len();
            OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 10,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 10,
                source_type: "sysmon".into(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };
        let hot_arr = build_hot_segment(
            "hot-arr-seg",
            "secret-tenant-token",
            vec![
                mk_arr_rec(1, 300_000, "hot-empty", json!([])),
                mk_arr_rec(
                    2,
                    301_000,
                    "hot-full",
                    json!([{"value": "10.0.0.1"}, {"value": "10.0.0.2"}]),
                ),
            ],
        );

        // Post-stage keyword & count(eval(...)) with non-empty hot segments cleanly fall back to DuckDB.
        for hot_fb_plan in [&p_kw, &p_ce] {
            let hot_kw_out = execute_cold_parquet_files_direct(
                None,
                hot_fb_plan,
                &[Arc::clone(&hot_arr)],
                &files,
                &RbacScope::unrestricted(),
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap();
            assert!(
                matches!(
                    hot_kw_out,
                    ColdGear1Outcome::FallbackToDuckDb {
                        reason: "hot_post_stage_needs_json_or_array"
                    }
                ),
                "hot + cold post-stage keyword/array must fall back cleanly to DuckDB, got {hot_kw_out:?}"
            );
        }

        // Hot Dremel array leaf `observables.value`: empty `[]` MUST count as 0 (not 1), and
        // `values(observables.value)` must yield element strings (never literal `"[]"`!).
        let p_hot_arr_stats = optimize_plan(
            parse_npl(
                "* | stats count(observables.value) as c, values(observables.value) as v by device.hostname | sort device.hostname",
            )
            .unwrap(),
        );
        match execute_cold_parquet_files_direct(
            None,
            &p_hot_arr_stats,
            &[hot_arr],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                let empty_row = rows
                    .iter()
                    .find(|r| r["device.hostname"] == json!("hot-empty"))
                    .expect("hot-empty row");
                assert_eq!(
                    empty_row["c"],
                    json!(0),
                    "empty hot Dremel array leaf must count as 0, not 1"
                );
                assert_eq!(empty_row["v"], json!([]));

                let full_row = rows
                    .iter()
                    .find(|r| r["device.hostname"] == json!("hot-full"))
                    .expect("hot-full row");
                assert_eq!(full_row["c"], json!(1));
                let mut vals: Vec<String> = full_row["v"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| x.as_str().unwrap().to_string())
                    .collect();
                vals.sort();
                assert_eq!(vals, vec!["10.0.0.1", "10.0.0.2"]);
            }
            other => panic!("hot Dremel array leaf stats failed: {other:?}"),
        }
    }

    #[test]
    fn t3_3_p0_3_select_all_budget_i64_min_bucket_negative_dict_key_and_hist_cap() {
        // 1. Negative & out-of-range signed dictionary keys MUST return None (no panic!).
        let neg_keys = Int8Array::from(vec![Some(-1i8), Some(0), Some(5), None]);
        let dk = DictKeys::I8(&neg_keys);
        assert_eq!(dk.get_idx(0, 2), None);
        assert_eq!(dk.get_idx(1, 2), Some(0));
        assert_eq!(dk.get_idx(2, 2), None);
        assert_eq!(dk.get_idx(3, 2), None);

        let dir = TestDir::new("p0_3_oom_and_edge");
        let pq_path = dir.path().join("large_and_min_ts.parquet");
        let schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("message", DataType::Utf8, false),
        ]));
        let big_msg = "X".repeat(16 * 1024);
        {
            let f = File::create(&pq_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&schema), None).unwrap();
            let mut ids = Vec::new();
            let mut times = Vec::new();
            let mut msgs = Vec::new();
            for i in 0..20usize {
                ids.push(format!("r-{i}"));
                times.push(if i == 0 {
                    i64::MIN
                } else {
                    1_000_000 + (i as i64) * 3_600_000
                });
                msgs.push(big_msg.as_str());
            }
            let b = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(ids)),
                    Arc::new(Int64Array::from(times)),
                    Arc::new(Int64Array::from(vec![4001i64; 20])),
                    Arc::new(StringArray::from(vec!["tenant-a"; 20])),
                    Arc::new(Int64Array::from(vec![10i64; 20])),
                    Arc::new(StringArray::from(msgs)),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        let cref = ColdSegmentRef {
            segment_id: "large-min-ts".into(),
            object_key: "cold/large-min-ts.parquet".into(),
            object_uri: "file://large-min-ts.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "5".repeat(64),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: i64::MIN,
            max_event_time_ms: 100_000_000,
            row_count: 20,
            bytes: std::fs::metadata(&pq_path).unwrap().len(),
            raw_wire_bytes: 320 * 1024,
            source_type_ids: vec![10],
            source_type_names: BTreeMap::from([(10, "zeek".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["tenant-a".into()],
            tiered_at_ms: 100_000_000,
            trailer_sha256: None,
        };
        let files = [(pq_path.as_path(), cref)];

        // 2. `select_all` byte budget with 20 * 16 KiB payloads (~320 KiB) under 100 KiB budget
        //    MUST trigger `FallbackToDuckDb` (never undercount as `20 * 6 * 64 = 7.6 KiB`!).
        let plan_all = optimize_plan(parse_npl("* | head 20").unwrap());
        let tight_cfg = ColdGear1Config {
            max_bytes: 100 * 1024,
            ..Default::default()
        };
        let out_oom = execute_cold_parquet_files_direct(
            None,
            &plan_all,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &tight_cfg,
            None,
        )
        .unwrap();
        assert!(
            matches!(out_oom, ColdGear1Outcome::FallbackToDuckDb { .. }),
            "select_all with large payloads must honor actual heap bytes and escalate, got {out_oom:?}"
        );

        // 3. `i64::MIN` timechart bucket MUST NOT panic or wrap!
        let plan_tc = optimize_plan(parse_npl("* | timechart span=1h count").unwrap());
        match execute_cold_parquet_files_direct(
            None,
            &plan_tc,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows.len(), 20);
                assert_eq!(
                    rows[0]["_time_bucket_ms"],
                    json!(i64::MIN),
                    "i64::MIN bucket must saturate to i64::MIN without overflow"
                );
            }
            other => panic!("i64::MIN timechart failed: {other:?}"),
        }

        // 4. Fused histogram bucket cap (`max_groups = 3` on 20 distinct hours) cleanly falls back!
        let cap_cfg = ColdGear1Config {
            max_groups: 3,
            ..Default::default()
        };
        let plan_scan_small = optimize_plan(parse_npl("* | table _id | head 5").unwrap());
        let out_hcap = execute_cold_parquet_files_direct(
            None,
            &plan_scan_small,
            &[],
            &files,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            Some(HistogramSpec {
                start_ms: None,
                end_ms: None,
                span_ms: 3_600_000,
                post_cutoff_deadline: None,
            }),
            &cap_cfg,
            None,
        )
        .unwrap();
        assert!(
            matches!(
                out_hcap,
                ColdGear1Outcome::FallbackToDuckDb {
                    reason: "histogram_buckets_exceeded"
                }
            ),
            "histogram cardinality cap must escalate cleanly, got {out_hcap:?}"
        );
    }

    #[test]
    fn t3_3_p0_4_pinned_full_fail_closed_partial_and_mid_file_corrupt_parquet() {
        use crate::storage::catalog::{CatalogSegmentRecord, CatalogTier, NvmeLruCacheConfig, SegmentFormat};
        use std::time::Duration;

        let dir = TestDir::new("p0_4_outage_corrupt");
        let store_impl = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_impl.clone();

        let ref_a = export_cold_segment_to_store(
            "cold-a",
            "tenant-a",
            vec![make_ocsf_record(1, 100_000, 4001, "Network Activity", 10, "zeek", "10.0.0.1", "8.8.8.8", "host-a", 100)],
            dir.path(),
            store.as_ref(),
        );
        let ref_b = export_cold_segment_to_store(
            "cold-b",
            "tenant-a",
            vec![make_ocsf_record(2, 200_000, 4001, "Network Activity", 10, "zeek", "10.0.0.2", "8.8.8.8", "host-b", 200)],
            dir.path(),
            store.as_ref(),
        );

        // 1. `ColdCachePinnedFull` MUST propagate typed through `ensure_cold_parquet_cached_pinned_gated`
        //    and `execute_federated_cold_parquet_gear1` (NEVER swallowed as a failed S3 segment!).
        let tight_budget = ref_a.bytes.max(ref_b.bytes);
        let tight_cache = Arc::new(
            NvmeLruCache::from_config(
                NvmeLruCacheConfig::new(dir.path().join("tight_lru"), tight_budget)
                    .with_high_water_bytes(tight_budget)
                    .with_pin_wait_timeout(Duration::from_millis(50)),
            )
            .unwrap(),
        );
        let seg_a_rec = CatalogSegmentRecord {
            segment_id: ref_a.segment_id.clone(),
            node_id: "n1".into(),
            object_key: ref_a.object_key.clone(),
            object_uri: ref_a.object_uri.clone(),
            format: SegmentFormat::Parquet,
            sha256: ref_a.sha256.clone(),
            class_uid: ref_a.class_uid,
            ocsf_version: ref_a.ocsf_version,
            min_event_time_ms: ref_a.min_event_time_ms,
            max_event_time_ms: ref_a.max_event_time_ms,
            row_count: ref_a.row_count,
            bytes: ref_a.bytes,
            raw_wire_bytes: ref_a.raw_wire_bytes,
            source_type_ids: ref_a.source_type_ids.clone(),
            source_type_names: ref_a.source_type_names.clone(),
            source_type_counts: std::collections::BTreeMap::new(),
            tenant_ids: ref_a.tenant_ids.clone(),
            tier: CatalogTier::Cold,
            compaction_level: 2,
            created_at_ms: ref_a.tiered_at_ms,
            tombstoned_at_ms: None,
            flush_id: None,
        };
        // Hold a live pin on `ref_a` so cache is 100% pinned full; requesting `ref_b` must fail with `ColdCachePinnedFull`!
        let _held_pin = tight_cache
            .get_or_fetch_pinned(&seg_a_rec, store.as_ref())
            .unwrap();
        let plan_hosts = optimize_plan(parse_npl("* | table device.hostname").unwrap());
        let pin_err = execute_federated_cold_parquet_gear1(
            None,
            &plan_hosts,
            &[],
            &[ref_a.clone(), ref_b.clone()],
            Some(&store),
            &tight_cache,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .expect_err("saturated pin pool must fail with ColdCachePinnedFull");
        assert!(
            pin_err.downcast_ref::<ColdCachePinnedFull>().is_some(),
            "ColdCachePinnedFull must survive error wrapping, got: {pin_err:#}"
        );
        drop(_held_pin);

        // 2. Direct-plan `fail_closed_on_partial_outage: true` fails with `ColdStorageUnavailableError`
        //    even when only 1 of 2 cold files fails!
        let cache = Arc::new(
            NvmeLruCache::open(dir.path().join("normal_lru"), 64 * 1024 * 1024).unwrap(),
        );
        store_impl.fail_key(&ref_b.object_key);
        let fail_closed_cfg = ColdGear1Config {
            fail_closed_on_partial_outage: true,
            ..Default::default()
        };
        let partial_err = execute_federated_cold_parquet_gear1(
            None,
            &plan_hosts,
            &[],
            &[ref_a.clone(), ref_b.clone()],
            Some(&store),
            &cache,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &fail_closed_cfg,
            None,
        )
        .expect_err("fail_closed_on_partial_outage must fail closed on partial outage");
        assert!(
            partial_err
                .downcast_ref::<ColdStorageUnavailableError>()
                .is_some(),
            "expected ColdStorageUnavailableError, got: {partial_err:#}"
        );

        // 3. Mid-file corrupt Parquet (valid header + footer, corrupted compressed data page!):
        //    MUST produce `ColdStorageUnavailableError` (503) when 100% failed or fail-closed, and
        //    `PARTIAL_RESULTS_DEGRADED` (`cold_segments_failed == 1`) with 0 partial taint when paired
        //    with a healthy file across PlainScan, BoundedSortHead, AND GroupedAgg!
        let good_pq_path = dir.path().join("good_mid.parquet");
        let corrupt_pq_path = dir.path().join("corrupt_mid.parquet");
        let mid_schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("device.hostname", DataType::Utf8, false),
        ]));
        let write_zstd_pq = |path: &Path, host: &str, ts: i64| {
            let props = parquet::file::properties::WriterProperties::builder()
                .set_compression(parquet::basic::Compression::ZSTD(Default::default()))
                .build();
            let f = File::create(path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&mid_schema), Some(props)).unwrap();
            let b = RecordBatch::try_new(
                Arc::clone(&mid_schema),
                vec![
                    Arc::new(StringArray::from(vec![format!("id-{host}"); 32])),
                    Arc::new(Int64Array::from(vec![ts; 32])),
                    Arc::new(Int64Array::from(vec![4001i64; 32])),
                    Arc::new(StringArray::from(vec!["tenant-a"; 32])),
                    Arc::new(Int64Array::from(vec![10i64; 32])),
                    Arc::new(StringArray::from(vec![host; 32])),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        };
        write_zstd_pq(&good_pq_path, "healthy-host", 500_000);
        write_zstd_pq(&corrupt_pq_path, "corrupt-host", 600_000);
        // Flip bytes across all compressed column data pages (leaving PAR1 magic & Thrift footer intact!).
        let mut raw = std::fs::read(&corrupt_pq_path).unwrap();
        let footer_len = u32::from_le_bytes(raw[raw.len() - 8..raw.len() - 4].try_into().unwrap()) as usize;
        let data_end = raw.len() - 8 - footer_len;
        assert!(data_end > 32);
        for b in &mut raw[4..data_end] {
            *b ^= 0xFF;
        }
        std::fs::write(&corrupt_pq_path, &raw).unwrap();

        let mk_ref = |id: &str, p: &Path, ts: i64| ColdSegmentRef {
            segment_id: id.into(),
            object_key: format!("cold/{id}.parquet"),
            object_uri: format!("file://{id}.parquet"),
            provider: ColdTierProvider::Local,
            sha256: "6".repeat(64),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: ts,
            max_event_time_ms: ts,
            row_count: 32,
            bytes: std::fs::metadata(p).unwrap().len(),
            raw_wire_bytes: 2048,
            source_type_ids: vec![10],
            source_type_names: BTreeMap::from([(10, "zeek".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["tenant-a".into()],
            tiered_at_ms: ts + 100,
            trailer_sha256: None,
        };
        let good_ref = mk_ref("good-mid", &good_pq_path, 500_000);
        let bad_ref = mk_ref("corrupt-mid", &corrupt_pq_path, 600_000);

        for (label, npl) in [
            ("plain", "* | table device.hostname"),
            ("sort_head", "* | sort -event_time_ms | table device.hostname | head 10"),
            ("grouped_agg", "* | stats count by device.hostname"),
        ] {
            let p = optimize_plan(parse_npl(npl).unwrap());
            // Alone -> 503 ColdStorageUnavailableError (never HTTP 400!)
            let err_100 = execute_cold_parquet_files_direct(
                None,
                &p,
                &[],
                &[(corrupt_pq_path.as_path(), bad_ref.clone())],
                &RbacScope::unrestricted(),
                None,
                (None, None),
                None,
                &ColdGear1Config::default(),
                None,
            )
            .expect_err("100% mid-file corrupt Parquet must fail closed");
            assert!(
                err_100
                    .downcast_ref::<ColdStorageUnavailableError>()
                    .is_some(),
                "{label}: 100% mid-file corrupt must return ColdStorageUnavailableError, got {err_100:#}"
            );

            // Paired with healthy + fail_closed=false -> healthy rows + cold_segments_failed == 1
            let ui_degraded_cfg = ColdGear1Config {
                fail_closed_on_partial_outage: false,
                ..Default::default()
            };
            match execute_cold_parquet_files_direct(
                None,
                &p,
                &[],
                &[
                    (corrupt_pq_path.as_path(), bad_ref.clone()),
                    (good_pq_path.as_path(), good_ref.clone()),
                ],
                &RbacScope::unrestricted(),
                None,
                (None, None),
                None,
                &ui_degraded_cfg,
                None,
            )
            .unwrap()
            {
                ColdGear1Outcome::Completed {
                    result, telemetry, ..
                } => {
                    assert_eq!(telemetry.cold_segments_failed, 1, "{label}: expected 1 failed seg");
                    assert_eq!(telemetry.failed_cold_segment_ids, vec!["corrupt-mid"]);
                    let rows = result.table.into_btree_rows();
                    assert!(!rows.is_empty(), "{label}: healthy rows must survive");
                    for row in &rows {
                        assert_eq!(row["device.hostname"], json!("healthy-host"));
                    }
                }
                other => panic!("{label}: expected degraded Completed, got {other:?}"),
            }

            // Paired with healthy + fail_closed=true -> 503 ColdStorageUnavailableError
            let err_fc = execute_cold_parquet_files_direct(
                None,
                &p,
                &[],
                &[
                    (corrupt_pq_path.as_path(), bad_ref.clone()),
                    (good_pq_path.as_path(), good_ref.clone()),
                ],
                &RbacScope::unrestricted(),
                None,
                (None, None),
                None,
                &fail_closed_cfg,
                None,
            )
            .expect_err("fail_closed_on_partial_outage must fail on mid-file corrupt Parquet");
            assert!(
                err_fc
                    .downcast_ref::<ColdStorageUnavailableError>()
                    .is_some(),
                "{label}: fail-closed mid-file corrupt must return ColdStorageUnavailableError"
            );
        }
    }

    #[test]
    fn t3_3_p1_1_unmapped_tail_and_unmapped_object_select_all_preserves_promoted_cols() {
        let dir = TestDir::new("p1_1_unmapped_tail");
        let tail_path = dir.path().join("tail_only.parquet");
        let tail_schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("device.hostname", DataType::Utf8, false),
            Field::new("src_endpoint.ip", DataType::Utf8, false),
            Field::new("traffic.bytes_out", DataType::Int64, false),
            Field::new("unmapped_tail", DataType::Utf8, false),
        ]));
        {
            let f = File::create(&tail_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&tail_schema), None).unwrap();
            let b = RecordBatch::try_new(
                Arc::clone(&tail_schema),
                vec![
                    Arc::new(StringArray::from(vec!["t-1", "t-2"])),
                    Arc::new(Int64Array::from(vec![10_000i64, 20_000])),
                    Arc::new(Int64Array::from(vec![4001i64, 4001])),
                    Arc::new(StringArray::from(vec!["tenant-a", "tenant-a"])),
                    Arc::new(Int64Array::from(vec![10i64, 10])),
                    Arc::new(StringArray::from(vec!["edge-01", "edge-02"])),
                    Arc::new(StringArray::from(vec!["10.1.2.3", "10.1.2.4"])),
                    Arc::new(Int64Array::from(vec![777i64, 888])),
                    Arc::new(StringArray::from(vec![
                        "{}",
                        r#"{"vendor_code":"X42","__spilled_root__":{"extra":{"tag":"spilled"}}}"#,
                    ])),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        let tail_ref = ColdSegmentRef {
            segment_id: "tail-only".into(),
            object_key: "cold/tail-only.parquet".into(),
            object_uri: "file://tail-only.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "7".repeat(64),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 10_000,
            max_event_time_ms: 20_000,
            row_count: 2,
            bytes: std::fs::metadata(&tail_path).unwrap().len(),
            raw_wire_bytes: 512,
            source_type_ids: vec![10],
            source_type_names: BTreeMap::from([(10, "zeek".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["tenant-a".into()],
            tiered_at_ms: 30_000,
            trailer_sha256: None,
        };
        let cfg = ColdGear1Config::default();

        for q in ["* | head 10", "* | sort -event_time_ms | head 10"] {
            let plan = optimize_plan(parse_npl(q).unwrap());
            match execute_cold_parquet_files_direct(
                None,
                &plan,
                &[],
                &[(tail_path.as_path(), tail_ref.clone())],
                &RbacScope::unrestricted(),
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap()
            {
                ColdGear1Outcome::Completed { result, .. } => {
                    let rows = result.table.into_btree_rows();
                    assert_eq!(rows.len(), 2, "{q}");
                    let r1 = rows.iter().find(|r| r["_id"] == json!("t-1")).unwrap();
                    let r2 = rows.iter().find(|r| r["_id"] == json!("t-2")).unwrap();
                    assert_eq!(r1["device.hostname"], json!("edge-01"), "{q}: promoted col wiped!");
                    assert_eq!(r1["src_endpoint.ip"], json!("10.1.2.3"));
                    assert_eq!(r1["traffic.bytes_out"], json!(777));
                    assert!(!r1.contains_key("tenant_id"), "must not leak tenant_id");
                    assert!(!r1.contains_key("unmapped_tail"), "must not leak unmapped_tail");

                    assert_eq!(r2["device.hostname"], json!("edge-02"));
                    assert_eq!(r2["unmapped.vendor_code"], json!("X42"));
                    assert_eq!(r2["extra.tag"], json!("spilled"));
                }
                other => panic!("{q}: expected Completed, got {other:?}"),
            }
        }

        // Also test raw `unmapped` JSON object stripping `"unmapped."` prefix!
        let unm_path = dir.path().join("unmapped_obj.parquet");
        let unm_schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("device.hostname", DataType::Utf8, false),
            Field::new("unmapped", DataType::Utf8, false),
        ]));
        {
            let f = File::create(&unm_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&unm_schema), None).unwrap();
            let b = RecordBatch::try_new(
                Arc::clone(&unm_schema),
                vec![
                    Arc::new(StringArray::from(vec!["u-1"])),
                    Arc::new(Int64Array::from(vec![10_000i64])),
                    Arc::new(Int64Array::from(vec![4001i64])),
                    Arc::new(StringArray::from(vec!["tenant-a"])),
                    Arc::new(Int64Array::from(vec![10i64])),
                    Arc::new(StringArray::from(vec!["unm-host"])),
                    Arc::new(StringArray::from(vec![r#"{"vendor_id":"V99"}"#])),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }
        let unm_ref = ColdSegmentRef {
            segment_id: "unm-obj".into(),
            object_key: "cold/unm-obj.parquet".into(),
            object_uri: "file://unm-obj.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "8".repeat(64),
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 10_000,
            max_event_time_ms: 10_000,
            row_count: 1,
            bytes: std::fs::metadata(&unm_path).unwrap().len(),
            raw_wire_bytes: 256,
            source_type_ids: vec![10],
            source_type_names: BTreeMap::from([(10, "zeek".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["tenant-a".into()],
            tiered_at_ms: 20_000,
            trailer_sha256: None,
        };
        let p_unm = optimize_plan(
            parse_npl(r#"unmapped.vendor_id="V99" | table device.hostname, unmapped.vendor_id"#)
                .unwrap(),
        );
        match execute_cold_parquet_files_direct(
            None,
            &p_unm,
            &[],
            &[(unm_path.as_path(), unm_ref)],
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0]["device.hostname"], json!("unm-host"));
                assert_eq!(rows[0]["unmapped.vendor_id"], json!("V99"));
            }
            other => panic!("unmapped object query failed: {other:?}"),
        }
    }

    #[test]
    fn t3_3_p1_2_table_stage_order_and_bare_fillnull_hot_cold_parity() {
        let dir = TestDir::new("p1_2_table_fillnull");
        let store_impl = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_impl.clone();
        let cache = Arc::new(NvmeLruCache::open(dir.path().join("lru"), 64 * 1024 * 1024).unwrap());
        let engine = QueryEngine::default();
        let duck_cfg = DuckDbConfig::default();
        let cfg = ColdGear1Config::default();

        let mk_user_rec = |seq: u64, ts: i64, host: &str, user: Option<&str>| -> OcsfRecord {
            let id = mint_uuidv8(ts, 3002, 10, seq);
            let mut payload = json!({
                "class_uid": 3002,
                "time": ts,
                "device": { "hostname": host },
                "src_endpoint": { "ip": format!("10.0.0.{seq}") },
            });
            if let Some(u) = user {
                payload["user"] = json!({ "name": u });
            }
            let wire_bytes = payload.to_string().len();
            OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 10,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 10,
                source_type: "okta".into(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        let hot_seg = build_hot_segment(
            "hot-fn",
            "tenant-a",
            vec![
                mk_user_rec(1, 200_000, "hot-1", Some("alice")),
                mk_user_rec(2, 201_000, "hot-2", None),
            ],
        );
        let cold_ref = export_cold_segment_to_store(
            "cold-fn",
            "tenant-a",
            vec![
                mk_user_rec(3, 100_000, "cold-1", Some("bob")),
                mk_user_rec(4, 101_000, "cold-2", None),
            ],
            dir.path(),
            store.as_ref(),
        );
        let rbac = RbacScope {
            tenant_id: Some("tenant-a".into()),
            ..RbacScope::unrestricted()
        };

        // 1. `table a | rename a as x`, `table a | eval`, `table a, b | fields - b`,
        //    bare `| fillnull value=NA | table ...`, and `fillnull value=0` on Utf8 `user.name`!
        let queries: [(&str, &str, &[&str]); 5] = [
            (
                "table_then_rename",
                "class_uid=3002 | table device.hostname | rename device.hostname as host",
                &["host"],
            ),
            (
                "table_then_eval",
                "class_uid=3002 | table device.hostname | eval upper_h = upper(device.hostname)",
                &["device.hostname", "upper_h"],
            ),
            (
                "table_then_drop",
                "class_uid=3002 | table device.hostname, src_endpoint.ip | fields - src_endpoint.ip",
                &["device.hostname"],
            ),
            (
                "bare_fillnull_table",
                r#"class_uid=3002 | fillnull value="NA" | table device.hostname, user.name"#,
                &["device.hostname", "user.name"],
            ),
            (
                "fillnull_zero_utf8_stats",
                "class_uid=3002 | fillnull value=0 user.name | stats count by user.name | sort user.name",
                &["user.name", "count"],
            ),
        ];

        for (label, npl, cols) in queries {
            let plan = optimize_plan(parse_npl(npl).unwrap());
            let g1 = match execute_federated_cold_parquet_gear1(
                Some(&engine),
                &plan,
                &[Arc::clone(&hot_seg)],
                &[cold_ref.clone()],
                Some(&store),
                &cache,
                &rbac,
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap()
            {
                ColdGear1Outcome::Completed { result, .. } => result.into_query_result(),
                other => panic!("{label}: expected Completed, got {other:?}"),
            };
            let (duck, _, _) = execute_federated_plan_with_cache_and_pool_cancel(
                &engine,
                &plan,
                &[Arc::clone(&hot_seg)],
                &[cold_ref.clone()],
                Some(&store),
                &cache,
                &rbac,
                &duck_cfg,
                cold_parquet_duckdb_pool(),
                None,
            )
            .unwrap();

            let mut g1_rows = g1.rows;
            let mut duck_rows = duck.rows;
            // For non-sorted scans, canonicalize row order by first compared column.
            if label != "fillnull_zero_utf8_stats" {
                let k0 = cols[0];
                g1_rows.sort_by(|a, b| a.get(k0).map(Value::to_string).cmp(&b.get(k0).map(Value::to_string)));
                duck_rows.sort_by(|a, b| a.get(k0).map(Value::to_string).cmp(&b.get(k0).map(Value::to_string)));
            }
            assert_rows_parity(label, &g1_rows, &duck_rows, cols);
            if label == "table_then_drop" {
                for r in &g1_rows {
                    assert!(
                        !r.contains_key("src_endpoint.ip"),
                        "fields - after table must drop src_endpoint.ip on both hot and cold"
                    );
                }
            }
            if label == "fillnull_zero_utf8_stats" {
                let zero_row = g1_rows
                    .iter()
                    .find(|r| r["user.name"] == json!("0"))
                    .expect("Utf8 user.name filled with 0 must stay String(\"0\")");
                assert_eq!(zero_row["count"], json!(2));
            }
        }

        // Bare fillnull with `select_all` cleanly escalates to DuckDB.
        let p_bare_all = optimize_plan(parse_npl(r#"class_uid=3002 | fillnull value="NA""#).unwrap());
        let out_bare = execute_federated_cold_parquet_gear1(
            Some(&engine),
            &p_bare_all,
            &[hot_seg],
            &[cold_ref],
            Some(&store),
            &cache,
            &rbac,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap();
        assert!(
            matches!(
                out_bare,
                ColdGear1Outcome::FallbackToDuckDb {
                    reason: "bare_fillnull_select_all"
                }
            ),
            "bare fillnull with select_all must escalate cleanly, got {out_bare:?}"
        );
    }

    #[test]
    fn t3_3_p1_3_p2_1_wide_reject_unknown_bounds_rows_scanned_and_seg_v3_cross_component() {
        let dir = TestDir::new("p1_3_seg_v3_cross");
        let store_impl = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_impl.clone();
        let cache = Arc::new(NvmeLruCache::open(dir.path().join("lru"), 64 * 1024 * 1024).unwrap());
        let engine = QueryEngine::default();
        let duck_cfg = DuckDbConfig::default();
        let cfg = ColdGear1Config::default();

        // 1. Plan-level P1-3 rejections: `select_all && head > 1_000` & explicit `raw_data` in Sort+Head.
        let p_big_all = optimize_plan(parse_npl("* | sort -event_time_ms | head 1500").unwrap());
        assert!(
            !plan_eligible_for_cold_parquet_gear1(&p_big_all),
            "select_all_fields && head_k > 1_000 must reject in classify_cold_plan"
        );
        let p_wide_col = optimize_plan(
            parse_npl("* | sort -event_time_ms | table event_time_ms, raw_data | head 10").unwrap(),
        );
        assert!(
            !plan_eligible_for_cold_parquet_gear1(&p_wide_col),
            "explicit raw_data in BoundedSortHead must reject in classify_cold_plan"
        );

        // 2. Cross-component test: `.seg` v3 hot segment (`with_format_version(3)`) + cold Parquet!
        let hot_v3_recs = vec![
            make_ocsf_record(1, 2_000_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "8.8.8.8", "v3-hot-1", 500),
            make_ocsf_record(2, 2_010_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.2", "1.1.1.1", "v3-hot-2", 900),
            make_ocsf_record(3, 2_020_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "9.9.9.9", "v3-hot-3", 1200),
        ];
        let v3_cfg = WriterConfig {
            segment_id: "hot-v3-cross".into(),
            tenant_id: "tenant-a".into(),
            ..Default::default()
        }
        .with_format_version(3);
        let (v3_bytes, _) = SegmentWriter::write_to_vec(hot_v3_recs, v3_cfg).unwrap();
        let hot_v3 = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(v3_bytes))).unwrap(),
        );
        assert_eq!(
            hot_v3.footer().format_version,
            3,
            "hot segment must be .seg v3 binary footer format"
        );

        let cold_ref_1 = export_cold_segment_to_store(
            "cold-cross-1",
            "tenant-a",
            vec![
                make_ocsf_record(11, 1_000_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.1", "8.8.8.8", "cold-1", 300),
                make_ocsf_record(12, 1_010_000, 4001, "Network Activity", 10, "zeek_conn", "10.0.0.3", "8.8.8.8", "cold-2", 1500),
            ],
            dir.path(),
            store.as_ref(),
        );
        // Unknown-bounds cold segment (`min > max`) containing the NEWEST cold timestamp (3_000_000)!
        let mut cold_unknown_bounds = export_cold_segment_to_store(
            "cold-cross-unknown",
            "tenant-a",
            vec![make_ocsf_record(
                13,
                3_000_000,
                4001,
                "Network Activity",
                10,
                "zeek_conn",
                "10.0.0.1",
                "4.2.2.1",
                "cold-unknown-newest",
                2500,
            )],
            dir.path(),
            store.as_ref(),
        );
        cold_unknown_bounds.min_event_time_ms = 9_999_999;
        cold_unknown_bounds.max_event_time_ms = 1_000; // intentionally inverted (unknown bounds!)

        let rbac = RbacScope {
            tenant_id: Some("tenant-a".into()),
            ..RbacScope::unrestricted()
        };

        // 3. Unknown-bounds segment MUST NOT be skipped by wave-level early break (even with wave_size=1)!
        let wave1_cfg = ColdGear1Config {
            fetch_wave_size: 1,
            ..Default::default()
        };
        let p_top2 = optimize_plan(
            parse_npl("class_uid=4001 | sort -event_time_ms | table event_time_ms, device.hostname | head 2")
                .unwrap(),
        );
        match execute_federated_cold_parquet_gear1(
            Some(&engine),
            &p_top2,
            &[Arc::clone(&hot_v3)],
            &[cold_ref_1.clone(), cold_unknown_bounds.clone()],
            Some(&store),
            &cache,
            &rbac,
            None,
            (None, None),
            None,
            &wave1_cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => {
                let rows = result.table.into_btree_rows();
                assert_eq!(rows.len(), 2);
                assert_eq!(
                    rows[0]["device.hostname"],
                    json!("cold-unknown-newest"),
                    "unknown-bounds cold segment must be sorted first and never skipped by wave break!"
                );
                assert_eq!(rows[1]["device.hostname"], json!("v3-hot-3"));
            }
            other => panic!("unknown-bounds Top-K failed: {other:?}"),
        }

        // 4. Full `.seg` v3 hot + cold Parquet 1:1 parity + combined `rows_scanned = hot + cold`!
        for (label, npl, cols) in [
            (
                "v3_stats",
                "class_uid=4001 | stats count, sum(traffic.bytes_out) as tot by src_endpoint.ip | sort src_endpoint.ip",
                &["src_endpoint.ip", "count", "tot"][..],
            ),
            (
                "v3_sort_head",
                "class_uid=4001 | sort -traffic.bytes_out | table device.hostname, traffic.bytes_out | head 5",
                &["device.hostname", "traffic.bytes_out"][..],
            ),
            (
                "v3_plain_scan",
                "class_uid=4001 | table device.hostname, src_endpoint.ip",
                &["device.hostname", "src_endpoint.ip"][..],
            ),
        ] {
            let p = optimize_plan(parse_npl(npl).unwrap());
            let (g1_res, g1_rows_scanned) = match execute_federated_cold_parquet_gear1(
                Some(&engine),
                &p,
                &[Arc::clone(&hot_v3)],
                &[cold_ref_1.clone()],
                Some(&store),
                &cache,
                &rbac,
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap()
            {
                ColdGear1Outcome::Completed { result, .. } => {
                    assert_eq!(result.executed_gear, EXECUTED_GEAR_GEAR1_COLD_PARQUET);
                    let rs = result.rows_scanned;
                    (result.into_query_result(), rs)
                }
                other => panic!("{label}: expected Completed, got {other:?}"),
            };
            // Combined hot (3 rows) + cold (2 rows) = 5 rows scanned!
            assert_eq!(
                g1_rows_scanned, 5,
                "{label}: rows_scanned must combine hot (3) + cold (2) = 5"
            );

            let (duck_res, _, _) = execute_federated_plan_with_cache_and_pool_cancel(
                &engine,
                &p,
                &[Arc::clone(&hot_v3)],
                &[cold_ref_1.clone()],
                Some(&store),
                &cache,
                &rbac,
                &duck_cfg,
                cold_parquet_duckdb_pool(),
                None,
            )
            .unwrap();
            let mut g1_rows = g1_res.rows;
            let mut duck_rows = duck_res.rows;
            if label == "v3_plain_scan" {
                g1_rows.sort_by(|a, b| a["device.hostname"].to_string().cmp(&b["device.hostname"].to_string()));
                duck_rows.sort_by(|a, b| a["device.hostname"].to_string().cmp(&b["device.hostname"].to_string()));
            }
            assert_rows_parity(label, &g1_rows, &duck_rows, cols);

            // 5. Lazy `LiveSegment` wave variant MUST produce 1:1 identical results!
            let hot_live = LiveSegment::resident(Arc::clone(&hot_v3));
            match execute_federated_cold_parquet_gear1_over_live_segments(
                Some(&engine),
                &p,
                &[hot_live],
                &[cold_ref_1.clone()],
                Some(&store),
                &cache,
                &rbac,
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap()
            {
                ColdGear1Outcome::Completed {
                    result, telemetry, ..
                } => {
                    assert_eq!(telemetry.hot_open_failures.failed, 0);
                    let mut live_rows = result.into_query_result().rows;
                    if label == "v3_plain_scan" {
                        live_rows.sort_by(|a, b| {
                            a["device.hostname"]
                                .to_string()
                                .cmp(&b["device.hostname"].to_string())
                        });
                    }
                    assert_rows_parity(label, &live_rows, &duck_rows, cols);
                }
                other => panic!("{label} (live): expected Completed, got {other:?}"),
            }
        }
    }

    #[test]
    fn t3_bounded_ram_grouped_agg_lazy_pre_open_pruning() {
        use crate::storage::{
            LiveOcsfStore, LocalFsObjectStore, ManifestCoordinator, ManifestSegmentEntry, TIER_L0,
        };

        // Carbon P1-3: `ColdPlanShape::GroupedAgg` over lazy `LiveSegment`s MUST prune
        // non-matching/unauthorized segments BEFORE `infer_hot_col_specs_for_live_segments` and
        // `spawn_hot_arrow_stream_over_live_segments_with_cancel`, so pruned segments are never
        // opened on disk.
        let data_dir = tempfile::tempdir().unwrap();
        let cold_dir = tempfile::tempdir().unwrap();
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let t_base = 1_760_000_000_000i64;

        let mk_seg = |seg_id: &str, class_uid: u32, src: &str, host: &str| {
            let st_id = crate::ingest::deterministic_source_type_id(src);
            let recs = vec![OcsfRecord {
                id: [class_uid as u8; 16],
                event_time_ms: t_base,
                ingest_time_ms: t_base,
                class_uid,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: st_id,
                source_type: src.to_string(),
                payload: json!({
                    "class_uid": class_uid,
                    "device": { "hostname": host }
                }),
                wire_bytes: 96,
                matched_rule_ids: Vec::new(),
            }];
            let (bytes, meta) = SegmentWriter::write_to_vec(
                recs,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            let file_name = format!("{seg_id}.seg");
            std::fs::write(data_dir.path().join(&file_name), &bytes).unwrap();
            coord
                .commit_segment(
                    ManifestSegmentEntry::from_meta(&meta, file_name.clone(), TIER_L0),
                    None,
                )
                .unwrap();
            file_name
        };

        let pruned_file = mk_seg("seg_pruned_4001", 4001, "zeek_conn", "pruned-host");
        let _keep_file = mk_seg("seg_keep_3002", 3002, "okta_auth", "keep-host");

        // Take a lazy snapshot with BOTH segments, then delete the non-matching `class_uid=4001`
        // `.seg` file from disk: if GroupedAgg tries to open it, `hot_open_failures.failed` will
        // become > 0!
        let live_store = LiveOcsfStore::open(data_dir.path()).unwrap();
        let snap = live_store.snapshot();
        assert_eq!(snap.segments.len(), 2);
        std::fs::remove_file(data_dir.path().join(&pruned_file)).unwrap();

        // Create 1 matching cold Parquet segment (class_uid = 3002) so ColdPlanShape::GroupedAgg
        // runs hot + cold federation rather than the hot-only fast path.
        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFsObjectStore::new(cold_dir.path()).unwrap());
        let cache = Arc::new(
            NvmeLruCache::open(cold_dir.path().join("cache"), 64 * 1024 * 1024).unwrap(),
        );
        let okta_id = crate::ingest::deterministic_source_type_id("okta_auth");
        let cold_rec = OcsfRecord {
            id: [99u8; 16],
            event_time_ms: t_base + 5_000,
            ingest_time_ms: t_base + 5_000,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_8,
            source_type_id: okta_id,
            source_type: "okta_auth".to_string(),
            payload: json!({
                "class_uid": 3002,
                "device": { "hostname": "cold-okta-host" }
            }),
            wire_bytes: 96,
            matched_rule_ids: Vec::new(),
        };
        let cold_ref = export_cold_segment_to_store(
            "cold_3002",
            "default",
            vec![cold_rec],
            cold_dir.path(),
            store.as_ref(),
        );

        let engine = QueryEngine::new(DuckDbConfig::default());
        let plan =
            optimize_plan(parse_npl("class_uid=3002 | stats count by source_type").unwrap());
        let cfg = ColdGear1Config::default();
        match execute_federated_cold_parquet_gear1_over_live_segments(
            Some(&engine),
            &plan,
            &snap.segments,
            &[cold_ref],
            Some(&store),
            &cache,
            &RbacScope::unrestricted(),
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(
                    telemetry.hot_open_failures.failed, 0,
                    "pruned class_uid=4001 lazy segment must NEVER be opened by GroupedAgg!"
                );
                let qres = result.into_query_result();
                assert_eq!(qres.rows.len(), 1);
                assert_eq!(qres.rows[0]["source_type"], json!("okta_auth"));
                assert_eq!(qres.rows[0]["count"], json!(2));
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    #[test]
    fn fable_p2_9_cold_parquet_ascending_sort_ranks_missing_field_last() {
        let dir = TestDir::new("fable_p2_9_nulls_last");
        let store_impl = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_impl.clone();
        let cache =
            Arc::new(NvmeLruCache::open(dir.path().join("lru"), 64 * 1024 * 1024).unwrap());
        let engine = QueryEngine::default();
        let duck_cfg = DuckDbConfig::default();
        let cfg = ColdGear1Config::default();
        let rbac = RbacScope {
            tenant_id: Some("tenant-a".into()),
            ..RbacScope::unrestricted()
        };

        // Cold file 1: `class_uid = 3002` events with NO `dst_endpoint.port` column in Parquet!
        let missing_recs: Vec<OcsfRecord> = (0..3u64)
            .map(|i| {
                let ts = 1_760_000_100_000 + (i as i64) * 1_000;
                let payload = json!({
                    "class_uid": 3002,
                    "time": ts,
                    "device": { "hostname": format!("no-port-{i}") },
                    "user": { "name": format!("u{i}") },
                });
                let wire_bytes = payload.to_string().len();
                OcsfRecord {
                    id: mint_uuidv8(ts, 3002, 10, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 10,
                    class_uid: 3002,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 10,
                    source_type: "okta".into(),
                    payload,
                    wire_bytes,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let cold_missing = export_cold_segment_to_store(
            "cold-no-port",
            "tenant-a",
            missing_recs,
            dir.path(),
            store.as_ref(),
        );

        // Cold file 2: `class_uid = 4001` events WITH numeric `dst_endpoint.port` values.
        let with_port_recs: Vec<OcsfRecord> = [8080i64, 80, 443]
            .into_iter()
            .enumerate()
            .map(|(i, port)| {
                let ts = 1_760_000_200_000 + (i as i64) * 1_000;
                let payload = json!({
                    "class_uid": 4001,
                    "time": ts,
                    "device": { "hostname": format!("port-{port}") },
                    "dst_endpoint": { "ip": "198.51.100.10", "port": port },
                });
                let wire_bytes = payload.to_string().len();
                OcsfRecord {
                    id: mint_uuidv8(ts, 4001, 20, i as u64 + 10),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 10,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 20,
                    source_type: "zeek_conn".into(),
                    payload,
                    wire_bytes,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let cold_with_port = export_cold_segment_to_store(
            "cold-with-port",
            "tenant-a",
            with_port_recs,
            dir.path(),
            store.as_ref(),
        );

        let cold_refs = [cold_missing, cold_with_port];

        // Ascending sort MUST rank real numeric ports (80, 443, 8080) BEFORE missing rows (NULLS LAST).
        let asc_plan = optimize_plan(
            parse_npl("* | sort dst_endpoint.port | table device.hostname, dst_endpoint.port | head 5")
                .unwrap(),
        );
        let asc_g1 = match execute_federated_cold_parquet_gear1(
            Some(&engine),
            &asc_plan,
            &[],
            &cold_refs,
            Some(&store),
            &cache,
            &rbac,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => result.into_query_result(),
            other => panic!("ascending sort expected Completed, got {other:?}"),
        };
        assert_eq!(asc_g1.executed_gear, EXECUTED_GEAR_GEAR1_COLD_PARQUET);
        let asc_ports: Vec<Value> = asc_g1
            .rows
            .iter()
            .map(|r| r["dst_endpoint.port"].clone())
            .collect();
        assert_eq!(
            asc_ports,
            vec![json!(80), json!(443), json!(8080), json!(""), json!("")],
            "ascending cold Parquet sort must place missing dst_endpoint.port NULLS LAST"
        );
        let (asc_duck, _, _) = execute_federated_plan_with_cache_and_pool_cancel(
            &engine,
            &asc_plan,
            &[],
            &cold_refs,
            Some(&store),
            &cache,
            &rbac,
            &duck_cfg,
            cold_parquet_duckdb_pool(),
            None,
        )
        .unwrap();
        assert_rows_parity("fable_p2_9_asc_nulls_last", &asc_g1.rows, &asc_duck.rows, &["dst_endpoint.port"]);

        // Descending sort MUST also place missing dst_endpoint.port NULLS LAST.
        let desc_plan = optimize_plan(
            parse_npl("* | sort -dst_endpoint.port | table device.hostname, dst_endpoint.port | head 5")
                .unwrap(),
        );
        let desc_g1 = match execute_federated_cold_parquet_gear1(
            Some(&engine),
            &desc_plan,
            &[],
            &cold_refs,
            Some(&store),
            &cache,
            &rbac,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed { result, .. } => result.into_query_result(),
            other => panic!("descending sort expected Completed, got {other:?}"),
        };
        assert_eq!(desc_g1.executed_gear, EXECUTED_GEAR_GEAR1_COLD_PARQUET);
        let desc_ports: Vec<Value> = desc_g1
            .rows
            .iter()
            .map(|r| r["dst_endpoint.port"].clone())
            .collect();
        assert_eq!(
            desc_ports,
            vec![json!(8080), json!(443), json!(80), json!(""), json!("")],
            "descending cold Parquet sort must also place missing dst_endpoint.port NULLS LAST"
        );
    }

    #[test]
    fn cold_parquet_gear1_trailing_stages_coalesce_null_and_empty_string_group_keys() {
        let base_cols = || {
            vec![
                "event_time_ms".to_string(),
                "actor.user.name".to_string(),
                "dst_endpoint.port".to_string(),
            ]
        };
        let base_rows = || {
            vec![
                vec![
                    TypedCell::I64(1_000),
                    TypedCell::Str("alice".to_string()),
                    TypedCell::I64(443),
                ],
                vec![
                    TypedCell::I64(2_000),
                    TypedCell::Str(String::new()),
                    TypedCell::Null,
                ],
                vec![
                    TypedCell::I64(3_000),
                    TypedCell::Null,
                    TypedCell::Null,
                ],
            ]
        };

        // 1. Stats: Str("") and Null MUST coalesce into a single empty-string group (count = 2).
        let (stats_tbl, _) = apply_trailing_stages_columnar(
            base_cols(),
            base_rows(),
            &[PipeStage::Stats {
                aggs: vec![AggSpec {
                    func: AggFunc::Count,
                    alias: "c".to_string(),
                }],
                by: vec!["actor.user.name".to_string()],
            }],
            100,
        )
        .unwrap()
        .expect("stats must complete");
        assert_eq!(
            stats_tbl.rows.len(),
            2,
            "Null and Str(\"\") must coalesce into 1 group, not 2 split rows: {:?}",
            stats_tbl.rows
        );
        assert_eq!(
            stats_tbl.rows,
            vec![
                vec![TypedCell::Str(String::new()), TypedCell::I64(2)],
                vec![TypedCell::Str("alice".to_string()), TypedCell::I64(1)],
            ]
        );

        // 2. Eventstats: BOTH the Str("") row and the Null row MUST get combined group count = 2.
        let (es_tbl, _) = apply_trailing_stages_columnar(
            base_cols(),
            base_rows(),
            &[PipeStage::Eventstats {
                aggs: vec![AggSpec {
                    func: AggFunc::Count,
                    alias: "grp_cnt".to_string(),
                }],
                by: vec!["actor.user.name".to_string()],
            }],
            100,
        )
        .unwrap()
        .expect("eventstats must complete");
        assert_eq!(es_tbl.rows.len(), 3);
        let cnt_col = es_tbl.columns.iter().position(|c| c == "grp_cnt").unwrap();
        assert_eq!(es_tbl.rows[0][cnt_col], TypedCell::I64(1));
        assert_eq!(es_tbl.rows[1][cnt_col], TypedCell::I64(2));
        assert_eq!(es_tbl.rows[2][cnt_col], TypedCell::I64(2));

        // 3. Top: Null and Str("") coalesce into one top group with count = 2.
        let (top_tbl, _) = apply_trailing_stages_columnar(
            base_cols(),
            base_rows(),
            &[PipeStage::Top {
                limit: 10,
                fields: vec!["actor.user.name".to_string()],
                show_percent: false,
            }],
            100,
        )
        .unwrap()
        .expect("top must complete");
        assert_eq!(
            top_tbl.rows,
            vec![
                vec![TypedCell::Str(String::new()), TypedCell::I64(2)],
                vec![TypedCell::Str("alice".to_string()), TypedCell::I64(1)],
            ]
        );

        // 4. Rare: Null and Str("") coalesce into one group (2 total groups, not 3).
        let (rare_tbl, _) = apply_trailing_stages_columnar(
            base_cols(),
            base_rows(),
            &[PipeStage::Rare {
                limit: 10,
                fields: vec!["actor.user.name".to_string()],
            }],
            100,
        )
        .unwrap()
        .expect("rare must complete");
        assert_eq!(rare_tbl.rows.len(), 2);
        assert_eq!(rare_tbl.rows[0][0], TypedCell::Str("alice".to_string()));
        assert_eq!(rare_tbl.rows[0][1], TypedCell::I64(1));
        assert_eq!(rare_tbl.rows[1][0], TypedCell::Str(String::new()));
        assert_eq!(rare_tbl.rows[1][1], TypedCell::I64(2));

        // 5. Dedup: Null (ts=3000) and Str("") (ts=2000) coalesce to 1 row keeping newest ts=3000.
        let (dedup_tbl, _) = apply_trailing_stages_columnar(
            base_cols(),
            base_rows(),
            &[PipeStage::Dedup {
                fields: vec!["actor.user.name".to_string()],
            }],
            100,
        )
        .unwrap()
        .expect("dedup must complete");
        assert_eq!(dedup_tbl.rows.len(), 2);
        assert_eq!(dedup_tbl.rows[0][0], TypedCell::I64(1_000));
        assert_eq!(dedup_tbl.rows[1][0], TypedCell::I64(3_000));

        // 6. Numeric column without any Str cells preserves TypedCell::Null (not coerced to "").
        let (num_tbl, _) = apply_trailing_stages_columnar(
            base_cols(),
            base_rows(),
            &[PipeStage::Stats {
                aggs: vec![AggSpec {
                    func: AggFunc::Count,
                    alias: "c".to_string(),
                }],
                by: vec!["dst_endpoint.port".to_string()],
            }],
            100,
        )
        .unwrap()
        .expect("numeric stats must complete");
        assert_eq!(
            num_tbl.rows,
            vec![
                vec![TypedCell::I64(443), TypedCell::I64(1)],
                vec![TypedCell::Null, TypedCell::I64(2)],
            ]
        );
    }

    #[test]
    fn rc12_heterogeneous_multiclass_cold_stats_by_src_ip_and_metadata_fast_paths() {
        use crate::storage::NvmeLruCache;

        let dir = TestDir::new("rc12_cold_stats_meta");
        let scratch = dir.0.join("scratch");
        let cache_dir = dir.0.join("cache");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let store_concrete = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_concrete.clone();
        let cache = Arc::new(NvmeLruCache::open(&cache_dir, 64 * 1024 * 1024).unwrap());

        // Day 1 (wholly inside 2026-01-10 UTC) and Day 2 (wholly inside 2026-01-11 UTC).
        let day1_start = 1_768_003_200_000i64; // 2026-01-10T00:00:00Z
        let day2_start = day1_start + 86_400_000; // 2026-01-11T00:00:00Z
        let big_pad = "Z".repeat(2048);

        // 1. Class 4001 (Network Activity) WITH `src_endpoint.ip` + huge `_ocsf_json` padding.
        let mut net_recs = Vec::new();
        for i in 0..40u64 {
            let ts = day1_start + 60_000 + (i as i64) * 1_000;
            let ip = match i % 4 {
                0 | 1 => "10.1.0.1",
                2 => "10.1.0.2",
                _ => "10.1.0.3",
            };
            let id = mint_uuidv8(ts, 4001, 1, i + 1);
            let payload = serde_json::json!({
                "class_uid": 4001,
                "time": ts,
                "src_endpoint": { "ip": ip, "port": 50000 + i },
                "dst_endpoint": { "ip": "192.168.0.10", "port": 443 },
                "raw_data": format!("{big_pad}-{i}")
            });
            net_recs.push(OcsfRecord {
                id,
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
        let cold_4001 = export_cold_segment_to_store(
            "cold_4001_day1",
            "default",
            net_recs,
            &scratch,
            store.as_ref(),
        );

        // 2. Class 1005 (Module Activity) WITHOUT `src_endpoint.ip` + huge `_ocsf_json` padding!
        //    Under the pre-RC12 projection gate, missing `src_endpoint.ip` (and missing OCSF 2.0
        //    alias `network.src.ip` on 4001!) forced `_ocsf_json` onto EVERY file and OOMed DuckDB.
        let mut mod_recs = Vec::new();
        for i in 0..30u64 {
            let ts = day2_start + 60_000 + (i as i64) * 1_000;
            let id = mint_uuidv8(ts, 1005, 1, 1000 + i);
            let payload = serde_json::json!({
                "class_uid": 1005,
                "time": ts,
                "device": { "hostname": format!("host-{}", i % 5) },
                "module": { "file": { "name": "ntdll.dll" } },
                "raw_data": format!("{big_pad}-mod-{i}")
            });
            mod_recs.push(OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 1005,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 2,
                source_type: "sysmon".to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let cold_1005 = export_cold_segment_to_store(
            "cold_1005_day2",
            "default",
            mod_recs,
            &scratch,
            store.as_ref(),
        );

        let cold_refs = vec![cold_4001, cold_1005];
        let rbac = RbacScope::unrestricted();
        let eng = QueryEngine::default();
        let full_window = (Some(day1_start), Some(day2_start + 86_400_000 - 1));

        // --- Assertion A: Whole-segment metadata fast-path for `* | stats count by class_uid` ---
        // Inject 100% object-store outage (`set_fail_all(true)`) so ANY GCS fetch fails loudly!
        store_concrete.reset_reads();
        store_concrete.set_fail_all(true);
        let plan_by_class = optimize_plan(parse_npl("* | stats count by class_uid | sort class_uid").unwrap());
        let out_class = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &plan_by_class,
            &[],
            &cold_refs,
            Some(&store),
            &cache,
            &rbac,
            None,
            full_window,
            None,
            &ColdGear1Config::default(),
            None,
        )
        .expect("whole-segment stats count by class_uid must not touch failing object store");
        let ColdGear1Outcome::Completed {
            result: cls_res,
            telemetry: cls_tel,
            ..
        } = out_class
        else {
            panic!("expected Completed via metadata fast-path for stats count by class_uid");
        };
        assert_eq!(store_concrete.read_count(), 0, "expected 0 GCS reads on whole-segment stats count by class_uid");
        assert_eq!(cls_tel.cold_stats.cold_remote_fetches, 0);
        assert_eq!(cls_tel.cold_stats.cold_segments_read, 0);
        assert_eq!(cls_res.table.rows.len(), 2);
        assert_eq!(cls_res.table.rows[0], vec![TypedCell::I64(1005), TypedCell::I64(30)]);
        assert_eq!(cls_res.table.rows[1], vec![TypedCell::I64(4001), TypedCell::I64(40)]);

        // --- Assertion B: Whole-segment metadata fast-path for `* | timechart span=1d count` ---
        let plan_tc = optimize_plan(parse_npl("* | timechart span=1d count").unwrap());
        let out_tc = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &plan_tc,
            &[],
            &cold_refs,
            Some(&store),
            &cache,
            &rbac,
            None,
            full_window,
            None,
            &ColdGear1Config::default(),
            None,
        )
        .expect("whole-segment timechart span=1d count must not touch failing object store");
        let ColdGear1Outcome::Completed { result: tc_res, .. } = out_tc else {
            panic!("expected Completed via metadata fast-path for timechart span=1d count");
        };
        assert_eq!(store_concrete.read_count(), 0, "expected 0 GCS reads on whole-segment timechart span=1d count");
        assert_eq!(tc_res.table.rows.len(), 2);
        assert_eq!(tc_res.table.rows[0], vec![TypedCell::I64(day1_start), TypedCell::I64(40)]);
        assert_eq!(tc_res.table.rows[1], vec![TypedCell::I64(day2_start), TypedCell::I64(30)]);

        // Re-enable object store for column-scanning queries.
        store_concrete.set_fail_all(false);

        // --- Assertion C: Heterogeneous multi-class `* | stats count by src_endpoint.ip | sort -count | head 20` ---
        // Verify it stays natively inside Gear-1 (`Completed`, NEVER `FallbackToDuckDb`!) even
        // with a tight `max_bytes` budget that would reject projecting `_ocsf_json`, and returns
        // exact counts including the 30 missing-column `class_uid=1005` rows!
        let plan_src_ip = optimize_plan(
            parse_npl("* | stats count by src_endpoint.ip | sort -count | head 20").unwrap(),
        );
        let tight_cfg = ColdGear1Config {
            max_bytes: 64 * 1024, // 64 KiB — far smaller than the >140 KiB `_ocsf_json` columns!
            ..Default::default()
        };
        let out_ip = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &plan_src_ip,
            &[],
            &cold_refs,
            Some(&store),
            &cache,
            &rbac,
            None,
            full_window,
            None,
            &tight_cfg,
            None,
        )
        .unwrap();
        let ColdGear1Outcome::Completed { result: ip_res, .. } = out_ip else {
            panic!("heterogeneous multi-class stats count by src_endpoint.ip must NOT fall back to DuckDB");
        };
        let mut got_ip_counts: BTreeMap<String, i64> = BTreeMap::new();
        for row in &ip_res.table.rows {
            let k = match &row[0] {
                TypedCell::Str(s) => s.clone(),
                TypedCell::Null => String::new(),
                other => panic!("unexpected key cell: {other:?}"),
            };
            let TypedCell::I64(c) = row[1] else {
                panic!("unexpected count cell: {:?}", row[1]);
            };
            got_ip_counts.insert(k, c);
        }
        assert_eq!(got_ip_counts.get(""), Some(&30), "30 class_uid=1005 rows lacking src_endpoint.ip must count as empty/NULL");
        assert_eq!(got_ip_counts.get("10.1.0.1"), Some(&20));
        assert_eq!(got_ip_counts.get("10.1.0.2"), Some(&10));
        assert_eq!(got_ip_counts.get("10.1.0.3"), Some(&10));

        // --- Assertion D: Straddling window mixes whole-segment metadata fast-path + exact scan ---
        let straddle_start = day1_start + 60_000 + 10_000; // cuts off first 10 rows of cold_4001
        let out_straddle = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &plan_by_class,
            &[],
            &cold_refs,
            Some(&store),
            &cache,
            &rbac,
            None,
            (Some(straddle_start), Some(day2_start + 86_400_000 - 1)),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        let ColdGear1Outcome::Completed { result: st_res, .. } = out_straddle else {
            panic!("straddling stats count by class_uid must complete in Gear-1");
        };
        assert_eq!(st_res.table.rows[0], vec![TypedCell::I64(1005), TypedCell::I64(30)]);
        assert_eq!(st_res.table.rows[1], vec![TypedCell::I64(4001), TypedCell::I64(30)]);

        // --- Assertion E: Federated Hot (with `raw_data`) + Cold plain top-K search stays Gear-1 ---
        let mut hot_3002_recs = Vec::new();
        for i in 0..10u64 {
            let ts = day2_start + 3_600_000 + (i as i64) * 1_000;
            let id = mint_uuidv8(ts, 3002, 1, 5000 + i);
            let payload = serde_json::json!({
                "class_uid": 3002,
                "status_id": 2,
                "time": ts,
                "actor": { "user": { "name": format!("hot_user_{i}") } },
                "raw_data": format!("{big_pad}-hot-{i}")
            });
            hot_3002_recs.push(OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 3,
                source_type: "okta".to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let hot_3002 = build_hot_segment("hot_3002_with_raw", "default", hot_3002_recs);
        let mut cold_3002_recs = Vec::new();
        for i in 0..15u64 {
            let ts = day1_start + 3_600_000 + (i as i64) * 1_000;
            let id = mint_uuidv8(ts, 3002, 1, 6000 + i);
            let payload = serde_json::json!({
                "class_uid": 3002,
                "status_id": 2,
                "time": ts,
                "actor": { "user": { "name": format!("cold_user_{i}") } },
                "raw_data": format!("cold-auth-{i}")
            });
            cold_3002_recs.push(OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 3,
                source_type: "okta".to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let cold_3002 = export_cold_segment_to_store(
            "cold_3002_day1",
            "default",
            cold_3002_recs,
            &scratch,
            store.as_ref(),
        );
        let plan_3002 = optimize_plan(
            parse_npl("class_uid=3002 status_id=2 | sort -event_time_ms | head 20").unwrap(),
        );
        let out_3002 = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &plan_3002,
            std::slice::from_ref(&hot_3002),
            std::slice::from_ref(&cold_3002),
            Some(&store),
            &cache,
            &rbac,
            None,
            full_window,
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        let ColdGear1Outcome::Completed { result: r3002, .. } = out_3002 else {
            panic!("federated Hot (with raw_data) + Cold top-20 search must complete in Gear-1 without hot_wide_payload_column fallback");
        };
        assert_eq!(r3002.table.rows.len(), 20);
    }

    #[test]
    fn rc12_review_p0_p1_cold_parquet_soundness_regressions() {
        use crate::storage::NvmeLruCache;
        use duckdb::Connection;

        let dir = TestDir::new("rc12_review_p0_p1_soundness");
        let scratch = dir.0.join("scratch");
        let cache_dir = dir.0.join("cache");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let store_concrete = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_concrete.clone();
        let cache = Arc::new(NvmeLruCache::open(&cache_dir, 64 * 1024 * 1024).unwrap());
        let rbac = RbacScope::unrestricted();
        let eng = QueryEngine::default();
        let base_ms = 1_768_200_000_000i64;

        // --- P0 #1: Custom nested array `user.groups` NOT in hardcoded 13-root list ---
        // Exported with `nano_promoted_complete="1"` + `nano_array_paths=["user.groups"]`;
        // querying `user.groups.name` MUST still read `_ocsf_json` and return `"admins"`!
        let mut arr_recs = Vec::new();
        for i in 0..5u64 {
            let ts = base_ms + (i as i64) * 1_000;
            let payload = serde_json::json!({
                "class_uid": 3002,
                "time": ts,
                "user": {
                    "name": format!("u{i}"),
                    "groups": [{ "name": "admins" }]
                }
            });
            arr_recs.push(OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, i + 1),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "okta".to_string(),
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let cold_arr = export_cold_segment_to_store(
            "cold_custom_array_groups",
            "default",
            arr_recs,
            &scratch,
            store.as_ref(),
        );
        let plan_groups = optimize_plan(parse_npl("* | stats count by user.groups.name").unwrap());
        let out_groups = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &plan_groups,
            &[],
            std::slice::from_ref(&cold_arr),
            Some(&store),
            &cache,
            &rbac,
            None,
            (None, None),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        let ColdGear1Outcome::Completed { result: g_res, .. } = out_groups else {
            panic!("custom array path query must complete in Gear-1");
        };
        assert_eq!(
            g_res.table.rows,
            vec![vec![TypedCell::Str("admins".to_string()), TypedCell::I64(5)]],
            "P0 #1: user.groups.name recorded in nano_array_paths must not be skipped as absent"
        );

        // --- P0 #2 + P0 #3: Legacy Parquet WITHOUT `nano_promoted_complete` KV metadata ---
        // Has all 9 canonical envelope cols + 6 promoted scalar cols (including empty
        // `src_endpoint.ip`) while OCSF 2.0 alias `network.src.ip = "203.0.113.9"` lives ONLY
        // inside `_ocsf_json`. Must fail closed to `Partial`, project `_ocsf_json`, and NEVER
        // short-circuit empty `src_endpoint.ip`!
        let legacy_pq_path = dir.0.join("legacy_no_kv.parquet");
        {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch(
                "CREATE TABLE t (
                    \"_id\" VARCHAR,
                    \"event_time_ms\" BIGINT,
                    \"ingest_time_ms\" BIGINT,
                    \"class_uid\" BIGINT,
                    \"ocsf_version\" VARCHAR,
                    \"tenant_id\" VARCHAR,
                    \"source_type_id\" BIGINT,
                    \"source_type\" VARCHAR,
                    \"_ocsf_json\" VARCHAR,
                    \"src_endpoint.ip\" VARCHAR,
                    \"dst_endpoint.ip\" VARCHAR,
                    \"col_a\" VARCHAR,
                    \"col_b\" VARCHAR,
                    \"col_c\" VARCHAR,
                    \"col_d\" VARCHAR
                );",
            )
            .unwrap();
            let ocsf_json = serde_json::json!({
                "class_uid": 4001,
                "network": { "src": { "ip": "203.0.113.9" } }
            })
            .to_string();
            conn.execute(
                "INSERT INTO t VALUES ('id1', ?, ?, 4001, '1.1.0', 'default', 1, 'netflow', ?, '', '198.51.100.1', 'a', 'b', 'c', 'd')",
                duckdb::params![base_ms + 500, base_ms + 505, ocsf_json],
            )
            .unwrap();
            conn.execute_batch(&format!(
                "COPY t TO '{}' (FORMAT PARQUET);",
                legacy_pq_path.display()
            ))
            .unwrap();
        }
        let legacy_bytes = std::fs::read(&legacy_pq_path).unwrap();
        let legacy_ref = ColdSegmentRef {
            segment_id: "legacy_no_kv".to_string(),
            object_key: "cold/legacy_no_kv.parquet".to_string(),
            object_uri: "mem://cold/legacy_no_kv.parquet".to_string(),
            provider: ColdTierProvider::Local,
            sha256: hex_sha256(&legacy_bytes),
            trailer_sha256: None,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: base_ms + 500,
            max_event_time_ms: base_ms + 500,
            row_count: 1,
            bytes: legacy_bytes.len() as u64,
            raw_wire_bytes: 128,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::from([(1, "netflow".to_string())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["default".to_string()],
            tiered_at_ms: base_ms + 10_000,
        };
        let plan_ip = optimize_plan(parse_npl("* | stats count by src_endpoint.ip").unwrap());
        let out_legacy = execute_cold_parquet_files_direct(
            Some(&eng),
            &plan_ip,
            &[],
            &[(legacy_pq_path.as_path(), legacy_ref.clone())],
            &rbac,
            None,
            (None, None),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        let ColdGear1Outcome::Completed { result: l_res, .. } = out_legacy else {
            panic!("legacy parquet fallback must complete in Gear-1");
        };
        assert_eq!(
            l_res.table.rows,
            vec![vec![
                TypedCell::Str("203.0.113.9".to_string()),
                TypedCell::I64(1)
            ]],
            "P0 #2/#3: legacy file without KV metadata must fall back to _ocsf_json and recover network.src.ip"
        );

        // --- P0 #5: Straddling hot segment with `time_range_override` + `class_uid_set` ---
        let mut hot_straddle_recs = Vec::new();
        for i in 0..20u64 {
            let ts = base_ms + (i as i64) * 1_000; // base_ms .. base_ms + 19_000
            hot_straddle_recs.push(make_ocsf_record(
                i + 1,
                ts,
                4001,
                "Network Activity",
                1,
                "netflow",
                "10.0.0.1",
                "10.0.0.2",
                "h1",
                100,
            ));
        }
        let hot_straddle = build_hot_segment("hot_straddle_4001", "default", hot_straddle_recs);
        let mut hot_other_class = Vec::new();
        for i in 0..5u64 {
            let ts = base_ms + 5_000 + (i as i64) * 1_000;
            hot_other_class.push(make_ocsf_record(
                100 + i,
                ts,
                1007,
                "Process Activity",
                2,
                "sysmon",
                "10.0.0.3",
                "10.0.0.4",
                "h2",
                50,
            ));
        }
        let hot_1007 = build_hot_segment("hot_other_1007", "default", hot_other_class);

        let plan_by_cls = optimize_plan(parse_npl("* | stats count by class_uid").unwrap());
        let cls_only_4001 = ClassUidSet::from_single(4001);
        // Window `[base_ms + 5_000, base_ms + 14_000]` covers exact 10 rows of `hot_straddle`
        // (indices 5..=14) + 0 rows of `cold_arr` (class 3002 filtered out by `class_uid_set`)
        // + 0 rows of `hot_1007` (class 1007 filtered out by `class_uid_set`)!
        let out_straddle = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &plan_by_cls,
            &[hot_straddle, hot_1007],
            &[cold_arr, legacy_ref.clone()],
            Some(&store),
            &cache,
            &rbac,
            Some(&cls_only_4001),
            (Some(base_ms + 5_000), Some(base_ms + 14_000)),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        let ColdGear1Outcome::Completed { result: st_res, .. } = out_straddle else {
            panic!("straddling hot+cold stats count by class_uid must complete");
        };
        assert_eq!(
            st_res.table.rows,
            vec![vec![TypedCell::I64(4001), TypedCell::I64(10)]],
            "P0 #5: hot header fast-path must enforce time_range_override and class_uid_set on straddling hot segments"
        );

        // --- P1 #6: Non-empty `segment_row_masks` MUST fail closed even for `class_uid == 0` ---
        let mut masked_rbac = RbacScope::unrestricted();
        let mut masks = HashMap::new();
        masks.insert(
            "some_seg".to_string(),
            (
                0u64,
                [0u8; 32],
                Arc::new(crate::types::SegmentRowMask {
                    stripes: Vec::new(),
                    visible_rows: 0,
                    visible_columns: None,
                }),
            ),
        );
        masked_rbac.segment_row_masks = Some(Arc::new(masks));
        let mut cls0_ref = legacy_ref;
        cls0_ref.class_uid = 0;
        assert!(
            !cold_ref_time_and_rbac_fully_allowed(&cls0_ref, &masked_rbac, None, None, None, None),
            "P1 #6: non-empty segment_row_masks must fail closed on class_uid==0 cold segments"
        );
    }

    #[test]
    fn rc12_fable_p1_2_parent_json_object_and_u64_precision_on_promoted_complete_parquet() {
        use crate::storage::NvmeLruCache;

        let dir = TestDir::new("rc12_fable_p1_2_parent_obj_u64");
        let scratch = dir.0.join("scratch");
        let cache_dir = dir.0.join("cache");
        std::fs::create_dir_all(&scratch).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();
        let store_concrete = Arc::new(TestObjectStore::new());
        let store: Arc<dyn ObjectStore> = store_concrete.clone();
        let cache = Arc::new(NvmeLruCache::open(&cache_dir, 64 * 1024 * 1024).unwrap());
        let rbac = RbacScope::unrestricted();
        let eng = QueryEngine::default();
        let base_ms = 1_768_210_000_000i64;

        let big_u64_a: u64 = 18_446_744_073_709_551_615; // u64::MAX (> i64::MAX & > 2^53)
        let big_u64_b: u64 = 18_446_744_073_709_551_614; // differs only in LSB (collides in f64)

        let recs = vec![
            OcsfRecord {
                id: mint_uuidv8(base_ms, 1007, 1, 1),
                event_time_ms: base_ms,
                ingest_time_ms: base_ms + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".to_string(),
                wire_bytes: 256,
                payload: serde_json::json!({
                    "class_uid": 1007,
                    "time": base_ms,
                    "device": { "hostname": "wkstn-01", "ip": "10.0.1.10" },
                    "actor": {
                        "user": { "name": "alice" },
                        "authorizations": [{ "decision": "allow" }]
                    },
                    "trace_token": big_u64_a
                }),
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(base_ms + 1_000, 1007, 1, 2),
                event_time_ms: base_ms + 1_000,
                ingest_time_ms: base_ms + 1_005,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".to_string(),
                wire_bytes: 256,
                payload: serde_json::json!({
                    "class_uid": 1007,
                    "time": base_ms + 1_000,
                    "device": { "hostname": "srv-02", "ip": "10.0.1.20" },
                    "actor": {
                        "user": { "name": "alice" },
                        "authorizations": [{ "decision": "deny" }]
                    },
                    "trace_token": big_u64_b
                }),
                matched_rule_ids: Vec::new(),
            },
        ];

        let cold_ref = export_cold_segment_to_store(
            "cold_parent_obj_u64",
            "default",
            recs,
            &scratch,
            store.as_ref(),
        );

        // Verify the exported Parquet carries `nano_promoted_complete="1"` and `trace_token` is UInt64.
        let pq_bytes = store_concrete.get_all(&cold_ref.object_key).unwrap();
        let pq_check_path = dir.0.join("check_parent_obj_u64.parquet");
        std::fs::write(&pq_check_path, &pq_bytes).unwrap();
        let reader =
            ParquetRecordBatchReaderBuilder::try_new(std::fs::File::open(&pq_check_path).unwrap())
                .unwrap();
        assert!(
            matches!(
                parquet_promoted_scalars_complete(reader.metadata()),
                PromotedCompleteness::Complete { .. }
            ),
            "exported segment must have nano_promoted_complete=1"
        );
        let trace_field = reader
            .schema()
            .field_with_name("trace_token")
            .expect("trace_token promoted column must exist");
        assert_eq!(
            trace_field.data_type(),
            &DataType::UInt64,
            "u64 > i64::MAX must export as Arrow UInt64 (Parquet UBIGINT) without f64 precision loss"
        );

        // 1. `device=*wkstn*` must NOT short-circuit `device` as provably absent!
        let plan_dev_filter = optimize_plan(parse_npl("device=*wkstn* | table device.hostname").unwrap());
        let ColdGear1Outcome::Completed { result: r_flt, .. } =
            execute_federated_cold_parquet_gear1(
                Some(&eng),
                &plan_dev_filter,
                &[],
                std::slice::from_ref(&cold_ref),
                Some(&store),
                &cache,
                &rbac,
                None,
                (None, None),
                None,
                &ColdGear1Config::default(),
                None,
            )
            .unwrap()
        else {
            panic!("device=*wkstn* must complete in Gear-1");
        };
        assert_eq!(
            r_flt.table.rows,
            vec![vec![TypedCell::Str("wkstn-01".to_string())]],
            "P1-2: parent object wildcard `device=*wkstn*` must read `_ocsf_json` and match"
        );

        // 2. `* | table device` must return serialized JSON objects, never empty strings!
        let plan_tbl_dev = optimize_plan(parse_npl("* | table device").unwrap());
        let ColdGear1Outcome::Completed { result: r_tbl, .. } =
            execute_federated_cold_parquet_gear1(
                Some(&eng),
                &plan_tbl_dev,
                &[],
                std::slice::from_ref(&cold_ref),
                Some(&store),
                &cache,
                &rbac,
                None,
                (None, None),
                None,
                &ColdGear1Config::default(),
                None,
            )
            .unwrap()
        else {
            panic!("* | table device must complete in Gear-1");
        };
        assert_eq!(r_tbl.table.rows.len(), 2);
        let dev_strs: Vec<String> = r_tbl
            .table
            .rows
            .iter()
            .map(|r| match &r[0] {
                TypedCell::Str(s) | TypedCell::JsonArray(s) => s.clone(),
                other => panic!("expected Str/JsonArray JSON for parent object `device`, got {other:?}"),
            })
            .collect();
        assert!(
            dev_strs.iter().any(|s| s.contains("wkstn-01"))
                && dev_strs.iter().any(|s| s.contains("srv-02")),
            "P1-2: `* | table device` must extract parent JSON objects from `_ocsf_json`, got {dev_strs:?}"
        );

        // 3. `* | stats count by actor.user` must group by the `actor.user` JSON object!
        let plan_stats_user = optimize_plan(parse_npl("* | stats count by actor.user").unwrap());
        let ColdGear1Outcome::Completed { result: r_stats, .. } =
            execute_federated_cold_parquet_gear1(
                Some(&eng),
                &plan_stats_user,
                &[],
                std::slice::from_ref(&cold_ref),
                Some(&store),
                &cache,
                &rbac,
                None,
                (None, None),
                None,
                &ColdGear1Config::default(),
                None,
            )
            .unwrap()
        else {
            panic!("* | stats count by actor.user must complete in Gear-1");
        };
        assert_eq!(r_stats.table.rows.len(), 1);
        match &r_stats.table.rows[0][0] {
            TypedCell::Str(s) | TypedCell::JsonArray(s) => assert!(
                s.contains("alice"),
                "P1-2: `stats count by actor.user` must extract object containing alice, got {s:?}"
            ),
            other => panic!("expected Str/JsonArray group key for actor.user, got {other:?}"),
        }
        assert_eq!(r_stats.table.rows[0][1], TypedCell::I64(2));

        // 4. Exact 64-bit unsigned equality (`big_u64_a` vs `big_u64_b` differ only in bit 0).
        let plan_u64 = optimize_plan(
            parse_npl(&format!("trace_token={big_u64_a} | table device.hostname, trace_token"))
                .unwrap(),
        );
        let ColdGear1Outcome::Completed { result: r_u64, .. } =
            execute_federated_cold_parquet_gear1(
                Some(&eng),
                &plan_u64,
                &[],
                std::slice::from_ref(&cold_ref),
                Some(&store),
                &cache,
                &rbac,
                None,
                (None, None),
                None,
                &ColdGear1Config::default(),
                None,
            )
            .unwrap()
        else {
            panic!("exact u64 filter must complete in Gear-1");
        };
        assert_eq!(
            r_u64.table.rows,
            vec![vec![
                TypedCell::Str("wkstn-01".to_string()),
                TypedCell::U64(big_u64_a),
            ]],
            "u64 > 2^53 equality must distinguish adjacent 64-bit values with zero precision loss"
        );
    }

    #[test]
    fn cold_parquet_federated_high_state_agg_bypass_and_zero_cold_open_no_double_duckdb() {
        use crate::storage::live_store::ColdSegmentRef;
        use crate::storage::object_store::ColdTierProvider;
        use crate::storage::{NvmeLruCache, SegmentWriter, WriterConfig};
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let t0 = 1_766_000_000_000i64;
        let day_ms = 86_400_000i64;
        let t1 = t0 + day_ms;

        let mut source_names = std::collections::BTreeMap::new();
        source_names.insert(1u16, "okta".to_string());
        source_names.insert(2u16, "cloudtrail".to_string());
        let mut source_counts = std::collections::BTreeMap::new();
        source_counts.insert(1u16, 2_500_000u64);
        source_counts.insert(2u16, 500_000u64);

        let cold_ref = ColdSegmentRef {
            segment_id: "cold-m04-big".to_string(),
            object_key: "cold/default/3002/cold-m04-big.parquet".to_string(),
            object_uri: "file:///nonexistent/cold-m04-big.parquet".to_string(),
            provider: ColdTierProvider::Local,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: t0,
            max_event_time_ms: t1,
            row_count: 3_000_000,
            raw_wire_bytes: 300_000_000,
            bytes: 40_000_000,
            source_type_ids: vec![1, 2],
            source_type_names: source_names.clone(),
            source_type_counts: source_counts.clone(),
            tenant_ids: vec!["default".to_string()],
            sha256: "0".repeat(64),
            trailer_sha256: None,
            tiered_at_ms: t1,
        };

        let cache_dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 64 * 1024 * 1024).unwrap());
        let empty_store: Arc<dyn crate::storage::ObjectStore> =
            Arc::new(crate::storage::InMemoryObjectStore::new());
        let eng = QueryEngine::default();
        let rbac = RbacScope::unrestricted();

        // 1. Broad multi-high-state agg over 3M cold rows bypasses directly with ZERO cold I/O!
        let m04 = optimize_plan(
            parse_npl("* | stats dc(src_endpoint.ip) as uip, values(activity_name) as acts by actor.user.name")
                .unwrap(),
        );
        let out = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &m04,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&empty_store), // empty object store -> proves bypass fires BEFORE opening any Parquet file!
            &cache,
            &rbac,
            None,
            (Some(t0), Some(t1)),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        assert!(
            matches!(
                out,
                ColdGear1Outcome::FallbackToDuckDb {
                    reason: "high_state_agg_direct_gear2"
                }
            ),
            "expected high_state_agg_direct_gear2 bypass on 3M cold rows, got {out:?}"
        );

        // 2. Cold `source_type="okta"` matches `source_type_counts` (2.5M >= 2M) -> bypasses!
        let m04_okta = optimize_plan(
            parse_npl("source_type=\"okta\" | stats dc(src_endpoint.ip) as uip, values(activity_name) as acts by actor.user.name")
                .unwrap(),
        );
        let out_okta = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &m04_okta,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&empty_store),
            &cache,
            &rbac,
            None,
            (Some(t0), Some(t1)),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        assert!(
            matches!(
                out_okta,
                ColdGear1Outcome::FallbackToDuckDb {
                    reason: "high_state_agg_direct_gear2"
                }
            ),
            "expected Okta 2.5M cold rows to bypass, got {out_okta:?}"
        );

        // 3. Cold `source_type="cloudtrail"` (500k < 2M), RBAC excluding okta, narrow 15m window,
        //    and legacy mixed-class `class_uid == 0` under class constraint must NOT bypass
        //    (so they proceed to cold Parquet open and hit missing-object Err or non-bypass)!
        let m04_ct = optimize_plan(
            parse_npl("source_type=\"cloudtrail\" | stats dc(src_endpoint.ip) as uip, values(activity_name) as acts by actor.user.name")
                .unwrap(),
        );
        let out_ct = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &m04_ct,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&empty_store),
            &cache,
            &rbac,
            None,
            (Some(t0), Some(t1)),
            None,
            &ColdGear1Config::default(),
            None,
        );
        assert!(
            !matches!(
                out_ct,
                Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "high_state_agg_direct_gear2"
                })
            ),
            "500k cloudtrail rows must NOT trigger 2M high-state bypass, got {out_ct:?}"
        );

        let mut rbac_ct_only = RbacScope::unrestricted();
        rbac_ct_only.allowed_source_type_ids = Some(vec![2u16].into_iter().collect());
        let out_rbac = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &m04,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&empty_store),
            &cache,
            &rbac_ct_only,
            None,
            (Some(t0), Some(t1)),
            None,
            &ColdGear1Config::default(),
            None,
        );
        assert!(
            !matches!(
                out_rbac,
                Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "high_state_agg_direct_gear2"
                })
            ),
            "RBAC restricted to 500k cloudtrail must NOT trigger 2M bypass, got {out_rbac:?}"
        );

        // Narrow 15m window prorates 3M -> ~31k (< 2M): must NOT bypass!
        let out_narrow = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &m04,
            &[],
            std::slice::from_ref(&cold_ref),
            Some(&empty_store),
            &cache,
            &rbac,
            None,
            (Some(t0 + 3_600_000), Some(t0 + 3_600_000 + 900_000)),
            None,
            &ColdGear1Config::default(),
            None,
        );
        assert!(
            !matches!(
                out_narrow,
                Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "high_state_agg_direct_gear2"
                })
            ),
            "15m straddling window must prorate below 2M and NOT bypass, got {out_narrow:?}"
        );

        // Legacy mixed-class `class_uid == 0` under `class_uid != 9999`: must NOT bypass!
        let mut mixed_cold = cold_ref.clone();
        mixed_cold.class_uid = 0;
        let m04_excl = optimize_plan(
            parse_npl("class_uid != 9999 | stats dc(src_endpoint.ip) as uip, values(activity_name) as acts by actor.user.name")
                .unwrap(),
        );
        let out_mixed = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &m04_excl,
            &[],
            std::slice::from_ref(&mixed_cold),
            Some(&empty_store),
            &cache,
            &rbac,
            None,
            (Some(t0), Some(t1)),
            None,
            &ColdGear1Config::default(),
            None,
        );
        assert!(
            !matches!(
                out_mixed,
                Ok(ColdGear1Outcome::FallbackToDuckDb {
                    reason: "high_state_agg_direct_gear2"
                })
            ),
            "legacy mixed-class class_uid=0 under class constraint must stay conservative and NOT bypass, got {out_mixed:?}"
        );

        // 4. Zero-cold fast path with `HotSegmentSource::Open`: when cold ref is pruned out and
        //    Gear-1 escalates on Open hot segments (forced to Gear2DuckDb here), the federated
        //    fast path uses Gear-1-only and returns `FallbackToDuckDb` cleanly without
        //    double-running DuckDB!
        let tmp = tempfile::tempdir().unwrap();
        let seg_path = tmp.path().join("hot_zero_cold.seg");
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            vec![OcsfRecord {
                id: mint_uuidv8(t0 + 1000, 4001, 1, 1),
                event_time_ms: t0 + 1000,
                ingest_time_ms: t0 + 1005,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "okta".to_string(),
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "actor": { "user": { "name": "alice" } },
                    "src_endpoint": { "ip": "10.0.0.1" },
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "hot_zero_cold".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        std::fs::write(&seg_path, seg_bytes).unwrap();
        let hot_reader = Arc::new(SegmentReader::open_local(&seg_path).unwrap());

        let mut plan_cls_4001 = optimize_plan(
            parse_npl("class_uid=4001 | stats dc(src_endpoint.ip) as uip by actor.user.name")
                .unwrap(),
        );
        plan_cls_4001.gear = crate::query::npl::ExecutionGear::Gear2DuckDb;
        let out_zero_cold = execute_federated_cold_parquet_gear1(
            Some(&eng),
            &plan_cls_4001,
            std::slice::from_ref(&hot_reader),
            std::slice::from_ref(&cold_ref), // class 3002 -> pruned to 0 surviving cold!
            None,
            &cache,
            &rbac,
            None,
            (Some(t0), Some(t1)),
            None,
            &ColdGear1Config::default(),
            None,
        )
        .unwrap();
        assert!(
            matches!(
                out_zero_cold,
                ColdGear1Outcome::FallbackToDuckDb {
                    reason: "hot_escalated_to_gear2"
                }
            ),
            "zero-cold Open fast path must return FallbackToDuckDb via Gear-1-only without double-running DuckDB, got {out_zero_cold:?}"
        );
    }

    #[test]
    fn cold_parquet_json_fallback_bare_vs_unmapped_parity_on_full_ocsf_and_unmapped_object() {
        let full_doc = serde_json::json!({
            "class_uid": 6003,
            "status": "Success",
            "unmapped": {
                "gcp_resource_type": "gce_instance",
                "jsonPayload": {
                    "backendTargetProjectNumber": "projects/12345",
                    "items": [
                        { "name": "alpha", "tier": "gold" },
                        { "name": "beta", "tier": "silver" }
                    ]
                },
                "status": "vendor_override"
            }
        });
        let unmapped_doc = full_doc.get("unmapped").unwrap();

        for (doc, kind) in [
            (&full_doc, JsonFallbackKind::FullOcsfJson),
            (unmapped_doc, JsonFallbackKind::UnmappedObject),
        ] {
            // Flat & dotted nested bare vendor fields match explicit `unmapped.*`
            for (bare, prefixed, expected) in [
                ("gcp_resource_type", "unmapped.gcp_resource_type", "gce_instance"),
                (
                    "jsonPayload.backendTargetProjectNumber",
                    "unmapped.jsonPayload.backendTargetProjectNumber",
                    "projects/12345",
                ),
            ] {
                let bare_vals = extract_json_values_for_kind(doc, kind, bare);
                let pref_vals = extract_json_values_for_kind(doc, kind, prefixed);
                assert_eq!(bare_vals, pref_vals, "{kind:?} extract_json_values parity for {bare}");
                assert_eq!(bare_vals, vec![serde_json::json!(expected)]);

                let bare_path = json_get_path_for_kind(doc, kind, bare);
                let pref_path = json_get_path_for_kind(doc, kind, prefixed);
                assert_eq!(bare_path, pref_path, "{kind:?} json_get_path parity for {bare}");
                assert_eq!(bare_path, Some(&serde_json::json!(expected)));
            }

            // Array container lookup (`ArrayElemMatch` path) matches bare vs `unmapped.*`
            let bare_arr = json_get_path_for_kind(doc, kind, "jsonPayload.items");
            let pref_arr = json_get_path_for_kind(doc, kind, "unmapped.jsonPayload.items");
            assert!(matches!(bare_arr, Some(Value::Array(items)) if items.len() == 2));
            assert_eq!(bare_arr, pref_arr);

            // Collision guard: bare `status` MUST NOT read `unmapped.status`!
            let pref_status = extract_json_values_for_kind(doc, kind, "unmapped.status");
            assert_eq!(pref_status, vec![serde_json::json!("vendor_override")]);
            let bare_status = extract_json_values_for_kind(doc, kind, "status");
            match kind {
                JsonFallbackKind::FullOcsfJson => {
                    assert_eq!(bare_status, vec![serde_json::json!("Success")]);
                }
                JsonFallbackKind::UnmappedObject => {
                    assert!(bare_status.is_empty());
                }
                JsonFallbackKind::UnmappedTail => unreachable!(),
            }
        }

        // JSON-encoded string arrays inside `_ocsf_json` / `unmapped` / `unmapped_tail`
        let gcp_full = serde_json::json!({
            "class_uid": 6003,
            "unmapped": {
                "authorization_info": "[{\"granted\":true,\"permission\":\"compute.firewalls.delete\"},{\"granted\":false,\"permission\":\"iam.roles.update\"}]"
            }
        });
        let gcp_unmapped = gcp_full.get("unmapped").unwrap();
        for (doc, kind) in [
            (&gcp_full, JsonFallbackKind::FullOcsfJson),
            (gcp_unmapped, JsonFallbackKind::UnmappedObject),
            (gcp_unmapped, JsonFallbackKind::UnmappedTail),
        ] {
            let bare_granted = extract_json_values_for_kind(doc, kind, "authorization_info.granted");
            let pref_granted =
                extract_json_values_for_kind(doc, kind, "unmapped.authorization_info.granted");
            assert_eq!(
                bare_granted,
                vec![serde_json::json!(true), serde_json::json!(false)],
                "{kind:?} bare JSON-encoded string traversal"
            );
            assert_eq!(bare_granted, pref_granted);
        }
    }

    #[test]
    fn regression_p0_3_p0_5_cold_parquet_prim_array_no_prune_and_mixed_shape() {
        let dir = TestDir::new("p0_3_p0_5_cold_json");
        let pq_path = dir.path().join("prim_arr_and_mixed.parquet");

        // Promoted Parquet columns where:
        // - `unmapped.user_groups` holds ONLY `["system:masters","system:authenticated"]` (starts with `[`)
        // - `unmapped.req.user` (nullable direct child) and `unmapped.req` (nullable JSON parent string)
        //   coexist in the same file (P0-5 mixed-shape).
        let schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
            Field::new("unmapped.user_groups", DataType::Utf8, false),
            Field::new("unmapped.req.user", DataType::Utf8, true),
            Field::new("unmapped.req", DataType::Utf8, true),
        ]));

        {
            let f = File::create(&pq_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&schema), None).unwrap();
            let b = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(vec!["id-0", "id-1", "id-2"])),
                    Arc::new(Int64Array::from(vec![
                        1_765_000_001_000i64,
                        1_765_000_002_000,
                        1_765_000_003_000,
                    ])),
                    Arc::new(Int64Array::from(vec![6003i64, 6003, 6003])),
                    Arc::new(StringArray::from(vec!["default", "default", "default"])),
                    Arc::new(Int64Array::from(vec![1i64, 1, 1])),
                    Arc::new(StringArray::from(vec![
                        r#"["system:masters","system:authenticated"]"#,
                        r#"["system:masters","ops"]"#,
                        r#"["system:authenticated"]"#,
                    ])),
                    Arc::new(StringArray::from(vec![Some("bob"), None, None])),
                    Arc::new(StringArray::from(vec![
                        None,
                        Some(r#"{"user":"bob"}"#),
                        Some(r#"{"user":"carol"}"#),
                    ])),
                ],
            )
            .unwrap();
            w.write(&b).unwrap();
            w.close().unwrap();
        }

        let cref = ColdSegmentRef {
            segment_id: "cold-p03-p05".into(),
            object_key: "cold/p03_p05.parquet".into(),
            object_uri: "file://p03_p05.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "4".repeat(64),
            class_uid: 6003,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 1_765_000_001_000,
            max_event_time_ms: 1_765_000_003_000,
            row_count: 3,
            bytes: std::fs::metadata(&pq_path).unwrap().len(),
            raw_wire_bytes: 512,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::from([(1, "k8s_audit".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["default".into()],
            tiered_at_ms: 1_765_000_010_000,
            trailer_sha256: None,
        };
        let files = [(pq_path.as_path(), cref)];
        let cfg = ColdGear1Config::default();

        // P0-3: cold Parquet min/max zone map MUST NOT prune promoted `unmapped.user_groups`
        // holding JSON-encoded primitive arrays!
        for (q, expected_rows) in [
            (r#"unmapped.user_groups = "system:masters" | table _id"#, 2usize),
            (r#"user_groups = "system:masters" | table _id"#, 2usize),
            // P0-5: mixed-shape cold Parquet file must return BOTH direct (`id-0`) and JSON-parent (`id-1`) rows!
            (r#"unmapped.req.user = "bob" | table _id"#, 2usize),
            (r#"unmapped.req.user != "bob" | table _id"#, 1usize),
        ] {
            let plan = optimize_plan(parse_npl(q).unwrap());
            match execute_cold_parquet_files_direct(
                None,
                &plan,
                &[],
                &files,
                &RbacScope::unrestricted(),
                None,
                (None, None),
                None,
                &cfg,
                None,
            )
            .unwrap()
            {
                ColdGear1Outcome::Completed {
                    result, telemetry, ..
                } => {
                    assert_eq!(
                        telemetry.row_groups_pruned, 0,
                        "P0-3/P0-5 must not prune row groups for `{q}`"
                    );
                    assert_eq!(
                        result.table.rows.len(),
                        expected_rows,
                        "cold Parquet Gear-1 row count mismatch for `{q}`: {:?}",
                        result.table.rows
                    );
                }
                other => panic!("expected ColdGear1Outcome::Completed for `{q}`, got {other:?}"),
            }
        }
    }

    #[test]
    fn rc3_ws3_cold_parquet_gear1_matches_mixed_case_acme_row_group_and_prunes_foreign() {
        let dir = TestDir::new("rc3_ws3_mixed_case_gear1");
        let pq_path = dir.path().join("rc3_ws3_mixed_case.parquet");
        let schema = Arc::new(Schema::new(vec![
            Field::new("_id", DataType::Utf8, false),
            Field::new("event_time_ms", DataType::Int64, false),
            Field::new("class_uid", DataType::Int64, false),
            Field::new("tenant_id", DataType::Utf8, false),
            Field::new("source_type_id", DataType::Int64, false),
        ]));

        // Two separate single-tenant row groups: RG 0 = "Acme", RG 1 = "Globex".
        {
            let f = File::create(&pq_path).unwrap();
            let mut w = ArrowWriter::try_new(f, Arc::clone(&schema), None).unwrap();
            let b_acme = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(vec!["id-acme"])),
                    Arc::new(Int64Array::from(vec![1_765_100_001_000i64])),
                    Arc::new(Int64Array::from(vec![6003i64])),
                    Arc::new(StringArray::from(vec!["Acme"])),
                    Arc::new(Int64Array::from(vec![1i64])),
                ],
            )
            .unwrap();
            let b_globex = RecordBatch::try_new(
                Arc::clone(&schema),
                vec![
                    Arc::new(StringArray::from(vec!["id-globex"])),
                    Arc::new(Int64Array::from(vec![1_765_100_002_000i64])),
                    Arc::new(Int64Array::from(vec![6003i64])),
                    Arc::new(StringArray::from(vec!["Globex"])),
                    Arc::new(Int64Array::from(vec![1i64])),
                ],
            )
            .unwrap();
            w.write(&b_acme).unwrap();
            w.flush().unwrap();
            w.write(&b_globex).unwrap();
            w.close().unwrap();
        }

        let cref = ColdSegmentRef {
            segment_id: "cold-rc3-ws3-gear1".into(),
            object_key: "cold/rc3_ws3_gear1.parquet".into(),
            object_uri: "file://rc3_ws3_gear1.parquet".into(),
            provider: ColdTierProvider::Local,
            sha256: "5".repeat(64),
            class_uid: 6003,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: 1_765_100_001_000,
            max_event_time_ms: 1_765_100_002_000,
            row_count: 2,
            bytes: std::fs::metadata(&pq_path).unwrap().len(),
            raw_wire_bytes: 256,
            source_type_ids: vec![1],
            source_type_names: BTreeMap::from([(1, "k8s_audit".into())]),
            source_type_counts: BTreeMap::new(),
            tenant_ids: vec!["Acme".into(), "Globex".into()],
            tiered_at_ms: 1_765_100_010_000,
            trailer_sha256: None,
        };
        let files = [(pq_path.as_path(), cref)];
        let cfg = ColdGear1Config::default();
        let plan = optimize_plan(parse_npl("class_uid=6003 | table _id").unwrap());

        // Normalized lowercase caller "acme" MUST NOT prune RG 0 ("Acme"), MUST prune RG 1 ("Globex").
        let rbac_acme = RbacScope {
            tenant_id: Some("acme".to_string()),
            ..RbacScope::unrestricted()
        };
        match execute_cold_parquet_files_direct(
            None,
            &plan,
            &[],
            &files,
            &rbac_acme,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.row_groups_pruned, 1, "only Globex RG should be pruned");
                assert_eq!(result.table.rows.len(), 1);
                assert!(
                    matches!(&result.table.rows[0][0], TypedCell::Str(s) if s == "id-acme"),
                    "expected id-acme, got {:?}",
                    result.table.rows[0][0]
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }

        // Foreign tenant "globex" MUST prune RG 0 ("Acme") and return only RG 1 ("Globex").
        let rbac_globex = RbacScope {
            tenant_id: Some("globex".to_string()),
            ..RbacScope::unrestricted()
        };
        match execute_cold_parquet_files_direct(
            None,
            &plan,
            &[],
            &files,
            &rbac_globex,
            None,
            (None, None),
            None,
            &cfg,
            None,
        )
        .unwrap()
        {
            ColdGear1Outcome::Completed {
                result, telemetry, ..
            } => {
                assert_eq!(telemetry.row_groups_pruned, 1, "only Acme RG should be pruned");
                assert_eq!(result.table.rows.len(), 1);
                assert!(
                    matches!(&result.table.rows[0][0], TypedCell::Str(s) if s == "id-globex"),
                    "expected id-globex, got {:?}",
                    result.table.rows[0][0]
                );
            }
            other => panic!("expected Completed, got {other:?}"),
        }
    }

    /// f091: same as the hot path, for the stages after a cold Parquet aggregation.
    #[test]
    fn f091_free_cells_are_counted_per_query_cold() {
        use crate::query::gear1::tests::{f091_chained_fillnull, f091_rows, f091_tail, F091_NORMAL};
        let run = |q: &str, n: usize| {
            let (cols, rows) = f091_rows(n);
            apply_trailing_stages_columnar(cols, rows, &f091_tail(q), 1_000_000).unwrap()
        };
        assert!(run(&f091_chained_fillnull(), 4_000).is_none(), "must go to Gear-2");
        for q in F091_NORMAL {
            let (table, _) = run(q, 65_536).unwrap_or_else(|| panic!("{q}"));
            assert_eq!(table.rows.len(), 65_536, "{q}");
        }
    }
}
