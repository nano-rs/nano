// SPDX-License-Identifier: AGPL-3.0-or-later

//! `ocsf-compat` (`1.8/1.9 <-> 2.0+`) & Two-Gear Native-nPL Execution Engine:
//! - `compat`: Bi-directional OCSF `1.8/1.9 <-> 2.0+` field, provenance `unmapped`, and enum adapter
//! - `filter_eval`: Shared `""`-normalized `npl-filter` (SIMD `aho-corasick` Teddy + `regex-automata` + HIR literal/trigram pruning)
//! - `npl`: Native-nPL parser & logical optimizer (column pruning, predicate pushdown, Gear-1/Gear-2 dispatch)
//! - `gear1`: Pure Rust streaming fast path + bare-`UUIDv8` resolver + unified Two-Gear `QueryEngine`
//! - `gear2_duckdb`: Zero-copy Arrow -> Embedded MIT DuckDB (`stats`, `timechart`, `eventstats`, `join`, `ASOF JOIN`, NVMe spill)

pub mod cold_parquet_gear1;
pub mod compat;
pub mod filter_eval;
pub mod gear1;
pub(crate) mod gear1_dc;
pub(crate) mod gear1_dict_vec;
pub(crate) mod gear1_ext_aggs;
pub mod gear2_duckdb;
pub mod npl;
pub mod spill_cleanup;
pub mod sql_ast;
pub mod sql_functions;

pub use compat::{
    iso3166_continent_code, iso3166_continent_name, iso3166_country_name, lookup_iso3166,
    CompatAdapter, ResolvedCandidate, ResolvedField, ValueTransform, ISO_3166_ALPHA2,
};
pub use filter_eval::{CompiledFilter, InMemoryStripeView, PruningPlan, StripeColumnView};
pub use gear1::{
    configured_query_cpu_threads, eval_segment_constant_filter, execute_gear1_scan,
    filter_may_match_live_segment, filter_may_match_schema_slices, is_header_only_stats_eligible,
    is_header_only_stats_eligible_live_segments, max_pooled_duckdb_conns,
    pruning_plan_to_packfile_queries, resolve_by_uuidv8, resolve_by_uuidv8_over_segments,
    ColumnarQueryResult, ColumnarResultTable, FusedHistogram, HistogramSpec,
    LiveColumnarExecutionOutcome, LivePlanExecutionOutcome, LiveSegmentOpenFailures, QueryEngine,
    ResolvedUuidEvent, ScanStats, SinglePassColumnStats, TypedCell, UuidResolveResult,
    DEFAULT_LIVE_SEGMENT_BATCH_SIZE, DUCKDB_DROP_AFTER_SCAN_ROWS, LIVE_SEGMENT_WAVE_THRESHOLD,
    STRIPE_FILTER_SCAN_RESISTANT_THRESHOLD,
};
pub use gear2_duckdb::{
    build_arrow_batch, disambiguate_duckdb_column_names,
    disambiguate_duckdb_column_names_with_reserved, ensure_cold_parquet_cached,
    eval_filter_in_duckdb, eval_filters_batch_in_duckdb, execute_federated_npl,
    execute_federated_plan, execute_federated_plan_with_cache_and_pool,
    execute_federated_plan_with_config, execute_federated_plan_with_config_and_pool,
    export_records_to_parquet_bytes, export_segment_to_parquet_bytes,
    global_duckdb_concurrency_gate, max_concurrent_duckdb, prune_cold_segments,
    read_cold_parquet_records, record_batches_to_rows, record_batches_to_rows_limited,
    sanitize_arrow_schema_for_duckdb, ArrowTableStream, ColdParquetRow, ColdQueryStats,
    ColumnBuffer, DuckDbConcurrencyGate, DuckDbConfig, DuckDbExecutionPermit, DuckDbExecutor,
    IdentityLease, InterruptHandle, QueryResult, DEFAULT_MAX_CONCURRENT_DUCKDB,
    DEFAULT_RESULT_LIMIT, EXECUTED_GEAR_GEAR1_RUST, EXECUTED_GEAR_GEAR2_DUCKDB,
    EXECUTED_GEAR_HEADER_ONLY, MAX_CONCURRENT_DUCKDB_ENV,
};
pub use npl::{
    analyze_pure_meta_filter, compile_cached_rex_regex, extract_rex_capture_names,
    extract_source_type_hint,
    is_gear1_fast_path_eligible, is_pre_agg_prefix_stage, is_single_key_time_sort, optimize_plan,
    parse_and_optimize, parse_filter_expr, parse_npl, risk_stage_fields, source_type_hint_matches_names, AggFunc,
    AggSpec, BinOp, BinSpec, CiCompiledFilter, CiFilterNode, EvalAggKind, EvalExpr, ExecutionGear,
    JoinKind, NplPlan, OptimizedNplPlan, PipeStage, PrevalenceStageCondition, PrevalenceStageField,
    PrevalenceStageOp, PrevalenceStageThreshold, PureMetaFilter, SortKey, UnaryOp,
    GEAR1_MAX_GROUPS, GEAR1_MAX_TIME_TOPK_HEAD, GEAR1_MAX_TOPK_HEAD, PREVALENCE_OUTPUT_COLS,
};
pub use spill_cleanup::{
    configured_spill_orphan_grace, dir_has_active_lock, is_flock_unsupported_error,
    is_managed_spill_subdir_name, is_unlocked_grace_eligible_spill_name, parse_spill_orphan_grace,
    sweep_configured_scratch_dir_once, sweep_orphan_spill_dirs, sweep_orphan_spill_dirs_with_grace,
    ActiveSpillDirLock, OwnedSpillDir, SpillSweepReport, ACTIVE_SPILL_LOCK_FILENAME,
    DEFAULT_SPILL_ORPHAN_GRACE_SECS, SPILL_ORPHAN_GRACE_SECS_ENV,
};
