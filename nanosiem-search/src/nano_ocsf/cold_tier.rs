// SPDX-License-Identifier: AGPL-3.0-or-later

//! Live Hot NVMe + Cold Multi-Cloud Parquet Tiering integration for `NanoOcsfBackend` (NAN-6020, NAN-6026).
//!
//! Supports **AWS S3, Google Cloud Storage (GCS), Azure Blob Storage, Cloudflare R2, RustFS (latest),
//! and local cold directories** — with ZERO required object store in default NVMe-only deployments
//! and strict fail-closed `ScopeSet` RBAC pruning before reading any cold Parquet object.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use nano_spool::ingest::deterministic_source_type_id;
use nano_spool::query::cold_parquet_gear1::{
    execute_federated_cold_parquet_gear1, execute_federated_cold_parquet_gear1_over_live_segments,
    plan_eligible_for_cold_parquet_gear1, ColdFetchGateTimeout, ColdGear1Config, ColdGear1Outcome,
    ColdParquetTelemetry, ColdStorageUnavailableError,
};
use nano_spool::query::gear1::{
    HistogramSpec, LivePlanExecutionOutcome, LiveSegmentOpenFailures, QueryCancelContext,
};
use nano_spool::query::gear2_duckdb::{
    configured_cold_parquet_max_rows, ensure_cold_parquet_cached_pinned_gated,
    execute_federated_plan_with_cache_and_pool_cancel,
    execute_federated_plan_with_config_and_pool_cancel, shared_cold_lru_cache,
    stream_cold_parquet_records, FederatedCancel,
};
use nano_spool::query::npl::{CiCompiledFilter, ClassUidSet};
use nano_spool::query::{
    execute_federated_npl, optimize_plan, prune_cold_segments, AggFunc, AggSpec, ColdQueryStats,
    DuckDbConfig, NplPlan, OptimizedNplPlan, PipeStage, QueryResult, ScanStats, SortKey,
};
use nano_spool::storage::{
    event_utc_day_bucket, evict_expired_cold_segments_with_store,
    evict_expired_segments_with_grace, live_gc_grace_floor, read_stripe_records, sha256,
    CatalogTier, ColdCachePinnedFull, ColdSegmentRef, ColdTierProbeResult, ColdTierProvider,
    LiveSegment, LiveStoreSnapshot, ManifestCoordinator, MemoryByteReader, NvmeLruCache,
    ObjectStore, SegmentReader, StreamingSegmentWriter, WriterConfig, MANIFEST_LOCK_FILE_NAME,
    MIN_LIVE_GC_GRACE_SECS,
};
#[cfg(test)]
use nano_spool::storage::SegmentWriter;
use nano_spool::types::RbacScope;
use nanosiem_core::auth::{is_reserved_source_type, ScopeSet};
use nanosiem_core::search::display_sql::DisplaySql;
use nanosiem_core::search::{
    DisplayType, FieldStatistics, HistogramBucket, QueryWarningOutput,
};
use nanosiem_core::{SearchRequest, SearchResponse, TimeRangeInput};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::adapter::{
    acquire_rewrite_2004_permit_with_cancel, build_scan_filter_only,
    filter_2004_live_segments_with_masks, filter_2004_segments_with_masks,
    finding_origin_visible_record, get_or_build_cached_2004_segment,
    is_detection_finding_source_name, is_unambiguous_detection_finding_source_name,
    open_reader_from_spilled_temp, prevalence_snapshot_direct_read_allowed,
    scope_set_to_rbac_with_extra_non_2004_ids, Build2004Outcome, Cached2004Result,
    Cached2004Segment, CompiledUiQuery, TempPathGuard, FILTERED_2004_MAX_ENTRY_BYTES,
};
#[cfg(test)]
use super::adapter::filter_2004_live_segments_for_scope_in_waves;
use super::agentlane::AgentLaneCancelToken;
use super::backend::{
    deep_offset_page_is_empty, deep_offset_raw_page, enforce_result_json_byte_cap,
    estimate_btree_row_json_bytes, format_columnar_table_for_ui_bounded, map_nano_execution_error,
    max_limit_for_lane, post_pipeline_scan_byte_cap, result_json_byte_cap_for_lane,
    NanoOcsfBackend, ScopedTempDir,
};
use super::duckdb_pushdown::{
    execute_duckdb_deep_page_raw_federated, execute_duckdb_pushdown_with_telemetry,
    execute_single_pass_federated_raw_with_telemetry, SearchLane,
};
use super::fields::format_ocsf_row_for_ui_owned;
use super::pipes::{
    execute_post_pipeline, extract_row_timestamp_ms, finalize_post_pipeline_row_for_ui,
    prepare_row_for_post_pipeline_owned, PostPipeContext,
};
use super::workload_monitor::{
    align_scratch_bytes, clamp_per_query_scratch_bytes, format_duckdb_size,
    interactive_scratch_slots_from_env, parse_size_bytes, SearchProgressTracker,
};
use crate::error::SearchError;

const DEFAULT_RAW_LIMIT: usize = 100;
#[cfg(test)]
const MAX_RAW_LIMIT: usize = 10_000;

#[cfg(test)]
thread_local! {
    static TEST_COLD_2004_STREAM_MAX_ROWS: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

#[inline]
fn test_cold_2004_stream_max_rows() -> Option<usize> {
    #[cfg(test)]
    {
        TEST_COLD_2004_STREAM_MAX_ROWS.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        None
    }
}

/// Feature-flag kill-switch for the pure-Rust Native Gear-1 Cold-Tier Parquet executor (`T3.3`).
/// Enabled by default (`true`); set `NANO_GEAR1_COLD_PARQUET=false` (or `0`/`no`/`off`) to
/// route all cold-overlapping searches through federated DuckDB.
pub(crate) fn cold_parquet_gear1_enabled() -> bool {
    match std::env::var("NANO_GEAR1_COLD_PARQUET") {
        Ok(raw) => !matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "false" | "0" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// True iff `err` represents a hot/cold segment open or storage-availability failure
/// (as opposed to cancellation, timeout, bad request, or unrelated internal error).
pub(crate) fn is_segment_storage_unavailable_error(err: &SearchError) -> bool {
    let SearchError::InternalError(msg) = err else {
        return false;
    };
    msg.starts_with("Hot segment storage unavailable:")
        || msg.starts_with("Cold segment storage unavailable:")
        || msg.starts_with("Segment storage unavailable:")
}

/// True iff `err` represents a hot segment open outage eligible for a single Multi-VM
/// `force_refresh_metadata_snapshot_pinned()` retry (`P1-23` / `CRE P1-8`).
fn is_hot_open_failure_error(err: &SearchError) -> bool {
    let SearchError::InternalError(msg) = err else {
        return false;
    };
    msg.starts_with("Hot segment storage unavailable:")
        || msg.starts_with("Segment storage unavailable:")
}

struct CancelBridgeEntry {
    id: u64,
    flag: Arc<AtomicBool>,
    deadline: Option<Instant>,
    token: Arc<AgentLaneCancelToken>,
}

struct CancelBridgeState {
    entries: Mutex<Vec<CancelBridgeEntry>>,
    cvar: Condvar,
    next_id: AtomicU64,
}

/// Single shared background poller bridging [`QueryCancelContext`] (post-pipe cancel flag /
/// deadline) into an [`AgentLaneCancelToken`] whenever a caller passes `cancel: None` with a
/// live `cancel_ctx` (`CRE P1-9`). Sleeps indefinitely on `Condvar` when 0 entries are active.
struct CancelCtxBridgeHub {
    state: Arc<CancelBridgeState>,
}

impl CancelCtxBridgeHub {
    fn spawn() -> Self {
        let state = Arc::new(CancelBridgeState {
            entries: Mutex::new(Vec::new()),
            cvar: Condvar::new(),
            next_id: AtomicU64::new(1),
        });
        let bg = Arc::clone(&state);
        let _ = std::thread::Builder::new()
            .name("nano-cancel-ctx-bridge".to_string())
            .spawn(move || loop {
                let mut entries = bg.entries.lock().unwrap_or_else(|e| e.into_inner());
                while entries.is_empty() {
                    entries = bg.cvar.wait(entries).unwrap_or_else(|e| e.into_inner());
                }
                let now = Instant::now();
                let mut to_cancel: Vec<Arc<AgentLaneCancelToken>> = Vec::new();
                entries.retain(|entry| {
                    if entry.flag.load(Ordering::Acquire)
                        || entry.deadline.is_some_and(|d| now >= d)
                    {
                        to_cancel.push(Arc::clone(&entry.token));
                        false
                    } else {
                        true
                    }
                });
                let still_active = !entries.is_empty();
                drop(entries);
                for tok in to_cancel {
                    tok.cancel();
                }
                if still_active {
                    let entries = bg.entries.lock().unwrap_or_else(|e| e.into_inner());
                    if !entries.is_empty() {
                        let _ = bg
                            .cvar
                            .wait_timeout(entries, Duration::from_millis(5))
                            .unwrap_or_else(|e| e.into_inner());
                    }
                }
            });
        Self { state }
    }

    fn register(&self, ctx: &QueryCancelContext) -> BridgedAgentCancelGuard {
        let token = Arc::new(AgentLaneCancelToken::new());
        if ctx.is_aborted() {
            token.cancel();
            return BridgedAgentCancelGuard {
                id: 0,
                token,
                registered: false,
            };
        }
        let id = self.state.next_id.fetch_add(1, Ordering::Relaxed);
        let mut entries = self.state.entries.lock().unwrap_or_else(|e| e.into_inner());
        let was_empty = entries.is_empty();
        entries.push(CancelBridgeEntry {
            id,
            flag: Arc::clone(ctx.cancel_flag()),
            deadline: ctx.deadline(),
            token: Arc::clone(&token),
        });
        if was_empty {
            self.state.cvar.notify_one();
        }
        drop(entries);
        BridgedAgentCancelGuard {
            id,
            token,
            registered: true,
        }
    }
}

static CANCEL_CTX_BRIDGE: LazyLock<CancelCtxBridgeHub> = LazyLock::new(CancelCtxBridgeHub::spawn);

struct BridgedAgentCancelGuard {
    id: u64,
    token: Arc<AgentLaneCancelToken>,
    registered: bool,
}

impl BridgedAgentCancelGuard {
    fn token(&self) -> &AgentLaneCancelToken {
        &self.token
    }
}

impl Drop for BridgedAgentCancelGuard {
    fn drop(&mut self) {
        if !self.registered {
            return;
        }
        let mut entries = CANCEL_CTX_BRIDGE
            .state
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = entries.iter().position(|e| e.id == self.id) {
            entries.swap_remove(pos);
        }
    }
}

/// Map errors returned by `execute_federated_cold_parquet_gear1` to [`SearchError`], preserving
/// fail-closed HTTP 503 (`SearchError::InternalError` -> `Unavailable`) on 100% cold object-store
/// outages and `SearchError::ResourceExhausted` on NVMe LRU pin-pool saturation.
fn map_cold_gear1_error(err: anyhow::Error, cancel: Option<&AgentLaneCancelToken>) -> SearchError {
    if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
        return SearchError::Cancelled;
    }
    if err.downcast_ref::<ColdStorageUnavailableError>().is_some() {
        return SearchError::InternalError(err.to_string());
    }
    if err.downcast_ref::<ColdCachePinnedFull>().is_some()
        || err.downcast_ref::<ColdFetchGateTimeout>().is_some()
    {
        return SearchError::ResourceExhausted(err.to_string());
    }
    map_nano_execution_error(err, cancel)
}

/// Surface a `PARTIAL_RESULTS_DEGRADED` warning whenever one or more (but not all) matching cold
/// Parquet files failed to fetch or read during a Native Gear-1 Cold Parquet scan.
fn push_cold_degraded_warnings(
    warnings: &mut Vec<QueryWarningOutput>,
    telemetry: &ColdParquetTelemetry,
) {
    if telemetry.cold_segments_failed == 0 {
        return;
    }
    let sample = if telemetry.failed_cold_segment_ids.is_empty() {
        String::new()
    } else {
        format!(" (e.g. {})", telemetry.failed_cold_segment_ids.join(", "))
    };
    super::backend::push_degraded_warning(
        warnings,
        format!(
            "Skipped {} unavailable or unreadable cold Parquet segment(s) during federated search{sample}; results may be incomplete",
            telemetry.cold_segments_failed
        ),
        format!(
            "{} matching cold Parquet segment(s) could not be read",
            telemetry.cold_segments_failed
        ),
    );
}

/// Live hot NVMe + cold Parquet tiering status & counters exposed to `nanosiem-api`
/// (`GET /api/settings/tiering`, `GET /api/settings/tiering/stats`,
/// `GET /api/settings/storage/overview`, and `GET /api/settings/storage/clickhouse`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoColdTierStats {
    pub enabled: bool,
    /// `"none"`, `"local"`, `"s3"`, `"gcs"`, `"azure"`, `"r2"`, `"rustfs"`, or `"oci"`.
    pub provider: String,
    /// Active cold-tier write format (`"seg"` or `"parquet"`), accounting for N-1 upgrade
    /// preservation of existing cold Parquet segments when `NANO_COLD_TIER_FORMAT` is unset.
    #[serde(default)]
    pub cold_format: String,
    pub endpoint: Option<String>,
    pub bucket: Option<String>,
    pub prefix: String,
    pub region: Option<String>,
    pub path_style: bool,
    pub hot_segments: u64,
    pub hot_bytes: u64,
    pub hot_rows: u64,
    pub cold_segments: u64,
    pub cold_bytes: u64,
    pub cold_rows: u64,
    pub cold_uncompressed_bytes: u64,
    pub hot_days: u32,
    pub cold_retention_days: u32,
    pub effective_retention_days: Option<u32>,
    pub oldest_cold_log: Option<DateTime<Utc>>,
    pub newest_cold_log: Option<DateTime<Utc>>,
    pub last_tier_run_ms: Option<i64>,
    pub tiered_segments_total: u64,
    pub cold_utc_day_partitions: u64,
}

/// Default interactive DuckDB NVMe spill ceiling (`2 GiB`), aligned 1:1 with
/// [`ScratchQuotaManager`] reservation bytes (NAN-6099); rendered via [`format_duckdb_size`].
pub(crate) const DEFAULT_INTERACTIVE_DUCKDB_SCRATCH_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default Heavy Long-Haul DuckDB NVMe spill ceiling (`12 GiB`), aligned 1:1 with
/// [`ScratchQuotaManager`] reservation bytes (NAN-6099).
pub(crate) const DEFAULT_HEAVY_DUCKDB_SCRATCH_BYTES: u64 = 12 * 1024 * 1024 * 1024;

pub(crate) fn resolve_interactive_max_temp_spec() -> (String, u64) {
    resolve_interactive_max_temp_spec_from(std::env::var("NANO_OCSF_DUCKDB_MAX_TEMP_SIZE").ok())
}

/// Pure resolver behind [`resolve_interactive_max_temp_spec`] (unit-testable without env).
pub(crate) fn resolve_interactive_max_temp_spec_from(raw: Option<String>) -> (String, u64) {
    resolve_max_temp_spec_from(raw, DEFAULT_INTERACTIVE_DUCKDB_SCRATCH_BYTES)
}

/// Resolve an operator spill-size literal to `(canonical DuckDB literal, reservation bytes)`.
///
/// The returned literal is ALWAYS re-rendered from the resolved bytes via
/// [`format_duckdb_size`], never the operator's raw text: DuckDB accepts literals our parser
/// does not (`"90%"`) and reads decimal units differently (`"10GB"` = 10^10 in DuckDB), so
/// passing raw text through would let DuckDB's spill cap and the [`ScratchQuotaManager`]
/// reservation diverge. Unparseable / zero values fall back to `default_bytes`.
pub(crate) fn resolve_max_temp_spec_from(raw: Option<String>, default_bytes: u64) -> (String, u64) {
    let bytes = raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| {
            let parsed = parse_size_bytes(s);
            if parsed.is_none() {
                tracing::debug!(
                    value = s,
                    "unparseable DuckDB max temp size; using the default spill ceiling"
                );
            }
            parsed
        })
        .map(align_scratch_bytes)
        .filter(|&b| b > 0)
        .unwrap_or(default_bytes);
    (format_duckdb_size(bytes), bytes)
}

/// Clamp a configured interactive / Priority 0 per-query spill size so `slots` concurrent
/// leases fit `budget_bytes`, returning the EXACT DuckDB `max_temp_directory_size` literal and
/// the identical reservation bytes (1:1 alignment; `"2GiB"` stays `"2GiB"`).
pub(crate) fn clamp_max_temp_spec(configured_bytes: u64, budget_bytes: u64, slots: u64) -> (String, u64) {
    let clamped = clamp_per_query_scratch_bytes(configured_bytes, budget_bytes, slots);
    (format_duckdb_size(clamped), clamped)
}

fn resolve_heavy_max_temp_bytes() -> u64 {
    resolve_max_temp_spec_from(
        std::env::var("NANO_OCSF_BG_DUCKDB_MAX_TEMP_SIZE").ok(),
        DEFAULT_HEAVY_DUCKDB_SCRATCH_BYTES,
    )
    .1
}

fn build_interactive_duckdb_config(
    spill_path: &std::path::Path,
    max_temp_directory_size: String,
) -> DuckDbConfig {
    let memory_limit = nano_spool::sizing::resolved_duckdb_memory_limit();
    let threads = nano_spool::sizing::resolved_duckdb_threads();
    DuckDbConfig {
        memory_limit,
        temp_directory: Some(spill_path.to_path_buf()),
        max_temp_directory_size,
        threads,
        preserve_insertion_order: false,
    }
}

fn build_heavy_duckdb_config(
    spill_path: &std::path::Path,
    max_temp_directory_size: String,
) -> DuckDbConfig {
    let memory_limit = nano_spool::sizing::resolved_bg_duckdb_memory_limit();
    let threads = nano_spool::sizing::resolved_bg_duckdb_threads();
    DuckDbConfig {
        memory_limit,
        temp_directory: Some(spill_path.to_path_buf()),
        max_temp_directory_size,
        threads,
        preserve_insertion_order: false,
    }
}

/// Parse `cref.sha256` (64-char hex) into a 32-byte key for the shared `2004` filtered segment
/// cache, falling back to `sha256(segment_id + object_uri + sha256)` if a test fixture uses a
/// non-hex digest string.
fn cold_segment_cache_sha256(cref: &ColdSegmentRef) -> [u8; 32] {
    let hex = cref.sha256.trim().as_bytes();
    if hex.len() == 64 {
        let mut out = [0u8; 32];
        let mut ok = true;
        for i in 0..32 {
            let hi = (hex[i * 2] as char).to_digit(16);
            let lo = (hex[i * 2 + 1] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => out[i] = ((h << 4) | l) as u8,
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            return out;
        }
    }
    let fallback = format!("{}|{}|{}", cref.segment_id, cref.object_uri, cref.sha256);
    sha256(fallback.as_bytes())
}

const MAX_COLD_QUERY_RESIDENT_2004_BYTES: usize = 32 * 1024 * 1024;
const COLD_2004_RUN_MAX_WIRE_BYTES_4G: usize = 2 * 1024 * 1024;
const COLD_2004_RUN_MAX_WIRE_BYTES_LARGE: usize = 8 * 1024 * 1024;
const COLD_2004_RUN_MAX_ROWS: usize = 8_192;
const COLD_2004_MERGE_FAN_IN_4G: usize = 4;
const COLD_2004_MERGE_FAN_IN_LARGE: usize = 8;
const COLD_2004_MAX_MERGE_RUNS: usize = 32;

#[inline]
fn cold_2004_run_max_wire_bytes_for(mem_mib: u64) -> usize {
    if mem_mib <= 5_120 {
        COLD_2004_RUN_MAX_WIRE_BYTES_4G
    } else {
        COLD_2004_RUN_MAX_WIRE_BYTES_LARGE
    }
}

#[inline]
fn cold_2004_merge_fan_in_for(mem_mib: u64) -> usize {
    if mem_mib <= 5_120 {
        COLD_2004_MERGE_FAN_IN_4G
    } else {
        COLD_2004_MERGE_FAN_IN_LARGE
    }
}

/// Zero-I/O segment-constant filter check on a [`ColdSegmentRef`]: whenever `cref.class_uid != 0`,
/// evaluates `eval_segment_constant_filter` against `(cref.class_uid, single_src)` so negated or
/// inequality predicates such as `class_uid != 2004` or `NOT (class_uid = 2004)` prune cold
/// Parquet files BEFORE touching object storage or `NvmeLruCache`.
#[inline]
pub(crate) fn cold_segment_may_match_constant_filter(
    cref: &ColdSegmentRef,
    compiled: &CiCompiledFilter,
) -> bool {
    if cref.class_uid == 0 {
        return true;
    }
    let single_src = if cref.source_type_ids.len() == 1 && cref.source_type_ids[0] != 0 {
        cref.source_type_names
            .get(&cref.source_type_ids[0])
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    nano_spool::query::eval_segment_constant_filter(&compiled.root, cref.class_uid, single_src)
        != Some(false)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cold2004MergeError {
    Io,
    NotMergeable,
}

struct Cold2004MergeHeapItem {
    key: (u16, i64, [u8; 16]),
    run_idx: usize,
}

impl PartialEq for Cold2004MergeHeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.run_idx == other.run_idx
    }
}

impl Eq for Cold2004MergeHeapItem {}

impl PartialOrd for Cold2004MergeHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Cold2004MergeHeapItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.run_idx.cmp(&self.run_idx))
    }
}

struct Cold2004RunStripeCursor {
    reader: Arc<SegmentReader>,
    next_stripe: u32,
    stripe_count: u32,
    buf: std::collections::VecDeque<nano_spool::types::OcsfRecord>,
}

impl Cold2004RunStripeCursor {
    fn new(reader: Arc<SegmentReader>) -> Self {
        let stripe_count = reader.stripe_count();
        Self {
            reader,
            next_stripe: 0,
            stripe_count,
            buf: std::collections::VecDeque::new(),
        }
    }

    fn ensure_loaded(&mut self) -> Result<bool, ()> {
        while self.buf.is_empty() && self.next_stripe < self.stripe_count {
            let recs = read_stripe_records(&self.reader, self.next_stripe).map_err(|_| ())?;
            self.next_stripe += 1;
            self.buf = std::collections::VecDeque::from(recs);
        }
        Ok(!self.buf.is_empty())
    }

    fn peek_key(&self) -> Option<(u16, i64, [u8; 16])> {
        self.buf
            .front()
            .map(|r| (r.source_type_id, r.event_time_ms, r.id))
    }

    fn pop_record(&mut self) -> Option<nano_spool::types::OcsfRecord> {
        self.buf.pop_front()
    }
}

/// Bounded-RAM streaming sink that transforms filtered cold Parquet `class_uid == 2004` rows into
/// private (`0600`) temporary `.seg` file(s) via [`StreamingSegmentWriter`].
///
/// Buffers at most `run_max_wire_bytes` (`2 MiB` on `<= 5_120 MiB` containers, `8 MiB` above) /
/// `COLD_2004_RUN_MAX_ROWS` (`8,192`) records at a time, sorting each bounded batch by
/// `(source_type_id, event_time_ms, id)` so `StreamingSegmentWriter::push` never rejects
/// out-of-order Parquet rows (e.g. from parallel DuckDB `read_parquet` row-group scans with
/// `preserve_insertion_order = false`).
///
/// Semaphore ordering invariant (P1-5): [`Self::flush_batch`] runs inside the
/// `stream_cold_parquet_records` callback while `COLD_PARQUET_STREAM_SEM` and a DuckDB connection
/// are held, so it MUST NEVER acquire [`acquire_rewrite_2004_permit_with_cancel`]. The global 2004
/// rewrite permit is acquired ONLY around [`Self::finish_single_merged`] AFTER
/// `stream_cold_parquet_records` has returned and dropped both DuckDB resources.
struct Cold2004StreamSink {
    segment_id: String,
    tenant_id: String,
    run_max_wire_bytes: usize,
    merge_fan_in: usize,
    batch: Vec<nano_spool::types::OcsfRecord>,
    batch_wire_bytes: usize,
    active_writer: Option<(StreamingSegmentWriter, TempPathGuard)>,
    active_class_ver: Option<(u32, nano_spool::types::OcsfVersion)>,
    active_last_key: Option<(u16, i64, [u8; 16])>,
    finished_runs: Vec<(TempPathGuard, u64)>,
    run_seq: usize,
    visible_rows: usize,
}

impl Cold2004StreamSink {
    fn new(segment_id: String, tenant_id: String) -> Self {
        let mem_mib = nano_spool::sizing::effective_container_memory_mib();
        Self::with_limits(
            segment_id,
            tenant_id,
            cold_2004_run_max_wire_bytes_for(mem_mib),
            cold_2004_merge_fan_in_for(mem_mib),
        )
    }

    fn with_limits(
        segment_id: String,
        tenant_id: String,
        run_max_wire_bytes: usize,
        merge_fan_in: usize,
    ) -> Self {
        Self {
            segment_id,
            tenant_id,
            run_max_wire_bytes: run_max_wire_bytes.max(1024),
            merge_fan_in: merge_fan_in.max(2),
            batch: Vec::new(),
            batch_wire_bytes: 0,
            active_writer: None,
            active_class_ver: None,
            active_last_key: None,
            finished_runs: Vec::new(),
            run_seq: 0,
            visible_rows: 0,
        }
    }

    fn push(
        &mut self,
        rec: nano_spool::types::OcsfRecord,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<bool, ()> {
        self.visible_rows += 1;
        self.batch_wire_bytes = self
            .batch_wire_bytes
            .saturating_add(rec.wire_bytes.max(128));
        self.batch.push(rec);
        if self.batch.len() >= COLD_2004_RUN_MAX_ROWS
            || self.batch_wire_bytes >= self.run_max_wire_bytes
        {
            return self.flush_batch(cancel);
        }
        Ok(true)
    }

    fn start_writer(&mut self) -> Result<(), ()> {
        let temp_path = LiveSegment::allocate_private_temp_segment_path().map_err(|_| ())?;
        let guard = TempPathGuard::new(temp_path);
        let seg_id = if self.run_seq == 0 {
            format!("{}_cold_scoped", self.segment_id)
        } else {
            format!("{}_cold_scoped_r{}", self.segment_id, self.run_seq)
        };
        self.run_seq += 1;
        let cfg = WriterConfig {
            segment_id: seg_id,
            tenant_id: self.tenant_id.clone(),
            max_stripe_uncompressed_bytes: self.run_max_wire_bytes,
            ..Default::default()
        };
        let writer =
            StreamingSegmentWriter::create(guard.path(), cfg, HashSet::new(), false)
                .map_err(|_| ())?;
        self.active_writer = Some((writer, guard));
        self.active_class_ver = None;
        self.active_last_key = None;
        Ok(())
    }

    fn finish_active_writer(&mut self) -> Result<(), ()> {
        if let Some((writer, guard)) = self.active_writer.take() {
            writer.finish().map_err(|_| ())?;
            let out_len = std::fs::metadata(guard.path())
                .map(|m| m.len())
                .map_err(|_| ())?;
            self.finished_runs.push((guard, out_len));
            self.active_class_ver = None;
            self.active_last_key = None;
        }
        Ok(())
    }

    fn flush_batch(&mut self, cancel: Option<&AgentLaneCancelToken>) -> Result<bool, ()> {
        if self.batch.is_empty() {
            return Ok(true);
        }
        if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
            return Ok(false);
        }
        self.batch
            .sort_unstable_by_key(|r| (r.source_type_id, r.event_time_ms, r.id));
        let mut drained = std::mem::take(&mut self.batch);
        self.batch_wire_bytes = 0;

        for (idx, rec) in drained.drain(..).enumerate() {
            if idx & 1023 == 0 && cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                return Ok(false);
            }
            let cv = (rec.class_uid, rec.ocsf_version);
            let key = (rec.source_type_id, rec.event_time_ms, rec.id);
            let need_new_writer = self.active_writer.is_none()
                || self.active_class_ver.is_some_and(|prev| prev != cv)
                || self.active_last_key.is_some_and(|last| key < last);
            if need_new_writer {
                self.finish_active_writer()?;
                self.start_writer()?;
            }
            let (writer, _) = self.active_writer.as_mut().expect("active writer started");
            writer.push(rec).map_err(|_| ())?;
            self.active_class_ver = Some(cv);
            self.active_last_key = Some(key);
        }
        Ok(true)
    }

    fn finish_to_runs(
        mut self,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<Option<Vec<(TempPathGuard, u64)>>, ()> {
        if !self.flush_batch(cancel)? {
            return Ok(None);
        }
        self.finish_active_writer()?;
        Ok(Some(self.finished_runs))
    }

    fn merge_run_group(
        &self,
        group: Vec<(TempPathGuard, u64)>,
        seg_id: String,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<Option<(TempPathGuard, u64)>, Cold2004MergeError> {
        let mut cursors: Vec<Cold2004RunStripeCursor> = Vec::with_capacity(group.len());
        let mut expected_cv: Option<(u32, nano_spool::types::OcsfVersion)> = None;
        for (guard, _) in group {
            let reader =
                open_reader_from_spilled_temp(guard).map_err(|()| Cold2004MergeError::Io)?;
            let meta = reader.meta();
            let cv = (meta.class_uid, meta.ocsf_version);
            if let Some(prev) = expected_cv {
                if prev != cv {
                    return Err(Cold2004MergeError::NotMergeable);
                }
            } else {
                expected_cv = Some(cv);
            }
            cursors.push(Cold2004RunStripeCursor::new(reader));
        }

        let mut heap: std::collections::BinaryHeap<Cold2004MergeHeapItem> =
            std::collections::BinaryHeap::with_capacity(cursors.len());
        for (idx, cursor) in cursors.iter_mut().enumerate() {
            if cursor.ensure_loaded().map_err(|()| Cold2004MergeError::Io)? {
                if let Some(key) = cursor.peek_key() {
                    heap.push(Cold2004MergeHeapItem { key, run_idx: idx });
                }
            }
        }

        let temp_path = LiveSegment::allocate_private_temp_segment_path()
            .map_err(|_| Cold2004MergeError::Io)?;
        let merged_guard = TempPathGuard::new(temp_path);
        let cfg = WriterConfig {
            segment_id: seg_id,
            tenant_id: self.tenant_id.clone(),
            max_stripe_uncompressed_bytes: self.run_max_wire_bytes,
            ..Default::default()
        };
        let mut writer =
            StreamingSegmentWriter::create(merged_guard.path(), cfg, HashSet::new(), false)
                .map_err(|_| Cold2004MergeError::Io)?;

        let mut written: usize = 0;
        while let Some(item) = heap.pop() {
            if written & 1023 == 0 && cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                return Ok(None);
            }
            let cursor = &mut cursors[item.run_idx];
            if let Some(rec) = cursor.pop_record() {
                writer.push(rec).map_err(|_| Cold2004MergeError::Io)?;
                written += 1;
            }
            if cursor.ensure_loaded().map_err(|()| Cold2004MergeError::Io)? {
                if let Some(next_key) = cursor.peek_key() {
                    heap.push(Cold2004MergeHeapItem {
                        key: next_key,
                        run_idx: item.run_idx,
                    });
                }
            }
        }
        writer.finish().map_err(|_| Cold2004MergeError::Io)?;
        let out_len = std::fs::metadata(merged_guard.path())
            .map(|m| m.len())
            .map_err(|_| Cold2004MergeError::Io)?;
        Ok(Some((merged_guard, out_len)))
    }

    fn finish_single_merged(
        mut self,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<Option<Option<(TempPathGuard, u64)>>, Cold2004MergeError> {
        let Some(_rewrite_permit) = acquire_rewrite_2004_permit_with_cancel(cancel) else {
            return Ok(None);
        };
        if !self.flush_batch(cancel).map_err(|()| Cold2004MergeError::Io)? {
            return Ok(None);
        }
        self.finish_active_writer()
            .map_err(|()| Cold2004MergeError::Io)?;
        if self.finished_runs.is_empty() {
            return Ok(Some(None));
        }
        if self.finished_runs.len() == 1 {
            return Ok(Some(self.finished_runs.pop()));
        }
        if self.finished_runs.len() > COLD_2004_MAX_MERGE_RUNS {
            return Err(Cold2004MergeError::NotMergeable);
        }

        // Bounded multi-round merge: at most `fan_in` runs (`4` on `<= 5_120 MiB`, `8` above)
        // are ever open simultaneously, capping resident stripe AST memory during merges.
        let fan_in = self.merge_fan_in.max(2);
        let mut runs = std::mem::take(&mut self.finished_runs);
        let mut round: usize = 0;
        while runs.len() > fan_in {
            let mut next_runs = Vec::with_capacity(runs.len().div_ceil(fan_in));
            let mut iter = runs.into_iter();
            let mut chunk_idx: usize = 0;
            loop {
                let mut group: Vec<(TempPathGuard, u64)> = Vec::with_capacity(fan_in);
                for _ in 0..fan_in {
                    if let Some(run) = iter.next() {
                        group.push(run);
                    } else {
                        break;
                    }
                }
                if group.is_empty() {
                    break;
                }
                if group.len() == 1 {
                    next_runs.push(group.pop().expect("single run"));
                    break;
                }
                let seg_id = format!("{}_cold_scoped_m{}_{}", self.segment_id, round, chunk_idx);
                chunk_idx += 1;
                let Some(merged) = self.merge_run_group(group, seg_id, cancel)? else {
                    return Ok(None);
                };
                next_runs.push(merged);
            }
            runs = next_runs;
            round += 1;
        }

        if runs.len() == 1 {
            return Ok(Some(runs.pop()));
        }
        let seg_id = format!("{}_cold_scoped", self.segment_id);
        let Some(final_merged) = self.merge_run_group(runs, seg_id, cancel)? else {
            return Ok(None);
        };
        Ok(Some(Some(final_merged)))
    }
}

#[inline]
fn cold_segment_is_pure_signal_2004(cref: &ColdSegmentRef) -> bool {
    cref.class_uid == 2004
        && !cref.source_type_ids.is_empty()
        && !cref.source_type_ids.contains(&0)
        && !cref.source_type_names.is_empty()
        && cref
            .source_type_ids
            .iter()
            .all(|id| cref.source_type_names.contains_key(id))
        && cref.source_type_names.values().all(|n| {
            let lc = n.trim().to_ascii_lowercase();
            lc.is_empty() || is_detection_finding_source_name(&lc)
        })
}

/// Outcome of scoping cold Parquet `class_uid == 2004` segments under caller [`ScopeSet`].
pub(crate) struct FilteredCold2004Outcome {
    /// Cold Parquet segments safe to scan directly under `rbac` (all non-2004 segments plus any
    /// `class_uid == 2004` cold segments proven 100% visible under `scope`).
    pub visible_cold_segments: Vec<ColdSegmentRef>,
    /// Scoped rewritten `class_uid == 2004` segments (capped at `<= 32 MiB` resident RAM; excess
    /// spilled to private `0600` RAII temp files via [`LiveSegment::from_temp_segment_bytes`]).
    pub extra_scoped_hot_live: Vec<Arc<LiveSegment>>,
    pub cold_truncated: bool,
    pub warnings: Vec<QueryWarningOutput>,
}

/// Shared fail-closed `class_uid == 2004` scope filter for cold Parquet segments used by BOTH
/// UI federated search (`fail_closed_on_outage = false`, emitting `PARTIAL_RESULTS_DEGRADED`
/// warnings) and direct-plan callers (`execute_plan_live_hot_and_cold`,
/// `execute_plan_hot_and_cold_for_scope`, `fail_closed_on_outage = true`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn filter_cold_2004_segments_for_scope(
    cold_segments: &[ColdSegmentRef],
    class_hint: Option<u32>,
    class_uid_set: Option<&ClassUidSet>,
    constant_filter: Option<&CiCompiledFilter>,
    time_range: (Option<i64>, Option<i64>),
    rbac: &RbacScope,
    scope: &ScopeSet,
    cold_store: &Arc<dyn ObjectStore>,
    cold_lru_cache: &Arc<NvmeLruCache>,
    cancel: Option<&AgentLaneCancelToken>,
    fail_closed_on_outage: bool,
) -> Result<FilteredCold2004Outcome, SearchError> {
    let (start_ms, end_ms) = time_range;
    let deny_signals = scope.signals_denied();
    let restricted = scope.is_restricted();
    let mut visible_cold_segments: Vec<ColdSegmentRef> = Vec::with_capacity(cold_segments.len());
    let mut extra_scoped_hot_live: Vec<Arc<LiveSegment>> = Vec::new();
    let mut warnings: Vec<QueryWarningOutput> = Vec::new();
    let mut cold_truncated = false;
    let mut cumulative_resident_bytes: usize = 0;

    let push_scoped_reader = |reader: Arc<SegmentReader>,
                              mem_bytes: usize,
                              seg_id: &str,
                              cumulative: &mut usize,
                              out: &mut Vec<Arc<LiveSegment>>|
     -> Result<(), SearchError> {
        let effective = mem_bytes.saturating_add(reader.estimated_heap_bytes());
        if cumulative.saturating_add(effective) <= MAX_COLD_QUERY_RESIDENT_2004_BYTES {
            *cumulative = cumulative.saturating_add(effective);
            out.push(LiveSegment::resident(reader));
            return Ok(());
        }
        let raw_len = usize::try_from(reader.file_len()).map_err(|_| {
            SearchError::InternalError(format!(
                "Scoped cold class_uid=2004 segment {seg_id} exceeds addressable size"
            ))
        })?;
        let raw = reader.read_raw_range(0, raw_len).map_err(|e| {
            SearchError::InternalError(format!(
                "Failed reading scoped cold class_uid=2004 segment {seg_id} for temp spill: {e}"
            ))
        })?;
        drop(reader);
        let handle = LiveSegment::from_temp_segment_bytes(&raw).map_err(|e| {
            SearchError::InternalError(format!(
                "Failed spilling scoped cold class_uid=2004 segment {seg_id} to temp file: {e}"
            ))
        })?;
        out.push(handle);
        Ok(())
    };

    for cref in cold_segments {
        if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        if constant_filter.is_some_and(|cf| !cold_segment_may_match_constant_filter(cref, cf)) {
            continue;
        }
        if cref.class_uid == super::adapter::DEVIATION_CLASS_UID
            && class_hint != Some(super::adapter::DEVIATION_CLASS_UID)
            && !class_uid_set
                .as_ref()
                .is_some_and(|set| set.matches(super::adapter::DEVIATION_CLASS_UID))
        {
            continue;
        }
        if cref.class_uid != 2004 {
            visible_cold_segments.push(cref.clone());
            continue;
        }
        if class_hint.is_some_and(|c| c != 2004)
            || class_uid_set
                .as_ref()
                .is_some_and(|set| !set.matches(2004))
        {
            continue;
        }
        if !deny_signals && !restricted {
            visible_cold_segments.push(cref.clone());
            continue;
        }
        if deny_signals && cold_segment_is_pure_signal_2004(cref) {
            continue;
        }
        let tenant_ok = rbac
            .tenant_id
            .as_deref()
            .is_none_or(|t| cref.tenant_ids.iter().any(|ct| ct.eq_ignore_ascii_case(t)));
        let source_ok = !cref.source_type_ids.is_empty()
            && cref.source_type_ids.iter().any(|&id| rbac.allows(id));
        if !tenant_ok
            || !source_ok
            || start_ms.is_some_and(|s| cref.max_event_time_ms < s)
            || end_ms.is_some_and(|e| cref.min_event_time_ms > e)
        {
            continue;
        }

        let cold_sha = cold_segment_cache_sha256(cref);
        let cache_seg_id = format!("cold:{}", cref.segment_id);
        let cacheable_row_cap = configured_cold_parquet_max_rows() as u64;
        let mut need_windowed_fallback = cref.row_count > cacheable_row_cap;

        if !need_windowed_fallback {
            let cache_res = get_or_build_cached_2004_segment(
                &cache_seg_id,
                cref.bytes,
                cold_sha,
                rbac,
                scope,
                deny_signals,
                cancel,
                || {
                    let Ok(pinned) = ensure_cold_parquet_cached_pinned_gated(
                        cref,
                        cold_store.as_ref(),
                        cold_lru_cache.as_ref(),
                        rbac.tenant_id.as_deref(),
                        cancel.map(AgentLaneCancelToken::cancel_flag),
                    ) else {
                        return if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                            Build2004Outcome::Cancelled
                        } else {
                            Build2004Outcome::TransientError
                        };
                    };
                    let tenant_id = cref
                        .tenant_ids
                        .first()
                        .cloned()
                        .unwrap_or_else(
                            nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id,
                        );
                    let mut sink = Cold2004StreamSink::new(cref.segment_id.clone(), tenant_id);
                    let mut seen_rows: usize = 0;
                    let mut cancelled = false;
                    let mut write_failed = false;
                    let stream_res = stream_cold_parquet_records(
                        pinned.path(),
                        (None, None),
                        rbac,
                        test_cold_2004_stream_max_rows(),
                        None,
                        |crow| {
                            if seen_rows & 1023 == 0
                                && cancel.is_some_and(AgentLaneCancelToken::is_cancelled)
                            {
                                cancelled = true;
                                return Ok(false);
                            }
                            seen_rows += 1;
                            if !rbac.allows(crow.source_type_id) {
                                return Ok(true);
                            }
                            if deny_signals {
                                let st_lc = crow.source_type.trim().to_ascii_lowercase();
                                if st_lc.is_empty() || is_detection_finding_source_name(&st_lc) {
                                    return Ok(true);
                                }
                            }
                            let payload: Value = serde_json::from_str(&crow.ocsf_json)
                                .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
                            if restricted
                                && !finding_origin_visible_record(
                                    &crow.source_type,
                                    &payload,
                                    scope,
                                )
                            {
                                return Ok(true);
                            }
                            let id_bytes = uuid::Uuid::parse_str(crow.id.trim())
                                .map(|u| *u.as_bytes())
                                .unwrap_or([0u8; 16]);
                            let rec = nano_spool::types::OcsfRecord {
                                id: id_bytes,
                                event_time_ms: crow.event_time_ms,
                                ingest_time_ms: crow.ingest_time_ms,
                                class_uid: crow.class_uid,
                                ocsf_version: crow.ocsf_version,
                                source_type_id: crow.source_type_id,
                                source_type: crow.source_type,
                                payload,
                                wire_bytes: crow.ocsf_json.len(),
                                matched_rule_ids: Vec::new(),
                            };
                            match sink.push(rec, cancel) {
                                Ok(true) => Ok(true),
                                Ok(false) => {
                                    cancelled = true;
                                    Ok(false)
                                }
                                Err(()) => {
                                    write_failed = true;
                                    Ok(false)
                                }
                            }
                        },
                    );
                    if cancelled {
                        return Build2004Outcome::Cancelled;
                    }
                    if write_failed {
                        return Build2004Outcome::TransientError;
                    }
                    let Ok(stats) = stream_res else {
                        return Build2004Outcome::TransientError;
                    };
                    if stats.truncated {
                        return Build2004Outcome::Uncacheable;
                    }
                    if sink.visible_rows == 0 {
                        return Build2004Outcome::Built(Cached2004Segment::Empty);
                    }
                    if sink.visible_rows == seen_rows {
                        return Build2004Outcome::Built(Cached2004Segment::AllVisible);
                    }
                    match sink.finish_single_merged(cancel) {
                        Ok(None) => Build2004Outcome::Cancelled,
                        Ok(Some(None)) => Build2004Outcome::Built(Cached2004Segment::Empty),
                        Ok(Some(Some((guard, out_len)))) => {
                            if out_len <= FILTERED_2004_MAX_ENTRY_BYTES as u64 {
                                let Ok(bytes) = std::fs::read(guard.path()) else {
                                    return Build2004Outcome::TransientError;
                                };
                                drop(guard);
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
                            } else {
                                match open_reader_from_spilled_temp(guard) {
                                    Ok(reader) => {
                                        Build2004Outcome::Built(Cached2004Segment::Spilled {
                                            reader,
                                            disk_bytes: out_len,
                                        })
                                    }
                                    Err(()) => Build2004Outcome::TransientError,
                                }
                            }
                        }
                        Err(Cold2004MergeError::NotMergeable) => Build2004Outcome::Uncacheable,
                        Err(Cold2004MergeError::Io) => Build2004Outcome::TransientError,
                    }
                },
            )?;
            match cache_res {
                Cached2004Result::TransientError => {
                    if fail_closed_on_outage {
                        return Err(SearchError::InternalError(format!(
                            "Cold segment storage unavailable: failed reading cold class_uid=2004 segment {} during direct-plan scope filtering",
                            cref.segment_id
                        )));
                    }
                    tracing::warn!(
                        segment_id = %cref.segment_id,
                        "Cold class_uid=2004 scope filtering failed transiently; segment skipped fail-closed"
                    );
                    warnings.push(QueryWarningOutput {
                        severity: "warning".to_string(),
                        code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                        message: format!(
                            "Failed reading cold detection-finding segment {} from object storage; results may be incomplete",
                            cref.segment_id
                        ),
                        suggestion: Some(
                            "Check object-store availability and retry".to_string(),
                        ),
                        impact: Some(
                            "One cold detection-finding segment was skipped fail-closed"
                                .to_string(),
                        ),
                    });
                }
                Cached2004Result::Hit(Cached2004Segment::Empty) => {}
                Cached2004Result::Hit(Cached2004Segment::AllVisible) => {
                    visible_cold_segments.push(cref.clone());
                }
                Cached2004Result::Hit(Cached2004Segment::Rewritten { reader, mem_bytes }) => {
                    push_scoped_reader(
                        reader,
                        mem_bytes,
                        &cref.segment_id,
                        &mut cumulative_resident_bytes,
                        &mut extra_scoped_hot_live,
                    )?;
                }
                Cached2004Result::Hit(Cached2004Segment::Spilled { reader, .. }) => {
                    // Already backed by an unlinked disk FD (`LocalFileReader`) with 0 `.seg` RAM buffer!
                    extra_scoped_hot_live.push(LiveSegment::resident(reader));
                }
                Cached2004Result::Hit(Cached2004Segment::Masked(_))
                | Cached2004Result::Uncacheable => {
                    need_windowed_fallback = true;
                }
            }
        }

        if need_windowed_fallback {
            match ensure_cold_parquet_cached_pinned_gated(
                cref,
                cold_store.as_ref(),
                cold_lru_cache.as_ref(),
                rbac.tenant_id.as_deref(),
                cancel.map(AgentLaneCancelToken::cancel_flag),
            ) {
                Ok(pinned) => {
                    let tenant_id = cref
                        .tenant_ids
                        .first()
                        .cloned()
                        .unwrap_or_else(
                            nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id,
                        );
                    let mut sink = Cold2004StreamSink::new(cref.segment_id.clone(), tenant_id);
                    let mut seen_rows: usize = 0;
                    let mut cancelled = false;
                    let mut write_failed = false;
                    let stream_res = stream_cold_parquet_records(
                        pinned.path(),
                        (start_ms, end_ms),
                        rbac,
                        test_cold_2004_stream_max_rows(),
                        None,
                        |crow| {
                            if seen_rows & 1023 == 0
                                && cancel.is_some_and(AgentLaneCancelToken::is_cancelled)
                            {
                                cancelled = true;
                                return Ok(false);
                            }
                            seen_rows += 1;
                            if !rbac.allows(crow.source_type_id) {
                                return Ok(true);
                            }
                            if deny_signals {
                                let st_lc = crow.source_type.trim().to_ascii_lowercase();
                                if st_lc.is_empty() || is_detection_finding_source_name(&st_lc) {
                                    return Ok(true);
                                }
                            }
                            let payload: Value = serde_json::from_str(&crow.ocsf_json)
                                .unwrap_or_else(|_| Value::Object(serde_json::Map::new()));
                            if restricted
                                && !finding_origin_visible_record(
                                    &crow.source_type,
                                    &payload,
                                    scope,
                                )
                            {
                                return Ok(true);
                            }
                            let id_bytes = uuid::Uuid::parse_str(crow.id.trim())
                                .map(|u| *u.as_bytes())
                                .unwrap_or([0u8; 16]);
                            let rec = nano_spool::types::OcsfRecord {
                                id: id_bytes,
                                event_time_ms: crow.event_time_ms,
                                ingest_time_ms: crow.ingest_time_ms,
                                class_uid: crow.class_uid,
                                ocsf_version: crow.ocsf_version,
                                source_type_id: crow.source_type_id,
                                source_type: crow.source_type,
                                payload,
                                wire_bytes: crow.ocsf_json.len(),
                                matched_rule_ids: Vec::new(),
                            };
                            match sink.push(rec, cancel) {
                                Ok(true) => Ok(true),
                                Ok(false) => {
                                    cancelled = true;
                                    Ok(false)
                                }
                                Err(()) => {
                                    write_failed = true;
                                    Ok(false)
                                }
                            }
                        },
                    );
                    if cancelled {
                        return Err(SearchError::Cancelled);
                    }
                    if write_failed {
                        if fail_closed_on_outage {
                            return Err(SearchError::InternalError(format!(
                                "Cold segment storage unavailable: failed spilling scoped cold class_uid=2004 segment {}",
                                cref.segment_id
                            )));
                        }
                        tracing::warn!(
                            segment_id = %cref.segment_id,
                            "windowed cold 2004 Parquet streaming spill failed; skipping segment fail-closed"
                        );
                        warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                            message: format!(
                                "Failed materializing cold detection-finding segment {}; results may be incomplete",
                                cref.segment_id
                            ),
                            suggestion: Some(
                                "Retry the query or narrow the time range".to_string(),
                            ),
                            impact: Some(
                                "One oversized cold detection-finding segment was skipped fail-closed"
                                    .to_string(),
                            ),
                        });
                        continue;
                    }
                    match &stream_res {
                        Ok(stats) => {
                            if stats.truncated {
                                cold_truncated = true;
                            }
                        }
                        Err(err) => {
                            if fail_closed_on_outage {
                                return Err(SearchError::InternalError(format!(
                                    "Cold segment storage unavailable: failed streaming cold class_uid=2004 segment {}: {err}",
                                    cref.segment_id
                                )));
                            }
                            tracing::warn!(
                                segment_id = %cref.segment_id,
                                error = %err,
                                "windowed cold 2004 Parquet fallback failed; skipping segment fail-closed"
                            );
                            warnings.push(QueryWarningOutput {
                                severity: "warning".to_string(),
                                code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                                message: format!(
                                    "Failed streaming cold detection-finding segment {}; results may be incomplete",
                                    cref.segment_id
                                ),
                                suggestion: Some(
                                    "Retry the query or narrow the time range".to_string(),
                                ),
                                impact: Some(
                                    "One oversized cold detection-finding segment was skipped fail-closed"
                                        .to_string(),
                                ),
                            });
                        }
                    }
                    if stream_res.is_ok() && sink.visible_rows > 0 {
                        let runs = match sink.finish_to_runs(cancel) {
                            Ok(Some(r)) => r,
                            Ok(None) => return Err(SearchError::Cancelled),
                            Err(()) => {
                                if fail_closed_on_outage {
                                    return Err(SearchError::InternalError(format!(
                                        "Cold segment storage unavailable: failed finalizing scoped cold class_uid=2004 segment {}",
                                        cref.segment_id
                                    )));
                                }
                                tracing::warn!(
                                    segment_id = %cref.segment_id,
                                    "windowed cold 2004 Parquet segment finalize failed; skipping segment fail-closed"
                                );
                                warnings.push(QueryWarningOutput {
                                    severity: "warning".to_string(),
                                    code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                                    message: format!(
                                        "Failed finalizing cold detection-finding segment {}; results may be incomplete",
                                        cref.segment_id
                                    ),
                                    suggestion: Some(
                                        "Retry the query or narrow the time range".to_string(),
                                    ),
                                    impact: Some(
                                        "One oversized cold detection-finding segment was skipped fail-closed"
                                            .to_string(),
                                    ),
                                });
                                continue;
                            }
                        };
                        for (mut guard, out_len) in runs {
                            let fits_resident = out_len <= FILTERED_2004_MAX_ENTRY_BYTES as u64
                                && usize::try_from(out_len).is_ok_and(|n| {
                                    cumulative_resident_bytes.saturating_add(n)
                                        <= MAX_COLD_QUERY_RESIDENT_2004_BYTES
                                });
                            if fits_resident {
                                match std::fs::read(guard.path()).and_then(|bytes| {
                                    let mem_bytes = bytes.len();
                                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(
                                        bytes,
                                    )))
                                    .map(|r| (r, mem_bytes))
                                    .map_err(std::io::Error::other)
                                }) {
                                    Ok((reader, mem_bytes)) => {
                                        drop(guard);
                                        cumulative_resident_bytes = cumulative_resident_bytes
                                            .saturating_add(mem_bytes)
                                            .saturating_add(reader.estimated_heap_bytes());
                                        extra_scoped_hot_live
                                            .push(LiveSegment::resident(Arc::new(reader)));
                                    }
                                    Err(e) => {
                                        if fail_closed_on_outage {
                                            return Err(SearchError::InternalError(format!(
                                                "Cold segment storage unavailable: failed opening windowed cold class_uid=2004 segment {}: {e}",
                                                cref.segment_id
                                            )));
                                        }
                                        tracing::warn!(
                                            segment_id = %cref.segment_id,
                                            error = %e,
                                            "Failed opening resident windowed cold 2004 segment; skipping fail-closed"
                                        );
                                        warnings.push(QueryWarningOutput {
                                            severity: "warning".to_string(),
                                            code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                                            message: format!(
                                                "Failed opening cold detection-finding segment {}; results may be incomplete",
                                                cref.segment_id
                                            ),
                                            suggestion: Some(
                                                "Retry the query or narrow the time range"
                                                    .to_string(),
                                            ),
                                            impact: Some(
                                                "One oversized cold detection-finding segment was skipped fail-closed"
                                                    .to_string(),
                                            ),
                                        });
                                    }
                                }
                            } else {
                                let path = guard.disarm();
                                match LiveSegment::from_temp_segment_path(path) {
                                    Ok(handle) => extra_scoped_hot_live.push(handle),
                                    Err(e) => {
                                        if fail_closed_on_outage {
                                            return Err(SearchError::InternalError(format!(
                                                "Failed spilling windowed cold class_uid=2004 segment {} to temp file: {e}",
                                                cref.segment_id
                                            )));
                                        }
                                        tracing::warn!(
                                            segment_id = %cref.segment_id,
                                            error = %e,
                                            "Failed attaching spilled windowed cold 2004 temp file; skipping fail-closed"
                                        );
                                        warnings.push(QueryWarningOutput {
                                            severity: "warning".to_string(),
                                            code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                                            message: format!(
                                                "Failed spilling cold detection-finding segment {}; results may be incomplete",
                                                cref.segment_id
                                            ),
                                            suggestion: Some(
                                                "Retry the query or narrow the time range"
                                                    .to_string(),
                                            ),
                                            impact: Some(
                                                "One oversized cold detection-finding segment was skipped fail-closed"
                                                    .to_string(),
                                            ),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    if fail_closed_on_outage {
                        return Err(SearchError::InternalError(format!(
                            "Cold segment storage unavailable: failed fetching cold class_uid=2004 segment {}: {err}",
                            cref.segment_id
                        )));
                    }
                    tracing::warn!(
                        segment_id = %cref.segment_id,
                        error = %err,
                        "windowed cold 2004 Parquet fetch failed; skipping segment fail-closed"
                    );
                    warnings.push(QueryWarningOutput {
                        severity: "warning".to_string(),
                        code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                        message: format!(
                            "Failed fetching cold detection-finding segment {} from object storage; results may be incomplete",
                            cref.segment_id
                        ),
                        suggestion: Some(
                            "Check object-store availability and retry".to_string(),
                        ),
                        impact: Some(
                            "One cold detection-finding segment could not be fetched".to_string(),
                        ),
                    });
                }
            }
        }
    }

    Ok(FilteredCold2004Outcome {
        visible_cold_segments,
        extra_scoped_hot_live,
        cold_truncated,
        warnings,
    })
}

impl NanoOcsfBackend {
    /// Refresh `LiveOcsfStore` (+ Multi-VM catalog if wired) + prevalence state and return the active immutable snapshot.
    fn refresh_cold_snapshot(&self) -> Arc<LiveStoreSnapshot> {
        self.current_live_snapshot()
    }

    /// Build a per-query scoped `DuckDbConfig` under the writable scratch directory (`NANO_OCSF_SCRATCH_DIR`)
    /// enforcing [`ScratchQuotaManager`] global byte quota + free-disk circuit breaker (NAN-6092 + NAN-6099).
    /// Reserves exact `max_temp_directory_size` bytes (`2 GiB` default) with zero silent bypass.
    pub(crate) fn try_cold_duckdb_config(&self) -> Result<(DuckDbConfig, ScopedTempDir), SearchError> {
        self.try_cold_duckdb_config_with_cancel(None)
    }

    /// Interactive per-query DuckDB spill spec after clamping to
    /// `interactive_max_bytes / NANO_OCSF_INTERACTIVE_SCRATCH_SLOTS` (kestrel P0).
    /// The budget excludes permanent engine leases
    /// ([`ScratchQuotaManager::non_priority0_slot_budget_bytes`]) so all slots fit at once.
    pub(crate) fn interactive_max_temp_spec(&self) -> (String, u64) {
        let (_, bytes) = resolve_interactive_max_temp_spec();
        clamp_max_temp_spec(
            bytes,
            self.scratch_quota().non_priority0_slot_budget_bytes(),
            interactive_scratch_slots_from_env(),
        )
    }

    /// Priority 0 per-query DuckDB spill spec clamped against the full scratch budget (minus
    /// permanent engine leases).
    pub(crate) fn priority0_max_temp_spec(&self) -> (String, u64) {
        let (_, bytes) = resolve_interactive_max_temp_spec();
        clamp_max_temp_spec(
            bytes,
            self.scratch_quota().priority0_slot_budget_bytes(),
            interactive_scratch_slots_from_env(),
        )
    }

    /// HeavyLongHaul DuckDB spill spec (`12 GiB` default) clamped so one heavy lease always
    /// fits the non-Priority-0 budget next to the permanent engine leases (never a guaranteed
    /// 30s stall on `<= 20 GiB` scratch volumes).
    pub(crate) fn heavy_max_temp_spec(&self) -> (String, u64) {
        let bytes = self.scratch_quota().clamp_heavy_request(resolve_heavy_max_temp_bytes());
        (format_duckdb_size(bytes), bytes)
    }

    fn try_cold_duckdb_config_with_cancel(
        &self,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<(DuckDbConfig, ScopedTempDir), SearchError> {
        let (max_temp_str, reserve_bytes) = self.interactive_max_temp_spec();
        let spill_guard =
            self.try_alloc_pooled_spill_dir_with_cancel("cold_duckdb", reserve_bytes, false, cancel)?;
        Ok((
            build_interactive_duckdb_config(spill_guard.path(), max_temp_str),
            spill_guard,
        ))
    }

    /// Test-only convenience wrapper around [`Self::try_cold_duckdb_config`] (never bypasses quota).
    #[cfg(test)]
    pub(crate) fn cold_duckdb_config(&self) -> (DuckDbConfig, ScopedTempDir) {
        self.try_cold_duckdb_config()
            .expect("try_cold_duckdb_config should succeed in test")
    }

    /// Build an isolated heavy long-haul `DuckDbConfig` enforcing [`ScratchQuotaManager`] bounds
    /// with exact `max_temp_directory_size` reservation (`12 GiB` default, NAN-6099).
    pub(crate) fn try_heavy_duckdb_config(&self) -> Result<(DuckDbConfig, ScopedTempDir), SearchError> {
        self.try_heavy_duckdb_config_with_cancel(None)
    }

    fn try_heavy_duckdb_config_with_cancel(
        &self,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<(DuckDbConfig, ScopedTempDir), SearchError> {
        let (max_temp_str, reserve_bytes) = self.heavy_max_temp_spec();
        let spill_guard =
            self.try_alloc_pooled_spill_dir_with_cancel("heavy_duckdb", reserve_bytes, false, cancel)?;
        Ok((
            build_heavy_duckdb_config(spill_guard.path(), max_temp_str),
            spill_guard,
        ))
    }

    /// Test-only convenience wrapper around [`Self::try_heavy_duckdb_config`] (never bypasses quota).
    #[cfg(test)]
    pub(crate) fn heavy_duckdb_config(&self) -> (DuckDbConfig, ScopedTempDir) {
        self.try_heavy_duckdb_config()
            .expect("try_heavy_duckdb_config should succeed in test")
    }

    /// Build an isolated Priority 0 `DuckDbConfig` reserving spill quota from the
    /// dedicated Priority 0 [`ScratchQuotaManager`] (so interactive/heavy queries can never
    /// exhaust Priority 0's scratch budget while preserving the `15%` free-disk breaker).
    pub(crate) fn try_priority0_duckdb_config(
        &self,
    ) -> Result<(DuckDbConfig, ScopedTempDir), SearchError> {
        self.try_priority0_duckdb_config_with_cancel(None)
    }

    fn try_priority0_duckdb_config_with_cancel(
        &self,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<(DuckDbConfig, ScopedTempDir), SearchError> {
        let (max_temp_str, reserve_bytes) = self.priority0_max_temp_spec();
        let spill_guard =
            self.try_alloc_pooled_spill_dir_with_cancel("cold_duckdb_p0", reserve_bytes, true, cancel)?;
        Ok((
            build_interactive_duckdb_config(spill_guard.path(), max_temp_str),
            spill_guard,
        ))
    }

    /// Build the scoped `DuckDbConfig` corresponding to `lane`, enforcing [`ScratchQuotaManager`].
    pub(crate) fn try_duckdb_config_for_lane(
        &self,
        lane: SearchLane,
    ) -> Result<(DuckDbConfig, ScopedTempDir), SearchError> {
        self.try_duckdb_config_for_lane_with_cancel(lane, None)
    }

    /// [`Self::try_duckdb_config_for_lane`] whose bounded scratch wait aborts when `cancel` fires.
    pub(crate) fn try_duckdb_config_for_lane_with_cancel(
        &self,
        lane: SearchLane,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<(DuckDbConfig, ScopedTempDir), SearchError> {
        match lane {
            SearchLane::Priority0 => self.try_priority0_duckdb_config_with_cancel(cancel),
            SearchLane::Interactive | SearchLane::Background => {
                self.try_cold_duckdb_config_with_cancel(cancel)
            }
            SearchLane::HeavyLongHaul => self.try_heavy_duckdb_config_with_cancel(cancel),
        }
    }

    /// Return live hot NVMe + cold (`.seg` and `.parquet`) tiering counters and provider metadata
    /// in `O(segments)` (ZERO remote `.seg` footer reads, ZERO ClickHouse calls — W10-P1-7).
    pub fn cold_tier_stats(&self) -> NanoColdTierStats {
        let snap = self.refresh_metadata_snapshot();
        let cfg = self.effective_cold_config();
        let mstate = &snap.cold_tier;

        let first_cold_provider = snap
            .cold_segments
            .first()
            .map(|c| c.provider)
            .or_else(|| {
                snap.segments
                    .iter()
                    .find_map(|s| s.cold_ref().map(|c| c.provider))
            });
        let provider_enum = if cfg.is_enabled() {
            cfg.provider
        } else if mstate.provider.is_enabled() {
            mstate.provider
        } else if let Some(p) = first_cold_provider {
            p
        } else {
            ColdTierProvider::None
        };

        let has_cold_segments = !snap.cold_segments.is_empty()
            || snap.stats.cold_segments > 0
            || snap.segments.iter().any(|s| s.is_cold());
        let enabled = cfg.is_enabled() || mstate.provider.is_enabled() || has_cold_segments;
        let endpoint = cfg.effective_endpoint().or_else(|| mstate.endpoint.clone());
        let bucket = cfg.bucket.clone().or_else(|| mstate.bucket.clone());
        let prefix = if cfg.is_enabled() {
            cfg.prefix.clone()
        } else {
            mstate.prefix.clone()
        };
        let region = if cfg.is_enabled() && !cfg.region.is_empty() {
            Some(cfg.region.clone())
        } else {
            None
        };
        let hot_days = if cfg.is_enabled() {
            cfg.hot_days
        } else {
            mstate.hot_days
        };
        let cold_retention_days = if mstate.retention_days > 0 {
            mstate.retention_days
        } else if cfg.is_enabled() {
            cfg.retention_days
        } else {
            0
        };

        let mut seen_cold_ids: HashSet<String> = HashSet::new();
        let mut cold_uncompressed_bytes = 0u64;
        let mut min_cold_ms: Option<i64> = None;
        let mut max_cold_ms: Option<i64> = None;
        let mut cold_day_buckets: BTreeSet<i64> = BTreeSet::new();
        let mut record_cold_span =
            |seg_id: &str, raw_wire: u64, rows: u64, min_ms: i64, max_ms: i64| {
                if !seen_cold_ids.insert(seg_id.to_string()) {
                    return;
                }
                cold_uncompressed_bytes = cold_uncompressed_bytes.saturating_add(raw_wire);
                if rows > 0 {
                    min_cold_ms = Some(min_cold_ms.map_or(min_ms, |m| m.min(min_ms)));
                    max_cold_ms = Some(max_cold_ms.map_or(max_ms, |m| m.max(max_ms)));
                    cold_day_buckets.insert(event_utc_day_bucket(min_ms));
                    cold_day_buckets.insert(event_utc_day_bucket(max_ms));
                }
            };
        for cref in &snap.cold_segments {
            record_cold_span(
                &cref.segment_id,
                cref.raw_wire_bytes,
                cref.row_count,
                cref.min_event_time_ms,
                cref.max_event_time_ms,
            );
        }
        for seg in snap.segments.iter().filter(|s| s.is_cold()) {
            let meta = seg.meta();
            record_cold_span(
                &meta.segment_id,
                meta.raw_wire_bytes,
                meta.row_count,
                meta.min_event_time_ms,
                meta.max_event_time_ms,
            );
        }
        if self.is_multi_vm() {
            for rec in self
                .multi_vm_hot_catalog()
                .iter()
                .filter(|r| r.tier == CatalogTier::Cold)
            {
                record_cold_span(
                    &rec.segment_id,
                    rec.effective_raw_wire_bytes(),
                    rec.row_count,
                    rec.min_event_time_ms,
                    rec.max_event_time_ms,
                );
            }
        }

        let env_retention_days = std::env::var("NANO_OCSF_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&d| d > 0)
            .or_else(|| {
                std::env::var("NANO_RETENTION_DAYS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .filter(|&d| d > 0)
            });

        let effective_retention_days = if cold_retention_days > 0 {
            Some(cold_retention_days)
        } else {
            env_retention_days
        };

        let has_existing_cold_parquet = snap.cold_segments.iter().any(|c| !c.is_native_seg())
            || (self.is_multi_vm()
                && self.multi_vm_hot_catalog().iter().any(|r| {
                    r.tier == CatalogTier::Cold
                        && r.format == nano_spool::storage::SegmentFormat::Parquet
                }));
        let cold_format = cfg
            .resolve_effective_format(has_existing_cold_parquet)
            .0
            .as_str()
            .to_string();

        NanoColdTierStats {
            enabled,
            provider: provider_enum.as_str().to_string(),
            cold_format,
            endpoint,
            bucket,
            prefix,
            region,
            path_style: cfg.path_style,
            hot_segments: snap.stats.hot_segments as u64,
            hot_bytes: snap.stats.hot_bytes,
            hot_rows: snap.stats.hot_rows,
            cold_segments: snap.stats.cold_segments as u64,
            cold_bytes: snap.stats.cold_bytes,
            cold_rows: snap.stats.cold_rows,
            cold_uncompressed_bytes,
            hot_days,
            cold_retention_days,
            effective_retention_days,
            oldest_cold_log: min_cold_ms.and_then(DateTime::<Utc>::from_timestamp_millis),
            newest_cold_log: max_cold_ms.and_then(DateTime::<Utc>::from_timestamp_millis),
            last_tier_run_ms: snap.stats.last_tier_run_ms,
            tiered_segments_total: snap.stats.tiered_segments_total,
            cold_utc_day_partitions: cold_day_buckets.len() as u64,
        }
    }

    /// Return the deduplicated count of distinct UTC day buckets spanned by hot NVMe / Multi-VM
    /// catalog segments and cold Parquet segments combined (never double-counting days present
    /// in both tiers).
    pub fn distinct_utc_day_partition_count(&self) -> u64 {
        let snap = self.refresh_metadata_snapshot();
        let mut day_buckets: BTreeSet<i64> = BTreeSet::new();
        for seg in &snap.segments {
            let meta = seg.meta();
            if meta.row_count > 0 {
                day_buckets.insert(event_utc_day_bucket(meta.min_event_time_ms));
                day_buckets.insert(event_utc_day_bucket(meta.max_event_time_ms));
            }
        }
        // WS3 P1-3: In Multi-VM mode `snap.segments` is intentionally empty; include UTC day
        // buckets from the active Multi-VM hot catalog mirror so `partition_count` is accurate!
        if self.is_multi_vm() {
            let hot_catalog = self.multi_vm_hot_catalog();
            for rec in hot_catalog.iter() {
                if rec.row_count > 0 {
                    day_buckets.insert(event_utc_day_bucket(rec.min_event_time_ms));
                    day_buckets.insert(event_utc_day_bucket(rec.max_event_time_ms));
                }
            }
        }
        for cref in &snap.cold_segments {
            if cref.row_count > 0 {
                day_buckets.insert(event_utc_day_bucket(cref.min_event_time_ms));
                day_buckets.insert(event_utc_day_bucket(cref.max_event_time_ms));
            }
        }
        day_buckets.len() as u64
    }

    /// Perform a read-only reachability probe against the active cold tier (`local`, `rustfs`,
    /// `r2`, `s3`, `gcs`, or `azure`) without writing any objects. Returns a clean NVMe-only
    /// status when no remote cold tier is configured.
    pub fn probe_cold_tier(&self) -> ColdTierProbeResult {
        let snap = self.refresh_metadata_snapshot();
        let cfg = self.effective_cold_config();
        if cfg.is_enabled() {
            return cfg.probe();
        }
        let first_cold_key: Option<String> = snap
            .cold_segments
            .first()
            .map(|c| c.object_key.clone())
            .or_else(|| {
                snap.segments
                    .iter()
                    .find_map(|s| s.cold_ref().map(|c| c.object_key.clone()))
            })
            .or_else(|| {
                if self.is_multi_vm() {
                    self.multi_vm_hot_catalog()
                        .iter()
                        .find(|r| r.tier == CatalogTier::Cold)
                        .map(|r| r.effective_object_key().to_string())
                } else {
                    None
                }
            });
        let tracked_cold_count = snap.stats.cold_segments.max(
            snap.cold_segments
                .len()
                .saturating_add(snap.segments.iter().filter(|s| s.is_cold()).count()),
        );
        if let Some(store) = self.effective_cold_store() {
            let started = Instant::now();
            let provider = if snap.cold_tier.provider.is_enabled() {
                snap.cold_tier.provider
            } else {
                ColdTierProvider::Local
            };
            // D30-5 / Opus MEDIUM #12: Perform an O(1) reachability check without listing the
            // entire `cold/` bucket. When cold segments exist (`.seg` or `.parquet`), HEAD the
            // first tracked object; if none exist (or the first segment was just GC'd), issue a
            // zero-result prefix LIST (`cold/.nano_probe_`) which executes 1 O(1) bucket request
            // and still fails loudly on misconfigured/missing buckets or invalid credentials
            // (unlike HEAD -> 404 NotFound!).
            let probe_res: Result<(), nano_spool::storage::StorageError> =
                if let Some(ref key) = first_cold_key {
                    match store.head(key) {
                        Ok(_) => Ok(()),
                        Err(nano_spool::storage::StorageError::NotFound { .. }) => {
                            store.list_prefix("cold/.nano_probe_").map(|_| ())
                        }
                        Err(err) => Err(err),
                    }
                } else {
                    store.list_prefix("cold/.nano_probe_").map(|_| ())
                };
            match probe_res {
                Ok(()) => {
                    return ColdTierProbeResult {
                        enabled: true,
                        reachable: true,
                        provider,
                        latency_ms: started.elapsed().as_millis() as u64,
                        message: format!(
                            "Cold tier ({}) is reachable ({} tracked cold segments).",
                            provider, tracked_cold_count
                        ),
                    };
                }
                Err(err) => {
                    return ColdTierProbeResult {
                        enabled: true,
                        reachable: false,
                        provider,
                        latency_ms: started.elapsed().as_millis() as u64,
                        message: format!("Cold tier ({provider}) probe failed: {err}"),
                    };
                }
            }
        }
        if snap.cold_tier.provider.is_enabled() {
            return ColdTierProbeResult {
                enabled: true,
                reachable: false,
                provider: snap.cold_tier.provider,
                latency_ms: 0,
                message: format!(
                    "Cold tier ({}) is recorded in manifest.json ({} cold segments), but NANO_COLD_TIER_* credentials are not configured on this API process.",
                    snap.cold_tier.provider, tracked_cold_count
                ),
            };
        }
        ColdTierProbeResult {
            enabled: false,
            reachable: true,
            provider: ColdTierProvider::None,
            latency_ms: 0,
            message: format!(
                "nanostore local NVMe storage is reachable ({} hot segments, {} rows); no cold tier is configured.",
                snap.stats.hot_segments, snap.stats.hot_rows
            ),
        }
    }
}

/// Structured outcome returned by [`NanoOcsfBackend::run_cold_tier_retention_with_report`] (`A1.8`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NanoRetentionRunReport {
    pub rows_deleted: u64,
    pub hot_rows_deleted: u64,
    pub cold_rows_deleted: u64,
    /// `true` when `<data_dir>/manifest.lock` is actively held by a live `nano-spool` writer,
    /// so local manifest mutation was skipped to prevent split-brain `manifest.json` corruption.
    pub skipped_lock_held: bool,
}

/// Exclusive non-blocking OS advisory `flock` guard on `<data_dir>/manifest.lock` (`A1.8`).
///
/// Mirrors `nano-spool`'s `ManifestExclusiveLock` so `nanosiem-api` / `nanosiem-search` NEVER
/// open an unlocked `ManifestCoordinator` racing a live `nano-spool serve` writer.
pub struct ManifestWriterLockGuard {
    file: std::fs::File,
}

impl Drop for ManifestWriterLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Try to acquire an exclusive non-blocking OS advisory `flock` on `<data_dir>/manifest.lock`.
///
/// Returns:
/// - `Ok(Some(guard))` when the exclusive lock was acquired (safe to open `ManifestCoordinator`).
/// - `Ok(None)` when another active writer (`nano-spool serve`) currently holds `manifest.lock`.
/// - `Err(...)` on unexpected filesystem/OS I/O errors.
pub fn try_acquire_manifest_writer_lock(
    data_dir: &std::path::Path,
) -> Result<Option<ManifestWriterLockGuard>, SearchError> {
    std::fs::create_dir_all(data_dir).map_err(|e| {
        SearchError::InternalError(format!(
            "create nanostore data_dir {} for manifest lock failed: {e}",
            data_dir.display()
        ))
    })?;
    let lock_path = data_dir.join(MANIFEST_LOCK_FILE_NAME);
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| {
            SearchError::InternalError(format!(
                "open manifest lock {} failed: {e}",
                lock_path.display()
            ))
        })?;
    match file.try_lock() {
        Ok(()) => Ok(Some(ManifestWriterLockGuard { file })),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(err)) => Err(SearchError::InternalError(format!(
            "acquire manifest lock {} failed: {err}",
            lock_path.display()
        ))),
    }
}

/// Resolve the reader-safe hot-segment GC grace window (`>= MIN_LIVE_GC_GRACE_SECS = 30s`)
/// for local retention sweeps so concurrent searches never hit `ENOENT` (WS3 P1).
pub(crate) fn configured_retention_gc_grace_secs() -> u64 {
    let raw = ["NANO_OCSF_GC_GRACE_SECS", "NANO_GC_GRACE_SECS"]
        .into_iter()
        .find_map(|k| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
        })
        .unwrap_or(MIN_LIVE_GC_GRACE_SECS);
    live_gc_grace_floor(raw, "cold_tier retention gc_grace_secs")
}

/// Execute atomic TTL eviction across BOTH hot NVMe segments AND cold Parquet objects older
/// than `retention_days`, refresh the snapshot, and return total evicted rows.
///
/// Never races an active `nano-spool` writer: acquires `<data_dir>/manifest.lock` via
/// non-blocking `flock` before opening [`ManifestCoordinator`], skipping local manifest mutation
/// if another writer holds the lock (`A1.8`). Enforces `gc_grace_secs >= MIN_LIVE_GC_GRACE_SECS`
/// (30s) so concurrent readers never hit `ENOENT` (WS3 P1).
impl NanoOcsfBackend {
    pub async fn run_cold_tier_retention_with_report(
        self: &Arc<Self>,
        retention_days: u32,
    ) -> Result<NanoRetentionRunReport, SearchError> {
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            if retention_days == 0 {
                return Ok(NanoRetentionRunReport::default());
            }
            let data_dir = this.store().data_dir();
            let Some(_manifest_lock) = try_acquire_manifest_writer_lock(data_dir)? else {
                tracing::warn!(
                    data_dir = %data_dir.display(),
                    retention_days,
                    lock_file = MANIFEST_LOCK_FILE_NAME,
                    "Skipping direct local manifest retention mutation because an active nano-spool writer holds manifest.lock"
                );
                return Ok(NanoRetentionRunReport {
                    rows_deleted: 0,
                    hot_rows_deleted: 0,
                    cold_rows_deleted: 0,
                    skipped_lock_held: true,
                });
            };

            let now_ms = Utc::now().timestamp_millis();
            let coord = ManifestCoordinator::open(data_dir).map_err(|e| {
                SearchError::InternalError(format!("open manifest for retention failed: {e}"))
            })?;
            let gc_grace_secs = configured_retention_gc_grace_secs();
            let hot_report = evict_expired_segments_with_grace(
                &coord,
                retention_days,
                gc_grace_secs,
                now_ms,
            )
            .map_err(|e| SearchError::InternalError(format!("nanostore hot retention failed: {e}")))?;

            let mut cold_rows_deleted = 0u64;
            let snap = this.store().snapshot();
            if !snap.cold_segments.is_empty() {
                if let Some(cold_store) = this.store().cold_store() {
                    let cold_report = evict_expired_cold_segments_with_store(
                        &coord,
                        cold_store.as_ref(),
                        retention_days,
                        now_ms,
                    )
                    .map_err(|e| {
                        SearchError::InternalError(format!(
                            "nanostore cold retention failed: {e}"
                        ))
                    })?;
                    cold_rows_deleted = cold_report.cold_rows_expired;
                }
            }

            let _ = this.store().refresh_if_changed_nonblocking_sidecars();
            let hot_rows_deleted = hot_report.rows_evicted;
            Ok(NanoRetentionRunReport {
                rows_deleted: hot_rows_deleted.saturating_add(cold_rows_deleted),
                hot_rows_deleted,
                cold_rows_deleted,
                skipped_lock_held: false,
            })
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("cold retention worker failed: {e}")))?
    }

    /// Execute atomic TTL eviction across BOTH hot NVMe segments AND cold Parquet objects older
    /// than `retention_days`, refresh the snapshot, and return total evicted rows.
    pub async fn run_cold_tier_retention(
        self: &Arc<Self>,
        retention_days: u32,
    ) -> Result<u64, SearchError> {
        self.run_cold_tier_retention_with_report(retention_days)
            .await
            .map(|r| r.rows_deleted)
    }
}

impl NanoOcsfBackend {

    /// Execute a native `nano-ocsf` nPL query across BOTH hot NVMe segments and cold Parquet
    /// objects with strict RBAC enforcement (lazily opening only RBAC-authorized hot segments).
    pub fn execute_hot_and_cold_npl(
        &self,
        npl: &str,
        rbac: &RbacScope,
    ) -> Result<(QueryResult, ScanStats, ColdQueryStats), SearchError> {
        let snap = self.refresh_cold_snapshot();
        let active_hot = self.resolve_segments_for_query(&snap, rbac, None, None, None);
        let cold_store = self.effective_cold_store();
        let cache_dir = self.cold_cache_dir();
        execute_federated_npl(
            self.engine(),
            npl,
            &active_hot,
            &snap.cold_segments,
            cold_store.as_ref(),
            &cache_dir,
            rbac,
        )
        .map_err(|e| SearchError::QueryError(e.to_string()))
    }

    /// Build a fail-closed [`RbacScope`] from a NanoSIEM [`ScopeSet`] considering hot NVMe
    /// segment headers, lightweight Multi-VM catalog entries (0 remote `.seg` reads!), AND
    /// `ColdSegmentRef.source_type_names`.
    pub(crate) fn scope_set_to_rbac_for_snapshot(
        &self,
        scope: &ScopeSet,
        snap: &LiveStoreSnapshot,
    ) -> RbacScope {
        self.scope_set_to_rbac_for_snapshot_and_tenant(scope, snap, None)
    }

    /// Per-tenant variant of [`Self::scope_set_to_rbac_for_snapshot`] that scopes
    /// `non_2004_source_type_ids` and cold/Multi-VM source-map inspection strictly to the
    /// caller's effective tenant (`tenant_override.or(self.tenant_filter())`), preventing another
    /// tenant's non-2004 `"signal"`/`"findings"` feed from relaxing this tenant's `RbacScope`.
    pub(crate) fn scope_set_to_rbac_for_snapshot_and_tenant(
        &self,
        scope: &ScopeSet,
        snap: &LiveStoreSnapshot,
        tenant_override: Option<&str>,
    ) -> RbacScope {
        let effective_tenant = tenant_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.tenant_filter());
        let signals_denied = scope.signals_denied();
        let mvm_hot = self.multi_vm_hot_catalog();
        let mut non_2004_source_type_ids: HashSet<u16> = HashSet::new();
        if signals_denied {
            for seg in &snap.segments {
                let meta = seg.meta();
                if effective_tenant.is_some_and(|t| !meta.tenant_id.eq_ignore_ascii_case(t)) {
                    continue;
                }
                if meta.class_uid != 2004 {
                    non_2004_source_type_ids.extend(meta.source_type_ids.iter().copied());
                    non_2004_source_type_ids.extend(meta.source_type_names.keys().copied());
                }
            }
            for cref in &snap.cold_segments {
                if effective_tenant
                    .is_some_and(|t| !cref.tenant_ids.iter().any(|tid| tid.eq_ignore_ascii_case(t)))
                {
                    continue;
                }
                if cref.class_uid != 2004 {
                    non_2004_source_type_ids.extend(cref.source_type_ids.iter().copied());
                    non_2004_source_type_ids.extend(cref.source_type_names.keys().copied());
                }
            }
            for rec in &mvm_hot {
                if effective_tenant
                    .is_some_and(|t| !rec.tenant_ids.iter().any(|tid| tid.eq_ignore_ascii_case(t)))
                {
                    continue;
                }
                if rec.class_uid != 2004 {
                    non_2004_source_type_ids.extend(rec.source_type_ids.iter().copied());
                    non_2004_source_type_ids.extend(rec.source_type_names.keys().copied());
                }
            }
        }
        let mut rbac = scope_set_to_rbac_with_extra_non_2004_ids(
            scope,
            &snap.segments,
            &non_2004_source_type_ids,
            effective_tenant,
        );
        // Carbon-15 P0-1: preserve the backend's tenant boundary on EVERY cold/Multi-VM/
        // AgentLane/Prevalence/Audit path that builds `RbacScope` from a `ScopeSet`.
        rbac.tenant_id = effective_tenant.map(str::to_string);
        if (!scope.is_restricted() && !signals_denied)
            || (snap.cold_segments.is_empty() && mvm_hot.is_empty())
        {
            return rbac;
        }
        let denied_names: BTreeSet<String> = scope
            .deny_set()
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if denied_names.is_empty() && !signals_denied {
            return rbac;
        }
        let denied_bases: BTreeSet<&str> = denied_names
            .iter()
            .map(|s| s.strip_suffix("_ocsf").unwrap_or(s.as_str()))
            .collect();

        let mut denied_ids: BTreeSet<u16> = rbac.denied_source_type_ids.iter().copied().collect();
        for name in &denied_names {
            let id = deterministic_source_type_id(name);
            if id != 0 {
                denied_ids.insert(id);
            }
        }
        let has_row_denies = !denied_names.is_empty();
        let per_source_restricted = scope.is_artifact_restricted();
        let mut inspect_source_maps =
            |class_uid: u32, st_ids: &[u16], st_names: &BTreeMap<u16, String>| {
                for (&st_id, seg_name) in st_names {
                    let seg_lc = seg_name.trim().to_ascii_lowercase();
                    let seg_base = seg_lc.strip_suffix("_ocsf").unwrap_or(seg_lc.as_str());
                    let denied_by_signals = signals_denied
                        && (is_unambiguous_detection_finding_source_name(&seg_lc)
                            || (class_uid == 2004
                                && (seg_lc.is_empty() || is_detection_finding_source_name(&seg_lc))
                                && !non_2004_source_type_ids.contains(&st_id)));
                    if denied_by_signals
                        || (has_row_denies
                            && (denied_names.contains(&seg_lc)
                                || denied_bases.contains(seg_base)
                                || is_reserved_source_type(&seg_lc)))
                        || (per_source_restricted && (seg_lc.is_empty() || seg_lc == "unknown"))
                    {
                        denied_ids.insert(st_id);
                    }
                }
                // Carbon-15 P1-4 + RC3 WS3 P0: fail closed on ANY unattributed source_type_id
                // strictly when genuine per-source RBAC restrictions are active (or on
                // `class_uid == 2004` segments under `signals_denied` when the ID is not shared
                // with a non-2004 source in this tenant).
                if per_source_restricted {
                    for &st_id in st_ids {
                        if !st_names.contains_key(&st_id) {
                            denied_ids.insert(st_id);
                        }
                    }
                } else if signals_denied && class_uid == 2004 {
                    for &st_id in st_ids {
                        if !st_names.contains_key(&st_id)
                            && !non_2004_source_type_ids.contains(&st_id)
                        {
                            denied_ids.insert(st_id);
                        }
                    }
                }
            };
        for cref in &snap.cold_segments {
            if effective_tenant
                .is_some_and(|t| !cref.tenant_ids.iter().any(|tid| tid.eq_ignore_ascii_case(t)))
            {
                continue;
            }
            inspect_source_maps(cref.class_uid, &cref.source_type_ids, &cref.source_type_names);
        }
        for rec in &mvm_hot {
            if effective_tenant
                .is_some_and(|t| !rec.tenant_ids.iter().any(|tid| tid.eq_ignore_ascii_case(t)))
            {
                continue;
            }
            inspect_source_maps(rec.class_uid, &rec.source_type_ids, &rec.source_type_names);
        }
        rbac.denied_source_type_ids = denied_ids.into_iter().collect();
        rbac
    }

    /// Return `true` when at least one cold Parquet segment in `snap.cold_segments` survives
    /// RBAC + optional class + time-range pruning (zero I/O!).
    pub(crate) fn has_overlapping_cold_for_window(
        &self,
        snap: &LiveStoreSnapshot,
        class_uid_hint: Option<u32>,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        rbac: &RbacScope,
    ) -> bool {
        if snap.cold_segments.is_empty() || self.effective_cold_store().is_none() {
            return false;
        }
        let (surviving, _) = prune_cold_segments(
            &snap.cold_segments,
            class_uid_hint,
            (start_ms, end_ms),
            rbac,
        );
        !surviving.is_empty()
    }

    /// Return `true` when at least one cold Parquet segment in `snap.cold_segments` survives
    /// RBAC + class + time-range + segment-constant filter pruning for `plan` (zero I/O!).
    pub(crate) fn has_overlapping_cold_segments(
        &self,
        snap: &LiveStoreSnapshot,
        plan: &OptimizedNplPlan,
        rbac: &RbacScope,
    ) -> bool {
        if snap.cold_segments.is_empty() {
            return false;
        }
        let (surviving, _) = prune_cold_segments(
            &snap.cold_segments,
            plan.class_uid_hint,
            plan.time_range_hint,
            rbac,
        );
        let const_filter = CiCompiledFilter::compile(&plan.scan_filter).ok();
        surviving.into_iter().any(|c| {
            (c.class_uid != super::adapter::DEVIATION_CLASS_UID
                || plan.class_uid_hint == Some(super::adapter::DEVIATION_CLASS_UID))
                && plan
                    .class_uid_set
                    .as_ref()
                    .is_none_or(|set| set.matches(c.class_uid))
                && const_filter
                    .as_ref()
                    .is_none_or(|cf| cold_segment_may_match_constant_filter(c, cf))
        })
    }

    /// Execute an [`OptimizedNplPlan`] across `active_hot` segments and an explicit slice of
    /// `cold_segments` (pinned via `PinnedSegmentFile` inside `execute_federated_plan_with_cache`).
    pub(crate) fn execute_plan_hot_and_cold_refs(
        &self,
        plan: &OptimizedNplPlan,
        active_hot: &[Arc<SegmentReader>],
        cold_segments: &[ColdSegmentRef],
        rbac: &RbacScope,
    ) -> Result<QueryResult, SearchError> {
        let lane =
            super::lanes::current_active_search_lane().unwrap_or_else(|| self.default_search_lane());
        self.execute_plan_hot_and_cold_refs_with_lane(
            plan,
            active_hot,
            cold_segments,
            rbac,
            lane,
        )
    }

    /// Execute an [`OptimizedNplPlan`] across `active_hot` segments and `cold_segments` on an
    /// explicit [`SearchLane`] (keeping `Priority0` detections isolated on `priority0_engine`,
    /// `priority0_duckdb_pool`, and the reserved Priority 0 scratch partition).
    pub(crate) fn execute_plan_hot_and_cold_refs_with_lane(
        &self,
        plan: &OptimizedNplPlan,
        active_hot: &[Arc<SegmentReader>],
        cold_segments: &[ColdSegmentRef],
        rbac: &RbacScope,
        lane: SearchLane,
    ) -> Result<QueryResult, SearchError> {
        self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
            plan,
            active_hot,
            cold_segments,
            rbac,
            lane,
            None,
        )
    }

    /// Like [`Self::execute_plan_hot_and_cold_refs_with_lane`] with cooperative cancellation,
    /// DuckDB `InterruptHandle` wiring, and `StreamArrowVTab` unblocking (Carbon #482 #5).
    pub(crate) fn execute_plan_hot_and_cold_refs_with_lane_and_cancel(
        &self,
        plan: &OptimizedNplPlan,
        active_hot: &[Arc<SegmentReader>],
        cold_segments: &[ColdSegmentRef],
        rbac: &RbacScope,
        lane: SearchLane,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<QueryResult, SearchError> {
        if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let engine = self.engine_for_lane(lane);
        let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
        if !cold_segments.is_empty() {
            let (surviving, _) = prune_cold_segments(
                cold_segments,
                plan.class_uid_hint,
                plan.time_range_hint,
                rbac,
            );
            let const_filter = CiCompiledFilter::compile(&plan.scan_filter).ok();
            let surviving: Vec<&ColdSegmentRef> = surviving
                .into_iter()
                .filter(|c| {
                    const_filter
                        .as_ref()
                        .is_none_or(|cf| cold_segment_may_match_constant_filter(c, cf))
                })
                .collect();
            if !surviving.is_empty() {
                if let Some(cold_store) = self.effective_cold_store() {
                    let cache_dir = self.cold_cache_dir();
                    let cache = shared_cold_lru_cache(&cache_dir).map_err(|e| {
                        SearchError::QueryError(format!("cold LRU cache open failed: {e}"))
                    })?;
                    let surviving_owned: Vec<ColdSegmentRef> =
                        surviving.into_iter().cloned().collect();
                    let has_restricted_2004 = rbac.is_source_restricted()
                        && surviving_owned.iter().any(|c| c.class_uid == 2004);
                    if cold_parquet_gear1_enabled()
                        && !has_restricted_2004
                        && plan_eligible_for_cold_parquet_gear1(plan)
                    {
                        let cold_cfg = ColdGear1Config {
                            result_limit: engine.result_limit(),
                            fail_closed_on_partial_outage: true,
                            ..Default::default()
                        };
                        let cancel_ctx = fed_cancel.as_ref().map(|(c, _)| c.query_cancel_ctx());
                        match execute_federated_cold_parquet_gear1(
                            Some(engine),
                            plan,
                            active_hot,
                            &surviving_owned,
                            Some(&cold_store),
                            &cache,
                            rbac,
                            plan.class_uid_set.as_ref(),
                            plan.time_range_hint,
                            None,
                            &cold_cfg,
                            cancel_ctx,
                        )
                        .map_err(|e| map_cold_gear1_error(e, cancel))?
                        {
                            ColdGear1Outcome::Completed {
                                result, telemetry, ..
                            } => {
                                if telemetry.cold_segments_failed > 0 {
                                    return Err(SearchError::InternalError(format!(
                                        "Cold segment storage unavailable: {} matching cold Parquet segment(s) failed during direct-plan execution",
                                        telemetry.cold_segments_failed
                                    )));
                                }
                                return Ok(result.into_query_result());
                            }
                            ColdGear1Outcome::FallbackToDuckDb { reason } => {
                                tracing::debug!(
                                    reason,
                                    "T3.3 cold Parquet Gear-1 fell back to federated DuckDB (direct plan)"
                                );
                            }
                        }
                    }
                    let (duck_cfg, _spill_guard) =
                        self.try_duckdb_config_for_lane_with_cancel(lane, cancel)?;
                    let (qres, _, _) = execute_federated_plan_with_cache_and_pool_cancel(
                        engine,
                        plan,
                        active_hot,
                        &surviving_owned,
                        Some(&cold_store),
                        &cache,
                        rbac,
                        &duck_cfg,
                        lane.cold_parquet_pool(),
                        fed_cancel.as_ref().map(|(c, _)| c),
                    )
                    .map_err(|e| map_nano_execution_error(e, cancel))?;
                    return Ok(qres);
                }
            }
        }
        let (qres, _) = engine
            .execute_plan_with_cancel(
                plan,
                active_hot,
                rbac,
                None,
                fed_cancel.as_ref().map(|(c, _)| c.query_cancel_ctx()),
            )
            .map_err(|e| map_nano_execution_error(e, cancel))?;
        Ok(qres)
    }

    /// Scope-safe counterpart to [`Self::execute_plan_hot_and_cold`] that enforces BOTH
    /// `detections:view` (`signals_denied`) AND fail-closed `class_uid = 2004` origin provenance
    /// (`finding_origin_visible_record`) across hot `.seg` readers and cold `.parquet` objects.
    pub(crate) fn execute_plan_hot_and_cold_for_scope(
        &self,
        plan: &OptimizedNplPlan,
        active_hot: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
    ) -> Result<QueryResult, SearchError> {
        self.execute_plan_hot_and_cold_for_scope_with_cancel(
            plan, active_hot, snap, rbac, scope, None,
        )
    }

    /// Cancellable scope-safe counterpart to [`Self::execute_plan_hot_and_cold_with_cancel`] that
    /// enforces BOTH `detections:view` (`signals_denied`) AND fail-closed `class_uid = 2004`
    /// origin provenance across hot `.seg` readers and cold `.parquet` objects, failing closed on
    /// transient 2004 segment read/rewrite errors.
    pub(crate) fn execute_plan_hot_and_cold_for_scope_with_cancel(
        &self,
        plan: &OptimizedNplPlan,
        active_hot: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<QueryResult, SearchError> {
        let lane =
            super::lanes::current_active_search_lane().unwrap_or_else(|| self.default_search_lane());
        let mut scoped_rbac = rbac.clone();
        let mut scoped_hot = filter_2004_segments_with_masks(
            active_hot,
            &mut scoped_rbac,
            scope,
            true,
            cancel,
            true,
        )?;
        let rbac = &scoped_rbac;
        if snap.cold_segments.is_empty() {
            return self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
                plan,
                &scoped_hot,
                &[],
                rbac,
                lane,
                cancel,
            );
        }
        let Some(cold_store) = self.effective_cold_store() else {
            return self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
                plan,
                &scoped_hot,
                &[],
                rbac,
                lane,
                cancel,
            );
        };
        let cache_dir = self.cold_cache_dir();
        let cache = shared_cold_lru_cache(&cache_dir)
            .map_err(|e| SearchError::QueryError(format!("cold LRU cache open failed: {e}")))?;
        let (surviving, _) = prune_cold_segments(
            &snap.cold_segments,
            plan.class_uid_hint,
            plan.time_range_hint,
            rbac,
        );
        let const_filter = CiCompiledFilter::compile(&plan.scan_filter).ok();
        let surviving_owned: Vec<ColdSegmentRef> = surviving
            .into_iter()
            .filter(|c| {
                const_filter
                    .as_ref()
                    .is_none_or(|cf| cold_segment_may_match_constant_filter(c, cf))
            })
            .cloned()
            .collect();
        let filtered_cold = filter_cold_2004_segments_for_scope(
            &surviving_owned,
            plan.class_uid_hint,
            plan.class_uid_set.as_ref(),
            const_filter.as_ref(),
            plan.time_range_hint,
            rbac,
            scope,
            &cold_store,
            &cache,
            cancel,
            true,
        )?;
        let cold_2004_truncated = filtered_cold.cold_truncated;
        for live in filtered_cold.extra_scoped_hot_live {
            let reader = live.open_uncached().map_err(|e| {
                SearchError::InternalError(format!(
                    "Failed opening scoped cold class_uid=2004 segment {}: {e}",
                    live.meta().segment_id
                ))
            })?;
            scoped_hot.push(reader);
        }
        let mut res = self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
            plan,
            &scoped_hot,
            &filtered_cold.visible_cold_segments,
            rbac,
            lane,
            cancel,
        )?;
        res.truncated |= cold_2004_truncated;
        Ok(res)
    }

    /// Bounded-RAM counterpart to [`Self::execute_plan_hot_and_cold`] operating directly over lazy
    /// [`LiveSegment`] handles so wide-window (24h/7d/30d) straggler, baseline, and telemetry
    /// queries never open 1,000+ `.seg` footers into RAM simultaneously.
    ///
    /// Enforces `detections:view` + `class_uid = 2004` origin provenance (`finding_origin_visible`)
    /// across BOTH hot `.seg`s and cold `.parquet` files, and fails closed on ANY hot or cold
    /// segment open/read outage so callers (e.g. SLO, baselines, recon, identity) never report
    /// silently truncated or false-healthy results.
    pub(crate) fn execute_plan_live_hot_and_cold(
        &self,
        plan: &OptimizedNplPlan,
        hot_live: &[Arc<LiveSegment>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
    ) -> Result<QueryResult, SearchError> {
        self.execute_plan_live_hot_and_cold_with_cancel(
            plan, hot_live, snap, rbac, scope, None, None,
        )
    }

    /// Cancellable bounded-RAM direct-plan executor operating over lazy [`LiveSegment`] handles
    /// across both hot `.seg` waves and overlapping cold Parquet segments.
    ///
    /// Threads cooperative cancellation (`cancel` / `cancel_ctx`) through `class_uid = 2004`
    /// scope filtering, cold Parquet Gear-1 / DuckDB fallback, and hot Gear-1 / Gear-2 live
    /// segment waves, checking cancellation between hot and cold phases and failing closed on any
    /// hot or cold segment open/read outage.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_plan_live_hot_and_cold_with_cancel(
        &self,
        plan: &OptimizedNplPlan,
        hot_live: &[Arc<LiveSegment>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        cancel: Option<&AgentLaneCancelToken>,
        cancel_ctx: Option<&QueryCancelContext>,
    ) -> Result<QueryResult, SearchError> {
        let cancel = cancel.or_else(|| self.default_cancel_token());
        let bridged_fed = if cancel_ctx.is_none() {
            super::duckdb_pushdown::make_federated_cancel(cancel)
        } else {
            None
        };
        let effective_cancel_ctx: Option<&QueryCancelContext> = cancel_ctx
            .or_else(|| bridged_fed.as_ref().map(|(c, _)| c.query_cancel_ctx()));
        // CRE P1-9: Bridge `effective_cancel_ctx` into an `AgentLaneCancelToken` whenever
        // `cancel` is `None` (e.g. post-pipe `| resolve_identity` fallback scans) so 2004 hot/cold
        // scope filtering and DuckDB scratch quota waits cancel immediately on abort/timeout.
        let bridged_cancel_guard = if cancel.is_none() {
            effective_cancel_ctx.map(|ctx| CANCEL_CTX_BRIDGE.register(ctx))
        } else {
            None
        };
        let effective_cancel: Option<&AgentLaneCancelToken> =
            cancel.or_else(|| bridged_cancel_guard.as_ref().map(BridgedAgentCancelGuard::token));
        let map_bridged_err = |err: SearchError| -> SearchError {
            if matches!(err, SearchError::Cancelled)
                && effective_cancel_ctx.is_some_and(QueryCancelContext::is_timed_out)
            {
                return SearchError::QueryTimeout("query timed out (deadline exceeded)".to_string());
            }
            err
        };
        let check_cancelled = || -> Result<(), SearchError> {
            if let Some(ctx) = effective_cancel_ctx {
                ctx.check()
                    .map_err(|e| map_nano_execution_error(e, effective_cancel))?;
            }
            if effective_cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            Ok(())
        };
        let map_exec_err = |e: anyhow::Error| -> SearchError {
            if effective_cancel_ctx.is_some_and(QueryCancelContext::is_timed_out) {
                return SearchError::QueryTimeout(e.to_string());
            }
            if effective_cancel_ctx.is_some_and(QueryCancelContext::is_cancelled) {
                return SearchError::Cancelled;
            }
            map_nano_execution_error(e, effective_cancel)
        };
        let map_cold_err = |e: anyhow::Error| -> SearchError {
            if effective_cancel_ctx.is_some_and(QueryCancelContext::is_timed_out) {
                return SearchError::QueryTimeout(e.to_string());
            }
            if effective_cancel_ctx.is_some_and(QueryCancelContext::is_cancelled) {
                return SearchError::Cancelled;
            }
            map_cold_gear1_error(e, effective_cancel)
        };

        check_cancelled()?;
        let lane =
            super::lanes::current_active_search_lane().unwrap_or_else(|| self.default_search_lane());
        let engine = self.engine_for_lane(lane);
        let mut scoped_rbac = rbac.clone();
        let (mut scoped_hot_live, scope_2004_failures) = filter_2004_live_segments_with_masks(
            hot_live.to_vec(),
            &mut scoped_rbac,
            scope,
            true,
            effective_cancel,
        )
        .map_err(&map_bridged_err)?;
        check_cancelled()?;
        let rbac = &scoped_rbac;
        if scope_2004_failures.failed > 0 {
            let sample = if scope_2004_failures.failed_segment_ids.is_empty() {
                String::new()
            } else {
                format!(" (e.g. {})", scope_2004_failures.failed_segment_ids.join(", "))
            };
            return Err(SearchError::InternalError(format!(
                "Hot segment storage unavailable: {} class_uid=2004 segment(s) failed to open during direct-plan scope filtering{sample}",
                scope_2004_failures.failed
            )));
        }

        let mut cold_2004_truncated = false;
        if !snap.cold_segments.is_empty() {
            check_cancelled()?;
            let (surviving, _) = prune_cold_segments(
                &snap.cold_segments,
                plan.class_uid_hint,
                plan.time_range_hint,
                rbac,
            );
            let const_filter = CiCompiledFilter::compile(&plan.scan_filter).ok();
            let surviving: Vec<&ColdSegmentRef> = surviving
                .into_iter()
                .filter(|c| {
                    const_filter
                        .as_ref()
                        .is_none_or(|cf| cold_segment_may_match_constant_filter(c, cf))
                })
                .collect();
            if !surviving.is_empty() {
                if let Some(cold_store) = self.effective_cold_store() {
                    let cache_dir = self.cold_cache_dir();
                    let cache = shared_cold_lru_cache(&cache_dir).map_err(|e| {
                        SearchError::QueryError(format!("cold LRU cache open failed: {e}"))
                    })?;
                    let surviving_owned: Vec<ColdSegmentRef> =
                        surviving.into_iter().cloned().collect();
                    let filtered_cold = filter_cold_2004_segments_for_scope(
                        &surviving_owned,
                        plan.class_uid_hint,
                        plan.class_uid_set.as_ref(),
                        const_filter.as_ref(),
                        plan.time_range_hint,
                        rbac,
                        scope,
                        &cold_store,
                        &cache,
                        effective_cancel,
                        true,
                    )
                    .map_err(&map_bridged_err)?;
                    check_cancelled()?;
                    cold_2004_truncated |= filtered_cold.cold_truncated;
                    scoped_hot_live.extend(filtered_cold.extra_scoped_hot_live);
                    let visible_cold = filtered_cold.visible_cold_segments;

                    if !visible_cold.is_empty() {
                        if cold_parquet_gear1_enabled() && plan_eligible_for_cold_parquet_gear1(plan)
                        {
                            let cold_cfg = ColdGear1Config {
                                result_limit: engine.result_limit(),
                                fail_closed_on_partial_outage: true,
                                ..Default::default()
                            };
                            match execute_federated_cold_parquet_gear1_over_live_segments(
                                Some(engine),
                                plan,
                                &scoped_hot_live,
                                &visible_cold,
                                Some(&cold_store),
                                &cache,
                                rbac,
                                plan.class_uid_set.as_ref(),
                                plan.time_range_hint,
                                None,
                                &cold_cfg,
                                effective_cancel_ctx,
                            )
                            .map_err(&map_cold_err)?
                            {
                                ColdGear1Outcome::Completed {
                                    result, telemetry, ..
                                } => {
                                    if telemetry.cold_segments_failed > 0 {
                                        return Err(SearchError::InternalError(format!(
                                            "Cold segment storage unavailable: {} matching cold Parquet segment(s) failed during direct-plan execution",
                                            telemetry.cold_segments_failed
                                        )));
                                    }
                                    if telemetry.hot_open_failures.failed > 0 {
                                        let sample = if telemetry
                                            .hot_open_failures
                                            .failed_segment_ids
                                            .is_empty()
                                        {
                                            String::new()
                                        } else {
                                            format!(
                                                " (e.g. {})",
                                                telemetry
                                                    .hot_open_failures
                                                    .failed_segment_ids
                                                    .join(", ")
                                            )
                                        };
                                        return Err(SearchError::InternalError(format!(
                                            "Hot segment storage unavailable: {} matching hot segment(s) failed to open during direct-plan execution{sample}",
                                            telemetry.hot_open_failures.failed
                                        )));
                                    }
                                    let mut qres = result.into_query_result();
                                    qres.truncated |=
                                        cold_2004_truncated || telemetry.cold_stats.truncated;
                                    return Ok(qres);
                                }
                                ColdGear1Outcome::FallbackToDuckDb { reason } => {
                                    tracing::debug!(
                                        reason,
                                        "T3.3 cold Parquet Gear-1 (live) fell back to federated DuckDB (direct plan)"
                                    );
                                }
                            }
                        }
                        check_cancelled()?;
                        let scan_resistant = scoped_hot_live.len()
                            > nano_spool::query::LIVE_SEGMENT_WAVE_THRESHOLD
                            || nano_spool::storage::live_store::live_segments_scan_resistant(
                                &scoped_hot_live,
                            );
                        let opened = nano_spool::storage::live_store::open_live_segment_batch_with_cancel(
                            &scoped_hot_live,
                            scan_resistant,
                            effective_cancel_ctx,
                            effective_cancel.map(AgentLaneCancelToken::cancel_flag),
                        );
                        check_cancelled()?;
                        if opened.failed > 0 {
                            let sample = if opened.failed_segment_ids.is_empty() {
                                String::new()
                            } else {
                                format!(" (e.g. {})", opened.failed_segment_ids.join(", "))
                            };
                            return Err(SearchError::InternalError(format!(
                                "Hot segment storage unavailable: {} matching hot segment(s) failed to open during federated direct-plan fallback{sample}",
                                opened.failed
                            )));
                        }
                        let active_hot = opened.readers;
                        let (duck_cfg, _spill_guard) = self
                            .try_duckdb_config_for_lane_with_cancel(lane, effective_cancel)
                            .map_err(&map_bridged_err)?;
                        let owned_fed_cancel = if bridged_fed.is_none() {
                            effective_cancel_ctx.map(|ctx| {
                                FederatedCancel::with_cancel_flag(Arc::clone(ctx.cancel_flag()))
                            })
                        } else {
                            None
                        };
                        let duck_cancel = bridged_fed
                            .as_ref()
                            .map(|(c, _)| c)
                            .or(owned_fed_cancel.as_ref());
                        let (mut qres, _, cold_stats) =
                            execute_federated_plan_with_cache_and_pool_cancel(
                                engine,
                                plan,
                                &active_hot,
                                &visible_cold,
                                Some(&cold_store),
                                &cache,
                                rbac,
                                &duck_cfg,
                                lane.cold_parquet_pool(),
                                duck_cancel,
                            )
                            .map_err(&map_exec_err)?;
                        qres.truncated |= cold_2004_truncated || cold_stats.truncated;
                        return Ok(qres);
                    }
                }
            }
        }
        check_cancelled()?;
        if plan.gear == nano_spool::query::ExecutionGear::Gear1PureRust {
            if let LivePlanExecutionOutcome::Completed {
                mut result,
                open_failures,
                ..
            } = engine
                .execute_plan_over_live_segments_with_cancel(
                    plan,
                    &scoped_hot_live,
                    rbac,
                    None,
                    effective_cancel_ctx,
                )
                .map_err(&map_exec_err)?
            {
                if open_failures.failed > 0 {
                    let sample = if open_failures.failed_segment_ids.is_empty() {
                        String::new()
                    } else {
                        format!(" (e.g. {})", open_failures.failed_segment_ids.join(", "))
                    };
                    return Err(SearchError::InternalError(format!(
                        "Hot segment storage unavailable: {} matching hot segment(s) failed to open during direct-plan execution{sample}",
                        open_failures.failed
                    )));
                }
                result.truncated |= cold_2004_truncated;
                return Ok(result);
            }
        }
        check_cancelled()?;
        let (mut qres, _, open_failures) = engine
            .execute_gear2_over_live_segments_with_cancel(
                plan,
                &scoped_hot_live,
                rbac,
                None,
                effective_cancel_ctx,
            )
            .map_err(&map_exec_err)?;
        if open_failures.failed > 0 {
            let sample = if open_failures.failed_segment_ids.is_empty() {
                String::new()
            } else {
                format!(" (e.g. {})", open_failures.failed_segment_ids.join(", "))
            };
            return Err(SearchError::InternalError(format!(
                "Hot segment storage unavailable: {} matching hot segment(s) failed to open during direct-plan Gear-2 execution{sample}",
                open_failures.failed
            )));
        }
        qres.truncated |= cold_2004_truncated;
        Ok(qres)
    }

    /// Execute a compiled NanoSIEM UI search transparently across BOTH hot NVMe `.seg`s and
    /// overlapping cold Parquet objects with an optional cooperative + DuckDB `InterruptHandle`
    /// cancellation token (NEW-P1-8) and explicit [`SearchLane`] (NAN-6090), preserving exact
    /// rows, counts, aggregations, histograms, post-pipeline stages, and fail-closed RBAC.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_federated_parsed_search_sync_with_cancel_and_lane(
        &self,
        req: &SearchRequest,
        snap: &LiveStoreSnapshot,
        pinned_hot: Option<&super::backend::PinnedMultiVmCatalogView>,
        compiled: &CompiledUiQuery,
        rbac: &RbacScope,
        start_ms: Option<i64>,
        end_ms: Option<i64>,
        now_ms: i64,
        effective_time_range: &TimeRangeInput,
        had_in_subsearch: bool,
        scope: &ScopeSet,
        depth: usize,
        started: Instant,
        cancel: Option<&AgentLaneCancelToken>,
        lane: SearchLane,
        progress: Option<&SearchProgressTracker>,
    ) -> Result<SearchResponse, SearchError> {
        // Pillar 2: Delegate multi-branch Gear-2 DuckDB queries (`| join [...]` / `IN [...]`) to
        // the unified multi-branch executor so RHS cold Parquet segments & per-branch RBAC/2004
        // scoping are resolved identically across every branch.
        if !compiled.duckdb_stages.is_empty()
            && super::duckdb_pushdown::duckdb_stages_contain_subsearch(&compiled.duckdb_stages)
        {
            return self.execute_multi_branch_duckdb_search_sync_with_cancel_and_lane(
                req,
                Arc::new(snap.clone()),
                pinned_hot.cloned(),
                compiled,
                rbac.tenant_id.as_deref(),
                start_ms,
                end_ms,
                now_ms,
                effective_time_range,
                scope,
                depth,
                started,
                cancel,
                lane,
                progress,
                Vec::new(),
            );
        }

        let cold_store = self.effective_cold_store().ok_or_else(|| {
            SearchError::QueryError(
                "Query time window overlaps cold Parquet segments, but no cold object store is configured on this search node"
                    .to_string(),
            )
        })?;
        let cache_dir = self.cold_cache_dir();
        let cold_lru_cache = shared_cold_lru_cache(&cache_dir).map_err(|e| {
            SearchError::QueryError(format!("Failed opening cold Parquet LRU cache: {e}"))
        })?;
        let class_uid_set = super::backend::effective_class_uid_set(compiled);
        let class_hint = compiled.class_uid_hint.or(compiled.plan.class_uid_hint);
        let pre_open_filter =
            nano_spool::query::npl::CiCompiledFilter::compile(&compiled.plan.scan_filter).ok();
        let pre_open_slice: &[nano_spool::query::npl::CiCompiledFilter] = pre_open_filter
            .as_ref()
            .map(std::slice::from_ref)
            .unwrap_or(&[]);

        // P1-23 + CRE P1-8 + Fable P2-4: Wrap Multi-VM federated execution in a 2-attempt loop so
        // if a compaction/GC or hot->cold offload race causes ANY lazy hot segment open failure
        // (during 2004 scope filtering, lazy Gear-1 waves, or DuckDB fallback materialization), we
        // atomically force-refresh `(snap, pinned_hot)` bypassing the Multi-VM 2s TTL and retry
        // once whenever the catalog generation / view version moved forward.
        let initial_snap = snap;
        let initial_pinned_hot = pinned_hot;
        let initial_rbac = rbac;
        let mut owned_snap: Option<Arc<LiveStoreSnapshot>> = None;
        let mut owned_pinned: Option<Option<super::backend::PinnedMultiVmCatalogView>> = None;
        let mut owned_rbac: Option<RbacScope> = None;

        for attempt in 0..2usize {
            let snap: &LiveStoreSnapshot = owned_snap.as_deref().unwrap_or(initial_snap);
            let pinned_hot: Option<&super::backend::PinnedMultiVmCatalogView> =
                match owned_pinned.as_ref() {
                    Some(p) => p.as_ref(),
                    None => initial_pinned_hot,
                };
            let base_rbac: &RbacScope = owned_rbac.as_ref().unwrap_or(initial_rbac);

            let attempt_res: Result<(SearchResponse, usize), SearchError> = (|| {
                // T3.3 + P0-4: Lazily acquire the DuckDB scratch lease ONLY when a query actually enters a
                // federated DuckDB branch, so Pure-Rust Native Gear-1 Cold Parquet scans never reserve 2 GiB
                // NVMe spill quota or spin up DuckDB! Released (via `take()`) before any post-pipeline so
                // `| join` / `| append` subsearches never self-deadlock on a full scratch budget.
                let mut duckdb_lease: Option<(DuckDbConfig, ScopedTempDir)> = None;
                let acquire_duckdb_cfg = |lease: &mut Option<(DuckDbConfig, ScopedTempDir)>| -> Result<DuckDbConfig, SearchError> {
                    if let Some((cfg, _)) = lease.as_ref() {
                        return Ok(cfg.clone());
                    }
                    let (cfg, guard) = self.try_duckdb_config_for_lane_with_cancel(lane, cancel)?;
                    let out = cfg.clone();
                    *lease = Some((cfg, guard));
                    Ok(out)
                };

                let mut response_warnings: Vec<QueryWarningOutput> = Vec::new();
                let mut cold_truncated = false;
                let mut telemetry_open_failures: usize = 0;

                // NEW-P0-7 + WS3 P1-1 + T3 Bounded-RAM + Multi-VM Lazy Wave: Prune hot segments across
                // BOTH Single-VM and Multi-VM (strictly against the caller's ALREADY-PINNED
                // `PinnedMultiVmCatalogView`, P1-23) by full `ClassUidSet`, source, time, RBAC, and
                // pre-open metadata FIRST with 0 eager remote `.seg` opens! Keep surviving hot segments
                // as lazy `LiveSegment`s (dropping pure-signal `c2004` segments with 0 file opens!) so
                // T3.3 Native Gear-1 Cold Parquet streams hot segments in bounded waves and DuckDB
                // fallback only materializes hot readers on demand.
                let mut scoped_rbac = base_rbac.clone();
                let pre_fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                let candidate_live = self
                    .resolve_live_segments_for_query_with_class_set_and_filters_and_cancel(
                        pinned_hot,
                        snap,
                        &scoped_rbac,
                        class_uid_set.as_ref(),
                        compiled.plan.source_type_hint.as_deref(),
                        start_ms,
                        end_ms,
                        pre_open_slice,
                        cancel,
                        pre_fed_cancel.as_ref().map(|(c, _)| c.query_cancel_ctx()),
                    )?;
                drop(pre_fed_cancel);
                let (mut active_hot_live, scope_2004_failures) = filter_2004_live_segments_with_masks(
                    candidate_live,
                    &mut scoped_rbac,
                    scope,
                    true,
                    cancel,
                )?;
                let mut materialized_hot: Option<Vec<Arc<SegmentReader>>> = None;
                let mut hot_open_failures = LiveSegmentOpenFailures::default();
                let rbac = &scoped_rbac;
                let filtered_cold = filter_cold_2004_segments_for_scope(
                    &snap.cold_segments,
                    class_hint,
                    class_uid_set.as_ref(),
                    pre_open_filter.as_ref(),
                    (start_ms, end_ms),
                    rbac,
                    scope,
                    &cold_store,
                    &cold_lru_cache,
                    cancel,
                    false,
                )?;
                let visible_cold_segments = filtered_cold.visible_cold_segments;
                if filtered_cold.cold_truncated {
                    cold_truncated = true;
                }
                response_warnings.extend(filtered_cold.warnings);
                for extra_live in filtered_cold.extra_scoped_hot_live {
                    active_hot_live.push(extra_live);
                }

                if (scope_2004_failures.failed > 0 || hot_open_failures.failed > 0)
                    && active_hot_live.is_empty()
                    && visible_cold_segments.is_empty()
                {
                    let mut combined = scope_2004_failures.clone();
                    combined.merge(&hot_open_failures);
                    return Err(SearchError::InternalError(format!(
                        "Segment storage unavailable: all {} matching hot segment(s) failed to open during federated search",
                        combined.failed
                    )));
                }
                let plan = &compiled.plan;
                let default_tenant =
                    nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id();
                let tenant_id = rbac.tenant_id.as_deref().unwrap_or(default_tenant.as_str());
                let lookup_provider = self.lookup_provider();

                let total_hot_stripes: u64 = active_hot_live
                    .iter()
                    .map(|s| s.meta().stripe_count.max(1) as u64)
                    .sum();
                let total_cold_units: u64 = visible_cold_segments.len() as u64;
                let total_stripes = total_hot_stripes.saturating_add(total_cold_units);
                let total_est_rows: u64 = active_hot_live
                    .iter()
                    .map(|s| s.meta().row_count)
                    .sum::<u64>()
                    .saturating_add(visible_cold_segments.iter().map(|c| c.row_count).sum());
                if let Some(tracker) = progress {
                    tracker.set_totals(total_stripes, total_est_rows);
                }

                fn materialize_hot_readers_once<'a>(
                    mat: &'a mut Option<Vec<Arc<SegmentReader>>>,
                    active_hot_live: &[Arc<LiveSegment>],
                    visible_cold_empty: bool,
                    failures: &mut LiveSegmentOpenFailures,
                    cancel: Option<&AgentLaneCancelToken>,
                ) -> Result<&'a [Arc<SegmentReader>], SearchError> {
                    if mat.is_none() {
                        if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                            return Err(SearchError::Cancelled);
                        }
                        let scan_resistant = active_hot_live.len()
                            > nano_spool::query::LIVE_SEGMENT_WAVE_THRESHOLD
                            || nano_spool::storage::live_store::live_segments_scan_resistant(
                                active_hot_live,
                            );
                        let opened =
                            nano_spool::storage::live_store::open_live_segment_batch_with_cancel(
                                active_hot_live,
                                scan_resistant,
                                None,
                                cancel.map(AgentLaneCancelToken::cancel_flag),
                            );
                        if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                            return Err(SearchError::Cancelled);
                        }
                        failures.opened = failures.opened.saturating_add(opened.readers.len());
                        for seg_id in &opened.all_failed_segment_ids {
                            failures.record_failure(seg_id.clone());
                        }
                        if failures.failed > 0 && opened.readers.is_empty() && visible_cold_empty {
                            let sample = if failures.failed_segment_ids.is_empty() {
                                String::new()
                            } else {
                                format!(" (e.g. {})", failures.failed_segment_ids.join(", "))
                            };
                            return Err(SearchError::InternalError(format!(
                                "Segment storage unavailable: all {} matching hot segment(s) failed to open during federated search{sample}",
                                failures.failed
                            )));
                        }
                        *mat = Some(opened.readers);
                    }
                    Ok(mat.as_deref().unwrap_or(&[]))
                }

        let visible_cold_empty = visible_cold_segments.is_empty();
        let max_lane_limit = max_limit_for_lane(lane);
        let result_byte_cap = result_json_byte_cap_for_lane(lane);
        // Same rule as hot-only searches, so a row looks the same whichever tier it came from.
        let slim_rows =
            super::backend::table_view_slims_rows(req.table_view, req.skip_field_stats, compiled);

        let (
            mut formatted_rows,
            total_count,
            column_order,
            executed_gear,
            rows_scanned,
            duckdb_sql,
            histogram,
            cold_stats,
        ) = if !compiled.duckdb_stages.is_empty() {
            let duckdb_cfg = acquire_duckdb_cfg(&mut duckdb_lease)?;
            // Single-pass hot + cold Gear-2 DuckDB SQL pushdown (ZERO `Head(50_000)` cap,
            // reads each cold Parquet segment ONCE instead of 2-3x!).
            let offset = req.offset.unwrap_or(0);
            let is_timechart = compiled.display_type == DisplayType::Timechart;
            let has_post = !compiled.post_stages.is_empty();
            let requested_rows = offset.saturating_add(
                req.limit
                    .map(|l| l.min(max_lane_limit))
                    .unwrap_or(DEFAULT_RAW_LIMIT),
            );
            let push_limit = if has_post {
                super::backend::configured_post_pipeline_scan_cap()
            } else if compiled.is_aggregation || compiled.has_explicit_limit {
                max_lane_limit
            } else if req.skip_histogram {
                requested_rows.min(max_lane_limit)
            } else {
                requested_rows.max(1_000).min(max_lane_limit)
            };

            let active_hot = materialize_hot_readers_once(&mut materialized_hot, &active_hot_live, visible_cold_empty, &mut hot_open_failures, cancel)?;
            let push_res = execute_duckdb_pushdown_with_telemetry(
                &plan.scan_filter,
                &compiled.duckdb_stages,
                active_hot,
                &visible_cold_segments,
                Some(&cold_store),
                Some(&cache_dir),
                rbac,
                scope,
                duckdb_cfg,
                now_ms,
                start_ms,
                end_ms,
                compiled.class_uid_hint.or(plan.class_uid_hint),
                !compiled.is_aggregation && !has_post,
                is_timechart,
                push_limit,
                cancel,
                lane,
                progress.map(|p| Arc::clone(&p.query_telemetry)),
            )
            .map_err(|err| map_nano_execution_error(err, cancel))?;
            // DuckDB is done (rows materialized): release the scratch lease before any subsearch.
            drop(duckdb_lease.take());

            let lane_capped_push = has_post
                || compiled.is_aggregation
                || compiled.has_explicit_limit
                || req.limit.is_some_and(|l| l > max_lane_limit);
            if push_res.bytes_truncated {
                response_warnings.push(QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "RESULT_BYTES_TRUNCATED".to_string(),
                    message: format!(
                        "Federated query output exceeded the engine result byte cap and was truncated to {} rows",
                        push_res.rows.len()
                    ),
                    suggestion: Some(
                        "Use pagination (offset/limit), project fewer columns with `| table`, or narrow the query"
                            .to_string(),
                    ),
                    impact: Some(format!("Truncated output to {} rows", push_res.rows.len())),
                });
            } else if push_res.truncated && lane_capped_push {
                // COORDINATOR MERGE HOOK (W12-SEARCH-TRUNCATED): mirror `push_res.truncated` onto
                // `SearchResponse.truncated` if that field is added to `nanosiem-core`.
                response_warnings.push(QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: if has_post {
                        "POST_PIPELINE_SCAN_TRUNCATED".to_string()
                    } else {
                        "RESULT_LIMIT_TRUNCATED".to_string()
                    },
                    message: format!(
                        "Federated query output exceeded the maximum of {push_limit} rows; results were truncated"
                    ),
                    suggestion: Some(
                        "Narrow the time range, add selective filters, or aggregate with `| stats`"
                            .to_string(),
                    ),
                    impact: Some(format!("Truncated output to {push_limit} rows")),
                });
            }

            if has_post {
                let sub_warnings = std::sync::Mutex::new(Vec::<QueryWarningOutput>::new());
                let sub_runner = |sub_q: &nanosiem_core::Query,
                                  sub_ds: Option<nanosiem_core::query::Dataset>,
                                  next_depth: usize| {
                    self.execute_subsearch_ast_sync_collecting_warnings(
                        sub_q,
                        sub_ds,
                        effective_time_range,
                        scope,
                        rbac.tenant_id.as_deref(),
                        next_depth,
                        cancel,
                        Some(&sub_warnings),
                        compiled.plan.prevalence_reference_ms,
                    )
                };
                let pp_ctx = PostPipeContext {
                    now_ms,
                    start_ms,
                    end_ms,
                    subsearch_depth: depth,
                    tenant_id,
                    prevalence: if prevalence_snapshot_direct_read_allowed(scope) {
                        snap.prevalence.as_deref()
                    } else {
                        None
                    },
                    prevalence_reference_ms: compiled.plan.prevalence_reference_ms,
                    lookups: None,
                    lookup_provider: lookup_provider.as_deref(),
                    subsearch_runner: Some(&sub_runner),
                };
                let pp = super::pipes::with_scoped_iqr_stages(&compiled.anomaly_iqr_stages, || {
                    super::backend::with_optional_post_pipe_cancel(cancel, || {
                        execute_post_pipeline(push_res.rows, &compiled.post_stages, &pp_ctx)
                    })
                })
                .map_err(super::backend::map_post_pipeline_error)?;
                response_warnings.extend(pp.warnings);
                if let Ok(mut collected) = sub_warnings.lock() {
                    super::backend::extend_warnings_dedup(
                        &mut response_warnings,
                        std::mem::take(&mut *collected),
                    );
                }

                let is_tabular_output = compiled.is_aggregation
                    || push_res.is_aggregated
                    || pp.rows_are_aggregated
                    || compiled.display_type != DisplayType::Events;
                let hist_opt = if !is_tabular_output && !req.skip_histogram && offset == 0 {
                    Some(compute_histogram_from_values(&pp.rows, start_ms, end_ms))
                } else {
                    None
                };
                let total_rows = pp.rows.len() as u64;
                let limit = if !compiled.has_explicit_limit {
                    if is_tabular_output {
                        req.limit.unwrap_or(max_lane_limit).min(max_lane_limit)
                    } else {
                        req.limit
                            .map(|l| l.min(max_lane_limit))
                            .unwrap_or(DEFAULT_RAW_LIMIT)
                    }
                } else {
                    max_lane_limit
                };
                let page_rows: Vec<Value> = pp
                    .rows
                    .into_iter()
                    .skip(offset)
                    .take(limit)
                    .map(|r| finalize_post_pipeline_row_for_ui(r, !is_tabular_output))
                    .collect();

                (
                    page_rows,
                    total_rows,
                    pp.column_order,
                    format!("{}+post_pipeline", push_res.executed_gear),
                    push_res.rows_scanned,
                    Some(push_res.generated_sql),
                    hist_opt,
                    push_res.cold_stats,
                )
            } else {
                let is_tabular_output = compiled.is_aggregation
                    || push_res.is_aggregated
                    || compiled.display_type != DisplayType::Events;
                let hist_opt = if !is_tabular_output && !req.skip_histogram && offset == 0 {
                    Some(compute_histogram_from_values(
                        &push_res.rows,
                        start_ms,
                        end_ms,
                    ))
                } else {
                    None
                };
                let total_rows = push_res.rows.len() as u64;
                let limit = if !compiled.has_explicit_limit {
                    if is_tabular_output {
                        req.limit.unwrap_or(max_lane_limit).min(max_lane_limit)
                    } else {
                        req.limit
                            .map(|l| l.min(max_lane_limit))
                            .unwrap_or(DEFAULT_RAW_LIMIT)
                    }
                } else {
                    max_lane_limit
                };
                let page_rows: Vec<Value> = push_res
                    .rows
                    .into_iter()
                    .skip(offset)
                    .take(limit)
                    .collect();
                let has_explicit_projection = compiled.duckdb_stages.iter().any(|c| {
                    matches!(c, nanosiem_core::query::Command::Fields { keep: true, .. })
                        || matches!(
                            c,
                            nanosiem_core::query::Command::Table { fields }
                                if !(fields.len() == 1 && fields[0].name == "*")
                        )
                });
                let col_order = if (is_tabular_output
                    || compiled.display_type == DisplayType::Table
                    || has_explicit_projection)
                    && !push_res.columns.is_empty()
                {
                    Some(push_res.columns)
                } else {
                    None
                };

                (
                    page_rows,
                    total_rows,
                    col_order,
                    push_res.executed_gear,
                    push_res.rows_scanned,
                    Some(push_res.generated_sql),
                    hist_opt,
                    push_res.cold_stats,
                )
            }
        } else if !compiled.post_stages.is_empty() {
            let duckdb_cfg = acquire_duckdb_cfg(&mut duckdb_lease)?;
            let active_hot = materialize_hot_readers_once(&mut materialized_hot, &active_hot_live, visible_cold_empty, &mut hot_open_failures, cancel)?;
            let prefix_is_agg = plan.stages.iter().any(|s| {
                matches!(
                    s,
                    PipeStage::Stats { .. }
                        | PipeStage::Timechart { .. }
                        | PipeStage::Top { .. }
                        | PipeStage::Rare { .. }
                )
            });

            let post_scan_cap = super::backend::configured_post_pipeline_scan_cap();
            let (mut qres, cstats, applied_scan_cap, effective_cap, sorted_prefix) = if !prefix_is_agg {
                let (exec_plan, applied_scan_cap, effective_cap) =
                    super::backend::build_post_pipeline_prefix_plan(
                        plan,
                        &compiled.post_stages,
                        post_scan_cap,
                    );
                let sorted_prefix = exec_plan
                    .stages
                    .iter()
                    .any(|s| matches!(s, PipeStage::Sort(_)));
                let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                let (qr, _st, cs) = execute_federated_plan_with_config_and_pool_cancel(
                    self.engine_for_lane(lane),
                    &exec_plan,
                    active_hot,
                    &visible_cold_segments,
                    Some(&cold_store),
                    &cache_dir,
                    rbac,
                    &duckdb_cfg,
                    lane.cold_parquet_pool(),
                    fed_cancel.as_ref().map(|(c, _)| c),
                )
                .map_err(|e| map_nano_execution_error(e, cancel))?;
                (qr, cs, applied_scan_cap, effective_cap, sorted_prefix)
            } else {
                let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                let (qr, _st, cs) = execute_federated_plan_with_config_and_pool_cancel(
                    self.engine_for_lane(lane),
                    plan,
                    active_hot,
                    &visible_cold_segments,
                    Some(&cold_store),
                    &cache_dir,
                    rbac,
                    &duckdb_cfg,
                    lane.cold_parquet_pool(),
                    fed_cancel.as_ref().map(|(c, _)| c),
                )
                .map_err(|e| map_nano_execution_error(e, cancel))?;
                (qr, cs, false, post_scan_cap, false)
            };
            // Federated scan finished: release the scratch lease before the post-pipeline's
            // `| join` / `| append` subsearches acquire their own (P0-4).
            drop(duckdb_lease.take());

            if cstats.truncated || qres.truncated {
                cold_truncated = true;
            }
            drop(qres.arrow_batches);
            if applied_scan_cap && qres.rows.len() > effective_cap {
                qres.rows.truncate(effective_cap);
                let cap_phrase = if sorted_prefix {
                    format!("the newest {effective_cap}")
                } else {
                    format!("{effective_cap}")
                };
                response_warnings.push(QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "POST_PIPELINE_SCAN_TRUNCATED".to_string(),
                    message: format!(
                        "Federated post-pipeline execution capped at {cap_phrase} matching events; results may be incomplete"
                    ),
                    suggestion: Some(
                        "Narrow the time range or add selective filters before post-pipeline commands"
                            .to_string(),
                    ),
                    impact: Some(format!(
                        "Truncated post-pipeline input to {effective_cap} rows"
                    )),
                });
            }

            let prefix_is_table = plan
                .stages
                .iter()
                .any(|s| matches!(s, PipeStage::Table(_)));
            let prefix_id_removed = super::backend::plan_stages_drop_or_rename_id(&plan.stages);
            let post_byte_cap = post_pipeline_scan_byte_cap();
            let mut input_rows: Vec<Value> = Vec::with_capacity(qres.rows.len());
            let mut cum_post_bytes: usize = 0;
            let mut post_byte_capped = false;
            for r in qres.rows {
                let row_bytes = estimate_btree_row_json_bytes(&r);
                if let Some(cap) = post_byte_cap {
                    if !input_rows.is_empty() && cum_post_bytes.saturating_add(row_bytes) > cap {
                        post_byte_capped = true;
                        break;
                    }
                }
                cum_post_bytes = cum_post_bytes.saturating_add(row_bytes);
                let had_id_key = r.contains_key("_id") || r.contains_key("id");
                let mut row_val =
                    prepare_row_for_post_pipeline_owned(r, !prefix_is_agg && !prefix_is_table);
                if prefix_is_table && !prefix_is_agg {
                    super::pipes::normalize_post_pipeline_table_time(&mut row_val);
                } else if prefix_id_removed && !prefix_is_agg && !had_id_key {
                    if let Some(obj) = row_val.as_object_mut() {
                        obj.remove("id");
                    }
                }
                input_rows.push(row_val);
            }
            if post_byte_capped {
                response_warnings.push(QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "POST_PIPELINE_SCAN_TRUNCATED".to_string(),
                    message: format!(
                        "Federated post-pipeline execution reached its {} MiB memory cap after {} events; results may be incomplete",
                        post_byte_cap.unwrap_or(0) / (1024 * 1024),
                        input_rows.len()
                    ),
                    suggestion: Some(
                        "Narrow the time range or add selective filters before post-pipeline commands"
                            .to_string(),
                    ),
                    impact: Some(format!(
                        "Truncated post-pipeline input to {} rows",
                        input_rows.len()
                    )),
                });
            }

            let sub_warnings = std::sync::Mutex::new(Vec::<QueryWarningOutput>::new());
            let sub_runner = |sub_q: &nanosiem_core::Query,
                              sub_ds: Option<nanosiem_core::query::Dataset>,
                              next_depth: usize| {
                self.execute_subsearch_ast_sync_collecting_warnings(
                    sub_q,
                    sub_ds,
                    effective_time_range,
                    scope,
                    rbac.tenant_id.as_deref(),
                    next_depth,
                    cancel,
                    Some(&sub_warnings),
                    compiled.plan.prevalence_reference_ms,
                )
            };
            let pp_ctx = PostPipeContext {
                now_ms,
                start_ms,
                end_ms,
                subsearch_depth: depth,
                tenant_id,
                prevalence: if prevalence_snapshot_direct_read_allowed(scope) {
                    snap.prevalence.as_deref()
                } else {
                    None
                },
                prevalence_reference_ms: compiled.plan.prevalence_reference_ms,
                lookups: None,
                lookup_provider: lookup_provider.as_deref(),
                subsearch_runner: Some(&sub_runner),
            };
            let pp = super::pipes::with_scoped_iqr_stages(&compiled.anomaly_iqr_stages, || {
                super::backend::with_optional_post_pipe_cancel(cancel, || {
                    execute_post_pipeline(input_rows, &compiled.post_stages, &pp_ctx)
                })
            })
            .map_err(super::backend::map_post_pipeline_error)?;
            response_warnings.extend(pp.warnings);
            if let Ok(mut collected) = sub_warnings.lock() {
                super::backend::extend_warnings_dedup(
                    &mut response_warnings,
                    std::mem::take(&mut *collected),
                );
            }

            let is_tabular_output = compiled.is_aggregation
                || pp.rows_are_aggregated
                || compiled.display_type != DisplayType::Events;
            let offset = req.offset.unwrap_or(0);
            let hist_opt = if !is_tabular_output && !req.skip_histogram && offset == 0 {
                Some(compute_histogram_from_values(&pp.rows, start_ms, end_ms))
            } else {
                None
            };
            let total_rows = pp.rows.len() as u64;
            let limit = if !compiled.has_explicit_limit {
                if is_tabular_output {
                    req.limit.unwrap_or(max_lane_limit).min(max_lane_limit)
                } else {
                    req.limit
                        .map(|l| l.min(max_lane_limit))
                        .unwrap_or(DEFAULT_RAW_LIMIT)
                }
            } else {
                max_lane_limit
            };
            let page_rows: Vec<Value> = pp
                .rows
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|r| finalize_post_pipeline_row_for_ui(r, !is_tabular_output))
                .collect();

            (
                page_rows,
                total_rows,
                pp.column_order,
                format!("{}+post_pipeline", qres.executed_gear),
                qres.rows_scanned,
                qres.generated_sql,
                hist_opt,
                cstats,
            )
        } else if let Some((offset, requested_limit)) = deep_offset_raw_page(
            req.offset,
            req.limit,
            max_lane_limit,
            compiled.is_aggregation,
            compiled.has_explicit_sort,
            compiled.has_explicit_limit,
            &plan.stages,
        ) {
            let duckdb_cfg = acquire_duckdb_cfg(&mut duckdb_lease)?;
            let active_hot = materialize_hot_readers_once(&mut materialized_hot, &active_hot_live, visible_cold_empty, &mut hot_open_failures, cancel)?;
            // P1-3: deep pagination over hot + cold. A page whose `offset + limit` exceeds the
            // Gear-1 Top-K threshold runs `LIMIT page OFFSET n` inside DuckDB over both tiers
            // (exact at any offset) instead of a single-pass Top-K that materialized every
            // preceding row. The exact count runs first so a page past the end returns `[]`.
            let count_plan = optimize_plan(NplPlan {
                search: plan.scan_filter.clone(),
                stages: vec![PipeStage::Stats {
                    aggs: vec![AggSpec {
                        func: AggFunc::Count,
                        alias: "count".to_string(),
                    }],
                    by: Vec::new(),
                }],
            });
            let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
            let (cres, _, count_cstats) = execute_federated_plan_with_config_and_pool_cancel(
                self.engine_for_lane(lane),
                &count_plan,
                active_hot,
                &visible_cold_segments,
                Some(&cold_store),
                &cache_dir,
                rbac,
                &duckdb_cfg,
                lane.cold_parquet_pool(),
                fed_cancel.as_ref().map(|(c, _)| c),
            )
            .map_err(|e| map_nano_execution_error(e.to_string(), cancel))?;
            if count_cstats.truncated || cres.truncated {
                cold_truncated = true;
            }
            let total = cres
                .rows
                .first()
                .and_then(|r| r.get("count"))
                .and_then(json_to_u64)
                .unwrap_or(0);
            if deep_offset_page_is_empty(offset, requested_limit, total) {
                (
                    Vec::new(),
                    total,
                    None,
                    "deep_offset_past_end".to_string(),
                    0,
                    None,
                    None,
                    count_cstats,
                )
            } else {
                let push_res = execute_duckdb_deep_page_raw_federated(
                    &plan.scan_filter,
                    active_hot,
                    &visible_cold_segments,
                    Some(&cold_store),
                    Some(&cache_dir),
                    rbac,
                    scope,
                    duckdb_cfg,
                    now_ms,
                    start_ms,
                    end_ms,
                    compiled.class_uid_hint.or(plan.class_uid_hint),
                    offset,
                    requested_limit,
                    cancel,
                    lane,
                    progress.map(|p| Arc::clone(&p.query_telemetry)),
                )
                .map_err(|err| map_nano_execution_error(err, cancel))?;
                let mut page_rows = push_res.rows;
                page_rows.truncate(requested_limit);
                if push_res.cold_stats.truncated {
                    cold_truncated = true;
                }
                if push_res.truncated && page_rows.len() < requested_limit {
                    response_warnings.push(QueryWarningOutput {
                        severity: "warning".to_string(),
                        code: "RESULT_BYTES_TRUNCATED".to_string(),
                        message: format!(
                            "Query results exceeded the engine result byte cap and were truncated to {} rows",
                            page_rows.len()
                        ),
                        suggestion: Some(
                            "Use a smaller page limit, project fewer columns with `| table`, or run a background job".to_string(),
                        ),
                        impact: Some(format!(
                            "Truncated returned page to {} rows",
                            page_rows.len()
                        )),
                    });
                }
                (
                    page_rows,
                    total,
                    None,
                    format!("{}+deep_offset", push_res.executed_gear),
                    push_res.rows_scanned,
                    Some(push_res.generated_sql),
                    None,
                    push_res.cold_stats,
                )
            }
        } else if !compiled.is_aggregation {
            let offset = req.offset.unwrap_or(0);
            let requested_limit = req
                .limit
                .map(|l| l.min(max_lane_limit))
                .unwrap_or(DEFAULT_RAW_LIMIT);
            let fetch_k = offset.saturating_add(requested_limit);
            let want_histogram = !req.skip_histogram && offset == 0;

            let single_pass_table_cols: Option<Vec<String>> = if plan.stages.is_empty() {
                Some(Vec::new())
            } else if plan.stages.len() == 1 {
                if let PipeStage::Table(cols) = &plan.stages[0] {
                    Some(cols.clone())
                } else {
                    None
                }
            } else {
                None
            };
            let hist_matches_scan = !want_histogram
                || had_in_subsearch
                || req.query.is_empty()
                || build_scan_filter_only(&req.query, Some(effective_time_range), now_ms)
                    .ok()
                    .is_some_and(|hf| format!("{hf:?}") == format!("{:?}", plan.scan_filter));

            // T3.3: Pure-Rust Native Gear-1 Cold-Tier Parquet execution (ZERO DuckDB spin-up,
            // ZERO 2 GiB NVMe spill reservation, row-group pruning, column projection pushdown,
            // late-materialized Sort+Head with Hot-fills-Top-K cold-skip, and single-pass fused
            // histogram!). Guarded by `NANO_GEAR1_COLD_PARQUET` (default `true`).
            let mut cold_gear1_raw_result = None;
            if cold_parquet_gear1_enabled() && !visible_cold_segments.is_empty() {
                let has_post_filter_stage = plan.stages.iter().any(|s| {
                    matches!(
                        s,
                        PipeStage::Where(_)
                            | PipeStage::Dedup { .. }
                            | PipeStage::Join { .. }
                            | PipeStage::AsofJoin { .. }
                    ) || matches!(s, PipeStage::Prevalence { conditions, .. } if !conditions.is_empty())
                });
                let has_table_stage = plan
                    .stages
                    .iter()
                    .any(|s| matches!(s, PipeStage::Table(_)));
                let mut stages = plan.stages.clone();
                if !compiled.has_explicit_sort && !compiled.has_explicit_limit {
                    if let Some(ref tcols) = single_pass_table_cols {
                        if tcols.is_empty() {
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
                        } else {
                            // `search | table a, b` -> sort newest-first before Table + Head(fetch_k),
                            // matching single-pass DuckDB ordering 1:1 AND enabling Hot-fills-Top-K!
                            stages.insert(
                                0,
                                PipeStage::Sort(vec![
                                    SortKey {
                                        field: "event_time_ms".to_string(),
                                        descending: true,
                                    },
                                    SortKey {
                                        field: "_id".to_string(),
                                        descending: true,
                                    },
                                ]),
                            );
                        }
                    } else if !has_table_stage {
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
                    }
                }
                if !compiled.has_explicit_limit {
                    stages.push(PipeStage::Head(fetch_k));
                }
                let mut exec_plan = optimize_plan(NplPlan {
                    search: plan.scan_filter.clone(),
                    stages,
                });
                exec_plan.prevalence_reference_ms = plan.prevalence_reference_ms;
                ensure_identity_cols(&mut exec_plan);
                super::backend::ensure_raw_event_identity_columns(&mut exec_plan);
                if slim_rows {
                    super::backend::project_table_view_columns(&mut exec_plan);
                }

                if plan_eligible_for_cold_parquet_gear1(&exec_plan) {
                    let span_ms = choose_federated_histogram_span_ms_live(
                        &active_hot_live,
                        &visible_cold_segments,
                        start_ms,
                        end_ms,
                    );
                    let fuse_hist = want_histogram && hist_matches_scan && !has_post_filter_stage;
                    let hist_spec = fuse_hist.then_some(HistogramSpec {
                        start_ms,
                        end_ms,
                        span_ms,
                        post_cutoff_deadline: None,
                    });
                    let cold_cfg = ColdGear1Config {
                        result_limit: self.engine_for_lane(lane).result_limit(),
                        fail_closed_on_partial_outage: false,
                        query_telemetry: progress.map(|p| Arc::clone(&p.query_telemetry)),
                        ..Default::default()
                    };
                    let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                    let cancel_ctx = fed_cancel.as_ref().map(|(c, _)| c.query_cancel_ctx());

                    match execute_federated_cold_parquet_gear1_over_live_segments(
                        Some(self.engine_for_lane(lane)),
                        &exec_plan,
                        &active_hot_live,
                        &visible_cold_segments,
                        Some(&cold_store),
                        &cold_lru_cache,
                        rbac,
                        class_uid_set.as_ref(),
                        (start_ms, end_ms),
                        hist_spec,
                        &cold_cfg,
                        cancel_ctx,
                    )
                    .map_err(|e| map_cold_gear1_error(e, cancel))?
                    {
                        ColdGear1Outcome::Completed {
                            mut result,
                            telemetry,
                            ..
                        } => {
                            let mut secondary_fallback = false;
                            let mut aux_truncated = false;
                            let mut extra_warnings: Vec<QueryWarningOutput> = Vec::new();
                            let mut gear1_hot_failures = telemetry.hot_open_failures.clone();
                            let row_count_returned = result.table.rows.len();

                            let (hist_opt, hist_total) = if want_histogram {
                                if let Some(fh) = result.histogram.take() {
                                    let (buckets, total) = super::backend::fused_histogram_to_ui_buckets(
                                        fh, start_ms, end_ms,
                                    );
                                    (Some(buckets), Some(total))
                                } else {
                                    let hist_filter = if had_in_subsearch || req.query.is_empty() {
                                        plan.scan_filter.clone()
                                    } else {
                                        build_scan_filter_only(
                                            &req.query,
                                            Some(effective_time_range),
                                            now_ms,
                                        )
                                        .unwrap_or_else(|_| plan.scan_filter.clone())
                                    };
                                    let hist_plan = optimize_plan(NplPlan {
                                        search: hist_filter,
                                        stages: vec![PipeStage::Timechart {
                                            span_ms,
                                            aggs: vec![AggSpec {
                                                func: AggFunc::Count,
                                                alias: "count".to_string(),
                                            }],
                                            by: Vec::new(),
                                        }],
                                    });
                                    match execute_federated_cold_parquet_gear1_over_live_segments(
                                        Some(self.engine_for_lane(lane)),
                                        &hist_plan,
                                        &active_hot_live,
                                        &visible_cold_segments,
                                        Some(&cold_store),
                                        &cold_lru_cache,
                                        rbac,
                                        class_uid_set.as_ref(),
                                        (start_ms, end_ms),
                                        None,
                                        &cold_cfg,
                                        cancel_ctx,
                                    )
                                    .map_err(|e| map_cold_gear1_error(e, cancel))?
                                    {
                                        ColdGear1Outcome::Completed {
                                            result: hres,
                                            telemetry: htel,
                                            ..
                                        } => {
                                            if hres.truncated || htel.cold_stats.truncated {
                                                aux_truncated = true;
                                            }
                                            gear1_hot_failures.merge(&htel.hot_open_failures);
                                            push_cold_degraded_warnings(&mut extra_warnings, &htel);
                                            let (buckets, sum) =
                                                rows_to_histogram_buckets(hres.table.into_btree_rows());
                                            let buckets = super::backend::fill_histogram_gaps_ms(
                                                buckets, start_ms, end_ms, span_ms,
                                            );
                                            (Some(buckets), Some(sum))
                                        }
                                        ColdGear1Outcome::FallbackToDuckDb { reason } => {
                                            tracing::debug!(
                                                reason,
                                                "T3.3 cold Parquet Gear-1 histogram fell back to DuckDB"
                                            );
                                            secondary_fallback = true;
                                            (None, None)
                                        }
                                    }
                                }
                            } else {
                                (None, None)
                            };

                            let exact_total = if secondary_fallback {
                                None
                            } else if !has_post_filter_stage {
                                if let Some(ht) = hist_total.filter(|_| hist_matches_scan) {
                                    Some(ht)
                                } else if compiled.has_explicit_limit && !result.truncated {
                                    // Explicit `head k` with `!want_histogram`: `row_count_returned`
                                    // already equals `exact_total.min(explicit_cap)` — preserves
                                    // 0 cold S3 fetches on Hot-fills-Top-K!
                                    Some(row_count_returned as u64)
                                } else if !compiled.has_explicit_limit
                                    && row_count_returned < fetch_k
                                    && !result.truncated
                                {
                                    Some(row_count_returned as u64)
                                } else {
                                    let count_plan = optimize_plan(NplPlan {
                                        search: plan.scan_filter.clone(),
                                        stages: vec![PipeStage::Stats {
                                            aggs: vec![AggSpec {
                                                func: AggFunc::Count,
                                                alias: "count".to_string(),
                                            }],
                                            by: Vec::new(),
                                        }],
                                    });
                                    match execute_federated_cold_parquet_gear1_over_live_segments(
                                        Some(self.engine_for_lane(lane)),
                                        &count_plan,
                                        &active_hot_live,
                                        &visible_cold_segments,
                                        Some(&cold_store),
                                        &cold_lru_cache,
                                        rbac,
                                        class_uid_set.as_ref(),
                                        (start_ms, end_ms),
                                        None,
                                        &cold_cfg,
                                        cancel_ctx,
                                    )
                                    .map_err(|e| map_cold_gear1_error(e, cancel))?
                                    {
                                        ColdGear1Outcome::Completed {
                                            result: cres,
                                            telemetry: ctel,
                                            ..
                                        } => {
                                            if cres.truncated || ctel.cold_stats.truncated {
                                                aux_truncated = true;
                                            }
                                            gear1_hot_failures.merge(&ctel.hot_open_failures);
                                            push_cold_degraded_warnings(&mut extra_warnings, &ctel);
                                            let count_val = cres
                                                .table
                                                .rows
                                                .first()
                                                .and_then(|r| r.first())
                                                .map(|c| c.to_json_value())
                                                .and_then(|v| json_to_u64(&v))
                                                .unwrap_or(0);
                                            Some(count_val)
                                        }
                                        ColdGear1Outcome::FallbackToDuckDb { reason } => {
                                            tracing::debug!(
                                                reason,
                                                "T3.3 cold Parquet Gear-1 count fell back to DuckDB"
                                            );
                                            secondary_fallback = true;
                                            None
                                        }
                                    }
                                }
                            } else {
                                None
                            };

                            telemetry_open_failures =
                                telemetry_open_failures.saturating_add(gear1_hot_failures.failed);
                            if !secondary_fallback {
                                hot_open_failures.merge(&gear1_hot_failures);
                                push_cold_degraded_warnings(&mut response_warnings, &telemetry);
                                super::backend::extend_warnings_dedup(
                                    &mut response_warnings,
                                    extra_warnings,
                                );

                                let total_rows_before_page = if let Some(exact) = exact_total {
                                    if compiled.has_explicit_limit {
                                        let explicit_cap = plan
                                            .stages
                                            .iter()
                                            .filter_map(|s| match s {
                                                PipeStage::Head(n) => Some(*n as u64),
                                                _ => None,
                                            })
                                            .min()
                                            .unwrap_or(exact);
                                        exact.min(explicit_cap)
                                    } else {
                                        exact
                                    }
                                } else {
                                    row_count_returned as u64
                                };

                                let expected_end = offset.saturating_add(requested_limit).min(
                                    usize::try_from(total_rows_before_page).unwrap_or(usize::MAX),
                                );
                                if result.truncated
                                    && offset > 0
                                    && row_count_returned < expected_end
                                    && !compiled.has_explicit_sort
                                    && !compiled.has_explicit_limit
                                    && plan.stages.is_empty()
                                {
                                    if telemetry.cold_stats.truncated || aux_truncated {
                                        cold_truncated = true;
                                    }
                                    let fallback_scanned = result.rows_scanned;
                                    drop(result.table);
                                    if deep_offset_page_is_empty(
                                        offset,
                                        requested_limit,
                                        total_rows_before_page,
                                    ) {
                                        cold_gear1_raw_result = Some((
                                            Vec::new(),
                                            total_rows_before_page,
                                            None,
                                            "deep_offset_past_end".to_string(),
                                            fallback_scanned,
                                            None,
                                            hist_opt,
                                            telemetry.cold_stats,
                                        ));
                                    } else {
                                        let duckdb_cfg = acquire_duckdb_cfg(&mut duckdb_lease)?;
                                        let active_hot = materialize_hot_readers_once(
                                            &mut materialized_hot,
                                            &active_hot_live,
                                            visible_cold_empty,
                                            &mut hot_open_failures,
                                            cancel,
                                        )?;
                                        let push_res = execute_duckdb_deep_page_raw_federated(
                                            &plan.scan_filter,
                                            active_hot,
                                            &visible_cold_segments,
                                            Some(&cold_store),
                                            Some(&cache_dir),
                                            rbac,
                                            scope,
                                            duckdb_cfg,
                                            now_ms,
                                            start_ms,
                                            end_ms,
                                            compiled.class_uid_hint.or(plan.class_uid_hint),
                                            offset,
                                            requested_limit,
                                            cancel,
                                            lane,
                                            progress.map(|p| Arc::clone(&p.query_telemetry)),
                                        )
                                        .map_err(|err| map_nano_execution_error(err, cancel))?;
                                        let mut page_rows = push_res.rows;
                                        page_rows.truncate(requested_limit);
                                        if push_res.cold_stats.truncated {
                                            cold_truncated = true;
                                        }
                                        if push_res.truncated && page_rows.len() < requested_limit {
                                            response_warnings.push(QueryWarningOutput {
                                                severity: "warning".to_string(),
                                                code: "RESULT_BYTES_TRUNCATED".to_string(),
                                                message: format!(
                                                    "Query results exceeded the engine result byte cap and were truncated to {} rows",
                                                    page_rows.len()
                                                ),
                                                suggestion: Some(
                                                    "Use a smaller page limit, project fewer columns with `| table`, or run a background job".to_string(),
                                                ),
                                                impact: Some(format!(
                                                    "Truncated returned page to {} rows",
                                                    page_rows.len()
                                                )),
                                            });
                                        }
                                        cold_gear1_raw_result = Some((
                                            page_rows,
                                            total_rows_before_page,
                                            None,
                                            format!("{}+deep_offset_fallback", push_res.executed_gear),
                                            push_res.rows_scanned,
                                            Some(push_res.generated_sql),
                                            hist_opt,
                                            push_res.cold_stats,
                                        ));
                                    }
                                } else {
                                    if result.truncated
                                        || telemetry.cold_stats.truncated
                                        || aux_truncated
                                    {
                                        cold_truncated = true;
                                    }
                                    if req.limit.is_some_and(|l| l > max_lane_limit)
                                        && total_rows_before_page.saturating_sub(offset as u64)
                                            > requested_limit as u64
                                    {
                                        response_warnings.push(QueryWarningOutput {
                                            severity: "warning".to_string(),
                                            code: "RESULT_LIMIT_TRUNCATED".to_string(),
                                            message: format!(
                                                "Requested row limit exceeded the lane maximum of {max_lane_limit} rows; results were truncated"
                                            ),
                                            suggestion: Some(
                                                "Use pagination (offset/limit), a tighter time range, or an async background job for larger exports"
                                                    .to_string(),
                                            ),
                                            impact: Some(format!(
                                                "Truncated output to {max_lane_limit} rows"
                                            )),
                                        });
                                    }

                                    let is_table_projection = plan
                                        .stages
                                        .iter()
                                        .any(|s| matches!(s, PipeStage::Table(_)));
                                    let id_explicitly_removed = !is_table_projection
                                        && super::backend::plan_stages_drop_or_rename_id(
                                            &plan.stages,
                                        );
                                    let has_timestamp_col =
                                        result.table.columns.iter().any(|c| c == "timestamp");
                                    let col_order = if (compiled.display_type == DisplayType::Table
                                        || is_table_projection)
                                        && !result.table.columns.is_empty()
                                    {
                                        Some(super::fields::normalize_ui_column_order(
                                            result.table.columns.clone(),
                                        ))
                                    } else {
                                        None
                                    };
                                    let (mut page_rows, byte_truncated) =
                                        super::backend::format_columnar_table_for_ui_bounded_with_id_drop(
                                            result.table,
                                            offset,
                                            Some(requested_limit),
                                            !is_table_projection,
                                            false,
                                            id_explicitly_removed,
                                            result_byte_cap,
                                        );
                                    if is_table_projection && !has_timestamp_col {
                                        for row in &mut page_rows {
                                            normalize_table_projection_time(row);
                                        }
                                    }
                                    if byte_truncated {
                                        response_warnings.push(QueryWarningOutput {
                                            severity: "warning".to_string(),
                                            code: "RESULT_BYTES_TRUNCATED".to_string(),
                                            message: format!(
                                                "Query results exceeded the {} MiB JSON payload cap and were truncated to {} rows",
                                                result_byte_cap.unwrap_or(0) / (1024 * 1024),
                                                page_rows.len()
                                            ),
                                            suggestion: Some(
                                                "Use a smaller page limit, project fewer columns with `| table`, or run a background job".to_string(),
                                            ),
                                            impact: Some(format!(
                                                "Truncated returned page to {} rows",
                                                page_rows.len()
                                            )),
                                        });
                                    }
                                    cold_gear1_raw_result = Some((
                                        page_rows,
                                        total_rows_before_page,
                                        col_order,
                                        result.executed_gear,
                                        result.rows_scanned,
                                        result.generated_sql,
                                        hist_opt,
                                        telemetry.cold_stats,
                                    ));
                                }
                            }
                        }
                        ColdGear1Outcome::FallbackToDuckDb { reason } => {
                            tracing::debug!(
                                reason,
                                "T3.3 cold Parquet Gear-1 fell back to federated DuckDB (raw)"
                            );
                        }
                    }
                }
            }

            if let Some(fast) = cold_gear1_raw_result {
                fast
            } else if !compiled.has_explicit_sort
                && !compiled.has_explicit_limit
                && single_pass_table_cols.is_some()
                && hist_matches_scan
                && !visible_cold_segments.is_empty()
            {
                let duckdb_cfg = acquire_duckdb_cfg(&mut duckdb_lease)?;
                let active_hot = materialize_hot_readers_once(&mut materialized_hot, &active_hot_live, visible_cold_empty, &mut hot_open_failures, cancel)?;
                let span_ms = choose_federated_histogram_span_ms(
                    active_hot,
                    &visible_cold_segments,
                    start_ms,
                    end_ms,
                );
                let proj_cols = single_pass_table_cols
                    .as_deref()
                    .filter(|c| !c.is_empty());
                let sp = execute_single_pass_federated_raw_with_telemetry(
                    &plan.scan_filter,
                    active_hot,
                    &visible_cold_segments,
                    &cold_store,
                    &cache_dir,
                    rbac,
                    scope,
                    duckdb_cfg,
                    start_ms,
                    end_ms,
                    compiled.class_uid_hint.or(plan.class_uid_hint),
                    fetch_k,
                    want_histogram,
                    span_ms,
                    proj_cols,
                    cancel,
                    lane,
                    progress.map(|p| Arc::clone(&p.query_telemetry)),
                )
                .map_err(|err| map_nano_execution_error(err, cancel))?;
                let expected_end = offset
                    .saturating_add(requested_limit)
                    .min(usize::try_from(sp.total_count).unwrap_or(usize::MAX));
                if sp.truncated
                    && offset > 0
                    && sp.rows.len() < expected_end
                    && plan.stages.is_empty()
                {
                    if sp.cold_stats.truncated {
                        cold_truncated = true;
                    }
                    if deep_offset_page_is_empty(offset, requested_limit, sp.total_count) {
                        (
                            Vec::new(),
                            sp.total_count,
                            None,
                            "deep_offset_past_end".to_string(),
                            sp.rows_scanned,
                            None,
                            sp.histogram,
                            sp.cold_stats,
                        )
                    } else {
                        let fallback_duckdb_cfg = acquire_duckdb_cfg(&mut duckdb_lease)?;
                        let push_res = execute_duckdb_deep_page_raw_federated(
                            &plan.scan_filter,
                            active_hot,
                            &visible_cold_segments,
                            Some(&cold_store),
                            Some(&cache_dir),
                            rbac,
                            scope,
                            fallback_duckdb_cfg,
                            now_ms,
                            start_ms,
                            end_ms,
                            compiled.class_uid_hint.or(plan.class_uid_hint),
                            offset,
                            requested_limit,
                            cancel,
                            lane,
                            progress.map(|p| Arc::clone(&p.query_telemetry)),
                        )
                        .map_err(|err| map_nano_execution_error(err, cancel))?;
                        let mut page_rows = push_res.rows;
                        page_rows.truncate(requested_limit);
                        if push_res.cold_stats.truncated {
                            cold_truncated = true;
                        }
                        if push_res.truncated && page_rows.len() < requested_limit {
                            response_warnings.push(QueryWarningOutput {
                                severity: "warning".to_string(),
                                code: "RESULT_BYTES_TRUNCATED".to_string(),
                                message: format!(
                                    "Query results exceeded the engine result byte cap and were truncated to {} rows",
                                    page_rows.len()
                                ),
                                suggestion: Some(
                                    "Use a smaller page limit, project fewer columns with `| table`, or run a background job".to_string(),
                                ),
                                impact: Some(format!(
                                    "Truncated returned page to {} rows",
                                    page_rows.len()
                                )),
                            });
                        }
                        (
                            page_rows,
                            sp.total_count,
                            None,
                            format!("{}+deep_offset_fallback", push_res.executed_gear),
                            push_res.rows_scanned,
                            Some(push_res.generated_sql),
                            sp.histogram,
                            push_res.cold_stats,
                        )
                    }
                } else {
                    if sp.truncated || sp.bytes_truncated || sp.cold_stats.truncated {
                        cold_truncated = true;
                    }
                    let sp_row_count = sp.rows.len();
                    if sp.ranking_incomplete_byte_cap {
                        response_warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "RANKING_INCOMPLETE_BYTE_CAP".to_string(),
                            message: "Cold-tier top-K scan hit the result byte cap before scanning all overlapping cold files; newer matching rows in unscanned cold files may outrank returned results".to_string(),
                            suggestion: Some(
                                "Narrow the time range, project fewer columns with `| table`, or increase the result byte budget".to_string(),
                            ),
                            impact: Some(
                                "Returned top-K ranking cannot be certified complete across unscanned overlapping cold files".to_string(),
                            ),
                        });
                    }
                    if sp.bytes_truncated {
                        response_warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "RESULT_BYTES_TRUNCATED".to_string(),
                            message: format!(
                                "Query output exceeded the engine result byte cap ({sp_row_count} rows); results were truncated"
                            ),
                            suggestion: Some(
                                "Use pagination (offset/limit), a tighter time range, or project fewer columns with `| table`"
                                    .to_string(),
                            ),
                            impact: Some(format!("Truncated output to {sp_row_count} rows")),
                        });
                    } else if sp.truncated {
                        response_warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "RESULT_LIMIT_TRUNCATED".to_string(),
                            message: format!(
                                "Query output exceeded the engine result cap ({sp_row_count} rows); results were truncated"
                            ),
                            suggestion: Some(
                                "Use pagination (offset/limit), a tighter time range, or project fewer columns with `| table`"
                                    .to_string(),
                            ),
                            impact: Some(format!("Truncated output to {sp_row_count} rows")),
                        });
                    } else if req.limit.is_some_and(|l| l > max_lane_limit)
                        && sp.total_count.saturating_sub(offset as u64) > requested_limit as u64
                    {
                        response_warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "RESULT_LIMIT_TRUNCATED".to_string(),
                            message: format!(
                                "Requested row limit exceeded the lane maximum of {max_lane_limit} rows; results were truncated"
                            ),
                            suggestion: Some(
                                "Use pagination (offset/limit), a tighter time range, or an async background job for larger exports"
                                    .to_string(),
                            ),
                            impact: Some(format!("Truncated output to {max_lane_limit} rows")),
                        });
                    }
                    let has_single_pass_projection = single_pass_table_cols
                        .as_ref()
                        .is_some_and(|cols| !cols.is_empty());
                    let has_timestamp_col = sp.columns.iter().any(|c| c == "timestamp");
                    let page_rows: Vec<Value> = sp
                        .rows
                        .into_iter()
                        .skip(offset)
                        .take(requested_limit)
                        .map(|mut row| {
                            if has_single_pass_projection && !has_timestamp_col {
                                normalize_table_projection_time(&mut row);
                            }
                            row
                        })
                        .collect();
                    let col_order = if (compiled.display_type == DisplayType::Table
                        || has_single_pass_projection)
                        && !sp.columns.is_empty()
                    {
                        Some(super::fields::normalize_ui_column_order(sp.columns))
                    } else {
                        None
                    };
                    (
                        page_rows,
                        sp.total_count,
                        col_order,
                        sp.executed_gear,
                        sp.rows_scanned,
                        Some(sp.generated_sql),
                        sp.histogram,
                        sp.cold_stats,
                    )
                }
            } else {
                let duckdb_cfg = acquire_duckdb_cfg(&mut duckdb_lease)?;
                let active_hot = materialize_hot_readers_once(&mut materialized_hot, &active_hot_live, visible_cold_empty, &mut hot_open_failures, cancel)?;
                let has_post_filter_stage = plan.stages.iter().any(|s| {
                    matches!(
                        s,
                        PipeStage::Where(_)
                            | PipeStage::Dedup { .. }
                            | PipeStage::Join { .. }
                            | PipeStage::AsofJoin { .. }
                    ) || matches!(s, PipeStage::Prevalence { conditions, .. } if !conditions.is_empty())
                });

                let has_table_stage = plan
                    .stages
                    .iter()
                    .any(|s| matches!(s, PipeStage::Table(_)));
                let mut stages = plan.stages.clone();
                if !compiled.has_explicit_sort && !compiled.has_explicit_limit && !has_table_stage {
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
                }
                if !compiled.has_explicit_limit {
                    stages.push(PipeStage::Head(fetch_k));
                }

                let mut exec_plan = optimize_plan(NplPlan {
                    search: plan.scan_filter.clone(),
                    stages,
                });
                exec_plan.prevalence_reference_ms = plan.prevalence_reference_ms;
                ensure_identity_cols(&mut exec_plan);
                if slim_rows {
                    super::backend::project_table_view_columns(&mut exec_plan);
                }

                let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                let (qres, _st, cstats) = execute_federated_plan_with_config_and_pool_cancel(
                    self.engine_for_lane(lane),
                    &exec_plan,
                    active_hot,
                    &visible_cold_segments,
                    Some(&cold_store),
                    &cache_dir,
                    rbac,
                    &duckdb_cfg,
                    lane.cold_parquet_pool(),
                    fed_cancel.as_ref().map(|(c, _)| c),
                )
                .map_err(|e| map_nano_execution_error(e, cancel))?;
                let first_pass_truncated = cstats.truncated || qres.truncated;
                if cstats.truncated {
                    cold_truncated = true;
                }
                drop(qres.arrow_batches);

                // When all matching rows already fit inside `fetch_k` (no truncation!), derive
                // exact total and histogram directly from `qres.rows` instead of scanning cold
                // Parquet a 2nd/3rd time!
                let all_matched_in_first_pass = !has_post_filter_stage
                    && !compiled.has_explicit_limit
                    && offset == 0
                    && !qres.truncated
                    && !cstats.truncated
                    && qres.rows.len() < fetch_k;

                let (hist_opt, hist_total) = if want_histogram {
                    if all_matched_in_first_pass && hist_matches_scan {
                        let vals: Vec<Value> = qres
                            .rows
                            .iter()
                            .filter_map(|r| {
                                r.get("event_time_ms").map(|ts| {
                                    serde_json::json!({ "event_time_ms": ts })
                                })
                            })
                            .collect();
                        (
                            Some(compute_histogram_from_values(&vals, start_ms, end_ms)),
                            Some(qres.rows.len() as u64),
                        )
                    } else {
                        let hist_filter = if had_in_subsearch || req.query.is_empty() {
                            plan.scan_filter.clone()
                        } else {
                            build_scan_filter_only(&req.query, Some(effective_time_range), now_ms)
                                .unwrap_or_else(|_| plan.scan_filter.clone())
                        };
                        let span_ms = choose_federated_histogram_span_ms(
                            active_hot,
                            &visible_cold_segments,
                            start_ms,
                            end_ms,
                        );
                        let hist_plan = optimize_plan(NplPlan {
                            search: hist_filter,
                            stages: vec![PipeStage::Timechart {
                                span_ms,
                                aggs: vec![AggSpec {
                                    func: AggFunc::Count,
                                    alias: "count".to_string(),
                                }],
                                by: Vec::new(),
                            }],
                        });
                        let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                        let (hres, _, hist_cstats) = execute_federated_plan_with_config_and_pool_cancel(
                            self.engine_for_lane(lane),
                            &hist_plan,
                            active_hot,
                            &visible_cold_segments,
                            Some(&cold_store),
                            &cache_dir,
                            rbac,
                            &duckdb_cfg,
                            lane.cold_parquet_pool(),
                            fed_cancel.as_ref().map(|(c, _)| c),
                        )
                        .map_err(|e| map_nano_execution_error(e, cancel))?;
                        if hist_cstats.truncated || hres.truncated {
                            cold_truncated = true;
                        }
                        let (buckets, sum) = rows_to_histogram_buckets(hres.rows);
                        let buckets = super::backend::fill_histogram_gaps_ms(
                            buckets, start_ms, end_ms, span_ms,
                        );
                        (Some(buckets), Some(sum))
                    }
                } else {
                    (None, None)
                };

                let exact_total = if !has_post_filter_stage {
                    if let Some(ht) = hist_total.filter(|_| hist_matches_scan) {
                        Some(ht)
                    } else if all_matched_in_first_pass {
                        Some(qres.rows.len() as u64)
                    } else {
                        let count_plan = optimize_plan(NplPlan {
                            search: plan.scan_filter.clone(),
                            stages: vec![PipeStage::Stats {
                                aggs: vec![AggSpec {
                                    func: AggFunc::Count,
                                    alias: "count".to_string(),
                                }],
                                by: Vec::new(),
                            }],
                        });
                        let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                        let (cres, _, cnt_cstats) = execute_federated_plan_with_config_and_pool_cancel(
                            self.engine_for_lane(lane),
                            &count_plan,
                            active_hot,
                            &visible_cold_segments,
                            Some(&cold_store),
                            &cache_dir,
                            rbac,
                            &duckdb_cfg,
                            lane.cold_parquet_pool(),
                            fed_cancel.as_ref().map(|(c, _)| c),
                        )
                        .map_err(|e| map_nano_execution_error(e, cancel))?;
                        if cnt_cstats.truncated || cres.truncated {
                            cold_truncated = true;
                        }
                        Some(
                            cres.rows
                                .first()
                                .and_then(|r| r.get("count"))
                                .and_then(json_to_u64)
                                .unwrap_or(0),
                        )
                    }
                } else {
                    None
                };

                let total_rows_before_page = if let Some(exact) = exact_total {
                    if compiled.has_explicit_limit {
                        let explicit_cap = plan
                            .stages
                            .iter()
                            .filter_map(|s| match s {
                                PipeStage::Head(n) => Some(*n as u64),
                                _ => None,
                            })
                            .min()
                            .unwrap_or(exact);
                        exact.min(explicit_cap)
                    } else {
                        exact
                    }
                } else {
                    qres.rows.len() as u64
                };
                let expected_end = offset
                    .saturating_add(requested_limit)
                    .min(usize::try_from(total_rows_before_page).unwrap_or(usize::MAX));
                if first_pass_truncated
                    && offset > 0
                    && qres.rows.len() < expected_end
                    && !compiled.has_explicit_sort
                    && !compiled.has_explicit_limit
                    && plan.stages.is_empty()
                {
                    let fallback_scanned = qres.rows_scanned;
                    drop(qres.rows);
                    if deep_offset_page_is_empty(offset, requested_limit, total_rows_before_page) {
                        (
                            Vec::new(),
                            total_rows_before_page,
                            None,
                            "deep_offset_past_end".to_string(),
                            fallback_scanned,
                            None,
                            hist_opt,
                            cstats,
                        )
                    } else {
                        let push_res = execute_duckdb_deep_page_raw_federated(
                            &plan.scan_filter,
                            active_hot,
                            &visible_cold_segments,
                            Some(&cold_store),
                            Some(&cache_dir),
                            rbac,
                            scope,
                            duckdb_cfg,
                            now_ms,
                            start_ms,
                            end_ms,
                            compiled.class_uid_hint.or(plan.class_uid_hint),
                            offset,
                            requested_limit,
                            cancel,
                            lane,
                            progress.map(|p| Arc::clone(&p.query_telemetry)),
                        )
                        .map_err(|err| map_nano_execution_error(err, cancel))?;
                        let mut page_rows = push_res.rows;
                        page_rows.truncate(requested_limit);
                        if push_res.cold_stats.truncated {
                            cold_truncated = true;
                        }
                        if push_res.truncated && page_rows.len() < requested_limit {
                            response_warnings.push(QueryWarningOutput {
                                severity: "warning".to_string(),
                                code: "RESULT_BYTES_TRUNCATED".to_string(),
                                message: format!(
                                    "Query results exceeded the engine result byte cap and were truncated to {} rows",
                                    page_rows.len()
                                ),
                                suggestion: Some(
                                    "Use a smaller page limit, project fewer columns with `| table`, or run a background job".to_string(),
                                ),
                                impact: Some(format!(
                                    "Truncated returned page to {} rows",
                                    page_rows.len()
                                )),
                            });
                        }
                        (
                            page_rows,
                            total_rows_before_page,
                            None,
                            format!("{}+deep_offset_fallback", push_res.executed_gear),
                            push_res.rows_scanned,
                            Some(push_res.generated_sql),
                            hist_opt,
                            push_res.cold_stats,
                        )
                    }
                } else {
                    if first_pass_truncated {
                        cold_truncated = true;
                    }
                    if req.limit.is_some_and(|l| l > max_lane_limit)
                        && total_rows_before_page.saturating_sub(offset as u64)
                            > requested_limit as u64
                    {
                        response_warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "RESULT_LIMIT_TRUNCATED".to_string(),
                            message: format!(
                                "Requested row limit exceeded the lane maximum of {max_lane_limit} rows; results were truncated"
                            ),
                            suggestion: Some(
                                "Use pagination (offset/limit), a tighter time range, or an async background job for larger exports"
                                    .to_string(),
                            ),
                            impact: Some(format!("Truncated output to {max_lane_limit} rows")),
                        });
                    }

                    let is_table_projection =
                        plan.stages.iter().any(|s| matches!(s, PipeStage::Table(_)));
                    let id_explicitly_removed = !is_table_projection
                        && super::backend::plan_stages_drop_or_rename_id(&plan.stages);
                    let has_timestamp_col = qres.columns.iter().any(|c| c == "timestamp");
                    let page_rows: Vec<Value> = qres
                        .rows
                        .into_iter()
                        .skip(offset)
                        .take(requested_limit)
                        .map(|row| {
                            if is_table_projection {
                                let mut val = format_ocsf_row_for_ui_owned(row, false);
                                if !has_timestamp_col {
                                    normalize_table_projection_time(&mut val);
                                }
                                val
                            } else {
                                let had_id_key = row.contains_key("_id") || row.contains_key("id");
                                let raw_id = row
                                    .get("_id")
                                    .or_else(|| row.get("id"))
                                    .and_then(Value::as_str)
                                    .map(str::to_string);
                                let mut val = format_ocsf_row_for_ui_owned(row, true);
                                if id_explicitly_removed && !had_id_key {
                                    if let Some(obj) = val.as_object_mut() {
                                        obj.remove("id");
                                    }
                                } else if let Some(ref id_str) = raw_id {
                                    ensure_uuid_id_str_on_row(id_str, &mut val);
                                }
                                val
                            }
                        })
                        .collect();

                    let col_order = if (compiled.display_type == DisplayType::Table
                        || is_table_projection)
                        && !qres.columns.is_empty()
                    {
                        Some(super::fields::normalize_ui_column_order(qres.columns))
                    } else {
                        None
                    };

                    (
                        page_rows,
                        total_rows_before_page,
                        col_order,
                        qres.executed_gear,
                        qres.rows_scanned,
                        qres.generated_sql,
                        hist_opt,
                        cstats,
                    )
                }
            }
        } else {
            // T3.3: Pure-Rust Native Gear-1 Cold-Tier Parquet execution for grouped/global
            // aggregations (`stats`, `timechart`, `top`, `rare` + trailing `where`/`eval`/`sort`/`head`).
            let mut cold_gear1_agg_result = None;
            if cold_parquet_gear1_enabled() && plan_eligible_for_cold_parquet_gear1(plan) {
                let cold_cfg = ColdGear1Config {
                    result_limit: self.engine_for_lane(lane).result_limit(),
                    fail_closed_on_partial_outage: false,
                    query_telemetry: progress.map(|p| Arc::clone(&p.query_telemetry)),
                    ..Default::default()
                };
                let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                let cancel_ctx = fed_cancel.as_ref().map(|(c, _)| c.query_cancel_ctx());
                match execute_federated_cold_parquet_gear1_over_live_segments(
                    Some(self.engine_for_lane(lane)),
                    plan,
                    &active_hot_live,
                    &visible_cold_segments,
                    Some(&cold_store),
                    &cold_lru_cache,
                    rbac,
                    class_uid_set.as_ref(),
                    (start_ms, end_ms),
                    None,
                    &cold_cfg,
                    cancel_ctx,
                )
                .map_err(|e| map_cold_gear1_error(e, cancel))?
                {
                    ColdGear1Outcome::Completed {
                        result,
                        telemetry,
                        ..
                    } => {
                        if result.truncated || telemetry.cold_stats.truncated {
                            cold_truncated = true;
                        }
                        telemetry_open_failures = telemetry_open_failures
                            .saturating_add(telemetry.hot_open_failures.failed);
                        hot_open_failures.merge(&telemetry.hot_open_failures);
                        push_cold_degraded_warnings(&mut response_warnings, &telemetry);
                        let total_rows = result.table.rows.len() as u64;
                        let offset = req.offset.unwrap_or(0);
                        let limit_opt = if !compiled.has_explicit_limit {
                            Some(req.limit.unwrap_or(max_lane_limit).min(max_lane_limit))
                        } else {
                            None
                        };
                        let lane_capped_request = req.limit.is_none_or(|l| l > max_lane_limit);
                        let rows_after_offset = (total_rows as usize).saturating_sub(offset);
                        if let Some(cap) = limit_opt {
                            if lane_capped_request && rows_after_offset > cap && !result.truncated {
                                response_warnings.push(QueryWarningOutput {
                                    severity: "warning".to_string(),
                                    code: "RESULT_LIMIT_TRUNCATED".to_string(),
                                    message: format!(
                                        "Aggregation output exceeded the lane limit ({cap} rows); results were truncated"
                                    ),
                                    suggestion: Some(
                                        "Use pagination (offset/limit), a tighter time range, or an async background job for larger exports"
                                            .to_string(),
                                    ),
                                    impact: Some(format!("Truncated output to {cap} rows")),
                                });
                            }
                        }
                        let col_order = (!result.table.columns.is_empty()).then(|| {
                            super::fields::normalize_ui_id_column_order(
                                result.table.columns.clone(),
                            )
                        });
                        let is_timechart = compiled.display_type == DisplayType::Timechart;
                        let (rows, byte_truncated) = format_columnar_table_for_ui_bounded(
                            result.table,
                            offset,
                            limit_opt,
                            false,
                            is_timechart,
                            result_byte_cap,
                        );
                        if byte_truncated {
                            response_warnings.push(QueryWarningOutput {
                                severity: "warning".to_string(),
                                code: "RESULT_BYTES_TRUNCATED".to_string(),
                                message: format!(
                                    "Aggregation output exceeded the {} MiB JSON payload cap and was truncated to {} rows",
                                    result_byte_cap.unwrap_or(0) / (1024 * 1024),
                                    rows.len()
                                ),
                                suggestion: Some(
                                    "Add `| sort ... | head N`, project fewer columns, or use an async background job"
                                        .to_string(),
                                ),
                                impact: Some(format!("Truncated returned page to {} rows", rows.len())),
                            });
                        }
                        cold_gear1_agg_result = Some((
                            rows,
                            total_rows,
                            col_order,
                            result.executed_gear,
                            result.rows_scanned,
                            result.generated_sql,
                            None,
                            telemetry.cold_stats,
                        ));
                    }
                    ColdGear1Outcome::FallbackToDuckDb { reason } => {
                        tracing::debug!(
                            reason,
                            "T3.3 cold Parquet Gear-1 fell back to federated DuckDB (agg)"
                        );
                    }
                }
            }

            if let Some(fast) = cold_gear1_agg_result {
                fast
            } else {
                let duckdb_cfg = acquire_duckdb_cfg(&mut duckdb_lease)?;
                let active_hot = materialize_hot_readers_once(&mut materialized_hot, &active_hot_live, visible_cold_empty, &mut hot_open_failures, cancel)?;
                let fed_cancel = super::duckdb_pushdown::make_federated_cancel(cancel);
                let (qres, _st, cstats) = execute_federated_plan_with_config_and_pool_cancel(
                    self.engine_for_lane(lane),
                    plan,
                    active_hot,
                    &visible_cold_segments,
                    Some(&cold_store),
                    &cache_dir,
                    rbac,
                    &duckdb_cfg,
                    lane.cold_parquet_pool(),
                    fed_cancel.as_ref().map(|(c, _)| c),
                )
                .map_err(|e| map_nano_execution_error(e, cancel))?;
                if cstats.truncated || qres.truncated {
                    cold_truncated = true;
                }
                drop(qres.arrow_batches);

                let total_rows = qres.rows.len() as u64;
                let offset = req.offset.unwrap_or(0);
                let limit_opt = if !compiled.has_explicit_limit {
                    Some(req.limit.unwrap_or(max_lane_limit).min(max_lane_limit))
                } else {
                    None
                };
                let lane_capped_request = req.limit.is_none_or(|l| l > max_lane_limit);
                let rows_after_offset = (total_rows as usize).saturating_sub(offset);
                if let Some(cap) = limit_opt {
                    if lane_capped_request && rows_after_offset > cap && !qres.truncated {
                        response_warnings.push(QueryWarningOutput {
                            severity: "warning".to_string(),
                            code: "RESULT_LIMIT_TRUNCATED".to_string(),
                            message: format!(
                                "Aggregation output exceeded the lane limit ({cap} rows); results were truncated"
                            ),
                            suggestion: Some(
                                "Use pagination (offset/limit), a tighter time range, or an async background job for larger exports"
                                    .to_string(),
                            ),
                            impact: Some(format!("Truncated output to {cap} rows")),
                        });
                    }
                }
                let slice_iter = qres.rows.into_iter().skip(offset);
                let sliced: Vec<BTreeMap<String, Value>> = match limit_opt {
                    Some(cap) => slice_iter.take(cap).collect(),
                    None => slice_iter.collect(),
                };

                let is_timechart = compiled.display_type == DisplayType::Timechart;
                let rows: Vec<Value> = sliced
                    .into_iter()
                    .map(|row| {
                        let bucket_ms = if is_timechart {
                            row.get("_time_bucket_ms").and_then(json_to_i64)
                        } else {
                            None
                        };
                        let mut val = format_ocsf_row_for_ui_owned(row, false);
                        if let Some(ms) = bucket_ms {
                            ensure_timechart_iso_ms(ms, &mut val);
                        }
                        val
                    })
                    .collect();

                let col_order = if !qres.columns.is_empty() {
                    Some(super::fields::normalize_ui_id_column_order(qres.columns))
                } else {
                    None
                };

                (
                    rows,
                    total_rows,
                    col_order,
                    qres.executed_gear,
                    qres.rows_scanned,
                    qres.generated_sql,
                    None,
                    cstats,
                )
            }
        };

        // Some of the plans above read whole rows (single-pass and deep pages).
        if slim_rows {
            super::backend::retain_table_view_columns(&mut formatted_rows, plan);
        }

        let all_scan_hot_failed = hot_open_failures.failed > 0
            && hot_open_failures.opened == 0
            && visible_cold_segments.is_empty()
            && executed_gear != nano_spool::query::EXECUTED_GEAR_HEADER_ONLY;
        if all_scan_hot_failed {
            let sample = if hot_open_failures.failed_segment_ids.is_empty() {
                String::new()
            } else {
                format!(" (e.g. {})", hot_open_failures.failed_segment_ids.join(", "))
            };
            return Err(SearchError::InternalError(format!(
                "Segment storage unavailable: all {} matching hot segment(s) failed to open during federated search{sample}",
                hot_open_failures.failed
            )));
        }
        let mut combined_hot_failures = hot_open_failures;
        combined_hot_failures.merge(&scope_2004_failures);
        if combined_hot_failures.failed > 0 {
            let sample = if combined_hot_failures.failed_segment_ids.is_empty() {
                String::new()
            } else {
                format!(
                    " (e.g. {})",
                    combined_hot_failures.failed_segment_ids.join(", ")
                )
            };
            response_warnings.push(QueryWarningOutput {
                severity: "warning".to_string(),
                code: "PARTIAL_RESULTS_DEGRADED".to_string(),
                message: format!(
                    "Skipped {} unreadable or unavailable hot segment(s) during federated search{sample}; results may be incomplete",
                    combined_hot_failures.failed
                ),
                suggestion: Some(
                    "Check object-store connectivity and compactor health, then retry the query"
                        .to_string(),
                ),
                impact: Some(format!(
                    "{} matching hot segment(s) could not be opened",
                    combined_hot_failures.failed
                )),
            });
        }

        // WS3 P1-1: Propagate cold-tier row/memory ceiling truncation from ANY federated branch
        // (`ColdQueryStats.truncated` / `QueryResult.truncated`) so analysts and detections never
        // mistake truncated cold `stats`/raw results for exact complete totals!
        if cold_truncated || cold_stats.truncated {
            if !response_warnings
                .iter()
                .any(|w| w.code == "COLD_RESULTS_TRUNCATED")
            {
                response_warnings.push(QueryWarningOutput {
                    severity: "warning".to_string(),
                    code: "COLD_RESULTS_TRUNCATED".to_string(),
                    message: "Cold-tier Parquet scan hit its safety row or memory cap; federated results or aggregations may be incomplete".to_string(),
                    suggestion: Some(
                        "Narrow the time range or add selective promoted-field filters before aggregating".to_string(),
                    ),
                    impact: Some(
                        "Some cold Parquet rows exceeded the bounded scan cap and were excluded".to_string(),
                    ),
                });
            }
        }

        if let Some(cap) = result_byte_cap {
            enforce_result_json_byte_cap(&mut formatted_rows, cap, &mut response_warnings);
        }

        if let Some(tracker) = progress {
            let decompressed: u64 = visible_cold_segments
                .iter()
                .map(|c| c.raw_wire_bytes)
                .sum::<u64>()
                .saturating_add(active_hot_live.iter().map(|s| s.meta().raw_wire_bytes).sum());
            tracker.set_progress(total_stripes, rows_scanned as u64, decompressed);
        }

        let fields = if !req.skip_field_stats && !formatted_rows.is_empty() {
            let mut stats = FieldStatistics::new();
            for row in &formatted_rows {
                stats.process_row(row);
            }
            stats.get_field_info(5)
        } else {
            Vec::new()
        };

        let generated_sql = if req.include_sql.unwrap_or(false) {
            let mut note = format!(
                "-- nano-ocsf executed_gear={executed_gear} hot_segments={} cold_segments_read={} cold_cache_hits={} cold_pruned_rbac={} rows_scanned={rows_scanned}",
                active_hot_live.len(),
                cold_stats.cold_segments_read,
                cold_stats.cold_cache_hits,
                cold_stats.cold_segments_pruned_rbac,
            );
            if !compiled.duckdb_stages.is_empty() {
                note.push_str(&format!(
                    " duckdb_pushdown_stages={}",
                    compiled.duckdb_stages.len()
                ));
            }
            if let Some(sql) = duckdb_sql {
                note.push('\n');
                note.push_str(&sql);
            }
            Some(DisplaySql::for_scope(note, scope))
        } else {
            None
        };

        let warnings = (!response_warnings.is_empty()).then_some(response_warnings);
        let truncated =
            nanosiem_core::search::compute_truncated_from_warnings(warnings.as_deref());
        let attempt_hot_open_failures =
            combined_hot_failures.failed.saturating_add(telemetry_open_failures);
        Ok((
            SearchResponse {
                results: formatted_rows,
                total_count,
                execution_time_ms: started.elapsed().as_millis() as u64,
                server_wall_ms: None,
                queue_wait_ms: Some(0),
                fields,
                generated_sql,
                histogram,
                warnings,
                cost_score: None,
                display_type: Some(compiled.display_type),
                column_order,
                truncated,
                deep_scan: None,
            },
            attempt_hot_open_failures,
        ))
            })();

            let should_try_refresh = attempt == 0
                && self.has_multi_vm_catalog()
                && !cancel.is_some_and(AgentLaneCancelToken::is_cancelled);
            match attempt_res {
                Ok((resp, open_failures)) => {
                    if open_failures > 0 && should_try_refresh {
                        let (fresh_snap, fresh_pinned_hot) =
                            self.force_refresh_metadata_snapshot_pinned();
                        let view_moved = fresh_snap.generation != snap.generation
                            || fresh_pinned_hot.as_ref().map(|p| p.view_version)
                                != pinned_hot.as_ref().map(|p| p.view_version);
                        if view_moved {
                            tracing::info!(
                                old_generation = snap.generation,
                                new_generation = fresh_snap.generation,
                                open_failures,
                                "Refreshing Multi-VM hot+cold catalog after lazy hot segment open miss during federated search"
                            );
                            let fresh_rbac = self.rbac_for_scope_and_tenant(
                                scope,
                                &fresh_snap,
                                initial_rbac.tenant_id.as_deref(),
                            );
                            owned_snap = Some(fresh_snap);
                            owned_pinned = Some(fresh_pinned_hot);
                            owned_rbac = Some(fresh_rbac);
                            continue;
                        }
                    }
                    return Ok(resp);
                }
                Err(err) => {
                    if should_try_refresh && is_hot_open_failure_error(&err) {
                        let (fresh_snap, fresh_pinned_hot) =
                            self.force_refresh_metadata_snapshot_pinned();
                        let view_moved = fresh_snap.generation != snap.generation
                            || fresh_pinned_hot.as_ref().map(|p| p.view_version)
                                != pinned_hot.as_ref().map(|p| p.view_version);
                        if view_moved {
                            tracing::info!(
                                old_generation = snap.generation,
                                new_generation = fresh_snap.generation,
                                error = %err,
                                "Refreshing Multi-VM hot+cold catalog after federated hot segment open outage"
                            );
                            let fresh_rbac = self.rbac_for_scope_and_tenant(
                                scope,
                                &fresh_snap,
                                initial_rbac.tenant_id.as_deref(),
                            );
                            owned_snap = Some(fresh_snap);
                            owned_pinned = Some(fresh_pinned_hot);
                            owned_rbac = Some(fresh_rbac);
                            continue;
                        }
                    }
                    return Err(err);
                }
            }
        }
        unreachable!("federated search retry loop always returns on attempt 0 or 1")
    }
}

fn ensure_identity_cols(plan: &mut OptimizedNplPlan) {
    if !plan.select_all_fields {
        return;
    }
    for col in ["_id", "event_time_ms", "class_uid", "source_type"] {
        plan.required_columns.insert(col.to_string());
        plan.pre_join_columns.insert(col.to_string());
    }
}

fn ensure_uuid_id_str_on_row(raw_id: &str, ui_val: &mut Value) {
    let Some(obj) = ui_val.as_object_mut() else {
        return;
    };
    let existing_is_uuid = obj
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok());
    if existing_is_uuid {
        return;
    }
    if let Ok(u) = uuid::Uuid::parse_str(raw_id.trim()) {
        obj.insert("id".to_string(), Value::String(u.to_string()));
    }
}

fn ensure_timechart_iso_ms(ms: i64, ui_val: &mut Value) {
    let Some(obj) = ui_val.as_object_mut() else {
        return;
    };
    if let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ms) {
        let iso = dt.to_rfc3339();
        obj.entry("time".to_string())
            .or_insert_with(|| Value::String(iso.clone()));
        obj.entry("_time".to_string())
            .or_insert_with(|| Value::String(iso));
    }
}

/// Mirror `backend.rs`'s `normalize_table_time` for explicit `| table` projections:
/// when `| table timestamp, ...` projects `event_time_ms` without an explicit `timestamp`
/// column, rewrite `event_time_ms` to RFC3339 `timestamp` matching `normalize_ui_column_order`,
/// without ever synthesizing raw-event fields (`class_uid: 0`, `id: ""`, `1970-01-01`).
fn normalize_table_projection_time(ui_val: &mut Value) {
    let Some(obj) = ui_val.as_object_mut() else {
        return;
    };
    if obj.contains_key("timestamp") {
        return;
    }
    if let Some(ms) = obj.get("event_time_ms").and_then(json_to_i64) {
        obj.remove("event_time_ms");
        obj.insert(
            "timestamp".to_string(),
            Value::String(super::fields::format_epoch_ms_rfc3339(ms)),
        );
    }
}

fn choose_federated_histogram_span_ms(
    hot_segs: &[Arc<SegmentReader>],
    cold_segs: &[ColdSegmentRef],
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> i64 {
    choose_federated_histogram_span_ms_from_metas(
        hot_segs.iter().map(|s| s.meta()),
        cold_segs,
        start_ms,
        end_ms,
    )
}

fn choose_federated_histogram_span_ms_live(
    hot_segs: &[Arc<LiveSegment>],
    cold_segs: &[ColdSegmentRef],
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> i64 {
    choose_federated_histogram_span_ms_from_metas(
        hot_segs.iter().map(|s| s.meta()),
        cold_segs,
        start_ms,
        end_ms,
    )
}

fn choose_federated_histogram_span_ms_from_metas<'a>(
    hot_metas: impl Iterator<Item = &'a nano_spool::types::SegmentMeta>,
    cold_segs: &[ColdSegmentRef],
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> i64 {
    let mut seg_min: Option<i64> = None;
    let mut seg_max: Option<i64> = None;
    for m in hot_metas {
        seg_min = Some(seg_min.map_or(m.min_event_time_ms, |v| v.min(m.min_event_time_ms)));
        seg_max = Some(seg_max.map_or(m.max_event_time_ms, |v| v.max(m.max_event_time_ms)));
    }
    for c in cold_segs {
        seg_min = Some(seg_min.map_or(c.min_event_time_ms, |v| v.min(c.min_event_time_ms)));
        seg_max = Some(seg_max.map_or(c.max_event_time_ms, |v| v.max(c.max_event_time_ms)));
    }

    const ONE_DAY_MS: i64 = 86_400_000;
    let req_span = match (start_ms, end_ms) {
        (Some(s), Some(e)) if e > s => Some(e - s),
        _ => None,
    };
    let data_span = match (seg_min, seg_max) {
        (Some(s), Some(e)) if e >= s => Some((e - s).max(60_000)),
        _ => None,
    };
    let effective_span = match (req_span, data_span) {
        (Some(req), Some(data)) if req > 30 * ONE_DAY_MS => data,
        (Some(req), _) => req,
        (None, Some(data)) => data,
        (None, None) => 3_600_000,
    };

    if effective_span <= 3_600_000 {
        60_000
    } else if effective_span <= 6 * 3_600_000 {
        300_000
    } else if effective_span <= ONE_DAY_MS {
        900_000
    } else if effective_span <= 7 * ONE_DAY_MS {
        3_600_000
    } else {
        ONE_DAY_MS
    }
}

fn rows_to_histogram_buckets(rows: Vec<BTreeMap<String, Value>>) -> (Vec<HistogramBucket>, u64) {
    let mut total = 0u64;
    let mut buckets = Vec::with_capacity(rows.len());
    for row in rows {
        let count = row.get("count").and_then(json_to_u64).unwrap_or(0);
        total = total.saturating_add(count);
        if let Some(ts_ms) = row.get("_time_bucket_ms").and_then(json_to_i64) {
            if let Some(dt) = DateTime::<Utc>::from_timestamp_millis(ts_ms) {
                buckets.push(HistogramBucket { time: dt, count });
            }
        }
    }
    buckets.sort_by_key(|b| b.time);
    (buckets, total)
}

fn compute_histogram_from_values(
    rows: &[Value],
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> Vec<HistogramBucket> {
    let mut timestamps = Vec::with_capacity(rows.len());
    let mut min_ts: Option<i64> = None;
    let mut max_ts: Option<i64> = None;
    for row in rows {
        if let Some(ts) = extract_row_timestamp_ms(row) {
            min_ts = Some(min_ts.map_or(ts, |m| m.min(ts)));
            max_ts = Some(max_ts.map_or(ts, |m| m.max(ts)));
            timestamps.push(ts);
        }
    }
    const ONE_DAY_MS: i64 = 86_400_000;
    let req_span = match (start_ms, end_ms) {
        (Some(s), Some(e)) if e > s => Some(e - s),
        _ => None,
    };
    let data_span = match (min_ts, max_ts) {
        (Some(s), Some(e)) if e >= s => Some((e - s).max(60_000)),
        _ => None,
    };
    let effective_span = match (req_span, data_span) {
        (Some(r), Some(d)) if r > 30 * ONE_DAY_MS => d,
        (Some(r), _) => r,
        (None, Some(d)) => d,
        (None, None) => 3_600_000,
    };
    let span_ms = if effective_span <= 3_600_000 {
        60_000
    } else if effective_span <= 6 * 3_600_000 {
        300_000
    } else if effective_span <= ONE_DAY_MS {
        900_000
    } else if effective_span <= 7 * ONE_DAY_MS {
        3_600_000
    } else {
        ONE_DAY_MS
    };
    if timestamps.is_empty() {
        return super::backend::fill_histogram_gaps_ms(Vec::new(), start_ms, end_ms, span_ms);
    }
    let mut counts: BTreeMap<i64, u64> = BTreeMap::new();
    for ts in timestamps {
        let bucket = ts.div_euclid(span_ms) * span_ms;
        *counts.entry(bucket).or_insert(0) += 1;
    }
    let raw: Vec<HistogramBucket> = counts
        .into_iter()
        .filter_map(|(ts, count)| {
            DateTime::<Utc>::from_timestamp_millis(ts).map(|time| HistogramBucket { time, count })
        })
        .collect();
    super::backend::fill_histogram_gaps_ms(raw, start_ms, end_ms, span_ms)
}

fn json_to_u64(v: &Value) -> Option<u64> {
    v.as_u64()
        .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
        .or_else(|| v.as_f64().map(|f| f.max(0.0).round() as u64))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

fn json_to_i64(v: &Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_u64().and_then(|n| i64::try_from(n).ok()))
        .or_else(|| v.as_f64().map(|f| f.round() as i64))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::{
        run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
        ColdTierOptions, LiveOcsfStore, ManifestSegmentEntry, WriterConfig, TIER_L0, TIER_L2,
    };
    use nano_spool::types::{OcsfRecord, OcsfVersion};
    use serde_json::json;

    #[test]
    fn legacy_10gb_interactive_spec_is_clamped_and_reserved_one_to_one() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let budget = 23_689_428_992u64; // kestrel non-P0 partition
        let (lit, bytes) = resolve_interactive_max_temp_spec_from(Some("10GB".to_string()));
        // Canonical binary literal (DuckDB would read the raw `10GB` as 10^10 bytes).
        assert_eq!((lit.as_str(), bytes), ("10GiB", 10 * GIB));
        let (lit, reserve) = clamp_max_temp_spec(bytes, budget, 8);
        // DuckDB gets EXACTLY the reserved size (1:1), and 8 queries fit the budget.
        assert_eq!(parse_size_bytes(&lit), Some(reserve));
        assert!(reserve * 8 <= budget);
        assert!(reserve < 10 * GIB);
        // The 2GiB default keeps its literal so DuckDB pool keys are unchanged.
        let (_, bytes) = resolve_interactive_max_temp_spec_from(None);
        assert_eq!(clamp_max_temp_spec(bytes, budget, 8), ("2GiB".to_string(), 2 * GIB));
    }

    #[test]
    fn unparseable_or_fractional_max_temp_literals_stay_one_to_one_with_reservation() {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        // `90%` is valid for DuckDB but not for ScratchQuotaManager: it used to reach DuckDB
        // verbatim (a % of the disk) while only 2 GiB was reserved. Now it falls back to the
        // default and DuckDB gets the same 2 GiB.
        let (lit, bytes) = resolve_interactive_max_temp_spec_from(Some("90%".to_string()));
        assert_eq!((lit.as_str(), bytes), ("2GiB", 2 * GIB));
        let (lit, bytes) =
            resolve_max_temp_spec_from(Some("garbage".to_string()), DEFAULT_HEAVY_DUCKDB_SCRATCH_BYTES);
        assert_eq!((lit.as_str(), bytes), ("12GiB", 12 * GIB));
        // `10.5GiB` is honoured exactly (was: unparseable -> 2 GiB reserved, 10.5 GiB to DuckDB).
        let (lit, bytes) = resolve_interactive_max_temp_spec_from(Some("10.5GiB".to_string()));
        assert_eq!(bytes, 10 * GIB + 512 * MIB);
        assert_eq!(lit, "10752MiB");
        assert_eq!(parse_size_bytes(&lit), Some(bytes));
        // Non-MiB-aligned input is floored so the literal can never exceed the reservation.
        let (lit, bytes) = resolve_interactive_max_temp_spec_from(Some("1.0001GiB".to_string()));
        assert_eq!(bytes % MIB, 0);
        assert_eq!(parse_size_bytes(&lit), Some(bytes));
        // Clamped output is always 1:1 too.
        for raw in ["90%", "10.5GiB", "10GB", "3000MB", "1GiB", "17"] {
            let (_, b) = resolve_interactive_max_temp_spec_from(Some(raw.to_string()));
            let (lit, reserve) = clamp_max_temp_spec(b, 23_689_428_992, 8);
            assert_eq!(parse_size_bytes(&lit), Some(reserve), "{raw}");
            assert!(reserve <= b, "{raw}: clamp must never raise the operator cap");
        }
    }

    #[test]
    fn scratch_quota_errors_map_to_retryable_503_except_io() {
        use crate::nano_ocsf::backend::map_scratch_quota_error;
        use crate::nano_ocsf::workload_monitor::ScratchQuotaError;
        let busy = map_scratch_quota_error(ScratchQuotaError::QuotaExceeded {
            reserved_bytes: 21_541_945_344,
            requested_bytes: 10_737_418_240,
            max_bytes: 23_689_428_992,
        });
        assert!(matches!(busy, SearchError::ResourceExhausted(_)));
        assert_eq!(busy.status_code(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let low = map_scratch_quota_error(ScratchQuotaError::DiskSpaceLow {
            free_pct: 3,
            min_free_pct: 10,
        });
        assert!(matches!(low, SearchError::ResourceExhausted(_)));
        assert!(matches!(
            map_scratch_quota_error(ScratchQuotaError::Cancelled),
            SearchError::Cancelled
        ));
        assert!(matches!(
            map_scratch_quota_error(ScratchQuotaError::Io("x".into())),
            SearchError::InternalError(_)
        ));
    }

    fn make_test_record(
        event_time_ms: i64,
        source_type: &str,
        hostname: &str,
        bytes: i64,
    ) -> OcsfRecord {
        let st_id = deterministic_source_type_id(source_type);
        let payload = json!({
            "class_uid": 1007,
            "time": event_time_ms,
            "device": { "hostname": hostname },
            "traffic": { "bytes": bytes },
            "message": format!("event from {hostname}")
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: *uuid::Uuid::new_v4().as_bytes(),
            event_time_ms,
            ingest_time_ms: event_time_ms + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_8,
            source_type_id: st_id,
            source_type: source_type.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    struct TestTempDir(std::path::PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "nanosiem_cold_tier_{tag}_{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn test_cold_tier_stats_probe_federated_search_rbac_and_retention() {
        let data_dir = TestTempDir::new("data");
        let cold_dir = TestTempDir::new("cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let old_ms = (now - Duration::days(12)).timestamp_millis();
        let recent_ms = (now - Duration::minutes(5)).timestamp_millis();

        // 1. Seed aged L2 segments (sysmon + restricted okta) and recent hot L0 segment (sysmon).
        let (cold_sysmon_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("l2_sysmon_cold.seg"),
            vec![
                make_test_record(old_ms, "windows_sysmon", "wks-cold-a", 100),
                make_test_record(old_ms + 1_000, "windows_sysmon", "wks-cold-b", 250),
            ],
            WriterConfig {
                segment_id: "l2_sysmon_cold".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();

        let (cold_okta_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("l2_okta_cold.seg"),
            vec![make_test_record(old_ms + 2_000, "okta_system_log", "okta-cold-1", 900)],
            WriterConfig {
                segment_id: "l2_okta_cold".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();

        let (hot_sysmon_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("l0_sysmon_hot.seg"),
            vec![make_test_record(recent_ms, "windows_sysmon", "wks-hot-a", 50)],
            WriterConfig {
                segment_id: "l0_sysmon_hot".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();

        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &cold_sysmon_meta,
                    "l2_sysmon_cold.seg".into(),
                    TIER_L2,
                ),
                None,
            )
            .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &cold_okta_meta,
                    "l2_okta_cold.seg".into(),
                    TIER_L2,
                ),
                None,
            )
            .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &hot_sysmon_meta,
                    "l0_sysmon_hot.seg".into(),
                    TIER_L0,
                ),
                None,
            )
            .unwrap();

        // 2. Tier aged L2 segments to local cold Parquet store and delete local .seg files!
        let mut cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        cold_cfg.prefix = "archive".to_string();
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 2);
        assert!(!data_dir.path().join("l2_sysmon_cold.seg").exists());
        assert!(!data_dir.path().join("l2_okta_cold.seg").exists());

        // 3. Open NanoOcsfBackend and verify cold_tier_stats() + probe_cold_tier().
        let live = Arc::new(
            LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone()).unwrap(),
        );
        let backend = Arc::new(NanoOcsfBackend::from_store(live));

        let cstats = backend.cold_tier_stats();
        assert!(cstats.enabled);
        assert_eq!(cstats.provider, "local");
        assert_eq!(cstats.hot_segments, 1);
        assert_eq!(cstats.hot_rows, 1);
        assert_eq!(cstats.cold_segments, 2);
        assert_eq!(cstats.cold_rows, 3);
        assert_eq!(cstats.hot_days, 7);
        assert_eq!(cstats.cold_retention_days, 90);
        assert_eq!(cstats.effective_retention_days, Some(90));
        assert!(cstats.oldest_cold_log.is_some());

        let probe = backend.probe_cold_tier();
        assert!(probe.enabled && probe.reachable);

        // 4. Execute transparent hot + cold raw search via NanoOcsfBackend::execute_search!
        let tr = TimeRangeInput::new(now - Duration::days(30), now + Duration::minutes(5));
        let req = SearchRequest {
            query: "class_uid=1007".to_string(),
            time_range: tr.clone(),
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(true),
            skip_histogram: false,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let unrestricted = ScopeSet::unrestricted();
        let resp = backend.execute_search(&req, &unrestricted).await.unwrap();
        assert_eq!(resp.total_count, 4, "1 hot + 3 cold unified");
        assert_eq!(resp.results.len(), 4);
        assert!(resp.histogram.as_ref().is_some_and(|h| !h.is_empty()));
        assert!(resp
            .generated_sql
            .as_ref()
            .is_some_and(|s| s.as_str().contains("cold_segments_read=2")));

        // 5. Execute unified hot + cold stats aggregation!
        let agg_req = SearchRequest {
            query: "class_uid=1007 | stats count, sum(traffic.bytes) as total_bytes".to_string(),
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
        let agg_resp = backend.execute_search(&agg_req, &unrestricted).await.unwrap();
        assert_eq!(agg_resp.results.len(), 1);
        assert_eq!(
            agg_resp.results[0].get("count").and_then(json_to_u64),
            Some(4)
        );
        assert_eq!(
            agg_resp.results[0]
                .get("total_bytes")
                .and_then(|v| v.as_f64()),
            Some(1300.0)
        );

        // 6. Fail-closed ScopeSet RBAC: deny `okta_system_log` -> must prune cold Okta segment
        //    BEFORE reading and return ONLY the 3 sysmon rows (sum = 400)!
        let restricted = ScopeSet::from_denied(BTreeSet::from(["okta_system_log".to_string()]));
        let rbac_resp = backend.execute_search(&req, &restricted).await.unwrap();
        assert_eq!(rbac_resp.total_count, 3);
        assert_eq!(rbac_resp.results.len(), 3);
        assert!(rbac_resp
            .generated_sql
            .as_ref()
            .is_some_and(|s| s.as_str().contains("cold_pruned_rbac=1")));
        assert!(rbac_resp
            .generated_sql
            .as_ref()
            .is_some_and(|s| s.as_str().contains("cold_segments_read=1")));

        // 7. Manual cold + hot retention eviction (5 days) deletes the 12-day-old cold segments
        //    and leaves the 5-minute-old hot segment untouched!
        let evicted = backend.run_cold_tier_retention(5).await.unwrap();
        assert_eq!(evicted, 3);
        let after = backend.cold_tier_stats();
        assert_eq!(after.cold_segments, 0);
        assert_eq!(after.cold_rows, 0);
        assert_eq!(after.hot_segments, 1);
        assert_eq!(after.hot_rows, 1);
    }

    #[test]
    fn test_cold_tier_stats_reports_gcs_and_azure_providers_cleanly() {
        let gcs_dir = TestTempDir::new("gcs_stats");
        let gcs_cfg = ColdTierConfig::gcs_bearer("acme-siem-gcs", "ya29.mock-token")
            .with_prefix("prod/ocsf")
            .with_hot_days(14)
            .with_retention_days(365);
        let gcs_live = Arc::new(
            LiveOcsfStore::open_with_cold_tier(gcs_dir.path(), gcs_cfg).unwrap(),
        );
        let gcs_backend = NanoOcsfBackend::from_store(gcs_live);
        let gcs_stats = gcs_backend.cold_tier_stats();
        assert!(gcs_stats.enabled);
        assert_eq!(gcs_stats.provider, "gcs");
        assert_eq!(
            gcs_stats.endpoint.as_deref(),
            Some("https://storage.googleapis.com")
        );
        assert_eq!(gcs_stats.bucket.as_deref(), Some("acme-siem-gcs"));
        assert_eq!(gcs_stats.prefix, "prod/ocsf");
        assert_eq!(gcs_stats.hot_days, 14);
        assert_eq!(gcs_stats.effective_retention_days, Some(365));

        let az_dir = TestTempDir::new("azure_stats");
        let az_cfg = ColdTierConfig::azure_bearer(
            "acmesiemstorage",
            "siem-cold-container",
            "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.mock",
        )
        .with_prefix("archive")
        .with_hot_days(7)
        .with_retention_days(180);
        let az_live = Arc::new(
            LiveOcsfStore::open_with_cold_tier(az_dir.path(), az_cfg).unwrap(),
        );
        let az_backend = NanoOcsfBackend::from_store(az_live);
        let az_stats = az_backend.cold_tier_stats();
        assert!(az_stats.enabled);
        assert_eq!(az_stats.provider, "azure");
        assert_eq!(
            az_stats.endpoint.as_deref(),
            Some("https://acmesiemstorage.blob.core.windows.net")
        );
        assert_eq!(az_stats.bucket.as_deref(), Some("siem-cold-container"));
        assert_eq!(az_stats.prefix, "archive");
        assert_eq!(az_stats.effective_retention_days, Some(180));
    }

    fn rowexp_record(id: [u8; 16], ts: i64, class_uid: u32, st: &str, host: &str) -> OcsfRecord {
        OcsfRecord {
            id,
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id(st),
            source_type: st.to_string(),
            payload: json!({
                "class_uid": class_uid,
                "time": ts,
                "device": { "hostname": host },
                "api": { "operation": "AssumeRole" }
            }),
            wire_bytes: 120,
            matched_rule_ids: Vec::new(),
        }
    }

    fn rowexp_commit(
        coord: &ManifestCoordinator,
        dir: &std::path::Path,
        seg_id: &str,
        recs: Vec<OcsfRecord>,
        tier: &str,
    ) {
        let (meta, _) = write_segment_atomic_with_sidecar(
            dir.join(format!("{seg_id}.seg")),
            recs,
            WriterConfig {
                segment_id: seg_id.to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, format!("{seg_id}.seg"), tier),
                None,
            )
            .unwrap();
    }

    /// Row-expand P0: `class_uid = 6003` mints the overflow `class_slot = 4095`; its routing hint
    /// must be "no class" (not `class_uid = 0`) on BOTH hot and cold, and reparsed / drifted ids
    /// resolve through the caller's `time_range` + `source_type` hints.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn row_expand_class_slot_4095_hot_and_cold_and_time_range_fallback() {
        use crate::nano_ocsf::backend::fetch_log_routing_hints;
        use nano_spool::types::mint_uuidv8;

        let data_dir = TestTempDir::new("rowexp_data");
        let cold_dir = TestTempDir::new("rowexp_obj");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts = (now - Duration::days(2)).timestamp_millis();
        let hot_ts = now_ms - 60_000;

        let cold_id = mint_uuidv8(cold_ts, 6003, 0, 11);
        let hot_id = mint_uuidv8(hot_ts, 6003, 0, 22);
        // Drifted: id minted 3 days before the stored event time (reparse / late correction).
        let drift_ts = now_ms - 120_000;
        let drift_id = mint_uuidv8(now_ms - 3 * 86_400_000, 1007, 0, 33);

        // Routing hint for the overflow slot carries NO class (was `Some(0)`).
        assert_eq!(fetch_log_routing_hints(&hot_id).0, None);
        assert_eq!(fetch_log_routing_hints(&mint_uuidv8(hot_ts, 1007, 0, 1)).0, Some(1007));

        rowexp_commit(&coord, data_dir.path(), "rowexp_cold", vec![rowexp_record(cold_id, cold_ts, 6003, "cloudtrail", "c-host")], TIER_L2);
        rowexp_commit(&coord, data_dir.path(), "rowexp_hot", vec![rowexp_record(hot_id, hot_ts, 6003, "cloudtrail", "h-host")], TIER_L0);
        rowexp_commit(&coord, data_dir.path(), "rowexp_drift", vec![rowexp_record(drift_id, drift_ts, 1007, "sysmon", "d-host")], TIER_L0);

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let scope = ScopeSet::unrestricted();

        // Cold: the old `Some(0)` class hint pruned EVERY cold segment.
        let snap = backend.refresh_metadata_snapshot();
        let rbac = RbacScope::unrestricted();
        let (bad, _) = prune_cold_segments(&snap.cold_segments, Some(0), (Some(cold_ts - 1), Some(cold_ts + 1)), &rbac);
        assert!(bad.is_empty(), "Some(0) class hint prunes the 6003 cold segment");
        let (good, _) = prune_cold_segments(&snap.cold_segments, fetch_log_routing_hints(&cold_id).0, (Some(cold_ts - 1), Some(cold_ts + 1)), &rbac);
        assert_eq!(good.len(), 1, "no-class hint keeps the 6003 cold segment");

        let cold_str = uuid::Uuid::from_bytes(cold_id).to_string();
        let got = backend.fetch_log_by_id(&cold_str, &scope).await.unwrap().expect("cold 6003 expand");
        assert_eq!(got["event"]["device"]["hostname"], json!("c-host"));

        // Hot: Pass 1 with the no-class hint finds the 6003 event.
        let hot_str = uuid::Uuid::from_bytes(hot_id).to_string();
        let (cls, lo, hi) = fetch_log_routing_hints(&hot_id);
        let pass1 = backend.resolve_segments_for_query(&snap, &rbac, cls, lo, hi);
        assert_eq!(pass1.len(), 1, "Pass 1 must route straight to the 6003 hot segment");
        let got = backend.fetch_log_by_id(&hot_str, &scope).await.unwrap().expect("hot 6003 expand");
        assert_eq!(got["event"]["device"]["hostname"], json!("h-host"));

        // Drifted id: Pass 1 misses, Pass 1b with the caller's window + source_type finds it.
        let drift_str = uuid::Uuid::from_bytes(drift_id).to_string();
        let (cls, lo, hi) = fetch_log_routing_hints(&drift_id);
        assert!(backend.resolve_segments_for_query(&snap, &rbac, cls, lo, hi).is_empty());
        let got = backend
            .fetch_log_by_id_with_hints_for_tenant(
                &drift_str,
                &scope,
                None,
                Some((now_ms - 3_600_000, now_ms)),
                Some("sysmon"),
            )
            .await
            .unwrap()
            .expect("drifted id resolves through request time_range + source_type");
        assert_eq!(got["event"]["device"]["hostname"], json!("d-host"));
        // ... and through the Pass 2 newest-first scan with no hints at all.
        let got = backend.fetch_log_by_id(&drift_str, &scope).await.unwrap();
        assert!(got.is_some(), "Pass 2 fallback must still find the drifted id");
        // Unknown id: clean miss.
        let missing = uuid::Uuid::from_bytes(mint_uuidv8(hot_ts, 6003, 0, 999)).to_string();
        assert!(backend.fetch_log_by_id(&missing, &scope).await.unwrap().is_none());
    }

    /// TelemetryOverview counts non-straddling segments from metadata (zero opens) and opens
    /// ONLY segments straddling a window boundary.
    #[test]
    fn telemetry_overview_opens_only_window_straddling_segments() {
        use nano_spool::types::mint_uuidv8;
        let data_dir = TestTempDir::new("tel_zero_open");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let h = 3_600_000i64;
        let mk = |ts: i64, n: u64| rowexp_record(mint_uuidv8(ts, 1007, 0, n), ts, 1007, "sysmon", "t");
        rowexp_commit(&coord, data_dir.path(), "tel_last_hour", vec![mk(now_ms - 10 * 60_000, 1), mk(now_ms - 5 * 60_000, 2)], TIER_L0);
        rowexp_commit(&coord, data_dir.path(), "tel_24h", vec![mk(now_ms - 5 * h, 3)], TIER_L0);
        rowexp_commit(&coord, data_dir.path(), "tel_prior", vec![mk(now_ms - 30 * h, 4)], TIER_L0);
        rowexp_commit(&coord, data_dir.path(), "tel_old", vec![mk(now_ms - 100 * h, 5)], TIER_L0);

        let live = Arc::new(LiveOcsfStore::open(data_dir.path()).unwrap());
        let backend = NanoOcsfBackend::from_store(Arc::clone(&live));
        let scope = ScopeSet::unrestricted();
        let (ov, opened) = backend.telemetry_overview_with_open_count(&scope, now);
        assert_eq!(opened, 0, "no segment straddles a window: zero opens");
        assert_eq!(ov.total_events, 5);
        assert_eq!(ov.events_last_hour, 2);
        assert_eq!(ov.events_last_24h, 3);
        assert_eq!(ov.events_prior_24h, 1);

        // Add one segment straddling the 1h cutoff -> exactly one open, exact split.
        rowexp_commit(&coord, data_dir.path(), "tel_straddle", vec![mk(now_ms - 2 * h, 6), mk(now_ms - 20 * 60_000, 7)], TIER_L0);
        live.refresh_if_changed().unwrap();
        let (ov, opened) = backend.telemetry_overview_with_open_count(&scope, now);
        assert_eq!(opened, 1);
        assert_eq!(ov.total_events, 7);
        assert_eq!(ov.events_last_hour, 3);
        assert_eq!(ov.events_last_24h, 5);
        assert_eq!(ov.events_prior_24h, 1);
    }

    #[tokio::test]
    async fn new_p1_7_cold_only_fetch_log_by_id_backtest_asset_risk_and_audit_readers() {
        use nano_spool::types::mint_uuidv8;
        use nanosiem_core::audit::ClickHouseAuditQuery;
        use nanosiem_core::risk::score_weights::EntityScoreWeights;
        use nanosiem_core::risk::RiskDecayConfig;

        let data_dir = TestTempDir::new("cold_only_readers_data");
        let cold_dir = TestTempDir::new("cold_only_readers_obj");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        // Place records 2 days in the past (still inside 7-day risk + 30-day audit + 3-day asset/backtest!)
        // and tier with `hot_days = 1` so all 3 segments tier cleanly to cold Parquet!
        let cold_ts_ms = (now - Duration::days(2)).timestamp_millis();
        let proc_id = mint_uuidv8(cold_ts_ms, 1007, 0, 777);
        let proc_id_str = uuid::Uuid::from_bytes(proc_id).to_string();

        // 1. Cold-only Process segment (1007) -> exercises fetch_log_by_id, evaluate_backtest_window, asset_events_paginated
        let proc_rec = OcsfRecord {
            id: proc_id,
            event_time_ms: cold_ts_ms,
            ingest_time_ms: cold_ts_ms + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("sysmon"),
            source_type: "sysmon".to_string(),
            payload: json!({
                "class_uid": 1007,
                "device": { "hostname": "cold-host-01" },
                "process": { "name": "powershell.exe", "cmd_line": "powershell -enc cold" }
            }),
            wire_bytes: 160,
            matched_rule_ids: Vec::new(),
        };
        let (proc_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("cold_only_proc.seg"),
            vec![proc_rec],
            WriterConfig {
                segment_id: "cold_only_proc".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&proc_meta, "cold_only_proc.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        // 2. Cold-only Detection Finding segment (2004) -> exercises risk_rollups_sync_at
        let find_id = mint_uuidv8(cold_ts_ms + 1_000, 2004, 0, 888);
        let find_rec = OcsfRecord {
            id: find_id,
            event_time_ms: cold_ts_ms + 1_000,
            ingest_time_ms: cold_ts_ms + 1_005,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("detection_finding"),
            source_type: "detection_finding".to_string(),
            payload: json!({
                "class_uid": 2004,
                "severity_id": 4,
                "severity": "high",
                "risk_score": 55,
                "finding_info": { "uid": "rule-cold-1", "title": "Cold Detection" },
                "actor": { "user": { "name": "cold-alice" } },
                "unmapped": {
                    "rule_id": "rule-cold-1",
                    "rule_name": "Cold Detection",
                    "risk_entity": "cold-alice",
                    "risk_entity_type": "user",
                    "risk_score": 55,
                    "origin_source_types": ["sysmon"]
                }
            }),
            wire_bytes: 320,
            matched_rule_ids: Vec::new(),
        };
        let (find_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("cold_only_find.seg"),
            vec![find_rec],
            WriterConfig {
                segment_id: "cold_only_find".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&find_meta, "cold_only_find.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        // 3. Cold-only Audit segment -> exercises query_audit_logs_sync_at
        let audit_id = mint_uuidv8(cold_ts_ms + 2_000, 6003, 0, 999);
        let audit_rec = OcsfRecord {
            id: audit_id,
            event_time_ms: cold_ts_ms + 2_000,
            ingest_time_ms: cold_ts_ms + 2_005,
            class_uid: 6003,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("audit"),
            source_type: "audit".to_string(),
            payload: json!({
                "class_uid": 6003,
                "activity_name": "user.login",
                "status": "success",
                "actor": { "user": { "name": "audit-admin", "uid": "u-1" } },
                "unmapped": {
                    "action": "user.login",
                    "source": "auth",
                    "resource_type": "session"
                }
            }),
            wire_bytes: 220,
            matched_rule_ids: Vec::new(),
        };
        let (audit_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("cold_only_audit.seg"),
            vec![audit_rec],
            WriterConfig {
                segment_id: "cold_only_audit".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&audit_meta, "cold_only_audit.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 3);

        // Open LiveOcsfStore with ZERO hot segments and ONLY the 3 cold Parquet segments!
        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let stats = backend.cold_tier_stats();
        assert_eq!(stats.hot_segments, 0, "store must have 0 hot segments");
        assert_eq!(stats.cold_segments, 3, "store must have 3 cold segments");

        let scope = ScopeSet::unrestricted();
        let win = TimeRangeInput::new(now - Duration::days(3), now);
        let asset_win = TimeRangeInput::new(
            now - Duration::days(2) - Duration::hours(1),
            now - Duration::days(2) + Duration::hours(1),
        );

        // A. Cold-only `fetch_log_by_id`
        let fetched = backend
            .fetch_log_by_id(&proc_id_str, &scope)
            .await
            .unwrap()
            .expect("cold-only fetch_log_by_id must find event in pinned cold Parquet");
        assert_eq!(fetched["id"], json!(proc_id_str));
        assert_eq!(fetched["event"]["device"]["hostname"], json!("cold-host-01"));

        // B. Cold-only `evaluate_backtest_window`
        let bt_rows = backend
            .evaluate_backtest_window(r#"process.name="powershell.exe""#, &win, 50, &scope)
            .await
            .unwrap();
        assert_eq!(
            bt_rows.len(),
            1,
            "cold-only backtest window must not short-circuit when cold Parquet overlaps"
        );

        // C. Cold-only `asset_events_paginated`
        let (asset_rows, asset_total, _) = backend
            .asset_events_paginated(
                "src_host",
                "cold-host-01",
                &[],
                &asset_win,
                0,
                50,
                None,
                &scope,
            )
            .await
            .unwrap();
        assert_eq!(asset_total, 1);
        assert_eq!(asset_rows.len(), 1);

        // D. Cold-only `risk_rollups_sync_at`
        let rollups = backend
            .risk_rollups_sync_at(
                &RiskDecayConfig::default(),
                &std::collections::HashMap::new(),
                &EntityScoreWeights::default(),
                &scope,
                None,
                now,
            )
            .unwrap();
        assert_eq!(
            rollups.len(),
            1,
            "cold-only risk rollups must include cold 2004 findings"
        );
        assert_eq!(rollups[0].entity, "cold-alice");

        // E. Cold-only `query_audit_logs_sync_at`
        let (audit_entries, audit_total) = backend
            .query_audit_logs_sync_at(
                &ClickHouseAuditQuery::default(),
                &scope,
                None,
                now,
                50,
                1_000,
            )
            .unwrap();
        assert_eq!(
            audit_total, 1,
            "cold-only audit reader must include cold audit Parquet"
        );
        assert_eq!(audit_entries[0].action.as_deref(), Some("user.login"));
    }

    #[tokio::test]
    async fn nan_6099_scratch_quota_alignment_and_federated_query_telemetry() {
        use chrono::Duration;
        use nano_spool::storage::live_store::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierOptions,
            LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, TIER_L2,
        };
        use nano_spool::storage::ColdTierConfig;
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use serde_json::json;

        let data_dir = TestTempDir::new("nan_6099_quota_data");
        let cold_dir = TestTempDir::new("nan_6099_quota_cold");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let old_ms = (now - Duration::days(2)).timestamp_millis();
        let stid = deterministic_source_type_id("edr_process");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        // 1. Write & commit a cold-eligible segment, tier it to local cold Parquet, then commit a hot segment.
        let (cold_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("cold_tel.seg"),
            vec![OcsfRecord {
                id: mint_uuidv8(old_ms, 1007, 1, 1),
                event_time_ms: old_ms,
                ingest_time_ms: old_ms + 5,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "edr_process".to_string(),
                payload: json!({
                    "class_uid": 1007,
                    "device": { "hostname": "cold-tel-host" },
                    "process": { "name": "curl" }
                }),
                wire_bytes: 180,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "cold_tel".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&cold_meta, "cold_tel.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let tier_rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(tier_rep.segments_tiered, 1);

        let (hot_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("hot_tel.seg"),
            vec![OcsfRecord {
                id: mint_uuidv8(now_ms - 5_000, 1007, 1, 2),
                event_time_ms: now_ms - 5_000,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "edr_process".to_string(),
                payload: json!({
                    "class_uid": 1007,
                    "device": { "hostname": "hot-tel-host" },
                    "process": { "name": "curl" }
                }),
                wire_bytes: 180,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "hot_tel".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&hot_meta, "hot_tel.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));

        // 2. Verify ScratchQuotaManager 1:1 alignment with DuckDB `max_temp_directory_size`
        //    (`2GiB` interactive / `12GiB` heavy) and NO silent bypass when quota is exhausted!
        //    (Backend holds a 64 MiB baseline reservation for its persistent QueryEngine spill dir.)
        let baseline = backend.scratch_quota().reserved_bytes();
        // Fail fast instead of the default 30s cooperative wait when asserting exhaustion.
        backend
            .scratch_quota()
            .set_acquire_wait(std::time::Duration::ZERO);
        {
            let (int_cfg, _g_int) = backend.try_cold_duckdb_config().unwrap();
            assert_eq!(int_cfg.max_temp_directory_size, "2GiB");
            assert_eq!(
                backend.scratch_quota().reserved_bytes(),
                baseline + DEFAULT_INTERACTIVE_DUCKDB_SCRATCH_BYTES
            );
            let (heavy_cfg, _g_heavy) = backend.try_heavy_duckdb_config().unwrap();
            assert_eq!(heavy_cfg.max_temp_directory_size, "12GiB");
            assert_eq!(
                backend.scratch_quota().reserved_bytes(),
                baseline
                    + DEFAULT_INTERACTIVE_DUCKDB_SCRATCH_BYTES
                    + DEFAULT_HEAVY_DUCKDB_SCRATCH_BYTES
            );
            // Exhaust remaining dynamic scratch quota until ResourceExhausted fires.
            let mut extra_guards = Vec::new();
            let err = loop {
                match backend.try_heavy_duckdb_config() {
                    Ok((_cfg, g)) => {
                        extra_guards.push(g);
                        assert!(
                            extra_guards.len() <= 64,
                            "ScratchQuotaManager failed to exhaust within 64 heavy leases"
                        );
                    }
                    Err(e) => break e,
                }
            };
            assert!(
                matches!(err, SearchError::ResourceExhausted(_)),
                "exhausted ScratchQuotaManager must return ResourceExhausted, never silently bypass"
            );
            drop(extra_guards);
        }
        assert_eq!(backend.scratch_quota().reserved_bytes(), baseline);

        // 3. Federated Hot+Cold searches MUST drive live `QueryTelemetry` on BOTH:
        //    (a) `execute_duckdb_pushdown_with_telemetry` (`| stats values(process.name) as procs by device.hostname`), and
        //    (b) `execute_single_pass_federated_raw_with_telemetry` (`class_uid=1007`).
        let scope = ScopeSet::unrestricted();
        let win = TimeRangeInput::new(now - Duration::days(3), now + Duration::minutes(1));

        let push_q = r#"class_uid=1007 | stats mode(process.name) as top_proc by device.hostname | sort device.hostname"#;
        let compiled_check = crate::nano_ocsf::adapter::compile_core_query_with_dataset(
            push_q,
            None,
            Some(&win),
            now_ms,
        )
        .unwrap();
        assert!(
            !compiled_check.duckdb_stages.is_empty(),
            "test query must compile into duckdb_stages so it routes through execute_duckdb_pushdown_with_telemetry"
        );
        let req_push = SearchRequest {
            query: push_q.to_string(),
            time_range: win.clone(),
            limit: Some(50),
            offset: Some(0),
            include_sql: None,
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
        let tracker_push = Arc::new(SearchProgressTracker::start_now());
        let resp_push = backend
            .execute_search_with_cancel_tenant_lane_and_progress(
                &req_push,
                &scope,
                None,
                None,
                SearchLane::Interactive,
                Some(Arc::clone(&tracker_push)),
            )
            .await
            .unwrap();
        assert_eq!(resp_push.results.len(), 2);
        let qt_push = tracker_push.query_telemetry.snapshot();
        assert!(
            qt_push.stripes_total >= 2 && qt_push.stripes_done >= 2 && qt_push.rows_scanned >= 2,
            "federated duckdb pushdown must populate QueryTelemetry (got {qt_push:?})"
        );

        let req_raw = SearchRequest {
            query: "class_uid=1007".to_string(),
            time_range: win,
            limit: Some(50),
            offset: Some(0),
            include_sql: None,
            skip_histogram: false,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let tracker_raw = Arc::new(SearchProgressTracker::start_now());
        let resp_raw = backend
            .execute_search_with_cancel_tenant_lane_and_progress(
                &req_raw,
                &scope,
                None,
                None,
                SearchLane::Interactive,
                Some(Arc::clone(&tracker_raw)),
            )
            .await
            .unwrap();
        assert_eq!(resp_raw.results.len(), 2);
        let qt_raw = tracker_raw.query_telemetry.snapshot();
        assert!(
            qt_raw.stripes_total >= 2 && qt_raw.stripes_done >= 2 && qt_raw.rows_scanned >= 2,
            "single-pass federated raw must populate QueryTelemetry (got {qt_raw:?})"
        );
    }

    #[tokio::test]
    async fn a1_8_run_cold_tier_retention_skips_manifest_mutation_when_writer_holds_manifest_lock() {
        let dir = TestTempDir::new("a1_8_manifest_lock_race");
        let now_ms = Utc::now().timestamp_millis();
        let old_ms = now_ms - 20 * 86_400_000;

        // Commit one expired 20-day-old hot segment.
        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        let seg_path = dir.path().join("expired_lock_test.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_path,
            vec![make_test_record(old_ms, "windows_sysmon", "wks-expired-1", 128)],
            WriterConfig {
                segment_id: "expired_lock_test".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &meta,
                    "expired_lock_test.seg".to_string(),
                    TIER_L0,
                ),
                None,
            )
            .unwrap();
        drop(coord);

        let backend = Arc::new(NanoOcsfBackend::open(dir.path()).unwrap());

        // Hold an exclusive OS flock on `<data_dir>/manifest.lock` simulating a live `nano-spool serve`.
        let held_lock = try_acquire_manifest_writer_lock(dir.path())
            .unwrap()
            .expect("test should acquire manifest.lock");

        let skipped = backend
            .run_cold_tier_retention_with_report(5)
            .await
            .unwrap();
        assert!(
            skipped.skipped_lock_held,
            "retention must skip local manifest mutation while manifest.lock is held"
        );
        assert_eq!(skipped.rows_deleted, 0);
        assert!(
            seg_path.exists(),
            "expired segment must remain untouched while writer holds manifest.lock"
        );
        assert_eq!(backend.cold_tier_stats().hot_segments, 1);

        // Once the writer releases `manifest.lock`, retention acquires the lock and evicts cleanly.
        drop(held_lock);
        let applied = backend
            .run_cold_tier_retention_with_report(5)
            .await
            .unwrap();
        assert!(!applied.skipped_lock_held);
        assert_eq!(applied.rows_deleted, 1);
        assert_eq!(applied.hot_rows_deleted, 1);
        assert_eq!(backend.cold_tier_stats().hot_segments, 0);
    }

    #[tokio::test]
    async fn wave2_cp3_cold_2004_class_pruning_and_shared_cache() {
        use chrono::Duration;
        use nano_spool::storage::live_store::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierOptions,
            LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, TIER_L2,
        };
        use nano_spool::storage::ColdTierConfig;
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use serde_json::json;

        let data_dir = TestTempDir::new("wave2_cp3_data");
        let cold_dir = TestTempDir::new("wave2_cp3_cold");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts_ms = (now - Duration::days(2)).timestamp_millis();
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        // 1. Cold `class_uid=1007` segment (`sysmon`).
        let proc_rec = OcsfRecord {
            id: mint_uuidv8(cold_ts_ms, 1007, 1, 101),
            event_time_ms: cold_ts_ms,
            ingest_time_ms: cold_ts_ms + 5,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id("sysmon"),
            source_type: "sysmon".into(),
            payload: json!({
                "class_uid": 1007,
                "device": { "hostname": "cp3-host-01" },
                "process": { "name": "whoami.exe" }
            }),
            wire_bytes: 160,
            matched_rule_ids: Vec::new(),
        };
        let (proc_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("cp3_proc.seg"),
            vec![proc_rec],
            WriterConfig {
                segment_id: "cp3_proc".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&proc_meta, "cp3_proc.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        // 2. Cold `class_uid=2004` segment with ONE allowed origin (`sysmon`) and ONE denied origin (`secret_src`).
        let sig_stid = deterministic_source_type_id("signals");
        let find_allowed = OcsfRecord {
            id: mint_uuidv8(cold_ts_ms + 1_000, 2004, 0, 201),
            event_time_ms: cold_ts_ms + 1_000,
            ingest_time_ms: cold_ts_ms + 1_005,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sig_stid,
            source_type: "signals".into(),
            payload: json!({
                "class_uid": 2004,
                "severity_id": 4,
                "risk_score": 80,
                "finding_info": { "uid": "r-ok", "title": "Allowed Finding" },
                "unmapped": { "origin_source_types": ["sysmon"] }
            }),
            wire_bytes: 240,
            matched_rule_ids: Vec::new(),
        };
        let find_denied = OcsfRecord {
            id: mint_uuidv8(cold_ts_ms + 2_000, 2004, 0, 202),
            event_time_ms: cold_ts_ms + 2_000,
            ingest_time_ms: cold_ts_ms + 2_005,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sig_stid,
            source_type: "signals".into(),
            payload: json!({
                "class_uid": 2004,
                "severity_id": 4,
                "risk_score": 90,
                "finding_info": { "uid": "r-secret", "title": "Denied Finding" },
                "unmapped": { "origin_source_types": ["secret_src"] }
            }),
            wire_bytes: 240,
            matched_rule_ids: Vec::new(),
        };
        let (find_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("cp3_find_2004.seg"),
            vec![find_allowed, find_denied],
            WriterConfig {
                segment_id: "cp3_find_2004".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&find_meta, "cp3_find_2004.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 2);

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));

        let restricted_scope = ScopeSet::from_denied(std::collections::BTreeSet::from([
            "secret_src".to_string(),
        ]));
        let win1 = TimeRangeInput::new(now - Duration::days(3), now);
        let win2 = TimeRangeInput::new(now - Duration::days(4), now - Duration::days(1));

        // A. Querying `class_uid=1007` under a restricted scope MUST prune cold `2004` Parquet
        //    BEFORE reading it!
        let req_1007 = SearchRequest {
            query: "class_uid=1007".into(),
            time_range: win1.clone(),
            limit: Some(50),
            offset: Some(0),
            include_sql: None,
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
        let resp_1007 = backend
            .execute_search(&req_1007, &restricted_scope)
            .await
            .unwrap();
        assert_eq!(resp_1007.results.len(), 1);
        assert_eq!(
            resp_1007.results[0].get("device.hostname").and_then(Value::as_str),
            Some("cp3-host-01")
        );

        // B. Querying `class_uid=2004` under the restricted scope returns ONLY the `sysmon`
        //    finding and populates the shared 2004 filtered segment cache.
        let req_2004_w1 = SearchRequest {
            query: "class_uid=2004".into(),
            time_range: win1,
            limit: Some(50),
            offset: Some(0),
            include_sql: None,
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
        let resp_2004_w1 = backend
            .execute_search(&req_2004_w1, &restricted_scope)
            .await
            .unwrap();
        assert_eq!(resp_2004_w1.results.len(), 1, "denied origin finding must be filtered out");
        assert_eq!(
            resp_2004_w1.results[0]
                .get("finding_info.uid")
                .and_then(Value::as_str),
            Some("r-ok")
        );

        // C. Wipe ALL cold Parquet files from `cold_dir` and the local cold cache dir, then query
        //    `class_uid=2004` with a DIFFERENT overlapping time window (`win2`): MUST still succeed
        //    with the exact allowed finding via a 100% shared cache hit (`CP-3`)!
        fn remove_parquets(dir: &std::path::Path) {
            if let Ok(rd) = std::fs::read_dir(dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        remove_parquets(&p);
                    } else if p.extension().and_then(|e| e.to_str()) == Some("parquet") {
                        let _ = std::fs::remove_file(&p);
                    }
                }
            }
        }
        remove_parquets(cold_dir.path());
        remove_parquets(data_dir.path());

        let req_2004_w2 = SearchRequest {
            query: "class_uid=2004".into(),
            time_range: win2,
            limit: Some(50),
            offset: Some(0),
            include_sql: None,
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
        let resp_2004_w2 = backend
            .execute_search(&req_2004_w2, &restricted_scope)
            .await
            .unwrap();
        assert_eq!(
            resp_2004_w2.results.len(),
            1,
            "second 2004 query with different time window must hit shared cache without re-reading Parquet"
        );
        assert_eq!(
            resp_2004_w2.results[0]
                .get("finding_info.uid")
                .and_then(Value::as_str),
            Some("r-ok")
        );
    }

    #[tokio::test]
    async fn wave2_cp3_oversized_cold_2004_falls_back_windowed_without_truncation() {
        use chrono::Duration;
        use nano_spool::storage::live_store::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierOptions,
            LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry, TIER_L2,
        };
        use nano_spool::storage::ColdTierConfig;
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use serde_json::json;

        let data_dir = TestTempDir::new("wave2_cp3_big_data");
        let cold_dir = TestTempDir::new("wave2_cp3_big_cold");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts_ms = (now - Duration::days(2)).timestamp_millis();
        let sig_stid = deterministic_source_type_id("signals");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        let rec_ok = OcsfRecord {
            id: mint_uuidv8(cold_ts_ms + 500, 2004, 0, 501),
            event_time_ms: cold_ts_ms + 500,
            ingest_time_ms: cold_ts_ms + 505,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sig_stid,
            source_type: "signals".into(),
            payload: json!({
                "class_uid": 2004,
                "severity_id": 4,
                "risk_score": 88,
                "finding_info": { "uid": "r-late-ok", "title": "Late Allowed Finding" },
                "unmapped": { "origin_source_types": ["sysmon"] }
            }),
            wire_bytes: 240,
            matched_rule_ids: Vec::new(),
        };
        let rec_denied = OcsfRecord {
            id: mint_uuidv8(cold_ts_ms + 600, 2004, 0, 502),
            event_time_ms: cold_ts_ms + 600,
            ingest_time_ms: cold_ts_ms + 605,
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: sig_stid,
            source_type: "signals".into(),
            payload: json!({
                "class_uid": 2004,
                "severity_id": 4,
                "risk_score": 95,
                "finding_info": { "uid": "r-late-denied", "title": "Late Denied Finding" },
                "unmapped": { "origin_source_types": ["secret_src"] }
            }),
            wire_bytes: 240,
            matched_rule_ids: Vec::new(),
        };
        let (meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("cp3_oversized_2004.seg"),
            vec![rec_ok, rec_denied],
            WriterConfig {
                segment_id: "cp3_oversized_2004".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "cp3_oversized_2004.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);

        // Simulate a >250k-row day-level cold 2004 Parquet segment by checkpointing the manifest
        // and setting `row_count = 300_000` so the query MUST bypass full-segment caching and take
        // the uncached time-windowed streaming fallback (`Opus HIGH #1`)!
        coord.checkpoint().unwrap();
        let manifest_path = data_dir.path().join("manifest.json");
        let mut manifest_val: Value =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        manifest_val["cold_segments"][0]["row_count"] = json!(300_000u64);
        std::fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest_val).unwrap(),
        )
        .unwrap();

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let restricted_scope = ScopeSet::from_denied(std::collections::BTreeSet::from([
            "secret_src".to_string(),
        ]));
        let req = SearchRequest {
            query: "class_uid=2004".into(),
            time_range: TimeRangeInput::new(now - Duration::days(3), now),
            limit: Some(50),
            offset: Some(0),
            include_sql: None,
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
        let resp = backend.execute_search(&req, &restricted_scope).await.unwrap();
        assert_eq!(resp.results.len(), 1, "windowed fallback must return allowed finding and drop denied");
        assert_eq!(
            resp.results[0].get("finding_info.uid").and_then(Value::as_str),
            Some("r-late-ok")
        );
    }

    /// P1-3: a deep page over hot + cold runs `LIMIT page OFFSET n` inside DuckDB over both
    /// tiers (exact rows past the Gear-1 Top-K), and a page past the end (or past `i64::MAX`)
    /// returns `[]` with the exact total instead of an error.
    #[tokio::test]
    async fn p1_3_federated_deep_offset_page_is_exact_and_short_circuits_past_end() {
        let data_dir = TestTempDir::new("deep_data");
        let cold_dir = TestTempDir::new("deep_cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let old_ms = (now - Duration::days(12)).timestamp_millis();
        let recent_ms = (now - Duration::minutes(5)).timestamp_millis();
        const COLD_ROWS: usize = 10_200;
        const HOT_ROWS: usize = 50;

        let (cold_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("l2_deep_cold.seg"),
            (0..COLD_ROWS)
                .map(|i| make_test_record(old_ms + i as i64, "windows_sysmon", &format!("cold-{i}"), 1))
                .collect(),
            WriterConfig {
                segment_id: "l2_deep_cold".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        let (hot_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("l0_deep_hot.seg"),
            (0..HOT_ROWS)
                .map(|i| make_test_record(recent_ms + i as i64, "windows_sysmon", &format!("hot-{i}"), 1))
                .collect(),
            WriterConfig {
                segment_id: "l0_deep_hot".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&cold_meta, "l2_deep_cold.seg".into(), TIER_L2),
                None,
            )
            .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&hot_meta, "l0_deep_hot.seg".into(), TIER_L0),
                None,
            )
            .unwrap();
        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);
        let live = Arc::new(
            LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone()).unwrap(),
        );
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let tr = TimeRangeInput::new(now - Duration::days(30), now + Duration::minutes(5));
        let req = |offset: usize| SearchRequest {
            query: "class_uid=1007".to_string(),
            time_range: tr.clone(),
            limit: Some(100),
            offset: Some(offset),
            include_sql: Some(true),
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
        let unrestricted = ScopeSet::unrestricted();
        let total = (COLD_ROWS + HOT_ROWS) as u64;

        // Newest-first: 50 hot rows, then cold-10199 .. cold-0. Offset 10_200 = cold-49 .. cold-0.
        let resp = backend.execute_search(&req(10_200), &unrestricted).await.unwrap();
        assert_eq!(resp.total_count, total);
        assert_eq!(resp.results.len(), 50);
        let sql = resp.generated_sql.as_ref().map(|s| s.as_str().to_string()).unwrap_or_default();
        assert!(sql.contains("deep_offset"), "federated deep page must use OFFSET pushdown: {sql}");
        for (k, row) in resp.results.iter().enumerate() {
            let want = format!("cold-{}", 49 - k);
            assert_eq!(
                row.get("device.hostname").and_then(Value::as_str),
                Some(want.as_str()),
                "row {k}"
            );
        }

        // Past the end and past i64::MAX: empty page, exact total, no DuckDB page query.
        for offset in [total as usize, total as usize + 1, i64::MAX as usize + 1, usize::MAX] {
            let resp = backend.execute_search(&req(offset), &unrestricted).await.unwrap();
            assert!(resp.results.is_empty(), "offset {offset}");
            assert_eq!(resp.total_count, total, "offset {offset}");
            let sql = resp.generated_sql.as_ref().map(|s| s.as_str().to_string()).unwrap_or_default();
            assert!(sql.contains("deep_offset_past_end"), "offset {offset}: {sql}");
        }
    }

    #[tokio::test]
    async fn ws3_p1_1_retention_enforces_reader_safe_grace_and_federated_propagates_degraded_and_truncated() {
        use nano_spool::types::mint_uuidv8;

        // 1. Reader-safe GC grace floor must NEVER drop below MIN_LIVE_GC_GRACE_SECS (30s).
        assert!(configured_retention_gc_grace_secs() >= MIN_LIVE_GC_GRACE_SECS);
        assert_eq!(
            live_gc_grace_floor(0, "test"),
            MIN_LIVE_GC_GRACE_SECS,
            "gc_grace_secs=0 must be floored to MIN_LIVE_GC_GRACE_SECS"
        );

        // 2. Local `run_cold_tier_retention_with_report` evicts expired hot segments from manifest
        //    while preserving the on-disk `.seg` file during the grace period (preventing reader ENOENT!).
        let ret_dir = TestTempDir::new("ws3_p1_1_grace");
        let ret_coord = ManifestCoordinator::open(ret_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let expired_ts = (now - Duration::days(30)).timestamp_millis();
        let expired_seg_path = ret_dir.path().join("expired_hot_grace.seg");
        rowexp_commit(
            &ret_coord,
            ret_dir.path(),
            "expired_hot_grace",
            vec![rowexp_record(
                mint_uuidv8(expired_ts, 1007, 1, 1),
                expired_ts,
                1007,
                "sysmon",
                "expired-host",
            )],
            TIER_L0,
        );
        assert!(expired_seg_path.is_file());

        let ret_backend = Arc::new(NanoOcsfBackend::open(ret_dir.path()).unwrap());
        let rep = ret_backend
            .run_cold_tier_retention_with_report(7)
            .await
            .unwrap();
        assert_eq!(rep.hot_rows_deleted, 1);
        assert_eq!(ret_backend.storage_stats().segment_count, 0);
        assert!(
            expired_seg_path.is_file(),
            "expired hot .seg file must remain on disk during reader-safe GC grace window instead of instant unlink!"
        );

        // 3. Federated hot+cold search MUST propagate `PARTIAL_RESULTS_DEGRADED` when a hot segment
        //    cannot be opened (e.g. corrupt/unavailable hot segment in Multi-VM object store) while
        //    still returning healthy cold Parquet rows!
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use sha2::{Digest, Sha256};

        let fed_data = TestTempDir::new("ws3_p1_1_fed_data");
        let fed_cold = TestTempDir::new("ws3_p1_1_fed_cold");
        let fed_coord = ManifestCoordinator::open(fed_data.path()).unwrap();
        let cold_ts = (now - Duration::days(10)).timestamp_millis();
        let hot_ts = now_ms - 60_000;

        // Tier 5 cold rows to real cold Parquet so we can register its exact bytes in Multi-VM catalog.
        let cold_recs: Vec<OcsfRecord> = (0..5u64)
            .map(|i| {
                rowexp_record(
                    mint_uuidv8(cold_ts + i as i64 * 1000, 1007, 1, i + 1),
                    cold_ts + i as i64 * 1000,
                    1007,
                    "sysmon",
                    &format!("cold-host-{i}"),
                )
            })
            .collect();
        rowexp_commit(&fed_coord, fed_data.path(), "fed_cold_seg", cold_recs, TIER_L2);

        let local_cold_cfg = ColdTierConfig::local(fed_cold.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let local_cold_store = local_cold_cfg.build_object_store().unwrap().unwrap();
        let tier_rep = run_cold_tier_cycle_coordinated(
            &fed_coord,
            &local_cold_cfg,
            local_cold_store.as_ref(),
            &ColdTierOptions::from_config(&local_cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(tier_rep.segments_tiered, 1);

        let local_live =
            LiveOcsfStore::open_with_cold_tier(fed_data.path(), local_cold_cfg.clone()).unwrap();
        let cold_ref = local_live.snapshot().cold_segments[0].clone();
        let cold_pq_bytes = local_cold_store.get_all(&cold_ref.object_key).unwrap();

        let mvm_dir = TestTempDir::new("ws3_p1_1_mvm_fed");
        let mvm_catalog = Arc::new(InMemorySegmentCatalog::new());
        let mvm_store = Arc::new(InMemoryObjectStore::new());
        mvm_store.put(&cold_ref.object_key, &cold_pq_bytes).unwrap();
        mvm_catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: cold_ref.segment_id.clone(),
                node_id: "compactor-1".into(),
                object_key: cold_ref.object_key.clone(),
                object_uri: format!("rustfs://nanostore/{}", cold_ref.object_key),
                format: SegmentFormat::Parquet,
                sha256: cold_ref.sha256.clone(),
                class_uid: cold_ref.class_uid,
                ocsf_version: cold_ref.ocsf_version,
                min_event_time_ms: cold_ref.min_event_time_ms,
                max_event_time_ms: cold_ref.max_event_time_ms,
                row_count: cold_ref.row_count,
                bytes: cold_ref.bytes,
                raw_wire_bytes: cold_ref.raw_wire_bytes,
                source_type_ids: cold_ref.source_type_ids.clone(),
                source_type_names: cold_ref.source_type_names.clone(),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: cold_ref.tenant_ids.clone(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                created_at_ms: cold_ref.tiered_at_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        // Register 1 corrupt hot `.seg` in the Multi-VM catalog so lazy hot segment open fails!
        let corrupt_hot_key = "segments/node=ingest-1/day=2026-12-06/fed_hot_corrupt.seg";
        let corrupt_bytes = b"not-a-valid-ocsf-seg-file-header-or-footer";
        mvm_store.put(corrupt_hot_key, corrupt_bytes).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(corrupt_bytes);
        let corrupt_sha: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
        mvm_catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "fed-hot-corrupt".into(),
                node_id: "ingest-1".into(),
                object_key: corrupt_hot_key.into(),
                object_uri: format!("rustfs://nanostore/{corrupt_hot_key}"),
                format: SegmentFormat::Seg,
                sha256: corrupt_sha,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: hot_ts,
                max_event_time_ms: hot_ts,
                row_count: 1,
                bytes: corrupt_bytes.len() as u64,
                raw_wire_bytes: 160,
                source_type_ids: vec![deterministic_source_type_id("sysmon")],
                source_type_names: std::collections::BTreeMap::from([(
                    deterministic_source_type_id("sysmon"),
                    "sysmon".into(),
                )]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: hot_ts,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let fed_backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm_and_reader_cap(
                mvm_dir.path(),
                mvm_catalog,
                mvm_store,
                local_cold_cfg,
                8,
            )
            .unwrap(),
        );
        let tr = TimeRangeInput::new(now - Duration::days(20), now + Duration::minutes(1));
        let req = SearchRequest {
            query: "class_uid=1007".to_string(),
            time_range: tr,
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
        let resp = fed_backend
            .execute_search(&req, &ScopeSet::unrestricted())
            .await
            .expect("federated search should return healthy cold rows with degraded warning when hot fails");
        assert_eq!(resp.results.len(), 5, "all 5 cold rows must still be returned");
        let codes: Vec<&str> = resp
            .warnings
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|w| w.code.as_str())
            .collect();
        assert!(
            codes.contains(&"PARTIAL_RESULTS_DEGRADED"),
            "federated search must propagate PARTIAL_RESULTS_DEGRADED when hot segments fail, got: {codes:?}"
        );

        // 4. Cold-tier truncation propagation (`COLD_RESULTS_TRUNCATED`): seed 10 distinct cold
        //    hostnames into cold Parquet and cap engine `result_limit` to 3 so DuckDB truncates
        //    the federated `| stats count by device.hostname` aggregation (`qres.truncated = true`)
        //    and emits `COLD_RESULTS_TRUNCATED` instead of silently dropping it!
        let trunc_data = TestTempDir::new("ws3_p1_1_trunc_data");
        let trunc_cold = TestTempDir::new("ws3_p1_1_trunc_cold");
        let trunc_coord = ManifestCoordinator::open(trunc_data.path()).unwrap();
        let trunc_cold_recs: Vec<OcsfRecord> = (0..10u64)
            .map(|i| {
                rowexp_record(
                    mint_uuidv8(cold_ts + (i as i64 * 1000), 1007, 1, i + 1),
                    cold_ts + (i as i64 * 1000),
                    1007,
                    "sysmon",
                    &format!("cold-trunc-host-{i:02}"),
                )
            })
            .collect();
        rowexp_commit(&trunc_coord, trunc_data.path(), "fed_trunc_cold", trunc_cold_recs, TIER_L2);
        let trunc_cfg = ColdTierConfig::local(trunc_cold.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let trunc_store = trunc_cfg.build_object_store().unwrap().unwrap();
        let trunc_tier = run_cold_tier_cycle_coordinated(
            &trunc_coord,
            &trunc_cfg,
            trunc_store.as_ref(),
            &ColdTierOptions::from_config(&trunc_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(trunc_tier.segments_tiered, 1);

        let trunc_live =
            Arc::new(LiveOcsfStore::open_with_cold_tier(trunc_data.path(), trunc_cfg).unwrap());
        let mut trunc_backend = NanoOcsfBackend::from_store(trunc_live);
        trunc_backend
            .set_engine_for_tests(Arc::new(nano_spool::query::QueryEngine::default().with_result_limit(3)));
        let trunc_backend = Arc::new(trunc_backend);
        let stats_req = SearchRequest {
            query: "class_uid=1007 | stats count by device.hostname".to_string(),
            time_range: TimeRangeInput::new(now - Duration::days(20), now + Duration::minutes(1)),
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
        let trunc_resp = trunc_backend
            .execute_search(&stats_req, &ScopeSet::unrestricted())
            .await
            .expect("federated stats query over capped cold groups");
        let trunc_codes: Vec<&str> = trunc_resp
            .warnings
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|w| w.code.as_str())
            .collect();
        assert!(
            trunc_codes.contains(&"COLD_RESULTS_TRUNCATED"),
            "truncated federated cold scan must propagate COLD_RESULTS_TRUNCATED warning, got: {trunc_codes:?}"
        );
    }

    static T3_3_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<String>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, val: &str) -> Self {
            let prev = std::env::var(key).ok();
            // SAFETY: serialized via `T3_3_ENV_LOCK` across all T3.3 tests modifying this flag.
            unsafe {
                std::env::set_var(key, val);
            }
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.prev {
                    Some(v) => std::env::set_var(self.key, v),
                    None => std::env::remove_var(self.key),
                }
            }
        }
    }

    /// Counting & fault-injecting `ObjectStore` wrapper for end-to-end T3.3 Cold Parquet proofs.
    struct T33CountingStore {
        inner: nano_spool::storage::object_store::InMemoryObjectStore,
        parquet_reads: std::sync::atomic::AtomicUsize,
        fail_all_parquet: std::sync::atomic::AtomicBool,
        fail_keys: std::sync::RwLock<std::collections::HashSet<String>>,
    }

    impl T33CountingStore {
        fn new() -> Self {
            Self {
                inner: nano_spool::storage::object_store::InMemoryObjectStore::new(),
                parquet_reads: std::sync::atomic::AtomicUsize::new(0),
                fail_all_parquet: std::sync::atomic::AtomicBool::new(false),
                fail_keys: std::sync::RwLock::new(std::collections::HashSet::new()),
            }
        }
        fn parquet_read_count(&self) -> usize {
            self.parquet_reads.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn reset_parquet_reads(&self) {
            self.parquet_reads
                .store(0, std::sync::atomic::Ordering::SeqCst);
        }
        fn set_fail_all_parquet(&self, v: bool) {
            self.fail_all_parquet
                .store(v, std::sync::atomic::Ordering::SeqCst);
        }
        fn fail_key(&self, key: &str) {
            self.fail_keys.write().unwrap().insert(key.to_string());
        }
        fn should_fail(&self, key: &str) -> bool {
            (self
                .fail_all_parquet
                .load(std::sync::atomic::Ordering::SeqCst)
                && key.ends_with(".parquet"))
                || self.fail_keys.read().unwrap().contains(key)
        }
    }

    impl nano_spool::storage::object_store::ObjectStore for T33CountingStore {
        fn head(&self, key: &str) -> nano_spool::storage::Result<nano_spool::storage::ObjectMeta> {
            if self.should_fail(key) {
                return Err(nano_spool::storage::StorageError::Io(
                    std::io::Error::other(format!("injected cold S3 outage head({key})")),
                ));
            }
            self.inner.head(key)
        }
        fn get_range(
            &self,
            key: &str,
            offset: u64,
            len: usize,
        ) -> nano_spool::storage::Result<Vec<u8>> {
            if key.ends_with(".parquet") {
                self.parquet_reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            if self.should_fail(key) {
                return Err(nano_spool::storage::StorageError::Io(
                    std::io::Error::other(format!("injected cold S3 outage get_range({key})")),
                ));
            }
            self.inner.get_range(key, offset, len)
        }
        fn get_all(&self, key: &str) -> nano_spool::storage::Result<Vec<u8>> {
            if key.ends_with(".parquet") {
                self.parquet_reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            if self.should_fail(key) {
                return Err(nano_spool::storage::StorageError::Io(
                    std::io::Error::other(format!("injected cold S3 outage get_all({key})")),
                ));
            }
            self.inner.get_all(key)
        }
        fn put(
            &self,
            key: &str,
            data: &[u8],
        ) -> nano_spool::storage::Result<nano_spool::storage::ObjectMeta> {
            self.inner.put(key, data)
        }
        fn put_if_match(
            &self,
            key: &str,
            data: &[u8],
            expected_etag: Option<&str>,
        ) -> nano_spool::storage::Result<nano_spool::storage::ObjectMeta> {
            self.inner.put_if_match(key, data, expected_etag)
        }
        fn delete(&self, key: &str) -> nano_spool::storage::Result<()> {
            self.inner.delete(key)
        }
        fn list_prefix(
            &self,
            prefix: &str,
        ) -> nano_spool::storage::Result<Vec<nano_spool::storage::ObjectMeta>> {
            self.inner.list_prefix(prefix)
        }
    }

    fn t33_make_record(
        seq: u64,
        ts_ms: i64,
        class_uid: u32,
        class_name: &str,
        source_type: &str,
        src_ip: &str,
        dst_ip: &str,
        hostname: &str,
        bytes_out: i64,
        msg: &str,
    ) -> OcsfRecord {
        use nano_spool::types::mint_uuidv8;
        let st_id = deterministic_source_type_id(source_type);
        let id = mint_uuidv8(ts_ms, class_uid, st_id, seq);
        let payload = json!({
            "class_uid": class_uid,
            "class_name": class_name,
            "time": ts_ms,
            "metadata": {
                "uid": uuid::Uuid::from_bytes(id).to_string(),
                "version": "1.1.0",
                "log_source": source_type,
            },
            "src_endpoint": { "ip": src_ip, "port": 50000 + (seq as i64 % 500) },
            "dst_endpoint": { "ip": dst_ip, "port": 443 },
            "device": { "hostname": hostname },
            "traffic": { "bytes_out": bytes_out, "bytes_in": bytes_out / 2 },
            "message": msg,
        });
        let wire_bytes = payload.to_string().len();
        OcsfRecord {
            id,
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 50,
            class_uid,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: st_id,
            source_type: source_type.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    fn t33_commit_tenant(
        coord: &ManifestCoordinator,
        dir: &std::path::Path,
        seg_id: &str,
        tenant_id: &str,
        records: Vec<OcsfRecord>,
        tier: &str,
    ) {
        let seg_file = format!("{seg_id}.seg");
        let seg_path = dir.join(&seg_file);
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_path,
            records,
            WriterConfig {
                segment_id: seg_id.to_string(),
                tenant_id: tenant_id.to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write t33 seg");
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, seg_file, tier), None)
            .expect("commit t33 seg");
    }

    fn t33_json_approx_eq(a: &Value, b: &Value, key: &str) -> bool {
        match (a, b) {
            (Value::Number(na), Value::Number(nb)) => {
                let fa = na.as_f64().unwrap_or(f64::NAN);
                let fb = nb.as_f64().unwrap_or(f64::NAN);
                if key.contains("estdc") || key.contains("p95") || key.contains("perc") {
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

    #[tokio::test]
    async fn t3_3_e2e_parity_cold_parquet_gear1_vs_duckdb_and_hot_cold_skip() {
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::ObjectStore;

        let _env_mutex = T3_3_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let data_dir = TestTempDir::new("t33_parity_data");
        let cold_dir = TestTempDir::new("t33_parity_cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        // Anchor cold rows 12 days ago and hot rows 2 hours ago (both aligned cleanly to 1h buckets).
        let hour_ms: i64 = 3_600_000;
        let cold_base = ((now_ms - 12 * 86_400_000) / hour_ms) * hour_ms;
        let hot_base = ((now_ms - 2 * hour_ms) / hour_ms) * hour_ms;

        // Cold segments (tiered to real Zstd Parquet via `run_cold_tier_cycle_coordinated`):
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_cold_net_a",
            "tenant-a",
            vec![
                t33_make_record(1, cold_base + 10_000, 4001, "Network Activity", "zeek_conn", "10.0.0.1", "8.8.8.8", "web-01", 200, "cold net 1"),
                t33_make_record(2, cold_base + 20_000, 4001, "Network Activity", "zeek_conn", "10.0.0.1", "9.9.9.9", "web-03", 1500, "cold net 2"),
                t33_make_record(3, cold_base + 30_000, 4001, "Network Activity", "zeek_conn", "10.0.0.2", "1.1.1.1", "app-01", 300, "cold net 3"),
                t33_make_record(4, cold_base + hour_ms + 10_000, 4001, "Network Activity", "zeek_conn", "10.0.0.2", "8.8.4.4", "app-03", 2000, "cold net 4"),
                t33_make_record(5, cold_base + hour_ms + 20_000, 4001, "Network Activity", "zeek_conn", "10.0.0.3", "1.1.1.1", "db-02", 500, "cold net 5"),
                t33_make_record(6, cold_base + hour_ms + 30_000, 4001, "Network Activity", "zeek_conn", "10.0.0.1", "8.8.8.8", "web-02", 600, "cold net 6"),
            ],
            TIER_L2,
        );
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_cold_proc_a",
            "tenant-a",
            vec![
                t33_make_record(7, cold_base + 40_000, 1007, "Process Activity", "sysmon", "10.0.0.1", "127.0.0.1", "web-01", 90, "cold proc 1"),
                t33_make_record(8, cold_base + hour_ms + 40_000, 1007, "Process Activity", "sysmon", "10.0.0.3", "127.0.0.1", "db-01", 110, "cold proc 2"),
            ],
            TIER_L2,
        );
        // Tenant B cold segment (must NEVER leak into tenant-a searches!).
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_cold_net_b",
            "tenant-b",
            vec![t33_make_record(
                9,
                cold_base + 50_000,
                4001,
                "Network Activity",
                "zeek_conn",
                "10.0.0.1",
                "8.8.8.8",
                "tenant-b-secret",
                99_999,
                "tenant b secret",
            )],
            TIER_L2,
        );

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 3);

        // Hot segments (recent, stay on NVMe):
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_hot_net_a",
            "tenant-a",
            vec![
                t33_make_record(11, hot_base + 10_000, 4001, "Network Activity", "zeek_conn", "10.0.0.1", "8.8.8.8", "web-01", 100, "hot net 1"),
                t33_make_record(12, hot_base + 20_000, 4001, "Network Activity", "zeek_conn", "10.0.0.1", "1.1.1.1", "web-02", 400, "hot net 2"),
                t33_make_record(13, hot_base + 30_000, 4001, "Network Activity", "zeek_conn", "10.0.0.2", "8.8.8.8", "app-01", 900, "hot net 3"),
                t33_make_record(14, hot_base + hour_ms + 10_000, 4001, "Network Activity", "zeek_conn", "10.0.0.2", "9.9.9.9", "app-02", 1200, "hot net 4"),
                t33_make_record(15, hot_base + hour_ms + 20_000, 4001, "Network Activity", "zeek_conn", "10.0.0.3", "8.8.8.8", "db-01", 250, "hot net 5"),
                t33_make_record(16, hot_base + hour_ms + 30_000, 4001, "Network Activity", "zeek_conn", "10.0.0.1", "4.2.2.1", "web-01", 700, "hot net 6"),
            ],
            TIER_L0,
        );
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_hot_proc_a",
            "tenant-a",
            vec![
                t33_make_record(17, hot_base + 40_000, 1007, "Process Activity", "sysmon", "10.0.0.1", "127.0.0.1", "web-01", 50, "hot proc 1"),
                t33_make_record(18, hot_base + hour_ms + 40_000, 1007, "Process Activity", "sysmon", "10.0.0.2", "127.0.0.1", "app-01", 80, "hot proc 2"),
            ],
            TIER_L0,
        );

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone()).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live)).for_tenant(Some("tenant-a".into()));
        let tr = TimeRangeInput::new(now - Duration::days(30), now + Duration::minutes(5));
        let scope = ScopeSet::unrestricted();

        let cases: [(&str, &str, &[&str]); 7] = [
            (
                "single_pass_class_scan",
                r#"class_uid=4001"#,
                &["id", "timestamp", "src_endpoint.ip", "dst_endpoint.ip", "traffic.bytes_out"],
            ),
            (
                "filtered_scan_class_and_ip",
                r#"class_uid=4001 src_endpoint.ip="10.0.0.1" | sort -time | head 20"#,
                &["id", "timestamp", "src_endpoint.ip", "dst_endpoint.ip", "traffic.bytes_out"],
            ),
            (
                "sort_time_head",
                r#"class_uid=4001 | sort -time | head 6"#,
                &["id", "timestamp", "device.hostname", "traffic.bytes_out"],
            ),
            (
                "sort_bytes_head",
                r#"class_uid=4001 | sort -traffic.bytes_out | head 5"#,
                &["id", "device.hostname", "traffic.bytes_out"],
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
                "top_3_src_ip",
                r#"* | top 3 src_endpoint.ip"#,
                &["src_endpoint.ip", "count"],
            ),
        ];

        for (label, query, keys) in cases {
            let req = SearchRequest {
                query: query.to_string(),
                time_range: tr.clone(),
                limit: Some(50),
                offset: Some(0),
                include_sql: Some(true),
                skip_histogram: false,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: None,
                dataset: None,
                deep_scan: None,
            };

            let resp_g1 = {
                let _g = EnvVarGuard::set("NANO_GEAR1_COLD_PARQUET", "true");
                backend.execute_search(&req, &scope).await.unwrap_or_else(|e| {
                    panic!("{label} (Gear-1 Cold Parquet) failed: {e}")
                })
            };
            let g1_sql = resp_g1
                .generated_sql
                .as_ref()
                .map(|s| s.as_str().to_string())
                .unwrap_or_default();
            assert!(
                g1_sql.contains("executed_gear=gear1-rust+cold-parquet"),
                "{label}: expected Gear-1 Cold Parquet execution, got sql: {g1_sql}"
            );

            let resp_duck = {
                let _g = EnvVarGuard::set("NANO_GEAR1_COLD_PARQUET", "false");
                backend.execute_search(&req, &scope).await.unwrap_or_else(|e| {
                    panic!("{label} (DuckDB kill-switch) failed: {e}")
                })
            };
            assert_eq!(
                resp_g1.total_count, resp_duck.total_count,
                "{label}: total_count mismatch (gear1={} vs duck={})",
                resp_g1.total_count, resp_duck.total_count
            );
            assert_eq!(
                resp_g1.results.len(),
                resp_duck.results.len(),
                "{label}: results len mismatch (gear1={} vs duck={})",
                resp_g1.results.len(),
                resp_duck.results.len()
            );
            for (idx, (rg, rd)) in resp_g1.results.iter().zip(resp_duck.results.iter()).enumerate() {
                for &k in keys {
                    let vg = rg.get(k).unwrap_or(&Value::Null);
                    let vd = rd.get(k).unwrap_or(&Value::Null);
                    assert!(
                        t33_json_approx_eq(vg, vd, k),
                        "{label}: row {idx} key `{k}` mismatch: gear1={vg:?} vs duck={vd:?}\nrg={rg:?}\nrd={rd:?}"
                    );
                }
            }
            // Tenant B secret must NEVER appear in ANY result row!
            let serialized = serde_json::to_string(&resp_g1.results).unwrap();
            assert!(
                !serialized.contains("tenant-b-secret"),
                "{label}: cross-tenant leak detected!"
            );
        }

        // End-to-end Hot-fills-Top-K Cold-Skip proof:
        // 12 newer hot rows + 6 older cold rows in Multi-VM catalog backed by `T33CountingStore`.
        // `class_uid=4001 | sort -time | head 10` with `skip_histogram = true` must issue 0 Parquet reads!
        let _g_on = EnvVarGuard::set("NANO_GEAR1_COLD_PARQUET", "true");
        let skip_dir = TestTempDir::new("t33_skip_mvm");
        let counting_store = Arc::new(T33CountingStore::new());
        let catalog = Arc::new(InMemorySegmentCatalog::new());

        // Copy real cold Parquet bytes from `t33_cold_net_a` into counting_store + catalog.
        let src_snap = LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone())
            .unwrap()
            .snapshot();
        let cold_ref = src_snap
            .cold_segments
            .iter()
            .find(|c| c.segment_id == "t33_cold_net_a")
            .unwrap()
            .clone();
        let pq_bytes = cold_store.get_all(&cold_ref.object_key).unwrap();
        counting_store.put(&cold_ref.object_key, &pq_bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: cold_ref.segment_id.clone(),
                node_id: "compactor-1".into(),
                object_key: cold_ref.object_key.clone(),
                object_uri: format!("mem://{}", cold_ref.object_key),
                format: SegmentFormat::Parquet,
                sha256: cold_ref.sha256.clone(),
                class_uid: cold_ref.class_uid,
                ocsf_version: cold_ref.ocsf_version,
                min_event_time_ms: cold_ref.min_event_time_ms,
                max_event_time_ms: cold_ref.max_event_time_ms,
                row_count: cold_ref.row_count,
                bytes: cold_ref.bytes,
                raw_wire_bytes: cold_ref.raw_wire_bytes,
                source_type_ids: cold_ref.source_type_ids.clone(),
                source_type_names: cold_ref.source_type_names.clone(),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: cold_ref.tenant_ids.clone(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                created_at_ms: cold_ref.tiered_at_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        // Register 12 newer hot rows as a hot `.seg` in the same catalog.
        let hot12_recs: Vec<OcsfRecord> = (0..12u64)
            .map(|i| {
                t33_make_record(
                    500 + i,
                    hot_base + (i as i64) * 1_000,
                    4001,
                    "Network Activity",
                    "zeek_conn",
                    "10.0.0.1",
                    "8.8.8.8",
                    &format!("hot-top-{i:02}"),
                    100 + i as i64,
                    "hot top",
                )
            })
            .collect();
        let (hot12_bytes, hot12_meta) = SegmentWriter::write_to_vec(
            hot12_recs,
            WriterConfig {
                segment_id: "t33_hot12".into(),
                tenant_id: "tenant-a".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let hot12_key = "segments/hot/t33_hot12.seg";
        counting_store.put(hot12_key, &hot12_bytes).unwrap();
        let hot12_sha = sha256(&hot12_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "t33_hot12".into(),
                node_id: "ingest-1".into(),
                object_key: hot12_key.into(),
                object_uri: format!("mem://{hot12_key}"),
                format: SegmentFormat::Seg,
                sha256: hot12_sha,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: hot12_meta.min_event_time_ms,
                max_event_time_ms: hot12_meta.max_event_time_ms,
                row_count: hot12_meta.row_count,
                bytes: hot12_bytes.len() as u64,
                raw_wire_bytes: hot12_meta.raw_wire_bytes,
                source_type_ids: hot12_meta.source_type_ids.clone(),
                source_type_names: hot12_meta
                    .source_type_names
                    .iter()
                    .map(|(&k, v)| (k, v.clone()))
                    .collect(),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["tenant-a".into()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: hot12_meta.max_event_time_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let skip_backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm_and_reader_cap(
                skip_dir.path(),
                catalog,
                counting_store.clone(),
                cold_cfg,
                8,
            )
            .unwrap(),
        )
        .for_tenant(Some("tenant-a".into()));
        counting_store.reset_parquet_reads();
        let skip_req = SearchRequest {
            query: "class_uid=4001 | sort -time | head 10".to_string(),
            time_range: tr,
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(true),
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
        let skip_resp = skip_backend.execute_search(&skip_req, &scope).await.unwrap();
        assert_eq!(skip_resp.results.len(), 10);
        assert_eq!(
            counting_store.parquet_read_count(),
            0,
            "Hot-fills-Top-K over 30d window MUST skip fetching cold Parquet files completely!"
        );
        assert_eq!(
            skip_resp.results[0].get("device.hostname").and_then(Value::as_str),
            Some("hot-top-11")
        );
    }

    #[tokio::test]
    async fn t3_3_e2e_gdpr_redaction_cross_tenant_outage_503_and_partial_degraded() {
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::ObjectStore;
        use nanosiem_core::search::external_executor::{
            with_gdpr_tenant, ExternalSearchExecutor, GdprRedactingExternalExecutor,
            GdprRedactionCache, GdprTombstone,
        };

        let _env_mutex = T3_3_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _g_on = EnvVarGuard::set("NANO_GEAR1_COLD_PARQUET", "true");

        let data_dir = TestTempDir::new("t33_sec_data");
        let cold_dir = TestTempDir::new("t33_sec_cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts = now_ms - 12 * 86_400_000;
        let hot_ts = now_ms - 120_000;

        // Cold segments:
        // 1. tenant-a zeek_conn containing GDPR tombstoned PII `victim@example.com`
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_sec_cold_a1",
            "tenant-a",
            vec![t33_make_record(
                1,
                cold_ts,
                4001,
                "Network Activity",
                "zeek_conn",
                "10.10.0.1",
                "8.8.8.8",
                "cold-victim-host",
                300,
                "cold event for victim@example.com",
            )],
            TIER_L2,
        );
        // 2. tenant-a sysmon (for denied source_type test AND partial outage healthy segment)
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_sec_cold_a2",
            "tenant-a",
            vec![t33_make_record(
                2,
                cold_ts + 5_000,
                4001,
                "Network Activity",
                "sysmon",
                "10.10.0.2",
                "8.8.8.8",
                "cold-sysmon-host",
                400,
                "cold sysmon event",
            )],
            TIER_L2,
        );
        // 3. tenant-b (cross-tenant isolation proof)
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_sec_cold_b",
            "tenant-b",
            vec![t33_make_record(
                3,
                cold_ts + 10_000,
                4001,
                "Network Activity",
                "zeek_conn",
                "10.10.0.9",
                "8.8.8.8",
                "tenant-b-private-host",
                999,
                "tenant-b private data",
            )],
            TIER_L2,
        );

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 3);

        // Hot segment: tenant-a with same tombstoned PII `victim@example.com`
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_sec_hot_a",
            "tenant-a",
            vec![t33_make_record(
                4,
                hot_ts,
                4001,
                "Network Activity",
                "zeek_conn",
                "10.10.0.1",
                "1.1.1.1",
                "hot-victim-host",
                500,
                "hot event for victim@example.com",
            )],
            TIER_L0,
        );

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone()).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let core_exec: Arc<dyn ExternalSearchExecutor> = Arc::new(
            crate::nano_ocsf::backend::NanoOcsfCoreSearchExecutor::new(Arc::clone(&backend)),
        );
        let gdpr_cache = Arc::new(GdprRedactionCache::new(std::time::Duration::from_secs(60)));
        gdpr_cache.record_active_tombstone(GdprTombstone {
            tenant_id: "tenant-a".into(),
            subject_identifier: "victim@example.com".into(),
            subject_hash: None,
            subject_type: "email".into(),
            request_id: uuid::Uuid::now_v7(),
        });
        let gdpr_exec = GdprRedactingExternalExecutor::new(core_exec, gdpr_cache);

        let tr = TimeRangeInput::new(now - Duration::days(30), now + Duration::minutes(5));
        let req = SearchRequest {
            query: "class_uid=4001".to_string(),
            time_range: tr.clone(),
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(true),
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

        // 1. GDPR Art. 17 redaction + cross-tenant isolation + denied source_type!
        let deny_sysmon = ScopeSet::from_denied(BTreeSet::from(["sysmon".to_string()]));
        let resp = with_gdpr_tenant("tenant-a", async {
            gdpr_exec.execute_search(req.clone(), &deny_sysmon).await
        })
        .await
        .expect("GDPR-wrapped hot+cold Gear-1 search should succeed");

        assert_eq!(resp.results.len(), 2, "1 hot + 1 cold tenant-a zeek_conn row (sysmon denied, tenant-b isolated)");
        let json_blob = serde_json::to_string(&resp.results).unwrap();
        assert!(
            !json_blob.contains("victim@example.com"),
            "GDPR tombstoned email MUST be redacted across BOTH hot and cold results: {json_blob}"
        );
        assert!(
            !json_blob.contains("tenant-b-private-host"),
            "tenant-b cold row must NEVER leak into tenant-a results"
        );
        assert!(
            !json_blob.contains("cold-sysmon-host"),
            "denied source_type `sysmon` must NEVER appear"
        );

        // 2. 100% S3 cold outage -> fail-closed 503 (`SearchError::InternalError`) AND
        //    partial S3 cold outage (1 of 2 cold files fails) -> healthy rows + `PARTIAL_RESULTS_DEGRADED`!
        let mvm_dir = TestTempDir::new("t33_outage_mvm");
        let outage_store = Arc::new(T33CountingStore::new());
        let outage_catalog = Arc::new(InMemorySegmentCatalog::new());

        let snap = LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone())
            .unwrap()
            .snapshot();
        let ref1 = snap
            .cold_segments
            .iter()
            .find(|c| c.segment_id == "t33_sec_cold_a1")
            .unwrap()
            .clone();
        let ref2 = snap
            .cold_segments
            .iter()
            .find(|c| c.segment_id == "t33_sec_cold_a2")
            .unwrap()
            .clone();
        for cref in [&ref1, &ref2] {
            let bytes = cold_store.get_all(&cref.object_key).unwrap();
            outage_store.put(&cref.object_key, &bytes).unwrap();
            outage_catalog
                .register_segment(CatalogSegmentRecord {
                    segment_id: cref.segment_id.clone(),
                    node_id: "compactor-1".into(),
                    object_key: cref.object_key.clone(),
                    object_uri: format!("mem://{}", cref.object_key),
                    format: SegmentFormat::Parquet,
                    sha256: cref.sha256.clone(),
                    class_uid: cref.class_uid,
                    ocsf_version: cref.ocsf_version,
                    min_event_time_ms: cref.min_event_time_ms,
                    max_event_time_ms: cref.max_event_time_ms,
                    row_count: cref.row_count,
                    bytes: cref.bytes,
                    raw_wire_bytes: cref.raw_wire_bytes,
                    source_type_ids: cref.source_type_ids.clone(),
                    source_type_names: cref.source_type_names.clone(),
                    source_type_counts: std::collections::BTreeMap::new(),
                    tenant_ids: cref.tenant_ids.clone(),
                    tier: CatalogTier::Cold,
                    compaction_level: 2,
                    created_at_ms: cref.tiered_at_ms,
                    tombstoned_at_ms: None,
                    flush_id: None,
                })
                .await
                .unwrap();
        }
        let outage_backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm_and_reader_cap(
                mvm_dir.path(),
                outage_catalog,
                outage_store.clone(),
                cold_cfg,
                8,
            )
            .unwrap(),
        )
        .for_tenant(Some("tenant-a".into()));

        // 100% cold outage -> MUST fail closed with `SearchError::InternalError` (HTTP 503 Unavailable)!
        outage_store.set_fail_all_parquet(true);
        let outage_err = outage_backend
            .execute_search(&req, &ScopeSet::unrestricted())
            .await
            .expect_err("100% cold S3 outage must fail closed");
        assert!(
            matches!(outage_err, SearchError::InternalError(_)),
            "100% cold S3 outage must map to SearchError::InternalError (503 Unavailable), got: {outage_err:?}"
        );

        // Partial cold outage (only `ref2` fails) -> returns `ref1` row + `PARTIAL_RESULTS_DEGRADED`!
        outage_store.set_fail_all_parquet(false);
        outage_store.fail_key(&ref2.object_key);
        let partial_resp = outage_backend
            .execute_search(&req, &ScopeSet::unrestricted())
            .await
            .expect("partial cold outage must return healthy rows with degraded warning");
        assert_eq!(partial_resp.results.len(), 1);
        assert_eq!(
            partial_resp.results[0]
                .get("device.hostname")
                .and_then(Value::as_str),
            Some("cold-victim-host")
        );
        let partial_codes: Vec<&str> = partial_resp
            .warnings
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|w| w.code.as_str())
            .collect();
        assert!(
            partial_codes.contains(&"PARTIAL_RESULTS_DEGRADED"),
            "partial cold outage must emit PARTIAL_RESULTS_DEGRADED warning, got: {partial_codes:?}"
        );
    }

    #[tokio::test]
    async fn t3_3_direct_plan_fail_closed_partial_outage_and_seg_v3_hot_plus_cold_parity() {
        use nano_spool::query::npl::{optimize_plan, parse_npl};
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::ObjectStore;

        let _env_mutex = T3_3_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let data_dir = TestTempDir::new("t33_v3_cross_data");
        let cold_dir = TestTempDir::new("t33_v3_cross_cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts = now_ms - 12 * 86_400_000;
        let hot_ts = now_ms - 120_000;

        // 1. Two cold segments tiered to real Parquet.
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_cross_cold_1",
            "tenant-a",
            vec![
                t33_make_record(1, cold_ts + 1_000, 4001, "Network Activity", "zeek_conn", "10.0.0.1", "8.8.8.8", "cold-v3-host-1", 300, "cold 1"),
                t33_make_record(2, cold_ts + 2_000, 4001, "Network Activity", "zeek_conn", "10.0.0.2", "1.1.1.1", "cold-v3-host-2", 700, "cold 2"),
            ],
            TIER_L2,
        );
        t33_commit_tenant(
            &coord,
            data_dir.path(),
            "t33_cross_cold_2",
            "tenant-a",
            vec![t33_make_record(
                3,
                cold_ts + 3_000,
                4001,
                "Network Activity",
                "zeek_conn",
                "10.0.0.1",
                "9.9.9.9",
                "cold-v3-host-3",
                500,
                "cold 3",
            )],
            TIER_L2,
        );

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 2);

        // 2. Write a `.seg` v3 hot segment (`with_format_version(3)`)!
        let v3_seg_file = "t33_cross_hot_v3.seg";
        let v3_seg_path = data_dir.path().join(v3_seg_file);
        let (v3_meta, _) = write_segment_atomic_with_sidecar(
            &v3_seg_path,
            vec![
                t33_make_record(11, hot_ts + 1_000, 4001, "Network Activity", "zeek_conn", "10.0.0.1", "8.8.8.8", "hot-v3-host-1", 400, "hot v3 1"),
                t33_make_record(12, hot_ts + 2_000, 4001, "Network Activity", "zeek_conn", "10.0.0.2", "4.2.2.1", "hot-v3-host-2", 1200, "hot v3 2"),
            ],
            WriterConfig {
                segment_id: "t33_cross_hot_v3".into(),
                tenant_id: "tenant-a".into(),
                ..WriterConfig::default()
            }
            .with_format_version(3),
        )
        .expect("write .seg v3 hot segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&v3_meta, v3_seg_file.into(), TIER_L0),
                None,
            )
            .expect("commit .seg v3 hot segment");

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone()).unwrap());
        let snap = live.snapshot();
        assert_eq!(snap.segments.len(), 1);
        assert_eq!(
            snap.segments[0].open().unwrap().footer().format_version,
            3,
            "hot segment must be loaded as .seg v3"
        );
        let backend = Arc::new(NanoOcsfBackend::from_store(live)).for_tenant(Some("tenant-a".into()));
        let tr = TimeRangeInput::new(now - Duration::days(30), now + Duration::minutes(5));
        let scope = ScopeSet::unrestricted();

        // Cross-component `.seg` v3 hot + cold Parquet parity (`true` vs `false`), ALSO exercising
        // `class_uid=4001 src_endpoint.ip="10.0.0.1"` which verifies the bonus `duckdb_pushdown.rs`
        // system-column guard fix (no dropped hot rows when `NANO_GEAR1_COLD_PARQUET=false`!).
        let cases: [(&str, &str, usize, &[&str]); 4] = [
            (
                "v3_class_and_ip_single_pass",
                r#"class_uid=4001 src_endpoint.ip="10.0.0.1""#,
                3,
                &["id", "device.hostname", "src_endpoint.ip", "traffic.bytes_out"],
            ),
            (
                "v3_sort_time_head",
                "class_uid=4001 | sort -time | head 4",
                4,
                &["id", "device.hostname", "traffic.bytes_out"],
            ),
            (
                "v3_stats_sum",
                "class_uid=4001 | stats count, sum(traffic.bytes_out) as tot by src_endpoint.ip | sort src_endpoint.ip",
                2,
                &["src_endpoint.ip", "count", "tot"],
            ),
            (
                "v3_table_then_rename",
                "class_uid=4001 | table device.hostname | rename device.hostname as host",
                5,
                &["host"],
            ),
        ];

        for (label, query, exp_len, keys) in cases {
            let req = SearchRequest {
                query: query.to_string(),
                time_range: tr.clone(),
                limit: Some(50),
                offset: Some(0),
                include_sql: Some(true),
                skip_histogram: false,
                skip_field_stats: true,
                use_cache: false,
                table_view: false,
                request_id: None,
                async_mode: false,
                priority: None,
                dataset: None,
                deep_scan: None,
            };
            let resp_g1 = {
                let _g = EnvVarGuard::set("NANO_GEAR1_COLD_PARQUET", "true");
                backend.execute_search(&req, &scope).await.unwrap_or_else(|e| {
                    panic!("{label} (Gear-1) failed: {e}")
                })
            };
            let resp_duck = {
                let _g = EnvVarGuard::set("NANO_GEAR1_COLD_PARQUET", "false");
                backend.execute_search(&req, &scope).await.unwrap_or_else(|e| {
                    panic!("{label} (DuckDB) failed: {e}")
                })
            };
            assert_eq!(
                resp_g1.results.len(),
                exp_len,
                "{label}: Gear-1 expected {exp_len} rows, got {}",
                resp_g1.results.len()
            );
            assert_eq!(
                resp_duck.results.len(),
                exp_len,
                "{label}: DuckDB expected {exp_len} rows (must include v3 hot + cold!), got {}",
                resp_duck.results.len()
            );
            let mut g1_rows = resp_g1.results.clone();
            let mut duck_rows = resp_duck.results.clone();
            if label == "v3_table_then_rename" {
                g1_rows.sort_by(|a, b| a["host"].to_string().cmp(&b["host"].to_string()));
                duck_rows.sort_by(|a, b| a["host"].to_string().cmp(&b["host"].to_string()));
            }
            for (idx, (rg, rd)) in g1_rows.iter().zip(duck_rows.iter()).enumerate() {
                for &k in keys {
                    let vg = rg.get(k).unwrap_or(&Value::Null);
                    let vd = rd.get(k).unwrap_or(&Value::Null);
                    assert!(
                        t33_json_approx_eq(vg, vd, k),
                        "{label}: row {idx} key `{k}` mismatch: g1={vg:?} vs duck={vd:?}"
                    );
                }
            }
        }

        // 3. Direct-plan `execute_plan_hot_and_cold_refs_with_lane_and_cancel` MUST fail closed
        //    with `SearchError::InternalError` (HTTP 503) on partial cold outage (1 of 2 fails)!
        let _g_on = EnvVarGuard::set("NANO_GEAR1_COLD_PARQUET", "true");
        let mvm_dir = TestTempDir::new("t33_direct_fc_mvm");
        let outage_store = Arc::new(T33CountingStore::new());
        let outage_catalog = Arc::new(InMemorySegmentCatalog::new());
        for cref in &snap.cold_segments {
            let bytes = cold_store.get_all(&cref.object_key).unwrap();
            outage_store.put(&cref.object_key, &bytes).unwrap();
            outage_catalog
                .register_segment(CatalogSegmentRecord {
                    segment_id: cref.segment_id.clone(),
                    node_id: "compactor-1".into(),
                    object_key: cref.object_key.clone(),
                    object_uri: format!("mem://{}", cref.object_key),
                    format: SegmentFormat::Parquet,
                    sha256: cref.sha256.clone(),
                    class_uid: cref.class_uid,
                    ocsf_version: cref.ocsf_version,
                    min_event_time_ms: cref.min_event_time_ms,
                    max_event_time_ms: cref.max_event_time_ms,
                    row_count: cref.row_count,
                    bytes: cref.bytes,
                    raw_wire_bytes: cref.raw_wire_bytes,
                    source_type_ids: cref.source_type_ids.clone(),
                    source_type_names: cref.source_type_names.clone(),
                    source_type_counts: std::collections::BTreeMap::new(),
                    tenant_ids: cref.tenant_ids.clone(),
                    tier: CatalogTier::Cold,
                    compaction_level: 2,
                    created_at_ms: cref.tiered_at_ms,
                    tombstoned_at_ms: None,
                    flush_id: None,
                })
                .await
                .unwrap();
        }
        outage_store.fail_key(&snap.cold_segments[1].object_key);
        let direct_backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm_and_reader_cap(
                mvm_dir.path(),
                outage_catalog,
                outage_store,
                cold_cfg,
                8,
            )
            .unwrap(),
        )
        .for_tenant(Some("tenant-a".into()));
        let direct_plan = optimize_plan(parse_npl("class_uid=4001 | table device.hostname").unwrap());
        let rbac_a = RbacScope {
            tenant_id: Some("tenant-a".into()),
            ..RbacScope::unrestricted()
        };
        let direct_err = direct_backend
            .execute_plan_hot_and_cold_refs_with_lane_and_cancel(
                &direct_plan,
                &[],
                &snap.cold_segments,
                &rbac_a,
                SearchLane::Interactive,
                None,
            )
            .expect_err("direct-plan caller MUST fail closed on partial cold outage");
        assert!(
            matches!(direct_err, SearchError::InternalError(_)),
            "direct-plan partial cold outage must map to SearchError::InternalError (503), got: {direct_err:?}"
        );
    }

    #[tokio::test]
    async fn t3_bounded_ram_r2_carbon_fable_rbac_cache_and_outage_regressions() {
        use crate::handlers::{FieldStatsRequest, FieldValuesRequest};
        use nano_spool::query::parse_npl;
        use nano_spool::storage::{
            ColdTierConfig, ColdTierOptions, LiveOcsfStore, ManifestCoordinator,
            ManifestSegmentEntry, TIER_L0, TIER_L2,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use serde_json::json;

        let data_dir = TestTempDir::new("t3_r2_data");
        let cold_dir = TestTempDir::new("t3_r2_cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts = now_ms - 10 * 86_400_000;
        let hot_ts = now_ms - 60_000;

        let commit_seg = |seg_id: &str, recs: Vec<OcsfRecord>, tier: &str| {
            let cfg = WriterConfig {
                segment_id: seg_id.to_string(),
                ..Default::default()
            };
            let (bytes, meta) = SegmentWriter::write_to_vec(recs, cfg).unwrap();
            let file_name = format!("{seg_id}.seg");
            std::fs::write(data_dir.path().join(&file_name), &bytes).unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, tier), None)
                .unwrap();
        };

        // 1. Cold `class_uid = 2004` finding with denied origin `"secret_hr"` (Carbon P0-1 cold!)
        //    AND a legacy `source_type_id = 0` `"findings"` row (Carbon P0-2 `fetch_log`!).
        let findings_id = deterministic_source_type_id("findings");
        let signal_id = deterministic_source_type_id("signal");
        let guardduty_id = deterministic_source_type_id("aws_guardduty");
        let cold_legacy_finding_id = mint_uuidv8(cold_ts + 2_000, 2004, 0, 1);

        commit_seg(
            "r2_cold_2004_mixed",
            vec![
                OcsfRecord {
                    id: mint_uuidv8(cold_ts, 2004, findings_id, 10),
                    event_time_ms: cold_ts,
                    ingest_time_ms: cold_ts,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_8,
                    source_type_id: findings_id,
                    source_type: "findings".into(),
                    payload: json!({
                        "class_uid": 2004,
                        "src_endpoint": { "ip": "198.51.100.10" },
                        "actor": { "user": { "name": "cold_secret_ceo@corp.test" } },
                        "finding_info": { "data_sources": ["secret_hr"] }
                    }),
                    wire_bytes: 200,
                    matched_rule_ids: Vec::new(),
                },
                OcsfRecord {
                    id: mint_uuidv8(cold_ts + 1_000, 2004, findings_id, 11),
                    event_time_ms: cold_ts + 1_000,
                    ingest_time_ms: cold_ts + 1_000,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_8,
                    source_type_id: findings_id,
                    source_type: "findings".into(),
                    payload: json!({
                        "class_uid": 2004,
                        "src_endpoint": { "ip": "198.51.100.11" },
                        "actor": { "user": { "name": "cold_public_bob@corp.test" } },
                        "finding_info": { "data_sources": ["public_app"] }
                    }),
                    wire_bytes: 200,
                    matched_rule_ids: Vec::new(),
                },
            ],
            TIER_L2,
        );
        commit_seg(
            "r2_cold_2004_legacy_zero",
            vec![OcsfRecord {
                id: cold_legacy_finding_id,
                event_time_ms: cold_ts + 2_000,
                ingest_time_ms: cold_ts + 2_000,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: 0,
                source_type: "findings".into(),
                payload: json!({
                    "class_uid": 2004,
                    "message": "legacy zero-stid cold finding",
                    "finding_info": { "data_sources": ["public_app"] }
                }),
                wire_bytes: 160,
                matched_rule_ids: Vec::new(),
            }],
            TIER_L2,
        );

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 2);

        // 2. Hot segments:
        //    - Customer non-2004 (`class_uid=4001`) source named `"signal"` (Fable P1-1!)
        //    - Internal `class_uid=2004` source named `"signal"` (must be denied to signals_denied!)
        //    - Internal `class_uid=2004` source named `"findings"` with denied `"secret_hr"` + allowed `"public_app"` (Carbon P0-1 hot!)
        //    - Third-party all-visible `class_uid=2004` `"aws_guardduty"` (Carbon P0-3 AllVisible cache!)
        commit_seg(
            "r2_hot_4001_customer_signal",
            vec![OcsfRecord {
                id: mint_uuidv8(hot_ts, 4001, signal_id, 20),
                event_time_ms: hot_ts,
                ingest_time_ms: hot_ts,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: signal_id,
                source_type: "signal".into(),
                payload: json!({
                    "class_uid": 4001,
                    "device": { "hostname": "customer-signal-host" }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            }],
            TIER_L0,
        );
        commit_seg(
            "r2_hot_2004_internal_signal",
            vec![OcsfRecord {
                id: mint_uuidv8(hot_ts + 1_000, 2004, signal_id, 21),
                event_time_ms: hot_ts + 1_000,
                ingest_time_ms: hot_ts + 1_000,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: signal_id,
                source_type: "signal".into(),
                payload: json!({
                    "class_uid": 2004,
                    "device": { "hostname": "internal-2004-signal-secret" },
                    "finding_info": { "data_sources": ["public_app"] }
                }),
                wire_bytes: 140,
                matched_rule_ids: Vec::new(),
            }],
            TIER_L0,
        );
        commit_seg(
            "r2_hot_2004_findings_mixed",
            vec![
                OcsfRecord {
                    id: mint_uuidv8(hot_ts + 2_000, 2004, findings_id, 22),
                    event_time_ms: hot_ts + 2_000,
                    ingest_time_ms: hot_ts + 2_000,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_8,
                    source_type_id: findings_id,
                    source_type: "findings".into(),
                    payload: json!({
                        "class_uid": 2004,
                        "src_endpoint": { "ip": "198.51.100.20" },
                        "actor": { "user": { "name": "hot_secret_ceo@corp.test" } },
                        "finding_info": { "data_sources": ["secret_hr"] }
                    }),
                    wire_bytes: 180,
                    matched_rule_ids: Vec::new(),
                },
                OcsfRecord {
                    id: mint_uuidv8(hot_ts + 3_000, 2004, findings_id, 23),
                    event_time_ms: hot_ts + 3_000,
                    ingest_time_ms: hot_ts + 3_000,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_8,
                    source_type_id: findings_id,
                    source_type: "findings".into(),
                    payload: json!({
                        "class_uid": 2004,
                        "src_endpoint": { "ip": "198.51.100.21" },
                        "actor": { "user": { "name": "hot_public_alice@corp.test" } },
                        "finding_info": { "data_sources": ["public_app"] }
                    }),
                    wire_bytes: 180,
                    matched_rule_ids: Vec::new(),
                },
            ],
            TIER_L0,
        );
        commit_seg(
            "r2_hot_2004_guardduty_allvis",
            vec![OcsfRecord {
                id: mint_uuidv8(hot_ts + 4_000, 2004, guardduty_id, 24),
                event_time_ms: hot_ts + 4_000,
                ingest_time_ms: hot_ts + 4_000,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: guardduty_id,
                source_type: "aws_guardduty".into(),
                payload: json!({
                    "class_uid": 2004,
                    "device": { "hostname": "guardduty-thirdparty-host" }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            }],
            TIER_L0,
        );

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let tr_hot = TimeRangeInput::new(now - chrono::Duration::hours(1), now + chrono::Duration::minutes(5));
        let tr_all = TimeRangeInput::new(now - chrono::Duration::days(30), now + chrono::Duration::minutes(5));

        // --- Regression 1 (Fable P1-1): Customer class_uid=4001 `"signal"` MUST remain visible
        // to a `signals_denied` analyst while class_uid=2004 `"signal"` & `"findings"` are denied! ---
        let signals_denied = ScopeSet::unrestricted().with_signals_denied(true);
        let req_logs = SearchRequest {
            query: "*".to_string(),
            time_range: tr_hot.clone(),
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
            dataset: Some("logs".to_string()),
            deep_scan: None,
        };
        let resp_logs = backend.execute_search(&req_logs, &signals_denied).await.unwrap();
        let hosts: BTreeSet<String> = resp_logs
            .results
            .iter()
            .filter_map(|r| r.get("device.hostname").and_then(Value::as_str).map(String::from))
            .collect();
        assert!(
            hosts.contains("customer-signal-host"),
            "Fable P1-1: customer non-2004 source_type='signal' MUST remain visible! got={hosts:?}"
        );
        assert!(
            hosts.contains("guardduty-thirdparty-host"),
            "third-party class_uid=2004 aws_guardduty MUST remain visible! got={hosts:?}"
        );
        assert!(
            !hosts.contains("internal-2004-signal-secret"),
            "class_uid=2004 internal signal MUST remain denied! got={hosts:?}"
        );
        assert_eq!(
            resp_logs.results.len(),
            2,
            "exactly 1 customer 4001 signal + 1 third-party 2004 aws_guardduty must survive"
        );
        let counts = backend.source_type_counts(&tr_hot, &signals_denied).await.unwrap();
        let count_map: BTreeMap<String, i64> = counts.into_iter().collect();
        assert_eq!(count_map.get("signal"), Some(&1), "only the 4001 customer signal should count");
        assert_eq!(count_map.get("aws_guardduty"), Some(&1));
        assert!(!count_map.contains_key("findings"));

        // --- Regression 2 (Carbon P0-1): Source-restricted analyst WITH detections:view MUST NOT
        // exfiltrate denied-origin (`secret_hr`) c2004 identities via `scan_projected_rows_window`
        // (hot OR cold)! ---
        let deny_hr = ScopeSet::from_denied(BTreeSet::from(["secret_hr".to_string()]));
        let hot_denied_id = backend
            .resolve_identity_ip_sync("198.51.100.20", now, &deny_hr)
            .unwrap();
        assert!(
            hot_denied_id.is_none(),
            "Carbon P0-1 (hot): denied-origin c2004 IP identity must NOT leak! got={hot_denied_id:?}"
        );
        let hot_allowed_id = backend
            .resolve_identity_ip_sync("198.51.100.21", now, &deny_hr)
            .unwrap();
        assert_eq!(
            hot_allowed_id.as_ref().and_then(|o| o.user.as_deref()),
            Some("hot_public_alice@corp.test"),
            "allowed-origin hot c2004 identity must remain visible"
        );
        let cold_denied_id = backend
            .resolve_identity_ip_sync("198.51.100.10", now, &deny_hr)
            .unwrap();
        assert!(
            cold_denied_id.is_none(),
            "Carbon P0-1 (cold): denied-origin cold c2004 IP identity must NOT leak! got={cold_denied_id:?}"
        );
        let cold_allowed_id = backend
            .resolve_identity_ip_sync("198.51.100.11", now, &deny_hr)
            .unwrap();
        assert_eq!(
            cold_allowed_id.as_ref().and_then(|o| o.user.as_deref()),
            Some("cold_public_bob@corp.test"),
            "allowed-origin cold c2004 identity must remain visible"
        );

        // --- Regression 3 (Carbon P0-2): `fetch_log_by_id` MUST block legacy cold 2004 `"findings"`
        // row with `source_type_id = 0` for `signals_denied` caller while allowing unrestricted! ---
        let legacy_id_str = uuid::Uuid::from_bytes(cold_legacy_finding_id).to_string();
        assert!(
            backend
                .fetch_log_by_id(&legacy_id_str, &signals_denied)
                .await
                .unwrap()
                .is_none(),
            "Carbon P0-2: legacy cold 2004 'findings' row (stid=0) MUST be blocked for signals_denied"
        );
        assert!(
            backend
                .fetch_log_by_id(&legacy_id_str, &ScopeSet::unrestricted())
                .await
                .unwrap()
                .is_some(),
            "unrestricted caller must still fetch cold 2004 finding"
        );

        // --- Regression 4 (Carbon P0-3): `Filtered2004Cache` stores `AllVisible` with 0 pinned
        // `SegmentReader`s and keeps lazy `LiveSegment` on BOTH cache miss AND cache hit! ---
        let snap = backend.refresh_cold_snapshot();
        let rbac_hr = backend.scope_set_to_rbac_for_snapshot(&deny_hr, &snap);
        let gd_only: Vec<Arc<LiveSegment>> = snap
            .segments
            .iter()
            .filter(|s| s.meta().segment_id == "r2_hot_2004_guardduty_allvis")
            .cloned()
            .collect();
        assert_eq!(gd_only.len(), 1);
        assert!(!gd_only[0].is_resident());
        let (out1, fail1) = filter_2004_live_segments_for_scope_in_waves(
            gd_only.clone(),
            &rbac_hr,
            &deny_hr,
            true,
            None,
        )
        .unwrap();
        assert_eq!(fail1.failed, 0);
        assert_eq!(out1.len(), 1);
        assert!(
            !out1[0].is_resident(),
            "Carbon P0-3 (miss): AllVisible c2004 segment must remain LAZY!"
        );
        let (out2, fail2) = filter_2004_live_segments_for_scope_in_waves(
            gd_only,
            &rbac_hr,
            &deny_hr,
            true,
            None,
        )
        .unwrap();
        assert_eq!(fail2.failed, 0);
        assert_eq!(fail2.opened, 0, "Carbon P0-3 (hit): AllVisible cache hit must do 0 opens!");
        assert_eq!(out2.len(), 1);
        assert!(
            !out2[0].is_resident(),
            "Carbon P0-3 (hit): AllVisible c2004 cache hit must remain LAZY!"
        );
        let (entries, pinned) = crate::nano_ocsf::adapter::filtered_2004_cache_inspect_entry(
            "r2_hot_2004_guardduty_allvis",
        );
        assert!(entries >= 1, "AllVisible marker must be cached");
        assert_eq!(pinned, 0, "Carbon P0-3: AllVisible must pin 0 Arc<SegmentReader>s in cache!");

        // --- Regression 5 (Carbon P1-1 + Fable P1-2 step 1 + P2 #10): 100% hot segment outage
        // MUST fail closed (`SearchError::InternalError`) in `execute_plan_live_hot_and_cold`,
        // `field_stats_for_query`, AND `field_values` (never silent empty / 100% healthy SLO)! ---
        let out_dir = TestTempDir::new("t3_r2_outage");
        let out_coord = ManifestCoordinator::open(out_dir.path()).unwrap();
        let zeek_id = deterministic_source_type_id("zeek_conn");
        let (seg_bytes, seg_meta) = SegmentWriter::write_to_vec(
            vec![OcsfRecord {
                id: mint_uuidv8(hot_ts, 4001, zeek_id, 55),
                event_time_ms: hot_ts,
                ingest_time_ms: hot_ts,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: zeek_id,
                source_type: "zeek_conn".into(),
                payload: json!({
                    "class_uid": 4001,
                    "device": { "hostname": "vanishing-host" }
                }),
                wire_bytes: 96,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "r2_vanishing_seg".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let vanish_file = "r2_vanishing_seg.seg";
        std::fs::write(out_dir.path().join(vanish_file), &seg_bytes).unwrap();
        out_coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&seg_meta, vanish_file.to_string(), TIER_L0),
                None,
            )
            .unwrap();
        // Commit a second segment of a different class (`3002`) so opening it evicts
        // `r2_vanishing_seg` from the 1-slot reader cache before we unlink `r2_vanishing_seg.seg`.
        let (evict_bytes, evict_meta) = SegmentWriter::write_to_vec(
            vec![OcsfRecord {
                id: mint_uuidv8(hot_ts, 3002, zeek_id, 56),
                event_time_ms: hot_ts,
                ingest_time_ms: hot_ts,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: zeek_id,
                source_type: "zeek_conn".into(),
                payload: json!({ "class_uid": 3002, "device": { "hostname": "evictor-host" } }),
                wire_bytes: 96,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "r2_evictor_3002".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let evict_file = "r2_evictor_3002.seg";
        std::fs::write(out_dir.path().join(evict_file), &evict_bytes).unwrap();
        out_coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&evict_meta, evict_file.to_string(), TIER_L0),
                None,
            )
            .unwrap();

        let out_store = Arc::new(
            LiveOcsfStore::open_with_cache_caps(
                out_dir.path(),
                ColdTierConfig::default(),
                1,
                1,
            )
            .unwrap(),
        );
        let out_backend = Arc::new(NanoOcsfBackend::from_store(out_store));
        let out_snap = out_backend.refresh_cold_snapshot();
        // Evict `r2_vanishing_seg` from the 1-slot reader cache by opening `r2_evictor_3002`,
        // then unlink `r2_vanishing_seg.seg` on disk to simulate a total local outage for class 4001.
        for s in &out_snap.segments {
            if s.meta().segment_id == "r2_evictor_3002" {
                let _ = s.open().unwrap();
            }
        }
        std::fs::remove_file(out_dir.path().join(vanish_file)).unwrap();

        let direct_plan = optimize_plan(parse_npl("class_uid=4001 | table device.hostname").unwrap());
        let err_direct = out_backend
            .execute_plan_live_hot_and_cold(
                &direct_plan,
                &out_snap.segments,
                &out_snap,
                &RbacScope::unrestricted(),
                &ScopeSet::unrestricted(),
            )
            .expect_err("Carbon P1-1 / Fable P1-2: execute_plan_live_hot_and_cold MUST fail closed on hot open failure");
        assert!(matches!(err_direct, SearchError::InternalError(_)));

        let err_fstats = out_backend
            .field_stats_for_query(
                &FieldStatsRequest {
                    query: "class_uid=4001 device.hostname=*".to_string(),
                    start: tr_all.start,
                    end: tr_all.end,
                    columns: Some(vec!["device.hostname".to_string()]),
                    dataset: None,
                    request_id: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .expect_err("Fable P2 #10: field_stats_for_query MUST fail closed on 100% hot outage");
        assert!(matches!(err_fstats, SearchError::InternalError(_)));

        let err_fvals = out_backend
            .field_values(
                &FieldValuesRequest {
                    query: "class_uid=4001".to_string(),
                    field: "device.hostname".to_string(),
                    start: tr_all.start,
                    end: tr_all.end,
                    limit: 10,
                    dataset: None,
                },
                &ScopeSet::unrestricted(),
            )
            .await
            .expect_err("Carbon P1-1: field_values MUST fail closed on 100% hot outage");
        assert!(matches!(err_fvals, SearchError::InternalError(_)));
    }

    /// Round 3 Carbon `[P0-R2-1]` / `[P1-R2-1]` + Fable R2 P1 blocker regression suite:
    /// 1. Under a `source_type="signal"`/`"findings"` name clash (`class_uid=4001` customer feed +
    ///    hot `class_uid=2004` `"signal"` + cold Parquet `class_uid=2004` `"findings"` + straddling
    ///    boundary `class_uid=2004` `"signal"`), a `signals_denied` user sees ZERO internal 2004
    ///    rows/counts/fields across `| tree`, `| retro`, `| asset`, `prevalence_explorer_detail`,
    ///    `discover_live_fields`, `source_activity`, `telemetry_overview`, `dataset=signals`,
    ///    `dataset=risk`, and cold `class_uid=2004` search — while customer `4001` `"signal"` stays
    ///    visible.
    /// 2. Cross-tenant `non_2004_source_type_ids` isolation: tenant-b ingesting `4001` `"signal"`
    ///    MUST NOT relax tenant-a's `RbacScope` for `2004` `"signal"`.
    /// 3. Carbon `[P1-R2-1]`: restricted analysts holding `detections:view` (`deny = ["secret_hr"]`)
    ///    MUST NOT observe denied-origin `class_uid=2004` counts on header/rollup fast paths
    ///    (`source_type_counts`, `hourly_source_counts`, `source_activity`, `telemetry_overview`,
    ///    `system_overview_counts`).
    #[tokio::test]
    async fn t3_bounded_ram_r3_clash_side_paths_and_restricted_counts() {
        use chrono::{Duration, Utc};
        use nano_spool::storage::{
            ColdTierConfig, ColdTierOptions, LiveOcsfStore, ManifestCoordinator,
            ManifestSegmentEntry, TIER_L0, TIER_L2,
        };
        use nano_spool::storage::writer::{SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::prevalence::{ArtifactType, TimeWindow};
        use nanosiem_core::{SearchRequest, TimeRangeInput};
        use serde_json::json;

        let dir = TestTempDir::new("t3_r3_clash");
        let cold_dir = TestTempDir::new("t3_r3_clash_cold");
        let coord = ManifestCoordinator::open(dir.path()).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        // Keep `recent_ts` strictly within the current UTC hour AND within the last 10 min so
        // single-hour & `last_1h` header fast paths are exercised deterministically!
        let hour_floor_ms = (now_ms / 3_600_000) * 3_600_000;
        let recent_ts = (now - Duration::minutes(1))
            .timestamp_millis()
            .max(hour_floor_ms + 1_000);
        let old_straddle_ts = (now - Duration::hours(2)).timestamp_millis();
        let cold_ts = now_ms - 10 * 86_400_000;

        let sig_id = deterministic_source_type_id("signal");
        let find_id = deterministic_source_type_id("findings");
        let gd_id = deterministic_source_type_id("guardduty");

        let commit_seg = |seg_id: &str, tenant_id: &str, recs: Vec<OcsfRecord>, tier: &str| {
            let (bytes, meta) = SegmentWriter::write_to_vec(
                recs,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: tenant_id.to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            let file_name = format!("{seg_id}.seg");
            std::fs::write(dir.path().join(&file_name), &bytes).unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, file_name, tier), None)
                .unwrap();
        };

        // 1a. Cold Parquet `class_uid=2004` `source_type = "findings"` (tiered to local object store).
        commit_seg(
            "r3_cold_2004_findings",
            "default",
            vec![OcsfRecord {
                id: mint_uuidv8(cold_ts, 2004, find_id, 5),
                event_time_ms: cold_ts,
                ingest_time_ms: cold_ts,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: find_id,
                source_type: "findings".into(),
                payload: json!({
                    "class_uid": 2004,
                    "device": { "hostname": "cold-finding-host" },
                    "src_endpoint": { "ip": "198.51.100.77" },
                    "dst_endpoint": { "ip": "203.0.113.77" },
                    "finding_info": { "title": "Cold Secret Rule", "data_sources": ["public_app"] }
                }),
                wire_bytes: 180,
                matched_rule_ids: Vec::new(),
            }],
            TIER_L2,
        );
        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);

        // 1b. Customer non-2004 (`class_uid=4001`) `source_type = "signal"` and `"findings"` in `default`.
        commit_seg(
            "r3_cust_4001_signal",
            "default",
            vec![OcsfRecord {
                id: mint_uuidv8(recent_ts, 4001, sig_id, 1),
                event_time_ms: recent_ts,
                ingest_time_ms: recent_ts,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: sig_id,
                source_type: "signal".into(),
                payload: json!({
                    "class_uid": 4001,
                    "device": { "hostname": "cust-net-host" },
                    "src_endpoint": { "ip": "198.51.100.40" },
                    "dst_endpoint": { "ip": "203.0.113.40" },
                    "connection_info": { "protocol_name": "tcp" }
                }),
                wire_bytes: 160,
                matched_rule_ids: Vec::new(),
            }],
            TIER_L0,
        );
        commit_seg(
            "r3_cust_4001_findings",
            "default",
            vec![OcsfRecord {
                id: mint_uuidv8(recent_ts, 4001, find_id, 4),
                event_time_ms: recent_ts,
                ingest_time_ms: recent_ts,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: find_id,
                source_type: "findings".into(),
                payload: json!({
                    "class_uid": 4001,
                    "device": { "hostname": "cust-findings-net" },
                    "src_endpoint": { "ip": "198.51.100.41" }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            }],
            TIER_L0,
        );

        // 1c. Internal hot `class_uid=2004` `source_type = "signal"` STRADDLING the 1h boundary
        // (hits `exact_segment_window_source_counts` & `exact_segment_three_window_source_counts`!).
        commit_seg(
            "r3_hot_2004_signal_straddle",
            "default",
            vec![
                OcsfRecord {
                    id: mint_uuidv8(old_straddle_ts, 2004, sig_id, 2),
                    event_time_ms: old_straddle_ts,
                    ingest_time_ms: old_straddle_ts,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_8,
                    source_type_id: sig_id,
                    source_type: "signal".into(),
                    payload: json!({
                        "class_uid": 2004,
                        "device": { "hostname": "secret-finding-host" },
                        "src_endpoint": { "ip": "198.51.100.99" },
                        "dst_endpoint": { "ip": "203.0.113.99" },
                        "process": { "pid": 4242, "parent_process": { "pid": 1000 } },
                        "finding_info": { "title": "Secret Rule", "analytic": { "name": "secret_analytic" }, "data_sources": ["public_app"] }
                    }),
                    wire_bytes: 220,
                    matched_rule_ids: Vec::new(),
                },
                OcsfRecord {
                    id: mint_uuidv8(recent_ts, 2004, sig_id, 3),
                    event_time_ms: recent_ts,
                    ingest_time_ms: recent_ts,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_8,
                    source_type_id: sig_id,
                    source_type: "signal".into(),
                    payload: json!({
                        "class_uid": 2004,
                        "device": { "hostname": "secret-finding-host" },
                        "src_endpoint": { "ip": "198.51.100.99" },
                        "dst_endpoint": { "ip": "203.0.113.99" },
                        "process": { "pid": 4243, "parent_process": { "pid": 4242 } },
                        "finding_info": { "title": "Secret Rule 2", "analytic": { "name": "secret_analytic_2" }, "data_sources": ["public_app"] }
                    }),
                    wire_bytes: 220,
                    matched_rule_ids: Vec::new(),
                },
            ],
            TIER_L0,
        );

        // 1d. Single-hour fully-contained hot `class_uid=2004` (`guardduty`) segment containing
        // 1 visible-origin (`public_app`) finding and 1 denied-origin (`secret_hr`) finding —
        // tests Carbon `[P1-R2-1]` header & hourly-rollup fast paths!
        commit_seg(
            "r3_hot_2004_guardduty_mixed_origin",
            "default",
            vec![
                OcsfRecord {
                    id: mint_uuidv8(recent_ts, 2004, gd_id, 6),
                    event_time_ms: recent_ts,
                    ingest_time_ms: recent_ts,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_8,
                    source_type_id: gd_id,
                    source_type: "guardduty".into(),
                    payload: json!({
                        "class_uid": 2004,
                        "device": { "hostname": "gd-public-host" },
                        "finding_info": { "title": "Public Alert", "data_sources": ["public_app"] }
                    }),
                    wire_bytes: 150,
                    matched_rule_ids: Vec::new(),
                },
                OcsfRecord {
                    id: mint_uuidv8(recent_ts, 2004, gd_id, 7),
                    event_time_ms: recent_ts,
                    ingest_time_ms: recent_ts,
                    class_uid: 2004,
                    ocsf_version: OcsfVersion::V1_8,
                    source_type_id: gd_id,
                    source_type: "guardduty".into(),
                    payload: json!({
                        "class_uid": 2004,
                        "device": { "hostname": "gd-hr-host" },
                        "finding_info": { "title": "HR Secret Alert", "data_sources": ["secret_hr"] }
                    }),
                    wire_bytes: 150,
                    matched_rule_ids: Vec::new(),
                },
            ],
            TIER_L0,
        );

        let store = Arc::new(LiveOcsfStore::open_with_cold_tier(dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(store));
        let _ = backend.refresh_cold_snapshot();

        let tr_hot = TimeRangeInput::new(now - Duration::hours(4), now + Duration::minutes(5));
        let tr_all = TimeRangeInput::new(now - Duration::days(30), now + Duration::minutes(5));
        let signals_denied = ScopeSet::unrestricted().with_signals_denied(true);

        let make_req = |query: &str, tr: &TimeRangeInput, dataset: Option<&str>| SearchRequest {
            query: query.to_string(),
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
            dataset: dataset.map(str::to_string),
            deep_scan: None,
        };

        // --- 1A. `| tree` under `signals_denied` MUST NOT return 2004 `"signal"`/`"findings"` ---
        let tree_res = backend
            .execute_search(&make_req("class_uid=2004 | tree", &tr_all, None), &signals_denied)
            .await
            .unwrap();
        let tree_json = serde_json::to_string(&tree_res.results).unwrap();
        assert!(
            !tree_json.contains("secret-finding-host") && !tree_json.contains("cold-finding-host"),
            "P0-R2-1 / Fable P1: | tree leaked 2004 signal/findings rows under signals_denied: {tree_json}"
        );

        // --- 1B. `| retro` under `signals_denied` MUST hide 2004 `"signal"`/`"findings"` IOCs
        //         while keeping customer 4001 `"signal"` IOC visible ---
        let retro_hits = |resp: &nanosiem_core::SearchResponse| -> u64 {
            resp.results
                .first()
                .and_then(|v| v.get("_retro_summary"))
                .and_then(|s| s.get("total_hits"))
                .and_then(Value::as_u64)
                .unwrap_or(u64::MAX)
        };
        let retro_hot_secret = backend
            .execute_search(
                &make_req("ioc=\"198.51.100.99\" | retro", &tr_all, None),
                &signals_denied,
            )
            .await
            .unwrap();
        assert_eq!(
            retro_hits(&retro_hot_secret),
            0,
            "P0-R2-1 / Fable P1: | retro leaked hot 2004 signal IOC under signals_denied: {:?}",
            retro_hot_secret.results
        );
        let retro_cold_secret = backend
            .execute_search(
                &make_req("ioc=\"198.51.100.77\" | retro", &tr_all, None),
                &signals_denied,
            )
            .await
            .unwrap();
        assert_eq!(
            retro_hits(&retro_cold_secret),
            0,
            "P0-R2-1 / Fable P1: | retro leaked cold 2004 findings IOC under signals_denied: {:?}",
            retro_cold_secret.results
        );
        let retro_cust = backend
            .execute_search(
                &make_req("ioc=\"198.51.100.40\" | retro", &tr_all, None),
                &signals_denied,
            )
            .await
            .unwrap();
        assert!(
            retro_hits(&retro_cust) >= 1,
            "Customer 4001 signal IOC must remain visible in | retro under signals_denied: {:?}",
            retro_cust.results
        );

        // --- 1C. `| asset` auto-detect under `signals_denied` MUST NOT detect 2004 finding hosts ---
        for secret_host in ["secret-finding-host", "cold-finding-host"] {
            let asset_secret = backend
                .execute_search(
                    &make_req(&format!("\"{secret_host}\" | asset"), &tr_all, None),
                    &signals_denied,
                )
                .await
                .unwrap();
            assert_eq!(
                asset_secret.total_count, 0,
                "P0-R2-1 / Fable P1: | asset leaked {secret_host} under signals_denied"
            );
            let prim = asset_secret
                .results
                .first()
                .and_then(|v| v.get("_asset_profile"))
                .and_then(|p| p.get("primary_identifier"));
            assert!(
                prim.is_none_or(Value::is_null),
                "P0-R2-1: | asset auto-detect leaked primary_identifier for {secret_host}: {prim:?}"
            );
        }
        let asset_cust = backend
            .execute_search(
                &make_req("\"cust-net-host\" | asset", &tr_all, None),
                &signals_denied,
            )
            .await
            .unwrap();
        assert!(
            asset_cust.total_count >= 1,
            "Customer 4001 signal host must remain visible in | asset"
        );

        // --- 1D. `prevalence_explorer_detail` under `signals_denied` ---
        for secret_ip in ["203.0.113.99", "203.0.113.77"] {
            let det = backend
                .prevalence_explorer_detail(
                    secret_ip,
                    ArtifactType::IpAddress,
                    TimeWindow::ThirtyDays,
                    &signals_denied,
                )
                .await
                .unwrap();
            assert!(
                det.top_hosts.is_empty() && det.source_types.is_empty(),
                "P0-R2-1 / Fable P1: prevalence_explorer_detail leaked {secret_ip} from 2004 signal/findings: {det:?}"
            );
        }
        let det_cust = backend
            .prevalence_explorer_detail(
                "203.0.113.40",
                ArtifactType::IpAddress,
                TimeWindow::ThirtyDays,
                &signals_denied,
            )
            .await
            .unwrap();
        assert!(
            det_cust.source_types.iter().any(|s| s.source_type == "signal"),
            "Customer 4001 signal IP must remain visible in prevalence_explorer_detail"
        );

        // --- 1E. `discover_live_fields` under `signals_denied` ---
        let fields = backend.discover_live_fields(&signals_denied);
        assert!(
            !fields.iter().any(|f| f.name == "finding_info.analytic.name"),
            "P0-R2-1 / Fable P2 #4: discover_live_fields leaked 2004-only signal column under signals_denied"
        );
        assert!(
            fields.iter().any(|f| f.name == "connection_info.protocol_name"),
            "Customer 4001 signal column must remain visible in discover_live_fields"
        );

        // --- 1F. `source_activity` (straddling 2004 signal) & `telemetry_overview` under `signals_denied` ---
        let act = backend.source_activity(None, 1, &signals_denied, now);
        let sig_act = act.iter().find(|a| a.route_key == "signal");
        assert_eq!(
            sig_act.map(|a| a.events_24h),
            Some(1),
            "P0-R2-1: source_activity must count ONLY the 1 customer 4001 signal event, NOT straddling 2004 signal: {act:?}"
        );
        let ov = backend.telemetry_overview(&signals_denied, now);
        let sig_ov = ov.sources.iter().find(|s| s.source_type == "signal");
        assert_eq!(
            sig_ov.map(|s| (s.total_events, s.events_last_hour)),
            Some((1, 1)),
            "P0-R2-1: telemetry_overview must count ONLY the 1 customer 4001 signal event, NOT straddling 2004 signal: {sig_ov:?}"
        );

        // --- 1G. `dataset=signals`, `dataset=risk`, and cold `class_uid=2004` search under `signals_denied` ---
        for ds in ["signals", "risk"] {
            let ds_res = backend
                .execute_search(&make_req("*", &tr_all, Some(ds)), &signals_denied)
                .await
                .unwrap();
            assert_eq!(
                ds_res.total_count, 0,
                "Fable R2: dataset={ds} must return 0 rows under signals_denied"
            );
        }
        let cold_2004_res = backend
            .execute_search(
                &make_req("class_uid=2004 source_type=\"findings\"", &tr_all, None),
                &signals_denied,
            )
            .await
            .unwrap();
        assert_eq!(
            cold_2004_res.total_count, 0,
            "Fable R2: cold class_uid=2004 findings must return 0 rows under signals_denied"
        );

        // --- 2. Cross-tenant `non_2004_source_type_ids` isolation ---
        let mt_dir = TestTempDir::new("t3_r3_mt_clash");
        let mt_coord = ManifestCoordinator::open(mt_dir.path()).unwrap();
        let (ba, ma) = SegmentWriter::write_to_vec(
            vec![OcsfRecord {
                id: mint_uuidv8(recent_ts, 2004, sig_id, 10),
                event_time_ms: recent_ts,
                ingest_time_ms: recent_ts,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: sig_id,
                source_type: "signal".into(),
                payload: json!({ "class_uid": 2004, "device": { "hostname": "ta-2004" } }),
                wire_bytes: 96,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "r3_mt_ta_2004".into(),
                tenant_id: "tenant-a".into(),
                ..Default::default()
            },
        )
        .unwrap();
        std::fs::write(mt_dir.path().join("r3_mt_ta_2004.seg"), &ba).unwrap();
        mt_coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&ma, "r3_mt_ta_2004.seg".into(), TIER_L0),
                None,
            )
            .unwrap();
        let (bb, mb) = SegmentWriter::write_to_vec(
            vec![OcsfRecord {
                id: mint_uuidv8(recent_ts, 4001, sig_id, 11),
                event_time_ms: recent_ts,
                ingest_time_ms: recent_ts,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_8,
                source_type_id: sig_id,
                source_type: "signal".into(),
                payload: json!({ "class_uid": 4001, "device": { "hostname": "tb-4001" } }),
                wire_bytes: 96,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "r3_mt_tb_4001".into(),
                tenant_id: "tenant-b".into(),
                ..Default::default()
            },
        )
        .unwrap();
        std::fs::write(mt_dir.path().join("r3_mt_tb_4001.seg"), &bb).unwrap();
        mt_coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&mb, "r3_mt_tb_4001.seg".into(), TIER_L0),
                None,
            )
            .unwrap();
        let mt_store = Arc::new(LiveOcsfStore::open(mt_dir.path()).unwrap());
        let mt_backend = Arc::new(NanoOcsfBackend::from_store(mt_store));
        let mt_snap = mt_backend.refresh_cold_snapshot();
        let rbac_a = mt_backend.rbac_for_scope_and_tenant(&signals_denied, &mt_snap, Some("tenant-a"));
        let rbac_b = mt_backend.rbac_for_scope_and_tenant(&signals_denied, &mt_snap, Some("tenant-b"));
        assert!(
            !rbac_a.allows(sig_id),
            "Fable R2: tenant-b's non-2004 'signal' MUST NOT relax tenant-a's RbacScope!"
        );
        assert!(
            rbac_b.allows(sig_id),
            "tenant-b's own non-2004 'signal' must remain allowed in tenant-b's RbacScope"
        );

        // --- 3. Carbon `[P1-R2-1]`: Restricted `c2004` origin provenance on header/rollup fast paths ---
        let deny_hr = ScopeSet::from_denied(["secret_hr".to_string()].into());
        let st_counts = backend
            .source_type_counts(&tr_hot, &deny_hr)
            .await
            .unwrap();
        let gd_cnt = st_counts.iter().find(|(s, _)| s == "guardduty").map(|(_, c)| *c);
        assert_eq!(
            gd_cnt,
            Some(1),
            "Carbon P1-R2-1: source_type_counts MUST count only the 1 public_app-origin 2004 row, not secret_hr: {st_counts:?}"
        );

        let (hourly, _) = backend
            .hourly_source_counts(Some(vec!["guardduty".into()]), 4, now, &deny_hr)
            .await
            .unwrap();
        let gd_hourly_sum: i64 = hourly.iter().map(|h| h.events).sum();
        assert_eq!(
            gd_hourly_sum, 1,
            "Carbon P1-R2-1: hourly_source_counts MUST count only the 1 public_app-origin 2004 row: {hourly:?}"
        );

        let gd_act = backend.source_activity(Some(&["guardduty".into()]), 4, &deny_hr, now);
        assert_eq!(
            gd_act.first().map(|a| a.events_24h),
            Some(1),
            "Carbon P1-R2-1: source_activity MUST count only the 1 public_app-origin 2004 row: {gd_act:?}"
        );

        let ov_hr = backend.telemetry_overview(&deny_hr, now);
        let gd_ov = ov_hr.sources.iter().find(|s| s.source_type == "guardduty");
        assert_eq!(
            gd_ov.map(|s| (s.total_events, s.events_last_hour)),
            Some((1, 1)),
            "Carbon P1-R2-1: telemetry_overview MUST count only the 1 public_app-origin 2004 row: {gd_ov:?}"
        );

        let sys_hr = backend.system_overview_counts(4, now, &deny_hr);
        // Expected visible total_events under deny_hr (with detections:view):
        // 1 (cust 4001 signal) + 2 (hot 2004 signal, origin public_app) + 1 (cust 4001 findings)
        // + 1 (hot 2004 guardduty public_app; secret_hr excluded!) = 5 (hot segments only).
        assert_eq!(
            sys_hr.total_events, 5,
            "Carbon P1-R2-1: system_overview_counts MUST exclude the denied-origin secret_hr 2004 row: {sys_hr:?}"
        );
    }

    struct TestCold2004StreamCapGuard(Option<usize>);

    impl TestCold2004StreamCapGuard {
        fn set(limit: Option<usize>) -> Self {
            let prev = TEST_COLD_2004_STREAM_MAX_ROWS.with(|cell| cell.replace(limit));
            Self(prev)
        }
    }

    impl Drop for TestCold2004StreamCapGuard {
        fn drop(&mut self) {
            let prev = self.0;
            TEST_COLD_2004_STREAM_MAX_ROWS.with(|cell| cell.set(prev));
        }
    }

    #[test]
    fn fable_p2_4_direct_plan_scoped_paths_propagate_cold_2004_truncated() {
        use nano_spool::query::parse_npl;
        use nano_spool::types::mint_uuidv8;

        let data_dir = TestTempDir::new("fable_p2_4_data");
        let cold_dir = TestTempDir::new("fable_p2_4_cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts_ms = (now - Duration::days(3)).timestamp_millis();
        let sig_stid = deterministic_source_type_id("signals");

        let mut recs = Vec::new();
        for i in 0..5u64 {
            let origin = if i < 3 { "sysmon" } else { "secret_src" };
            recs.push(OcsfRecord {
                id: mint_uuidv8(cold_ts_ms + (i as i64) * 1_000, 2004, sig_stid, 800 + i),
                event_time_ms: cold_ts_ms + (i as i64) * 1_000,
                ingest_time_ms: cold_ts_ms + (i as i64) * 1_000 + 5,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: sig_stid,
                source_type: "signals".into(),
                payload: json!({
                    "class_uid": 2004,
                    "severity_id": 4,
                    "finding_info": { "uid": format!("r-p2-4-{i}"), "title": "Scoped Cold Finding" },
                    "unmapped": { "origin_source_types": [origin] }
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            });
        }
        let (meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("fable_p2_4_cold_2004.seg"),
            recs,
            WriterConfig {
                segment_id: "fable_p2_4_cold_2004".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &meta,
                    "fable_p2_4_cold_2004.seg".into(),
                    TIER_L2,
                ),
                None,
            )
            .unwrap();

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let snap = backend.refresh_cold_snapshot();
        let restricted_scope = ScopeSet::from_denied(["secret_src".to_string()].into());
        let rbac = backend.rbac_for_scope_and_tenant(&restricted_scope, &snap, Some("default"));
        let plan = optimize_plan(parse_npl("class_uid=2004").unwrap());

        // Cap cold 2004 streaming to 2 rows (out of 5) on this thread only -> `cold_truncated = true`,
        // while `visible_cold_segments` is empty (rewritten into `extra_scoped_hot_live`).
        let _cap_guard = TestCold2004StreamCapGuard::set(Some(2));

        let q_for_scope = backend
            .execute_plan_hot_and_cold_for_scope(&plan, &[], &snap, &rbac, &restricted_scope)
            .expect("execute_plan_hot_and_cold_for_scope succeeds");
        assert!(
            q_for_scope.truncated,
            "execute_plan_hot_and_cold_for_scope MUST propagate filtered_cold.cold_truncated"
        );

        let q_live = backend
            .execute_plan_live_hot_and_cold(&plan, &snap.segments, &snap, &rbac, &restricted_scope)
            .expect("execute_plan_live_hot_and_cold succeeds");
        assert!(
            q_live.truncated,
            "execute_plan_live_hot_and_cold MUST propagate filtered_cold.cold_truncated even when visible_cold is empty"
        );
    }

    #[test]
    fn fable_p2_5_cold_2004_transient_error_emits_partial_results_degraded_warning() {
        let store = Arc::new(T33CountingStore::new());
        store.set_fail_all_parquet(true);
        let dyn_store: Arc<dyn ObjectStore> = store;

        let cache_dir = TestTempDir::new("fable_p2_5_cache");
        let cache = shared_cold_lru_cache(cache_dir.path()).unwrap();

        let now_ms = Utc::now().timestamp_millis();
        let sig_stid = deterministic_source_type_id("signals");
        let cref = ColdSegmentRef {
            segment_id: "fable_p2_5_transient_2004".to_string(),
            object_key: "cold/fable_p2_5_transient_2004.parquet".to_string(),
            object_uri: "file:///cold/fable_p2_5_transient_2004.parquet".to_string(),
            provider: ColdTierProvider::default(),
            class_uid: 2004,
            ocsf_version: OcsfVersion::V1_10,
            min_event_time_ms: now_ms - 86_400_000,
            max_event_time_ms: now_ms - 86_000_000,
            row_count: 10,
            raw_wire_bytes: 2_048,
            bytes: 1_024,
            source_type_ids: vec![sig_stid],
            source_type_names: BTreeMap::from([(sig_stid, "signals".to_string())]),
            source_type_counts: BTreeMap::from([(sig_stid, 10)]),
            tenant_ids: vec!["default".to_string()],
            sha256: "f".repeat(64),
            tiered_at_ms: now_ms - 1_000,
            trailer_sha256: None,
        };
        let restricted_scope = ScopeSet::from_denied(["secret_src".to_string()].into());
        let rbac = RbacScope::unrestricted();

        // UI federated search (`fail_closed_on_outage = false`): skips segment fail-closed AND
        // emits explicit `PARTIAL_RESULTS_DEGRADED` warning instead of silent drop.
        let outcome = filter_cold_2004_segments_for_scope(
            std::slice::from_ref(&cref),
            Some(2004),
            None,
            None,
            (None, None),
            &rbac,
            &restricted_scope,
            &dyn_store,
            &cache,
            None,
            false,
        )
        .expect("fail_closed_on_outage=false must return degraded Ok outcome");
        assert!(outcome.visible_cold_segments.is_empty());
        assert!(outcome.extra_scoped_hot_live.is_empty());
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.code == "PARTIAL_RESULTS_DEGRADED"),
            "TransientError on cold 2004 segment must emit PARTIAL_RESULTS_DEGRADED warning, got: {:?}",
            outcome.warnings
        );

        // Direct-plan callers (`fail_closed_on_outage = true`) continue failing closed with error.
        let fail_closed_res = filter_cold_2004_segments_for_scope(
            std::slice::from_ref(&cref),
            Some(2004),
            None,
            None,
            (None, None),
            &rbac,
            &restricted_scope,
            &dyn_store,
            &cache,
            None,
            true,
        );
        assert!(
            matches!(fail_closed_res, Err(SearchError::InternalError(_))),
            "fail_closed_on_outage=true must fail closed on TransientError"
        );
    }

    #[tokio::test]
    async fn fable_preexisting_2_federated_raw_ioc_lookup_never_reuses_unfiltered_hist_total() {
        use crate::nano_ocsf::InMemoryLookupProvider;
        use nano_spool::types::mint_uuidv8;

        let _env_mutex = T3_3_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let data_dir = TestTempDir::new("fable_pre2_data");
        let cold_dir = TestTempDir::new("fable_pre2_cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let hot_ts = (now - Duration::minutes(10)).timestamp_millis();
        let cold_ts = (now - Duration::days(3)).timestamp_millis();
        let stid = deterministic_source_type_id("zeek_conn");

        let mk_net = |ts: i64, ip: &str, seq: u64| OcsfRecord {
            id: mint_uuidv8(ts, 4001, stid, seq),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "zeek_conn".into(),
            payload: json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": ip },
                "dst_endpoint": { "ip": "1.1.1.1" },
                "device": { "hostname": format!("h-{seq}") }
            }),
            wire_bytes: 160,
            matched_rule_ids: Vec::new(),
        };

        // Cold segment: 4 events, only 1 matches `198.51.100.77`.
        let (cold_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("pre2_cold_4001.seg"),
            vec![
                mk_net(cold_ts, "198.51.100.77", 1),
                mk_net(cold_ts + 1_000, "10.0.0.1", 2),
                mk_net(cold_ts + 2_000, "10.0.0.2", 3),
                mk_net(cold_ts + 3_000, "10.0.0.3", 4),
            ],
            WriterConfig {
                segment_id: "pre2_cold_4001".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&cold_meta, "pre2_cold_4001.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let tier_rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(tier_rep.segments_tiered, 1);

        // Hot segment: 3 events, only 1 matches `198.51.100.77`. Total across tiers = 7, matching = 2.
        let (hot_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("pre2_hot_4001.seg"),
            vec![
                mk_net(hot_ts, "198.51.100.77", 10),
                mk_net(hot_ts + 1_000, "10.0.0.10", 11),
                mk_net(hot_ts + 2_000, "10.0.0.11", 12),
            ],
            WriterConfig {
                segment_id: "pre2_hot_4001".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&hot_meta, "pre2_hot_4001.seg".into(), TIER_L0),
                None,
            )
            .unwrap();

        let lookup = Arc::new(InMemoryLookupProvider::new());
        lookup.insert_table("bad_ips", vec![json!({ "ip": "198.51.100.77" })]);

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live).with_lookup_provider(lookup));
        let tr = TimeRangeInput::new(now - Duration::days(7), now + Duration::minutes(5));

        for gear1_flag in ["true", "false"] {
            let _g = EnvVarGuard::set("NANO_GEAR1_COLD_PARQUET", gear1_flag);
            for (limit, expected_page_len) in [(50usize, 2usize), (1usize, 1usize)] {
                let req = SearchRequest {
                    query: r#"class_uid=4001 AND ioc in lookup("bad_ips", "ip")"#.to_string(),
                    time_range: tr.clone(),
                    limit: Some(limit),
                    offset: Some(0),
                    include_sql: Some(false),
                    skip_histogram: false,
                    skip_field_stats: true,
                    use_cache: false,
                    table_view: false,
                    request_id: None,
                    async_mode: false,
                    priority: None,
                    dataset: None,
                    deep_scan: None,
                };
                let resp = backend
                    .execute_search(&req, &ScopeSet::unrestricted())
                    .await
                    .unwrap();
                assert_eq!(
                    resp.results.len(),
                    expected_page_len,
                    "gear1={gear1_flag} limit={limit}: unexpected page len"
                );
                assert_eq!(
                    resp.total_count, 2,
                    "gear1={gear1_flag} limit={limit}: total_count MUST be 2 (exact IOC match count), NOT unfiltered histogram total 7"
                );
            }
        }
    }

    #[tokio::test]
    async fn fable_preexisting_3_federated_raw_honors_lane_limit_without_10k_clamp() {
        use nano_spool::types::mint_uuidv8;

        let data_dir = TestTempDir::new("fable_pre3_data");
        let cold_dir = TestTempDir::new("fable_pre3_cold");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts = (now - Duration::days(3)).timestamp_millis();
        let stid = deterministic_source_type_id("zeek_conn");

        let total = MAX_RAW_LIMIT + 5; // 10,005 rows (> interactive 10k clamp)
        let recs: Vec<OcsfRecord> = (0..total as u64)
            .map(|i| {
                let ts = cold_ts + (i as i64);
                OcsfRecord {
                    id: mint_uuidv8(ts, 4001, stid, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 1,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: stid,
                    source_type: "zeek_conn".into(),
                    payload: json!({
                        "class_uid": 4001,
                        "src_endpoint": { "ip": "10.1.2.3" },
                    }),
                    wire_bytes: 80,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let (cold_meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("pre3_cold_10k.seg"),
            recs,
            WriterConfig {
                segment_id: "pre3_cold_10k".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&cold_meta, "pre3_cold_10k.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 1, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let tier_rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(tier_rep.segments_tiered, 1);

        let live = Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let tr = TimeRangeInput::new(now - Duration::days(7), now + Duration::minutes(5));
        let req = SearchRequest {
            query: "class_uid=4001".to_string(),
            time_range: tr,
            limit: Some(max_limit_for_lane(SearchLane::HeavyLongHaul)),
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

        // HeavyLongHaul lane MUST return all 10,005 rows without clamping to 10,000!
        let heavy_resp = backend
            .execute_search_with_cancel_tenant_lane_and_progress(
                &req,
                &ScopeSet::unrestricted(),
                None,
                Some("default"),
                SearchLane::HeavyLongHaul,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            heavy_resp.results.len(),
            total,
            "HeavyLongHaul federated raw search must NOT clamp 50k limit down to 10k"
        );
        assert_eq!(heavy_resp.total_count, total as u64);

        // Interactive lane clamps at 10,000 AND emits explicit `RESULT_LIMIT_TRUNCATED` warning!
        let inter_resp = backend
            .execute_search_with_cancel_tenant_lane_and_progress(
                &req,
                &ScopeSet::unrestricted(),
                None,
                Some("default"),
                SearchLane::Interactive,
                None,
            )
            .await
            .unwrap();
        assert_eq!(inter_resp.results.len(), MAX_RAW_LIMIT);
        assert_eq!(inter_resp.total_count, total as u64);
        let warn_codes: Vec<&str> = inter_resp
            .warnings
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|w| w.code.as_str())
            .collect();
        assert!(
            warn_codes.contains(&"RESULT_LIMIT_TRUNCATED"),
            "Interactive federated raw clamp from 50k->10k must emit RESULT_LIMIT_TRUNCATED, got: {warn_codes:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rc12_p0_3_native_cold_seg_single_node_and_multivm_stats_probe_and_search() {
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::{ColdTierFormat, InMemoryObjectStore};
        use nano_spool::types::mint_uuidv8;

        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let cold_ts_1 = (now - Duration::days(15)).timestamp_millis();
        let cold_ts_2 = (now - Duration::days(12)).timestamp_millis();
        let hot_ts = now_ms - 60_000;

        // === Part A: Single-Node Native `.seg` Cold Tier (default ColdTierFormat::Seg) ===
        let data_dir = TestTempDir::new("rc12_native_cold_single_data");
        let cold_dir = TestTempDir::new("rc12_native_cold_single_obj");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();

        let make_rec = |ts: i64, st: &str, host: &str, bytes: u64, seq: u64| OcsfRecord {
            id: mint_uuidv8(ts, 1007, deterministic_source_type_id(st), seq),
            event_time_ms: ts,
            ingest_time_ms: ts,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: deterministic_source_type_id(st),
            source_type: st.into(),
            payload: json!({
                "class_uid": 1007,
                "source_type": st,
                "device": { "hostname": host },
                "traffic": { "bytes": bytes }
            }),
            wire_bytes: 180,
            matched_rule_ids: Vec::new(),
        };

        for (sid, fname, tier, recs) in [
            (
                "rc12_cold_seg_1",
                "rc12_cold_seg_1.seg",
                TIER_L2,
                vec![
                    make_rec(cold_ts_1, "sysmon", "cold-h1", 100, 1),
                    make_rec(cold_ts_1 + 1_000, "sysmon", "cold-h2", 200, 2),
                ],
            ),
            (
                "rc12_cold_seg_2",
                "rc12_cold_seg_2.seg",
                TIER_L2,
                vec![make_rec(cold_ts_2, "okta", "cold-h3", 300, 3)],
            ),
            (
                "rc12_hot_seg_1",
                "rc12_hot_seg_1.seg",
                TIER_L0,
                vec![make_rec(hot_ts, "sysmon", "hot-h1", 400, 4)],
            ),
        ] {
            let (meta, _) = write_segment_atomic_with_sidecar(
                data_dir.path().join(fname),
                recs,
                WriterConfig {
                    segment_id: sid.into(),
                    tenant_id: "default".into(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname.into(), tier), None)
                .unwrap();
        }

        let cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90);
        assert_eq!(cold_cfg.format, ColdTierFormat::Seg);
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 2);

        let live =
            Arc::new(LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg.clone()).unwrap());
        let backend = Arc::new(NanoOcsfBackend::from_store(live));

        let cstats = backend.cold_tier_stats();
        assert!(cstats.enabled);
        assert_eq!(cstats.cold_format, "seg");
        assert_eq!(cstats.hot_segments, 1, "hot_segments must exclude cold .seg");
        assert_eq!(cstats.hot_rows, 1, "hot_rows must exclude cold .seg");
        assert_eq!(cstats.cold_segments, 2, "cold_segments must count native cold .seg");
        assert_eq!(cstats.cold_rows, 3, "cold_rows must count native cold .seg");
        assert!(cstats.cold_bytes > 0);
        assert!(cstats.cold_uncompressed_bytes > 0);
        assert!(cstats.oldest_cold_log.is_some());
        assert!(cstats.newest_cold_log.is_some());
        assert_eq!(cstats.cold_utc_day_partitions, 2);

        // Tenant-filtered backend must also keep hot vs cold .seg stats strictly separated!
        let tenant_backend = backend.for_tenant(Some("default".into()));
        let tcstats = tenant_backend.cold_tier_stats();
        assert_eq!(tcstats.hot_segments, 1);
        assert_eq!(tcstats.cold_segments, 2);
        assert_eq!(tcstats.cold_rows, 3);

        // metadata_snapshot() must mark cold .seg entries `is_cold = true` and hot `is_cold = false`.
        let meta_snap = backend.metadata_snapshot().unwrap();
        assert_eq!(
            meta_snap.hot_segments.iter().filter(|s| s.is_cold).count(),
            2,
            "metadata_snapshot must flag native cold .seg entries with is_cold=true"
        );
        assert_eq!(
            meta_snap.hot_segments.iter().filter(|s| !s.is_cold).count(),
            1
        );

        let probe = backend.probe_cold_tier();
        assert!(probe.enabled && probe.reachable);

        // Unified Hot + Cold native `.seg` search + Gear-2 aggregation + RBAC!
        let tr = TimeRangeInput::new(now - Duration::days(30), now + Duration::minutes(5));
        let raw_req = SearchRequest {
            query: "class_uid=1007".into(),
            time_range: tr.clone(),
            limit: Some(50),
            offset: Some(0),
            include_sql: Some(true),
            skip_histogram: false,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let resp = backend
            .execute_search(&raw_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(resp.total_count, 4, "1 hot + 3 cold native .seg rows");
        let deny_okta = ScopeSet::from_denied(BTreeSet::from(["okta".to_string()]));
        let resp_rbac = backend.execute_search(&raw_req, &deny_okta).await.unwrap();
        assert_eq!(resp_rbac.total_count, 3, "okta cold .seg must be RBAC-pruned");

        let agg_req = SearchRequest {
            query: "class_uid=1007 | stats count, sum(traffic.bytes) as total_bytes".into(),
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
        let agg = backend
            .execute_search(&agg_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(agg.results.len(), 1);
        assert_eq!(agg.results[0]["count"], json!(4));
        assert_eq!(agg.results[0]["total_bytes"], json!(1000.0));

        // === Part B: Multi-VM Native `.seg` Cold Tier (`CatalogTier::Cold, SegmentFormat::Seg`) ===
        let mvm_dir = TestTempDir::new("rc12_native_cold_mvm");
        let mvm_catalog = Arc::new(InMemorySegmentCatalog::new());
        mvm_catalog.ensure_schema().await.unwrap();
        let mvm_store = Arc::new(InMemoryObjectStore::new());

        let (mvm_hot_bytes, mvm_hot_meta) = SegmentWriter::write_to_vec(
            vec![make_rec(hot_ts, "sysmon", "mvm-hot", 50, 10)],
            WriterConfig {
                segment_id: "mvm_hot_1".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let (mvm_cold_bytes, mvm_cold_meta) = SegmentWriter::write_to_vec(
            vec![
                make_rec(cold_ts_1, "sysmon", "mvm-cold-1", 150, 11),
                make_rec(cold_ts_1 + 1_000, "sysmon", "mvm-cold-2", 250, 12),
            ],
            WriterConfig {
                segment_id: "mvm_cold_1".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        mvm_store
            .put("ingest/mvm_hot_1.seg", &mvm_hot_bytes)
            .unwrap();
        mvm_store
            .put("cold/mvm_cold_1.seg", &mvm_cold_bytes)
            .unwrap();
        mvm_catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "mvm_hot_1".into(),
                node_id: "ing-1".into(),
                object_key: "ingest/mvm_hot_1.seg".into(),
                object_uri: "mem://ingest/mvm_hot_1.seg".into(),
                format: SegmentFormat::Seg,
                sha256: nano_spool::storage::hex_encode(&sha256(&mvm_hot_bytes)),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: mvm_hot_meta.min_event_time_ms,
                max_event_time_ms: mvm_hot_meta.max_event_time_ms,
                row_count: 1,
                bytes: mvm_hot_bytes.len() as u64,
                raw_wire_bytes: mvm_hot_meta.raw_wire_bytes,
                source_type_ids: mvm_hot_meta.source_type_ids,
                source_type_names: mvm_hot_meta.source_type_names,
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Hot,
                compaction_level: 1,
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();
        mvm_catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "mvm_cold_1".into(),
                node_id: "comp-1".into(),
                object_key: "cold/mvm_cold_1.seg".into(),
                object_uri: "mem://cold/mvm_cold_1.seg".into(),
                format: SegmentFormat::Seg,
                sha256: nano_spool::storage::hex_encode(&sha256(&mvm_cold_bytes)),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: mvm_cold_meta.min_event_time_ms,
                max_event_time_ms: mvm_cold_meta.max_event_time_ms,
                row_count: 2,
                bytes: mvm_cold_bytes.len() as u64,
                raw_wire_bytes: mvm_cold_meta.raw_wire_bytes,
                source_type_ids: mvm_cold_meta.source_type_ids,
                source_type_names: mvm_cold_meta.source_type_names,
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".into()],
                tier: CatalogTier::Cold,
                compaction_level: 2,
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let mvm_backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                mvm_dir.path(),
                mvm_catalog,
                mvm_store,
                cold_cfg,
            )
            .unwrap(),
        );
        let mvm_stats = mvm_backend.cold_tier_stats();
        assert_eq!(mvm_stats.hot_segments, 1, "Multi-VM hot_segments must exclude CatalogTier::Cold .seg");
        assert_eq!(mvm_stats.hot_rows, 1);
        assert_eq!(mvm_stats.cold_segments, 1, "Multi-VM cold_segments must count CatalogTier::Cold .seg");
        assert_eq!(mvm_stats.cold_rows, 2);
        assert!(mvm_stats.cold_uncompressed_bytes > 0);
        assert!(mvm_stats.oldest_cold_log.is_some());
        let mvm_meta = mvm_backend.metadata_snapshot().unwrap();
        assert_eq!(mvm_meta.hot_segments.iter().filter(|s| s.is_cold).count(), 1);
        let mvm_resp = mvm_backend
            .execute_search(&raw_req, &ScopeSet::unrestricted())
            .await
            .unwrap();
        assert_eq!(mvm_resp.total_count, 3, "Multi-VM must query 1 hot + 2 cold .seg rows");
    }

    #[tokio::test]
    async fn cold_tier_table_projection_omits_synthetic_raw_event_fields_and_formats_timestamp() {
        let data_dir = TestTempDir::new("cold_table_data");
        let cold_dir = TestTempDir::new("cold_table_store");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let old_ms = (now - Duration::days(12)).timestamp_millis();

        let st_id = deterministic_source_type_id("windows_sysmon");
        let payload = json!({
            "class_uid": 1007,
            "time": old_ms,
            "device": { "hostname": "wkstn-cold-tbl" },
            "process": { "name": "powershell.exe" }
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        let rec = OcsfRecord {
            id: nano_spool::types::mint_uuidv8(old_ms, 1007, st_id, 1),
            event_time_ms: old_ms,
            ingest_time_ms: old_ms,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: st_id,
            source_type: "windows_sysmon".to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        };
        let (meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("l2_cold_tbl_1007.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "l2_cold_tbl_1007".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "l2_cold_tbl_1007.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let mut cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        cold_cfg.prefix = "archive".to_string();
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1, "segment must be tiered to cold Parquet");

        let live = Arc::new(
            LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap(),
        );
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(old_ms - 60_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(old_ms + 60_000).unwrap(),
        );
        let scope = ScopeSet::unrestricted();

        // 1. Cold-tier `| eval b64=... | table b64 | head 5` MUST NOT inject synthetic
        //    `timestamp: 1970-01-01T00:00:00.000Z`, `class_uid: 0`, `id: ""`, or `source_type: ""`.
        let req_b64 = SearchRequest {
            query: r#"class_uid=1007 | eval b64=base64_encode(process.name) | table b64 | head 5"#
                .to_string(),
            time_range: tr.clone(),
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: true,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: None,
            deep_scan: None,
        };
        let resp_b64 = backend.execute_search(&req_b64, &scope).await.unwrap();
        assert_eq!(resp_b64.results.len(), 1);
        let row_obj = resp_b64.results[0].as_object().unwrap();
        assert_eq!(
            row_obj.len(),
            1,
            "cold-tier | table b64 must NOT inject synthetic raw-event fields: {row_obj:?}"
        );
        assert_eq!(
            row_obj.get("b64").and_then(Value::as_str),
            Some("cG93ZXJzaGVsbC5leGU=")
        );
        assert!(!row_obj.contains_key("timestamp"));
        assert!(!row_obj.contains_key("class_uid"));
        assert!(!row_obj.contains_key("id"));
        assert!(!row_obj.contains_key("source_type"));

        // 2. Cold-tier `| table timestamp, device.hostname | head 5` formats `timestamp` as
        //    RFC3339 matching `column_order` without synthetic `class_uid: 0` / `id: ""`.
        let req_ts = SearchRequest {
            query: r#"class_uid=1007 | table timestamp, device.hostname | head 5"#.to_string(),
            ..req_b64
        };
        let resp_ts = backend.execute_search(&req_ts, &scope).await.unwrap();
        assert_eq!(resp_ts.results.len(), 1);
        assert_eq!(
            resp_ts.column_order.as_deref(),
            Some(&["timestamp".to_string(), "device.hostname".to_string()][..])
        );
        let ts_obj = resp_ts.results[0].as_object().unwrap();
        assert_eq!(ts_obj.len(), 2, "unexpected extra columns on cold table: {ts_obj:?}");
        assert_eq!(
            ts_obj.get("timestamp").and_then(Value::as_str),
            Some(crate::nano_ocsf::fields::format_epoch_ms_rfc3339(old_ms).as_str())
        );
        assert_eq!(
            ts_obj.get("device.hostname").and_then(Value::as_str),
            Some("wkstn-cold-tbl")
        );

        // 3. Direct unit check of `normalize_table_projection_time` for the federated fallback path.
        let mut fallback_row = json!({
            "event_time_ms": old_ms,
            "device.hostname": "wkstn-cold-tbl"
        });
        normalize_table_projection_time(&mut fallback_row);
        assert_eq!(fallback_row.as_object().unwrap().len(), 2);
        assert!(fallback_row.get("event_time_ms").is_none());
        assert_eq!(
            fallback_row.get("timestamp").and_then(Value::as_str),
            Some(crate::nano_ocsf::fields::format_epoch_ms_rfc3339(old_ms).as_str())
        );
    }

    #[tokio::test]
    async fn v262_rc4_r2_cancel_ctx_bridge_and_multi_vm_federated_refresh_retry() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::catalog::{
            CatalogSegmentRecord, CatalogTier, InMemorySegmentCatalog, SegmentCatalog,
            SegmentFormat,
        };
        use nano_spool::storage::object_store::{InMemoryObjectStore, ObjectStore};
        use nano_spool::storage::ColdTierConfig;
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        // 1. CRE P1-9: `CANCEL_CTX_BRIDGE` bridges BOTH pre-cancelled and mid-flight
        //    `QueryCancelContext` cancellations into `AgentLaneCancelToken` when `cancel: None`.
        let pre_flag = Arc::new(AtomicBool::new(true));
        let pre_ctx = QueryCancelContext::with_cancel_flag(pre_flag);
        let pre_guard = CANCEL_CTX_BRIDGE.register(&pre_ctx);
        assert!(
            pre_guard.token().is_cancelled(),
            "pre-cancelled QueryCancelContext must immediately cancel bridged AgentLaneCancelToken"
        );
        drop(pre_guard);

        let live_flag = Arc::new(AtomicBool::new(false));
        let live_ctx = QueryCancelContext::with_cancel_flag(Arc::clone(&live_flag));
        let live_guard = CANCEL_CTX_BRIDGE.register(&live_ctx);
        assert!(!live_guard.token().is_cancelled());
        live_flag.store(true, Ordering::Release);
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while !live_guard.token().is_cancelled() && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert!(
            live_guard.token().is_cancelled(),
            "mid-flight QueryCancelContext cancel must propagate to bridged AgentLaneCancelToken"
        );
        drop(live_guard);

        // 2. CRE P1-8 / Fable P2-4 / P1-23: Multi-VM federated search refreshes atomically via
        //    `force_refresh_metadata_snapshot_pinned()` and retries once when `attempt == 0` hits
        //    a stale hot segment 404 from a compaction/GC race!
        let dir = TestTempDir::new("v262_rc4_r2_mvm_fed_retry");
        let cold_stage_dir = TestTempDir::new("v262_rc4_r2_mvm_fed_cold_stage");
        let store = Arc::new(InMemoryObjectStore::new());
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::default());
        let now_ms = Utc::now().timestamp_millis();
        let old_ms = now_ms - 10 * 86_400_000;
        let st_id = deterministic_source_type_id("windows_sysmon");

        let mk_rec = |ts_ms: i64, host: &str, seq: u64| {
            let payload = json!({
                "class_uid": 1007,
                "time": ts_ms,
                "device": { "hostname": host },
                "process": { "name": "cmd.exe" }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(ts_ms, 1007, st_id, seq),
                event_time_ms: ts_ms,
                ingest_time_ms: ts_ms,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_id,
                source_type: "windows_sysmon".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        // Stage one cold Parquet segment directly into `store` (puts query on the federated path).
        let stage_coord = ManifestCoordinator::open(cold_stage_dir.path()).unwrap();
        let (cold_src_meta, _) = write_segment_atomic_with_sidecar(
            cold_stage_dir.path().join("seg_cold_src.seg"),
            vec![mk_rec(old_ms, "cold-host", 1)],
            WriterConfig {
                segment_id: "seg_cold_src".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        stage_coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &cold_src_meta,
                    "seg_cold_src.seg".into(),
                    TIER_L2,
                ),
                None,
            )
            .unwrap();
        let mut stage_cold_cfg = ColdTierConfig::local(cold_stage_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        stage_cold_cfg.prefix = "archive".to_string();
        let rep = run_cold_tier_cycle_coordinated(
            &stage_coord,
            &stage_cold_cfg,
            store.as_ref(),
            &ColdTierOptions::from_config(&stage_cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);
        let cold_ref = stage_coord
            .with_manifest(|m| m.cold_segments.first().cloned())
            .expect("tiered cold Parquet ref");
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: cold_ref.segment_id.clone().into(),
                node_id: "compactor-0".to_string(),
                tier: CatalogTier::Cold,
                compaction_level: 2,
                format: SegmentFormat::Parquet,
                object_uri: format!("mem://{}", cold_ref.object_key),
                object_key: cold_ref.object_key.clone(),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: cold_ref.min_event_time_ms,
                max_event_time_ms: cold_ref.max_event_time_ms,
                row_count: cold_ref.row_count,
                bytes: cold_ref.bytes,
                raw_wire_bytes: cold_ref.raw_wire_bytes,
                source_type_ids: cold_ref.source_type_ids.clone(),
                source_type_names: cold_ref.source_type_names.clone(),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: cold_ref.sha256.clone(),
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        // Register stale hot segment `seg_stale_l0` (initially present so snapshot pins it).
        let (l0_bytes, l0_meta) = SegmentWriter::write_to_vec(
            vec![mk_rec(now_ms - 30_000, "hot-host", 2)],
            WriterConfig {
                segment_id: "seg_stale_l0".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let l0_key = "segments/seg_stale_l0.seg".to_string();
        let l0_sha = nano_spool::storage::hex_encode(&sha256(&l0_bytes));
        store.put(&l0_key, &l0_bytes).unwrap();
        catalog
            .register_segment(CatalogSegmentRecord {
                segment_id: "seg_stale_l0".into(),
                node_id: "ingest-0".to_string(),
                tier: CatalogTier::Hot,
                compaction_level: 0,
                format: SegmentFormat::Seg,
                object_uri: format!("mem://{l0_key}"),
                object_key: l0_key.clone(),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: l0_meta.min_event_time_ms,
                max_event_time_ms: l0_meta.max_event_time_ms,
                row_count: l0_meta.row_count,
                bytes: l0_bytes.len() as u64,
                raw_wire_bytes: l0_meta.raw_wire_bytes,
                source_type_ids: vec![st_id],
                source_type_names: BTreeMap::from([(st_id, "windows_sysmon".to_string())]),
                source_type_counts: std::collections::BTreeMap::new(),
                tenant_ids: vec!["default".to_string()],
                sha256: l0_sha,
                created_at_ms: now_ms,
                tombstoned_at_ms: None,
                flush_id: None,
            })
            .await
            .unwrap();

        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                dir.path(),
                catalog.clone(),
                store.clone(),
                ColdTierConfig::default(),
            )
            .unwrap(),
        );
        // Pin stale snapshot BEFORE compaction replaces `seg_stale_l0` -> `seg_fresh_l1`.
        let (stale_snap, stale_pinned, _) =
            backend.refresh_metadata_snapshot_checked_pinned().unwrap();

        // Simulate compaction/GC: delete `seg_stale_l0` from store, tombstone it in catalog,
        // and publish replacement `seg_fresh_l1`!
        let (l1_bytes, l1_meta) = SegmentWriter::write_to_vec(
            vec![mk_rec(now_ms - 30_000, "hot-host", 2)],
            WriterConfig {
                segment_id: "seg_fresh_l1".to_string(),
                tenant_id: "default".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let l1_key = "segments/seg_fresh_l1.seg".to_string();
        let l1_sha = nano_spool::storage::hex_encode(&sha256(&l1_bytes));
        store.put(&l1_key, &l1_bytes).unwrap();
        store.delete(&l0_key).unwrap();
        catalog
            .commit_compaction(
                &["seg_stale_l0".to_string()],
                CatalogSegmentRecord {
                    segment_id: "seg_fresh_l1".into(),
                    node_id: "compactor-0".to_string(),
                    tier: CatalogTier::Hot,
                    compaction_level: 1,
                    format: SegmentFormat::Seg,
                    object_uri: format!("mem://{l1_key}"),
                    object_key: l1_key,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    min_event_time_ms: l1_meta.min_event_time_ms,
                    max_event_time_ms: l1_meta.max_event_time_ms,
                    row_count: l1_meta.row_count,
                    bytes: l1_bytes.len() as u64,
                    raw_wire_bytes: l1_meta.raw_wire_bytes,
                    source_type_ids: vec![st_id],
                    source_type_names: BTreeMap::from([(st_id, "windows_sysmon".to_string())]),
                    source_type_counts: std::collections::BTreeMap::new(),
                    tenant_ids: vec!["default".to_string()],
                    sha256: l1_sha,
                    created_at_ms: now_ms + 1,
                    tombstoned_at_ms: None,
                    flush_id: None,
                },
                now_ms + 1,
            )
            .await
            .unwrap();

        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(old_ms - 300_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(now_ms + 60_000).unwrap(),
        );
        let req = SearchRequest {
            query: "class_uid=1007".to_string(),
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
        let compiled =
            crate::nano_ocsf::adapter::compile_core_query(&req.query, Some(&tr), now_ms).unwrap();
        let scope = ScopeSet::unrestricted();
        let rbac = backend.scope_set_to_rbac_for_snapshot(&scope, &stale_snap);

        let resp = backend
            .execute_federated_parsed_search_sync_with_cancel_and_lane(
                &req,
                &stale_snap,
                stale_pinned.as_ref(),
                &compiled,
                &rbac,
                Some(old_ms - 300_000),
                Some(now_ms + 60_000),
                now_ms,
                &tr,
                false,
                &scope,
                0,
                Instant::now(),
                None,
                SearchLane::Interactive,
                None,
            )
            .expect("Multi-VM federated search must refresh-and-retry after compaction 404");
        assert_eq!(
            resp.total_count, 2,
            "refreshed federated retry must return BOTH cold and compacted hot rows"
        );
        let has_degraded = resp
            .warnings
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .any(|w| w.code == "PARTIAL_RESULTS_DEGRADED");
        assert!(
            !has_degraded,
            "refreshed federated retry must succeed cleanly with zero PARTIAL_RESULTS_DEGRADED warnings: {:?}",
            resp.warnings
        );
    }

    #[tokio::test]
    async fn nan_6241_cold_parquet_stats_dedup_table_resolve_canonical_uuidv8_id() {
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierOptions, LiveOcsfStore, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig, TIER_L2,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::collections::{BTreeMap, HashSet};

        let data_dir = TestTempDir::new("nan_6241_cold_data");
        let cold_dir = TestTempDir::new("nan_6241_cold_store");
        let coord = ManifestCoordinator::open(data_dir.path()).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let old_ms = (now - Duration::days(12)).timestamp_millis();
        let st_id = deterministic_source_type_id("nano-platform-api");

        let mut recs = Vec::new();
        let mut expected_v8_by_ip: BTreeMap<&str, HashSet<String>> = BTreeMap::new();
        let mut expected_v4_by_ip: BTreeMap<&str, HashSet<String>> = BTreeMap::new();
        let mut all_v8 = Vec::new();
        let mut all_v4 = Vec::new();

        for (seq, (ip, delta_ms)) in [
            ("10.20.0.1", -3_000i64),
            ("10.20.0.1", -2_000i64),
            ("10.20.0.2", -1_000i64),
        ]
        .into_iter()
        .enumerate()
        {
            let ts = old_ms + delta_ms;
            let v8_bytes = mint_uuidv8(ts, 6003, st_id, (seq + 1) as u64);
            let v8_str = uuid::Uuid::from_bytes(v8_bytes).to_string();
            let v4_str = uuid::Uuid::new_v4().to_string();
            expected_v8_by_ip.entry(ip).or_default().insert(v8_str.clone());
            expected_v4_by_ip.entry(ip).or_default().insert(v4_str.clone());
            all_v8.push(v8_str);
            all_v4.push(v4_str.clone());

            let payload = json!({
                "class_uid": 6003,
                "time": ts,
                "metadata": {
                    "uid": v4_str,
                    "log_source": "nano-platform-api"
                },
                "src_endpoint": { "ip": ip },
                "status": "Success"
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            recs.push(OcsfRecord {
                id: v8_bytes,
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 6003,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: st_id,
                source_type: "nano-platform-api".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }

        let (meta, _) = write_segment_atomic_with_sidecar(
            data_dir.path().join("l2_nan_6241_6003.seg"),
            recs,
            WriterConfig {
                segment_id: "l2_nan_6241_6003".into(),
                ..WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "l2_nan_6241_6003.seg".into(), TIER_L2),
                None,
            )
            .unwrap();

        let mut cold_cfg = ColdTierConfig::local(cold_dir.path(), 7, 90)
            .with_format(nano_spool::storage::ColdTierFormat::Parquet);
        cold_cfg.prefix = "archive".to_string();
        let cold_store = cold_cfg.build_object_store().unwrap().unwrap();
        let rep = run_cold_tier_cycle_coordinated(
            &coord,
            &cold_cfg,
            cold_store.as_ref(),
            &ColdTierOptions::from_config(&cold_cfg, 0),
            now_ms,
        )
        .unwrap();
        assert_eq!(rep.segments_tiered, 1);

        let live = Arc::new(
            LiveOcsfStore::open_with_cold_tier(data_dir.path(), cold_cfg).unwrap(),
        );
        let backend = Arc::new(NanoOcsfBackend::from_store(live));
        let tr = TimeRangeInput::new(
            DateTime::<Utc>::from_timestamp_millis(old_ms - 60_000).unwrap(),
            DateTime::<Utc>::from_timestamp_millis(old_ms + 60_000).unwrap(),
        );
        let scope = ScopeSet::unrestricted();

        let run = |q: &str| {
            let backend = Arc::clone(&backend);
            let tr = tr.clone();
            let scope = scope.clone();
            let q = q.to_string();
            async move {
                backend
                    .execute_search(
                        &SearchRequest {
                            query: q,
                            time_range: tr,
                            limit: Some(50),
                            offset: Some(0),
                            include_sql: Some(true),
                            skip_histogram: true,
                            skip_field_stats: true,
                            use_cache: false,
                            table_view: false,
                            request_id: None,
                            async_mode: false,
                            priority: None,
                            dataset: None,
                            deep_scan: None,
                        },
                        &scope,
                    )
                    .await
                    .unwrap()
            }
        };

        // 1. Cold Parquet `stats first(id) as eid` AND `dedup | stats first(id) as eid`
        //    return canonical UUIDv8 `_id` (NOT UUIDv4 `metadata.uid`) and resolve via `fetch_log_by_id`!
        for q in [
            "* | stats first(id) as eid by src_endpoint.ip | sort src_endpoint.ip",
            "* | dedup src_endpoint.ip | stats first(id) as eid, first(timestamp) as t by src_endpoint.ip | sort src_endpoint.ip",
        ] {
            let resp = run(q).await;
            assert_eq!(resp.results.len(), 2, "cold query `{q}`: {:?}", resp.results);
            for row in &resp.results {
                let ip = row["src_endpoint.ip"].as_str().unwrap();
                let eid = row["eid"].as_str().unwrap();
                assert_eq!(uuid::Uuid::parse_str(eid).unwrap().get_version_num(), 8);
                assert!(expected_v8_by_ip[ip].contains(eid));
                let fetched = backend.fetch_log_by_id(eid, &scope).await.unwrap();
                assert!(fetched.is_some(), "cold fetch_log_by_id must resolve `{eid}`");
            }
        }

        // 2. Explicit `metadata.uid` STILL returns UUIDv4 on cold Parquet!
        let muid_resp = run("* | stats first(metadata.uid) as muid by src_endpoint.ip").await;
        assert_eq!(muid_resp.results.len(), 2);
        for row in &muid_resp.results {
            let ip = row["src_endpoint.ip"].as_str().unwrap();
            assert!(expected_v4_by_ip[ip].contains(row["muid"].as_str().unwrap()));
        }

        // 3. Cold `| table id, src_endpoint.ip` emits `"id"` with canonical UUIDv8!
        let tbl_resp = run("* | table id, src_endpoint.ip").await;
        assert_eq!(
            tbl_resp.column_order.as_deref(),
            Some(&["id".to_string(), "src_endpoint.ip".to_string()][..])
        );
        let all_v8_set: HashSet<String> = all_v8.iter().cloned().collect();
        assert_eq!(tbl_resp.results.len(), 3);
        for row in &tbl_resp.results {
            assert!(row.get("_id").is_none());
            assert!(all_v8_set.contains(row["id"].as_str().unwrap()));
        }

        // 4. Cold filter predicates `id="<uuidv8>"` AND `id="<metadata_uid>"` BOTH match!
        assert_eq!(run(&format!(r#"id="{}""#, all_v8[0])).await.results.len(), 1);
        assert_eq!(run(&format!(r#"id="{}""#, all_v4[0])).await.results.len(), 1);
    }
}
