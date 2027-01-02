// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tier-1 Scheduled Stateful Detection Evaluator & Chronicle-Style 72-Hour Late-Arrival Back-Checks
//! over `nano-ocsf` (`NAN-6002`).
//!
//! Architecture:
//! - Wraps [`Arc<NanoOcsfBackend>`] and tracks `last_manifest_gen`, `seen_segment_ids`, and a
//!   bounded deterministic alert dedup cache (`sha256(rule_id || tenant_id || entity_key || window_bucket_start_ms)`).
//! - On every [`NanoOcsfDetectionRunner::tick`]:
//!   1. Refreshes the lock-free `LiveOcsfStore` snapshot.
//!   2. Identifies newly arrived immutable segments (`!seen_segment_ids.contains(&seg_id)`).
//!   3. Evaluates enabled rules over the normal current window `[now_ms - lookback_ms .. now_ms]`.
//!   4. **72-Hour Segment-Driven Late-Arrival Back-Checks**: for every newly arrived segment whose
//!      `min_event_time_ms < current_window_start` AND `max_event_time_ms >= now_ms - max_late_arrival_hours * 3_600_000`,
//!      plans ONLY the affected aligned historical `[bucket_start .. bucket_end]` windows for rules
//!      matching `seg.class_uid` (or wildcard `None`), executes them against all overlapping segments
//!      in `NanoOcsfBackend`, and tags alerts with `is_late_arrival_backcheck = true`.
//!   5. Deduplicates deterministically so normal ticks and overlapping 72h back-checks never double-fire.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{anyhow, Result};
use chrono::{DateTime, Utc};
use nano_spool::detection::extract_class_uid_hint;
use nano_spool::ingest::deterministic_source_type_id;
use nano_spool::query::compat::{
    extract_json_leaf_strings, find_json_string_parent_col, try_parse_json_container_str,
    try_parse_json_primitive_array_str, CompatAdapter,
};
use nano_spool::storage::dremel::UNMAPPED_TAIL_COLUMN;
use nano_spool::query::filter_eval::StripeColumnView;
use nano_spool::query::npl::{CiCompiledFilter, CiStripeColumnView};
use nano_spool::query::{
    optimize_plan, parse_npl, AggFunc, AggSpec, NplPlan, OptimizedNplPlan, PipeStage, SortKey,
};
use nano_spool::storage::dremel::StripeBatch;
use nano_spool::storage::{ColdSegmentRef, LiveStoreSnapshot, SegmentReader};
use nano_spool::types::{CmpOp, FilterExpr, OcsfVersion, RbacScope};
use nanosiem_core::auth::ScopeSet;
use nanosiem_rules::detection::service::circuit_breaker::{
    BreakerAdmission, BreakerTransition, KeyedBreakerSnapshotEntry, RuleCircuitBreakerConfig,
    StringRuleCircuitBreaker, AUDIT_RULE_BREAKER_RECOVERED, AUDIT_RULE_BREAKER_RESUMED,
    AUDIT_RULE_BREAKER_TRIPPED,
};
use nanosiem_core::models::AlertMode;
use nanosiem_core::query::{AggFunc as CoreAggFunc, Aggregation, Command, RexMode, TableField};
use nanosiem_core::schema::{OcsfProfile, SchemaProfile};
use nanosiem_core::search::DisplayType;
use nanosiem_core::TimeRangeInput;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::adapter::{
    compile_core_query, compile_core_query_with_dataset, compile_parsed_query_for_scope,
    is_detection_finding_source_name, preprocess_and_parse_query, query_contains_unresolved_ioc,
    resolve_ioc_sources_in_query,
};
use super::backend::{NanoOcsfBackend, PinnedMultiVmCatalogView};
use super::duckdb_join::{
    execute_duckdb_pushdown_multi_branch, extract_duckdb_subsearch_branches, DuckDbBranchInput,
};
use super::duckdb_pushdown::{
    duckdb_stages_contain_subsearch, execute_duckdb_pushdown_with_cancel_and_lane,
    unwind_query_parts, SearchLane,
};
use super::fields::map_udm_to_ocsf_field_for_class;
use super::lanes::{with_active_search_lane, QueryLane};
use super::pipes::{
    apply_post_stage_required_columns, execute_post_pipeline, extract_named_capture_groups,
    prepare_row_for_post_pipeline_owned, query_contains_in_subsearch,
    resolve_non_duckdb_in_subsearches, PostPipeContext, PostPipeStage,
};

/// OCSF Detection Finding class_uid excluded from normal log-scanning detection rules (P1-8).
const OCSF_CLASS_DETECTION_FINDING: u32 = 2004;
/// OCSF Behavioral Deviation class_uid (`dataset=deviations`) excluded from wildcard log rules
/// and matched explicitly when `class_uid_hint == Some(2099)` (`NAN-6223`).
pub const OCSF_CLASS_DEVIATION: u32 = super::adapter::DEVIATION_CLASS_UID;
/// Replay marker field stamped on replayed/migrated events (`W10-P1-6`).
const NANO_REPLAY_FIELD: &str = "unmapped._nano_replay";
/// Unmapped JSON spillover column name in hot `.seg` stripes (`W10-P1-6`).
const UNMAPPED_TAIL_COL: &str = "unmapped_tail";

/// Default Chronicle-style late-arrival back-check horizon: 72 hours.
pub const DEFAULT_MAX_LATE_ARRIVAL_HOURS: u64 = 72;
/// Default safety cap on historical back-check windows evaluated in a single tick.
pub const DEFAULT_MAX_BACKCHECK_WINDOWS_PER_TICK: usize = 64;
/// Default maximum entries retained in the in-memory bounded alert dedup cache.
pub const DEFAULT_DEDUP_CACHE_CAPACITY: usize = 100_000;
/// Default maximum entries retained in the bounded `seen_segment_ids` watermark map.
pub const DEFAULT_MAX_SEEN_SEGMENTS: usize = 100_000;
/// Default per-rule per-tick alert cap above which a rule evaluation counts as a storm (4 GiB floor).
pub const DEFAULT_MAX_ALERTS_PER_RULE_PER_TICK: usize = 100;
/// Hard upper ceiling for RAM-scaled per-rule per-tick alert cap (`nano/spool` Wave 2 #17) so a
/// misconfigured rule still trips the storm breaker without flooding PG or the alerts UI.
pub const MAX_SCALED_ALERTS_PER_RULE_PER_TICK: usize = 500;
/// Env override for late-arrival back-check horizon in hours.
pub const LATE_ARRIVAL_HOURS_ENV: &str = "NANO_OCSF_DETECTION_LATE_HOURS";
/// Env override for max back-check windows evaluated per tick.
pub const MAX_BACKCHECK_WINDOWS_ENV: &str = "NANO_OCSF_DETECTION_MAX_BACKCHECK_WINDOWS";
/// Env override for maximum entries retained in `seen_segment_ids`.
pub const MAX_SEEN_SEGMENTS_ENV: &str = "NANO_OCSF_DETECTION_MAX_SEEN_SEGMENTS";
/// Env override for per-rule per-tick alert cap (storm threshold).
pub const MAX_ALERTS_PER_RULE_PER_TICK_ENV: &str = "NANO_OCSF_DETECTION_MAX_ALERTS_PER_RULE_PER_TICK";

/// Bounded FIFO capacity for recently-arrived already-expired segment IDs.
const EXPIRED_SKIPPED_CACHE_CAPACITY: usize = 4_096;

/// Env override for max parallel worker threads used by grouped Tier-1 evaluation.
pub const MAX_DETECTION_CONCURRENCY_ENV: &str = "NANO_OCSF_DETECTION_MAX_CONCURRENCY";

const MS_PER_HOUR: i64 = 3_600_000;
const RAW_SAMPLE_LIMIT: usize = 20;
/// Maximum cumulative materialized sample rows across ALL `entity_groups` for one
/// non-aggregated `AlertMode::Grouped` rule in `execute_shared_stripe_scan`.
const MAX_SHARED_RULE_GROUPED_SAMPLE_ROWS: usize = 1_000;
/// Maximum cumulative estimated heap bytes for materialized sample rows across ALL
/// `entity_groups` for one non-aggregated `AlertMode::Grouped` rule (`16 MiB`).
const MAX_SHARED_RULE_GROUPED_SAMPLE_BYTES: usize = 16 * 1024 * 1024;
/// Extreme safety ceiling (`64 MiB`) on cumulative sample bytes for mandatory first-row evidence
/// capture (`sample #1` per brand-new entity group) in `execute_shared_stripe_scan`.
/// Ensures groups created after `MAX_SHARED_RULE_GROUPED_SAMPLE_ROWS` /
/// `MAX_SHARED_RULE_GROUPED_SAMPLE_BYTES` still retain their 1st evidence row while bounding
/// worst-case worker memory; groups beyond this extreme ceiling still carry tracked
/// `_nano_source_types` provenance on a synthetic fallback row.
const MAX_SHARED_RULE_GROUPED_FIRST_SAMPLE_BYTES: usize = 64 * 1024 * 1024;
const POST_PIPELINE_SCAN_CAP: usize = 50_000;
/// Internal column name injected into aggregated detection queries so the runner can anchor
/// dedup buckets on each group's latest contributing `event_time_ms` before stripping it from
/// `matched_rows` (`NAN-6223`).
pub const INTERNAL_MAX_TS_COL: &str = "__nano_max_event_time_ms";

/// Default maximum scheduled rule catch-up horizon (24 hours, matching `NRT_MAX_CATCHUP_MINUTES`).
pub const DEFAULT_MAX_CATCHUP_SECS: u64 = 24 * 3_600;
/// 30-second overlap buffer behind `last_run_at` for ingestion flush lag / clock skew (`A4.1`, `NAN-6223`).
///
/// Covers `AdaptiveFlushTuner`'s `5s`/`10s`/`15s` ingest flush intervals plus PG catalog commit
/// and search catalog refresh jitter so events still buffered in ingest at Run 1 (`T`) never fall
/// permanently between Run 1 and Run 2.
pub const WATERMARK_OVERLAP_BUFFER_MS: i64 = 30_000;
/// 90-second overlap buffer behind `last_run_at` for scheduled `dataset=deviations`
/// (`class_uid=2099`) rules (`NAN-6223`). Deviations preserve their original `event_time_ms` while
/// publishing ~10–50s later via the distributed compactor (`Phase 1e`).
pub const DEVIATION_WATERMARK_OVERLAP_BUFFER_MS: i64 = 90_000;

/// Compute `(window_start_ms, coverage_gap)` for one scheduled rule at `now_ms` honoring its
/// `last_run_ms` high-water mark and an explicit `overlap_ms` (`A4.1`, `NAN-6223`).
///
/// - When `last_run_ms` is `Some(last)` and `last < now_ms`, catches up from `last - overlap_ms`
///   (still covering at least `lookback_ms`), clamped to `now_ms - max(max_catchup_ms, lookback_ms)`.
/// - Whenever `last < horizon_floor`, returns `Some((last, horizon_floor))` as the unrecoverable
///   coverage gap so the caller can persist it in `detection_coverage_gaps`.
pub fn compute_rule_window_start_ms_with_overlap(
    now_ms: i64,
    lookback_ms: i64,
    last_run_ms: Option<i64>,
    max_catchup_ms: i64,
    overlap_ms: i64,
) -> (i64, Option<(i64, i64)>) {
    let eff_lookback = lookback_ms.max(1_000);
    let nominal_start = now_ms.saturating_sub(eff_lookback);
    let Some(last) = last_run_ms else {
        return (nominal_start, None);
    };
    if last >= now_ms {
        return (nominal_start, None);
    }
    let eff_max_catchup = max_catchup_ms.max(eff_lookback);
    let horizon_floor = now_ms.saturating_sub(eff_max_catchup);
    let watermark_start = last.saturating_sub(overlap_ms.max(0));
    let desired_start = watermark_start.min(nominal_start);
    if desired_start < horizon_floor {
        let gap = (last < horizon_floor).then_some((last, horizon_floor));
        (horizon_floor, gap)
    } else {
        (desired_start, None)
    }
}

/// Compute `(window_start_ms, coverage_gap)` for one scheduled rule at `now_ms` honoring its
/// `last_run_ms` high-water mark using [`WATERMARK_OVERLAP_BUFFER_MS`] (`30s`, `A4.1`, `NAN-6223`).
pub fn compute_rule_window_start_ms(
    now_ms: i64,
    lookback_ms: i64,
    last_run_ms: Option<i64>,
    max_catchup_ms: i64,
) -> (i64, Option<(i64, i64)>) {
    compute_rule_window_start_ms_with_overlap(
        now_ms,
        lookback_ms,
        last_run_ms,
        max_catchup_ms,
        WATERMARK_OVERLAP_BUFFER_MS,
    )
}

/// Declarative rule specification evaluated by [`NanoOcsfDetectionRunner`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoOcsfRuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub npl_query: String,
    #[serde(default)]
    pub class_uid_hint: Option<u32>,
    pub lookback_secs: u64,
    #[serde(default = "default_threshold")]
    pub threshold: u64,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub group_by_fields: Vec<String>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Alert grouping mode (`Grouped` default vs `PerEvent` 1:1 per matched event).
    #[serde(default)]
    pub alert_mode: AlertMode,
    /// Optional explicit entity field (`DetectionRule::risk_entity_field`) used to group
    /// non-aggregated Tier-1 rules per entity when `group_by_fields` is empty.
    #[serde(default)]
    pub risk_entity_field: Option<String>,
    /// Optional per-entity dedup bucket width in seconds (used on Tier-1 RealTime gap/safety-net
    /// sweeps so each `(entity, suppression_bucket)` aligns 1:1 with Tier-0).
    #[serde(default)]
    pub dedup_bucket_secs: Option<u64>,
    /// Rule's actual persisted `last_run_at` window end in epoch milliseconds (`NAN-6223`).
    /// Used by the decoupled 72h late-arrival back-check to detect segments committed after the
    /// rule already evaluated past their event time.
    #[serde(default)]
    pub last_run_at_ms: Option<i64>,
    /// Whether this rule currently has an in-flight scheduled claim (`claimed_at.is_some()`,
    /// `NAN-6223`). Prevents the decoupled back-check from prematurely marking a newly arrived
    /// segment seen before the in-flight run advances `last_run_at`.
    #[serde(default)]
    pub claimed_in_flight: bool,
    /// The last run hit a limit or failed after `last_run_at_ms`, so `last_run_at_ms` does not say
    /// that a whole lookback before it was read (NAN-6345).
    #[serde(default)]
    pub last_run_partial: bool,
    /// When the rule is due next. What that run cannot read is left to the late check (NAN-6345).
    #[serde(default)]
    pub next_run_at_ms: Option<i64>,
    /// The rule belongs to one tenant of a shared install: its runs do not load
    /// nano's own findings (NAN-6308).
    #[serde(default)]
    pub findings_denied: bool,
}

impl NanoOcsfRuleSpec {
    /// Whether a run on `class_uid` leaves out nano's own findings.
    fn leaves_out_findings(&self, class_uid: Option<u32>) -> bool {
        self.findings_denied || class_uid != Some(OCSF_CLASS_DETECTION_FINDING)
    }
}

impl Default for NanoOcsfRuleSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            tenant_id: None,
            npl_query: String::new(),
            class_uid_hint: None,
            lookback_secs: 900,
            threshold: default_threshold(),
            severity: String::new(),
            group_by_fields: Vec::new(),
            enabled: default_enabled(),
            alert_mode: AlertMode::Grouped,
            risk_entity_field: None,
            dedup_bucket_secs: None,
            last_run_at_ms: None,
            claimed_in_flight: false,
            last_run_partial: false,
            next_run_at_ms: None,
            findings_denied: false,
        }
    }
}

fn default_threshold() -> u64 {
    1
}

fn default_enabled() -> bool {
    true
}

fn default_max_seen_segments() -> usize {
    nano_budget::RuntimeResourceBudget::detect()
        .detection_max_seen_segments()
        .max(DEFAULT_MAX_SEEN_SEGMENTS)
}

/// Scale the `nano/spool` per-rule per-tick alert cap from `post_pipeline_scan_cap`
/// (`50k -> 100`, `100k -> 200`, `200k -> 400`, `400k -> 500`), bounded by
/// [`MAX_SCALED_ALERTS_PER_RULE_PER_TICK`] so runaway rules still trip the storm breaker.
pub fn resolve_scaled_max_alerts_per_rule_per_tick(post_pipeline_scan_cap: usize) -> usize {
    let scale = (post_pipeline_scan_cap / POST_PIPELINE_SCAN_CAP.max(1)).clamp(1, 8);
    DEFAULT_MAX_ALERTS_PER_RULE_PER_TICK
        .saturating_mul(scale)
        .clamp(
            DEFAULT_MAX_ALERTS_PER_RULE_PER_TICK,
            MAX_SCALED_ALERTS_PER_RULE_PER_TICK,
        )
}

fn default_max_alerts_per_rule_per_tick() -> usize {
    resolve_scaled_max_alerts_per_rule_per_tick(default_post_pipeline_scan_cap())
}

fn default_post_pipeline_scan_cap() -> usize {
    nano_budget::RuntimeResourceBudget::detect()
        .post_pipeline_scan_cap()
        .max(POST_PIPELINE_SCAN_CAP)
}

fn default_dedup_cache_capacity() -> usize {
    nano_budget::RuntimeResourceBudget::detect()
        .detection_dedup_cache_capacity()
        .max(DEFAULT_DEDUP_CACHE_CAPACITY)
}

/// Configuration for Chronicle-style segment-driven 72-hour late-arrival back-checks.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LateArrivalBackcheckConfig {
    /// Maximum age (in hours) of late-arriving segments eligible for historical back-checks.
    /// Default: `72` (overridable via `NANO_OCSF_DETECTION_LATE_HOURS`).
    pub max_late_arrival_hours: u64,
    /// Safety cap on historical `[bucket_start .. bucket_end]` windows evaluated in a single tick.
    /// Default: `64` (overridable via `NANO_OCSF_DETECTION_MAX_BACKCHECK_WINDOWS`).
    pub max_backcheck_windows_per_tick: usize,
    /// Maximum entries kept in the bounded alert dedup cache.
    pub dedup_cache_capacity: usize,
    /// Hard upper bound on entries retained in `RunnerState::seen_segment_ids` (in addition to
    /// watermark eviction of segments older than `max_late_arrival_hours`).
    #[serde(default = "default_max_seen_segments")]
    pub max_seen_segments: usize,
    /// Per-rule per-tick alert ceiling; exceeding this counts as a storm cycle for the rule
    /// circuit breaker and caps emitted alerts for that evaluation.
    #[serde(default = "default_max_alerts_per_rule_per_tick")]
    pub max_alerts_per_rule_per_tick: usize,
    /// Row cap applied to pre-post-pipeline / DuckDB pushdown scans (`50_000` default, `A4.5`).
    #[serde(default = "default_post_pipeline_scan_cap")]
    pub post_pipeline_scan_cap: usize,
    /// Write [`LATE_EVENT_TIME_STAMP`] and [`LATE_EVENT_ARRIVED_STAMP`] on matched rows, so an
    /// alert can say how late its event was (NAN-6320 f126).
    #[serde(default)]
    pub stamp_arrival_time: bool,
}

impl Default for LateArrivalBackcheckConfig {
    fn default() -> Self {
        let post_pipeline_scan_cap = default_post_pipeline_scan_cap();
        Self {
            max_late_arrival_hours: DEFAULT_MAX_LATE_ARRIVAL_HOURS,
            max_backcheck_windows_per_tick: DEFAULT_MAX_BACKCHECK_WINDOWS_PER_TICK,
            dedup_cache_capacity: default_dedup_cache_capacity(),
            max_seen_segments: default_max_seen_segments(),
            max_alerts_per_rule_per_tick: resolve_scaled_max_alerts_per_rule_per_tick(
                post_pipeline_scan_cap,
            ),
            post_pipeline_scan_cap,
            stamp_arrival_time: false,
        }
    }
}

impl LateArrivalBackcheckConfig {
    /// Build configuration from environment variables and [`nano_budget::RuntimeResourceBudget`]
    /// (always honoring explicit non-`"auto"` env overrides).
    pub fn from_env() -> Self {
        let budget = nano_budget::RuntimeResourceBudget::detect();
        let max_late_arrival_hours = std::env::var(LATE_ARRIVAL_HOURS_ENV)
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_MAX_LATE_ARRIVAL_HOURS);
        let max_backcheck_windows_per_tick = std::env::var(MAX_BACKCHECK_WINDOWS_ENV)
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_MAX_BACKCHECK_WINDOWS_PER_TICK)
            .max(1);
        let max_seen_segments = std::env::var(MAX_SEEN_SEGMENTS_ENV)
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                budget
                    .detection_max_seen_segments()
                    .max(DEFAULT_MAX_SEEN_SEGMENTS)
            });
        let dedup_cache_capacity = std::env::var("NANO_OCSF_DETECTION_DEDUP_CACHE_CAPACITY")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                budget
                    .detection_dedup_cache_capacity()
                    .max(DEFAULT_DEDUP_CACHE_CAPACITY)
            });
        let post_pipeline_scan_cap = std::env::var("NANO_OCSF_POST_PIPELINE_SCAN_CAP")
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| budget.post_pipeline_scan_cap().max(POST_PIPELINE_SCAN_CAP));
        let max_alerts_per_rule_per_tick = std::env::var(MAX_ALERTS_PER_RULE_PER_TICK_ENV)
            .ok()
            .filter(|v| !nano_budget::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| resolve_scaled_max_alerts_per_rule_per_tick(post_pipeline_scan_cap));
        Self {
            max_late_arrival_hours,
            max_backcheck_windows_per_tick,
            dedup_cache_capacity,
            max_seen_segments,
            max_alerts_per_rule_per_tick,
            post_pipeline_scan_cap,
            stamp_arrival_time: false,
        }
    }

    pub fn with_arrival_time_stamp(mut self) -> Self {
        self.stamp_arrival_time = true;
        self
    }

    pub fn with_max_late_arrival_hours(mut self, hours: u64) -> Self {
        self.max_late_arrival_hours = hours;
        self
    }

    pub fn with_max_backcheck_windows_per_tick(mut self, max_windows: usize) -> Self {
        self.max_backcheck_windows_per_tick = max_windows.max(1);
        self
    }

    pub fn with_dedup_cache_capacity(mut self, capacity: usize) -> Self {
        self.dedup_cache_capacity = capacity;
        self
    }

    pub fn with_max_seen_segments(mut self, capacity: usize) -> Self {
        self.max_seen_segments = capacity.max(1);
        self
    }

    pub fn with_max_alerts_per_rule_per_tick(mut self, cap: usize) -> Self {
        self.max_alerts_per_rule_per_tick = cap.max(1);
        self
    }

    pub fn with_post_pipeline_scan_cap(mut self, cap: usize) -> Self {
        self.post_pipeline_scan_cap = cap.max(1);
        self
    }
}

pub use nanosiem_core::detection::late_event::{LATE_EVENT_ARRIVED_STAMP, LATE_EVENT_TIME_STAMP};
pub use nanosiem_rules::detection::nano_signals::{
    bucket_floor_ms, compute_alert_dedup_hash, compute_per_event_alert_dedup_hash, AlertKey,
    AlreadyAlerted, NanoDetectionAlert,
};
use nanosiem_rules::detection::nano_signals::EVENT_ID_COLUMN;

/// Per-rule evaluation error isolated so one broken rule never halts other rules in a tick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleEvalError {
    pub rule_id: String,
    pub rule_name: String,
    pub error: String,
}

/// Unrecoverable catch-up gap surfaced when a rule's `last_run_at` exceeded `max_catchup_secs` (`A4.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCoverageGap {
    pub rule_id: String,
    pub rule_name: String,
    pub window_start_ms: i64,
    pub window_end_ms: i64,
    pub reason: String,
}

/// Telemetry & alert summary returned by one [`NanoOcsfDetectionRunner::tick`] cycle.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DetectionTickReport {
    pub manifest_generation: u64,
    pub total_segments: usize,
    pub new_segments_seen: usize,
    pub normal_evaluations: usize,
    pub backcheck_evaluations: usize,
    pub backcheck_windows_planned: usize,
    pub backcheck_windows_capped: usize,
    pub late_segments_expired_skipped: usize,
    pub deduplicated_alerts: usize,
    pub alerts: Vec<NanoDetectionAlert>,
    pub errors: Vec<RuleEvalError>,
    pub elapsed_ms: u64,
    /// Rules skipped this tick because their per-rule circuit breaker is `SoftPaused`.
    #[serde(default)]
    pub breaker_skipped_rules: usize,
    /// Rule IDs that tripped (or re-tripped) into `SoftPaused` during this tick.
    #[serde(default)]
    pub breaker_tripped_rules: Vec<String>,
    /// Rule IDs that auto-recovered from `HalfOpenProbe` during this tick.
    #[serde(default)]
    pub breaker_recovered_rules: Vec<String>,
    /// Number of stale/overflow entries evicted from `RunnerState::seen_segment_ids` this tick.
    #[serde(default)]
    pub seen_segments_evicted: usize,
    /// Total candidate alerts dropped because a rule exceeded `max_alerts_per_rule_per_tick` (`A4.3`).
    #[serde(default)]
    pub truncated_alerts: usize,
    /// Rule IDs whose alerts were truncated by `max_alerts_per_rule_per_tick` (`A4.3`).
    #[serde(default)]
    pub truncated_rules: Vec<String>,
    /// Rule IDs whose pre-pipeline / DuckDB scan hit `post_pipeline_scan_cap` (`50_000`, `A4.5`).
    #[serde(default)]
    pub scan_cap_truncated_rules: Vec<String>,
    /// For rules truncated by the alert cap: the bucket start of the first dropped alert
    /// (alerts are emitted oldest first), so the scheduler resumes from there instead of
    /// advancing the watermark past alerts it never emitted (R2 G2 / A4.1, A4.3).
    #[serde(default)]
    pub alert_cap_resume_ms: std::collections::BTreeMap<String, i64>,
    /// Rules over the alert limit that go on with the next new matches when they run again. A
    /// rule that stores no alerts is not listed: it would return the same matches each time.
    #[serde(default)]
    pub rules_with_more_alerts: Vec<String>,
    /// Matches left out of the alert limit because they already have an alert (NAN-6342).
    #[serde(default)]
    pub already_alerted: usize,
    /// Per-event rules with a match that carries no event id. Such a match is keyed by its text,
    /// so it can alert twice or be taken for another event (NAN-6345).
    #[serde(default)]
    pub rules_without_event_id: Vec<String>,
    /// `true` whenever alerts were capped OR any rule hit `post_pipeline_scan_cap` (`A4.3` / `A4.5`).
    #[serde(default)]
    pub truncated: bool,
    /// Unrecoverable catch-up gaps detected when `last_run_at` exceeded `max_catchup_secs` (`A4.1`).
    #[serde(default)]
    pub coverage_gaps: Vec<RuleCoverageGap>,
    /// Segments opened for the rule windows of this tick, and the rows they hold (NAN-6320).
    #[serde(default)]
    pub segments_opened: usize,
    #[serde(default)]
    pub rows_opened: u64,
}

/// Bounded O(1) FIFO dedup cache preventing unbounded memory growth across long-lived runners.
struct BoundedDedupCache {
    capacity: usize,
    set: HashSet<String>,
    order: VecDeque<String>,
}

impl BoundedDedupCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            set: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    /// Returns `true` if `key` was newly inserted (not a duplicate), `false` if already present.
    fn insert(&mut self, key: String) -> bool {
        if self.capacity == 0 {
            return true;
        }
        if self.set.contains(&key) {
            return false;
        }
        while self.set.len() >= self.capacity {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            } else {
                break;
            }
        }
        self.set.insert(key.clone());
        self.order.push_back(key);
        true
    }

    fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }

    /// Remove `key` (its slot in `order` is skipped lazily on eviction).
    fn remove(&mut self, key: &str) -> bool {
        self.set.remove(key)
    }

    fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }

    fn len(&self) -> usize {
        self.set.len()
    }
}

struct RunnerState {
    last_manifest_gen: u64,
    /// Bounded watermark map (`segment_id -> max_event_time_ms`) retaining ONLY segments
    /// inside the `max_late_arrival_hours` horizon (capped at `max_seen_segments`) so memory
    /// stays strictly O(horizon) even across 90-day cold retention (NAN-6091).
    seen_segment_ids: HashMap<String, i64>,
    /// Highest `max_event_time_ms` evicted from `seen_segment_ids` (or skipped at startup
    /// seeding) because it aged past `max_late_arrival_hours`. Lets already-aged cold
    /// segments be recognized in O(1) with zero per-segment memory.
    evicted_max_event_time_ms: Option<i64>,
    /// Highest `max_event_time_ms` evicted from `seen_segment_ids` solely because the
    /// in-horizon map hit `max_seen_segments` (NAN-6099). Consulted by `is_segment_known`
    /// so cap-evicted segments are never re-discovered and re-evicted in an infinite thrash loop.
    cap_evicted_max_ts: Option<i64>,
    /// Small bounded FIFO cache for segments that arrived already older than
    /// `max_late_arrival_hours`, preventing repeat skip-counting without bloating
    /// `seen_segment_ids`.
    expired_skipped_recently: BoundedDedupCache,
    /// Per-pending-segment evaluated backcheck windows (`segment_id -> rule_id -> bucket_start_ms`).
    /// Segments are ONLY promoted into `seen_segment_ids` once ALL eligible windows have been
    /// evaluated (or the segment expires beyond `max_late_arrival_hours`), preventing permanent
    /// silent drops when a wide late segment exceeds `max_backcheck_windows_per_tick`.
    pending_segment_evaluated: HashMap<String, HashMap<String, HashSet<i64>>>,
    dedup_cache: BoundedDedupCache,
}

impl RunnerState {
    fn is_segment_known(&self, seg: &TrackedSegmentMeta, late_cutoff_ms: i64) -> bool {
        if self.seen_segment_ids.contains_key(&seg.segment_id) {
            return true;
        }
        if self.expired_skipped_recently.contains(&seg.segment_id) {
            return true;
        }
        // Segments currently draining backcheck windows (or waiting for a SoftPaused rule to
        // auto-recover) remain explicitly unknown until every applicable window finishes.
        if self.pending_segment_evaluated.contains_key(&seg.segment_id) {
            return false;
        }
        if self
            .cap_evicted_max_ts
            .is_some_and(|wm| seg.max_event_time_ms <= wm)
        {
            return true;
        }
        seg.max_event_time_ms < late_cutoff_ms
            && self
                .evicted_max_event_time_ms
                .is_some_and(|wm| seg.max_event_time_ms <= wm)
    }

    /// Evict segments older than `late_cutoff_ms` (updating `evicted_max_event_time_ms`) and
    /// enforce the hard `max_seen_segments` ceiling by evicting the oldest watermarks first
    /// (recording `cap_evicted_max_ts` to prevent cap-eviction thrash loops).
    fn evict_seen_segments(&mut self, late_cutoff_ms: i64, max_seen_segments: usize) -> usize {
        let mut evicted = 0usize;
        let mut max_aged_ts = self.evicted_max_event_time_ms;
        self.seen_segment_ids.retain(|_, &mut seg_max_ts| {
            if seg_max_ts < late_cutoff_ms {
                evicted += 1;
                max_aged_ts = Some(match max_aged_ts {
                    Some(prev) => prev.max(seg_max_ts),
                    None => seg_max_ts,
                });
                false
            } else {
                true
            }
        });
        self.evicted_max_event_time_ms = max_aged_ts;

        if max_seen_segments > 0 && self.seen_segment_ids.len() > max_seen_segments {
            let excess = self.seen_segment_ids.len() - max_seen_segments;
            let mut by_ts: Vec<(i64, String)> = self
                .seen_segment_ids
                .iter()
                .map(|(id, &ts)| (ts, id.clone()))
                .collect();
            by_ts.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            for (ts, id) in by_ts.into_iter().take(excess) {
                if self.seen_segment_ids.remove(&id).is_some() {
                    evicted += 1;
                    self.cap_evicted_max_ts = Some(match self.cap_evicted_max_ts {
                        Some(prev) => prev.max(ts),
                        None => ts,
                    });
                }
            }
        }
        evicted
    }
}

/// Stateful Tier-1 scheduled detection runner backed by [`NanoOcsfBackend`] with segment-driven
/// 72-hour late-arrival back-checks, bounded segment watermark state, per-rule auto-throttle
/// circuit breaker (`NAN-6091`), and deterministic alert deduplication.
pub struct NanoOcsfDetectionRunner {
    backend: Arc<NanoOcsfBackend>,
    config: LateArrivalBackcheckConfig,
    breaker: StringRuleCircuitBreaker,
    /// Execution lane for this runner (defaults to `SearchLane::Priority0` so scheduled
    /// Tier-1 detections never starve behind saturated interactive console searches).
    lane: SearchLane,
    state: Mutex<RunnerState>,
}

impl std::fmt::Debug for NanoOcsfDetectionRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("NanoOcsfDetectionRunner")
            .field("config", &self.config)
            .field("lane", &self.lane)
            .field("breaker_tracked_rules", &self.breaker.tracked_len())
            .field("last_manifest_gen", &state.last_manifest_gen)
            .field("seen_segments", &state.seen_segment_ids.len())
            .field("dedup_cache_len", &state.dedup_cache.len())
            .finish()
    }
}

impl NanoOcsfDetectionRunner {
    /// Construct a runner with default configuration (`72h` late-arrival window, `64` back-check
    /// windows/tick) pinned to the reserved [`SearchLane::Priority0`] lane.
    pub fn new(backend: Arc<NanoOcsfBackend>) -> Self {
        Self::with_config(backend, LateArrivalBackcheckConfig::default())
    }

    /// Construct a runner with an explicit [`LateArrivalBackcheckConfig`] pinned to
    /// [`SearchLane::Priority0`].
    pub fn with_config(backend: Arc<NanoOcsfBackend>, config: LateArrivalBackcheckConfig) -> Self {
        let cap = config.dedup_cache_capacity;
        Self {
            backend,
            config,
            breaker: StringRuleCircuitBreaker::from_env(),
            lane: SearchLane::Priority0,
            state: Mutex::new(RunnerState {
                last_manifest_gen: 0,
                seen_segment_ids: HashMap::new(),
                evicted_max_event_time_ms: None,
                cap_evicted_max_ts: None,
                expired_skipped_recently: BoundedDedupCache::new(EXPIRED_SKIPPED_CACHE_CAPACITY),
                pending_segment_evaluated: HashMap::new(),
                dedup_cache: BoundedDedupCache::new(cap),
            }),
        }
    }

    /// Override the execution [`SearchLane`] (default [`SearchLane::Priority0`]; manual
    /// interactive rule triggers can downgrade to [`SearchLane::Interactive`]).
    pub fn with_lane(mut self, lane: SearchLane) -> Self {
        self.lane = lane;
        self
    }

    /// Apply the alert limit to one late window: matches that already have an alert do not count
    /// (NAN-6342). The flag says that new matches are left, so the window must be read again.
    /// A rule that stores no alerts is returned as it is.
    pub fn limit_new_alerts(
        &self,
        rule: &NanoOcsfRuleSpec,
        mut alerts: Vec<NanoDetectionAlert>,
    ) -> Result<(Vec<NanoDetectionAlert>, bool)> {
        let limit = self.config.max_alerts_per_rule_per_tick.max(1);
        let Some(lookup) = self.backend.already_alerted().filter(|_| alerts.len() > limit) else {
            return Ok((alerts, false));
        };
        if drop_already_alerted(lookup.as_ref(), rule, &mut alerts)?.is_none() {
            return Ok((alerts, false));
        }
        alerts.sort_by_key(|a| (a.window_bucket_start_ms, a.window_start_ms));
        let more = alerts.len() > limit;
        alerts.truncate(limit);
        Ok((alerts, more))
    }

    /// Return the configured execution [`SearchLane`] for this runner.
    pub fn lane(&self) -> SearchLane {
        self.lane
    }

    fn acquire_lane_permit(
        &self,
    ) -> std::result::Result<super::lanes::QueryLanePermit, crate::error::SearchError> {
        let query_lane = QueryLane::from_search_lane(self.lane);
        if self.lane == SearchLane::Priority0 {
            // Scheduled Tier-1 detections share a fair FIFO queue with async Priority 0 callers
            // and wait without a 30s timeout so parallel detection workers never self-contend
            // into false rule failures or circuit-breaker trips.
            self.backend
                .lane_controller()
                .acquire_blocking_with_timeout(query_lane, None, None)
        } else {
            self.backend
                .lane_controller()
                .acquire_blocking(query_lane, None)
        }
    }

    /// Acquire a lane permit for a detection job, allowing `Priority0` workers to burst past the
    /// reserved P0 slot count when the system is healthy (`PressureState::Normal`) and zero
    /// interactive user queries are active (`is_interactive_idle()`). The moment a human runs a
    /// query or memory pressure rises to `Warm`/`Hot`, workers stop bursting and wait fairly on
    /// the reserved `Priority0` FIFO lane.
    fn acquire_lane_permit_for(
        &self,
        allow_idle_burst: bool,
    ) -> std::result::Result<Option<super::lanes::QueryLanePermit>, crate::error::SearchError> {
        if self.lane == SearchLane::Priority0 && allow_idle_burst {
            let lanes = self.backend.lane_controller();
            if let Some(permit) = lanes.try_acquire(QueryLane::Priority0) {
                return Ok(Some(permit));
            }
            let pressure = self.backend.workload_monitor().pressure_state();
            if pressure == super::workload_monitor::PressureState::Normal
                && lanes.is_interactive_idle()
            {
                metrics::counter!("nano_search_priority0_idle_burst_total").increment(1);
                return Ok(None);
            }
        }
        self.acquire_lane_permit().map(Some)
    }

    /// Override the per-rule failure/storm circuit breaker instance (NAN-6091).
    pub fn with_circuit_breaker(mut self, breaker: StringRuleCircuitBreaker) -> Self {
        self.breaker = breaker;
        self
    }

    /// Override the per-rule failure/storm circuit breaker configuration (NAN-6091).
    pub fn with_circuit_breaker_config(mut self, config: RuleCircuitBreakerConfig) -> Self {
        self.breaker = StringRuleCircuitBreaker::new(config);
        self
    }

    pub fn circuit_breaker(&self) -> &StringRuleCircuitBreaker {
        &self.breaker
    }

    /// Manually resume a soft-paused rule on this runner. Returns `true` if the rule was tracked.
    pub fn resume_rule(&self, rule_id: &str) -> bool {
        let prev = self.breaker.resume_rule(&rule_id.to_string());
        if let Some(ref prev_state) = prev {
            tracing::info!(
                audit_event = AUDIT_RULE_BREAKER_RESUMED,
                actor = "admin",
                engine = "nanostore",
                rule_id = %rule_id,
                previous_state = ?prev_state,
                "NanoOcsfDetectionRunner rule circuit breaker manually resumed"
            );
            metrics::counter!(
                "nanosiem_detection_circuit_breaker_recoveries_total",
                "mode" => "manual"
            )
            .increment(1);
        }
        prev.is_some()
    }

    /// Snapshot tracked/soft-paused rules for admin and health visibility at `now_ms`.
    pub fn circuit_breaker_snapshot(&self, now_ms: i64) -> Vec<KeyedBreakerSnapshotEntry<String>> {
        let now = DateTime::<Utc>::from_timestamp_millis(now_ms).unwrap_or_else(Utc::now);
        self.breaker.snapshot_at(now)
    }

    pub fn config(&self) -> &LateArrivalBackcheckConfig {
        &self.config
    }

    pub fn backend(&self) -> &Arc<NanoOcsfBackend> {
        &self.backend
    }

    pub fn last_manifest_gen(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_manifest_gen
    }

    pub fn seen_segment_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seen_segment_ids
            .len()
    }

    /// Number of late-arriving segments still draining remaining back-check windows across ticks.
    pub fn pending_backcheck_segment_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_segment_evaluated
            .len()
    }

    /// Forget dedup keys of alerts that were emitted but not persisted, so the next tick emits
    /// them again (R2 A4.3: the RealTime fallback inserted the key before persistence, and a
    /// failed insert was then suppressed for good). Returns how many keys were removed.
    pub fn forget_dedup_hashes<'a>(&self, hashes: impl IntoIterator<Item = &'a str>) -> usize {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        hashes.into_iter().filter(|h| st.dedup_cache.remove(h)).count()
    }

    pub fn dedup_cache_len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .dedup_cache
            .len()
    }

    /// Optional startup helper: mark currently present hot and cold segments within the
    /// `max_late_arrival_hours` horizon as already seen without opening remote `.seg` footers
    /// (`W10-P1-7`) or triggering back-checks on pre-existing historical data. Segments older
    /// than the horizon are collapsed into `evicted_max_event_time_ms` (zero per-segment RAM).
    pub fn seed_seen_segments(&self) -> Result<usize> {
        let meta = self.backend.metadata_snapshot()?;
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.last_manifest_gen = meta.generation;
        state.seen_segment_ids.clear();
        state.evicted_max_event_time_ms = None;
        state.cap_evicted_max_ts = None;
        state.expired_skipped_recently.clear();
        state.pending_segment_evaluated.clear();

        let anchor_ts = meta
            .hot_segments
            .iter()
            .map(|s| s.max_event_time_ms)
            .chain(meta.cold_segments.iter().map(|c| c.max_event_time_ms))
            .max();
        let max_late_ms = (self.config.max_late_arrival_hours as i64).saturating_mul(MS_PER_HOUR);
        let seed_cutoff_ms = anchor_ts.map(|a| a.saturating_sub(max_late_ms));

        for seg in &meta.hot_segments {
            if seed_cutoff_ms.is_some_and(|cut| seg.max_event_time_ms < cut) {
                state.evicted_max_event_time_ms = Some(
                    state
                        .evicted_max_event_time_ms
                        .map_or(seg.max_event_time_ms, |p| p.max(seg.max_event_time_ms)),
                );
            } else {
                state
                    .seen_segment_ids
                    .insert(seg.segment_id.clone(), seg.max_event_time_ms);
            }
        }
        for cref in &meta.cold_segments {
            if seed_cutoff_ms.is_some_and(|cut| cref.max_event_time_ms < cut) {
                state.evicted_max_event_time_ms = Some(
                    state
                        .evicted_max_event_time_ms
                        .map_or(cref.max_event_time_ms, |p| p.max(cref.max_event_time_ms)),
                );
            } else {
                state
                    .seen_segment_ids
                    .insert(cref.segment_id.clone(), cref.max_event_time_ms);
            }
        }
        if let Some(cut) = seed_cutoff_ms {
            state.evict_seen_segments(cut, self.config.max_seen_segments);
        }
        Ok(state.seen_segment_ids.len())
    }

    /// Run one detection evaluation tick at `now_ms`:
    /// 1. Refreshes lightweight catalog metadata (0 unpruned remote `.seg` footer fetches — `W10-P1-7`).
    /// 2. Identifies newly arrived hot & cold segments (`!seen_segment_ids.contains(&seg_id)`).
    /// 3. Evaluates enabled rules on `[now_ms - lookback_ms .. now_ms]` across pruned hot `.seg`s
    ///    AND overlapping cold Parquet segments (`W10-P0-1`), skipping `unmapped._nano_replay == true`
    ///    records (`W10-P1-6`).
    /// 4. Plans & executes Chronicle-style 72-hour late-arrival back-checks for newly arrived late
    ///    hot or cold segments across BOTH hot and cold storage (`W10-P0-1`), skipping replayed rows.
    /// 5. Deduplicates deterministically via `sha256(rule_id || tenant_id || entity_key || window_bucket_start_ms)`.
    pub fn tick(
        &self,
        rules: &[NanoOcsfRuleSpec],
        now_ms: i64,
    ) -> Result<DetectionTickReport> {
        self.tick_inner(rules, now_ms, None, None, DEFAULT_MAX_CATCHUP_SECS, None)
    }

    /// Run one detection evaluation tick at `now_ms`, honoring per-rule `last_run_at` watermarks
    /// (`last_run_ms_by_rule`, clamped to `max_catchup_secs`) and recording any unrecoverable
    /// [`RuleCoverageGap`] on [`DetectionTickReport::coverage_gaps`] (`A4.1`).
    pub fn tick_with_watermarks(
        &self,
        rules: &[NanoOcsfRuleSpec],
        now_ms: i64,
        last_run_ms_by_rule: &HashMap<String, i64>,
        max_catchup_secs: u64,
    ) -> Result<DetectionTickReport> {
        self.tick_inner(
            rules,
            now_ms,
            None,
            Some(last_run_ms_by_rule),
            max_catchup_secs.max(1),
            None,
        )
    }

    /// Run one detection evaluation tick honoring explicit per-rule sliced catch-up windows
    /// (`planned_windows_by_rule`: `rule_id -> (window_start_ms, window_end_ms)`). Rules absent
    /// from `planned_windows_by_rule` fall back to `last_run_ms_by_rule` / `[now_ms - lookback .. now_ms]`.
    pub fn tick_with_planned_windows(
        &self,
        rules: &[NanoOcsfRuleSpec],
        now_ms: i64,
        planned_windows_by_rule: &HashMap<String, (i64, i64)>,
        last_run_ms_by_rule: Option<&HashMap<String, i64>>,
        max_catchup_secs: u64,
    ) -> Result<DetectionTickReport> {
        self.tick_inner(
            rules,
            now_ms,
            Some(planned_windows_by_rule),
            last_run_ms_by_rule,
            max_catchup_secs.max(1),
            None,
        )
    }

    /// [`Self::tick_with_planned_windows`] over the named segments only: nothing else is opened,
    /// also when it overlaps a window (NAN-6320 f126).
    pub fn tick_over_segments(
        &self,
        rules: &[NanoOcsfRuleSpec],
        now_ms: i64,
        planned_windows_by_rule: &HashMap<String, (i64, i64)>,
        segment_ids: &HashSet<String>,
    ) -> Result<DetectionTickReport> {
        self.tick_inner(
            rules,
            now_ms,
            Some(planned_windows_by_rule),
            None,
            DEFAULT_MAX_CATCHUP_SECS,
            Some(segment_ids),
        )
    }

    fn tick_inner(
        &self,
        rules: &[NanoOcsfRuleSpec],
        now_ms: i64,
        planned_windows_by_rule: Option<&HashMap<String, (i64, i64)>>,
        last_run_ms_by_rule: Option<&HashMap<String, i64>>,
        max_catchup_secs: u64,
        only_segments: Option<&HashSet<String>>,
    ) -> Result<DetectionTickReport> {
        let started = Instant::now();

        // 1. Refresh ONLY lightweight catalog metadata using the checked, atomically pinned path
        //    (`W10-P1-7`, `P1-06`): fails closed on cold/empty catalog outages and surfaces
        //    stale-mirror warnings into `coverage_gaps` so degraded sweeps never clear gaps.
        let (mut meta, mut pinned_hot, snapshot_warning) =
            self.backend.metadata_snapshot_checked_pinned()?;
        if let Some(ids) = only_segments {
            super::backend::restrict_to_segments(&mut meta, &mut pinned_hot, ids);
        }
        let meta_snap = &meta.live_metadata_snapshot;

        let max_late_ms = (self.config.max_late_arrival_hours as i64).saturating_mul(MS_PER_HOUR);
        let late_cutoff_ms = now_ms.saturating_sub(max_late_ms);
        let tick_now = DateTime::<Utc>::from_timestamp_millis(now_ms).unwrap_or_else(Utc::now);

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());

        // Evict stale segment IDs older than `max_late_arrival_hours` BEFORE diffing so
        // `seen_segment_ids` remains strictly bounded over 90-day cold retention (NAN-6091).
        let evicted_before = state.evict_seen_segments(late_cutoff_ms, self.config.max_seen_segments);

        // 2. Identify newly arrived hot & cold segments not yet seen by this runner.
        let mut all_tracked: Vec<TrackedSegmentMeta> =
            Vec::with_capacity(meta.hot_segments.len() + meta.cold_segments.len());
        for seg in &meta.hot_segments {
            let tenant_ids = if seg.tenant_ids.is_empty() {
                vec![seg.tenant_id.clone()]
            } else {
                seg.tenant_ids.clone()
            };
            all_tracked.push(TrackedSegmentMeta {
                segment_id: seg.segment_id.clone(),
                tenant_ids,
                class_uid: seg.class_uid,
                min_event_time_ms: seg.min_event_time_ms,
                max_event_time_ms: seg.max_event_time_ms,
            });
        }
        for cref in &meta.cold_segments {
            all_tracked.push(TrackedSegmentMeta {
                segment_id: cref.segment_id.clone(),
                tenant_ids: cref.tenant_ids.clone(),
                class_uid: cref.class_uid,
                min_event_time_ms: cref.min_event_time_ms,
                max_event_time_ms: cref.max_event_time_ms,
            });
        }

        let new_segments: Vec<TrackedSegmentMeta> = all_tracked
            .iter()
            .filter(|seg| !state.is_segment_known(seg, late_cutoff_ms))
            .cloned()
            .collect();

        let mut report = DetectionTickReport {
            manifest_generation: meta.generation,
            total_segments: all_tracked.len(),
            new_segments_seen: new_segments.len(),
            seen_segments_evicted: evicted_before,
            ..Default::default()
        };

        // Pre-prepare enabled rules, admitting through the per-rule circuit breaker (NAN-6091)
        // so soft-paused runaway rules are skipped cleanly with zero impact on sibling rules.
        // Also retain `soft_paused_rules` so newly arrived segments matching a temporarily paused
        // rule stay pending until cooldown expires and auto-recovery evaluates them (NAN-6099).
        let max_catchup_ms = (max_catchup_secs.max(1) as i64).saturating_mul(1_000);
        let mut enabled_rules: Vec<PreparedRule<'_>> = Vec::with_capacity(rules.len());
        let mut soft_paused_rules: Vec<PreparedRule<'_>> = Vec::new();
        for r in rules.iter().filter(|r| r.enabled) {
            let lookback_ms = (r.lookback_secs.max(1) as i64).saturating_mul(1_000);
            let effective_class_uid = r
                .class_uid_hint
                .or_else(|| infer_class_uid_hint_from_npl(&r.npl_query));
            let last_run_ms = last_run_ms_by_rule.and_then(|m| m.get(&r.id).copied());
            let (window_start_ms, window_end_ms, coverage_gap) =
                if let Some(&(planned_start_ms, planned_end_ms)) =
                    planned_windows_by_rule.and_then(|m| m.get(&r.id))
                {
                    let eff_end = planned_end_ms.min(now_ms);
                    let eff_start = planned_start_ms.min(eff_end);
                    (eff_start, eff_end, None)
                } else {
                    let (start_ms, gap) = compute_rule_window_start_ms(
                        now_ms,
                        lookback_ms,
                        last_run_ms,
                        max_catchup_ms,
                    );
                    (start_ms, now_ms, gap)
                };
            let prepared = PreparedRule {
                spec: r,
                lookback_ms,
                current_window_start: window_start_ms,
                current_window_end: window_end_ms,
                effective_class_uid,
            };
            match self.breaker.check_admission_at(&r.id, tick_now) {
                BreakerAdmission::Admit => {}
                BreakerAdmission::HalfOpenProbe { previous_reason } => {
                    tracing::info!(
                        engine = "nanostore",
                        rule_id = %r.id,
                        rule_name = %r.name,
                        previous_reason = previous_reason.as_str(),
                        "NanoOcsfDetectionRunner circuit breaker cooldown elapsed; running half-open probe"
                    );
                }
                BreakerAdmission::Skipped {
                    until,
                    reason,
                    consecutive_failures,
                    consecutive_storms,
                } => {
                    report.breaker_skipped_rules += 1;
                    metrics::counter!(
                        "nanosiem_detection_circuit_breaker_skips_total",
                        "reason" => reason.as_str()
                    )
                    .increment(1);
                    tracing::warn!(
                        engine = "nanostore",
                        rule_id = %r.id,
                        rule_name = %r.name,
                        reason = reason.as_str(),
                        paused_until = %until,
                        consecutive_failures,
                        consecutive_storms,
                        "Skipping NanoOcsfDetectionRunner rule while circuit breaker is soft-paused"
                    );
                    if window_start_ms < now_ms {
                        report.coverage_gaps.push(RuleCoverageGap {
                            rule_id: r.id.clone(),
                            rule_name: r.name.clone(),
                            window_start_ms,
                            window_end_ms: now_ms,
                            reason: format!(
                                "circuit_breaker:{}: soft-paused until {}",
                                reason.as_str(),
                                until.to_rfc3339()
                            ),
                        });
                    }
                    soft_paused_rules.push(prepared);
                    continue;
                }
            }
            if let Some((gap_start_ms, gap_end_ms)) = coverage_gap {
                tracing::warn!(
                    engine = "nanostore",
                    rule_id = %r.id,
                    rule_name = %r.name,
                    gap_start_ms,
                    gap_end_ms,
                    max_catchup_secs,
                    "NanoOcsfDetectionRunner rule catch-up exceeded max_catchup_secs; recording coverage gap"
                );
                report.coverage_gaps.push(RuleCoverageGap {
                    rule_id: r.id.clone(),
                    rule_name: r.name.clone(),
                    window_start_ms: gap_start_ms,
                    window_end_ms: gap_end_ms,
                    reason: format!("catchup_horizon_exceeded:{max_catchup_secs}s"),
                });
            }
            enabled_rules.push(prepared);
        }
        if let Some(ref warn) = snapshot_warning {
            for prepared in &enabled_rules {
                report.coverage_gaps.push(RuleCoverageGap {
                    rule_id: prepared.spec.id.clone(),
                    rule_name: prepared.spec.name.clone(),
                    window_start_ms: prepared.current_window_start,
                    window_end_ms: prepared.current_window_end,
                    reason: format!("degraded_catalog_snapshot:{warn}"),
                });
            }
        }
        let mut rule_had_error: Vec<bool> = vec![false; enabled_rules.len()];
        let mut rule_had_storm: Vec<bool> = vec![false; enabled_rules.len()];
        let alert_storm_cap = self.config.max_alerts_per_rule_per_tick.max(1);
        let already_alerted = self.backend.already_alerted();

        // 3. Shared-Scan Parallel Tier-1 evaluation over each rule's watermark-aware
        //    `[current_window_start .. now_ms]` window (`A4.1`, `FP-8`):
        //    - Resolve candidate hot/cold segments once per `(tenant_id, effective_class_uid)`.
        //    - Pre-classify each rule into EITHER:
        //      (a) Shared-scan eligible (hot-only, pure structured scalar filter, no `unmapped.*`):
        //          bucketed by bounded lookback span (`<= max(min_span * 4, 15m)`) so co-due
        //          short-window rules share ONE stripe scan while a long 7-day catch-up rule runs
        //          in its own parallel bucket without stalling 5-minute rules (`FP-8` + Opus H1).
        //      (b) Individual fallback (`SingleFallback` job): cold-overlapping, pipeline/DuckDB,
        //          subsearch, full-text, array-path, or `unmapped.*` rules each get their OWN
        //          independent `GroupEvalJob` so full `detection_max_concurrency()` parallelism is
        //          preserved!
        let mut class_groups: BTreeMap<(Option<String>, Option<u32>, bool), Vec<usize>> =
            BTreeMap::new();
        for (rule_idx, prepared) in enabled_rules.iter().enumerate() {
            let key = (
                prepared.spec.tenant_id.clone(),
                prepared.effective_class_uid,
                prepared.spec.findings_denied,
            );
            class_groups.entry(key).or_default().push(rule_idx);
        }

        enum GroupEvalJob {
            SharedBucket {
                tenant_id: Option<String>,
                effective_class_uid: Option<u32>,
                union_start_ms: i64,
                union_end_ms: i64,
                rules: Vec<CompiledSharedRule>,
                active_segs: Vec<Arc<SegmentReader>>,
                active_cold: Vec<ColdSegmentRef>,
            },
            SingleFallback {
                tenant_id: Option<String>,
                effective_class_uid: Option<u32>,
                rule_idx: usize,
                rule_start_ms: i64,
                rule_end_ms: i64,
                active_segs: Vec<Arc<SegmentReader>>,
                active_cold: Vec<ColdSegmentRef>,
            },
        }

        let mut pre_outcomes: Vec<(usize, Result<RuleWindowEvalOutput>)> = Vec::new();
        let mut group_jobs: Vec<GroupEvalJob> = Vec::new();
        for ((tenant_id, effective_class_uid, _), rule_indices) in class_groups {
            let class_union_start_ms = rule_indices
                .iter()
                .map(|&idx| enabled_rules[idx].current_window_start)
                .min()
                .unwrap_or(now_ms);
            let class_union_end_ms = rule_indices
                .iter()
                .map(|&idx| enabled_rules[idx].current_window_end)
                .max()
                .unwrap_or(now_ms);
            let group_rbac = RbacScope {
                tenant_id: tenant_id.clone(),
                allowed_source_type_ids: None,
                denied_source_type_ids: Vec::new(),
                segment_row_masks: None,
            };
            // WS6 Fix 2a: Pre-open interned schema pruning — if every rule in this group compiles
            // cleanly without unresolved subsearches/IOCs, open ONLY segments whose schema can
            // satisfy at least one rule's filter! Otherwise conservatively open all matching class/time segments.
            let mut group_filters: Vec<CiCompiledFilter> = Vec::with_capacity(rule_indices.len());
            let mut all_compilable = true;
            for &idx in &rule_indices {
                if let Some(f) = try_compile_rule_pre_open_filter(
                    &enabled_rules[idx].spec.npl_query,
                    dataset_hint_for_class_uid(enabled_rules[idx].effective_class_uid),
                    now_ms,
                ) {
                    group_filters.push(f);
                } else {
                    all_compilable = false;
                    break;
                }
            }
            let filter_slice: &[CiCompiledFilter] = if all_compilable {
                &group_filters
            } else {
                &[]
            };
            let class_set = effective_class_uid.map(nano_spool::query::npl::ClassUidSet::from_single);
            let resolved_hot = match self.backend.resolve_segments_for_query_from_pinned_view(
                pinned_hot.as_ref(),
                meta_snap,
                &group_rbac,
                class_set.as_ref(),
                None,
                Some(class_union_start_ms),
                Some(class_union_end_ms),
                filter_slice,
                None,
            ) {
                Ok(opened) => {
                    if opened.skipped_corrupt_segments > 0 {
                        let sample = opened.failed_segment_ids.join(",");
                        for &idx in &rule_indices {
                            let prepared = &enabled_rules[idx];
                            report.coverage_gaps.push(RuleCoverageGap {
                                rule_id: prepared.spec.id.clone(),
                                rule_name: prepared.spec.name.clone(),
                                window_start_ms: prepared.current_window_start,
                                window_end_ms: prepared.current_window_end,
                                reason: format!(
                                    "degraded_segment_open:{}_skipped:{sample}",
                                    opened.skipped_corrupt_segments
                                ),
                            });
                        }
                    }
                    opened.segments
                }
                Err(err) => {
                    for &idx in &rule_indices {
                        let prepared = &enabled_rules[idx];
                        report.coverage_gaps.push(RuleCoverageGap {
                            rule_id: prepared.spec.id.clone(),
                            rule_name: prepared.spec.name.clone(),
                            window_start_ms: prepared.current_window_start,
                            window_end_ms: prepared.current_window_end,
                            reason: format!("degraded_segment_open:{err}"),
                        });
                    }
                    Vec::new()
                }
            };
            let class_hot = filter_segments(
                &resolved_hot,
                tenant_id.as_deref(),
                effective_class_uid,
                class_union_start_ms,
                class_union_end_ms,
            );
            let class_cold = filter_cold_segments(
                &meta_snap.cold_segments,
                tenant_id.as_deref(),
                effective_class_uid,
                class_union_start_ms,
                class_union_end_ms,
            );
            if !class_cold.is_empty() && self.backend.effective_cold_store().is_none() {
                for &idx in &rule_indices {
                    let prepared = &enabled_rules[idx];
                    report.coverage_gaps.push(RuleCoverageGap {
                        rule_id: prepared.spec.id.clone(),
                        rule_name: prepared.spec.name.clone(),
                        window_start_ms: prepared.current_window_start,
                        window_end_ms: prepared.current_window_end,
                        reason: "cold_store_unavailable".to_string(),
                    });
                }
            }
            if class_hot.is_empty() && class_cold.is_empty() {
                continue;
            }
            report.segments_opened += class_hot.len() + class_cold.len();
            report.rows_opened += class_hot.iter().map(|s| s.meta().row_count).sum::<u64>()
                + class_cold.iter().map(|c| c.row_count).sum::<u64>();

            let mut shared_eligible: Vec<CompiledSharedRule> = Vec::new();
            for rule_idx in rule_indices {
                let prepared = &enabled_rules[rule_idx];
                let rule_start_ms = prepared.current_window_start;
                let rule_end_ms = prepared.current_window_end;
                let rule_hot: Vec<Arc<SegmentReader>> = class_hot
                    .iter()
                    .filter(|s| {
                        let m = s.meta();
                        m.max_event_time_ms >= rule_start_ms && m.min_event_time_ms <= rule_end_ms
                    })
                    .cloned()
                    .collect();
                let rule_cold: Vec<ColdSegmentRef> = class_cold
                    .iter()
                    .filter(|c| {
                        c.max_event_time_ms >= rule_start_ms && c.min_event_time_ms <= rule_end_ms
                    })
                    .cloned()
                    .collect();
                if rule_hot.is_empty() && rule_cold.is_empty() {
                    continue;
                }
                if !rule_cold.is_empty() {
                    group_jobs.push(GroupEvalJob::SingleFallback {
                        tenant_id: tenant_id.clone(),
                        effective_class_uid,
                        rule_idx,
                        rule_start_ms,
                        rule_end_ms,
                        active_segs: rule_hot,
                        active_cold: rule_cold,
                    });
                    continue;
                }
                match classify_rule_for_shared_scan(
                    rule_idx,
                    prepared,
                    effective_class_uid,
                    rule_start_ms,
                    rule_end_ms,
                    now_ms,
                    self.config.post_pipeline_scan_cap.max(1),
                ) {
                    SharedRuleClassification::Eligible(compiled_rule) => {
                        shared_eligible.push(compiled_rule);
                    }
                    SharedRuleClassification::Fallback => {
                        group_jobs.push(GroupEvalJob::SingleFallback {
                            tenant_id: tenant_id.clone(),
                            effective_class_uid,
                            rule_idx,
                            rule_start_ms,
                            rule_end_ms,
                            active_segs: rule_hot,
                            active_cold: Vec::new(),
                        });
                    }
                    SharedRuleClassification::CompileError(err) => {
                        pre_outcomes.push((rule_idx, Err(err)));
                    }
                }
            }

            // Partition shared-scan-eligible rules into bounded lookback-span buckets (`Opus H1`)
            // so a 7-day catch-up rule or an older catch-up slice never stretches or blocks a
            // live 5-minute sibling's scan!
            for bucket in partition_shared_scan_buckets(shared_eligible, now_ms) {
                let bucket_union_start_ms = bucket
                    .iter()
                    .map(|r| r.window_start_ms)
                    .min()
                    .unwrap_or(now_ms);
                let bucket_union_end_ms = bucket
                    .iter()
                    .map(|r| r.window_end_ms)
                    .max()
                    .unwrap_or(now_ms);
                let bucket_hot: Vec<Arc<SegmentReader>> = class_hot
                    .iter()
                    .filter(|s| {
                        let m = s.meta();
                        m.max_event_time_ms >= bucket_union_start_ms
                            && m.min_event_time_ms <= bucket_union_end_ms
                    })
                    .cloned()
                    .collect();
                if bucket_hot.is_empty() {
                    continue;
                }
                group_jobs.push(GroupEvalJob::SharedBucket {
                    tenant_id: tenant_id.clone(),
                    effective_class_uid,
                    union_start_ms: bucket_union_start_ms,
                    union_end_ms: bucket_union_end_ms,
                    rules: bucket,
                    active_segs: bucket_hot,
                    active_cold: Vec::new(),
                });
            }
        }

        let run_job = |job: &GroupEvalJob,
                       allow_idle_burst: bool|
         -> Vec<(usize, Result<RuleWindowEvalOutput>)> {
            let _lane_permit = match self.acquire_lane_permit_for(allow_idle_burst) {
                Ok(permit) => permit,
                Err(err) => {
                    let is_admission_denied =
                        matches!(err, crate::error::SearchError::AdmissionDenied(_));
                    let msg = err.to_string();
                    let make_err = || {
                        if is_admission_denied {
                            anyhow::Error::new(crate::error::SearchError::AdmissionDenied(
                                msg.clone(),
                            ))
                        } else {
                            anyhow!("{msg}")
                        }
                    };
                    return match job {
                        GroupEvalJob::SharedBucket { rules, .. } => rules
                            .iter()
                            .map(|r| (r.rule_idx, Err(make_err())))
                            .collect(),
                        GroupEvalJob::SingleFallback { rule_idx, .. } => {
                            vec![(*rule_idx, Err(make_err()))]
                        }
                    };
                }
            };
            with_active_search_lane(self.lane, || match job {
                GroupEvalJob::SharedBucket {
                    tenant_id,
                    effective_class_uid,
                    union_start_ms,
                    union_end_ms,
                    rules,
                    active_segs,
                    active_cold,
                } => self.evaluate_shared_bucket(
                    &enabled_rules,
                    rules,
                    active_segs,
                    active_cold,
                    tenant_id.as_deref(),
                    *effective_class_uid,
                    *union_start_ms,
                    *union_end_ms,
                    None,
                    false,
                ),
                GroupEvalJob::SingleFallback {
                    tenant_id,
                    effective_class_uid,
                    rule_idx,
                    rule_start_ms,
                    rule_end_ms,
                    active_segs,
                    active_cold,
                } => {
                    let mut rbac = RbacScope {
                        tenant_id: tenant_id.clone(),
                        allowed_source_type_ids: None,
                        denied_source_type_ids: Vec::new(),
                        segment_row_masks: None,
                    };
                    let spec = enabled_rules[*rule_idx].spec;
                    if spec.leaves_out_findings(*effective_class_uid) {
                        deny_detection_finding_in_rbac_with_cold(&mut rbac, active_segs, active_cold);
                    }
                    let system_scope =
                        ScopeSet::unrestricted().with_signals_denied(spec.findings_denied);
                    let res = self.evaluate_rule_window_with_rbac(
                        &enabled_rules[*rule_idx],
                        active_segs,
                        active_cold,
                        *rule_start_ms,
                        *rule_end_ms,
                        now_ms,
                        None,
                        false,
                        &rbac,
                        &system_scope,
                        Some((meta_snap.as_ref(), pinned_hot.as_ref())),
                    );
                    vec![(*rule_idx, res)]
                }
            })
        };

        let execute_job_slice = |jobs: &[GroupEvalJob],
                                 max_workers: usize,
                                 allow_idle_burst: bool|
         -> Vec<(usize, Result<RuleWindowEvalOutput>)> {
            if jobs.is_empty() {
                Vec::new()
            } else if jobs.len() == 1 || max_workers <= 1 {
                let mut out = Vec::new();
                for job in jobs {
                    out.extend(run_job(job, allow_idle_burst));
                }
                out
            } else {
                let next_job = AtomicUsize::new(0);
                let worker_count = max_workers.min(jobs.len());
                let collected: Mutex<Vec<(usize, Result<RuleWindowEvalOutput>)>> =
                    Mutex::new(Vec::new());
                std::thread::scope(|s| {
                    for _ in 0..worker_count {
                        let jobs_ref = jobs;
                        let run_ref = &run_job;
                        let next_ref = &next_job;
                        let out_ref = &collected;
                        s.spawn(move || {
                            let mut local = Vec::new();
                            loop {
                                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                                if idx >= jobs_ref.len() {
                                    break;
                                }
                                local.extend(run_ref(&jobs_ref[idx], allow_idle_burst));
                            }
                            if !local.is_empty() {
                                out_ref
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .extend(local);
                            }
                        });
                    }
                });
                collected.into_inner().unwrap_or_else(|e| e.into_inner())
            }
        };

        // Partition jobs into lightweight shared-scan buckets vs heavy fallback rules so
        // lightweight scans run first at high idle-aware concurrency while heavy DuckDB/cold
        // rules run under their own pressure-bounded concurrency budget.
        let (lightweight_jobs, heavy_jobs): (Vec<GroupEvalJob>, Vec<GroupEvalJob>) = group_jobs
            .into_iter()
            .partition(|job| matches!(job, GroupEvalJob::SharedBucket { .. }));
        let pressure = self.backend.workload_monitor().pressure_state();
        let interactive_idle = self.backend.lane_controller().is_interactive_idle();
        let allow_idle_burst = self.lane == SearchLane::Priority0
            && pressure == super::workload_monitor::PressureState::Normal
            && interactive_idle;
        let lightweight_workers = detection_dynamic_concurrency(
            pressure,
            interactive_idle,
            DetectionJobWeight::Lightweight,
        );
        let heavy_workers = detection_dynamic_concurrency(
            pressure,
            interactive_idle,
            DetectionJobWeight::Heavy,
        );

        let mut normal_outcomes =
            execute_job_slice(&lightweight_jobs, lightweight_workers, allow_idle_burst);
        normal_outcomes.extend(execute_job_slice(
            &heavy_jobs,
            heavy_workers,
            allow_idle_burst,
        ));
        normal_outcomes.extend(pre_outcomes);
        normal_outcomes.sort_by_key(|(rule_idx, _)| *rule_idx);

        for (rule_idx, outcome) in normal_outcomes {
            report.normal_evaluations += 1;
            let prepared = &enabled_rules[rule_idx];
            match outcome {
                Ok(eval_out) => {
                    if eval_out.scan_cap_truncated {
                        report.truncated = true;
                        if !report
                            .scan_cap_truncated_rules
                            .iter()
                            .any(|id| id == &prepared.spec.id)
                        {
                            report.scan_cap_truncated_rules.push(prepared.spec.id.clone());
                        }
                        metrics::counter!("nanosiem_detection_scan_cap_truncated_total")
                            .increment(1);
                        tracing::warn!(
                            engine = "nanostore",
                            rule_id = %prepared.spec.id,
                            rule_name = %prepared.spec.name,
                            scan_cap = self.config.post_pipeline_scan_cap.max(1),
                            "NanoOcsfDetectionRunner rule hit a scan/result cap (post-pipeline scan cap or engine result limit); results may be partial"
                        );
                    }
                    let mut candidates = eval_out.alerts;
                    let mut total_candidates = eval_out
                        .total_candidate_alerts
                        .unwrap_or(candidates.len())
                        .max(candidates.len());
                    let mut stores_alerts = false;
                    if let Some(lookup) = already_alerted
                        .as_deref()
                        .filter(|_| total_candidates > alert_storm_cap)
                    {
                        match drop_already_alerted(lookup, prepared.spec, &mut candidates) {
                            Ok(known) => {
                                stores_alerts = known.is_some();
                                let known = known.unwrap_or(0);
                                report.already_alerted += known;
                                total_candidates = (total_candidates - known).max(candidates.len());
                            }
                            Err(err) => {
                                report.errors.push(RuleEvalError {
                                    rule_id: prepared.spec.id.clone(),
                                    rule_name: prepared.spec.name.clone(),
                                    error: err.to_string(),
                                });
                                continue;
                            }
                        }
                    }
                    if prepared.spec.alert_mode == AlertMode::PerEvent
                        && candidates.iter().any(lacks_event_id)
                    {
                        note_missing_event_id(prepared.spec);
                        if !report.rules_without_event_id.contains(&prepared.spec.id) {
                            report.rules_without_event_id.push(prepared.spec.id.clone());
                        }
                    }
                    if eval_out.scan_cap_truncated {
                        for a in &mut candidates {
                            a.scan_truncated = true;
                        }
                    }
                    // Oldest first, so a cap keeps a contiguous prefix in time (R2 G2).
                    candidates.sort_by_key(|a| (a.window_bucket_start_ms, a.window_start_ms));
                    // A4.5: Key storm breaker strictly on emitted ALERT count (`total_candidates > alert_storm_cap`),
                    // NEVER on raw evidence row count inside 1 grouped/threshold alert!
                    let hit_alert_storm = total_candidates > alert_storm_cap;
                    if hit_alert_storm {
                        if stores_alerts && !report.rules_with_more_alerts.contains(&prepared.spec.id) {
                            report.rules_with_more_alerts.push(prepared.spec.id.clone());
                        }
                        rule_had_storm[rule_idx] = true;
                        let dropped = total_candidates.saturating_sub(alert_storm_cap);
                        report.truncated_alerts = report.truncated_alerts.saturating_add(dropped);
                        report.truncated = true;
                        if !report
                            .truncated_rules
                            .iter()
                            .any(|id| id == &prepared.spec.id)
                        {
                            report.truncated_rules.push(prepared.spec.id.clone());
                        }
                        metrics::counter!("nanosiem_detection_alerts_truncated_total")
                            .increment(dropped as u64);
                        if let Some(first_dropped) = candidates.get(alert_storm_cap) {
                            let e = report
                                .alert_cap_resume_ms
                                .entry(prepared.spec.id.clone())
                                .or_insert(first_dropped.window_bucket_start_ms);
                            *e = (*e).min(first_dropped.window_bucket_start_ms);
                        }
                        tracing::warn!(
                            engine = "nanostore",
                            rule_id = %prepared.spec.id,
                            rule_name = %prepared.spec.name,
                            candidate_alerts = total_candidates,
                            truncated_alerts = dropped,
                            cap = alert_storm_cap,
                            "NanoOcsfDetectionRunner rule exceeded per-tick alert cap; capping emitted alerts and recording storm cycle"
                        );
                    }
                    for alert in candidates.into_iter().take(alert_storm_cap) {
                        if state.dedup_cache.insert(alert.dedup_hash.clone()) {
                            report.alerts.push(alert);
                        } else {
                            report.deduplicated_alerts += 1;
                        }
                    }
                }
                Err(err) => {
                    // Propagate RHS multi-branch segment-open failures into coverage gaps so
                    // operators see the degraded coverage alongside the fail-closed error.
                    let err_str = err.to_string();
                    if err_str.contains("degraded_rhs_segment_open:") {
                        report.coverage_gaps.push(RuleCoverageGap {
                            rule_id: prepared.spec.id.clone(),
                            rule_name: prepared.spec.name.clone(),
                            window_start_ms: prepared.current_window_start,
                            window_end_ms: prepared.current_window_end,
                            reason: err_str.clone(),
                        });
                    }
                    // Lane admission, DuckDB concurrency slot, and scratch spill saturation are
                    // transient infrastructure backpressure, NOT a broken detection rule — report
                    // them in `report.errors` without tripping the per-rule circuit breaker.
                    if !is_transient_backpressure_error(&err) {
                        rule_had_error[rule_idx] = true;
                    }
                    report.errors.push(RuleEvalError {
                        rule_id: prepared.spec.id.clone(),
                        rule_name: prepared.spec.name.clone(),
                        error: err_str,
                    });
                }
            }
        }

        // 4. Chronicle-style 72-hour segment-driven late-arrival back-checks with NON-DROPPING
        //    per-segment watermarks! If a late segment generates more windows than
        //    `max_backcheck_windows_per_tick`, ONLY the evaluated `(rule_id, bucket_start_ms)`
        //    pairs are recorded and the segment stays pending until 100% of its windows drain
        //    across subsequent ticks (never permanently dropping remaining windows!).
        let cap = self.config.max_backcheck_windows_per_tick.max(1);
        let mut planned_backchecks: BTreeSet<(usize, i64, i64)> = BTreeSet::new();
        let mut window_segments: HashMap<(usize, i64, i64), Vec<String>> = HashMap::new();
        let mut segment_has_remaining: HashMap<String, bool> = HashMap::new();
        let mut expired_segments: HashSet<String> = HashSet::new();
        let mut total_windows_needed: usize = 0;

        for seg in &new_segments {
            let seg_id = &seg.segment_id;

            // Skip segments entirely older than the 72-hour late-arrival horizon (e.g. 80h late).
            if seg.max_event_time_ms < late_cutoff_ms {
                report.late_segments_expired_skipped += 1;
                expired_segments.insert(seg_id.clone());
                continue;
            }

            let seg_eval_map = state.pending_segment_evaluated.get(seg_id);

            for (rule_idx, prepared) in enabled_rules.iter().enumerate() {
                // Tenant isolation check.
                if prepared
                    .spec
                    .tenant_id
                    .as_deref()
                    .is_some_and(|expected| !seg.matches_tenant(expected))
                {
                    continue;
                }

                // Class UID routing check: unrelated class_uid late segments trigger ZERO re-evals!
                // P1-8: Exclude OCSF 2004 Detection Finding segments from log-scanning rules unless
                // the rule explicitly targets `class_uid == 2004` (prevents signal-on-signal loop!).
                if prepared
                    .effective_class_uid
                    .is_some_and(|cls| cls != seg.class_uid)
                {
                    continue;
                }
                if prepared.effective_class_uid.is_none()
                    && (seg.class_uid == OCSF_CLASS_DETECTION_FINDING
                        || seg.class_uid == OCSF_CLASS_DEVIATION)
                {
                    continue;
                }

                // If this rule already errored on its current-window evaluation this tick (e.g.
                // syntax error or failing half-open probe), do not amplify error storms across
                // queued late segments — just keep matching segments pending until it recovers.
                if rule_had_error[rule_idx] {
                    if seg.min_event_time_ms >= prepared.current_window_start {
                        segment_has_remaining.insert(seg_id.clone(), true);
                        continue;
                    }
                    let eff_min = seg.min_event_time_ms.max(late_cutoff_ms);
                    let eff_max = seg
                        .max_event_time_ms
                        .min(prepared.current_window_start.saturating_sub(1));
                    if eff_min <= eff_max {
                        let first_bucket = bucket_floor_ms(eff_min, prepared.lookback_ms);
                        let last_bucket = bucket_floor_ms(eff_max, prepared.lookback_ms);
                        let span_buckets = ((last_bucket.saturating_sub(first_bucket))
                            / prepared.lookback_ms.max(1))
                        .saturating_add(1) as usize;
                        let already_done = seg_eval_map
                            .and_then(|m| m.get(&prepared.spec.id))
                            .map(|done| {
                                done.iter()
                                    .filter(|&&b| b >= first_bucket && b <= last_bucket)
                                    .count()
                            })
                            .unwrap_or(0);
                        if span_buckets > already_done {
                            segment_has_remaining.insert(seg_id.clone(), true);
                        }
                    }
                    continue;
                }

                // Only back-check segments containing events BEFORE this rule's current window.
                if seg.min_event_time_ms >= prepared.current_window_start {
                    continue;
                }

                let eff_min = seg.min_event_time_ms.max(late_cutoff_ms);
                let eff_max = seg
                    .max_event_time_ms
                    .min(prepared.current_window_start.saturating_sub(1));
                if eff_min > eff_max {
                    continue;
                }

                let first_bucket = bucket_floor_ms(eff_min, prepared.lookback_ms);
                let last_bucket = bucket_floor_ms(eff_max, prepared.lookback_ms);
                let span_buckets = ((last_bucket.saturating_sub(first_bucket))
                    / prepared.lookback_ms.max(1))
                    .saturating_add(1) as usize;
                let rule_eval_set = seg_eval_map.and_then(|m| m.get(&prepared.spec.id));

                // Fast path when this tick's cap is already full: count unevaluated buckets in O(1)/O(|eval|)
                // and mark this segment as still having remaining windows so it is NEVER prematurely marked seen!
                if planned_backchecks.len() >= cap {
                    let already_done_in_span = rule_eval_set
                        .map(|done| {
                            done.iter()
                                .filter(|&&b| b >= first_bucket && b <= last_bucket)
                                .count()
                        })
                        .unwrap_or(0);
                    let remaining_uneval = span_buckets.saturating_sub(already_done_in_span);
                    if remaining_uneval > 0 {
                        segment_has_remaining.insert(seg_id.clone(), true);
                        total_windows_needed = total_windows_needed.saturating_add(remaining_uneval);
                    }
                    continue;
                }

                let mut b_start = first_bucket;
                let mut visited_buckets = 0usize;
                while b_start <= last_bucket {
                    visited_buckets += 1;
                    if rule_eval_set.is_some_and(|done| done.contains(&b_start)) {
                        match b_start.checked_add(prepared.lookback_ms) {
                            Some(next) if next > b_start => b_start = next,
                            _ => break,
                        }
                        continue;
                    }
                    let b_end = b_start
                        .saturating_add(prepared.lookback_ms)
                        .saturating_sub(1);
                    let win_key = (rule_idx, b_start, b_end);
                    if planned_backchecks.contains(&win_key) {
                        window_segments
                            .entry(win_key)
                            .or_default()
                            .push(seg_id.clone());
                    } else if planned_backchecks.len() < cap {
                        planned_backchecks.insert(win_key);
                        window_segments
                            .entry(win_key)
                            .or_default()
                            .push(seg_id.clone());
                        total_windows_needed = total_windows_needed.saturating_add(1);
                    } else {
                        // This bucket (and any remaining unevaluated buckets in `[b_start..=last_bucket]`)
                        // could not fit in this tick's budget: keep `seg_id` pending for future ticks!
                        segment_has_remaining.insert(seg_id.clone(), true);
                        let tail_total = span_buckets.saturating_sub(visited_buckets - 1);
                        let tail_done = rule_eval_set
                            .map(|done| {
                                done.iter()
                                    .filter(|&&b| b >= b_start && b <= last_bucket)
                                    .count()
                            })
                            .unwrap_or(0);
                        let tail_uneval = tail_total.saturating_sub(tail_done).max(1);
                        total_windows_needed = total_windows_needed.saturating_add(tail_uneval);
                        break;
                    }
                    match b_start.checked_add(prepared.lookback_ms) {
                        Some(next) if next > b_start => b_start = next,
                        _ => break,
                    }
                }
            }

            // NAN-6099: Also consult `SoftPaused` enabled rules when deciding whether `seg_id`
            // has remaining unevaluated work! Keeping matching segments pending while a rule is
            // in cooldown guarantees late/in-window segments are back-checked upon auto-recovery
            // instead of being silently promoted to `seen_segment_ids` and permanently missed.
            if !segment_has_remaining.get(seg_id).copied().unwrap_or(false) {
                for paused in &soft_paused_rules {
                    if paused
                        .spec
                        .tenant_id
                        .as_deref()
                        .is_some_and(|expected| !seg.matches_tenant(expected))
                    {
                        continue;
                    }
                    if paused
                        .effective_class_uid
                        .is_some_and(|cls| cls != seg.class_uid)
                    {
                        continue;
                    }
                    if paused.effective_class_uid.is_none()
                        && (seg.class_uid == OCSF_CLASS_DETECTION_FINDING
                            || seg.class_uid == OCSF_CLASS_DEVIATION)
                    {
                        continue;
                    }
                    if seg.min_event_time_ms >= paused.current_window_start {
                        // Arrived during the paused rule's current window (skipped normal eval).
                        segment_has_remaining.insert(seg_id.clone(), true);
                        break;
                    }
                    let eff_min = seg.min_event_time_ms.max(late_cutoff_ms);
                    let eff_max = seg
                        .max_event_time_ms
                        .min(paused.current_window_start.saturating_sub(1));
                    if eff_min > eff_max {
                        continue;
                    }
                    let first_bucket = bucket_floor_ms(eff_min, paused.lookback_ms);
                    let last_bucket = bucket_floor_ms(eff_max, paused.lookback_ms);
                    let span_buckets = ((last_bucket.saturating_sub(first_bucket))
                        / paused.lookback_ms.max(1))
                    .saturating_add(1) as usize;
                    let already_done = seg_eval_map
                        .and_then(|m| m.get(&paused.spec.id))
                        .map(|done| {
                            done.iter()
                                .filter(|&&b| b >= first_bucket && b <= last_bucket)
                                .count()
                        })
                        .unwrap_or(0);
                    if span_buckets > already_done {
                        segment_has_remaining.insert(seg_id.clone(), true);
                        break;
                    }
                }
            }
        }

        report.backcheck_windows_planned = planned_backchecks.len();
        report.backcheck_windows_capped =
            total_windows_needed.saturating_sub(planned_backchecks.len());

        let planned_vec: Vec<(usize, i64, i64)> = planned_backchecks.into_iter().collect();
        let backcheck_outcomes: Vec<(usize, i64, i64, Option<Result<RuleWindowEvalOutput>>)> =
            if planned_vec.is_empty() {
                Vec::new()
            } else if planned_vec.len() == 1 || heavy_workers <= 1 {
                planned_vec
                    .iter()
                    .map(|&(rule_idx, b_start, b_end)| {
                        let prepared = &enabled_rules[rule_idx];
                        let win_rbac = RbacScope {
                            tenant_id: prepared.spec.tenant_id.clone(),
                            allowed_source_type_ids: None,
                            denied_source_type_ids: Vec::new(),
                            segment_row_masks: None,
                        };
                        let rule_filter = try_compile_rule_pre_open_filter(
                            &prepared.spec.npl_query,
                            dataset_hint_for_class_uid(prepared.effective_class_uid),
                            now_ms,
                        );
                        let filter_slice: &[CiCompiledFilter] = rule_filter
                            .as_ref()
                            .map(std::slice::from_ref)
                            .unwrap_or(&[]);
                        let resolved_hot = self.backend.resolve_segments_for_query_with_filters(
                            meta_snap,
                            &win_rbac,
                            prepared.effective_class_uid,
                            Some(b_start),
                            Some(b_end),
                            filter_slice,
                        );
                        let active_segs = filter_segments(
                            &resolved_hot,
                            prepared.spec.tenant_id.as_deref(),
                            prepared.effective_class_uid,
                            b_start,
                            b_end,
                        );
                        let active_cold = filter_cold_segments(
                            &meta_snap.cold_segments,
                            prepared.spec.tenant_id.as_deref(),
                            prepared.effective_class_uid,
                            b_start,
                            b_end,
                        );
                        if active_segs.is_empty() && active_cold.is_empty() {
                            (rule_idx, b_start, b_end, None)
                        } else {
                            let res = self.evaluate_rule_window(
                                prepared,
                                &active_segs,
                                &active_cold,
                                b_start,
                                b_end,
                                now_ms,
                                Some(b_start),
                                true,
                                Some((meta_snap.as_ref(), pinned_hot.as_ref())),
                            );
                            (rule_idx, b_start, b_end, Some(res))
                        }
                    })
                    .collect()
            } else {
                let next_win = AtomicUsize::new(0);
                let worker_count = heavy_workers.min(planned_vec.len());
                let collected: Mutex<
                    Vec<(usize, i64, i64, Option<Result<RuleWindowEvalOutput>>)>,
                > = Mutex::new(Vec::with_capacity(planned_vec.len()));
                std::thread::scope(|s| {
                    for _ in 0..worker_count {
                        let wins_ref = &planned_vec;
                        let rules_ref = &enabled_rules;
                        let snap_ref = meta_snap.as_ref();
                        let pinned_hot_ref = pinned_hot.as_ref();
                        let next_ref = &next_win;
                        let out_ref = &collected;
                        s.spawn(move || {
                            let mut local = Vec::new();
                            loop {
                                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                                if idx >= wins_ref.len() {
                                    break;
                                }
                                let (rule_idx, b_start, b_end) = wins_ref[idx];
                                let prepared = &rules_ref[rule_idx];
                                let win_rbac = RbacScope {
                                    tenant_id: prepared.spec.tenant_id.clone(),
                                    allowed_source_type_ids: None,
                                    denied_source_type_ids: Vec::new(),
                                    segment_row_masks: None,
                                };
                                let rule_filter = try_compile_rule_pre_open_filter(
                                    &prepared.spec.npl_query,
                                    dataset_hint_for_class_uid(prepared.effective_class_uid),
                                    now_ms,
                                );
                                let filter_slice: &[CiCompiledFilter] = rule_filter
                                    .as_ref()
                                    .map(std::slice::from_ref)
                                    .unwrap_or(&[]);
                                let resolved_hot =
                                    self.backend.resolve_segments_for_query_with_filters(
                                        snap_ref,
                                        &win_rbac,
                                        prepared.effective_class_uid,
                                        Some(b_start),
                                        Some(b_end),
                                        filter_slice,
                                    );
                                let active_segs = filter_segments(
                                    &resolved_hot,
                                    prepared.spec.tenant_id.as_deref(),
                                    prepared.effective_class_uid,
                                    b_start,
                                    b_end,
                                );
                                let active_cold = filter_cold_segments(
                                    &snap_ref.cold_segments,
                                    prepared.spec.tenant_id.as_deref(),
                                    prepared.effective_class_uid,
                                    b_start,
                                    b_end,
                                );
                                if active_segs.is_empty() && active_cold.is_empty() {
                                    local.push((rule_idx, b_start, b_end, None));
                                } else {
                                    let res = self.evaluate_rule_window(
                                        prepared,
                                        &active_segs,
                                        &active_cold,
                                        b_start,
                                        b_end,
                                        now_ms,
                                        Some(b_start),
                                        true,
                                        Some((snap_ref, pinned_hot_ref)),
                                    );
                                    local.push((rule_idx, b_start, b_end, Some(res)));
                                }
                            }
                            if !local.is_empty() {
                                out_ref
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .extend(local);
                            }
                        });
                    }
                });
                let mut out = collected.into_inner().unwrap_or_else(|e| e.into_inner());
                out.sort_by_key(|(rule_idx, b_start, b_end, _)| (*rule_idx, *b_start, *b_end));
                out
            };

        for (rule_idx, b_start, b_end, outcome_opt) in backcheck_outcomes {
            let prepared = &enabled_rules[rule_idx];
            // Record this `(rule_id, b_start)` window as evaluated for all associated pending segments.
            if let Some(seg_ids) = window_segments.get(&(rule_idx, b_start, b_end)) {
                for seg_id in seg_ids {
                    state
                        .pending_segment_evaluated
                        .entry(seg_id.clone())
                        .or_default()
                        .entry(prepared.spec.id.clone())
                        .or_default()
                        .insert(b_start);
                }
            }
            let Some(outcome) = outcome_opt else {
                continue;
            };
            report.backcheck_evaluations += 1;
            match outcome {
                Ok(eval_out) => {
                    if eval_out.scan_cap_truncated {
                        report.truncated = true;
                        if !report
                            .scan_cap_truncated_rules
                            .iter()
                            .any(|id| id == &prepared.spec.id)
                        {
                            report.scan_cap_truncated_rules.push(prepared.spec.id.clone());
                        }
                        metrics::counter!("nanosiem_detection_scan_cap_truncated_total")
                            .increment(1);
                        tracing::warn!(
                            engine = "nanostore",
                            rule_id = %prepared.spec.id,
                            rule_name = %prepared.spec.name,
                            scan_cap = self.config.post_pipeline_scan_cap.max(1),
                            "NanoOcsfDetectionRunner back-check rule hit a scan/result cap (post-pipeline scan cap or engine result limit); results may be partial"
                        );
                    }
                    let mut candidates = eval_out.alerts;
                    let mut total_candidates = eval_out
                        .total_candidate_alerts
                        .unwrap_or(candidates.len())
                        .max(candidates.len());
                    let mut stores_alerts = false;
                    if let Some(lookup) = already_alerted
                        .as_deref()
                        .filter(|_| total_candidates > alert_storm_cap)
                    {
                        match drop_already_alerted(lookup, prepared.spec, &mut candidates) {
                            Ok(known) => {
                                stores_alerts = known.is_some();
                                let known = known.unwrap_or(0);
                                report.already_alerted += known;
                                total_candidates = (total_candidates - known).max(candidates.len());
                            }
                            Err(err) => {
                                report.errors.push(RuleEvalError {
                                    rule_id: prepared.spec.id.clone(),
                                    rule_name: prepared.spec.name.clone(),
                                    error: err.to_string(),
                                });
                                continue;
                            }
                        }
                    }
                    if prepared.spec.alert_mode == AlertMode::PerEvent
                        && candidates.iter().any(lacks_event_id)
                    {
                        note_missing_event_id(prepared.spec);
                        if !report.rules_without_event_id.contains(&prepared.spec.id) {
                            report.rules_without_event_id.push(prepared.spec.id.clone());
                        }
                    }
                    if eval_out.scan_cap_truncated {
                        for a in &mut candidates {
                            a.scan_truncated = true;
                        }
                    }
                    // Oldest first, so a cap keeps a contiguous prefix in time (R2 G2).
                    candidates.sort_by_key(|a| (a.window_bucket_start_ms, a.window_start_ms));
                    // A4.5: Key storm breaker strictly on emitted ALERT count (`total_candidates > alert_storm_cap`),
                    // NEVER on raw evidence row count inside 1 grouped/threshold alert!
                    let hit_alert_storm = total_candidates > alert_storm_cap;
                    if hit_alert_storm {
                        if stores_alerts && !report.rules_with_more_alerts.contains(&prepared.spec.id) {
                            report.rules_with_more_alerts.push(prepared.spec.id.clone());
                        }
                        rule_had_storm[rule_idx] = true;
                        let dropped = total_candidates.saturating_sub(alert_storm_cap);
                        report.truncated_alerts = report.truncated_alerts.saturating_add(dropped);
                        report.truncated = true;
                        if !report
                            .truncated_rules
                            .iter()
                            .any(|id| id == &prepared.spec.id)
                        {
                            report.truncated_rules.push(prepared.spec.id.clone());
                        }
                        metrics::counter!("nanosiem_detection_alerts_truncated_total")
                            .increment(dropped as u64);
                        if let Some(first_dropped) = candidates.get(alert_storm_cap) {
                            let e = report
                                .alert_cap_resume_ms
                                .entry(prepared.spec.id.clone())
                                .or_insert(first_dropped.window_bucket_start_ms);
                            *e = (*e).min(first_dropped.window_bucket_start_ms);
                        }
                        tracing::warn!(
                            engine = "nanostore",
                            rule_id = %prepared.spec.id,
                            rule_name = %prepared.spec.name,
                            candidate_alerts = total_candidates,
                            truncated_alerts = dropped,
                            cap = alert_storm_cap,
                            "NanoOcsfDetectionRunner back-check rule exceeded per-tick alert cap; capping emitted alerts and recording storm cycle"
                        );
                    }
                    for alert in candidates.into_iter().take(alert_storm_cap) {
                        if state.dedup_cache.insert(alert.dedup_hash.clone()) {
                            report.alerts.push(alert);
                        } else {
                            report.deduplicated_alerts += 1;
                        }
                    }
                }
                Err(err) => {
                    // Propagate RHS multi-branch segment-open failures into coverage gaps so
                    // operators see the degraded coverage alongside the fail-closed error.
                    let err_str = err.to_string();
                    if err_str.contains("degraded_rhs_segment_open:") {
                        report.coverage_gaps.push(RuleCoverageGap {
                            rule_id: prepared.spec.id.clone(),
                            rule_name: prepared.spec.name.clone(),
                            window_start_ms: b_start,
                            window_end_ms: b_end,
                            reason: err_str.clone(),
                        });
                    }
                    // Lane admission, DuckDB concurrency slot, and scratch spill saturation are
                    // transient infrastructure backpressure, NOT a broken detection rule — report
                    // them in `report.errors` without tripping the per-rule circuit breaker.
                    if !is_transient_backpressure_error(&err) {
                        rule_had_error[rule_idx] = true;
                    }
                    report.errors.push(RuleEvalError {
                        rule_id: prepared.spec.id.clone(),
                        rule_name: prepared.spec.name.clone(),
                        error: err_str,
                    });
                }
            }
        }

        // 4b. Settle per-rule circuit breaker transitions for all admitted rules (NAN-6091).
        for (rule_idx, prepared) in enabled_rules.iter().enumerate() {
            let rule_id = &prepared.spec.id;
            let rule_name = &prepared.spec.name;
            if rule_had_error[rule_idx] {
                if let BreakerTransition::Tripped {
                    until,
                    reason,
                    consecutive_failures,
                    consecutive_storms,
                    re_tripped,
                } = self.breaker.record_failure_at(rule_id.clone(), tick_now)
                {
                    report.breaker_tripped_rules.push(rule_id.clone());
                    metrics::counter!(
                        "nanosiem_detection_circuit_breaker_trips_total",
                        "reason" => reason.as_str()
                    )
                    .increment(1);
                    tracing::warn!(
                        audit_event = AUDIT_RULE_BREAKER_TRIPPED,
                        actor = "detection_circuit_breaker",
                        engine = "nanostore",
                        automatic = true,
                        rule_id = %rule_id,
                        rule_name = %rule_name,
                        reason = reason.as_str(),
                        paused_until = %until,
                        consecutive_failures,
                        consecutive_storms,
                        re_tripped,
                        "NanoOcsfDetectionRunner circuit breaker tripped rule into SoftPaused"
                    );
                }
            } else if rule_had_storm[rule_idx] {
                if let BreakerTransition::Tripped {
                    until,
                    reason,
                    consecutive_failures,
                    consecutive_storms,
                    re_tripped,
                } = self.breaker.record_storm_at(rule_id.clone(), tick_now)
                {
                    report.breaker_tripped_rules.push(rule_id.clone());
                    metrics::counter!(
                        "nanosiem_detection_circuit_breaker_trips_total",
                        "reason" => reason.as_str()
                    )
                    .increment(1);
                    tracing::warn!(
                        audit_event = AUDIT_RULE_BREAKER_TRIPPED,
                        actor = "detection_circuit_breaker",
                        engine = "nanostore",
                        automatic = true,
                        rule_id = %rule_id,
                        rule_name = %rule_name,
                        reason = reason.as_str(),
                        paused_until = %until,
                        consecutive_failures,
                        consecutive_storms,
                        re_tripped,
                        "NanoOcsfDetectionRunner circuit breaker tripped rule into SoftPaused on consecutive storms"
                    );
                }
            } else if let BreakerTransition::AutoRecovered { previous_reason } =
                self.breaker.record_success_at(rule_id, tick_now)
            {
                report.breaker_recovered_rules.push(rule_id.clone());
                metrics::counter!(
                    "nanosiem_detection_circuit_breaker_recoveries_total",
                    "mode" => "auto"
                )
                .increment(1);
                tracing::info!(
                    audit_event = AUDIT_RULE_BREAKER_RECOVERED,
                    actor = "detection_circuit_breaker",
                    engine = "nanostore",
                    automatic = true,
                    rule_id = %rule_id,
                    rule_name = %rule_name,
                    previous_reason = previous_reason.as_str(),
                    "NanoOcsfDetectionRunner rule circuit breaker auto-recovered"
                );
            }
        }

        // 5. Commit manifest generation and NON-DROPPING bounded segment watermarks:
        //    Prune vanished/evicted segments, promote completed in-horizon segments into
        //    `seen_segment_ids` (timestamped by `max_event_time_ms`), track already-expired
        //    arrivals in bounded `expired_skipped_recently`, and enforce horizon + cap eviction!
        state.last_manifest_gen = meta.generation;
        let active_segment_ids: HashSet<String> = all_tracked
            .iter()
            .map(|seg| seg.segment_id.clone())
            .collect();
        state
            .seen_segment_ids
            .retain(|id, _| active_segment_ids.contains(id));
        state
            .pending_segment_evaluated
            .retain(|id, _| active_segment_ids.contains(id));

        for seg in &new_segments {
            let seg_id = &seg.segment_id;
            let has_remaining = segment_has_remaining
                .get(seg_id)
                .copied()
                .unwrap_or(false);
            if expired_segments.contains(seg_id) {
                state.expired_skipped_recently.insert(seg_id.clone());
                state.pending_segment_evaluated.remove(seg_id);
            } else if !has_remaining {
                state
                    .seen_segment_ids
                    .insert(seg_id.clone(), seg.max_event_time_ms);
                state.pending_segment_evaluated.remove(seg_id);
            } else {
                // Keep an explicit pending marker so `cap_evicted_max_ts` never silences a
                // segment that is still waiting on capped windows or a `SoftPaused` rule.
                state
                    .pending_segment_evaluated
                    .entry(seg_id.clone())
                    .or_default();
            }
        }
        report.seen_segments_evicted +=
            state.evict_seen_segments(late_cutoff_ms, self.config.max_seen_segments);

        report.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(report)
    }

    /// Evaluate a lookback-bounded bucket of pre-classified shared-scan rules (`FP-8`, Opus H1/H2)
    /// in a SINGLE shared stripe scan over `[union_start_ms .. union_end_ms]`, enforcing exact
    /// per-rule `[rule_start_ms .. rule_end_ms]` bounds, lazily skipping Zone-3 `unmapped_tail`,
    /// propagating ANY stripe/tail/sample read error as `Err(...)` so watermarks hold, and
    /// surfacing `scan_cap_truncated` parity.
    #[allow(clippy::too_many_arguments)]
    fn evaluate_shared_bucket(
        &self,
        enabled_rules: &[PreparedRule<'_>],
        compiled_rules: &[CompiledSharedRule],
        active_segs: &[Arc<SegmentReader>],
        active_cold: &[ColdSegmentRef],
        tenant_id: Option<&str>,
        effective_class_uid: Option<u32>,
        union_start_ms: i64,
        union_end_ms: i64,
        fixed_bucket_start_ms: Option<i64>,
        is_late_arrival_backcheck: bool,
    ) -> Vec<(usize, Result<RuleWindowEvalOutput>)> {
        let mut rbac = RbacScope {
            tenant_id: tenant_id.map(str::to_string),
            allowed_source_type_ids: None,
            denied_source_type_ids: Vec::new(),
            segment_row_masks: None,
        };
        // The rules of one bucket agree on `findings_denied`: it is part of the group key.
        if compiled_rules
            .iter()
            .any(|c| enabled_rules[c.rule_idx].spec.leaves_out_findings(effective_class_uid))
        {
            deny_detection_finding_in_rbac_with_cold(&mut rbac, active_segs, active_cold);
        }

        let max_alerts_per_tick = self.config.max_alerts_per_rule_per_tick.max(1);
        let already_alerted = self.backend.already_alerted();
        let mut shared_rules: Vec<SharedScanRule<'_>> = compiled_rules
            .iter()
            .map(|c| SharedScanRule {
                compiled: c,
                prepared: &enabled_rules[c.rule_idx],
                max_alerts_per_tick,
                stamp_arrival_time: self.config.stamp_arrival_time,
                agg_state: HashMap::new(),
                entity_groups: HashMap::new(),
                grouped_sample_rows_total: 0,
                grouped_sample_bytes_total: 0,
                raw_samples: BinaryHeap::new(),
                alert_lookup: already_alerted.as_deref(),
                only_new: false,
                per_event_match_count: 0,
                read_error: None,
                scan_cap_truncated: false,
            })
            .collect();

        let scan_cap = self.config.post_pipeline_scan_cap.max(1);
        execute_shared_stripe_scan(
            &mut shared_rules,
            active_segs,
            &rbac,
            union_start_ms,
            union_end_ms,
            scan_cap,
        );

        let mut results: Vec<(usize, Result<RuleWindowEvalOutput>)> =
            Vec::with_capacity(shared_rules.len());
        for sr in shared_rules {
            let ridx = sr.compiled.rule_idx;
            if let Some(err_msg) = sr.read_error {
                results.push((ridx, Err(anyhow!("{err_msg}"))));
                continue;
            }
            let scan_cap_truncated = sr.scan_cap_truncated;
            let total_candidate_alerts = (!sr.compiled.aggregated
                && sr.prepared.spec.alert_mode == AlertMode::PerEvent)
                .then_some(sr.per_event_match_count);
            let alerts = finalize_shared_rule_alerts(
                sr,
                fixed_bucket_start_ms,
                is_late_arrival_backcheck,
            );
            results.push((
                alerts.0,
                Ok(RuleWindowEvalOutput {
                    alerts: alerts.1,
                    scan_cap_truncated,
                    total_candidate_alerts,
                }),
            ));
        }

        results
    }

    /// Evaluate a single rule ad-hoc over `[window_start_ms .. window_end_ms]` under fail-closed
    /// [`nanosiem_core::auth::ScopeSet`] RBAC across BOTH pruned hot `.seg`s and overlapping cold
    /// Parquet segments (`W10-P0-1`, `W10-P1-7`) while skipping replayed rows (`W10-P1-6`).
    pub fn evaluate_single_rule_range(
        &self,
        rule: &NanoOcsfRuleSpec,
        window_start_ms: i64,
        window_end_ms: i64,
        scope: &nanosiem_core::auth::ScopeSet,
    ) -> Result<Vec<NanoDetectionAlert>> {
        // W10-P1-7: Prune metadata first before lazily opening surviving remote `.seg` footers!
        let scope =
            &scope.clone().with_signals_denied(scope.signals_denied() || rule.findings_denied);
        let (meta_snap, pinned_hot, _) = self
            .backend
            .refresh_metadata_snapshot_checked_pinned()
            .map_err(anyhow::Error::new)?;

        let effective_class_uid = rule
            .class_uid_hint
            .or_else(|| infer_class_uid_hint_from_npl(&rule.npl_query));
        let mut rbac = self.backend.scope_set_to_rbac_for_snapshot_and_tenant(
            scope,
            &meta_snap,
            rule.tenant_id.as_deref(),
        );

        let rule_filter = try_compile_rule_pre_open_filter(
            &rule.npl_query,
            dataset_hint_for_class_uid(effective_class_uid),
            window_end_ms,
        );
        let filter_slice: &[CiCompiledFilter] = rule_filter
            .as_ref()
            .map(std::slice::from_ref)
            .unwrap_or(&[]);
        let resolved_hot = self.backend.resolve_segments_for_query_with_filters(
            &meta_snap,
            &rbac,
            effective_class_uid,
            Some(window_start_ms),
            Some(window_end_ms),
            filter_slice,
        );
        let active_segs: Vec<Arc<SegmentReader>> = resolved_hot
            .into_iter()
            .filter(|seg| {
                let meta = seg.meta();
                if let Some(cls) = effective_class_uid {
                    if meta.class_uid != cls {
                        return false;
                    }
                } else if meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                    || meta.class_uid == OCSF_CLASS_DEVIATION
                {
                    return false;
                }
                meta.max_event_time_ms >= window_start_ms
                    && meta.min_event_time_ms <= window_end_ms
                    && rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
            })
            .collect();

        // W10-P0-1: Also evaluate overlapping RBAC-permitted cold Parquet segments!
        let active_cold: Vec<ColdSegmentRef> = meta_snap
            .cold_segments
            .iter()
            .filter(|cref| {
                if let Some(cls) = effective_class_uid {
                    if cref.class_uid != cls {
                        return false;
                    }
                } else if cref.class_uid == OCSF_CLASS_DETECTION_FINDING
                    || cref.class_uid == OCSF_CLASS_DEVIATION
                {
                    return false;
                }
                if cref.max_event_time_ms < window_start_ms
                    || cref.min_event_time_ms > window_end_ms
                {
                    return false;
                }
                // Carbon-40 P1-4: legacy empty `tenant_ids` matches only `"default"`, and
                // source-restricted callers fail closed when `source_type_ids` is empty.
                let tenant_ok = rbac.tenant_id.as_deref().is_none_or(|t| {
                    (cref.tenant_ids.is_empty() && t.eq_ignore_ascii_case("default"))
                        || cref.tenant_ids.iter().any(|ct| ct.eq_ignore_ascii_case(t))
                });
                let source_ok = if !rbac.denied_source_type_ids.is_empty() || rbac.allowed_source_type_ids.is_some() {
                    !cref.source_type_ids.is_empty()
                        && cref.source_type_ids.iter().any(|&id| rbac.allows(id))
                } else {
                    true
                };
                tenant_ok && source_ok
            })
            .cloned()
            .collect();

        // P1-8: Exclude detection_finding rows unless the rule explicitly targets class_uid=2004.
        if rule.leaves_out_findings(effective_class_uid) {
            deny_detection_finding_in_rbac_with_cold(&mut rbac, &active_segs, &active_cold);
        }

        if active_segs.is_empty() && active_cold.is_empty() {
            return Ok(Vec::new());
        }

        // NAN-6223: Anchor bucket width strictly to `rule.lookback_secs` when set (falling back
        // to the window span only if `lookback_secs == 0`) so overlapping `[T-30s .. T+60s]`
        // ranges align onto the exact same `lookback_ms` grid as scheduled ticks & back-checks.
        let lookback_ms = if rule.lookback_secs > 0 {
            (rule.lookback_secs as i64).saturating_mul(1_000)
        } else {
            window_end_ms.saturating_sub(window_start_ms).max(1_000)
        };
        let prepared = PreparedRule {
            spec: rule,
            lookback_ms,
            current_window_start: window_start_ms,
            current_window_end: window_end_ms,
            effective_class_uid,
        };

        let _lane_permit = self.acquire_lane_permit().map_err(anyhow::Error::new)?;
        let out = with_active_search_lane(self.lane, || {
            self.evaluate_rule_window_with_rbac(
                &prepared,
                &active_segs,
                &active_cold,
                window_start_ms,
                window_end_ms,
                window_end_ms,
                None,
                false,
                &rbac,
                scope,
                Some((meta_snap.as_ref(), pinned_hot.as_ref())),
            )
        })?;
        if out.scan_cap_truncated {
            tracing::warn!(
                engine = "nanostore",
                rule_id = %rule.id,
                rule_name = %rule.name,
                scan_cap = self.config.post_pipeline_scan_cap.max(1),
                "Ad-hoc detection evaluation hit post-pipeline scan cap; results may be partial"
            );
        }
        Ok(out.alerts)
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_rule_window(
        &self,
        prepared: &PreparedRule<'_>,
        active_segs: &[Arc<SegmentReader>],
        active_cold: &[ColdSegmentRef],
        window_start_ms: i64,
        window_end_ms: i64,
        now_ms: i64,
        fixed_bucket_start_ms: Option<i64>,
        is_late_arrival_backcheck: bool,
        pinned_view: Option<(&LiveStoreSnapshot, Option<&PinnedMultiVmCatalogView>)>,
    ) -> Result<RuleWindowEvalOutput> {
        let _lane_permit = self.acquire_lane_permit().map_err(anyhow::Error::new)?;
        let mut rbac = RbacScope {
            tenant_id: prepared.spec.tenant_id.clone(),
            allowed_source_type_ids: None,
            denied_source_type_ids: Vec::new(),
            segment_row_masks: None,
        };
        if prepared.spec.leaves_out_findings(prepared.effective_class_uid) {
            deny_detection_finding_in_rbac_with_cold(&mut rbac, active_segs, active_cold);
        }
        let system_scope =
            ScopeSet::unrestricted().with_signals_denied(prepared.spec.findings_denied);
        with_active_search_lane(self.lane, || {
            self.evaluate_rule_window_with_rbac(
                prepared,
                active_segs,
                active_cold,
                window_start_ms,
                window_end_ms,
                now_ms,
                fixed_bucket_start_ms,
                is_late_arrival_backcheck,
                &rbac,
                &system_scope,
                pinned_view,
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_rule_plan_with_subsearches(
        &self,
        npl_query: &str,
        dataset: Option<&str>,
        window_start_ms: i64,
        window_end_ms: i64,
        now_ms: i64,
        scope: &ScopeSet,
        tenant_id: Option<&str>,
        tick_snap: Option<&LiveStoreSnapshot>,
    ) -> Result<CompiledRulePlan> {
        let start_dt = DateTime::<Utc>::from_timestamp_millis(window_start_ms)
            .ok_or_else(|| anyhow!("invalid window_start_ms: {window_start_ms}"))?;
        let end_dt = DateTime::<Utc>::from_timestamp_millis(window_end_ms)
            .ok_or_else(|| anyhow!("invalid window_end_ms: {window_end_ms}"))?;
        let effective_time_range = TimeRangeInput::new(start_dt, end_dt);

        match preprocess_and_parse_query(npl_query, dataset, now_ms) {
            Ok((pre_query, _, _, pre_dataset, pre_meta)) => {
                let lookup_provider = self.backend.lookup_provider();
                let logs_dataset_eligible = !pre_meta.is_risk_rollup_view
                    && matches!(
                        pre_dataset
                            .as_deref()
                            .map(str::to_ascii_lowercase)
                            .as_deref(),
                        None | Some("logs")
                    );
                let eager_subsearch_invoked = std::sync::atomic::AtomicBool::new(false);
                let mut resolved_ast = pre_query;
                if query_contains_in_subsearch(&resolved_ast)
                    || matches!(resolved_ast, nanosiem_core::Query::Piped { .. })
                {
                    let owned_snap;
                    let snap_ref = match tick_snap {
                        Some(s) => s,
                        None => {
                            owned_snap = self.backend.current_live_snapshot();
                            owned_snap.as_ref()
                        }
                    };
                    let tid_str = tenant_id.unwrap_or("default");
                    let has_negated_in = query_contains_negated_in_subsearch(&resolved_ast);
                    let sub_warnings = Mutex::new(Vec::<nanosiem_core::search::QueryWarningOutput>::new());
                    let sub_runner = |sub_q: &nanosiem_core::Query,
                                      sub_ds: Option<nanosiem_core::query::Dataset>,
                                      next_depth: usize| {
                        eager_subsearch_invoked.store(true, Ordering::Relaxed);
                        self.backend.execute_subsearch_ast_sync_collecting_warnings(
                            sub_q,
                            sub_ds,
                            &effective_time_range,
                            scope,
                            tenant_id,
                            next_depth,
                            None,
                            Some(&sub_warnings),
                            None,
                        )
                    };
                    let pp_ctx = PostPipeContext {
                        now_ms,
                        start_ms: Some(window_start_ms),
                        end_ms: Some(window_end_ms),
                        subsearch_depth: 0,
                        tenant_id: tid_str,
                        // Mythos f041 review: only expose the global prevalence snapshot when
                        // the caller's source/artifact/signal scope allows direct snapshot reads.
                        prevalence: if super::adapter::prevalence_snapshot_direct_read_allowed(scope) {
                            snap_ref.prevalence.as_deref()
                        } else {
                            None
                        },
                        prevalence_reference_ms: None,
                        lookups: None,
                        lookup_provider: lookup_provider.as_deref(),
                        subsearch_runner: Some(&sub_runner),
                    };
                    resolve_non_duckdb_in_subsearches(
                        &mut resolved_ast,
                        &pp_ctx,
                        logs_dataset_eligible,
                    )
                    .map_err(|e| anyhow!("{e}"))?;
                    if has_negated_in && eager_subsearch_invoked.load(Ordering::Relaxed) {
                        if let Ok(ws) = sub_warnings.lock() {
                            if ws.iter().any(|w| {
                                matches!(
                                    w.code.as_str(),
                                    "JOIN_SUBSEARCH_TRUNCATED"
                                        | "RESULT_LIMIT_TRUNCATED"
                                        | "POST_PIPELINE_SCAN_TRUNCATED"
                                        | "COLD_RESULTS_TRUNCATED"
                                )
                            }) {
                                return Err(anyhow!(
                                    "Detection rule eager `NOT IN [...]` subsearch was truncated at the 10,000-row cap; refusing to evaluate against partial exclusions (narrow the subsearch or use a DuckDB-pushable Logs subsearch)"
                                ));
                            }
                        }
                    }
                }

                resolve_ioc_sources_in_query(&mut resolved_ast, lookup_provider.as_deref(), None)
                    .map_err(|e| anyhow!("{e}"))?;

                let had_eager_subsearch = eager_subsearch_invoked.load(Ordering::Relaxed);
                match compile_parsed_query_for_scope(
                    &resolved_ast,
                    Some(window_start_ms),
                    Some(window_end_ms),
                    now_ms,
                    pre_dataset,
                    pre_meta,
                    npl_query.to_string(),
                    scope.signals_denied(),
                ) {
                    Ok(compiled) => Ok(CompiledRulePlan {
                        plan: compiled.plan,
                        is_aggregation: compiled.is_aggregation,
                        duckdb_stages: compiled.duckdb_stages,
                        post_stages: compiled.post_stages,
                        anomaly_iqr_stages: compiled.anomaly_iqr_stages,
                        display_type: compiled.display_type,
                        class_uid_hint: compiled.class_uid_hint,
                        had_eager_subsearch,
                    }),
                    Err(core_err) => compile_native_rule_fallback(
                        npl_query,
                        window_start_ms,
                        window_end_ms,
                        &core_err,
                    ),
                }
            }
            Err(core_err) => {
                compile_native_rule_fallback(npl_query, window_start_ms, window_end_ms, &core_err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_rule_window_with_rbac(
        &self,
        prepared: &PreparedRule<'_>,
        active_segs: &[Arc<SegmentReader>],
        active_cold: &[ColdSegmentRef],
        window_start_ms: i64,
        window_end_ms: i64,
        now_ms: i64,
        fixed_bucket_start_ms: Option<i64>,
        is_late_arrival_backcheck: bool,
        rbac: &RbacScope,
        scope: &ScopeSet,
        pinned_view: Option<(&LiveStoreSnapshot, Option<&PinnedMultiVmCatalogView>)>,
    ) -> Result<RuleWindowEvalOutput> {
        let rule = prepared.spec;
        let mut compiled = self.compile_rule_plan_with_subsearches(
            &rule.npl_query,
            dataset_hint_for_class_uid(prepared.effective_class_uid),
            window_start_ms,
            window_end_ms,
            now_ms,
            scope,
            rbac.tenant_id.as_deref(),
            pinned_view.map(|(s, _)| s),
        )?;
        // Mythos f041 review: enforce the same native prevalence scope gate on rule/backtest
        // evaluation (covers both core-compiled plans and native fallback plans, including
        // fail-closed replacement of filtered `| prevalence <conditions>`).
        super::adapter::enforce_native_prevalence_scope_on_plan(&mut compiled.plan, scope);
        // P1-8: Guard against signal-on-signal feedback loops by excluding `class_uid = 2004`,
        // `source_type = "detection_finding"`, and `source_type = "signals"` from log-scanning rules.
        if prepared.effective_class_uid != Some(OCSF_CLASS_DETECTION_FINDING) {
            compiled.plan.scan_filter = exclude_detection_findings_filter(compiled.plan.scan_filter);
        }
        // W10-P1-6 + FP-8: Skip replayed/migrated records (`unmapped._nano_replay == true`)
        // across BOTH hot `.seg` and cold Parquet scans, but omit the filter when no cold
        // segments overlap and NO hot stripe even carries `unmapped._nano_replay` or
        // `unmapped_tail` so Gear-1 never loads Zone-3 `unmapped_tail` unnecessarily!
        let needs_replay_filter = !active_cold.is_empty()
            || active_segs.iter().any(|seg| {
                seg.footer().stripes.iter().any(|s| {
                    s.columns.contains_key(NANO_REPLAY_FIELD)
                        || s.columns.contains_key(UNMAPPED_TAIL_COL)
                })
            });
        if needs_replay_filter {
            compiled.plan.scan_filter = exclude_nano_replay_filter(compiled.plan.scan_filter);
        }

        let pipeline_derived = collect_pipeline_derived_fields(
            &compiled.plan.stages,
            &compiled.duckdb_stages,
            &compiled.post_stages,
        );
        let resolved_group_by: Vec<String> = rule
            .group_by_fields
            .iter()
            .filter(|f| !f.trim().is_empty())
            .map(|f| {
                resolve_pipeline_group_field(f, &pipeline_derived, prepared.effective_class_uid)
            })
            .collect();

        // Pillar 2: Resolve all DuckDB multi-branch RHS subsearches (`| join [...]` / `IN [...]`)
        // from the tick's pinned snapshot BEFORE computing `_nano_source_types` provenance so:
        // 1. Both detection safety invariants (`exclude_detection_findings_filter` +
        //    `deny_detection_finding_in_rbac_with_cold` unless branch targets 2004, AND
        //    `exclude_nano_replay_filter`) are enforced on EVERY RHS branch.
        // 2. Contributing source types from ALL joined log families merge into `window_source_types`
        //    so cross-family findings never fail-open on RBAC!
        struct ResolvedDetectionBranch {
            branch_id: usize,
            scan_filter: FilterExpr,
            stages: Vec<Command>,
            hot_segments: Vec<Arc<SegmentReader>>,
            cold_segments: Vec<ColdSegmentRef>,
            rbac: RbacScope,
            class_uid_hint: Option<u32>,
            is_raw_output: bool,
        }

        fn is_detection_view_marker_cmd(cmd: &Command) -> bool {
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

        let has_duckdb_multi_branch = !compiled.duckdb_stages.is_empty()
            && duckdb_stages_contain_subsearch(&compiled.duckdb_stages);
        let fallback_owned_snap = if has_duckdb_multi_branch && pinned_view.is_none() {
            Some(self.backend.current_live_snapshot())
        } else {
            None
        };
        let mut resolved_rhs_branches: Vec<ResolvedDetectionBranch> = Vec::new();
        if has_duckdb_multi_branch {
            let (snap_ref, pinned_hot_ref) = match pinned_view {
                Some((s, p)) => (s, p),
                None => (
                    fallback_owned_snap
                        .as_deref()
                        .expect("fallback snapshot initialized"),
                    None,
                ),
            };
            let branch_specs = extract_duckdb_subsearch_branches(&compiled.duckdb_stages)
                .map_err(|e| anyhow!("{e}"))?;
            resolved_rhs_branches.reserve(branch_specs.len());
            for spec in &branch_specs {
                let b_compiled = compile_parsed_query_for_scope(
                    &spec.query,
                    Some(window_start_ms),
                    Some(window_end_ms),
                    now_ms,
                    Some("logs".to_string()),
                    super::adapter::QueryPreprocessMeta::default(),
                    rule.npl_query.clone(),
                    scope.signals_denied(),
                )
                .map_err(|e| {
                    anyhow!(
                        "detection subsearch branch {} compile error: {e}",
                        spec.branch_id
                    )
                })?;
                if !b_compiled.post_stages.is_empty() {
                    return Err(anyhow!(
                        "detection subsearch branch {} contains post-pipeline stages incompatible with multi-branch DuckDB pushdown",
                        spec.branch_id
                    ));
                }
                let b_stages: Vec<Command> = if !b_compiled.duckdb_stages.is_empty() {
                    b_compiled.duckdb_stages.clone()
                } else {
                    let (_, raw_cmds) = unwind_query_parts(&spec.query);
                    let mut stages = Vec::with_capacity(
                        raw_cmds.len() + usize::from(b_compiled.deferred_base_where.is_some()),
                    );
                    if let Some(deferred_where) = b_compiled.deferred_base_where.clone() {
                        stages.push(Command::Where {
                            condition: deferred_where,
                        });
                    }
                    stages.extend(
                        raw_cmds
                            .into_iter()
                            .filter(|cmd| !is_detection_view_marker_cmd(cmd))
                            .cloned(),
                    );
                    stages
                };
                let b_class_uid = b_compiled
                    .class_uid_hint
                    .or(b_compiled.plan.class_uid_hint);
                let b_class_set = b_compiled.class_uid_set.clone().or_else(|| {
                    b_class_uid.map(nano_spool::query::npl::ClassUidSet::from_single)
                });
                let b_pre_open = CiCompiledFilter::compile(&b_compiled.plan.scan_filter).ok();
                let b_pre_open_slice: &[CiCompiledFilter] = b_pre_open
                    .as_ref()
                    .map(std::slice::from_ref)
                    .unwrap_or(&[]);

                let mut b_rbac = self.backend.scope_set_to_rbac_for_snapshot_and_tenant(
                    scope,
                    snap_ref,
                    rbac.tenant_id.as_deref(),
                );
                if b_rbac.allowed_source_type_ids.is_none() {
                    b_rbac.allowed_source_type_ids = rbac.allowed_source_type_ids.clone();
                }

                let b_open = self
                    .backend
                    .resolve_segments_for_query_from_pinned_view(
                        pinned_hot_ref,
                        snap_ref,
                        &b_rbac,
                        b_class_set.as_ref(),
                        b_compiled.plan.source_type_hint.as_deref(),
                        Some(window_start_ms),
                        Some(window_end_ms),
                        b_pre_open_slice,
                        None,
                    )
                    .map_err(anyhow::Error::new)?;
                if b_open.skipped_corrupt_segments > 0 {
                    let sample = b_open.failed_segment_ids.join(",");
                    return Err(anyhow!(
                        "degraded_rhs_segment_open:branch_{}:{}_skipped:{sample}",
                        spec.branch_id,
                        b_open.skipped_corrupt_segments
                    ));
                }
                let mut b_hot: Vec<Arc<SegmentReader>> = filter_segments(
                    &b_open.segments,
                    b_rbac.tenant_id.as_deref(),
                    b_class_uid,
                    window_start_ms,
                    window_end_ms,
                )
                .into_iter()
                .filter(|seg| {
                    let meta = seg.meta();
                    b_class_set
                        .as_ref()
                        .is_none_or(|s| s.matches(meta.class_uid))
                        && b_rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
                })
                .collect();
                if b_class_uid == Some(OCSF_CLASS_DETECTION_FINDING)
                    && (scope.signals_denied() || scope.is_restricted())
                {
                    b_hot = super::adapter::filter_2004_segments_with_masks(
                        &b_hot,
                        &mut b_rbac,
                        scope,
                        true,
                        None,
                        false,
                    )
                    .map_err(anyhow::Error::new)?;
                }

                let mut b_cold: Vec<ColdSegmentRef> = snap_ref
                    .cold_segments
                    .iter()
                    .filter(|cref| {
                        if let Some(cls) = b_class_uid {
                            if cref.class_uid != cls {
                                return false;
                            }
                        } else if cref.class_uid == OCSF_CLASS_DETECTION_FINDING {
                            return false;
                        }
                        if let Some(ref set) = b_class_set {
                            if !set.matches(cref.class_uid) {
                                return false;
                            }
                        }
                        if cref.max_event_time_ms < window_start_ms
                            || cref.min_event_time_ms > window_end_ms
                        {
                            return false;
                        }
                        if let Some(ref cf) = b_pre_open {
                            if !super::cold_tier::cold_segment_may_match_constant_filter(cref, cf) {
                                return false;
                            }
                        }
                        let tenant_ok = b_rbac.tenant_id.as_deref().is_none_or(|t| {
                            (cref.tenant_ids.is_empty() && t.eq_ignore_ascii_case("default"))
                                || cref.tenant_ids.iter().any(|ct| ct.eq_ignore_ascii_case(t))
                        });
                        let source_ok = if !b_rbac.denied_source_type_ids.is_empty()
                            || b_rbac.allowed_source_type_ids.is_some()
                        {
                            !cref.source_type_ids.is_empty()
                                && cref.source_type_ids.iter().any(|&id| b_rbac.allows(id))
                        } else {
                            true
                        };
                        tenant_ok && source_ok
                    })
                    .cloned()
                    .collect();

                if b_class_uid == Some(OCSF_CLASS_DETECTION_FINDING)
                    && (scope.signals_denied() || scope.is_restricted())
                    && !b_cold.is_empty()
                {
                    if let Some(cstore) = self.backend.effective_cold_store() {
                        let cdir = self.backend.cold_cache_dir();
                        let clru = nano_spool::query::gear2_duckdb::shared_cold_lru_cache(&cdir)
                            .map_err(|e| anyhow!("open cold Parquet LRU cache: {e}"))?;
                        let filtered_cold = super::cold_tier::filter_cold_2004_segments_for_scope(
                            &b_cold,
                            b_class_uid,
                            b_class_set.as_ref(),
                            b_pre_open.as_ref(),
                            (Some(window_start_ms), Some(window_end_ms)),
                            &b_rbac,
                            scope,
                            &cstore,
                            &clru,
                            None,
                            true,
                        )
                        .map_err(anyhow::Error::new)?;
                        b_cold = filtered_cold.visible_cold_segments;
                        for extra_live in filtered_cold.extra_scoped_hot_live {
                            if let Ok(r) = extra_live.open_uncached() {
                                let meta = r.meta();
                                if meta.max_event_time_ms < window_start_ms
                                    || meta.min_event_time_ms > window_end_ms
                                {
                                    continue;
                                }
                                b_hot.push(r);
                            }
                        }
                    }
                }

                // Detection safety invariant #1: exclude `class_uid = 2004` / detection_finding
                // rows unless this branch explicitly targets `class_uid = 2004`.
                let mut b_scan_filter = b_compiled.plan.scan_filter;
                if b_class_uid != Some(OCSF_CLASS_DETECTION_FINDING) {
                    b_scan_filter = exclude_detection_findings_filter(b_scan_filter);
                }
                if rule.leaves_out_findings(b_class_uid) {
                    deny_detection_finding_in_rbac_with_cold(&mut b_rbac, &b_hot, &b_cold);
                }
                // Detection safety invariant #2: exclude replayed/migrated events
                // (`unmapped._nano_replay != true`) on every RHS branch.
                let b_needs_replay_filter = !b_cold.is_empty()
                    || b_hot.iter().any(|seg| {
                        seg.footer().stripes.iter().any(|s| {
                            s.columns.contains_key(NANO_REPLAY_FIELD)
                                || s.columns.contains_key(UNMAPPED_TAIL_COL)
                        })
                    });
                if b_needs_replay_filter {
                    b_scan_filter = exclude_nano_replay_filter(b_scan_filter);
                }

                resolved_rhs_branches.push(ResolvedDetectionBranch {
                    branch_id: spec.branch_id,
                    scan_filter: b_scan_filter,
                    stages: b_stages,
                    hot_segments: b_hot,
                    cold_segments: b_cold,
                    rbac: b_rbac,
                    class_uid_hint: b_class_uid,
                    is_raw_output: !b_compiled.is_aggregation,
                });
            }
        }

        // Collect contributing source provenance across all surviving hot + cold segments (including
        // EVERY multi-branch join / `IN [...]` RHS branch!) so cross-family & aggregate findings
        // always carry complete `_nano_source_types` (never failing open on RBAC).
        let has_untracked_subsearch = compiled.had_eager_subsearch
            || compiled.post_stages.iter().any(|s| {
                matches!(
                    s,
                    PostPipeStage::Command(Command::Append { .. } | Command::Join { .. })
                )
            })
            || compiled
                .plan
                .stages
                .iter()
                .any(|s| matches!(s, PipeStage::Join { .. } | PipeStage::AsofJoin { .. }));
        let has_subsearch = has_duckdb_multi_branch || has_untracked_subsearch;
        let trust_row_source_type = !has_subsearch
            && stages_preserve_source_type(
                &compiled.plan.stages,
                &compiled.duckdb_stages,
                &compiled.post_stages,
            );
        let window_source_types = if has_duckdb_multi_branch {
            let mut merged_sources: BTreeSet<String> = BTreeSet::new();
            let mut has_unresolved = has_untracked_subsearch;
            collect_window_source_types_into(
                active_segs,
                active_cold,
                rbac,
                &mut merged_sources,
                &mut has_unresolved,
            );
            for b in &resolved_rhs_branches {
                collect_window_source_types_into(
                    &b.hot_segments,
                    &b.cold_segments,
                    &b.rbac,
                    &mut merged_sources,
                    &mut has_unresolved,
                );
            }
            build_nano_source_types_stamp(&merged_sources, has_unresolved)
        } else {
            collect_window_source_types(active_segs, active_cold, rbac, has_subsearch)
        };

        if rule.alert_mode == AlertMode::PerEvent && !compiled.is_aggregation {
            keep_event_id_in_native_stages(&mut compiled.plan.stages);
            let post = compiled.post_stages.iter_mut().filter_map(|stage| match stage {
                PostPipeStage::Command(command) => Some(command),
                _ => None,
            });
            // After a summary there are no single events any more.
            compiled
                .duckdb_stages
                .iter_mut()
                .chain(post)
                .take_while(|command| {
                    !matches!(
                        command,
                        Command::Stats { .. }
                            | Command::Chart { .. }
                            | Command::Timechart { .. }
                            | Command::Top { .. }
                            | Command::Rare { .. }
                    )
                })
                .for_each(keep_event_id);
        }

        // NAN-6083 Parity Wave A: Execute full DuckDB-Pushdown and/or Post-Pipeline (`pipes.rs`)
        // stages whenever present — NEVER silently dropping `duckdb_stages` or `post_stages`!
        if !compiled.duckdb_stages.is_empty() || !compiled.post_stages.is_empty() {
            let start_dt = DateTime::<Utc>::from_timestamp_millis(window_start_ms)
                .ok_or_else(|| anyhow!("invalid window_start_ms: {window_start_ms}"))?;
            let end_dt = DateTime::<Utc>::from_timestamp_millis(window_end_ms)
                .ok_or_else(|| anyhow!("invalid window_end_ms: {window_end_ms}"))?;
            let effective_time_range = TimeRangeInput::new(start_dt, end_dt);
            let snap_owned_for_pp;
            let snap_for_pp: &LiveStoreSnapshot = match pinned_view {
                Some((s, _)) => s,
                None => match fallback_owned_snap.as_deref() {
                    Some(s) => s,
                    None => {
                        snap_owned_for_pp = self.backend.current_live_snapshot();
                        snap_owned_for_pp.as_ref()
                    }
                },
            };
            let lookup_provider = self.backend.lookup_provider();
            let tenant_id = rbac.tenant_id.as_deref().unwrap_or("default");

            let sub_runner = |sub_q: &nanosiem_core::Query,
                              sub_ds: Option<nanosiem_core::query::Dataset>,
                              next_depth: usize| {
                self.backend.execute_subsearch_ast_sync_for_tenant(
                    sub_q,
                    sub_ds,
                    &effective_time_range,
                    scope,
                    rbac.tenant_id.as_deref(),
                    next_depth,
                )
            };
            let pp_ctx = PostPipeContext {
                now_ms,
                start_ms: Some(window_start_ms),
                end_ms: Some(window_end_ms),
                subsearch_depth: 0,
                tenant_id,
                // Mythos f041 review: withhold global prevalence snapshot from restricted scopes.
                prevalence: if super::adapter::prevalence_snapshot_direct_read_allowed(scope) {
                    snap_for_pp.prevalence.as_deref()
                } else {
                    None
                },
                prevalence_reference_ms: None,
                lookups: None,
                lookup_provider: lookup_provider.as_deref(),
                subsearch_runner: Some(&sub_runner),
            };

            let scan_cap = self.config.post_pipeline_scan_cap.max(1);
            // Fable R2 P1-2: Track `(event_time_ms, INTERNAL_MAX_TS_COL)` through `duckdb_stages`,
            // `plan.stages`, and `post_stages` so aggregated rules promoted to DuckDB pushdown or
            // `pipes.rs` post-stages anchor onto each group's exact event-time bucket across
            // 30s/90s overlapping windows instead of falling back to `window_end_ms`.
            let (raw_rows, is_aggregated_output, scan_cap_truncated) = if !compiled
                .duckdb_stages
                .is_empty()
            {
                let (enriched_duckdb_stages, duck_out_ts, duck_out_bounds) =
                    enrich_commands_with_max_ts(&compiled.duckdb_stages, true, false);
                let (enriched_post_stages, _, _) = enrich_post_stages_with_max_ts(
                    &compiled.post_stages,
                    duck_out_ts,
                    duck_out_bounds,
                );
                let (duck_cfg, spill_guard) = self
                    .backend
                    .try_duckdb_config_for_lane(self.lane)
                    .map_err(anyhow::Error::new)?;
                let cold_store = self.backend.effective_cold_store();
                let any_cold = !active_cold.is_empty()
                    || resolved_rhs_branches
                        .iter()
                        .any(|b| !b.cold_segments.is_empty());
                let cold_cache_dir = any_cold.then(|| self.backend.cold_cache_dir());
                let has_post = !enriched_post_stages.is_empty();
                let is_timechart = compiled.display_type == DisplayType::Timechart;
                let lhs_class_uid_hint = prepared
                    .effective_class_uid
                    .or(compiled.class_uid_hint)
                    .or(compiled.plan.class_uid_hint);

                let mut push_res = if has_duckdb_multi_branch {
                    let mut branch_inputs: Vec<DuckDbBranchInput<'_>> =
                        Vec::with_capacity(resolved_rhs_branches.len() + 1);
                    branch_inputs.push(DuckDbBranchInput {
                        branch_id: 0,
                        scan_filter: &compiled.plan.scan_filter,
                        stages: &enriched_duckdb_stages,
                        segments: active_segs,
                        cold_segments: active_cold,
                        rbac,
                        time_range: (Some(window_start_ms), Some(window_end_ms)),
                        class_uid_hint: lhs_class_uid_hint,
                        is_raw_output: !compiled.is_aggregation,
                        required_cols_override: None,
                    });
                    for b in &resolved_rhs_branches {
                        branch_inputs.push(DuckDbBranchInput {
                            branch_id: b.branch_id,
                            scan_filter: &b.scan_filter,
                            stages: &b.stages,
                            segments: &b.hot_segments,
                            cold_segments: &b.cold_segments,
                            rbac: &b.rbac,
                            time_range: (Some(window_start_ms), Some(window_end_ms)),
                            class_uid_hint: b.class_uid_hint,
                            is_raw_output: b.is_raw_output,
                            required_cols_override: None,
                        });
                    }
                    execute_duckdb_pushdown_multi_branch(
                        &branch_inputs,
                        cold_store.as_ref(),
                        cold_cache_dir.as_deref(),
                        scope,
                        duck_cfg,
                        now_ms,
                        is_timechart,
                        scan_cap,
                        None,
                        self.lane,
                        None,
                    )
                    .map_err(|e| anyhow!("{e}"))?
                } else {
                    execute_duckdb_pushdown_with_cancel_and_lane(
                        &compiled.plan.scan_filter,
                        &enriched_duckdb_stages,
                        active_segs,
                        active_cold,
                        cold_store.as_ref(),
                        cold_cache_dir.as_deref(),
                        rbac,
                        scope,
                        duck_cfg,
                        now_ms,
                        Some(window_start_ms),
                        Some(window_end_ms),
                        lhs_class_uid_hint,
                        !compiled.is_aggregation,
                        is_timechart,
                        scan_cap,
                        None,
                        self.lane,
                    )
                    .map_err(|e| anyhow!("{e}"))?
                };
                // P0-4: release the scratch/spill lease as soon as the DuckDB pushdown returns
                // (its rows are owned JSON; nothing below touches the spill dir). Holding it across
                // `execute_post_pipeline` self-deadlocks under a tight scratch budget, because
                // `| join` / `| append` subsearches acquire their own scratch lease.
                drop(spill_guard);

                let hit_scan_cap = push_res.truncated || push_res.rows.len() >= scan_cap;
                if has_post {
                    // Restore `event_time_ms` from RFC3339 `timestamp` when raw formatting stripped it,
                    // so chronological post-stages (`sequence`, `transaction`, `streamstats`) stay exact.
                    for row in &mut push_res.rows {
                        if let Some(obj) = row.as_object_mut() {
                            if !obj.contains_key("event_time_ms") {
                                if let Some(ts_ms) = obj.get("timestamp").and_then(json_to_ts_ms) {
                                    obj.insert("event_time_ms".to_string(), json!(ts_ms));
                                }
                            }
                        }
                    }
                    let pp =
                        super::pipes::with_scoped_iqr_stages(&compiled.anomaly_iqr_stages, || {
                            execute_post_pipeline(push_res.rows, &enriched_post_stages, &pp_ctx)
                        })
                        .map_err(|e| anyhow!("{e}"))?;
                    (
                        pp.rows,
                        compiled.is_aggregation
                            || push_res.is_aggregated
                            || pp.rows_are_aggregated,
                        hit_scan_cap,
                    )
                } else {
                    (
                        push_res.rows,
                        compiled.is_aggregation || push_res.is_aggregated,
                        hit_scan_cap,
                    )
                }
            } else {
                let prefix_is_agg = compiled.plan.stages.iter().any(|s| {
                    matches!(
                        s,
                        PipeStage::Stats { .. }
                            | PipeStage::Timechart { .. }
                            | PipeStage::Top { .. }
                            | PipeStage::Rare { .. }
                    )
                });
                let skip_prefix_scan = compiled.plan.stages.is_empty()
                    && matches!(
                        compiled.post_stages.first(),
                        Some(PostPipeStage::Command(Command::InputLookup {
                            key_field: None,
                            ..
                        }))
                    );
                let (enriched_agg_plan, prefix_out_ts, prefix_out_bounds) = if prefix_is_agg {
                    let (p, out_ts, out_bounds) =
                        enrich_native_plan_with_max_ts(compiled.plan.clone());
                    (Some(p), out_ts, out_bounds)
                } else {
                    (
                        None,
                        !skip_prefix_scan
                            && native_stages_preserve_event_time_ms(&compiled.plan.stages),
                        false,
                    )
                };
                let (enriched_post_stages, _, _) = enrich_post_stages_with_max_ts(
                    &compiled.post_stages,
                    prefix_out_ts,
                    prefix_out_bounds,
                );
                let mut hit_scan_cap = false;
                let input_rows: Vec<Value> = if skip_prefix_scan {
                    Vec::new()
                } else {
                    let prefix_has_head = compiled
                        .plan
                        .stages
                        .iter()
                        .any(|s| matches!(s, PipeStage::Head(_)));
                    let applied_scan_cap = !prefix_is_agg && !prefix_has_head;
                    let prefix_plan = if let Some(agg_plan) = enriched_agg_plan {
                        agg_plan
                    } else {
                        let prefix_has_sort = compiled
                            .plan
                            .stages
                            .iter()
                            .any(|s| matches!(s, PipeStage::Sort(_)));
                        let has_table_stage = compiled
                            .plan
                            .stages
                            .iter()
                            .any(|s| matches!(s, PipeStage::Table(_)));
                        let mut stages = compiled.plan.stages.clone();
                        if !prefix_has_sort && !prefix_has_head && !has_table_stage {
                            stages.push(PipeStage::Sort(vec![SortKey {
                                field: "event_time_ms".to_string(),
                                descending: true,
                            }]));
                        }
                        if !prefix_has_head {
                            stages.push(PipeStage::Head(scan_cap.saturating_add(1)));
                        }
                        let mut exec_plan = optimize_plan(NplPlan {
                            search: compiled.plan.scan_filter.clone(),
                            stages,
                        });
                        if exec_plan.select_all_fields {
                            for col in ["_id", "event_time_ms", "class_uid", "source_type"] {
                                exec_plan.required_columns.insert(col.to_string());
                                exec_plan.pre_join_columns.insert(col.to_string());
                            }
                        }
                        apply_post_stage_required_columns(&mut exec_plan, &enriched_post_stages);
                        exec_plan.required_columns.insert(EVENT_ID_COLUMN.to_string());
                        exec_plan
                    };
                    let mut qres = self
                        .backend
                        .execute_plan_hot_and_cold_refs_with_lane(
                            &prefix_plan,
                            active_segs,
                            active_cold,
                            rbac,
                            self.lane,
                        )
                        .map_err(anyhow::Error::new)?;
                    if qres.truncated {
                        hit_scan_cap = true;
                    }
                    if applied_scan_cap && qres.rows.len() > scan_cap {
                        hit_scan_cap = true;
                        qres.rows.truncate(scan_cap);
                    }
                    qres.rows
                        .into_iter()
                        .map(|r| prepare_row_for_post_pipeline_owned(r, !prefix_is_agg))
                        .collect()
                };
                let pp = super::pipes::with_scoped_iqr_stages(&compiled.anomaly_iqr_stages, || {
                    execute_post_pipeline(input_rows, &enriched_post_stages, &pp_ctx)
                })
                .map_err(|e| anyhow!("{e}"))?;
                (
                    pp.rows,
                    compiled.is_aggregation || prefix_is_agg || pp.rows_are_aggregated,
                    hit_scan_cap,
                )
            };

            let rows: Vec<BTreeMap<String, Value>> = raw_rows
                .into_iter()
                .filter_map(|v| match v {
                    Value::Object(map) => Some(map.into_iter().collect()),
                    _ => None,
                })
                .collect();

            if rows.is_empty() {
                return Ok(RuleWindowEvalOutput {
                    alerts: Vec::new(),
                    scan_cap_truncated,
                    total_candidate_alerts: None,
                });
            }

            let group_keys = infer_pipeline_group_keys(
                &resolved_group_by,
                &compiled.plan.stages,
                &compiled.duckdb_stages,
                &compiled.post_stages,
                prepared.effective_class_uid,
            );
            let count_aliases = infer_pipeline_count_aliases(
                &compiled.plan.stages,
                &compiled.duckdb_stages,
                &compiled.post_stages,
            );
            return Ok(RuleWindowEvalOutput {
                alerts: build_alerts_from_rows(
                    rule,
                    prepared.lookback_ms,
                    prepared.effective_class_uid,
                    rows,
                    is_aggregated_output,
                    &group_keys,
                    &resolved_group_by,
                    &count_aliases,
                    window_start_ms,
                    window_end_ms,
                    fixed_bucket_start_ms,
                    is_late_arrival_backcheck,
                    &window_source_types,
                    trust_row_source_type,
                ),
                scan_cap_truncated,
                total_candidate_alerts: None,
            });
        }

        let scan_cap = self.config.post_pipeline_scan_cap.max(1);
        let (exec_plan, group_keys, aggregated) = prepare_execution_plan(
            compiled.plan,
            compiled.is_aggregation,
            rule.threshold,
            &resolved_group_by,
            rule.alert_mode,
            rule.risk_entity_field.as_deref(),
            prepared.effective_class_uid,
            scan_cap,
        );
        let count_aliases = infer_pipeline_count_aliases(&exec_plan.stages, &[], &[]);

        // W10-P0-1: Execute across BOTH hot `.seg`s and overlapping cold Parquet segments (using
        // pinned `PinnedSegmentFile` guards inside `execute_plan_hot_and_cold_refs`)!
        let mut qres = self
            .backend
            .execute_plan_hot_and_cold_refs_with_lane(
                &exec_plan,
                active_segs,
                active_cold,
                rbac,
                self.lane,
            )
            .map_err(anyhow::Error::new)?;
        if !aggregated && qres.rows.len() > scan_cap {
            qres.truncated = true;
            qres.rows.truncate(scan_cap);
        }

        // P1-1: propagate the engine's result/scan-cap truncation (`QueryResult::truncated`)
        // instead of reporting every plain Gear-1/Gear-2 rule as complete.
        Ok(RuleWindowEvalOutput::from_plan_result(qres, |rows| {
            build_alerts_from_rows(
                rule,
                prepared.lookback_ms,
                prepared.effective_class_uid,
                rows,
                aggregated,
                &group_keys,
                &resolved_group_by,
                &count_aliases,
                window_start_ms,
                window_end_ms,
                fixed_bucket_start_ms,
                is_late_arrival_backcheck,
                &window_source_types,
                trust_row_source_type,
            )
        }))
    }
}

struct RuleWindowEvalOutput {
    alerts: Vec<NanoDetectionAlert>,
    scan_cap_truncated: bool,
    /// Total candidate alerts before any bounded `AlertMode::PerEvent` sample cap (`None` falls
    /// back to `alerts.len()`), keeping `report.truncated_alerts` exact even when only the oldest
    /// `max_alerts_per_tick + 1` rows were materialized.
    total_candidate_alerts: Option<usize>,
}

impl RuleWindowEvalOutput {
    /// Build the window output for a plain (non post-pipeline) plan execution, carrying the
    /// engine's `truncated` flag through even when no rows survived (a capped scan that returned
    /// nothing is still incomplete).
    fn from_plan_result(
        qres: nano_spool::query::QueryResult,
        build: impl FnOnce(Vec<BTreeMap<String, Value>>) -> Vec<NanoDetectionAlert>,
    ) -> Self {
        let scan_cap_truncated = qres.truncated;
        let alerts = if qres.rows.is_empty() {
            Vec::new()
        } else {
            build(qres.rows)
        };
        Self {
            alerts,
            scan_cap_truncated,
            total_candidate_alerts: None,
        }
    }
}

#[derive(Debug, Clone)]
struct TrackedSegmentMeta {
    segment_id: String,
    tenant_ids: Vec<String>,
    class_uid: u32,
    min_event_time_ms: i64,
    max_event_time_ms: i64,
}

impl TrackedSegmentMeta {
    fn matches_tenant(&self, expected: &str) -> bool {
        // Carbon-15 P1-4: fail closed when `tenant_ids` is empty instead of leaking across tenants.
        !self.tenant_ids.is_empty()
            && self
                .tenant_ids
                .iter()
                .any(|t| t.eq_ignore_ascii_case(expected))
    }
}

struct PreparedRule<'a> {
    spec: &'a NanoOcsfRuleSpec,
    lookback_ms: i64,
    current_window_start: i64,
    current_window_end: i64,
    effective_class_uid: Option<u32>,
}

fn search_expr_contains_negated_in_subsearch(expr: &nanosiem_core::query::SearchExpr) -> bool {
    use nanosiem_core::query::SearchExpr;
    match expr {
        SearchExpr::InSubsearch {
            negated, subsearch, ..
        } => *negated || query_contains_negated_in_subsearch(subsearch),
        SearchExpr::And(l, r) | SearchExpr::Or(l, r) => {
            search_expr_contains_negated_in_subsearch(l)
                || search_expr_contains_negated_in_subsearch(r)
        }
        SearchExpr::Not(inner) | SearchExpr::Group(inner) => {
            search_expr_contains_negated_in_subsearch(inner)
        }
        _ => false,
    }
}

fn query_contains_negated_in_subsearch(query: &nanosiem_core::Query) -> bool {
    use nanosiem_core::query::Command;
    match query {
        nanosiem_core::Query::Search(expr) => search_expr_contains_negated_in_subsearch(expr),
        nanosiem_core::Query::Piped { source, command } => {
            query_contains_negated_in_subsearch(source)
                || match command {
                    Command::Where { condition } => {
                        search_expr_contains_negated_in_subsearch(condition)
                    }
                    Command::Join { subsearch, .. } | Command::Append { subsearch, .. } => {
                        query_contains_negated_in_subsearch(subsearch)
                    }
                    Command::Transaction {
                        startswith,
                        endswith,
                        ..
                    } => {
                        startswith
                            .as_ref()
                            .is_some_and(search_expr_contains_negated_in_subsearch)
                            || endswith
                                .as_ref()
                                .is_some_and(search_expr_contains_negated_in_subsearch)
                    }
                    Command::Sequence { conditions, .. } => conditions
                        .iter()
                        .any(search_expr_contains_negated_in_subsearch),
                    Command::Funnel { steps, .. } => steps
                        .iter()
                        .any(|(_, c)| search_expr_contains_negated_in_subsearch(c)),
                    _ => false,
                }
        }
    }
}

/// Error text of a failed look-up of existing alerts. The run is repeated, the rule is not blamed.
const ALERT_LOOKUP_FAILED: &str = "could not look up existing alerts";

/// Remove the matches that already have an alert, so that only new ones count against a limit
/// (NAN-6342). Returns how many were removed, or `None` when the rule does not store alerts.
fn drop_already_alerted(
    lookup: &dyn AlreadyAlerted,
    rule: &NanoOcsfRuleSpec,
    alerts: &mut Vec<NanoDetectionAlert>,
) -> Result<Option<usize>> {
    let keys: Vec<AlertKey> = alerts.iter().map(|a| AlertKey::of(a, rule.alert_mode)).collect();
    let Some(known) = lookup
        .already_alerted(&rule.id, &keys)
        .map_err(|e| anyhow!("{ALERT_LOOKUP_FAILED}: {e}"))?
    else {
        return Ok(None);
    };
    let before = alerts.len();
    let mut known = known.into_iter();
    alerts.retain(|_| !known.next().unwrap_or(false));
    Ok(Some(before - alerts.len()))
}

fn note_missing_event_id(rule: &NanoOcsfRuleSpec) {
    metrics::counter!("nanosiem_detection_matches_without_event_id_total").increment(1);
    tracing::error!(
        rule_id = %rule.id,
        rule_name = %rule.name,
        "A rule set to one alert per event returned a match without an event id; the match is keyed by its text and may alert twice"
    );
}

/// `true` when a per-event match lost its event id.
fn lacks_event_id(alert: &NanoDetectionAlert) -> bool {
    alert
        .matched_rows
        .first()
        .and_then(|row| row.get(EVENT_ID_COLUMN))
        .and_then(Value::as_str)
        .is_none_or(|id| id.trim().is_empty())
}

/// [`keep_event_id`] for the stages the native engine runs.
fn keep_event_id_in_native_stages(stages: &mut [PipeStage]) {
    for stage in stages {
        match stage {
            PipeStage::Table(columns)
                if !columns.iter().any(|c| c == EVENT_ID_COLUMN || c == "*") =>
            {
                columns.push(EVENT_ID_COLUMN.to_string());
            }
            PipeStage::DropColumns(columns) => columns.retain(|c| c != EVENT_ID_COLUMN),
            _ => {}
        }
    }
}

/// Carry the event id of every match to the end of a per-event rule's query, also when the rule
/// ends in `| table` or `| fields` (NAN-6345). `*` keeps every column already, and the stages only
/// understand it when it stands alone.
fn keep_event_id(command: &mut Command) {
    match command {
        Command::Table { fields } => {
            if !fields.iter().any(|f| f.name == EVENT_ID_COLUMN || f.name == "*") {
                fields.push(TableField { name: EVENT_ID_COLUMN.to_string(), alias: None });
            }
        }
        Command::Fields { fields, keep } => {
            fields.retain(|f| *keep || f != EVENT_ID_COLUMN);
            if *keep && !fields.iter().any(|f| f == EVENT_ID_COLUMN || f == "*") {
                fields.push(EVENT_ID_COLUMN.to_string());
            }
        }
        _ => {}
    }
}

fn is_transient_backpressure_error(err: &anyhow::Error) -> bool {
    if err.downcast_ref::<crate::error::SearchError>().is_some_and(|e| {
        matches!(
            e,
            crate::error::SearchError::AdmissionDenied(_)
                | crate::error::SearchError::ResourceExhausted(_)
                | crate::error::SearchError::ViewMemoryBusy(_)
        )
    }) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains(ALERT_LOOKUP_FAILED)
        || msg.contains("waiting for duckdb execution slot")
        || msg.contains("scratch byte quota exceeded")
        || msg.contains("scratch filesystem free space")
        || (msg.contains("query lane") && msg.contains("saturated"))
}

/// Execution weight class for a Tier-1 scheduled detection rule (`Fast` vs `Heavy`).
///
/// - `Fast`: hot-segment shared-scan candidate (pure structured scalar filter or simple
///   `stats count by ...` over a <= 60m window) that coalesces into shared stripe scans.
/// - `Heavy`: DuckDB pipeline, `IN [...]` subsearch, unresolved IOC feed/lookup, `unmapped.*`
///   / full-text / array scan, complex post-pipeline, or wide > 60m catch-up window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScheduledRuleWeight {
    Fast,
    Heavy,
}

/// Classify a scheduled Tier-1 rule using the exact same shared-scan eligibility rules as
/// [`NanoOcsfDetectionRunner::tick_inner`] so the scheduler can evaluate & release lightweight
/// rules immediately without head-of-line blocking behind heavy rules.
pub fn classify_scheduled_rule_weight(
    spec: &NanoOcsfRuleSpec,
    window_start_ms: i64,
    window_end_ms: i64,
    now_ms: i64,
    scan_cap: usize,
) -> ScheduledRuleWeight {
    const FAST_WINDOW_MAX_SPAN_MS: i64 = 60 * 60 * 1_000;
    if window_end_ms.saturating_sub(window_start_ms) > FAST_WINDOW_MAX_SPAN_MS {
        return ScheduledRuleWeight::Heavy;
    }
    let lookback_ms = (spec.lookback_secs.max(1) as i64).saturating_mul(1_000);
    let effective_class_uid = spec
        .class_uid_hint
        .or_else(|| infer_class_uid_hint_from_npl(&spec.npl_query));
    let prepared = PreparedRule {
        spec,
        lookback_ms,
        current_window_start: window_start_ms,
        current_window_end: window_end_ms,
        effective_class_uid,
    };
    match classify_rule_for_shared_scan(
        0,
        &prepared,
        effective_class_uid,
        window_start_ms,
        window_end_ms,
        now_ms,
        scan_cap.max(1),
    ) {
        // CompileError stays on the Fast track so invalid rules fail fast in microseconds
        // without occupying a heavy chunk slot.
        SharedRuleClassification::Eligible(_) | SharedRuleClassification::CompileError(_) => {
            ScheduledRuleWeight::Fast
        }
        SharedRuleClassification::Fallback => ScheduledRuleWeight::Heavy,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DetectionJobWeight {
    Lightweight,
    Heavy,
}

/// Pure cgroup-bounded default detection worker concurrency (`#480 #6`):
/// honors effective cgroup CPUs AND container RAM / Priority 0 admission concurrency
/// (`<= 2` on `<= 2 GiB` pods even on 60-vCPU hosts, preventing 8-thread OOM storms).
pub(crate) fn detection_max_concurrency_for(mem_mib: u64, cpus: usize) -> usize {
    let p0_cap = if mem_mib <= 2_560 {
        2
    } else {
        crate::nano_ocsf::lanes::default_priority0_admission_for(mem_mib, cpus)
    };
    cpus.clamp(1, 8).min(p0_cap).max(1)
}

/// Dynamic pressure-, idle-, and query-weight-aware detection worker concurrency:
///
/// - Under `PressureState::Hot`: drops immediately to `1` worker to protect the container.
/// - Under `PressureState::Warm`: throttles gently (`<= 2` lightweight, `1` heavy on <= 6 GiB
///   or `2` on larger hosts).
/// - Under `PressureState::Normal` with active interactive traffic (`!interactive_idle`):
///   sticks strictly to the reserved Priority 0 baseline (`detection_max_concurrency_for`).
/// - Under `PressureState::Normal` when interactive search is idle (`interactive_idle`):
///   bursts safely on unused CPU/RAM — up to `4..=16` for lightweight shared-scan jobs (zero
///   DuckDB, pure Rust columnar scan) and `2..=12` for heavy jobs (DuckDB still strictly gated
///   by `priority0_duckdb_concurrency_gate`).
pub(crate) fn detection_dynamic_concurrency_for(
    mem_mib: u64,
    cpus: usize,
    pressure: super::workload_monitor::PressureState,
    interactive_idle: bool,
    weight: DetectionJobWeight,
) -> usize {
    use super::workload_monitor::PressureState;

    let eff_cpus = cpus.max(1);
    let base = detection_max_concurrency_for(mem_mib, eff_cpus);

    match pressure {
        PressureState::Hot => 1,
        PressureState::Warm => match weight {
            DetectionJobWeight::Lightweight => base.min(2).max(1),
            DetectionJobWeight::Heavy => {
                if mem_mib >= 8_192 {
                    base.min(2).max(1)
                } else {
                    1
                }
            }
        },
        PressureState::Normal => {
            if !interactive_idle {
                return base;
            }
            match weight {
                DetectionJobWeight::Lightweight => {
                    let ram_cap = if mem_mib <= 2_560 {
                        4
                    } else if mem_mib <= 5_120 {
                        8
                    } else if mem_mib <= 12_288 {
                        12
                    } else {
                        16
                    };
                    eff_cpus.min(ram_cap).max(base).clamp(1, 16)
                }
                DetectionJobWeight::Heavy => {
                    let ram_cap = if mem_mib <= 2_560 {
                        2
                    } else if mem_mib <= 5_120 {
                        4
                    } else if mem_mib <= 12_288 {
                        8
                    } else {
                        12
                    };
                    base.saturating_mul(2)
                        .min(eff_cpus)
                        .min(ram_cap)
                        .max(base)
                        .clamp(1, 12)
                }
            }
        }
    }
}

fn detection_dynamic_concurrency(
    pressure: super::workload_monitor::PressureState,
    interactive_idle: bool,
    weight: DetectionJobWeight,
) -> usize {
    if let Some(explicit) = std::env::var(MAX_DETECTION_CONCURRENCY_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
    {
        return explicit.clamp(1, 16);
    }
    detection_dynamic_concurrency_for(
        nano_spool::sizing::effective_container_memory_mib(),
        nano_spool::sizing::effective_container_cpus(),
        pressure,
        interactive_idle,
        weight,
    )
}

/// `(stripe scans, unmapped_tail loads)` of the shared scans that each rule took part in. Kept per
/// rule because the tests of this process run at the same time.
#[cfg(test)]
static SHARED_SCAN_COUNTS: std::sync::Mutex<BTreeMap<String, (u64, u64)>> =
    std::sync::Mutex::new(BTreeMap::new());

#[cfg(test)]
fn count_shared_scan(rules: &[SharedScanRule<'_>], scans: u64, tail_loads: u64) {
    let mut counts = SHARED_SCAN_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    for rule in rules {
        let entry = counts.entry(rule.prepared.spec.id.clone()).or_default();
        entry.0 += scans;
        entry.1 += tail_loads;
    }
}

#[cfg(test)]
pub(crate) fn shared_scan_telemetry(rule_id: &str) -> (u64, u64) {
    let counts = SHARED_SCAN_COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    counts.get(rule_id).copied().unwrap_or_default()
}

/// Minimum union-window floor (30m) so standard 1m/5m/15m/20m/30m rules coalesce cleanly (`Opus H1`).
const SHARED_SCAN_MIN_BUCKET_SPAN_MS: i64 = 30 * 60 * 1000;
/// Max lookback ratio (`max_span / min_span`) allowed inside a single union-window bucket (`Opus H1`)
/// so a 7-day catch-up rule never stretches or stalls a 5-minute sibling's scan.
const SHARED_SCAN_MAX_SPAN_RATIO: i64 = 4;

struct CompiledSharedRule {
    rule_idx: usize,
    window_start_ms: i64,
    window_end_ms: i64,
    compiled_filter: CiCompiledFilter,
    aggregated: bool,
    group_keys: Vec<String>,
    count_alias: String,
}

enum SharedRuleClassification {
    Eligible(CompiledSharedRule),
    Fallback,
    CompileError(anyhow::Error),
}

fn classify_rule_for_shared_scan(
    rule_idx: usize,
    prepared: &PreparedRule<'_>,
    effective_class_uid: Option<u32>,
    rule_start_ms: i64,
    rule_end_ms: i64,
    now_ms: i64,
    scan_cap: usize,
) -> SharedRuleClassification {
    let rule = prepared.spec;
    let dataset = dataset_hint_for_class_uid(effective_class_uid);
    // Rules with `IN [...]` subsearches or unresolved `ioc in lookup/feed(...)` require
    // full resolution + pipeline execution in `evaluate_rule_window_with_rbac`.
    if let Ok((pre_query, _, _, _, _)) = preprocess_and_parse_query(&rule.npl_query, dataset, now_ms)
    {
        if query_contains_in_subsearch(&pre_query) || query_contains_unresolved_ioc(&pre_query) {
            return SharedRuleClassification::Fallback;
        }
    }
    let mut compiled =
        match compile_rule_plan(&rule.npl_query, dataset, rule_start_ms, rule_end_ms, now_ms) {
        Ok(c) => c,
        Err(err) => return SharedRuleClassification::CompileError(err),
    };
    // NEVER silently drop `duckdb_stages` or `post_stages` into the shared stripe scan!
    if !compiled.duckdb_stages.is_empty() || !compiled.post_stages.is_empty() {
        return SharedRuleClassification::Fallback;
    }
    if effective_class_uid != Some(OCSF_CLASS_DETECTION_FINDING) {
        compiled.plan.scan_filter = exclude_detection_findings_filter(compiled.plan.scan_filter);
    }
    let pipeline_derived = collect_pipeline_derived_fields(
        &compiled.plan.stages,
        &compiled.duckdb_stages,
        &compiled.post_stages,
    );
    let resolved_group_by: Vec<String> = rule
        .group_by_fields
        .iter()
        .filter(|f| !f.trim().is_empty())
        .map(|f| resolve_pipeline_group_field(f, &pipeline_derived, effective_class_uid))
        .collect();
    let (exec_plan, group_keys, aggregated) = prepare_execution_plan(
        compiled.plan,
        compiled.is_aggregation,
        rule.threshold,
        &resolved_group_by,
        rule.alert_mode,
        rule.risk_entity_field.as_deref(),
        effective_class_uid,
        scan_cap,
    );

    // Pure structured scalar filter + optional `stats count [, max(event_time_ms)] by group_keys`.
    let stages_eligible = if aggregated {
        exec_plan.stages.len() == 1
            && matches!(
                &exec_plan.stages[0],
                PipeStage::Stats { aggs, .. }
                    if aggs.iter().all(|a| {
                        matches!(a.func, AggFunc::Count)
                            || (matches!(&a.func, AggFunc::Max(c) if c == "event_time_ms")
                                && a.alias == INTERNAL_MAX_TS_COL)
                    })
            )
    } else {
        exec_plan.stages.is_empty()
            || (exec_plan.stages.len() == 1 && matches!(exec_plan.stages[0], PipeStage::Head(_)))
    };
    if !stages_eligible {
        return SharedRuleClassification::Fallback;
    }
    let Ok(cf) = CiCompiledFilter::compile(&exec_plan.scan_filter) else {
        return SharedRuleClassification::Fallback;
    };
    // Rules explicitly querying or grouping by `unmapped.*` (other than the built-in
    // `unmapped._nano_replay` exclusion handled natively in `execute_shared_stripe_scan`)
    // delegate to Gear-1 fallback so spilled `unmapped_tail` JSON keys resolve seamlessly.
    let references_unmapped = cf
        .referenced_scalar_fields()
        .iter()
        .any(|f| f.starts_with("unmapped.") && f != NANO_REPLAY_FIELD)
        || group_keys
            .iter()
            .any(|g| g.starts_with("unmapped.") && g != NANO_REPLAY_FIELD);
    if cf.needs_all_text() || !cf.referenced_array_paths().is_empty() || references_unmapped {
        return SharedRuleClassification::Fallback;
    }
    let count_alias = exec_plan
        .stages
        .first()
        .and_then(|s| match s {
            PipeStage::Stats { aggs, .. } => aggs
                .iter()
                .find(|a| matches!(a.func, AggFunc::Count))
                .map(|a| a.alias.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "count".to_string());
    SharedRuleClassification::Eligible(CompiledSharedRule {
        rule_idx,
        window_start_ms: rule_start_ms,
        window_end_ms: rule_end_ms,
        compiled_filter: cf,
        aggregated,
        group_keys,
        count_alias,
    })
}

/// Partition shared-scan-eligible rules into bounded lookback-span buckets (`Opus H1`):
/// sorts by `(window_start_ms, span, rule_idx)` so rules sharing overlapping time ranges coalesce
/// into one stripe scan while disjoint catch-up slices or 7-day catch-up rules run in separate
/// parallel buckets without stretching sibling scans (`union_span <= max(min_span * 4, 30m)`).
fn partition_shared_scan_buckets(
    mut rules: Vec<CompiledSharedRule>,
    _now_ms: i64,
) -> Vec<Vec<CompiledSharedRule>> {
    if rules.is_empty() {
        return Vec::new();
    }
    rules.sort_by_key(|r| {
        let span = r.window_end_ms.saturating_sub(r.window_start_ms).max(0);
        (r.window_end_ms, span, r.rule_idx)
    });
    let mut buckets: Vec<Vec<CompiledSharedRule>> = Vec::new();
    let mut current: Vec<CompiledSharedRule> = Vec::new();
    let mut current_min_span: i64 = 0;
    let mut current_union_start: i64 = 0;
    let mut current_union_end: i64 = 0;

    for r in rules {
        let span = r.window_end_ms.saturating_sub(r.window_start_ms).max(0);
        if current.is_empty() {
            current_min_span = span;
            current_union_start = r.window_start_ms;
            current_union_end = r.window_end_ms;
            current.push(r);
            continue;
        }
        let next_min_span = current_min_span.min(span);
        let max_allowed = next_min_span
            .saturating_mul(SHARED_SCAN_MAX_SPAN_RATIO)
            .max(SHARED_SCAN_MIN_BUCKET_SPAN_MS);
        let next_union_start = current_union_start.min(r.window_start_ms);
        let next_union_end = current_union_end.max(r.window_end_ms);
        let next_union_span = next_union_end.saturating_sub(next_union_start).max(0);
        if span <= max_allowed && next_union_span <= max_allowed {
            current_min_span = next_min_span;
            current_union_start = next_union_start;
            current_union_end = next_union_end;
            current.push(r);
        } else {
            buckets.push(std::mem::take(&mut current));
            current_min_span = span;
            current_union_start = r.window_start_ms;
            current_union_end = r.window_end_ms;
            current.push(r);
        }
    }
    if !current.is_empty() {
        buckets.push(current);
    }
    buckets
}

/// Bounded oldest-K sample entry for `AlertMode::PerEvent` in [`SharedScanRule`].
/// Ordered ascending by `(event_time_ms, event_id)` so a max-[`BinaryHeap`] exposes the
/// *newest* retained hit at `peek()` for O(1) admission checks and eviction.
struct PerEventSample {
    event_time_ms: i64,
    event_id: String,
    row: BTreeMap<String, Value>,
}

impl PartialEq for PerEventSample {
    fn eq(&self, other: &Self) -> bool {
        self.event_time_ms == other.event_time_ms && self.event_id == other.event_id
    }
}

impl Eq for PerEventSample {}

impl PartialOrd for PerEventSample {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PerEventSample {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.event_time_ms
            .cmp(&other.event_time_ms)
            .then_with(|| self.event_id.cmp(&other.event_id))
    }
}

struct SharedAggGroupState {
    match_count: u64,
    max_event_time_ms: i64,
    key_row: BTreeMap<String, Value>,
    /// Distinct normalized non-reserved `source_type` values observed across all rows in this group.
    source_types: BTreeSet<String>,
    /// `true` if any matched row in this group lacked a concrete non-reserved `source_type`.
    has_unresolved_source: bool,
}

struct GroupedEntityState {
    match_count: u64,
    max_event_time_ms: Option<i64>,
    samples: Vec<BTreeMap<String, Value>>,
    /// Distinct normalized non-reserved `source_type` values observed across EVERY matched row
    /// in this group (including rows dropped past `RAW_SAMPLE_LIMIT` or the shared sample budget).
    source_types: BTreeSet<String>,
    /// `true` if any matched row in this group lacked a concrete non-reserved `source_type`.
    has_unresolved_source: bool,
}

fn record_observed_source_type(
    source_types: &mut BTreeSet<String>,
    has_unresolved: &mut bool,
    raw: Option<&str>,
) {
    match raw.map(|s| s.trim().to_ascii_lowercase()) {
        Some(norm)
            if !norm.is_empty() && !nanosiem_core::auth::is_reserved_source_type(&norm) =>
        {
            source_types.insert(norm);
        }
        _ => {
            *has_unresolved = true;
        }
    }
}

fn build_nano_source_types_stamp(
    source_types: &BTreeSet<String>,
    has_unresolved: bool,
) -> Vec<Value> {
    let mut out: Vec<Value> = source_types.iter().cloned().map(Value::String).collect();
    if has_unresolved || out.is_empty() {
        out.push(Value::String(
            nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL.to_string(),
        ));
    }
    out
}

fn observed_stripe_row_source_type<'a>(
    view: &'a SharedStripeView<'_>,
    row_idx: usize,
) -> Option<&'a str> {
    view.row_source_type(row_idx).or_else(|| {
        view.batch
            .column("metadata.log_source")
            .and_then(|c| c.as_str(row_idx))
            .filter(|s| !s.is_empty())
    })
}

fn is_source_type_field_name(name: &str) -> bool {
    let t = name.trim();
    t.eq_ignore_ascii_case("source_type") || t.eq_ignore_ascii_case("metadata.log_source")
}

fn core_cmd_preserves_source_type(cmd: &Command) -> bool {
    match cmd {
        Command::Where { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
        | Command::Dedup { .. }
        | Command::Sample { .. }
        | Command::Reverse
        | Command::Fields { .. }
        | Command::Top { .. }
        | Command::Rare { .. } => true,
        Command::Table { fields } => !fields
            .iter()
            .any(|f| f.alias.as_deref().is_some_and(is_source_type_field_name)),
        Command::Stats { aggregations, .. }
        | Command::Chart { aggregations, .. }
        | Command::Timechart { aggregations, .. } => !aggregations.iter().any(|agg| {
            match agg.alias.as_deref() {
                Some(alias) => is_source_type_field_name(alias),
                None => agg.field.as_deref().is_some_and(is_source_type_field_name),
            }
        }),
        _ => false,
    }
}

fn native_stage_preserves_source_type(stage: &PipeStage) -> bool {
    match stage {
        PipeStage::Where(_)
        | PipeStage::Sort(_)
        | PipeStage::Head(_)
        | PipeStage::Dedup { .. }
        | PipeStage::Table(_)
        | PipeStage::DropColumns(_)
        | PipeStage::Top { .. }
        | PipeStage::Rare { .. } => true,
        PipeStage::Stats { aggs, .. } | PipeStage::Timechart { aggs, .. } => {
            !aggs.iter().any(|a| is_source_type_field_name(&a.alias))
        }
        PipeStage::Eventstats { aggs, by } => {
            by.iter().any(|b| is_source_type_field_name(b))
                && !aggs.iter().any(|a| is_source_type_field_name(&a.alias))
        }
        _ => false,
    }
}

fn stages_preserve_source_type(
    native_stages: &[PipeStage],
    duckdb_stages: &[Command],
    post_stages: &[PostPipeStage],
) -> bool {
    native_stages.iter().all(native_stage_preserves_source_type)
        && duckdb_stages.iter().all(core_cmd_preserves_source_type)
        && post_stages.iter().all(|s| match s {
            PostPipeStage::Command(c) => core_cmd_preserves_source_type(c),
            _ => false,
        })
}

fn collect_window_source_types_into(
    active_segs: &[Arc<SegmentReader>],
    active_cold: &[ColdSegmentRef],
    rbac: &RbacScope,
    source_types: &mut BTreeSet<String>,
    has_unresolved: &mut bool,
) {
    for seg in active_segs {
        let meta = seg.meta();
        if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
            continue;
        }
        if meta.source_type_ids.is_empty() {
            *has_unresolved = true;
            continue;
        }
        for &st_id in &meta.source_type_ids {
            if !rbac.allows(st_id) {
                continue;
            }
            record_observed_source_type(
                source_types,
                has_unresolved,
                meta.source_type_names.get(&st_id).map(String::as_str),
            );
        }
    }

    for cref in active_cold {
        if cref.source_type_ids.is_empty() {
            *has_unresolved = true;
            continue;
        }
        for &st_id in &cref.source_type_ids {
            if !rbac.allows(st_id) {
                continue;
            }
            record_observed_source_type(
                source_types,
                has_unresolved,
                cref.source_type_names.get(&st_id).map(String::as_str),
            );
        }
    }
}

fn collect_window_source_types(
    active_segs: &[Arc<SegmentReader>],
    active_cold: &[ColdSegmentRef],
    rbac: &RbacScope,
    force_unresolved: bool,
) -> Vec<Value> {
    let mut source_types: BTreeSet<String> = BTreeSet::new();
    let mut has_unresolved = force_unresolved;
    collect_window_source_types_into(
        active_segs,
        active_cold,
        rbac,
        &mut source_types,
        &mut has_unresolved,
    );
    build_nano_source_types_stamp(&source_types, has_unresolved)
}

fn row_concrete_source_type(row: &BTreeMap<String, Value>) -> Option<String> {
    for key in ["source_type", "metadata.log_source"] {
        if let Some(val) = lookup_row_field(row, key) {
            if let Some(st) = val.as_str() {
                let norm = st.trim().to_ascii_lowercase();
                if !norm.is_empty() && !nanosiem_core::auth::is_reserved_source_type(&norm) {
                    return Some(norm);
                }
            }
        }
    }
    None
}

/// Drop engine keys a sender put inside an event, before the engine writes its own
/// (NAN-6320 f056).
fn strip_row_engine_stamps(row: &mut BTreeMap<String, Value>) {
    if row.keys().any(|k| nanosiem_core::auth::is_engine_stamp_key(k)) {
        row.retain(|k, _| !nanosiem_core::auth::is_engine_stamp_key(k));
    }
}

fn value_has_concrete_source_type(row: &Value) -> bool {
    if let Some(arr) = row.get("_nano_source_types").and_then(Value::as_array) {
        if arr
            .iter()
            .filter_map(Value::as_str)
            .any(|s| !s.trim().is_empty())
        {
            return true;
        }
    }
    for st in [
        row.get("source_type"),
        row.get("metadata.log_source"),
        row.get("metadata").and_then(|m| m.get("log_source")),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    {
        let norm = st.trim();
        if !norm.is_empty() && !nanosiem_core::auth::is_reserved_source_type(norm) {
            return true;
        }
    }
    false
}

struct SharedScanRule<'a> {
    compiled: &'a CompiledSharedRule,
    prepared: &'a PreparedRule<'a>,
    /// Per-tick alert storm ceiling (`max_alerts_per_rule_per_tick`), used to cap materialized
    /// `AlertMode::PerEvent` sample rows at `max_alerts_per_tick + 1` instead of `scan_cap`.
    max_alerts_per_tick: usize,
    stamp_arrival_time: bool,
    /// `entity_key -> SharedAggGroupState` (count, max_ts, key_row, and observed source types)
    agg_state: HashMap<String, SharedAggGroupState>,
    /// Non-aggregated `AlertMode::Grouped` state keyed by `(entity_key, optional_bucket_start_ms)`.
    entity_groups: HashMap<(String, Option<i64>), GroupedEntityState>,
    /// Cumulative materialized sample row count across all `entity_groups` for this rule.
    grouped_sample_rows_total: usize,
    /// Cumulative estimated heap bytes of materialized sample rows across all `entity_groups`.
    grouped_sample_bytes_total: usize,
    /// Non-aggregated `AlertMode::PerEvent` bounded oldest-K max-heap (`len <= max_alerts_per_tick + 1`).
    raw_samples: BinaryHeap<PerEventSample>,
    /// Set for rules that store alerts. Asked once the rule has more matches than the limit.
    alert_lookup: Option<&'a dyn AlreadyAlerted>,
    /// Matches that already have an alert are being left out, so the oldest *new* ones are kept.
    only_new: bool,
    /// Total matched rows seen for `AlertMode::PerEvent` (up to `scan_cap`; drives both
    /// `scan_cap_truncated` and exact storm `dropped = per_event_match_count - alert_storm_cap`).
    per_event_match_count: usize,
    /// First fatal I/O / decode error encountered on any overlapping stripe (`Opus H2`):
    /// propagated as `Err(...)` so the runner NEVER advances a rule's watermark past missed data!
    read_error: Option<String>,
    /// `true` if `agg_state`, `entity_groups`, or `PerEvent` rows hit `scan_cap` (`Opus H2`).
    scan_cap_truncated: bool,
}

/// Event id of a stripe row, or an empty string.
fn stripe_event_id(batch: &StripeBatch, row: u32) -> String {
    batch
        .get_id(row as usize)
        .map(|id_bytes| uuid::Uuid::from_bytes(id_bytes).to_string())
        .or_else(|| {
            batch
                .column("id")
                .filter(|c| c.is_present(row as usize))
                .map(|c| c.value_as_string(row as usize))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default()
}

impl SharedScanRule<'_> {
    /// Which of these events already have an alert of this rule. `None` when the rule does not
    /// store alerts.
    fn already_alerted(&self, event_ids: &[&str]) -> Result<Option<Vec<bool>>> {
        let Some(lookup) = self.alert_lookup else {
            return Ok(None);
        };
        let rule = self.prepared.spec;
        let keys: Vec<AlertKey> = event_ids
            .iter()
            .map(|id| AlertKey::for_event(&rule.id, rule.tenant_id.as_deref(), id))
            .collect();
        lookup
            .already_alerted(&rule.id, &keys)
            .map_err(|e| anyhow!("{ALERT_LOOKUP_FAILED}: {e}"))
    }

    /// Called before the first match would be left out because of the limit: from here on only
    /// matches without an alert are kept (NAN-6342). Until now every match was kept, so none is
    /// lost.
    fn start_only_new(&mut self) {
        if self.only_new || self.alert_lookup.is_none() || self.read_error.is_some() {
            return;
        }
        self.only_new = true;
        if self.raw_samples.is_empty() {
            return;
        }
        let kept = std::mem::take(&mut self.raw_samples).into_vec();
        let ids: Vec<&str> = kept.iter().map(|s| s.event_id.as_str()).collect();
        match self.already_alerted(&ids) {
            Ok(None) => {
                self.raw_samples = kept.into();
                self.keep_all();
            }
            Ok(Some(known)) => {
                self.per_event_match_count -= known.iter().filter(|k| **k).count();
                self.raw_samples = kept
                    .into_iter()
                    .zip(known)
                    .filter_map(|(sample, known)| (!known).then_some(sample))
                    .collect();
            }
            Err(err) => self.read_error = Some(err.to_string()),
        }
    }

    /// The rule stores no alerts, so there is nothing to compare with.
    fn keep_all(&mut self) {
        self.alert_lookup = None;
        self.only_new = false;
    }

    fn leave_out_already_alerted(
        &mut self,
        batch: &StripeBatch,
        rows: Vec<(u32, i64)>,
    ) -> Result<Vec<(u32, i64)>> {
        if self.read_error.is_some() {
            return Ok(Vec::new());
        }
        if !self.only_new {
            return Ok(rows);
        }
        let ids: Vec<String> = rows.iter().map(|&(row, _)| stripe_event_id(batch, row)).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        let Some(known) = self.already_alerted(&ids)? else {
            self.keep_all();
            return Ok(rows);
        };
        self.per_event_match_count -= known.iter().filter(|k| **k).count();
        Ok(rows.into_iter().zip(known).filter_map(|(row, known)| (!known).then_some(row)).collect())
    }
}

fn estimate_btree_row_bytes(row: &BTreeMap<String, Value>) -> usize {
    let mut total = std::mem::size_of::<BTreeMap<String, Value>>();
    for (k, v) in row {
        total = total
            .saturating_add(48)
            .saturating_add(k.len())
            .saturating_add(std::mem::size_of::<Value>());
        if let Value::String(s) = v {
            total = total.saturating_add(s.len());
        }
    }
    total
}

struct SharedStripeView<'a> {
    batch: &'a StripeBatch,
    ocsf_version: OcsfVersion,
    class_uid: u32,
    single_source_type: Option<&'a str>,
    row_source_types: Option<&'a [String]>,
}

impl<'a> SharedStripeView<'a> {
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

    fn event_time_ms(&self, row_idx: usize) -> Option<i64> {
        self.batch
            .get_i64("_event_time_ms", row_idx)
            .or_else(|| self.batch.get_i64("event_time_ms", row_idx))
    }
}

impl StripeColumnView for SharedStripeView<'_> {
    fn scalar_value(&self, field: &str, row_idx: usize) -> String {
        if field == "class_uid" || field == "_class_uid" {
            return self.class_uid.to_string();
        }
        if field == "source_type" || field == "_source_type" {
            return self.row_source_type(row_idx).unwrap_or("").to_string();
        }
        if field == "event_time_ms" || field == "_event_time_ms" {
            if let Some(ts) = self.event_time_ms(row_idx) {
                return ts.to_string();
            }
        }
        // Arrival time is nano's own column. A field of that name inside the event is the
        // sender's and never stands in for it (NAN-6320 f126).
        if field == "ingest_time_ms" || field == "_ingest_time_ms" {
            return self
                .batch
                .get_i64("_ingest_time_ms", row_idx)
                .map(|ts| ts.to_string())
                .unwrap_or_default();
        }
        if field == "_id" {
            if let Some(id_bytes) = self.batch.get_id(row_idx) {
                return uuid::Uuid::from_bytes(id_bytes).to_string();
            }
            return self.batch.get_value_as_string("_id", row_idx);
        }
        let src = self.row_source_type(row_idx);
        let resolved = CompatAdapter::resolve_field(field, self.ocsf_version, self.class_uid, src);
        let direct = resolved.coalesce_with(src, |phys| {
            let s = self.batch.get_value_as_string(phys, row_idx);
            (!s.is_empty()).then_some(s)
        });
        if !direct.is_empty() {
            return direct;
        }
        let raw_direct = self.batch.get_value_as_string(field, row_idx);
        if !raw_direct.is_empty() {
            return raw_direct;
        }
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
        if let Some(tail_str) = self
            .batch
            .column(UNMAPPED_TAIL_COLUMN)
            .and_then(|c| c.as_str(row_idx))
        {
            if let Some(tail_json) = try_parse_json_container_str(tail_str) {
                for cand in &resolved.candidates {
                    let expand = cand.may_be_in_unmapped_tail
                        || cand.physical_path == "unmapped"
                        || cand.physical_path.starts_with("unmapped.")
                        || cand.physical_path == "ext"
                        || cand.physical_path.starts_with("ext.");
                    let vals = if let Some(bare) = cand.physical_path.strip_prefix("unmapped.") {
                        let mut v = extract_json_leaf_strings(&tail_json, bare, expand);
                        if v.is_empty() {
                            v = extract_json_leaf_strings(&tail_json, &cand.physical_path, expand);
                        }
                        v
                    } else if let Some(sr) = tail_json.get("__spilled_root__") {
                        extract_json_leaf_strings(sr, &cand.physical_path, expand)
                    } else {
                        Vec::new()
                    };
                    if !vals.is_empty() {
                        return match vals.len() {
                            1 => vals.into_iter().next().unwrap(),
                            _ => serde_json::to_string(&vals).unwrap_or_default(),
                        };
                    }
                }
            }
        }
        String::new()
    }

    fn array_len(&self, _array_path: &str, _row_idx: usize) -> usize {
        0
    }

    fn array_elem_value(
        &self,
        _array_path: &str,
        _row_idx: usize,
        _elem_idx: usize,
        _sub_field: &str,
    ) -> String {
        String::new()
    }

    fn row_matches_keyword(&self, _row_idx: usize, _predicate: &dyn Fn(&str) -> bool) -> bool {
        false
    }
}

impl CiStripeColumnView for SharedStripeView<'_> {
    fn eval_array_leaf_ci_op(
        &self,
        field: &str,
        row_idx: usize,
        op: &nano_spool::query::npl::CiOp,
    ) -> Option<bool> {
        let src = self.row_source_type(row_idx);
        let resolved = CompatAdapter::resolve_field(field, self.ocsf_version, self.class_uid, src);
        for cand in &resolved.candidates {
            let is_unmapped = cand.may_be_in_unmapped_tail
                || cand.physical_path == "unmapped"
                || cand.physical_path.starts_with("ext.");
            if !is_unmapped {
                continue;
            }
            if let Some(col) = self.batch.column(&cand.physical_path) {
                if let Some(s) = col.as_str(row_idx) {
                    if s.starts_with('[') && s.ends_with(']') {
                        if let Some(elems) = try_parse_json_primitive_array_str(s) {
                            let transformed: Vec<String> = elems
                                .into_iter()
                                .map(|e| cand.transform.apply(&e))
                                .filter(|e| !e.is_empty())
                                .collect();
                            if !transformed.is_empty() {
                                return Some(if op.is_negated_neq() {
                                    transformed.iter().all(|v| op.eval_str(v)) && op.eval_str(s)
                                } else {
                                    transformed.iter().any(|v| op.eval_str(v)) || op.eval_str(s)
                                });
                            }
                        }
                    }
                }
            }
        }
        None
    }
}

fn push_shared_physical_cols(
    logical: &str,
    seg: &SegmentReader,
    s_dir: &nano_spool::storage::StripeDirectory,
    out: &mut BTreeSet<String>,
) {
    let mut maybe_add = |p: &str| {
        if s_dir.columns.contains_key(p) {
            out.insert(p.to_string());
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
    if res.needs_unmapped_tail || res.candidates.iter().any(|c| c.may_be_in_unmapped_tail) {
        maybe_add(UNMAPPED_TAIL_COLUMN);
    }
}

fn execute_shared_stripe_scan(
    rules: &mut [SharedScanRule<'_>],
    active_segs: &[Arc<SegmentReader>],
    rbac: &RbacScope,
    union_start_ms: i64,
    union_end_ms: i64,
    scan_cap: usize,
) {
    let total_stripes: usize = active_segs.iter().map(|s| s.footer().stripes.len()).sum();
    let cache_insert = total_stripes <= nano_spool::query::STRIPE_FILTER_SCAN_RESISTANT_THRESHOLD;
    // Scan segments oldest-first so bounded `PerEvent` sample materialization (`max_alerts_per_tick + 1`)
    // captures the oldest contiguous prefix in time for accurate `alert_cap_resume_ms`.
    let mut seg_order: Vec<usize> = (0..active_segs.len()).collect();
    seg_order.sort_by_key(|&i| {
        let m = active_segs[i].meta();
        (m.min_event_time_ms, m.max_event_time_ms)
    });
    for seg_idx in seg_order {
        let seg = &active_segs[seg_idx];
        let meta = seg.meta();
        if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
            continue;
        }
        if meta.max_event_time_ms < union_start_ms || meta.min_event_time_ms > union_end_ms {
            continue;
        }
        let any_rule_overlaps_seg = rules.iter().any(|r| {
            r.read_error.is_none()
                && !(!r.compiled.aggregated
                    && r.prepared.spec.alert_mode == AlertMode::PerEvent
                    && r.scan_cap_truncated)
                && meta.max_event_time_ms >= r.compiled.window_start_ms
                && meta.min_event_time_ms <= r.compiled.window_end_ms
        });
        if !any_rule_overlaps_seg {
            continue;
        }
        let names = seg.source_type_names();
        // `shredded_unmapped` is computed segment-wide by `dremel.rs`: if ANY stripe in this
        // segment has shredded `unmapped._nano_replay`, then NO row in ANY stripe of this segment
        // can have a truthy `_nano_replay` spilled into Zone-3 `unmapped_tail` (`FP-8`).
        let seg_has_shredded_replay = seg
            .footer()
            .stripes
            .iter()
            .any(|s| s.columns.contains_key(NANO_REPLAY_FIELD));

        for s_dir in &seg.footer().stripes {
            if s_dir.max_event_time_ms < union_start_ms || s_dir.min_event_time_ms > union_end_ms {
                continue;
            }
            // Per-rule `[rule_start_ms, rule_end_ms]` stripe pruning inside the union scan (`FP-8`).
            let time_overlapping_indices: Vec<usize> = rules
                .iter()
                .enumerate()
                .filter(|(_, r)| {
                    r.read_error.is_none()
                        && !(!r.compiled.aggregated
                            && r.prepared.spec.alert_mode == AlertMode::PerEvent
                            && r.scan_cap_truncated)
                        && s_dir.max_event_time_ms >= r.compiled.window_start_ms
                        && s_dir.min_event_time_ms <= r.compiled.window_end_ms
                })
                .map(|(i, _)| i)
                .collect();
            if time_overlapping_indices.is_empty() {
                continue;
            }

            // Shared RBAC active row computation ONCE per stripe across all rules in the group!
            let rbac_rows: Option<Vec<u32>> = if rbac.allowed_source_type_ids.is_none()
                && rbac.denied_source_type_ids.is_empty()
            {
                None
            } else if !s_dir.source_type_ids.is_empty()
                && s_dir.source_type_ids.iter().all(|&id| rbac.allows(id))
            {
                None
            } else {
                let mut rows = Vec::new();
                for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                    if rbac.allows(st_id) {
                        rows.extend(start..end);
                    }
                }
                if rows.is_empty() {
                    continue;
                }
                Some(rows)
            };

            // Zero-I/O per-stripe `id_filter` pruning for `_id` / pure `uid_eq_id` `metadata.uid`
            // rules (`NAN-6526`) BEFORE reading `StripeFilters`!
            let seg_may_spill = seg.may_have_spilled_root_columns();
            let id_surviving_indices: Vec<usize> = time_overlapping_indices
                .into_iter()
                .filter(|&i| {
                    rules[i]
                        .compiled
                        .compiled_filter
                        .pruning_compiled()
                        .may_match_stripe_id_filter_zero_io(seg, s_dir, seg_may_spill)
                })
                .collect();
            if id_surviving_indices.is_empty() {
                continue;
            }

            // Read stripe BinaryFuse8 filter ONCE and prune all non-matching rules in the group!
            // Scan-resistant (`cache_insert = false`) when scanning >256 stripes so wide catch-up
            // sweeps never thrash the global byte-bounded StripeFilters LRU cache.
            // P1-21: Always use schema-guarded pruning (`may_match_stripe_with_schema_for_segment`)
            // + `id_filter` mixed-stripe pruning (`NAN-6526`) so nested JSON object key predicates
            // and `metadata.uid` lookups maintain 0% FN!
            let trigram_ver = seg.trigram_index_version();
            let candidate_indices: Vec<usize> =
                match seg.read_stripe_filters_with_policy(s_dir.stripe_idx, cache_insert) {
                    Ok(filters) => id_surviving_indices
                        .into_iter()
                        .filter(|&i| {
                            let cf = &rules[i].compiled.compiled_filter;
                            cf.may_match_stripe_with_schema_for_segment(
                                s_dir,
                                &filters,
                                trigram_ver,
                                seg_may_spill,
                            ) && cf.pruning_compiled().may_match_stripe_id_filter_with_filters(
                                seg,
                                s_dir,
                                &filters,
                                seg_may_spill,
                            )
                        })
                        .collect(),
                    Err(_) => id_surviving_indices,
                };
            if candidate_indices.is_empty() {
                continue;
            }

            // P1-21: Detect any candidate rule whose filter references a nested object container,
            // array, `_json_meta`, or spilled-root field that exact-column projection cannot
            // reconstruct; evaluate those rules via streaming full-row JSON fallback instead of
            // `SharedStripeView` narrow scalar lookup!
            let full_row_filter_rules: HashSet<usize> = candidate_indices
                .iter()
                .copied()
                .filter(|&ci| {
                    nano_spool::query::gear1::filter_needs_full_row_eval(
                        &rules[ci].compiled.compiled_filter,
                        seg,
                        s_dir,
                    )
                })
                .collect();

            // Collect union of physical filter + group-by columns ONLY for surviving candidate rules,
            // plus shredded `unmapped._nano_replay` if present. Deliberately OMIT Zone-3
            // `unmapped_tail` here (`FP-8`): we only load `unmapped_tail` lazily if a rule actually
            // matches >= 1 row AND this segment did not shred `unmapped._nano_replay`!
            let stripe_meta_has_all_sources = (s_dir.source_type_ids.len() == 1
                && names
                    .get(&s_dir.source_type_ids[0])
                    .is_some_and(|s| !s.trim().is_empty()))
                || (!s_dir.id_ranges.is_empty()
                    && s_dir.id_ranges.iter().all(|(st_id, _, _, _, _)| {
                        names.get(st_id).is_some_and(|s| !s.trim().is_empty())
                    }));
            let mut phys_cols: BTreeSet<String> = BTreeSet::new();
            push_shared_physical_cols("event_time_ms", seg, s_dir, &mut phys_cols);
            if !stripe_meta_has_all_sources {
                push_shared_physical_cols("source_type", seg, s_dir, &mut phys_cols);
                push_shared_physical_cols("metadata.log_source", seg, s_dir, &mut phys_cols);
            }
            if s_dir.columns.contains_key(NANO_REPLAY_FIELD) {
                phys_cols.insert(NANO_REPLAY_FIELD.to_string());
            }
            for &ci in &candidate_indices {
                if !full_row_filter_rules.contains(&ci) {
                    for f in rules[ci].compiled.compiled_filter.referenced_scalar_fields() {
                        push_shared_physical_cols(&f, seg, s_dir, &mut phys_cols);
                    }
                }
                for g in &rules[ci].compiled.group_keys {
                    push_shared_physical_cols(g, seg, s_dir, &mut phys_cols);
                }
            }
            let refs: Vec<&str> = phys_cols.iter().map(String::as_str).collect();
            #[cfg(test)]
            count_shared_scan(rules, 1, 0);
            let batch = match seg.read_stripe_columns(s_dir.stripe_idx, &refs) {
                Ok(b) => b,
                Err(e) => {
                    // Opus H2: NEVER swallow stripe read errors! Mark every overlapping candidate
                    // rule failed so the runner holds its watermark and retries on the next tick.
                    let msg = format!(
                        "shared stripe scan failed reading segment {} stripe {}: {e}",
                        meta.segment_id, s_dir.stripe_idx
                    );
                    for &ci in &candidate_indices {
                        if rules[ci].read_error.is_none() {
                            rules[ci].read_error = Some(msg.clone());
                        }
                    }
                    continue;
                }
            };

            // W10-P1-6: Exclude shredded `unmapped._nano_replay == true` rows BEFORE rule eval.
            let effective_rows: Option<Vec<u32>> = if batch.columns.contains_key(NANO_REPLAY_FIELD) {
                let filtered: Vec<u32> = match &rbac_rows {
                    Some(rows) => rows
                        .iter()
                        .copied()
                        .filter(|&r| !is_stripe_row_nano_replay(&batch, r as usize))
                        .collect(),
                    None => (0..s_dir.row_count)
                        .filter(|&r| !is_stripe_row_nano_replay(&batch, r as usize))
                        .collect(),
                };
                if filtered.is_empty() {
                    continue;
                }
                Some(filtered)
            } else {
                rbac_rows
            };

            let (single_st, row_sts): (Option<&str>, Option<Vec<String>>) =
                if s_dir.source_type_ids.len() == 1 {
                    (names.get(&s_dir.source_type_ids[0]).map(String::as_str), None)
                } else if !s_dir.id_ranges.is_empty() {
                    let mut arr = vec![String::new(); s_dir.row_count as usize];
                    for &(st_id, start, end, _, _) in &s_dir.id_ranges {
                        if let Some(name) = names.get(&st_id) {
                            let hi = (end as usize).min(arr.len());
                            for slot in arr.iter_mut().take(hi).skip(start as usize) {
                                *slot = name.clone();
                            }
                        }
                    }
                    (None, Some(arr))
                } else {
                    (None, None)
                };

            let view = SharedStripeView {
                batch: &batch,
                ocsf_version: seg.ocsf_version(),
                class_uid: seg.class_uid(),
                single_source_type: single_st,
                row_source_types: row_sts.as_deref(),
            };

            // Phase 1: Evaluate every surviving rule against the SAME decompressed stripe batch
            // (or via streaming full-row JSON fallback when `full_row_filter_rules` contains `ci`,
            // P1-21), applying exact per-rule `[rule.window_start_ms, rule.window_end_ms]` filtering.
            let mut rule_hits: Vec<(usize, Vec<u32>)> = Vec::new();
            for &ci in &candidate_indices {
                let mut hits = if full_row_filter_rules.contains(&ci) {
                    match nano_spool::query::gear1::eval_stripe_json_fallback_row_by_row(
                        seg,
                        s_dir,
                        &rules[ci].compiled.compiled_filter,
                        effective_rows.as_deref(),
                        None,
                    ) {
                        Ok(h) => h,
                        Err(e) => {
                            let msg = format!(
                                "shared stripe full-row scan failed reading segment {} stripe {}: {e}",
                                meta.segment_id, s_dir.stripe_idx
                            );
                            if rules[ci].read_error.is_none() {
                                rules[ci].read_error = Some(msg);
                            }
                            continue;
                        }
                    }
                } else {
                    rules[ci].compiled.compiled_filter.eval_stripe(
                        &view,
                        s_dir.row_count as usize,
                        effective_rows.as_deref(),
                    )
                };
                let r_start = rules[ci].compiled.window_start_ms;
                let r_end = rules[ci].compiled.window_end_ms;
                if !hits.is_empty()
                    && (s_dir.min_event_time_ms < r_start || s_dir.max_event_time_ms > r_end)
                {
                    hits.retain(|&r| {
                        view.event_time_ms(r as usize)
                            .is_some_and(|ts| ts >= r_start && ts <= r_end)
                    });
                }
                if !hits.is_empty() {
                    rule_hits.push((ci, hits));
                }
            }
            if rule_hits.is_empty() {
                continue;
            }

            // Phase 2 (`FP-8` + `W10-P1-6`): ONLY when >= 1 rule actually matched rows in this
            // stripe AND `_nano_replay` was NOT shredded on this segment AND `unmapped_tail`
            // exists, lazily load Zone-3 `unmapped_tail` and drop any matched row stamped
            // `_nano_replay == true`. On 99.9% of stripes (0 matches or shredded replay),
            // Zone-3 `unmapped_tail` is NEVER fetched or decompressed!
            if !seg_has_shredded_replay && s_dir.columns.contains_key(UNMAPPED_TAIL_COL) {
                #[cfg(test)]
                count_shared_scan(rules, 0, 1);
                let tail_batch = match seg.read_stripe_columns(s_dir.stripe_idx, &[UNMAPPED_TAIL_COL]) {
                    Ok(b) => b,
                    Err(e) => {
                        // Opus H2: fail closed on watermark advancement — mark every matched rule
                        // in this stripe as `Err` so the window is retried rather than advancing
                        // past missed detections!
                        let msg = format!(
                            "shared stripe scan failed reading unmapped_tail for segment {} stripe {}: {e}",
                            meta.segment_id, s_dir.stripe_idx
                        );
                        for &(ci, _) in &rule_hits {
                            if rules[ci].read_error.is_none() {
                                rules[ci].read_error = Some(msg.clone());
                            }
                        }
                        continue;
                    }
                };
                let mut replay_verdict: HashMap<u32, bool> = HashMap::new();
                for (_, hits) in &mut rule_hits {
                    hits.retain(|&r| {
                        let is_replay = *replay_verdict
                            .entry(r)
                            .or_insert_with(|| is_stripe_row_nano_replay(&tail_batch, r as usize));
                        !is_replay
                    });
                }
                rule_hits.retain(|(_, hits)| !hits.is_empty());
                if rule_hits.is_empty() {
                    continue;
                }
            }

            // Accumulate surviving non-replay hits into per-rule agg/raw state.
            let mut raw_grouped_hits: Vec<(usize, Vec<u32>)> = Vec::new();
            let mut raw_per_event_hits: Vec<(usize, Vec<(u32, i64)>)> = Vec::new();
            for (ci, hits) in rule_hits {
                let rule = &mut rules[ci];
                if rule.compiled.aggregated {
                    let fallback_ts = rule.compiled.window_end_ms;
                    let needs_full_group_keys = rule.compiled.group_keys.iter().any(|g| {
                        nano_spool::query::gear1::stripe_field_needs_full_row_eval(g, seg, s_dir)
                    });
                    let full_group_vals = if needs_full_group_keys {
                        match nano_spool::query::gear1::eval_stripe_extract_row_fields_json_fallback(
                            seg,
                            s_dir,
                            &hits,
                            &rule.compiled.group_keys,
                        ) {
                            Ok(m) => Some(m),
                            Err(e) => {
                                if rule.read_error.is_none() {
                                    rule.read_error = Some(format!(
                                        "shared stripe group-key full-row extract failed for segment {} stripe {}: {e}",
                                        meta.segment_id, s_dir.stripe_idx
                                    ));
                                }
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    for &r in &hits {
                        let ts = view.event_time_ms(r as usize).unwrap_or(fallback_ts);
                        let row_st = observed_stripe_row_source_type(&view, r as usize);
                        let mut key_row: BTreeMap<String, Value> = BTreeMap::new();
                        for g in &rule.compiled.group_keys {
                            let v = if let Some(ref fm) = full_group_vals {
                                fm.get(&r)
                                    .and_then(|m| m.get(g))
                                    .cloned()
                                    .unwrap_or_default()
                            } else {
                                view.scalar_value(g, r as usize)
                            };
                            if !v.is_empty() {
                                key_row.insert(g.clone(), Value::String(v));
                            }
                        }
                        let entity_key = build_entity_key(&key_row, &rule.compiled.group_keys);
                        if let Some(entry) = rule.agg_state.get_mut(&entity_key) {
                            entry.match_count += 1;
                            if ts > entry.max_event_time_ms {
                                entry.max_event_time_ms = ts;
                            }
                            record_observed_source_type(
                                &mut entry.source_types,
                                &mut entry.has_unresolved_source,
                                row_st,
                            );
                        } else if rule.agg_state.len() >= scan_cap {
                            rule.scan_cap_truncated = true;
                        } else {
                            let mut state = SharedAggGroupState {
                                match_count: 1,
                                max_event_time_ms: ts,
                                key_row,
                                source_types: BTreeSet::new(),
                                has_unresolved_source: false,
                            };
                            record_observed_source_type(
                                &mut state.source_types,
                                &mut state.has_unresolved_source,
                                row_st,
                            );
                            rule.agg_state.insert(entity_key, state);
                        }
                    }
                } else if rule.prepared.spec.alert_mode == AlertMode::PerEvent {
                    let sample_cap = rule.max_alerts_per_tick.saturating_add(1).min(scan_cap);
                    let fallback_ts = rule.compiled.window_end_ms;
                    if rule.per_event_match_count + hits.len() > rule.max_alerts_per_tick {
                        rule.start_only_new();
                    }
                    let heap_full = rule.raw_samples.len() >= sample_cap;
                    let heap_max_ts = rule.raw_samples.peek().map(|top| top.event_time_ms);
                    let mut candidate_hits: Vec<(u32, i64)> = Vec::new();
                    for r in hits {
                        // Matches that already alerted are taken off the count below, once
                        // their ids are read.
                        if rule.per_event_match_count >= scan_cap && (!rule.only_new || heap_full) {
                            rule.scan_cap_truncated = true;
                            break;
                        }
                        rule.per_event_match_count += 1;
                        if sample_cap == 0 {
                            continue;
                        }
                        let ts = view.event_time_ms(r as usize).unwrap_or(fallback_ts);
                        if !heap_full || heap_max_ts.is_some_and(|max_ts| ts <= max_ts) {
                            candidate_hits.push((r, ts));
                        }
                    }
                    if !candidate_hits.is_empty() {
                        candidate_hits.sort_unstable_by_key(|&(_, ts)| ts);
                        if candidate_hits.len() > sample_cap && !rule.only_new {
                            // Keep all hits up to and including the `sample_cap`-th timestamp so
                            // ties at the cutoff millisecond resolve cleanly on `(ts, event_id)`.
                            let cutoff_ts = candidate_hits[sample_cap - 1].1;
                            let keep_len =
                                candidate_hits.partition_point(|&(_, ts)| ts <= cutoff_ts);
                            candidate_hits.truncate(keep_len);
                        }
                        raw_per_event_hits.push((ci, candidate_hits));
                    }
                } else {
                    raw_grouped_hits.push((ci, hits));
                }
            }

            // For non-aggregated `AlertMode::Grouped` rules that actually matched rows in this
            // stripe, lazily read ONLY the entity-resolution columns first so we accurately group
            // every hit per entity (and optional `dedup_bucket_secs` bucket) without materializing
            // `all_cols` for noisy entities that already have `RAW_SAMPLE_LIMIT` samples!
            let mut raw_grouped_sample_hits: Vec<(usize, Vec<(u32, String, Option<i64>)>)> =
                Vec::new();
            if !raw_grouped_hits.is_empty() {
                let profile = OcsfProfile::new();
                let mut entity_cols: BTreeSet<String> = BTreeSet::new();
                push_shared_physical_cols("event_time_ms", seg, s_dir, &mut entity_cols);
                if !stripe_meta_has_all_sources {
                    push_shared_physical_cols("source_type", seg, s_dir, &mut entity_cols);
                    push_shared_physical_cols("metadata.log_source", seg, s_dir, &mut entity_cols);
                }
                for &(_, field) in profile.entity_extraction_order() {
                    push_shared_physical_cols(field, seg, s_dir, &mut entity_cols);
                }
                for &(ci, _) in &raw_grouped_hits {
                    for g in &rules[ci].compiled.group_keys {
                        push_shared_physical_cols(g, seg, s_dir, &mut entity_cols);
                    }
                    if let Some(rf) = rules[ci]
                        .prepared
                        .spec
                        .risk_entity_field
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        push_shared_physical_cols(rf, seg, s_dir, &mut entity_cols);
                        let mapped = map_udm_to_ocsf_field_for_class(
                            rf,
                            rules[ci].prepared.effective_class_uid,
                        );
                        push_shared_physical_cols(mapped.as_ref(), seg, s_dir, &mut entity_cols);
                    }
                }
                let entity_refs: Vec<&str> = entity_cols.iter().map(String::as_str).collect();
                match seg.read_stripe_columns(s_dir.stripe_idx, &entity_refs) {
                    Ok(entity_batch) => {
                        let entity_view = SharedStripeView {
                            batch: &entity_batch,
                            ocsf_version: seg.ocsf_version(),
                            class_uid: seg.class_uid(),
                            single_source_type: single_st,
                            row_source_types: row_sts.as_deref(),
                        };
                        for (ci, hits) in raw_grouped_hits {
                            let rule = &mut rules[ci];
                            let bucket_ms = rule
                                .prepared
                                .spec
                                .dedup_bucket_secs
                                .filter(|&s| s > 0)
                                .map(|s| (s as i64).saturating_mul(1_000));
                            let fallback_ts = rule.compiled.window_end_ms;
                            let mut to_materialize: Vec<(u32, String, Option<i64>)> = Vec::new();
                            let mut pending_sample_counts: HashMap<(String, Option<i64>), usize> =
                                HashMap::new();
                            let mut pending_total_samples: usize = 0;
                            let bytes_budget_open = rule.grouped_sample_bytes_total
                                < MAX_SHARED_RULE_GROUPED_SAMPLE_BYTES;
                            let first_sample_ceiling_open = rule.grouped_sample_bytes_total
                                < MAX_SHARED_RULE_GROUPED_FIRST_SAMPLE_BYTES;
                            let risk_entity_fields: Vec<String> = if rule.compiled.group_keys.is_empty() {
                                if let Some(rf) = rule
                                    .prepared
                                    .spec
                                    .risk_entity_field
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                {
                                    let mut fs = vec![rf.to_string()];
                                    let mapped = map_udm_to_ocsf_field_for_class(
                                        rf,
                                        rule.prepared.effective_class_uid,
                                    );
                                    if mapped.as_ref() != rf {
                                        fs.push(mapped.into_owned());
                                    }
                                    fs
                                } else {
                                    Vec::new()
                                }
                            } else {
                                Vec::new()
                            };
                            let full_eval_fields: Vec<String> = if !rule.compiled.group_keys.is_empty() {
                                rule.compiled.group_keys.clone()
                            } else {
                                risk_entity_fields
                            };
                            let needs_full_group_keys = !full_eval_fields.is_empty()
                                && full_eval_fields.iter().any(|g| {
                                    nano_spool::query::gear1::stripe_field_needs_full_row_eval(
                                        g, seg, s_dir,
                                    )
                                });
                            let full_group_vals = if needs_full_group_keys {
                                match nano_spool::query::gear1::eval_stripe_extract_row_fields_json_fallback(
                                    seg,
                                    s_dir,
                                    &hits,
                                    &full_eval_fields,
                                ) {
                                    Ok(m) => Some(m),
                                    Err(e) => {
                                        if rule.read_error.is_none() {
                                            rule.read_error = Some(format!(
                                                "shared stripe grouped entity full-row extract failed for segment {} stripe {}: {e}",
                                                meta.segment_id, s_dir.stripe_idx
                                            ));
                                        }
                                        continue;
                                    }
                                }
                            } else {
                                None
                            };
                            for r in hits {
                                let ts = entity_view.event_time_ms(r as usize);
                                let row_st =
                                    observed_stripe_row_source_type(&entity_view, r as usize);
                                let entity_key = if !rule.compiled.group_keys.is_empty() {
                                    let mut key_row: BTreeMap<String, Value> = BTreeMap::new();
                                    for g in &rule.compiled.group_keys {
                                        let v = if let Some(ref fm) = full_group_vals {
                                            fm.get(&r)
                                                .and_then(|m| m.get(g))
                                                .cloned()
                                                .unwrap_or_default()
                                        } else {
                                            entity_view.scalar_value(g, r as usize)
                                        };
                                        if !v.is_empty() {
                                            key_row.insert(g.clone(), Value::String(v));
                                        }
                                    }
                                    build_entity_key(&key_row, &rule.compiled.group_keys)
                                } else {
                                    let pre_extracted = full_group_vals.as_ref().and_then(|fm| fm.get(&r));
                                    infer_stripe_row_entity_key(
                                        &entity_view,
                                        r as usize,
                                        rule.prepared.spec.risk_entity_field.as_deref(),
                                        rule.prepared.effective_class_uid,
                                        &profile,
                                        pre_extracted,
                                    )
                                };
                                let bkt = bucket_ms
                                    .map(|b| bucket_floor_ms(ts.unwrap_or(fallback_ts), b));
                                let gkey = (entity_key.clone(), bkt);
                                let total_budget_open = bytes_budget_open
                                    && rule
                                        .grouped_sample_rows_total
                                        .saturating_add(pending_total_samples)
                                        < MAX_SHARED_RULE_GROUPED_SAMPLE_ROWS;
                                let needs_sample = if let Some(entry) =
                                    rule.entity_groups.get_mut(&gkey)
                                {
                                    entry.match_count = entry.match_count.saturating_add(1);
                                    if let Some(t) = ts {
                                        entry.max_event_time_ms =
                                            Some(match entry.max_event_time_ms {
                                                Some(prev) => prev.max(t),
                                                None => t,
                                            });
                                    }
                                    record_observed_source_type(
                                        &mut entry.source_types,
                                        &mut entry.has_unresolved_source,
                                        row_st,
                                    );
                                    let planned =
                                        *pending_sample_counts.get(&gkey).unwrap_or(&0);
                                    let existing_plus_planned = entry.samples.len() + planned;
                                    // Always capture sample #1 for an entity group (subject only to
                                    // the extreme first-sample byte ceiling); apply the shared
                                    // sample budget only to additional samples `2..=RAW_SAMPLE_LIMIT`.
                                    if existing_plus_planned == 0 {
                                        first_sample_ceiling_open
                                    } else {
                                        total_budget_open
                                            && existing_plus_planned < RAW_SAMPLE_LIMIT
                                    }
                                } else if rule.entity_groups.len() >= scan_cap {
                                    rule.scan_cap_truncated = true;
                                    false
                                } else {
                                    let mut state = GroupedEntityState {
                                        match_count: 1,
                                        max_event_time_ms: ts,
                                        samples: Vec::new(),
                                        source_types: BTreeSet::new(),
                                        has_unresolved_source: false,
                                    };
                                    record_observed_source_type(
                                        &mut state.source_types,
                                        &mut state.has_unresolved_source,
                                        row_st,
                                    );
                                    rule.entity_groups.insert(gkey.clone(), state);
                                    first_sample_ceiling_open
                                };
                                if needs_sample {
                                    *pending_sample_counts.entry(gkey).or_insert(0) += 1;
                                    pending_total_samples += 1;
                                    to_materialize.push((r, entity_key, bkt));
                                }
                            }
                            if !to_materialize.is_empty() {
                                raw_grouped_sample_hits.push((ci, to_materialize));
                            }
                        }
                    }
                    Err(e) => {
                        let msg = format!(
                            "shared stripe scan failed reading entity columns for segment {} stripe {}: {e}",
                            meta.segment_id, s_dir.stripe_idx
                        );
                        for (ci, _) in raw_grouped_hits {
                            if rules[ci].read_error.is_none() {
                                rules[ci].read_error = Some(msg.clone());
                            }
                        }
                    }
                }
            }

            // Lazy full-row materialization ONLY for raw rules that actually need sample/PerEvent
            // rows in this stripe!
            if !raw_grouped_sample_hits.is_empty() || !raw_per_event_hits.is_empty() {
                let all_cols: Vec<&str> = s_dir
                    .columns
                    .keys()
                    .filter(|k| k.as_str() != "_json_meta")
                    .map(String::as_str)
                    .collect();
                match seg.read_stripe_columns(s_dir.stripe_idx, &all_cols) {
                    Ok(full_batch) => {
                        let full_view = SharedStripeView {
                            batch: &full_batch,
                            ocsf_version: seg.ocsf_version(),
                            class_uid: seg.class_uid(),
                            single_source_type: single_st,
                            row_source_types: row_sts.as_deref(),
                        };
                        let materialize_row = |r: u32, stamp_arrival: bool| -> BTreeMap<String, Value> {
                            let mut row = BTreeMap::new();
                            if stamp_arrival {
                                let arrived = full_batch.get_i64("_ingest_time_ms", r as usize);
                                for (stamp, ms) in [
                                    (LATE_EVENT_TIME_STAMP, full_view.event_time_ms(r as usize)),
                                    (LATE_EVENT_ARRIVED_STAMP, arrived),
                                ] {
                                    if let Some(ms) = ms {
                                        row.insert(stamp.to_string(), json!(ms));
                                    }
                                }
                            }
                            if let Some(ts) = full_view.event_time_ms(r as usize) {
                                row.insert("event_time_ms".to_string(), json!(ts));
                            }
                            row.insert("class_uid".to_string(), json!(seg.class_uid()));
                            if let Some(st) = full_view.row_source_type(r as usize) {
                                row.insert("source_type".to_string(), json!(st));
                            }
                            if let Some(id_bytes) = full_batch.get_id(r as usize) {
                                row.insert(
                                    "_id".to_string(),
                                    json!(uuid::Uuid::from_bytes(id_bytes).to_string()),
                                );
                            }
                            for (cname, cdata) in &full_batch.columns {
                                if cname.starts_with('_') {
                                    continue;
                                }
                                if cdata.is_present(r as usize) {
                                    let s = cdata.value_as_string(r as usize);
                                    if !s.is_empty() {
                                        row.insert(cname.clone(), Value::String(s));
                                    }
                                }
                            }
                            row
                        };
                        for (ci, sample_rows) in raw_grouped_sample_hits {
                            let rule = &mut rules[ci];
                            for (r, entity_key, bkt) in sample_rows {
                                let Some(entry) =
                                    rule.entity_groups.get_mut(&(entity_key, bkt))
                                else {
                                    continue;
                                };
                                let is_first_sample = entry.samples.is_empty();
                                if is_first_sample {
                                    if rule.grouped_sample_bytes_total
                                        >= MAX_SHARED_RULE_GROUPED_FIRST_SAMPLE_BYTES
                                    {
                                        continue;
                                    }
                                } else if entry.samples.len() >= RAW_SAMPLE_LIMIT
                                    || rule.grouped_sample_rows_total
                                        >= MAX_SHARED_RULE_GROUPED_SAMPLE_ROWS
                                    || rule.grouped_sample_bytes_total
                                        >= MAX_SHARED_RULE_GROUPED_SAMPLE_BYTES
                                {
                                    continue;
                                }
                                let row = materialize_row(r, rule.stamp_arrival_time);
                                let row_bytes = estimate_btree_row_bytes(&row);
                                if !is_first_sample
                                    && rule.grouped_sample_rows_total > 0
                                    && rule
                                        .grouped_sample_bytes_total
                                        .saturating_add(row_bytes)
                                        > MAX_SHARED_RULE_GROUPED_SAMPLE_BYTES
                                {
                                    rule.grouped_sample_bytes_total = rule
                                        .grouped_sample_bytes_total
                                        .max(MAX_SHARED_RULE_GROUPED_SAMPLE_BYTES);
                                    continue;
                                }
                                if is_first_sample
                                    && rule.grouped_sample_rows_total > 0
                                    && rule
                                        .grouped_sample_bytes_total
                                        .saturating_add(row_bytes)
                                        > MAX_SHARED_RULE_GROUPED_FIRST_SAMPLE_BYTES
                                {
                                    rule.grouped_sample_bytes_total =
                                        MAX_SHARED_RULE_GROUPED_FIRST_SAMPLE_BYTES;
                                    continue;
                                }
                                rule.grouped_sample_rows_total += 1;
                                rule.grouped_sample_bytes_total = rule
                                    .grouped_sample_bytes_total
                                    .saturating_add(row_bytes);
                                entry.samples.push(row);
                            }
                        }
                        for (ci, sample_rows) in raw_per_event_hits {
                            let rule = &mut rules[ci];
                            let sample_cap =
                                rule.max_alerts_per_tick.saturating_add(1).min(scan_cap);
                            if sample_cap == 0 {
                                continue;
                            }
                            let sample_rows = match rule.leave_out_already_alerted(&full_batch, sample_rows) {
                                Ok(rows) => rows,
                                Err(err) => {
                                    rule.read_error.get_or_insert(err.to_string());
                                    continue;
                                }
                            };
                            for (r, ts) in sample_rows {
                                if rule.raw_samples.len() >= sample_cap {
                                    if let Some(top) = rule.raw_samples.peek() {
                                        if ts > top.event_time_ms {
                                            // `sample_rows` is sorted ascending by `ts`, so no
                                            // later row in this stripe can enter the heap.
                                            break;
                                        }
                                    }
                                }
                                let event_id = stripe_event_id(&full_batch, r);
                                let should_insert = if rule.raw_samples.len() < sample_cap {
                                    true
                                } else if let Some(top) = rule.raw_samples.peek() {
                                    (ts, event_id.as_str())
                                        < (top.event_time_ms, top.event_id.as_str())
                                } else {
                                    false
                                };
                                if should_insert {
                                    let row = materialize_row(r, rule.stamp_arrival_time);
                                    if rule.raw_samples.len() >= sample_cap {
                                        rule.raw_samples.pop();
                                    }
                                    rule.raw_samples.push(PerEventSample {
                                        event_time_ms: ts,
                                        event_id,
                                        row,
                                    });
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let msg = format!(
                            "shared stripe scan failed reading raw sample columns for segment {} stripe {}: {e}",
                            meta.segment_id, s_dir.stripe_idx
                        );
                        for (ci, _) in raw_grouped_sample_hits {
                            if rules[ci].read_error.is_none() {
                                rules[ci].read_error = Some(msg.clone());
                            }
                        }
                        for (ci, _) in raw_per_event_hits {
                            if rules[ci].read_error.is_none() {
                                rules[ci].read_error = Some(msg.clone());
                            }
                        }
                    }
                }
            }
        }
    }
}

fn infer_stripe_row_entity_key(
    view: &SharedStripeView<'_>,
    row_idx: usize,
    risk_entity_field: Option<&str>,
    class_uid_hint: Option<u32>,
    profile: &OcsfProfile,
    pre_extracted: Option<&BTreeMap<String, String>>,
) -> String {
    if let Some(raw_field) = risk_entity_field
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(val) = pre_extracted
            .and_then(|m| m.get(raw_field))
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
        {
            return format!("{raw_field}={val}");
        }
        let direct = view.scalar_value(raw_field, row_idx);
        if !direct.is_empty() && !direct.eq_ignore_ascii_case("unknown") {
            return format!("{raw_field}={direct}");
        }
        let mapped = map_udm_to_ocsf_field_for_class(raw_field, class_uid_hint);
        if mapped.as_ref() != raw_field {
            if let Some(val) = pre_extracted
                .and_then(|m| m.get(mapped.as_ref()))
                .map(String::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("unknown"))
            {
                return format!("{raw_field}={val}");
            }
            let val = view.scalar_value(mapped.as_ref(), row_idx);
            if !val.is_empty() && !val.eq_ignore_ascii_case("unknown") {
                return format!("{raw_field}={val}");
            }
        }
    }
    for &(_role, field) in profile.entity_extraction_order() {
        let val = view.scalar_value(field, row_idx);
        if !val.is_empty() && !val.eq_ignore_ascii_case("unknown") {
            return format!("{field}={val}");
        }
    }
    "__global__".to_string()
}

fn finalize_shared_rule_alerts(
    sr: SharedScanRule<'_>,
    fixed_bucket_start_ms: Option<i64>,
    is_late_arrival_backcheck: bool,
) -> (usize, Vec<NanoDetectionAlert>) {
    let window_start_ms = sr.compiled.window_start_ms;
    let window_end_ms = sr.compiled.window_end_ms;
    let rule = sr.prepared.spec;
    let min_threshold = rule.threshold.max(1);
    let mut alerts = Vec::new();

    if sr.compiled.aggregated {
        let mut entries: Vec<(String, SharedAggGroupState)> =
            sr.agg_state.into_iter().collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (entity_key, state) in entries {
            if state.match_count < min_threshold {
                continue;
            }
            let mut row = state.key_row;
            row.insert(sr.compiled.count_alias.clone(), json!(state.match_count));
            let source_stamp =
                build_nano_source_types_stamp(&state.source_types, state.has_unresolved_source);
            row.insert("_nano_source_types".to_string(), Value::Array(source_stamp));
            let anchor_ts = if state.max_event_time_ms == i64::MIN {
                window_end_ms
            } else {
                state.max_event_time_ms
            };
            let bucket_start_ms = fixed_bucket_start_ms
                .unwrap_or_else(|| bucket_floor_ms(anchor_ts, sr.prepared.lookback_ms));
            let dedup_hash = compute_alert_dedup_hash(
                &rule.id,
                rule.tenant_id.as_deref(),
                &entity_key,
                bucket_start_ms,
            );
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                tenant_id: rule.tenant_id.clone(),
                severity: rule.severity.clone(),
                entity_key,
                match_count: state.match_count,
                window_start_ms,
                window_end_ms,
                window_bucket_start_ms: bucket_start_ms,
                dedup_hash,
                is_late_arrival_backcheck,
                matched_rows: vec![Value::Object(row.into_iter().collect())],
                scan_truncated: false,
            });
        }
    } else if rule.alert_mode == AlertMode::PerEvent {
        // Max-heap `into_sorted_vec()` drains in ascending `(event_time_ms, event_id)` order
        // (oldest first), preserving exact oldest-K prefix semantics for `alert_cap_resume_ms`.
        let rows: Vec<BTreeMap<String, Value>> = sr
            .raw_samples
            .into_sorted_vec()
            .into_iter()
            .map(|sample| sample.row)
            .collect();
        for mut row in rows {
            row.remove(INTERNAL_MAX_TS_COL);
            let row_ts = extract_row_timestamp_ms(&row).unwrap_or(window_end_ms);
            let bucket_start_ms = fixed_bucket_start_ms
                .unwrap_or_else(|| bucket_floor_ms(row_ts, sr.prepared.lookback_ms));
            let entity_key = if !sr.compiled.group_keys.is_empty() {
                build_entity_key(&row, &sr.compiled.group_keys)
            } else {
                infer_row_entity_key(
                    &row,
                    rule.risk_entity_field.as_deref(),
                    sr.prepared.effective_class_uid,
                )
            };
            let event_id = extract_row_event_id(&row);
            let dedup_hash = compute_per_event_alert_dedup_hash(
                &rule.id,
                rule.tenant_id.as_deref(),
                event_id.as_deref(),
                &row,
            );
            if row_concrete_source_type(&row).is_none() {
                row.insert(
                    "_nano_source_types".to_string(),
                    json!([nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL]),
                );
            }
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                tenant_id: rule.tenant_id.clone(),
                severity: rule.severity.clone(),
                entity_key,
                match_count: 1,
                window_start_ms,
                window_end_ms,
                window_bucket_start_ms: bucket_start_ms,
                dedup_hash,
                is_late_arrival_backcheck,
                matched_rows: vec![Value::Object(row.into_iter().collect())],
                scan_truncated: false,
            });
        }
    } else {
        let mut entries: Vec<((String, Option<i64>), GroupedEntityState)> =
            sr.entity_groups.into_iter().collect();
        entries.sort_by(|a, b| a.0.1.cmp(&b.0.1).then_with(|| a.0.0.cmp(&b.0.0)));
        for ((entity_key, bucket_override), state) in entries {
            if state.match_count < min_threshold {
                continue;
            }
            let bucket_start_ms = fixed_bucket_start_ms
                .or(bucket_override)
                .unwrap_or_else(|| {
                    bucket_floor_ms(
                        state.max_event_time_ms.unwrap_or(window_end_ms),
                        sr.prepared.lookback_ms,
                    )
                });
            let dedup_hash = compute_alert_dedup_hash(
                &rule.id,
                rule.tenant_id.as_deref(),
                &entity_key,
                bucket_start_ms,
            );
            let source_stamp =
                build_nano_source_types_stamp(&state.source_types, state.has_unresolved_source);
            let mut matched_rows: Vec<Value> = state
                .samples
                .into_iter()
                .take(RAW_SAMPLE_LIMIT)
                .map(|r| Value::Object(r.into_iter().collect()))
                .collect();
            if matched_rows.is_empty() {
                matched_rows.push(json!({
                    "entity_key": &entity_key,
                    "count": state.match_count,
                    "_nano_source_types": source_stamp,
                }));
            } else if state.has_unresolved_source
                || state.match_count > matched_rows.len() as u64
                || matched_rows
                    .iter()
                    .all(|r| !value_has_concrete_source_type(r))
            {
                if let Some(obj) = matched_rows[0].as_object_mut() {
                    obj.insert("_nano_source_types".to_string(), Value::Array(source_stamp));
                }
            }
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                tenant_id: rule.tenant_id.clone(),
                severity: rule.severity.clone(),
                entity_key,
                match_count: state.match_count,
                window_start_ms,
                window_end_ms,
                window_bucket_start_ms: bucket_start_ms,
                dedup_hash,
                is_late_arrival_backcheck,
                matched_rows,
                scan_truncated: false,
            });
        }
    }

    (sr.compiled.rule_idx, alerts)
}

struct CompiledRulePlan {
    plan: OptimizedNplPlan,
    is_aggregation: bool,
    duckdb_stages: Vec<Command>,
    post_stages: Vec<PostPipeStage>,
    anomaly_iqr_stages: std::collections::HashSet<usize>,
    display_type: DisplayType,
    class_uid_hint: Option<u32>,
    had_eager_subsearch: bool,
}

fn compile_native_rule_fallback(
    npl_query: &str,
    window_start_ms: i64,
    window_end_ms: i64,
    core_err: &str,
) -> Result<CompiledRulePlan> {
    // Fall back to native `nano-spool` nPL parser (supports `elem(...)`, `icontains`, etc.).
    let mut raw = parse_npl(npl_query)
        .map_err(|native_err| anyhow!("{core_err} (native nPL fallback: {native_err})"))?;
    raw.validate_eval_functions()
        .map_err(|eval_err| anyhow!("{eval_err}"))?;
    raw.search = inject_time_bounds_expr(raw.search, window_start_ms, window_end_ms);
    let is_aggregation = raw.stages.iter().any(|s| {
        matches!(
            s,
            PipeStage::Stats { .. }
                | PipeStage::Timechart { .. }
                | PipeStage::Top { .. }
                | PipeStage::Rare { .. }
        )
    });
    let plan = optimize_plan(raw);
    let class_uid_hint = plan.class_uid_hint;
    Ok(CompiledRulePlan {
        plan,
        is_aggregation,
        duckdb_stages: Vec::new(),
        post_stages: Vec::new(),
        anomaly_iqr_stages: std::collections::HashSet::new(),
        display_type: if is_aggregation {
            DisplayType::Table
        } else {
            DisplayType::Events
        },
        class_uid_hint,
        had_eager_subsearch: false,
    })
}

#[inline]
fn dataset_hint_for_class_uid(effective_class_uid: Option<u32>) -> Option<&'static str> {
    (effective_class_uid == Some(OCSF_CLASS_DEVIATION)).then_some("deviations")
}

fn compile_rule_plan(
    npl_query: &str,
    dataset: Option<&str>,
    window_start_ms: i64,
    window_end_ms: i64,
    now_ms: i64,
) -> Result<CompiledRulePlan> {
    let start_dt = DateTime::<Utc>::from_timestamp_millis(window_start_ms)
        .ok_or_else(|| anyhow!("invalid window_start_ms: {window_start_ms}"))?;
    let end_dt = DateTime::<Utc>::from_timestamp_millis(window_end_ms)
        .ok_or_else(|| anyhow!("invalid window_end_ms: {window_end_ms}"))?;
    let time_range = TimeRangeInput::new(start_dt, end_dt);

    match compile_core_query_with_dataset(npl_query, dataset, Some(&time_range), now_ms) {
        Ok(compiled) => Ok(CompiledRulePlan {
            plan: compiled.plan,
            is_aggregation: compiled.is_aggregation,
            duckdb_stages: compiled.duckdb_stages,
            post_stages: compiled.post_stages,
            anomaly_iqr_stages: compiled.anomaly_iqr_stages,
            display_type: compiled.display_type,
            class_uid_hint: compiled.class_uid_hint,
            had_eager_subsearch: false,
        }),
        Err(core_err) => {
            compile_native_rule_fallback(npl_query, window_start_ms, window_end_ms, &core_err)
        }
    }
}

fn inject_time_bounds_expr(base: FilterExpr, start_ms: i64, end_ms: i64) -> FilterExpr {
    let mut parts = Vec::with_capacity(3);
    if !matches!(base, FilterExpr::True) {
        parts.push(base);
    }
    parts.push(FilterExpr::Compare {
        field: "event_time_ms".to_string(),
        op: CmpOp::Gte,
        value: start_ms.to_string(),
    });
    parts.push(FilterExpr::Compare {
        field: "event_time_ms".to_string(),
        op: CmpOp::Lte,
        value: end_ms.to_string(),
    });
    FilterExpr::And(parts)
}

fn infer_class_uid_hint_from_npl(npl_query: &str) -> Option<u32> {
    if let Ok(compiled) = compile_core_query(npl_query, None, 0) {
        if let Some(cls) = compiled
            .plan
            .class_uid_hint
            .or_else(|| extract_class_uid_hint(&compiled.plan.scan_filter))
            // Fable P2-2: Never let a `dataset="logs"` query escalate into `class_uid=2099`
            // (deviations); `2099` is ONLY allowed via explicit `spec.class_uid_hint`.
            .filter(|&cls| cls != OCSF_CLASS_DEVIATION)
        {
            return Some(cls);
        }
    }
    if let Ok(raw) = parse_npl(npl_query) {
        let plan = optimize_plan(raw);
        return plan
            .class_uid_hint
            .or_else(|| extract_class_uid_hint(&plan.scan_filter))
            .filter(|&cls| cls != OCSF_CLASS_DEVIATION);
    }
    None
}

/// Conservatively compile a detection rule's scan filter for pre-open interned schema pruning
/// (`filter_may_match_live_segment`). Returns `None` whenever the rule uses unresolved subsearches
/// or dynamic IOC sources so we never false-prune a segment.
fn try_compile_rule_pre_open_filter(
    npl_query: &str,
    dataset: Option<&str>,
    now_ms: i64,
) -> Option<CiCompiledFilter> {
    if let Ok((parsed, _, _, _, _)) = preprocess_and_parse_query(npl_query, dataset, now_ms) {
        if query_contains_in_subsearch(&parsed) || query_contains_unresolved_ioc(&parsed) {
            return None;
        }
        if let Ok(compiled) = compile_core_query_with_dataset(npl_query, dataset, None, now_ms) {
            if let Ok(cf) = CiCompiledFilter::compile(&compiled.plan.scan_filter) {
                return Some(cf);
            }
        }
    }
    if let Ok(raw) = parse_npl(npl_query) {
        let plan = optimize_plan(raw);
        if let Ok(cf) = CiCompiledFilter::compile(&plan.scan_filter) {
            return Some(cf);
        }
    }
    None
}

fn deny_detection_finding_in_rbac_with_cold(
    rbac: &mut RbacScope,
    segments: &[Arc<SegmentReader>],
    cold_segments: &[ColdSegmentRef],
) {
    let mut denied: BTreeSet<u16> = rbac.denied_source_type_ids.iter().copied().collect();
    for &name in super::adapter::UNAMBIGUOUS_DETECTION_FINDING_SOURCE_NAMES {
        let id = deterministic_source_type_id(name);
        if id != 0 {
            denied.insert(id);
        }
    }
    let mut non_2004_ids: HashSet<u16> = HashSet::new();
    for seg in segments {
        let meta = seg.meta();
        if meta.class_uid != OCSF_CLASS_DETECTION_FINDING {
            non_2004_ids.extend(meta.source_type_ids.iter().copied());
            non_2004_ids.extend(meta.source_type_names.keys().copied());
        }
    }
    for cref in cold_segments {
        if cref.class_uid != OCSF_CLASS_DETECTION_FINDING {
            non_2004_ids.extend(cref.source_type_ids.iter().copied());
            non_2004_ids.extend(cref.source_type_names.keys().copied());
        }
    }
    for seg in segments {
        let meta = seg.meta();
        for (&st_id, st_name) in &meta.source_type_names {
            let lc = st_name.trim().to_ascii_lowercase();
            if super::adapter::is_unambiguous_detection_finding_source_name(&lc)
                || (meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                    && is_detection_finding_source_name(&lc)
                    && !non_2004_ids.contains(&st_id))
            {
                denied.insert(st_id);
            }
        }
    }
    for cref in cold_segments {
        for (&st_id, st_name) in &cref.source_type_names {
            let lc = st_name.trim().to_ascii_lowercase();
            if super::adapter::is_unambiguous_detection_finding_source_name(&lc)
                || (cref.class_uid == OCSF_CLASS_DETECTION_FINDING
                    && is_detection_finding_source_name(&lc)
                    && !non_2004_ids.contains(&st_id))
            {
                denied.insert(st_id);
            }
        }
    }
    rbac.denied_source_type_ids = denied.into_iter().collect();
}

fn exclude_detection_findings_filter(base: FilterExpr) -> FilterExpr {
    let mut extra = Vec::with_capacity(
        1 + super::adapter::UNAMBIGUOUS_DETECTION_FINDING_SOURCE_NAMES.len(),
    );
    extra.push(FilterExpr::Compare {
        field: "class_uid".to_string(),
        op: CmpOp::Neq,
        value: OCSF_CLASS_DETECTION_FINDING.to_string(),
    });
    for &name in super::adapter::UNAMBIGUOUS_DETECTION_FINDING_SOURCE_NAMES {
        extra.push(FilterExpr::Compare {
            field: "source_type".to_string(),
            op: CmpOp::Neq,
            value: name.to_string(),
        });
    }
    match base {
        FilterExpr::True => FilterExpr::And(extra),
        FilterExpr::And(mut parts) => {
            parts.extend(extra);
            FilterExpr::And(parts)
        }
        other => {
            let mut parts = Vec::with_capacity(1 + extra.len());
            parts.push(other);
            parts.extend(extra);
            FilterExpr::And(parts)
        }
    }
}

/// Exclude replayed/migrated events stamped `unmapped._nano_replay == true` (`W10-P1-6`) so
/// Tier-1 scheduled evaluations and 72h late-arrival back-checks NEVER emit duplicate alerts.
fn exclude_nano_replay_filter(base: FilterExpr) -> FilterExpr {
    let not_true = FilterExpr::Compare {
        field: NANO_REPLAY_FIELD.to_string(),
        op: CmpOp::Neq,
        value: "true".to_string(),
    };
    let not_one = FilterExpr::Compare {
        field: NANO_REPLAY_FIELD.to_string(),
        op: CmpOp::Neq,
        value: "1".to_string(),
    };
    match base {
        FilterExpr::True => FilterExpr::And(vec![not_true, not_one]),
        FilterExpr::And(mut parts) => {
            parts.push(not_true);
            parts.push(not_one);
            FilterExpr::And(parts)
        }
        other => FilterExpr::And(vec![other, not_true, not_one]),
    }
}

fn is_json_truthy_replay(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_i64() == Some(1) || n.as_u64() == Some(1),
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1"),
        _ => false,
    }
}

/// Return `true` when `row_idx` in a hot stripe carries `unmapped._nano_replay == true`,
/// checking both the shredded scalar column and the `unmapped_tail` JSON spillover column.
fn is_stripe_row_nano_replay(batch: &StripeBatch, row_idx: usize) -> bool {
    if let Some(col) = batch.columns.get(NANO_REPLAY_FIELD) {
        if col.is_present(row_idx) {
            if batch.get_bool(NANO_REPLAY_FIELD, row_idx) == Some(true) {
                return true;
            }
            let s = col.value_as_string(row_idx);
            if matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1") {
                return true;
            }
        }
    }
    if let Some(tail_col) = batch.columns.get(UNMAPPED_TAIL_COL) {
        if let Some(raw) = tail_col.as_str(row_idx) {
            if raw.contains("_nano_replay") {
                if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
                    // Tail keys are relative to `unmapped`, so ONLY the direct key is the
                    // marker nano stamps. Never look inside a nested `unmapped` object: that is
                    // sender-controlled data (`unmapped.unmapped._nano_replay`), which ingest
                    // does not strip, and honoring it lets a sender hide events from detections.
                    if parsed.get("_nano_replay").is_some_and(is_json_truthy_replay) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn filter_cold_segments(
    cold_segments: &[ColdSegmentRef],
    tenant_id: Option<&str>,
    class_uid_hint: Option<u32>,
    start_ms: i64,
    end_ms: i64,
) -> Vec<ColdSegmentRef> {
    cold_segments
        .iter()
        .filter(|cref| {
            if let Some(expected) = tenant_id {
                if !cref.tenant_ids.is_empty()
                    && !cref
                        .tenant_ids
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(expected))
                {
                    return false;
                }
            }
            if let Some(cls) = class_uid_hint {
                if cref.class_uid != cls {
                    return false;
                }
            } else if cref.class_uid == OCSF_CLASS_DETECTION_FINDING
                || cref.class_uid == OCSF_CLASS_DEVIATION
            {
                return false;
            }
            cref.max_event_time_ms >= start_ms && cref.min_event_time_ms <= end_ms
        })
        .cloned()
        .collect()
}

fn filter_segments(
    segments: &[Arc<SegmentReader>],
    tenant_id: Option<&str>,
    class_uid_hint: Option<u32>,
    start_ms: i64,
    end_ms: i64,
) -> Vec<Arc<SegmentReader>> {
    segments
        .iter()
        .filter(|seg| {
            let meta = seg.meta();
            if let Some(expected) = tenant_id {
                if !meta.tenant_id.eq_ignore_ascii_case(expected) {
                    return false;
                }
            }
            if let Some(cls) = class_uid_hint {
                if meta.class_uid != cls {
                    return false;
                }
            } else if meta.class_uid == OCSF_CLASS_DETECTION_FINDING
                || meta.class_uid == OCSF_CLASS_DEVIATION
            {
                // P1-8 + NAN-6223: Never feed emitted 2004 findings or 2099 deviations into wildcard log rules!
                return false;
            }
            meta.max_event_time_ms >= start_ms && meta.min_event_time_ms <= end_ms
        })
        .cloned()
        .collect()
}

/// Returns `true` if `stages` preserve the raw `event_time_ms` column in their output stream
/// (`NAN-6223`, Fable R2 P1-2, mirroring `nanosiem-core/src/detection/query_enrichment.rs`).
fn native_stages_preserve_event_time_ms(stages: &[PipeStage]) -> bool {
    let mut has_ts = true;
    for stage in stages {
        match stage {
            PipeStage::Stats { .. }
            | PipeStage::Timechart { .. }
            | PipeStage::Top { .. }
            | PipeStage::Rare { .. } => return false,
            PipeStage::Table(cols) => {
                has_ts = has_ts && cols.iter().any(|c| c == "event_time_ms" || c == "*");
            }
            PipeStage::DropColumns(cols) => {
                if cols.iter().any(|c| c == "event_time_ms") {
                    has_ts = false;
                }
            }
            PipeStage::Rename(mappings) => {
                if mappings
                    .iter()
                    .any(|(from, to)| from == "event_time_ms" && to != "event_time_ms")
                {
                    has_ts = false;
                }
            }
            PipeStage::Where(_)
            | PipeStage::Eval { .. }
            | PipeStage::FillNull { .. }
            | PipeStage::Bin { .. }
            | PipeStage::Rex { .. }
            | PipeStage::Eventstats { .. }
            | PipeStage::Dedup { .. }
            | PipeStage::Prevalence { .. }
            | PipeStage::Sort(_)
            | PipeStage::Head(_)
            | PipeStage::Join { .. }
            | PipeStage::AsofJoin { .. } => {}
        }
    }
    has_ts
}

/// Stream-tracked injection of `max(event_time_ms) as __nano_max_event_time_ms` across a native
/// `OptimizedNplPlan` (`PipeStage` prefix), returning `(enriched_plan, out_has_ts, out_has_bounds)`
/// (`NAN-6223`, Fable R2 P1-2).
fn enrich_native_plan_with_max_ts(plan: OptimizedNplPlan) -> (OptimizedNplPlan, bool, bool) {
    let mut stages = plan.stages;
    let mut modified = false;
    let mut has_ts = true;
    let mut has_bounds = false;
    let mut idx = 0usize;

    while idx < stages.len() {
        match &mut stages[idx] {
            PipeStage::Stats { aggs, .. } if has_ts => {
                if !aggs.iter().any(|a| a.alias == INTERNAL_MAX_TS_COL) {
                    aggs.push(AggSpec {
                        func: AggFunc::Max("event_time_ms".to_string()),
                        alias: INTERNAL_MAX_TS_COL.to_string(),
                    });
                    modified = true;
                }
                has_ts = false;
                has_bounds = true;
            }
            PipeStage::Top { .. } | PipeStage::Rare { .. } if has_ts => {
                let (is_top, limit, fields_owned, show_percent) = match &stages[idx] {
                    PipeStage::Top {
                        limit,
                        fields,
                        show_percent,
                    } => (true, *limit, fields.clone(), *show_percent),
                    PipeStage::Rare { limit, fields } => (false, *limit, fields.clone(), true),
                    _ => unreachable!(),
                };
                if !fields_owned.is_empty()
                    && !fields_owned.iter().any(|f| f == INTERNAL_MAX_TS_COL)
                {
                    let mut repl = vec![PipeStage::Stats {
                        aggs: vec![
                            AggSpec {
                                func: AggFunc::Count,
                                alias: "count".to_string(),
                            },
                            AggSpec {
                                func: AggFunc::Max("event_time_ms".to_string()),
                                alias: INTERNAL_MAX_TS_COL.to_string(),
                            },
                        ],
                        by: fields_owned,
                    }];
                    if show_percent {
                        use nano_spool::query::{BinOp, EvalExpr};
                        repl.push(PipeStage::Eventstats {
                            aggs: vec![AggSpec {
                                func: AggFunc::Sum("count".to_string()),
                                alias: "__nano_top_total".to_string(),
                            }],
                            by: Vec::new(),
                        });
                        repl.push(PipeStage::Eval {
                            target: "percent".to_string(),
                            expr: EvalExpr::Binary {
                                op: BinOp::Div,
                                left: Box::new(EvalExpr::Binary {
                                    op: BinOp::Mul,
                                    left: Box::new(EvalExpr::Field("count".to_string())),
                                    right: Box::new(EvalExpr::NumLit(100.0)),
                                }),
                                right: Box::new(EvalExpr::Field("__nano_top_total".to_string())),
                            },
                        });
                        repl.push(PipeStage::DropColumns(vec![
                            "__nano_top_total".to_string(),
                        ]));
                    }
                    repl.push(PipeStage::Sort(vec![SortKey {
                        field: "count".to_string(),
                        descending: is_top,
                    }]));
                    repl.push(PipeStage::Head(limit));
                    let repl_len = repl.len();
                    stages.splice(idx..=idx, repl);
                    modified = true;
                    idx += repl_len;
                    has_ts = false;
                    has_bounds = true;
                    continue;
                }
                has_ts = false;
                has_bounds = false;
            }
            PipeStage::Stats { .. }
            | PipeStage::Timechart { .. }
            | PipeStage::Top { .. }
            | PipeStage::Rare { .. } => {
                has_ts = false;
                has_bounds = false;
            }
            PipeStage::Table(cols) => {
                if has_bounds
                    && !cols
                        .iter()
                        .any(|c| c == INTERNAL_MAX_TS_COL || c == "*")
                {
                    cols.push(INTERNAL_MAX_TS_COL.to_string());
                    modified = true;
                }
                has_ts = has_ts && cols.iter().any(|c| c == "event_time_ms" || c == "*");
            }
            PipeStage::DropColumns(cols) => {
                if cols.iter().any(|c| c == "event_time_ms") {
                    has_ts = false;
                }
                if cols.iter().any(|c| c == INTERNAL_MAX_TS_COL) {
                    has_bounds = false;
                }
            }
            PipeStage::Rename(mappings) => {
                if mappings
                    .iter()
                    .any(|(from, to)| from == "event_time_ms" && to != "event_time_ms")
                {
                    has_ts = false;
                }
                if mappings
                    .iter()
                    .any(|(from, to)| from == INTERNAL_MAX_TS_COL && to != INTERNAL_MAX_TS_COL)
                {
                    has_bounds = false;
                }
            }
            PipeStage::Where(_)
            | PipeStage::Eval { .. }
            | PipeStage::FillNull { .. }
            | PipeStage::Bin { .. }
            | PipeStage::Rex { .. }
            | PipeStage::Eventstats { .. }
            | PipeStage::Dedup { .. }
            | PipeStage::Prevalence { .. }
            | PipeStage::Sort(_)
            | PipeStage::Head(_)
            | PipeStage::Join { .. }
            | PipeStage::AsofJoin { .. } => {}
        }
        idx += 1;
    }

    let final_plan = if modified {
        optimize_plan(NplPlan {
            search: plan.scan_filter,
            stages,
        })
    } else {
        OptimizedNplPlan { stages, ..plan }
    };
    (final_plan, has_ts, has_bounds)
}

fn field_pattern_matches_exact(pattern: &str, name: &str) -> bool {
    if pattern == name || pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return false;
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = name;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            let Some(after) = rest.strip_prefix(part) else {
                return false;
            };
            rest = after;
        } else if idx + 1 == parts.len() {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

/// Safe-direction stream tracking for `Command`: defaults to `false` on unknown commands so
/// `INTERNAL_MAX_TS_COL` is never injected after a stage that dropped `event_time_ms`.
fn command_preserves_raw_event_time_ms(cmd: &Command) -> bool {
    match cmd {
        Command::Where { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
        | Command::Reverse
        | Command::Sample { .. }
        | Command::Eval { .. }
        | Command::Dedup { .. }
        | Command::Rex { .. }
        | Command::Lookup { .. }
        | Command::Fillnull { .. }
        | Command::Mvexpand { .. }
        | Command::Spath { .. }
        | Command::StreamStats { .. }
        | Command::EventStats { .. }
        | Command::Join { .. }
        | Command::Append { .. }
        | Command::Bin { .. }
        | Command::Risk { .. } => true,
        Command::Rename { mappings } => !mappings.iter().any(|m| {
            matches!(m.from.trim(), "event_time_ms" | "timestamp" | "_time")
                && m.to.trim() != "event_time_ms"
        }),
        Command::Fields { fields, keep: false } => !fields
            .iter()
            .any(|f| field_pattern_matches_exact(f.trim(), "event_time_ms")),
        Command::Fields { fields, keep: true } => fields
            .iter()
            .any(|f| field_pattern_matches_exact(f.trim(), "event_time_ms")),
        Command::Table { fields } => fields.iter().any(|tf| {
            let out = tf.alias.as_deref().unwrap_or(tf.name.as_str()).trim();
            out == "*" || out == "event_time_ms"
        }),
        _ => false,
    }
}

/// Safe-direction stream tracking for `INTERNAL_MAX_TS_COL` survival across downstream commands.
fn command_keeps_internal_max_ts(cmd: &Command) -> bool {
    match cmd {
        Command::Where { .. }
        | Command::Sort { .. }
        | Command::Head { .. }
        | Command::Tail { .. }
        | Command::Reverse
        | Command::Sample { .. }
        | Command::Eval { .. }
        | Command::Dedup { .. }
        | Command::Rex { .. }
        | Command::Lookup { .. }
        | Command::Fillnull { .. }
        | Command::Mvexpand { .. }
        | Command::Spath { .. }
        | Command::StreamStats { .. }
        | Command::EventStats { .. }
        | Command::Join { .. }
        | Command::Append { .. }
        | Command::Bin { .. }
        | Command::Anomaly { .. }
        | Command::Risk { .. } => true,
        Command::Rename { mappings } => !mappings
            .iter()
            .any(|m| m.from.trim() == INTERNAL_MAX_TS_COL && m.to.trim() != INTERNAL_MAX_TS_COL),
        Command::Fields { fields, keep: false } => !fields
            .iter()
            .any(|f| field_pattern_matches_exact(f.trim(), INTERNAL_MAX_TS_COL)),
        _ => false,
    }
}

fn enrich_single_command_with_max_ts(
    cmd: &Command,
    source_ts: bool,
    source_bounds: bool,
) -> (Command, bool, bool) {
    match cmd {
        Command::Stats {
            aggregations,
            group_by,
        } if source_ts => {
            let mut next_aggs = aggregations.clone();
            let already = next_aggs
                .iter()
                .any(|a| a.alias.as_deref() == Some(INTERNAL_MAX_TS_COL))
                || group_by
                    .as_deref()
                    .is_some_and(|gb| gb.iter().any(|g| g == INTERNAL_MAX_TS_COL));
            if !already {
                next_aggs.push(Aggregation::with_alias(
                    CoreAggFunc::Max,
                    Some("event_time_ms".to_string()),
                    INTERNAL_MAX_TS_COL.to_string(),
                ));
            }
            (
                Command::Stats {
                    aggregations: next_aggs,
                    group_by: group_by.clone(),
                },
                false,
                true,
            )
        }
        Command::Chart {
            aggregations,
            group_by,
        } if source_ts => {
            let mut next_aggs = aggregations.clone();
            let already = next_aggs
                .iter()
                .any(|a| a.alias.as_deref() == Some(INTERNAL_MAX_TS_COL))
                || group_by
                    .as_deref()
                    .is_some_and(|gb| gb.iter().any(|g| g == INTERNAL_MAX_TS_COL));
            if !already {
                next_aggs.push(Aggregation::with_alias(
                    CoreAggFunc::Max,
                    Some("event_time_ms".to_string()),
                    INTERNAL_MAX_TS_COL.to_string(),
                ));
            }
            (
                Command::Chart {
                    aggregations: next_aggs,
                    group_by: group_by.clone(),
                },
                false,
                true,
            )
        }
        Command::Top {
            field,
            limit,
            by_fields,
            show_count,
            show_percent,
            ..
        } if source_ts => {
            let collide = field == INTERNAL_MAX_TS_COL
                || by_fields.iter().any(|b| b == INTERNAL_MAX_TS_COL);
            let inject = !collide;
            (
                Command::Top {
                    field: field.clone(),
                    limit: *limit,
                    by_fields: by_fields.clone(),
                    show_count: *show_count,
                    show_percent: *show_percent,
                    inject_bounds: inject,
                },
                false,
                inject,
            )
        }
        Command::Rare {
            field,
            limit,
            by_fields,
            show_count,
            show_percent,
            ..
        } if source_ts => {
            let collide = field == INTERNAL_MAX_TS_COL
                || by_fields.iter().any(|b| b == INTERNAL_MAX_TS_COL);
            let inject = !collide;
            (
                Command::Rare {
                    field: field.clone(),
                    limit: *limit,
                    by_fields: by_fields.clone(),
                    show_count: *show_count,
                    show_percent: *show_percent,
                    inject_bounds: inject,
                },
                false,
                inject,
            )
        }
        Command::Table { fields } if source_bounds => {
            let mut next_fields = fields.clone();
            let already = next_fields.iter().any(|tf| {
                let out = tf.alias.as_deref().unwrap_or(tf.name.as_str()).trim();
                out == "*" || out == INTERNAL_MAX_TS_COL
            });
            if !already {
                next_fields.push(TableField {
                    name: INTERNAL_MAX_TS_COL.to_string(),
                    alias: None,
                });
            }
            (
                Command::Table {
                    fields: next_fields,
                },
                false,
                true,
            )
        }
        Command::Fields { fields, keep: true } if source_bounds => {
            let mut next_fields = fields.clone();
            if !next_fields
                .iter()
                .any(|f| f.trim() == "*" || f.trim() == INTERNAL_MAX_TS_COL)
            {
                next_fields.push(INTERNAL_MAX_TS_COL.to_string());
            }
            (
                Command::Fields {
                    fields: next_fields,
                    keep: true,
                },
                false,
                true,
            )
        }
        other => (
            other.clone(),
            source_ts && command_preserves_raw_event_time_ms(other),
            source_bounds && command_keeps_internal_max_ts(other),
        ),
    }
}

/// Stream-tracked injection across `compiled.duckdb_stages` (`Vec<Command>`), returning
/// `(enriched_commands, out_has_ts, out_has_bounds)` (`NAN-6223`, Fable R2 P1-2).
fn enrich_commands_with_max_ts(
    cmds: &[Command],
    start_ts: bool,
    start_bounds: bool,
) -> (Vec<Command>, bool, bool) {
    let mut out = Vec::with_capacity(cmds.len());
    let mut has_ts = start_ts;
    let mut has_bounds = start_bounds;
    for cmd in cmds {
        let (next_cmd, next_ts, next_bounds) =
            enrich_single_command_with_max_ts(cmd, has_ts, has_bounds);
        out.push(next_cmd);
        has_ts = next_ts;
        has_bounds = next_bounds;
    }
    (out, has_ts, has_bounds)
}

/// Stream-tracked injection across `compiled.post_stages` (`Vec<PostPipeStage>`), returning
/// `(enriched_stages, out_has_ts, out_has_bounds)` (`NAN-6223`, Fable R2 P1-2).
fn enrich_post_stages_with_max_ts(
    stages: &[PostPipeStage],
    start_ts: bool,
    start_bounds: bool,
) -> (Vec<PostPipeStage>, bool, bool) {
    let mut out = Vec::with_capacity(stages.len());
    let mut has_ts = start_ts;
    let mut has_bounds = start_bounds;
    for stage in stages {
        match stage {
            PostPipeStage::Command(cmd) => {
                let (next_cmd, next_ts, next_bounds) =
                    enrich_single_command_with_max_ts(cmd, has_ts, has_bounds);
                out.push(PostPipeStage::Command(next_cmd));
                has_ts = next_ts;
                has_bounds = next_bounds;
            }
            PostPipeStage::Rex { .. } | PostPipeStage::Prevalence { .. } => {
                out.push(stage.clone());
            }
            PostPipeStage::Transaction { .. } => {
                out.push(stage.clone());
                has_ts = false;
                has_bounds = false;
            }
        }
    }
    (out, has_ts, has_bounds)
}

/// Prepare the final execution plan, inferring group keys and injecting `max(event_time_ms)`
/// when possible so overlapping normal + back-check windows align to the exact same bucket start.
#[allow(clippy::too_many_arguments)]
fn prepare_execution_plan(
    plan: OptimizedNplPlan,
    is_aggregation: bool,
    threshold: u64,
    explicit_group_by: &[String],
    alert_mode: AlertMode,
    risk_entity_field: Option<&str>,
    effective_class_uid: Option<u32>,
    scan_cap: usize,
) -> (OptimizedNplPlan, Vec<String>, bool) {
    if is_aggregation {
        let mut inferred_group_keys: Vec<String> = explicit_group_by.to_vec();
        if inferred_group_keys.is_empty() {
            for stage in &plan.stages {
                match stage {
                    PipeStage::Stats { by, .. } | PipeStage::Timechart { by, .. } => {
                        inferred_group_keys = by.clone();
                        break;
                    }
                    PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. } => {
                        inferred_group_keys = fields.clone();
                        break;
                    }
                    _ => {}
                }
            }
        }
        let (final_plan, _, _) = enrich_native_plan_with_max_ts(plan);
        return (final_plan, inferred_group_keys, true);
    }

    // Raw / filter-only `Grouped` rule with explicit `group_by_fields` or `threshold > 1`:
    // synthesize a streaming Gear-1 `| stats count, max(event_time_ms) by <group_by>` stage!
    // Never collapse `AlertMode::PerEvent` into `stats` — each matched event must survive 1:1.
    if alert_mode != AlertMode::PerEvent && (!explicit_group_by.is_empty() || threshold > 1) {
        let native_derived = collect_pipeline_derived_fields(&plan.stages, &[], &[]);
        let by_fields: Vec<String> = if !explicit_group_by.is_empty() {
            explicit_group_by.to_vec()
        } else if let Some(rf) = risk_entity_field.map(str::trim).filter(|s| !s.is_empty()) {
            vec![resolve_pipeline_group_field(
                rf,
                &native_derived,
                effective_class_uid,
            )]
        } else {
            Vec::new()
        };
        let mut stages = plan.stages;
        let mut synth_aggs = vec![
            AggSpec {
                func: AggFunc::Count,
                alias: "count".to_string(),
            },
            AggSpec {
                func: AggFunc::Max("event_time_ms".to_string()),
                alias: INTERNAL_MAX_TS_COL.to_string(),
            },
        ];
        // T2.3: When a non-aggregated detection rule runs native `rex` / `eval` / `bin` stages
        // before grouping, carry a sample (`First`) of each user-derived field into the
        // synthesized `Stats` so extracted triage columns (e.g. `rex` capture groups) survive
        // on `matched_rows[0]` without falling back to a 50k raw scan!
        let mut carried = 0usize;
        const MAX_CARRIED_DERIVED_COLS: usize = 16;
        let mut push_carried = |name: &str| {
            if carried >= MAX_CARRIED_DERIVED_COLS
                || name.is_empty()
                || name.starts_with("__nano_where_")
                || by_fields.iter().any(|b| b == name)
                || synth_aggs.iter().any(|a| a.alias == name)
            {
                return;
            }
            synth_aggs.push(AggSpec {
                func: AggFunc::First(name.to_string()),
                alias: name.to_string(),
            });
            carried += 1;
        };
        for st in &stages {
            match st {
                PipeStage::Rex {
                    pattern,
                    sed_replacement: None,
                    ..
                } => {
                    let names = nano_spool::query::extract_rex_capture_names(pattern);
                    if names.is_empty() {
                        push_carried("rex_matches");
                    } else {
                        for n in &names {
                            push_carried(n);
                        }
                    }
                }
                PipeStage::Eval { target, .. } => {
                    push_carried(target);
                }
                PipeStage::Bin { field, span, alias } => {
                    let out_col = alias.clone().unwrap_or_else(|| match span {
                        nano_spool::query::BinSpec::TimeMs(_)
                            if matches!(
                                field.as_str(),
                                "event_time_ms" | "time" | "_time" | "timestamp"
                            ) =>
                        {
                            "time_bucket".to_string()
                        }
                        _ => field.clone(),
                    });
                    push_carried(&out_col);
                }
                _ => {}
            }
        }
        stages.push(PipeStage::Stats {
            aggs: synth_aggs,
            by: by_fields.clone(),
        });
        let agg_plan = optimize_plan(NplPlan {
            search: plan.scan_filter,
            stages,
        });
        return (agg_plan, by_fields, true);
    }

    // Raw single-event / per-entity / PerEvent rule: bound output by `scan_cap + 1` so we can
    // group distinct entities and emit PerEvent alerts cleanly while still detecting scan-cap
    // truncation!
    let mut stages = plan.stages;
    if !stages.iter().any(|s| matches!(s, PipeStage::Head(_))) {
        stages.push(PipeStage::Head(scan_cap.max(1).saturating_add(1)));
    }
    if alert_mode == AlertMode::PerEvent {
        keep_event_id_in_native_stages(&mut stages);
    }
    let mut raw_plan = optimize_plan(NplPlan {
        search: plan.scan_filter,
        stages,
    });
    // Also for a plan that selects all fields: that leaves out columns starting with `_`, so the
    // event id was lost here and the match got a second key and a second alert (NAN-6345).
    raw_plan.required_columns.insert("event_time_ms".to_string());
    raw_plan.required_columns.insert(EVENT_ID_COLUMN.to_string());
    (raw_plan, explicit_group_by.to_vec(), false)
}

/// Extract explicit count / distinct-count output aliases from a parsed core [`nanosiem_core::Query`]
/// (e.g. `| stats count as hits by user.name` -> `["hits"]`, `| stats dc(dst_endpoint.port) as ports` -> `["ports"]`).
pub fn infer_query_count_aliases(parsed: &nanosiem_core::Query) -> Vec<String> {
    let mut commands = Vec::new();
    let mut cur = parsed;
    while let nanosiem_core::Query::Piped { source, command } = cur {
        commands.push(command.clone());
        cur = source;
    }
    commands.reverse();
    infer_pipeline_count_aliases(&[], &commands, &[])
}

/// Extract explicit count / distinct-count output column names from compiled Gear-1, DuckDB, and
/// post-pipeline stages (ordered downstream-first so later aggregations win).
fn infer_pipeline_count_aliases(
    native_stages: &[PipeStage],
    duckdb_stages: &[Command],
    post_stages: &[PostPipeStage],
) -> Vec<String> {
    use nanosiem_core::query::AggFunc as CoreAggFunc;

    let mut out = Vec::new();
    let mut push_unique = |name: String| {
        let trimmed = name.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    };
    let collect_core_cmd = |cmd: &Command, push: &mut dyn FnMut(String)| match cmd {
        Command::Stats { aggregations, .. }
        | Command::Chart { aggregations, .. }
        | Command::Timechart { aggregations, .. } => {
            for agg in aggregations {
                if matches!(
                    agg.func,
                    CoreAggFunc::Count | CoreAggFunc::Dc | CoreAggFunc::EstDc
                ) {
                    push(agg.output_alias());
                    if let Some(ref field) = agg.field {
                        push(format!("{}({field})", agg.func.as_str()));
                    }
                }
            }
        }
        Command::Top { .. } | Command::Rare { .. } => {
            push("count".to_string());
        }
        _ => {}
    };

    for stage in post_stages.iter().rev() {
        if let PostPipeStage::Command(cmd) = stage {
            collect_core_cmd(cmd, &mut push_unique);
        }
    }
    for cmd in duckdb_stages.iter().rev() {
        collect_core_cmd(cmd, &mut push_unique);
    }
    for stage in native_stages.iter().rev() {
        match stage {
            PipeStage::Stats { aggs, .. } | PipeStage::Timechart { aggs, .. } => {
                for agg in aggs {
                    if agg.func.is_count_like() {
                        push_unique(agg.alias.clone());
                    }
                }
            }
            PipeStage::Top { .. } | PipeStage::Rare { .. } => {
                push_unique("count".to_string());
            }
            _ => {}
        }
    }
    out
}

fn record_native_stage_derived_fields(stage: &PipeStage, derived: &mut HashSet<String>) {
    match stage {
        PipeStage::Eval { target, .. } => {
            let t = target.trim();
            if !t.is_empty() {
                derived.insert(t.to_string());
            }
        }
        PipeStage::Rename(pairs) => {
            for (_, to) in pairs {
                let t = to.trim();
                if !t.is_empty() {
                    derived.insert(t.to_string());
                }
            }
        }
        PipeStage::Bin { field, span, alias } => {
            let out_col = alias.clone().unwrap_or_else(|| match span {
                nano_spool::query::BinSpec::TimeMs(_)
                    if matches!(
                        field.as_str(),
                        "event_time_ms" | "time" | "_time" | "timestamp"
                    ) =>
                {
                    "time_bucket".to_string()
                }
                _ => field.clone(),
            });
            if !out_col.trim().is_empty() {
                derived.insert(out_col.trim().to_string());
            }
        }
        PipeStage::Rex {
            pattern,
            sed_replacement: None,
            ..
        } => {
            let names = nano_spool::query::extract_rex_capture_names(pattern);
            if names.is_empty() {
                derived.insert("rex_matches".to_string());
            } else {
                for n in names {
                    derived.insert(n);
                }
            }
        }
        PipeStage::Stats { aggs, .. } | PipeStage::Eventstats { aggs, .. } => {
            for a in aggs {
                let t = a.alias.trim();
                if !t.is_empty() {
                    derived.insert(t.to_string());
                }
            }
        }
        PipeStage::Timechart { aggs, .. } => {
            for a in aggs {
                let t = a.alias.trim();
                if !t.is_empty() {
                    derived.insert(t.to_string());
                }
            }
            for col in ["time_bucket", "_time", "_time_bucket_ms"] {
                derived.insert(col.to_string());
            }
        }
        PipeStage::Top { .. } | PipeStage::Rare { .. } => {
            derived.insert("count".to_string());
            derived.insert("percent".to_string());
        }
        _ => {}
    }
}

fn record_command_agg_outputs(aggs: &[Aggregation], derived: &mut HashSet<String>) {
    for agg in aggs {
        if let Some(ref alias) = agg.alias {
            let t = alias.trim();
            if !t.is_empty() {
                derived.insert(t.to_string());
            }
        } else {
            let out_alias = agg.output_alias();
            if !out_alias.trim().is_empty() {
                derived.insert(out_alias);
            }
            let func_name = agg.func.as_str();
            derived.insert(func_name.to_string());
            if let Some(ref f) = agg.field {
                if f != "*" {
                    derived.insert(format!("{func_name}_{f}"));
                    derived.insert(format!("{func_name}({f})"));
                }
            }
        }
    }
}

fn record_command_derived_fields(cmd: &Command, derived: &mut HashSet<String>) {
    match cmd {
        Command::Eval { assignments } => {
            for a in assignments {
                let t = a.field.trim();
                if !t.is_empty() {
                    derived.insert(t.to_string());
                }
            }
        }
        Command::Rex { pattern, mode, .. } => {
            if !matches!(mode, RexMode::Sed { .. }) {
                let caps = extract_named_capture_groups(pattern);
                if caps.is_empty() {
                    derived.insert("rex_matches".to_string());
                } else {
                    for g in caps {
                        derived.insert(g);
                    }
                }
            }
        }
        Command::Spath { output, path, .. } => {
            if let Some(out_col) = output.as_deref().or(path.as_deref()) {
                let t = out_col.trim();
                if !t.is_empty() {
                    derived.insert(t.to_string());
                }
            }
        }
        Command::Rename { mappings } => {
            for m in mappings {
                let t = m.to.trim();
                if !t.is_empty() {
                    derived.insert(t.to_string());
                }
            }
        }
        Command::Lookup {
            output_fields,
            output_renames,
            ..
        } => {
            if let Some(ofs) = output_fields {
                for f in ofs {
                    let t = f.trim();
                    if !t.is_empty() {
                        derived.insert(t.to_string());
                    }
                }
            }
            for r in output_renames {
                let t = r.to.trim();
                if !t.is_empty() {
                    derived.insert(t.to_string());
                }
            }
        }
        Command::Bin { field, alias, .. } => {
            let out_col = alias
                .as_deref()
                .or(field.as_deref())
                .unwrap_or("time_bucket")
                .trim();
            if !out_col.is_empty() {
                derived.insert(out_col.to_string());
            }
        }
        Command::Stats { aggregations, .. }
        | Command::Chart { aggregations, .. }
        | Command::StreamStats { aggregations, .. }
        | Command::EventStats { aggregations, .. } => {
            record_command_agg_outputs(aggregations, derived);
        }
        Command::Timechart { aggregations, .. } => {
            record_command_agg_outputs(aggregations, derived);
            for col in ["time_bucket", "_time", "_time_bucket_ms"] {
                derived.insert(col.to_string());
            }
        }
        Command::Table { fields } => {
            for tf in fields {
                if let Some(ref alias) = tf.alias {
                    let t = alias.trim();
                    if !t.is_empty() {
                        derived.insert(t.to_string());
                    }
                }
            }
        }
        Command::Top { .. } | Command::Rare { .. } => {
            derived.insert("count".to_string());
            derived.insert("percent".to_string());
        }
        Command::Transaction { .. } => {
            for col in ["duration", "eventcount", "closed_txn"] {
                derived.insert(col.to_string());
            }
        }
        Command::Anomaly { .. } => {
            for col in [
                "anomaly_score",
                "is_anomaly",
                "avg_val",
                "stddev_val",
                "median_val",
                "mad_val",
            ] {
                derived.insert(col.to_string());
            }
        }
        Command::Prevalence { .. } => {
            for col in [
                "host_count",
                "is_rare",
                "prevalence_score",
                "prevalence_type",
                "first_seen",
                "last_seen",
            ] {
                derived.insert(col.to_string());
            }
        }
        Command::Risk { .. } => {
            for col in ["risk_score", "raw_risk_score", "risk_entity", "risk_factor"] {
                derived.insert(col.to_string());
            }
        }
        Command::ResolveIdentity { .. } => {
            for col in [
                "identity_confidence",
                "identity_observed_at",
                "identity_source",
                "identity_fqdn",
                "identity_ip",
            ] {
                derived.insert(col.to_string());
            }
        }
        _ => {}
    }
}

fn record_post_stage_derived_fields(stage: &PostPipeStage, derived: &mut HashSet<String>) {
    match stage {
        PostPipeStage::Command(cmd) => record_command_derived_fields(cmd, derived),
        PostPipeStage::Rex { pattern, mode, .. } => {
            if !matches!(mode, RexMode::Sed { .. }) {
                let caps = extract_named_capture_groups(pattern);
                if caps.is_empty() {
                    derived.insert("rex_matches".to_string());
                } else {
                    for g in caps {
                        derived.insert(g);
                    }
                }
            }
        }
        PostPipeStage::Transaction { .. } => {
            for col in ["duration", "eventcount", "closed_txn"] {
                derived.insert(col.to_string());
            }
        }
        PostPipeStage::Prevalence { .. } => {
            for col in [
                "host_count",
                "is_rare",
                "prevalence_score",
                "prevalence_type",
                "first_seen",
                "last_seen",
            ] {
                derived.insert(col.to_string());
            }
        }
    }
}

fn is_derived_pipeline_field(field: &str, derived: &HashSet<String>) -> bool {
    let trimmed = field.trim();
    if derived.contains(trimmed) {
        return true;
    }
    if let Some((root, _)) = trimmed.split_once('.') {
        if !root.is_empty() && !root.eq_ignore_ascii_case("unmapped") && derived.contains(root) {
            return true;
        }
    }
    false
}

fn resolve_pipeline_group_field(
    field: &str,
    derived: &HashSet<String>,
    class_uid_hint: Option<u32>,
) -> String {
    let trimmed = field.trim();
    if is_derived_pipeline_field(trimmed, derived) {
        trimmed.to_string()
    } else {
        map_udm_to_ocsf_field_for_class(trimmed, class_uid_hint).into_owned()
    }
}

fn collect_pipeline_derived_fields(
    native_stages: &[PipeStage],
    duckdb_stages: &[Command],
    post_stages: &[PostPipeStage],
) -> HashSet<String> {
    let mut derived = HashSet::new();
    for stage in native_stages {
        record_native_stage_derived_fields(stage, &mut derived);
    }
    for cmd in duckdb_stages {
        record_command_derived_fields(cmd, &mut derived);
    }
    for stage in post_stages {
        record_post_stage_derived_fields(stage, &mut derived);
    }
    derived
}

fn infer_pipeline_group_keys(
    explicit_group_by: &[String],
    native_stages: &[PipeStage],
    duckdb_stages: &[Command],
    post_stages: &[PostPipeStage],
    class_uid_hint: Option<u32>,
) -> Vec<String> {
    if !explicit_group_by.is_empty() {
        return explicit_group_by.to_vec();
    }
    let extract_cmd_keys = |cmd: &Command, derived: &HashSet<String>| -> Option<Vec<String>> {
        let map_field = |f: &str| resolve_pipeline_group_field(f, derived, class_uid_hint);
        match cmd {
            Command::Stats { group_by, .. } | Command::Chart { group_by, .. } => {
                group_by.as_ref().map(|g| g.iter().map(|f| map_field(f)).collect())
            }
            Command::Timechart { split_by, .. } if !split_by.is_empty() => {
                Some(split_by.iter().map(|f| map_field(f)).collect())
            }
            Command::Top {
                field, by_fields, ..
            }
            | Command::Rare {
                field, by_fields, ..
            } => {
                let mut out = vec![map_field(field)];
                out.extend(by_fields.iter().map(|f| map_field(f)));
                Some(out)
            }
            Command::Sequence { group_by, .. } if !group_by.is_empty() => {
                Some(group_by.iter().map(|f| map_field(f)).collect())
            }
            Command::Transaction { fields, .. } if !fields.is_empty() => {
                Some(fields.iter().map(|f| map_field(f)).collect())
            }
            Command::Anomaly { by_fields, .. } if !by_fields.is_empty() => {
                Some(by_fields.iter().map(|f| map_field(f)).collect())
            }
            _ => None,
        }
    };

    // Walk stages forward so we track every field derived by earlier stages (`eval`,
    // `rex`, `spath`, `rename`, `lookup`, `bin`, `stats`, `streamstats`, `eventstats`,
    // `timechart`) and never rewrite a derived `by` key to `unmapped.<name>`
    // (`Fable R2 P0-1`), while still letting downstream aggregations override earlier ones.
    let mut derived: HashSet<String> = HashSet::new();
    let mut last_keys: Option<Vec<String>> = None;

    for stage in native_stages {
        match stage {
            PipeStage::Stats { by, .. } | PipeStage::Timechart { by, .. } if !by.is_empty() => {
                last_keys = Some(by.clone());
            }
            PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. }
                if !fields.is_empty() =>
            {
                last_keys = Some(fields.clone());
            }
            _ => {}
        }
        record_native_stage_derived_fields(stage, &mut derived);
    }

    for cmd in duckdb_stages {
        if let Some(keys) = extract_cmd_keys(cmd, &derived) {
            if !keys.is_empty() {
                last_keys = Some(keys);
            }
        }
        record_command_derived_fields(cmd, &mut derived);
    }

    for stage in post_stages {
        match stage {
            PostPipeStage::Command(cmd) => {
                if let Some(keys) = extract_cmd_keys(cmd, &derived) {
                    if !keys.is_empty() {
                        last_keys = Some(keys);
                    }
                }
            }
            PostPipeStage::Transaction { fields, .. } if !fields.is_empty() => {
                last_keys = Some(
                    fields
                        .iter()
                        .map(|f| resolve_pipeline_group_field(f, &derived, class_uid_hint))
                        .collect(),
                );
            }
            _ => {}
        }
        record_post_stage_derived_fields(stage, &mut derived);
    }

    last_keys.unwrap_or_default()
}

/// Stamp RFC 3339 `_first_seen` / `_last_seen` on an aggregate row when the
/// query did not produce them. `_last_seen` is the row's newest event time
/// (falling back to the window end); `_first_seen` is the window start, never
/// later than `_last_seen`. Values the query already produced are kept.
fn stamp_aggregate_bounds(
    row: &mut BTreeMap<String, Value>,
    row_max_ts: Option<i64>,
    window_start_ms: i64,
    window_end_ms: i64,
) {
    fn rfc3339(ms: i64) -> Option<Value> {
        DateTime::<Utc>::from_timestamp_millis(ms)
            .map(|dt| Value::String(dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)))
    }
    let last_ms = row_max_ts.unwrap_or(window_end_ms);
    let first_ms = window_start_ms.min(last_ms);
    if !row.contains_key("_last_seen") {
        if let Some(v) = rfc3339(last_ms) {
            row.insert("_last_seen".to_string(), v);
        }
    }
    if !row.contains_key("_first_seen") {
        if let Some(v) = rfc3339(first_ms) {
            row.insert("_first_seen".to_string(), v);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_alerts_from_rows(
    rule: &NanoOcsfRuleSpec,
    lookback_ms: i64,
    class_uid_hint: Option<u32>,
    rows: Vec<BTreeMap<String, Value>>,
    aggregated: bool,
    group_keys: &[String],
    explicit_group_by: &[String],
    count_aliases: &[String],
    window_start_ms: i64,
    window_end_ms: i64,
    fixed_bucket_start_ms: Option<i64>,
    is_late_arrival_backcheck: bool,
    window_source_types: &[Value],
    trust_row_source_type: bool,
) -> Vec<NanoDetectionAlert> {
    let min_threshold = rule.threshold.max(1);
    let mut alerts = Vec::new();
    let mut rows = rows;
    rows.iter_mut().for_each(strip_row_engine_stamps);

    if aggregated {
        let grouped_by_source_type = trust_row_source_type
            && group_keys.iter().any(|g| is_source_type_field_name(g));
        for mut row in rows {
            let row_max_ts = row
                .remove(INTERNAL_MAX_TS_COL)
                .and_then(|v| json_to_ts_ms(&v));

            let count =
                extract_row_match_count_for_rule(&row, count_aliases, group_keys).unwrap_or(1);
            if count < min_threshold {
                continue;
            }

            let entity_key = build_entity_key(&row, group_keys);
            let bucket_start_ms = fixed_bucket_start_ms.unwrap_or_else(|| {
                let anchor_ts = row_max_ts
                    .or_else(|| extract_row_timestamp_ms(&row))
                    .unwrap_or(window_end_ms);
                bucket_floor_ms(anchor_ts, lookback_ms)
            });

            // The internal max-ts column is stripped above; keep the canonical
            // aggregate bounds so the persisted alert always carries
            // `_first_seen` / `_last_seen` (the alert UI and the match
            // envelope key "when did this happen" off them). Stamped after the
            // bucket anchor so bucketing is unchanged.
            stamp_aggregate_bounds(&mut row, row_max_ts, window_start_ms, window_end_ms);

            // Always stamp `_nano_source_types` on aggregate alert rows so per-source alert RBAC
            // never falls back to `source_types = '{}'` (fail-open).
            let source_stamp: Vec<Value> = if grouped_by_source_type {
                if let Some(st) = row_concrete_source_type(&row) {
                    vec![Value::String(st)]
                } else {
                    window_source_types.to_vec()
                }
            } else {
                window_source_types.to_vec()
            };
            row.insert(
                "_nano_source_types".to_string(),
                Value::Array(source_stamp),
            );

            let dedup_hash = compute_alert_dedup_hash(
                &rule.id,
                rule.tenant_id.as_deref(),
                &entity_key,
                bucket_start_ms,
            );

            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                tenant_id: rule.tenant_id.clone(),
                severity: rule.severity.clone(),
                entity_key,
                match_count: count,
                window_start_ms,
                window_end_ms,
                window_bucket_start_ms: bucket_start_ms,
                dedup_hash,
                is_late_arrival_backcheck,
                matched_rows: vec![Value::Object(row.into_iter().collect())],
                scan_truncated: false,
            });
        }
    } else if rule.alert_mode == AlertMode::PerEvent {
        // Non-aggregated `AlertMode::PerEvent`: emit one alert per matched event (oldest-first)
        // preserving per-row entity attribution and deterministic per-event dedup hashes.
        let mut rows = rows;
        rows.sort_by(|a, b| {
            let ta = extract_row_timestamp_ms(a).unwrap_or(window_end_ms);
            let tb = extract_row_timestamp_ms(b).unwrap_or(window_end_ms);
            ta.cmp(&tb)
                .then_with(|| extract_row_event_id(a).cmp(&extract_row_event_id(b)))
        });
        for mut row in rows {
            row.remove(INTERNAL_MAX_TS_COL);
            let row_ts = extract_row_timestamp_ms(&row).unwrap_or(window_end_ms);
            let bucket_start_ms = fixed_bucket_start_ms
                .unwrap_or_else(|| bucket_floor_ms(row_ts, lookback_ms));
            let entity_key = if !explicit_group_by.is_empty() {
                build_entity_key(&row, explicit_group_by)
            } else if !group_keys.is_empty() {
                build_entity_key(&row, group_keys)
            } else {
                infer_row_entity_key(&row, rule.risk_entity_field.as_deref(), class_uid_hint)
            };
            let event_id = extract_row_event_id(&row);
            let dedup_hash = compute_per_event_alert_dedup_hash(
                &rule.id,
                rule.tenant_id.as_deref(),
                event_id.as_deref(),
                &row,
            );
            if !trust_row_source_type || row_concrete_source_type(&row).is_none() {
                row.insert(
                    "_nano_source_types".to_string(),
                    Value::Array(window_source_types.to_vec()),
                );
            }
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                tenant_id: rule.tenant_id.clone(),
                severity: rule.severity.clone(),
                entity_key,
                match_count: 1,
                window_start_ms,
                window_end_ms,
                window_bucket_start_ms: bucket_start_ms,
                dedup_hash,
                is_late_arrival_backcheck,
                matched_rows: vec![Value::Object(row.into_iter().collect())],
                scan_truncated: false,
            });
        }
    } else {
        // Non-aggregated `AlertMode::Grouped` rule: group surviving rows per entity key (and
        // optional `dedup_bucket_secs` suppression bucket for Tier-1 RealTime alignment) so
        // distinct entities in the same lookback window NEVER collapse into `"__global__"`!
        let bucket_override_ms = rule
            .dedup_bucket_secs
            .filter(|&s| s > 0)
            .map(|s| (s as i64).saturating_mul(1_000));
        let mut grouped: BTreeMap<
            (String, Option<i64>),
            (u64, Option<i64>, Vec<Value>, BTreeSet<String>, bool),
        > = BTreeMap::new();
        for row in rows {
            let entity_key = if !explicit_group_by.is_empty() {
                build_entity_key(&row, explicit_group_by)
            } else if !group_keys.is_empty() {
                build_entity_key(&row, group_keys)
            } else {
                infer_row_entity_key(&row, rule.risk_entity_field.as_deref(), class_uid_hint)
            };
            let ts = extract_row_timestamp_ms(&row);
            let bkt = bucket_override_ms.map(|b| bucket_floor_ms(ts.unwrap_or(window_end_ms), b));
            let row_st = row_concrete_source_type(&row);
            let entry = grouped
                .entry((entity_key, bkt))
                .or_insert_with(|| (0, None, Vec::new(), BTreeSet::new(), false));
            entry.0 += 1;
            if let Some(t) = ts {
                entry.1 = Some(match entry.1 {
                    Some(prev) => prev.max(t),
                    None => t,
                });
            }
            record_observed_source_type(&mut entry.3, &mut entry.4, row_st.as_deref());
            if entry.2.len() < RAW_SAMPLE_LIMIT {
                entry.2.push(Value::Object(row.into_iter().collect()));
            }
        }
        for (
            (entity_key, bkt_override),
            (count, max_ts, mut matched_rows, group_sources, group_has_unresolved),
        ) in grouped
        {
            if count < min_threshold {
                continue;
            }
            let bucket_start_ms = fixed_bucket_start_ms
                .or(bkt_override)
                .unwrap_or_else(|| bucket_floor_ms(max_ts.unwrap_or(window_end_ms), lookback_ms));
            let dedup_hash = compute_alert_dedup_hash(
                &rule.id,
                rule.tenant_id.as_deref(),
                &entity_key,
                bucket_start_ms,
            );
            let source_stamp = if !trust_row_source_type || (group_sources.is_empty() && group_has_unresolved) {
                window_source_types.to_vec()
            } else {
                build_nano_source_types_stamp(&group_sources, group_has_unresolved)
            };
            if matched_rows.is_empty() {
                matched_rows.push(json!({
                    "entity_key": &entity_key,
                    "count": count,
                    "_nano_source_types": source_stamp,
                }));
            } else if !trust_row_source_type
                || group_has_unresolved
                || count > matched_rows.len() as u64
                || matched_rows
                    .iter()
                    .all(|r| !value_has_concrete_source_type(r))
            {
                if let Some(obj) = matched_rows[0].as_object_mut() {
                    obj.insert("_nano_source_types".to_string(), Value::Array(source_stamp));
                }
            }
            alerts.push(NanoDetectionAlert {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                tenant_id: rule.tenant_id.clone(),
                severity: rule.severity.clone(),
                entity_key,
                match_count: count,
                window_start_ms,
                window_end_ms,
                window_bucket_start_ms: bucket_start_ms,
                dedup_hash,
                is_late_arrival_backcheck,
                matched_rows,
                scan_truncated: false,
            });
        }
    }

    alerts
}

fn extract_row_event_id(row: &BTreeMap<String, Value>) -> Option<String> {
    for key in ["_id", "id"] {
        if let Some(s) = row
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

/// Infer a canonical per-entity grouping key (`"<field>=<value>"`) from a non-aggregated row,
/// checking `risk_entity_field` first, then `OcsfProfile::entity_extraction_order()` (exact
/// parity with `ScoreCalculator`), falling back to `"__global__"` only when no entity field exists.
pub fn infer_row_entity_key(
    row: &BTreeMap<String, Value>,
    risk_entity_field: Option<&str>,
    class_uid_hint: Option<u32>,
) -> String {
    let lookup_non_empty = |field: &str| -> Option<String> {
        let val = lookup_row_field(row, field)?;
        let s = json_value_to_key_str(val.as_ref());
        let trimmed = s.trim();
        (!trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("unknown"))
            .then(|| trimmed.to_string())
    };
    if let Some(raw_field) = risk_entity_field
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(val) = lookup_non_empty(raw_field) {
            return format!("{raw_field}={val}");
        }
        let mapped = map_udm_to_ocsf_field_for_class(raw_field, class_uid_hint);
        if mapped.as_ref() != raw_field {
            if let Some(val) = lookup_non_empty(mapped.as_ref()) {
                return format!("{raw_field}={val}");
            }
        }
    }
    let profile = OcsfProfile::new();
    for &(_role, field) in profile.entity_extraction_order() {
        if let Some(val) = lookup_non_empty(field) {
            return format!("{field}={val}");
        }
    }
    "__global__".to_string()
}

fn resolve_btree_field_exact<'a>(
    row: &'a BTreeMap<String, Value>,
    field: &str,
) -> Option<Cow<'a, Value>> {
    let direct = row.get(field);
    if let Some(v) = direct {
        if !v.is_null() && v.as_str() != Some("") {
            return Some(Cow::Borrowed(v));
        }
    }
    let expand = field == "unmapped"
        || field.starts_with("unmapped.")
        || field == "ext"
        || field.starts_with("ext.");
    // Check flat JSON-encoded string parent columns (e.g. `unmapped.authorization_info = "[{...}]"`).
    if let Some((parent, sub)) = find_json_string_parent_col(field, |p| row.contains_key(p)) {
        if let Some(pv) = row.get(&parent) {
            let vals = extract_json_leaf_strings(pv, &sub, expand);
            if !vals.is_empty() {
                return Some(match vals.len() {
                    1 => Cow::Owned(Value::String(vals.into_iter().next().unwrap())),
                    _ => Cow::Owned(Value::Array(vals.into_iter().map(Value::String).collect())),
                });
            }
        }
    }
    // Check nested object / array / JSON-encoded string rooted at first segment (e.g. `row["unmapped"]`).
    if let Some(dot) = field.find('.') {
        let root = &field[..dot];
        let rest = &field[dot + 1..];
        if let Some(rv) = row.get(root) {
            let vals = extract_json_leaf_strings(rv, rest, expand);
            if !vals.is_empty() {
                return Some(match vals.len() {
                    1 => Cow::Owned(Value::String(vals.into_iter().next().unwrap())),
                    _ => Cow::Owned(Value::Array(vals.into_iter().map(Value::String).collect())),
                });
            }
        }
    }
    // Check `unmapped_tail` JSON string column when present in materialized rows.
    if let Some(tail_str) = row.get(UNMAPPED_TAIL_COLUMN).and_then(Value::as_str) {
        if let Some(tail_doc) = try_parse_json_container_str(tail_str) {
            let vals = if let Some(bare) = field.strip_prefix("unmapped.") {
                let mut v = extract_json_leaf_strings(&tail_doc, bare, true);
                if v.is_empty() {
                    v = extract_json_leaf_strings(&tail_doc, field, true);
                }
                v
            } else if let Some(sr) = tail_doc.get("__spilled_root__") {
                extract_json_leaf_strings(sr, field, expand)
            } else {
                Vec::new()
            };
            if !vals.is_empty() {
                return Some(match vals.len() {
                    1 => Cow::Owned(Value::String(vals.into_iter().next().unwrap())),
                    _ => Cow::Owned(Value::Array(vals.into_iter().map(Value::String).collect())),
                });
            }
        }
    }
    direct.map(Cow::Borrowed)
}

fn lookup_row_field_with_label<'r, 'f>(
    row: &'r BTreeMap<String, Value>,
    field: &'f str,
) -> Option<(&'f str, Cow<'r, Value>)> {
    if let Some(v) = resolve_btree_field_exact(row, field) {
        return Some((field, v));
    }
    // Fable R2 P0-1: Resolve cleanly across both `unmapped.<name>` and bare `<name>`
    // row keys (e.g. post-pipeline `stats` rows keyed by raw typed name vs DuckDB/native
    // rows keyed by `unmapped.<name>`), while guarding BOTH directions with
    // `!OcsfProfile::bare_unmapped_collides` so neither `unmapped.source_type` reads
    // `row["source_type"]` nor `source_type` reads `row["unmapped.source_type"]`.
    if let Some(bare) = field
        .strip_prefix("unmapped.")
        .filter(|b| !b.is_empty() && !OcsfProfile::bare_unmapped_collides(b))
    {
        if let Some(v) = resolve_btree_field_exact(row, bare) {
            return Some((bare, v));
        }
    } else if !field.is_empty() && !OcsfProfile::bare_unmapped_collides(field) {
        let prefixed = format!("unmapped.{field}");
        if let Some(v) = resolve_btree_field_exact(row, &prefixed) {
            return Some((field, v));
        }
    }
    None
}

fn lookup_row_field<'a>(row: &'a BTreeMap<String, Value>, field: &str) -> Option<Cow<'a, Value>> {
    lookup_row_field_with_label(row, field).map(|(_, v)| v)
}

fn extract_row_timestamp_ms(row: &BTreeMap<String, Value>) -> Option<i64> {
    for key in [
        "_time_bucket_ms",
        "event_time_ms",
        "end_time",
        "start_time",
        "timestamp",
        "_time",
    ] {
        if let Some(ts) = row.get(key).and_then(json_to_ts_ms) {
            return Some(ts);
        }
    }
    None
}

fn json_to_ts_ms(v: &Value) -> Option<i64> {
    if let Some(n) = json_to_i64(v) {
        if n <= 0 {
            return None;
        }
        return Some(if n < 100_000_000_000 {
            n.saturating_mul(1_000)
        } else {
            n
        });
    }
    if let Value::Number(num) = v {
        if let Some(f) = num.as_f64() {
            if f.is_finite() && f > 0.0 {
                let n = f as i64;
                if n > 0 {
                    return Some(if n < 100_000_000_000 {
                        n.saturating_mul(1_000)
                    } else {
                        n
                    });
                }
            }
        }
    }
    if let Value::String(s) = v {
        if let Ok(dt) = DateTime::parse_from_rfc3339(s.trim()) {
            let ms = dt.timestamp_millis();
            return (ms > 0).then_some(ms);
        }
    }
    None
}

/// Extract the effective match count from an aggregated detection row, checking:
/// 1. Explicit pipeline `count` / `dc` aliases (e.g. `| stats count as hits`, `| stats dc(x) as ports`),
/// 2. Standard count column names (`count`, `eventcount`, `event_count`, `events`, `total`, `count(...)`, `dc(...)`),
/// 3. Fallback to an unambiguous non-group, non-timestamp integer metric column (e.g. after `| rename`).
pub fn extract_row_match_count_for_rule(
    row: &BTreeMap<String, Value>,
    count_aliases: &[String],
    group_keys: &[String],
) -> Option<u64> {
    for alias in count_aliases {
        if let Some(v) = row.get(alias.as_str()).and_then(json_to_u64) {
            return Some(v);
        }
    }
    if let Some(n) = extract_row_match_count(row) {
        return Some(n);
    }
    // Fallback for renamed/aliased count columns not present in `count_aliases`: collect integer
    // non-group, non-internal, non-timestamp metric columns.
    const IGNORED_META_KEYS: &[&str] = &[
        "time",
        "timestamp",
        "event_time_ms",
        "start_time",
        "end_time",
        "class_uid",
        "category_uid",
        "activity_id",
        "type_uid",
        "severity_id",
        "status_id",
        "disposition_id",
        "action_id",
        "risk_score",
        "risk_level_id",
        "percent",
    ];
    let mut integer_metrics: Vec<(&str, u64)> = Vec::new();
    for (k, v) in row {
        if k.starts_with('_')
            || IGNORED_META_KEYS.contains(&k.as_str())
            || group_keys.iter().any(|g| {
                g == k
                    || (!OcsfProfile::bare_unmapped_collides(k)
                        && g.strip_prefix("unmapped.") == Some(k.as_str()))
                    || (!OcsfProfile::bare_unmapped_collides(g)
                        && k.strip_prefix("unmapped.") == Some(g.as_str()))
            })
        {
            continue;
        }
        // Only treat exact integer values (or integer strings) as count candidates — never floor
        // floating-point averages/rates (`0.5` -> `0`) into false threshold drops!
        let int_val = match v {
            Value::Number(n) => n.as_u64(),
            Value::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        };
        if let Some(n) = int_val {
            integer_metrics.push((k.as_str(), n));
        }
    }
    if integer_metrics.len() == 1 {
        return Some(integer_metrics[0].1);
    }
    if integer_metrics.len() > 1 {
        for &(k, n) in &integer_metrics {
            let kl = k.to_ascii_lowercase();
            if kl.contains("count")
                || kl.contains("hit")
                || kl.contains("total")
                || kl.contains("fail")
                || kl.contains("event")
                || kl.contains("attempt")
                || kl.contains("distinct")
                || kl.contains("unique")
                || kl.contains("num_")
            {
                return Some(n);
            }
        }
    }
    None
}

fn extract_row_match_count(row: &BTreeMap<String, Value>) -> Option<u64> {
    for key in ["count", "eventcount", "event_count"] {
        if let Some(v) = row.get(key).and_then(json_to_u64) {
            return Some(v);
        }
    }
    // Support custom count aliases like `count(...)` or `dc(...)` when no literal `count` exists.
    for (k, v) in row {
        if k.starts_with("count(") || k.starts_with("dc(") || k == "events" || k == "total" {
            if let Some(n) = json_to_u64(v) {
                return Some(n);
            }
        }
    }
    None
}

fn build_entity_key(row: &BTreeMap<String, Value>, group_keys: &[String]) -> String {
    if group_keys.is_empty() {
        return "__global__".to_string();
    }
    let mut parts = Vec::with_capacity(group_keys.len());
    for field in group_keys {
        let (key_label, val) = match lookup_row_field_with_label(row, field) {
            Some((label, v)) => (label, json_value_to_key_str(v.as_ref())),
            None => (field.as_str(), String::new()),
        };
        parts.push(format!("{key_label}={val}"));
    }
    parts.join("|")
}

fn json_value_to_key_str(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

fn json_to_i64(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok()))
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f as i64)),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| s.trim().parse::<f64>().ok().filter(|f| f.is_finite()).map(|f| f as i64)),
        _ => None,
    }
}

fn json_to_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok()))
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite() && *f >= 0.0)
                    .map(|f| f as u64)
            }),
        Value::String(s) => s.trim().parse::<u64>().ok().or_else(|| {
            s.trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite() && *f >= 0.0)
                .map(|f| f as u64)
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::live_store::{
        write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
    };
    use nano_spool::storage::writer::WriterConfig;
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
    use std::path::PathBuf;

    struct TempDirGuard(PathBuf);

    #[test]
    fn aggregate_rows_get_canonical_first_and_last_seen() {
        let mut row: BTreeMap<String, Value> = BTreeMap::new();
        row.insert("count".into(), json!(5));
        // 2026-07-01T10:00:00Z .. row max 10:30, window end 11:00
        let start = 1_782_900_000_000_i64;
        stamp_aggregate_bounds(&mut row, Some(start + 1_800_000), start, start + 3_600_000);
        assert_eq!(row["_first_seen"], json!("2026-07-01T10:00:00.000Z"));
        assert_eq!(row["_last_seen"], json!("2026-07-01T10:30:00.000Z"));

        // No row max: _last_seen falls back to the window end.
        let mut row: BTreeMap<String, Value> = BTreeMap::new();
        stamp_aggregate_bounds(&mut row, None, start, start + 3_600_000);
        assert_eq!(row["_last_seen"], json!("2026-07-01T11:00:00.000Z"));

        // Query-produced bounds are kept.
        let mut row: BTreeMap<String, Value> = BTreeMap::new();
        row.insert("_last_seen".into(), json!("custom"));
        stamp_aggregate_bounds(&mut row, Some(start), start, start + 1);
        assert_eq!(row["_last_seen"], json!("custom"));
        assert!(row.contains_key("_first_seen"));
    }

    fn plan_result(
        rows: Vec<BTreeMap<String, Value>>,
        truncated: bool,
    ) -> nano_spool::query::QueryResult {
        nano_spool::query::QueryResult {
            columns: Vec::new(),
            rows,
            arrow_batches: Vec::new(),
            gear: nano_spool::query::ExecutionGear::Gear1PureRust,
            executed_gear: "gear1-rust".to_string(),
            rows_scanned: 0,
            elapsed_ms: 0.0,
            generated_sql: None,
            truncated,
        }
    }

    /// P1-1: a plain Gear-1 plan whose engine result cap truncated output must surface
    /// `scan_cap_truncated` (previously hardcoded `false` on both the empty and non-empty paths).
    #[test]
    fn p1_1_plain_plan_result_propagates_engine_truncation() {
        let row: BTreeMap<String, Value> =
            [("src_endpoint.ip".to_string(), json!("10.0.0.1"))].into_iter().collect();

        let mut built_with = None;
        let out =
            RuleWindowEvalOutput::from_plan_result(plan_result(vec![row.clone()], true), |rows| {
                built_with = Some(rows.len());
                Vec::new()
            });
        assert!(
            out.scan_cap_truncated,
            "truncated engine result must mark the window truncated"
        );
        assert_eq!(built_with, Some(1), "non-empty rows must reach the alert builder");

        // Truncated but zero surviving rows: still reported, builder not invoked.
        let out = RuleWindowEvalOutput::from_plan_result(plan_result(Vec::new(), true), |_| {
            panic!("builder must not run for empty rows")
        });
        assert!(out.scan_cap_truncated);
        assert!(out.alerts.is_empty());

        // Complete result stays untruncated.
        let out =
            RuleWindowEvalOutput::from_plan_result(plan_result(vec![row], false), |_| Vec::new());
        assert!(!out.scan_cap_truncated);
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "{prefix}_{}_{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_auth_failure(ts_ms: i64, src_ip: &str, user: &str, seq: u64) -> OcsfRecord {
        let stid = deterministic_source_type_id("okta_ocsf");
        OcsfRecord {
            id: mint_uuidv8(ts_ms, 3002, 1, seq),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: stid,
            source_type: "okta_ocsf".to_string(),
            payload: json!({
                "class_uid": 3002,
                "status_id": 2,
                "activity_id": 1,
                "src_endpoint": { "ip": src_ip },
                "user": { "name": user },
                "message": format!("Failed login for {user} from {src_ip}")
            }),
            wire_bytes: 220,
            matched_rule_ids: Vec::new(),
        }
    }

    fn make_dns_event(ts_ms: i64, src_ip: &str, domain: &str, seq: u64) -> OcsfRecord {
        let stid = deterministic_source_type_id("zeek_dns_ocsf");
        OcsfRecord {
            id: mint_uuidv8(ts_ms, 4003, 1, seq),
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms,
            class_uid: 4003,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: stid,
            source_type: "zeek_dns_ocsf".to_string(),
            payload: json!({
                "class_uid": 4003,
                "src_endpoint": { "ip": src_ip },
                "query": { "hostname": domain },
                "message": format!("DNS query for {domain}")
            }),
            wire_bytes: 180,
            matched_rule_ids: Vec::new(),
        }
    }

    fn commit_seg(
        dir: &std::path::Path,
        coord: &ManifestCoordinator,
        seg_id: &str,
        records: Vec<OcsfRecord>,
    ) {
        let fname = format!("{seg_id}.seg");
        let path = dir.join(&fname);
        let (meta, _) = write_segment_atomic_with_sidecar(
            &path,
            records,
            WriterConfig {
                segment_id: seg_id.to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, "l0"), None)
            .unwrap();
    }

    #[test]
    fn end_to_end_normal_72h_backcheck_80h_skip_class_prune_and_zero_duplicates() {
        let tmp = TempDirGuard::new("nano_ocsf_detections_e2e");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();

        // Anchor `now_ms` neatly on an hour boundary (`lookback = 300s` = 5 min).
        let now_ms: i64 = 1_760_400_000_000;
        let lookback_secs: u64 = 300;

        // Brute-force threshold rule: count >= 5 failed auth events by src_endpoint.ip
        let auth_rule = NanoOcsfRuleSpec {
            id: "rule-auth-bruteforce".to_string(),
            name: "Auth Brute Force (>=5 failed logins)".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2 | stats count by src_endpoint.ip".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs,
            threshold: 5,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rules = vec![auth_rule];

        // (a) Write current-window segment with 6 failed logins from 198.51.100.10
        //     and 2 failed logins from 198.51.100.20 (below threshold 5).
        let mut current_recs = Vec::new();
        for i in 0..6u64 {
            current_recs.push(make_auth_failure(
                now_ms - 120_000 + (i as i64) * 5_000,
                "198.51.100.10",
                "alice",
                100 + i,
            ));
        }
        for i in 0..2u64 {
            current_recs.push(make_auth_failure(
                now_ms - 90_000 + (i as i64) * 5_000,
                "198.51.100.20",
                "bob",
                200 + i,
            ));
        }
        commit_seg(&tmp.0, &coord, "seg_current_auth", current_recs);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));

        // Tick 1: normal threshold rule fires ONCE for 198.51.100.10 (count == 6 >= 5).
        let rep1 = runner.tick(&rules, now_ms).unwrap();
        assert!(rep1.errors.is_empty(), "unexpected errors: {:?}", rep1.errors);
        assert_eq!(rep1.normal_evaluations, 1);
        assert_eq!(rep1.backcheck_evaluations, 0);
        assert_eq!(rep1.alerts.len(), 1);
        assert_eq!(rep1.alerts[0].rule_id, "rule-auth-bruteforce");
        assert_eq!(rep1.alerts[0].entity_key, "src_endpoint.ip=198.51.100.10");
        assert_eq!(rep1.alerts[0].match_count, 6);
        assert!(!rep1.alerts[0].is_late_arrival_backcheck);

        // (e-1) Re-running tick immediately produces 0 duplicate alerts!
        let rep1_rerun = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(rep1_rerun.alerts.len(), 0, "re-running tick must emit 0 duplicates");
        assert_eq!(rep1_rerun.deduplicated_alerts, 1);
        assert_eq!(rep1_rerun.new_segments_seen, 0);

        // (b) A 60-hour-late segment arrives (within 72h Chronicle back-check window!) with
        //     7 failed logins from 203.0.113.60.
        let t_60h_ago = now_ms - 60 * MS_PER_HOUR + 15_000;
        let late_60h_recs: Vec<OcsfRecord> = (0..7u64)
            .map(|i| {
                make_auth_failure(
                    t_60h_ago + (i as i64) * 3_000,
                    "203.0.113.60",
                    "charlie",
                    300 + i,
                )
            })
            .collect();
        commit_seg(&tmp.0, &coord, "seg_late_60h_auth", late_60h_recs);

        let rep2 = runner.tick(&rules, now_ms).unwrap();
        assert!(rep2.errors.is_empty(), "unexpected errors: {:?}", rep2.errors);
        assert_eq!(rep2.new_segments_seen, 1);
        assert_eq!(rep2.backcheck_windows_planned, 1);
        assert_eq!(rep2.backcheck_evaluations, 1);
        assert_eq!(rep2.alerts.len(), 1);
        assert_eq!(rep2.alerts[0].entity_key, "src_endpoint.ip=203.0.113.60");
        assert_eq!(rep2.alerts[0].match_count, 7);
        assert!(
            rep2.alerts[0].is_late_arrival_backcheck,
            "60h late segment alert must be tagged is_late_arrival_backcheck == true"
        );
        // Verify matched_events JSON carries backcheck annotation for PostgreSQL persistence.
        let pg_json = rep2.alerts[0].to_matched_events_json();
        assert_eq!(
            pg_json[0]["_nano_late_arrival_backcheck"],
            Value::Bool(true)
        );

        // (c) An 80-hour-late segment arrives (OUTSIDE the 72h back-check window!) with 10 failures.
        let t_80h_ago = now_ms - 80 * MS_PER_HOUR + 10_000;
        let late_80h_recs: Vec<OcsfRecord> = (0..10u64)
            .map(|i| {
                make_auth_failure(
                    t_80h_ago + (i as i64) * 2_000,
                    "203.0.113.80",
                    "dave",
                    400 + i,
                )
            })
            .collect();
        commit_seg(&tmp.0, &coord, "seg_late_80h_auth", late_80h_recs);

        let rep3 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(rep3.new_segments_seen, 1);
        assert_eq!(rep3.late_segments_expired_skipped, 1);
        assert_eq!(rep3.backcheck_windows_planned, 0);
        assert_eq!(rep3.backcheck_evaluations, 0);
        assert!(
            rep3.alerts.is_empty(),
            "80h late segment outside 72h horizon must be skipped cleanly"
        );

        // (d) An unrelated class_uid (4003 DNS) 30-hour-late segment arrives -> ZERO back-check evals!
        let t_30h_ago = now_ms - 30 * MS_PER_HOUR + 5_000;
        let late_dns_recs: Vec<OcsfRecord> = (0..8u64)
            .map(|i| {
                make_dns_event(
                    t_30h_ago + (i as i64) * 1_000,
                    "198.51.100.99",
                    "suspicious.example",
                    500 + i,
                )
            })
            .collect();
        commit_seg(&tmp.0, &coord, "seg_late_30h_dns", late_dns_recs);

        let rep4 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(rep4.new_segments_seen, 1);
        assert_eq!(rep4.late_segments_expired_skipped, 0);
        assert_eq!(
            rep4.backcheck_windows_planned, 0,
            "unrelated class_uid late segment must plan 0 back-check windows"
        );
        assert_eq!(
            rep4.backcheck_evaluations, 0,
            "unrelated class_uid late segment must trigger 0 rule re-evaluations"
        );
        assert!(rep4.alerts.is_empty());

        // (e-2) Another late segment touching the SAME 60h historical bucket triggers back-check
        //       execution, yet deterministic dedup suppresses any duplicate alert for 203.0.113.60!
        let late_60h_extra = vec![make_auth_failure(
            t_60h_ago + 40_000,
            "203.0.113.60",
            "charlie",
            600,
        )];
        commit_seg(&tmp.0, &coord, "seg_late_60h_auth_extra", late_60h_extra);

        let rep5 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(rep5.backcheck_evaluations, 1);
        assert!(
            rep5.alerts.is_empty(),
            "overlapping 72h back-check on already-alerted bucket must emit 0 duplicates"
        );
        assert!(rep5.deduplicated_alerts >= 1);

        // (e-3) Re-running tick once more emits 0 alerts and 0 back-checks.
        let rep6 = runner.tick(&rules, now_ms).unwrap();
        assert!(rep6.alerts.is_empty());
        assert_eq!(rep6.backcheck_evaluations, 0);
    }

    #[test]
    fn dedup_hash_is_deterministic_and_collision_resistant() {
        let h1 = compute_alert_dedup_hash("rule-1", Some("acme"), "ip=10.0.0.1", 1_760_000_000_000);
        let h2 = compute_alert_dedup_hash("rule-1", Some("acme"), "ip=10.0.0.1", 1_760_000_000_000);
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        // Boundary shift ("rule-1a" + "cme" vs "rule-1" + "acme") must NOT collide!
        let h3 = compute_alert_dedup_hash("rule-1a", Some("cme"), "ip=10.0.0.1", 1_760_000_000_000);
        assert_ne!(h1, h3);

        // Different bucket start must differ.
        let h4 = compute_alert_dedup_hash("rule-1", Some("acme"), "ip=10.0.0.1", 1_760_000_300_000);
        assert_ne!(h1, h4);
    }

    #[test]
    fn overlapping_normal_tick_and_late_segment_in_same_bucket_never_double_fire() {
        let tmp = TempDirGuard::new("nano_ocsf_detections_overlap");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();

        // Bucket [1_760_400_000_000 .. 1_760_400_299_999] (5-min bucket).
        // Run normal tick at `bucket_start + 360s` (1 min into NEXT bucket), so current window is
        // `[bucket_start + 60s .. bucket_start + 360s]` — straddling the bucket boundary!
        let bucket_start: i64 = 1_760_400_000_000;
        let now_ms: i64 = bucket_start + 360_000;

        let rules = vec![NanoOcsfRuleSpec {
            id: "rule-straddle".to_string(),
            name: "Straddle Test".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: None, // Also verifies automatic class_uid extraction from nPL!
            lookback_secs: 300,
            threshold: 5,
            severity: "medium".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        }];

        // On-time segment with 5 failures at `bucket_start + 120s` (inside current window AND inside `bucket_start`).
        let ontime: Vec<OcsfRecord> = (0..5u64)
            .map(|i| make_auth_failure(bucket_start + 120_000 + (i as i64) * 1_000, "10.9.9.9", "eve", i))
            .collect();
        commit_seg(&tmp.0, &coord, "seg_ontime", ontime);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));

        let rep1 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(rep1.alerts.len(), 1);
        assert_eq!(rep1.alerts[0].window_bucket_start_ms, bucket_start);
        assert!(!rep1.alerts[0].is_late_arrival_backcheck);

        // Now a late segment arrives for `bucket_start + 10s` (< current_window_start = bucket_start + 60s),
        // triggering a back-check on `bucket_start`! Must dedup cleanly against normal tick's alert!
        let late = vec![make_auth_failure(bucket_start + 10_000, "10.9.9.9", "eve", 99)];
        commit_seg(&tmp.0, &coord, "seg_late_same_bucket", late);

        let rep2 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(rep2.backcheck_evaluations, 1);
        assert!(
            rep2.alerts.is_empty(),
            "normal tick + overlapping back-check on the same bucket must NEVER double-fire"
        );
    }

    #[test]
    fn postgres_style_where_threshold_and_bounded_backcheck_cap_work_cleanly() {
        let tmp = TempDirGuard::new("nano_ocsf_detections_pg_where_cap");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();

        let now_ms: i64 = 1_760_400_000_000;
        let rules = vec![NanoOcsfRuleSpec {
            id: "rule-pg-style".to_string(),
            name: "PG Style Where Count Rule".to_string(),
            tenant_id: None,
            npl_query:
                "class_uid=3002 status_id=2 | stats count by src_endpoint.ip | where count >= 5"
                    .to_string(),
            class_uid_hint: None,
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        }];

        // Write a wide late segment spanning 10 buckets (50 minutes) 24h ago, with 5 failures in
        // the earliest bucket and 1 event in the 10th bucket, while capping backcheck windows to 3.
        let t_24h_ago = now_ms - 24 * MS_PER_HOUR;
        let mut recs: Vec<OcsfRecord> = (0..5u64)
            .map(|i| make_auth_failure(t_24h_ago + (i as i64) * 1_000, "198.51.100.55", "ops", i))
            .collect();
        recs.push(make_auth_failure(
            t_24h_ago + 9 * 300_000 + 1_000,
            "198.51.100.55",
            "ops",
            99,
        ));
        commit_seg(&tmp.0, &coord, "seg_wide_24h", recs);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_backcheck_windows_per_tick(3),
        );

        let rep = runner.tick(&rules, now_ms).unwrap();
        assert!(rep.errors.is_empty(), "unexpected errors: {:?}", rep.errors);
        assert_eq!(rep.backcheck_windows_planned, 3);
        assert_eq!(rep.backcheck_windows_capped, 7);
        assert_eq!(rep.alerts.len(), 1);
        assert_eq!(rep.alerts[0].entity_key, "src_endpoint.ip=198.51.100.55");
        assert_eq!(rep.alerts[0].match_count, 5);
        assert!(rep.alerts[0].is_late_arrival_backcheck);
    }

    #[test]
    fn p1_8_wildcard_detection_rule_excludes_2004_findings_preventing_feedback_loop() {
        let tmp = TempDirGuard::new("nano_ocsf_p1_8_no_signal_loop");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms: i64 = 1_760_400_000_000;

        let proc_stid = nano_spool::ingest::deterministic_source_type_id("windows_sysmon");
        let df_stid = nano_spool::ingest::deterministic_source_type_id("detection_finding");

        // Write 3 OCSF 2004 detection findings containing `mimikatz.exe`
        let finding_recs: Vec<OcsfRecord> = (0..3u64)
            .map(|i| OcsfRecord {
                id: nano_spool::types::mint_uuidv8(now_ms - 5_000 + (i as i64) * 100, 2004, 1, 10 + i),
                event_time_ms: now_ms - 5_000 + (i as i64) * 100,
                ingest_time_ms: now_ms,
                class_uid: 2004,
                ocsf_version: nano_spool::types::OcsfVersion::V1_10,
                source_type_id: df_stid,
                source_type: "detection_finding".to_string(),
                payload: json!({
                    "class_uid": 2004,
                    "source_type": "detection_finding",
                    "finding_info": { "uid": format!("f-{i}"), "title": "mimikatz.exe detected" },
                    "process": { "name": "mimikatz.exe" }
                }),
                wire_bytes: 180,
                matched_rule_ids: Vec::new(),
            })
            .collect();
        commit_seg(&tmp.0, &coord, "seg_findings_2004", finding_recs);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));

        // Wildcard rule (no class_uid_hint) matching `process.name="mimikatz.exe"`
        let wildcard_rule = NanoOcsfRuleSpec {
            id: "rule-wildcard-mimikatz".to_string(),
            name: "Wildcard Mimikatz".to_string(),
            tenant_id: None,
            npl_query: r#"process.name="mimikatz.exe""#.to_string(),
            class_uid_hint: None,
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };

        // With ONLY 2004 findings present, wildcard log rule MUST emit ZERO alerts!
        let rep0 = runner.tick(std::slice::from_ref(&wildcard_rule), now_ms).unwrap();
        assert!(
            rep0.alerts.is_empty(),
            "P1-8: wildcard rule must NEVER fire on class_uid=2004 detection findings"
        );
        let manual0 = runner
            .evaluate_single_rule_range(
                &wildcard_rule,
                now_ms - 60_000,
                now_ms,
                &nanosiem_core::auth::ScopeSet::unrestricted(),
            )
            .unwrap();
        assert!(manual0.is_empty());

        // Now add 1 real 1007 log event: wildcard rule fires with match_count == 1 (NOT 4!).
        let log_rec = vec![OcsfRecord {
            id: nano_spool::types::mint_uuidv8(now_ms - 2_000, 1007, 1, 99),
            event_time_ms: now_ms - 2_000,
            ingest_time_ms: now_ms,
            class_uid: 1007,
            ocsf_version: nano_spool::types::OcsfVersion::V1_10,
            source_type_id: proc_stid,
            source_type: "windows_sysmon".to_string(),
            payload: json!({
                "class_uid": 1007,
                "source_type": "windows_sysmon",
                "process": { "name": "mimikatz.exe" }
            }),
            wire_bytes: 160,
            matched_rule_ids: Vec::new(),
        }];
        commit_seg(&tmp.0, &coord, "seg_log_1007", log_rec);

        let rep1 = runner.tick(std::slice::from_ref(&wildcard_rule), now_ms).unwrap();
        assert_eq!(rep1.alerts.len(), 1);
        assert_eq!(
            rep1.alerts[0].match_count, 1,
            "only the real 1007 log event should match, never the 3 2004 findings"
        );
    }

    #[test]
    fn nan_6042_non_dropping_late_arrival_watermark_and_grouped_parallel_eval() {
        let tmp = TempDirGuard::new("nano_ocsf_nan_6042_detect");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms: i64 = 1_760_500_000_000;
        let t_late_base = bucket_floor_ms(now_ms - 24 * MS_PER_HOUR, 300_000);

        // 1. Write ONE wide late segment spanning 10 aligned 5m buckets (50m total) with distinct
        //    brute-force bursts in bucket 0, bucket 5, AND bucket 9! With `max_backcheck_windows_per_tick = 3`,
        //    all 3 alerts MUST eventually fire across 4 ticks with ZERO dropped windows and ZERO duplicates!
        let mut late_recs = Vec::new();
        for (idx, (bucket_i, ip)) in [
            (0i64, "198.51.100.1"),
            (5i64, "198.51.100.2"),
            (9i64, "198.51.100.3"),
        ]
        .into_iter()
        .enumerate()
        {
            for k in 0..5u64 {
                late_recs.push(make_auth_failure(
                    t_late_base + bucket_i * 300_000 + (k as i64) * 1_000,
                    ip,
                    "bob",
                    (idx as u64) * 100 + k,
                ));
            }
        }
        commit_seg(&tmp.0, &coord, "seg_late_10_buckets", late_recs);

        let rules = vec![NanoOcsfRuleSpec {
            id: "rule-bf-drain".to_string(),
            name: "Brute Force Drain".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 5,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        }];

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_backcheck_windows_per_tick(3),
        );

        let r1 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(r1.backcheck_windows_planned, 3);
        assert_eq!(r1.backcheck_windows_capped, 7);
        assert_eq!(r1.alerts.len(), 1);
        assert_eq!(r1.alerts[0].entity_key, "src_endpoint.ip=198.51.100.1");
        assert_eq!(runner.seen_segment_count(), 0, "segment must NOT be marked seen while 7 windows remain!");
        assert_eq!(runner.pending_backcheck_segment_count(), 1);

        let r2 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(r2.backcheck_windows_planned, 3);
        assert_eq!(r2.backcheck_windows_capped, 4);
        assert_eq!(r2.alerts.len(), 1);
        assert_eq!(r2.alerts[0].entity_key, "src_endpoint.ip=198.51.100.2");
        assert_eq!(runner.seen_segment_count(), 0);

        let r3 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(r3.backcheck_windows_planned, 3);
        assert_eq!(r3.backcheck_windows_capped, 1);
        assert!(r3.alerts.is_empty());
        assert_eq!(runner.seen_segment_count(), 0);

        let r4 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(r4.backcheck_windows_planned, 1);
        assert_eq!(r4.backcheck_windows_capped, 0);
        assert_eq!(r4.alerts.len(), 1);
        assert_eq!(r4.alerts[0].entity_key, "src_endpoint.ip=198.51.100.3");
        assert_eq!(runner.seen_segment_count(), 1, "segment promoted ONLY once all 10 windows complete");
        assert_eq!(runner.pending_backcheck_segment_count(), 0);

        // Tick 5: fully drained -> 0 planned, 0 alerts, 0 duplicates!
        let r5 = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(r5.backcheck_windows_planned, 0);
        assert_eq!(r5.backcheck_windows_capped, 0);
        assert!(r5.alerts.is_empty());

        // 2. Shared-Scan Parallel Tier-1 Grouping across 24 rules spanning multiple (class_uid, lookback)
        //    groups + error isolation on 1 broken rule!
        let proc_stid = deterministic_source_type_id("windows_sysmon");
        let live_proc: Vec<OcsfRecord> = (0..6u64)
            .map(|i| OcsfRecord {
                id: nano_spool::types::mint_uuidv8(now_ms - 5_000 + (i as i64) * 100, 1007, 1, 500 + i),
                event_time_ms: now_ms - 5_000 + (i as i64) * 100,
                ingest_time_ms: now_ms,
                class_uid: 1007,
                ocsf_version: nano_spool::types::OcsfVersion::V1_10,
                source_type_id: proc_stid,
                source_type: "windows_sysmon".to_string(),
                payload: json!({
                    "class_uid": 1007,
                    "source_type": "windows_sysmon",
                    "device": { "hostname": "wks-par" },
                    "process": { "name": format!("tool_{}.exe", i % 3) }
                }),
                wire_bytes: 160,
                matched_rule_ids: Vec::new(),
            })
            .collect();
        let live_auth: Vec<OcsfRecord> = (0..4u64)
            .map(|i| make_auth_failure(now_ms - 4_000 + (i as i64) * 100, "10.0.0.99", "admin", 900 + i))
            .collect();
        commit_seg(&tmp.0, &coord, "seg_live_1007", live_proc);
        commit_seg(&tmp.0, &coord, "seg_live_3002", live_auth);

        let mut many_rules = Vec::new();
        // 10 shared-scan 1007 rules in group (1007, 300s)
        for i in 0..10usize {
            many_rules.push(NanoOcsfRuleSpec {
                id: format!("r-1007-{i:02}"),
                name: format!("Proc Rule {i}"),
                tenant_id: None,
                npl_query: format!(r#"class_uid=1007 process.name="tool_{}.exe""#, i % 3),
                class_uid_hint: Some(1007),
                lookback_secs: 300,
                threshold: 2,
                severity: "medium".to_string(),
                group_by_fields: vec!["device.hostname".to_string()],
                enabled: true,
                ..Default::default()
            });
        }
        // 10 shared-scan 3002 rules in group (3002, 600s)
        for i in 0..10usize {
            many_rules.push(NanoOcsfRuleSpec {
                id: format!("r-3002-{i:02}"),
                name: format!("Auth Rule {i}"),
                tenant_id: None,
                npl_query: "class_uid=3002 status_id=2".to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 600,
                threshold: 4,
                severity: "high".to_string(),
                group_by_fields: vec!["src_endpoint.ip".to_string()],
                enabled: true,
                ..Default::default()
            });
        }
        // 3 complex QueryEngine rules (`| stats count by ... | where count >= 2`) + 1 broken rule
        for i in 0..3usize {
            many_rules.push(NanoOcsfRuleSpec {
                id: format!("r-complex-{i}"),
                name: format!("Complex Rule {i}"),
                tenant_id: None,
                npl_query: "class_uid=3002 status_id=2 | stats count by src_endpoint.ip | where count >= 4"
                    .to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 600,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: Vec::new(),
                enabled: true,
                ..Default::default()
            });
        }
        many_rules.push(NanoOcsfRuleSpec {
            id: "r-broken".to_string(),
            name: "Broken Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=1007 | ((( invalid syntax".to_string(),
            class_uid_hint: Some(1007),
            lookback_secs: 300,
            threshold: 1,
            severity: "low".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        });

        let par_runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        par_runner.seed_seen_segments().unwrap();
        let par_rep = par_runner.tick(&many_rules, now_ms).unwrap();
        assert_eq!(par_rep.normal_evaluations, 24);
        assert_eq!(par_rep.errors.len(), 1);
        assert_eq!(par_rep.errors[0].rule_id, "r-broken");
        assert_eq!(
            par_rep.alerts.len(),
            23,
            "all 23 valid grouped/parallel rules must fire cleanly"
        );
        // Verify deterministic ordering by rule index (r-1007-00..09, r-3002-00..09, r-complex-0..2).
        assert_eq!(par_rep.alerts[0].rule_id, "r-1007-00");
        assert_eq!(par_rep.alerts[0].match_count, 2);
        assert_eq!(par_rep.alerts[10].rule_id, "r-3002-00");
        assert_eq!(par_rep.alerts[10].match_count, 4);
        assert_eq!(par_rep.alerts[22].rule_id, "r-complex-2");
    }

    #[test]
    fn w10_p1_6_tier1_skips_nano_replay_true_in_scheduled_and_backcheck_evaluations() {
        let tmp = TempDirGuard::new("nano_det_replay_skip");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms = 1_760_600_000_000i64;
        let auth_stid = deterministic_source_type_id("windows_security");

        // Helper producing an auth failure event with optional `unmapped._nano_replay = true`
        // (and optional large unmapped map to force `unmapped_tail` JSON spillover!).
        let make_event = |ts: i64, ip: &str, replay: bool, spill_tail: bool, rand: u64| {
            let mut unmapped = serde_json::Map::new();
            if spill_tail {
                for k in 0..80 {
                    unmapped.insert(format!("extra_pad_{k:03}"), json!(format!("v_{k}")));
                }
            }
            if replay {
                unmapped.insert("_nano_replay".to_string(), json!(true));
            }
            OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 3002, 1, rand),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: auth_stid,
                source_type: "windows_security".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "source_type": "windows_security",
                    "status_id": 2,
                    "user": { "name": "alice" },
                    "src_endpoint": { "ip": ip },
                    "unmapped": unmapped
                }),
                wire_bytes: 256,
                matched_rule_ids: Vec::new(),
            }
        };

        // 1. Current window segment: 2 shredded replay events + 2 spilled-tail replay events
        //    + ONLY 1 genuine non-replay event (from `10.1.1.1`).
        let normal_recs = vec![
            make_event(now_ms - 10_000, "198.51.100.10", true, false, 1),
            make_event(now_ms - 9_000, "198.51.100.10", true, false, 2),
            make_event(now_ms - 8_000, "198.51.100.20", true, true, 3),
            make_event(now_ms - 7_000, "198.51.100.20", true, true, 4),
            make_event(now_ms - 6_000, "10.1.1.1", false, false, 5),
        ];
        commit_seg(&tmp.0, &coord, "seg_normal_replay", normal_recs);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        runner.seed_seen_segments().unwrap();

        // Two rules in the SAME shared-scan group (exercises `execute_shared_stripe_scan`)
        // plus one complex rule (exercises `QueryEngine` fallback).
        let rules = vec![
            NanoOcsfRuleSpec {
                id: "r-shared-1".to_string(),
                name: "Shared Brute Force 1".to_string(),
                tenant_id: None,
                npl_query: "class_uid=3002 status_id=2".to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 300,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: vec!["src_endpoint.ip".to_string()],
                enabled: true,
                ..Default::default()
            },
            NanoOcsfRuleSpec {
                id: "r-shared-2".to_string(),
                name: "Shared Brute Force 2".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=3002 user.name="alice""#.to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 300,
                threshold: 1,
                severity: "medium".to_string(),
                group_by_fields: vec!["src_endpoint.ip".to_string()],
                enabled: true,
                ..Default::default()
            },
            NanoOcsfRuleSpec {
                id: "r-complex".to_string(),
                name: "Complex Stats".to_string(),
                tenant_id: None,
                npl_query: "class_uid=3002 status_id=2 | stats count by src_endpoint.ip | where count >= 1".to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 600,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: Vec::new(),
                enabled: true,
                ..Default::default()
            },
        ];

        let rep = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(rep.errors.len(), 0);
        // Only the non-replay IP `10.1.1.1` may alert (NEVER `198.51.100.10` or `198.51.100.20`)!
        assert_eq!(rep.alerts.len(), 3, "each rule fires once ONLY for non-replay 10.1.1.1");
        for alert in &rep.alerts {
            assert_eq!(alert.entity_key, "src_endpoint.ip=10.1.1.1");
            assert_eq!(alert.match_count, 1);
        }

        // 2. Late-arrival back-check segment 4h ago containing ONLY `_nano_replay == true` events:
        //    MUST produce ZERO back-check alerts!
        let four_h_ago = now_ms - 4 * MS_PER_HOUR;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_late_replay_only",
            vec![
                make_event(four_h_ago, "203.0.113.55", true, false, 11),
                make_event(four_h_ago + 1_000, "203.0.113.56", true, true, 12),
            ],
        );
        let rep_late_replay = runner.tick(&rules, now_ms).unwrap();
        assert!(
            rep_late_replay.alerts.is_empty(),
            "late-arriving _nano_replay == true segment must trigger 0 backcheck alerts, got {:?}",
            rep_late_replay.alerts
        );

        // 3. Late-arrival back-check segment 6h ago containing 1 real event + 2 replay events:
        //    MUST alert ONLY for the real event (`10.2.2.2`, count == 1)!
        let six_h_ago = now_ms - 6 * MS_PER_HOUR;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_late_mixed",
            vec![
                make_event(six_h_ago, "203.0.113.99", true, false, 21),
                make_event(six_h_ago + 1_000, "10.2.2.2", false, false, 22),
            ],
        );
        let rep_late_mixed = runner.tick(&rules, now_ms).unwrap();
        assert_eq!(rep_late_mixed.alerts.len(), 3);
        for alert in &rep_late_mixed.alerts {
            assert!(alert.is_late_arrival_backcheck);
            assert_eq!(alert.entity_key, "src_endpoint.ip=10.2.2.2");
            assert_eq!(alert.match_count, 1);
        }

        // 4. Ad-hoc `evaluate_single_rule_range` MUST also skip `_nano_replay == true`!
        let adhoc = runner
            .evaluate_single_rule_range(
                &rules[0],
                four_h_ago - 60_000,
                four_h_ago + 60_000,
                &nanosiem_core::auth::ScopeSet::unrestricted(),
            )
            .unwrap();
        assert!(adhoc.is_empty(), "ad-hoc range eval must skip _nano_replay == true");
    }

    #[tokio::test]
    async fn w10_p0_1_tier1_evaluates_cold_parquet_segments_in_normal_backcheck_and_range() {
        use nano_spool::storage::{
            run_cold_tier_cycle_coordinated, write_segment_atomic_with_sidecar, ColdTierConfig,
            ColdTierOptions, InMemorySegmentCatalog, ManifestSegmentEntry, ObjectStore,
            SegmentCatalog, WriterConfig, TIER_L2,
        };

        let tmp = TempDirGuard::new("nano_det_cold_fallback");
        let data_dir = tmp.0.join("data");
        let cold_dir = tmp.0.join("cold_objects");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&cold_dir).unwrap();

        let cold_cfg = ColdTierConfig::local(&cold_dir, 1, 90);
        let obj_store: Arc<dyn ObjectStore> = cold_cfg.build_object_store().unwrap().unwrap();
        let coord = ManifestCoordinator::open(&data_dir).unwrap();

        let now_ms = 1_760_700_000_000i64;

        let register_cold = |seg_id: &str, recs: Vec<OcsfRecord>| {
            let max_ts = recs.iter().map(|r| r.event_time_ms).max().unwrap();
            let fname = format!("{seg_id}.seg");
            let (seg_meta, _) = write_segment_atomic_with_sidecar(
                data_dir.join(&fname),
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
                    ManifestSegmentEntry::from_meta(&seg_meta, fname, TIER_L2),
                    None,
                )
                .unwrap();
            let rep = run_cold_tier_cycle_coordinated(
                &coord,
                &cold_cfg,
                obj_store.as_ref(),
                &ColdTierOptions::from_config(&cold_cfg, 0),
                max_ts + 10 * 86_400_000,
            )
            .unwrap();
            assert_eq!(rep.segments_tiered, 1, "segment {seg_id} must tier to cold Parquet");
        };

        // 1. Register a cold Parquet segment 10 days old (>7d retro window) with 2 real failures
        //    + 1 `_nano_replay = true` event!
        let ten_days_ago = now_ms - 10 * 24 * MS_PER_HOUR;
        let mut replay_rec = make_auth_failure(ten_days_ago + 500, "198.51.100.250", "replay_u", 101);
        replay_rec.payload["unmapped"] = json!({ "_nano_replay": true });
        register_cold(
            "cold_retro_10d",
            vec![
                make_auth_failure(ten_days_ago, "10.90.0.1", "bob", 100),
                make_auth_failure(ten_days_ago + 1_000, "10.90.0.1", "bob", 102),
                replay_rec,
            ],
        );

        let catalog = Arc::new(InMemorySegmentCatalog::new());
        catalog.ensure_schema().await.unwrap();
        let backend = Arc::new(
            NanoOcsfBackend::open_with_multi_vm(
                &data_dir,
                catalog,
                Arc::clone(&obj_store),
                cold_cfg.clone(),
            )
            .unwrap(),
        );
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        runner.seed_seen_segments().unwrap();

        let rule = NanoOcsfRuleSpec {
            id: "r-cold-auth".to_string(),
            name: "Cold Auth Brute Force".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 2,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };

        // A. Retro range evaluation (>7d cold Parquet ONLY, 0 hot segments): MUST fire on `10.90.0.1`
        //    with exact count 2 and SKIP `198.51.100.250` (`_nano_replay = true`)!
        let retro_alerts = runner
            .evaluate_single_rule_range(
                &rule,
                ten_days_ago - 60_000,
                ten_days_ago + 60_000,
                &nanosiem_core::auth::ScopeSet::unrestricted(),
            )
            .unwrap();
        assert_eq!(retro_alerts.len(), 1, "retro range eval must scan cold Parquet segments");
        assert_eq!(retro_alerts[0].entity_key, "src_endpoint.ip=10.90.0.1");
        assert_eq!(retro_alerts[0].match_count, 2);

        // B. Newly arrived cold Parquet segment 5 hours in the past -> Tier-1 late-arrival backcheck
        //    MUST detect and evaluate the cold segment!
        let five_h_ago = now_ms - 5 * MS_PER_HOUR;
        register_cold(
            "cold_late_5h",
            vec![
                make_auth_failure(five_h_ago, "10.91.0.2", "carol", 201),
                make_auth_failure(five_h_ago + 2_000, "10.91.0.2", "carol", 202),
            ],
        );
        let backcheck_rep = runner.tick(std::slice::from_ref(&rule), now_ms).unwrap();
        assert_eq!(backcheck_rep.errors.len(), 0);
        assert_eq!(
            backcheck_rep.alerts.len(),
            1,
            "late-arriving cold Parquet segment must trigger Tier-1 backcheck alert"
        );
        assert!(backcheck_rep.alerts[0].is_late_arrival_backcheck);
        assert_eq!(backcheck_rep.alerts[0].entity_key, "src_endpoint.ip=10.91.0.2");
        assert_eq!(backcheck_rep.alerts[0].match_count, 2);
    }

    #[test]
    fn wave_a_tier1_scheduled_full_pipe_sequence_streamstats_rex_top_where_lookup_subsearch_ci_cidr_and_signals_guard() {
        let tmp = TempDirGuard::new("nano_det_wave_a_full_pipe");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms = 1_760_800_000_000i64;
        let t0 = now_ms - 120_000;

        let commit_seg = |seg_id: &str, recs: Vec<OcsfRecord>| {
            let fname = format!("{seg_id}.seg");
            let (seg_meta, _) = write_segment_atomic_with_sidecar(
                tmp.0.join(&fname),
                recs,
                WriterConfig {
                    segment_id: seg_id.to_string(),
                    tenant_id: "default".to_string(),
                    ..Default::default()
                },
            )
            .unwrap();
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&seg_meta, fname, "l0"), None)
                .unwrap();
        };

        // 1. Auth events (class_uid = 3002):
        //    - alice: status_id=2 (fail) followed by status_id=1 (success) -> matches `| sequence`
        //    - bob:   status_id=2 (fail) x2 only -> does NOT match `| sequence`, DOES NOT reach streak 3
        //    - 10.50.0.1: 3 failures (for streamstats streak >= 3 & top)
        //    - 10.50.0.2: 2 failures (below streak 3)
        let make_auth = |ts: i64, status_id: u32, ip: &str, user: &str, seq: u64| {
            let stid = deterministic_source_type_id("okta_ocsf");
            OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts,
                ocsf_version: OcsfVersion::V1_9,
                class_uid: 3002,
                source_type_id: stid,
                source_type: "okta_ocsf".to_string(),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": status_id,
                    "src_endpoint": { "ip": ip },
                    "user": { "name": user },
                    "metadata": { "log_source": "okta_ocsf" }
                }),
            }
        };
        commit_seg(
            "seg_auth_wave_a",
            vec![
                make_auth(t0 + 1_000, 2, "10.50.0.1", "alice", 1),
                make_auth(t0 + 2_000, 2, "10.50.0.1", "alice", 2),
                make_auth(t0 + 3_000, 2, "10.50.0.1", "alice", 3),
                make_auth(t0 + 4_000, 1, "10.50.0.1", "alice", 4),
                make_auth(t0 + 5_000, 2, "10.50.0.2", "bob", 5),
                make_auth(t0 + 6_000, 2, "10.50.0.2", "bob", 6),
            ],
        );

        // 2. Process events (class_uid = 1007): mixed-case `WMIC.exe` + `secret=XYZ99` for `| rex` & CI & subsearch
        let make_proc = |ts: i64, pname: &str, cmd: &str, user: &str, seq: u64| {
            let stid = deterministic_source_type_id("sysmon_ocsf");
            OcsfRecord {
                id: mint_uuidv8(ts, 1007, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts,
                ocsf_version: OcsfVersion::V1_9,
                class_uid: 1007,
                source_type_id: stid,
                source_type: "sysmon_ocsf".to_string(),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
                payload: json!({
                    "class_uid": 1007,
                    "process": { "name": pname, "cmd_line": cmd },
                    "user": { "name": user },
                    "metadata": { "log_source": "sysmon_ocsf" }
                }),
            }
        };
        commit_seg(
            "seg_proc_wave_a",
            vec![
                make_proc(t0 + 10_000, "WMIC.exe", "wmic process call create secret=XYZ99", "alice", 10),
                make_proc(t0 + 11_000, "notepad.exe", "notepad.exe notes.txt", "carol", 11),
            ],
        );

        // 3. Network events (class_uid = 4001): field-to-field `bytes_out > bytes_in` + CIDR + lookup
        let make_net = |ts: i64, src_ip: &str, bytes_in: u64, bytes_out: u64, seq: u64| {
            let stid = deterministic_source_type_id("zeek_conn");
            OcsfRecord {
                id: mint_uuidv8(ts, 4001, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts,
                ocsf_version: OcsfVersion::V1_9,
                class_uid: 4001,
                source_type_id: stid,
                source_type: "zeek_conn".to_string(),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
                payload: json!({
                    "class_uid": 4001,
                    "src_endpoint": { "ip": src_ip },
                    "traffic": { "bytes_in": bytes_in, "bytes_out": bytes_out },
                    "metadata": { "log_source": "zeek_conn" }
                }),
            }
        };
        commit_seg(
            "seg_net_wave_a",
            vec![
                make_net(t0 + 20_000, "10.50.9.9", 100, 9_500, 20),
                make_net(t0 + 21_000, "198.51.100.7", 500, 50, 21),
            ],
        );

        // 4. Emitted signal row with `source_type = "signals"` (class_uid = 3002 simulated leak):
        //    MUST be excluded from log-scanning rules by both RBAC and `exclude_detection_findings_filter`!
        let sig_stid = deterministic_source_type_id("signals");
        commit_seg(
            "seg_signals_guard",
            vec![OcsfRecord {
                id: mint_uuidv8(t0 + 25_000, 3002, 1, 30),
                event_time_ms: t0 + 25_000,
                ingest_time_ms: t0 + 25_000,
                ocsf_version: OcsfVersion::V1_9,
                class_uid: 3002,
                source_type_id: sig_stid,
                source_type: "signals".to_string(),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "src_endpoint": { "ip": "203.0.113.250" },
                    "user": { "name": "signal_loop_user" },
                    "metadata": { "log_source": "signals" }
                }),
            }],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let mut lkp_tables = HashMap::new();
        lkp_tables.insert(
            "threat_ips".to_string(),
            vec![json!({ "src_endpoint.ip": "10.50.9.9", "risk_tag": "c2" })],
        );
        backend.set_lookup_provider(Arc::new(
            crate::nano_ocsf::InMemoryLookupProvider::from_map(lkp_tables),
        ));

        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        runner.seed_seen_segments().unwrap();

        let rules = vec![
            // Rule 1: `| sequence` (multi-step failed login -> successful login for same user)
            NanoOcsfRuleSpec {
                id: "r-sequence".to_string(),
                name: "Fail Then Success Sequence".to_string(),
                tenant_id: None,
                npl_query: "class_uid=3002 | sequence by user.name maxspan=5m [status_id=2] [status_id=1]".to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 600,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: Vec::new(),
                enabled: true,
                ..Default::default()
            },
            // Rule 2: `| streamstats` running count >= 3
            NanoOcsfRuleSpec {
                id: "r-streamstats".to_string(),
                name: "Streamstats Streak".to_string(),
                tenant_id: None,
                npl_query: "class_uid=3002 status_id=2 | streamstats count as fail_streak by src_endpoint.ip | where fail_streak >= 3".to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 600,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: vec!["src_endpoint.ip".to_string()],
                enabled: true,
                ..Default::default()
            },
            // Rule 3: `| rex` extraction + downstream `| where`
            NanoOcsfRuleSpec {
                id: "r-rex".to_string(),
                name: "Rex Secret Token".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 | rex field=process.cmd_line "secret=(?P<tok>[A-Z0-9]+)" | where tok = "xyz99""#.to_string(),
                class_uid_hint: Some(1007),
                lookback_secs: 600,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: vec!["user.name".to_string()],
                enabled: true,
                ..Default::default()
            },
            // Rule 4: `| top` with default `showperc=true` (emits `percent`)
            NanoOcsfRuleSpec {
                id: "r-top".to_string(),
                name: "Top Auth Failure Sources".to_string(),
                tenant_id: None,
                npl_query: "class_uid=3002 status_id=2 | top 2 src_endpoint.ip".to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 600,
                threshold: 2,
                severity: "medium".to_string(),
                group_by_fields: Vec::new(),
                enabled: true,
                ..Default::default()
            },
            // Rule 5: field-to-field `| where` (DuckDB pushdown)
            NanoOcsfRuleSpec {
                id: "r-f2f-where".to_string(),
                name: "Outbound Exfil Ratio".to_string(),
                tenant_id: None,
                npl_query: "class_uid=4001 | where traffic.bytes_out > traffic.bytes_in".to_string(),
                class_uid_hint: Some(4001),
                lookback_secs: 600,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: vec!["src_endpoint.ip".to_string()],
                enabled: true,
                ..Default::default()
            },
            // Rule 6: `| lookup` enrichment + `| where`
            NanoOcsfRuleSpec {
                id: "r-lookup".to_string(),
                name: "Lookup C2 IP".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=4001 | lookup threat_ips src_endpoint.ip OUTPUT risk_tag | where risk_tag = "c2""#.to_string(),
                class_uid_hint: Some(4001),
                lookback_secs: 600,
                threshold: 1,
                severity: "critical".to_string(),
                group_by_fields: vec!["src_endpoint.ip".to_string()],
                enabled: true,
                ..Default::default()
            },
            // Rule 7: `IN [...]` subsearch with `| return` + case-insensitive `wmic.exe`
            NanoOcsfRuleSpec {
                id: "r-subsearch".to_string(),
                name: "Auth From WMIC User".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=3002 status_id=1 user.name IN [class_uid=1007 process.name="wmic.exe" | return user.name]"#.to_string(),
                class_uid_hint: Some(3002),
                lookback_secs: 600,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: vec!["user.name".to_string()],
                enabled: true,
                ..Default::default()
            },
            // Rule 8: Shared-scan group with case-insensitive `WMIC.exe` vs `wmic.exe` + CIDR + signals exclusion
            NanoOcsfRuleSpec {
                id: "r-ci-shared-1".to_string(),
                name: "CI Process Match".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 process.name="wmic.exe""#.to_string(),
                class_uid_hint: Some(1007),
                lookback_secs: 600,
                threshold: 1,
                severity: "medium".to_string(),
                group_by_fields: vec!["user.name".to_string()],
                enabled: true,
                ..Default::default()
            },
            NanoOcsfRuleSpec {
                id: "r-cidr-shared".to_string(),
                name: "Implicit CIDR Network Rule".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=4001 src_endpoint.ip="10.50.0.0/16""#.to_string(),
                class_uid_hint: Some(4001),
                lookback_secs: 600,
                threshold: 1,
                severity: "low".to_string(),
                group_by_fields: vec!["src_endpoint.ip".to_string()],
                enabled: true,
                ..Default::default()
            },
        ];

        let rep = runner.tick(&rules, now_ms).unwrap();
        assert!(
            rep.errors.is_empty(),
            "scheduled Tier-1 full-pipe rules must execute with 0 errors, got: {:?}",
            rep.errors
        );

        let by_rule = |id: &str| -> Vec<&NanoDetectionAlert> {
            rep.alerts.iter().filter(|a| a.rule_id == id).collect()
        };

        // 1. `| sequence` matched ONLY `alice` (NOT `bob`, NOT `signal_loop_user`)
        let seq_alerts = by_rule("r-sequence");
        assert_eq!(seq_alerts.len(), 1, "sequence alerts: {seq_alerts:?}");
        assert_eq!(seq_alerts[0].entity_key, "user.name=alice");

        // 2. `| streamstats` fired ONLY for `10.50.0.1` (3 failures), NOT `10.50.0.2` (2 failures)
        let ss_alerts = by_rule("r-streamstats");
        assert_eq!(ss_alerts.len(), 1, "streamstats alerts: {ss_alerts:?}");
        assert_eq!(ss_alerts[0].entity_key, "src_endpoint.ip=10.50.0.1");

        // 3. `| rex` extracted `tok=XYZ99` and matched `alice` ONLY
        let rex_alerts = by_rule("r-rex");
        assert_eq!(rex_alerts.len(), 1, "rex alerts: {rex_alerts:?}");
        assert_eq!(rex_alerts[0].entity_key, "user.name=alice");
        assert_eq!(
            rex_alerts[0].matched_rows[0].get("tok").and_then(Value::as_str),
            Some("XYZ99")
        );

        // 4. `| top 2` fired for `10.50.0.1` (3) and `10.50.0.2` (2), NEVER `203.0.113.250` (`signals`),
        //    and emitted `percent` by default (`showperc=true`)!
        let top_alerts = by_rule("r-top");
        assert_eq!(top_alerts.len(), 2, "top alerts: {top_alerts:?}");
        for a in &top_alerts {
            assert!(
                a.matched_rows[0].get("percent").is_some(),
                "top default showperc=true must emit `percent`: {:?}",
                a.matched_rows[0]
            );
            assert_ne!(
                a.entity_key, "src_endpoint.ip=203.0.113.250",
                "source_type=signals must never trigger log detection rules!"
            );
        }

        // 5. Field-to-field `| where bytes_out > bytes_in` fired ONLY for `10.50.9.9`
        let f2f_alerts = by_rule("r-f2f-where");
        assert_eq!(f2f_alerts.len(), 1, "f2f where alerts: {f2f_alerts:?}");
        assert_eq!(f2f_alerts[0].entity_key, "src_endpoint.ip=10.50.9.9");

        // 6. `| lookup` enriched `risk_tag="c2"` and fired ONLY for `10.50.9.9`
        let lkp_alerts = by_rule("r-lookup");
        assert_eq!(lkp_alerts.len(), 1, "lookup alerts: {lkp_alerts:?}");
        assert_eq!(lkp_alerts[0].entity_key, "src_endpoint.ip=10.50.9.9");

        // 7. `IN [...]` subsearch with `| return` resolved `alice` from `WMIC.exe` and matched auth login
        let sub_alerts = by_rule("r-subsearch");
        assert_eq!(sub_alerts.len(), 1, "subsearch alerts: {sub_alerts:?}");
        assert_eq!(sub_alerts[0].entity_key, "user.name=alice");

        // 8. Case-insensitive `wmic.exe` matched `WMIC.exe` & implicit CIDR `10.50.0.0/16` matched `10.50.9.9`
        let ci_alerts = by_rule("r-ci-shared-1");
        assert_eq!(ci_alerts.len(), 1, "ci alerts: {ci_alerts:?}");
        assert_eq!(ci_alerts[0].entity_key, "user.name=alice");

        let cidr_alerts = by_rule("r-cidr-shared");
        assert_eq!(cidr_alerts.len(), 1, "cidr alerts: {cidr_alerts:?}");
        assert_eq!(cidr_alerts[0].entity_key, "src_endpoint.ip=10.50.9.9");
    }

    #[test]
    fn nan_6091_seen_segment_ids_bounded_by_late_arrival_watermark_and_cap() {
        let tmp = TempDirGuard::new("nano_det_bounded_seen_segs");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let base_ms: i64 = 1_760_400_000_000;

        // 1. Commit segments at t=0h, t=40h, t=80h, and t=120h (spanning 5 days > 72h horizon).
        commit_seg(
            &tmp.0,
            &coord,
            "seg_day0",
            vec![make_auth_failure(base_ms, "10.1.0.1", "u0", 1)],
        );
        commit_seg(
            &tmp.0,
            &coord,
            "seg_40h",
            vec![make_auth_failure(base_ms + 40 * MS_PER_HOUR, "10.1.0.2", "u1", 2)],
        );
        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72),
        );

        let rules = vec![NanoOcsfRuleSpec {
            id: "r-noop".to_string(),
            name: "Noop".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=999".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "low".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        }];

        // At now = base + 40h, both segments are within 72h -> both retained in seen_segment_ids.
        let r1 = runner.tick(&rules, base_ms + 40 * MS_PER_HOUR).unwrap();
        assert_eq!(r1.new_segments_seen, 2);
        assert_eq!(runner.seen_segment_count(), 2);

        // Advance now to base + 80h: `seg_day0` (80h old > 72h) MUST be evicted from seen_segment_ids!
        commit_seg(
            &tmp.0,
            &coord,
            "seg_80h",
            vec![make_auth_failure(base_ms + 80 * MS_PER_HOUR, "10.1.0.3", "u2", 3)],
        );
        let r2 = runner.tick(&rules, base_ms + 80 * MS_PER_HOUR).unwrap();
        assert_eq!(r2.seen_segments_evicted, 1, "seg_day0 older than 72h must be evicted");
        assert_eq!(r2.new_segments_seen, 1, "only seg_80h is new; evicted seg_day0 must not re-appear");
        assert_eq!(r2.late_segments_expired_skipped, 0);
        assert_eq!(runner.seen_segment_count(), 2, "only seg_40h and seg_80h remain in horizon");

        // Next tick at base + 120h: `seg_40h` (now 80h old) also evicts cleanly; `seg_day0` stays silent!
        let r3 = runner.tick(&rules, base_ms + 120 * MS_PER_HOUR).unwrap();
        assert_eq!(r3.seen_segments_evicted, 1);
        assert_eq!(r3.new_segments_seen, 0);
        assert_eq!(r3.late_segments_expired_skipped, 0);
        assert_eq!(runner.seen_segment_count(), 1, "only seg_80h remains within 72h of 120h");

        // 2. Startup `seed_seen_segments()` collapses segments older than 72h of newest segment!
        commit_seg(
            &tmp.0,
            &coord,
            "seg_160h",
            vec![make_auth_failure(base_ms + 160 * MS_PER_HOUR, "10.1.0.4", "u3", 4)],
        );
        let seeded_runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(72),
        );
        let seeded = seeded_runner.seed_seen_segments().unwrap();
        assert_eq!(
            seeded, 1,
            "seed_seen_segments must keep only segments within 72h of anchor (seg_160h), evicting seg_day0/40h/80h"
        );
        let r_after_seed = seeded_runner
            .tick(&rules, base_ms + 160 * MS_PER_HOUR)
            .unwrap();
        assert_eq!(r_after_seed.new_segments_seen, 0);
        assert_eq!(r_after_seed.late_segments_expired_skipped, 0);

        // 3. Hard `max_seen_segments` cap bounds memory even for in-horizon segments.
        for i in 0..6u64 {
            commit_seg(
                &tmp.0,
                &coord,
                &format!("seg_burst_{i}"),
                vec![make_auth_failure(
                    base_ms + 160 * MS_PER_HOUR + (i as i64) * 1_000,
                    "10.1.0.5",
                    "u4",
                    10 + i,
                )],
            );
        }
        let capped_runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default()
                .with_max_late_arrival_hours(72)
                .with_max_seen_segments(3),
        );
        let _ = capped_runner
            .tick(&rules, base_ms + 160 * MS_PER_HOUR + 10_000)
            .unwrap();
        assert!(
            capped_runner.seen_segment_count() <= 3,
            "seen_segment_ids must never exceed max_seen_segments cap, got {}",
            capped_runner.seen_segment_count()
        );
    }

    #[test]
    fn nan_6091_runner_circuit_breaker_failure_trip_sibling_isolation_cooldown_and_auto_recover() {
        let tmp = TempDirGuard::new("nano_det_breaker_failures");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let t0: i64 = 1_760_400_000_000;

        commit_seg(
            &tmp.0,
            &coord,
            "seg_t0",
            vec![make_auth_failure(t0 - 10_000, "198.51.100.1", "alice", 1)],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let breaker_cfg = RuleCircuitBreakerConfig::default()
            .with_max_consecutive_failures(3)
            .with_max_consecutive_storms(3)
            .with_cooldown_secs(900);
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend))
            .with_circuit_breaker_config(breaker_cfg);
        runner.seed_seen_segments().unwrap();

        let broken_rule = NanoOcsfRuleSpec {
            id: "r-broken".to_string(),
            name: "Broken Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 | ((( invalid syntax".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };
        let healthy_rule = NanoOcsfRuleSpec {
            id: "r-healthy".to_string(),
            name: "Healthy Auth Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rules = vec![broken_rule.clone(), healthy_rule.clone()];

        // Ticks 1 & 2: broken rule fails (below threshold 3), healthy rule fires normally.
        let rep1 = runner.tick(&rules, t0).unwrap();
        assert_eq!(rep1.errors.len(), 1);
        assert_eq!(rep1.breaker_skipped_rules, 0);
        assert!(rep1.breaker_tripped_rules.is_empty());
        assert_eq!(rep1.alerts.len(), 1);
        assert_eq!(rep1.alerts[0].rule_id, "r-healthy");

        let rep2 = runner.tick(&rules, t0 + 1_000).unwrap();
        assert_eq!(rep2.errors.len(), 1);
        assert!(rep2.breaker_tripped_rules.is_empty());

        // Tick 3: 3rd consecutive failure trips ONLY `r-broken` into SoftPaused!
        let trip_ms = t0 + 2_000;
        let rep3 = runner.tick(&rules, trip_ms).unwrap();
        assert_eq!(rep3.errors.len(), 1);
        assert_eq!(rep3.breaker_tripped_rules, vec!["r-broken".to_string()]);

        // Tick 4 (5m later, inside 15m cooldown): `r-broken` is skipped with 0 errors while
        // sibling `r-healthy` continues firing normally on fresh events!
        let t_mid = trip_ms + 300_000;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_mid",
            vec![make_auth_failure(t_mid - 5_000, "198.51.100.2", "bob", 2)],
        );
        let rep4 = runner.tick(&rules, t_mid).unwrap();
        assert_eq!(rep4.breaker_skipped_rules, 1);
        assert!(
            rep4.errors.is_empty(),
            "soft-paused broken rule must be skipped without executing or erroring"
        );
        assert_eq!(rep4.alerts.len(), 1);
        assert_eq!(rep4.alerts[0].rule_id, "r-healthy");
        assert_eq!(rep4.alerts[0].entity_key, "src_endpoint.ip=198.51.100.2");

        let snap = runner.circuit_breaker_snapshot(t_mid);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].rule_id, "r-broken");
        assert!(snap[0].is_soft_paused);
        assert_eq!(snap[0].skipped_runs, 1);

        // Tick 5 (after 900s cooldown): if still broken during half-open probe, re-trips immediately!
        let t_probe_fail = trip_ms + 900_000;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_probe_fail",
            vec![make_auth_failure(t_probe_fail - 5_000, "198.51.100.3", "carol", 3)],
        );
        let rep5 = runner.tick(&rules, t_probe_fail).unwrap();
        assert_eq!(rep5.breaker_skipped_rules, 0);
        assert_eq!(rep5.errors.len(), 1);
        assert_eq!(rep5.breaker_tripped_rules, vec!["r-broken".to_string()]);

        // Tick 6 (after second 900s cooldown, rule query is now fixed): half-open probe auto-recovers!
        let t_probe_ok = t_probe_fail + 900_000;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_probe_ok",
            vec![make_auth_failure(t_probe_ok - 5_000, "198.51.100.4", "dave", 4)],
        );
        let mut fixed_rule = broken_rule;
        fixed_rule.npl_query = "class_uid=3002 status_id=2".to_string();
        let rep6 = runner.tick(&[fixed_rule, healthy_rule], t_probe_ok).unwrap();
        assert!(rep6.errors.is_empty());
        assert_eq!(rep6.breaker_recovered_rules, vec!["r-broken".to_string()]);
        assert!(runner.circuit_breaker_snapshot(t_probe_ok).is_empty());
    }

    #[test]
    fn nan_6091_runner_circuit_breaker_storm_overflow_trips_and_manual_or_auto_clears() {
        let tmp = TempDirGuard::new("nano_det_breaker_storms");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let t0: i64 = 1_760_400_000_000;

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let cfg = LateArrivalBackcheckConfig::default().with_max_alerts_per_rule_per_tick(4);
        let breaker_cfg = RuleCircuitBreakerConfig::default()
            .with_max_consecutive_failures(5)
            .with_max_consecutive_storms(3)
            .with_cooldown_secs(900);
        let runner = NanoOcsfDetectionRunner::with_config(Arc::clone(&backend), cfg)
            .with_circuit_breaker_config(breaker_cfg);

        let noisy_rule = NanoOcsfRuleSpec {
            id: "r-noisy".to_string(),
            name: "Noisy High Cardinality Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "medium".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let quiet_rule = NanoOcsfRuleSpec {
            id: "r-quiet".to_string(),
            name: "Targeted DNS Rule".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=4003 query.hostname="evil.example""#.to_string(),
            class_uid_hint: Some(4003),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rules = vec![noisy_rule, quiet_rule];

        // 3 consecutive cycles with 7 distinct IPs (> cap 4): each emits at most 4 alerts and
        // cycle 3 trips ONLY `r-noisy` into SoftPaused!
        for cycle in 0..3i64 {
            let now = t0 + cycle * 300_000;
            let auth_recs: Vec<OcsfRecord> = (0..7u64)
                .map(|i| {
                    make_auth_failure(
                        now - 10_000 + (i as i64) * 100,
                        &format!("10.{cycle}.0.{i}"),
                        "user",
                        (cycle as u64) * 100 + i,
                    )
                })
                .collect();
            commit_seg(&tmp.0, &coord, &format!("seg_storm_{cycle}"), auth_recs);
            commit_seg(
                &tmp.0,
                &coord,
                &format!("seg_dns_{cycle}"),
                vec![make_dns_event(now - 5_000, "10.99.0.1", "evil.example", 900 + cycle as u64)],
            );

            let rep = runner.tick(&rules, now).unwrap();
            let noisy_alerts: Vec<_> = rep.alerts.iter().filter(|a| a.rule_id == "r-noisy").collect();
            let quiet_alerts: Vec<_> = rep.alerts.iter().filter(|a| a.rule_id == "r-quiet").collect();
            assert_eq!(noisy_alerts.len(), 4, "storm alerts must be capped at max_alerts_per_rule_per_tick");
            assert_eq!(quiet_alerts.len(), 1, "sibling quiet rule must fire normally");
            if cycle < 2 {
                assert!(rep.breaker_tripped_rules.is_empty());
            } else {
                assert_eq!(rep.breaker_tripped_rules, vec!["r-noisy".to_string()]);
            }
        }

        // Cycle 4 (inside cooldown): `r-noisy` is skipped while `r-quiet` keeps firing!
        let t_cool = t0 + 3 * 300_000;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_dns_3",
            vec![make_dns_event(t_cool - 5_000, "10.99.0.2", "evil.example", 903)],
        );
        let rep4 = runner.tick(&rules, t_cool).unwrap();
        assert_eq!(rep4.breaker_skipped_rules, 1);
        assert!(rep4.alerts.iter().all(|a| a.rule_id == "r-quiet"));
        assert_eq!(rep4.alerts.len(), 1);

        // Manual resume clears immediately!
        assert!(runner.resume_rule("r-noisy"));
        assert!(!runner.resume_rule("r-noisy"));

        // Verify clean run after resume stays closed.
        let t_clean = t_cool + 300_000;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_clean_auth",
            vec![make_auth_failure(t_clean - 5_000, "10.77.0.1", "ok", 950)],
        );
        let rep5 = runner.tick(&rules, t_clean).unwrap();
        assert_eq!(rep5.breaker_skipped_rules, 0);
        assert_eq!(
            rep5.alerts.iter().filter(|a| a.rule_id == "r-noisy").count(),
            1
        );
    }

    #[test]
    fn nan_6099_cap_evicted_max_ts_prevents_thrash_loop() {
        let tmp = TempDirGuard::new("nan_6099_cap_evict_wm");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let t0 = 1_750_000_000_000i64;

        // Commit 4 in-horizon segments while `max_seen_segments = 2`.
        for i in 0..4i64 {
            let ts = t0 - (4 - i) * 60_000;
            commit_seg(
                &tmp.0,
                &coord,
                &format!("seg_cap_{i}"),
                vec![make_dns_event(ts, "10.0.0.1", "benign.example", i as u64 + 1)],
            );
        }

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            backend,
            LateArrivalBackcheckConfig {
                max_late_arrival_hours: 72,
                max_backcheck_windows_per_tick: 64,
                max_seen_segments: 2,
                ..Default::default()
            },
        );
        let rules = vec![NanoOcsfRuleSpec {
            id: "r-cap".to_string(),
            name: "DNS Rule".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=4003 query.hostname="evil.example""#.to_string(),
            class_uid_hint: Some(4003),
            lookback_secs: 60,
            threshold: 1,
            severity: "medium".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        }];

        // Tick 1: sees all 4 segments, promotes them, cap-evicts oldest 2 and records `cap_evicted_max_ts`.
        let rep1 = runner.tick(&rules, t0).unwrap();
        assert_eq!(rep1.new_segments_seen, 4);
        assert_eq!(rep1.seen_segments_evicted, 2);
        assert_eq!(runner.seen_segment_count(), 2);

        // Tick 2: ZERO thrash — cap-evicted segments are recognized via `cap_evicted_max_ts`!
        let rep2 = runner.tick(&rules, t0 + 1_000).unwrap();
        assert_eq!(
            rep2.new_segments_seen, 0,
            "cap-evicted segments must NOT be rediscovered on the next tick"
        );
        assert_eq!(
            rep2.seen_segments_evicted, 0,
            "cap-evicted segments must NOT trigger an infinite eviction thrash loop"
        );
        assert_eq!(rep2.backcheck_windows_planned, 0);
        assert_eq!(runner.seen_segment_count(), 2);
    }

    #[test]
    fn nan_6099_soft_paused_rule_keeps_late_segments_pending_until_recovery() {
        let tmp = TempDirGuard::new("nan_6099_soft_paused_pending");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let t0 = 1_750_100_000_000i64;

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let breaker_cfg = RuleCircuitBreakerConfig::default()
            .with_max_consecutive_failures(1)
            .with_max_consecutive_storms(1)
            .with_cooldown_secs(60);
        let runner = NanoOcsfDetectionRunner::with_config(
            backend,
            LateArrivalBackcheckConfig {
                max_late_arrival_hours: 72,
                max_backcheck_windows_per_tick: 64,
                max_alerts_per_rule_per_tick: 2,
                ..Default::default()
            },
        )
        .with_circuit_breaker_config(breaker_cfg);

        let rule = NanoOcsfRuleSpec {
            id: "r-pause-recover".to_string(),
            name: "Late Arrival Pause Rule".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=4003 query.hostname="c2.evil.example""#.to_string(),
            class_uid_hint: Some(4003),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rules = vec![rule];

        // 1. Trip `r-pause-recover` into SoftPaused on tick 1 via storm (4 distinct IPs > cap 2).
        let storm_recs: Vec<OcsfRecord> = (0..4u64)
            .map(|i| {
                make_dns_event(
                    t0 - 10_000 + (i as i64) * 100,
                    &format!("10.88.0.{i}"),
                    "c2.evil.example",
                    i + 1,
                )
            })
            .collect();
        commit_seg(&tmp.0, &coord, "seg_trip", storm_recs);
        let rep1 = runner.tick(&rules, t0).unwrap();
        assert_eq!(rep1.breaker_tripped_rules, vec!["r-pause-recover".to_string()]);
        assert_eq!(runner.seen_segment_count(), 1);

        // 2. While `r-pause-recover` is SoftPaused (t0 + 20s < cooldown 60s), a late segment
        //    arrives (timestamp t0 - 600s, i.e., 10m ago). It MUST stay pending (NOT promoted
        //    into `seen_segment_ids`)!
        let t_cool = t0 + 20_000;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_late_during_pause",
            vec![make_dns_event(
                t0 - 600_000,
                "10.99.99.99",
                "c2.evil.example",
                500,
            )],
        );
        let rep2 = runner.tick(&rules, t_cool).unwrap();
        assert_eq!(rep2.breaker_skipped_rules, 1);
        assert!(rep2.alerts.is_empty());
        assert_eq!(
            runner.seen_segment_count(),
            1,
            "late segment arriving while rule is SoftPaused must NOT be prematurely marked seen"
        );

        // 3. After cooldown elapses (t0 + 65s > 60s): half-open probe auto-recovers the rule,
        //    back-checks `seg_late_during_pause`, emits the missed alert, and marks it seen!
        let t_recover = t0 + 65_000;
        let rep3 = runner.tick(&rules, t_recover).unwrap();
        assert_eq!(rep3.breaker_skipped_rules, 0);
        assert_eq!(rep3.breaker_recovered_rules, vec!["r-pause-recover".to_string()]);
        assert_eq!(
            rep3.alerts.len(),
            1,
            "late segment held pending during SoftPaused must fire upon auto-recovery"
        );
        assert!(rep3.alerts[0].is_late_arrival_backcheck);
        assert_eq!(rep3.alerts[0].entity_key, "src_endpoint.ip=10.99.99.99");
        assert_eq!(runner.seen_segment_count(), 2);
    }

    #[test]
    fn a4_1_tick_with_watermarks_catches_up_and_surfaces_coverage_gaps() {
        let tmp = TempDirGuard::new("a4_1_watermarks_catchup");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms: i64 = 1_765_000_000_000;
        let hour_ms: i64 = 3_600_000;

        // Commit an event 2 hours ago (well outside 5-minute lookback, inside 24h catch-up horizon).
        commit_seg(
            &tmp.0,
            &coord,
            "seg_2h_ago",
            vec![make_auth_failure(now_ms - 2 * hour_ms, "203.0.113.50", "alice", 1)],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            backend,
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );
        let rule = NanoOcsfRuleSpec {
            id: "r-wm-catchup".to_string(),
            name: "Watermark Catchup Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300, // 5m nominal lookback
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };

        // 1. Without watermarks, a blind 5m lookback misses the 2h-old event.
        let blind = runner.tick(std::slice::from_ref(&rule), now_ms).unwrap();
        assert!(blind.alerts.is_empty());

        // 2. With last_run_at = 3h ago and 24h catch-up horizon: catches up 2h-old event, 0 gaps.
        let mut watermarks = HashMap::new();
        watermarks.insert(rule.id.clone(), now_ms - 3 * hour_ms);
        let caught_up = runner
            .tick_with_watermarks(std::slice::from_ref(&rule), now_ms, &watermarks, 24 * 3_600)
            .unwrap();
        assert_eq!(caught_up.alerts.len(), 1, "watermark catch-up must recover 2h-old match");
        assert!(caught_up.coverage_gaps.is_empty());

        // 3. With last_run_at = 36h ago and 24h catch-up horizon: clamps to 24h & reports 12h coverage gap.
        let mut stale_wm = HashMap::new();
        stale_wm.insert(rule.id.clone(), now_ms - 36 * hour_ms);
        let clamped = runner
            .tick_with_watermarks(std::slice::from_ref(&rule), now_ms + 1_000, &stale_wm, 24 * 3_600)
            .unwrap();
        assert_eq!(clamped.coverage_gaps.len(), 1);
        let gap = &clamped.coverage_gaps[0];
        assert_eq!(gap.rule_id, rule.id);
        assert_eq!(gap.window_start_ms, now_ms - 36 * hour_ms);
        assert_eq!(gap.window_end_ms, (now_ms + 1_000) - 24 * hour_ms);
        assert!(gap.window_start_ms < gap.window_end_ms);
    }

    #[test]
    fn a4_5_single_alert_with_100_matched_rows_never_false_trips_storm_breaker() {
        let tmp = TempDirGuard::new("a4_5_no_100row_false_trip");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let t0: i64 = 1_765_100_000_000;

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let breaker_cfg = RuleCircuitBreakerConfig::default()
            .with_max_consecutive_failures(5)
            .with_max_consecutive_storms(2)
            .with_cooldown_secs(900);
        let runner = NanoOcsfDetectionRunner::with_config(
            backend,
            LateArrivalBackcheckConfig::default()
                .with_max_late_arrival_hours(0)
                .with_max_alerts_per_rule_per_tick(50),
        )
        .with_circuit_breaker_config(breaker_cfg);

        // Single ungrouped raw rule matching 120 brute-force events -> produces 1 alert with 100 sampled rows.
        let brute_rule = NanoOcsfRuleSpec {
            id: "r-brute-100rows".to_string(),
            name: "Brute Force High Evidence Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };

        for cycle in 0..4i64 {
            let now = t0 + cycle * 600_000;
            let recs: Vec<OcsfRecord> = (0..120u64)
                .map(|i| {
                    make_auth_failure(
                        now - 5_000 + (i as i64) * 10,
                        "198.51.100.9",
                        "admin",
                        (cycle as u64) * 1_000 + i + 1,
                    )
                })
                .collect();
            commit_seg(&tmp.0, &coord, &format!("seg_brute_{cycle}"), recs);

            let rep = runner
                .tick(std::slice::from_ref(&brute_rule), now)
                .unwrap();
            assert_eq!(rep.alerts.len(), 1, "120 matching events must emit 1 grouped/raw alert");
            assert_eq!(rep.alerts[0].matched_rows.len(), RAW_SAMPLE_LIMIT);
            assert!(
                rep.breaker_tripped_rules.is_empty(),
                "1 alert with 100 evidence rows MUST NOT trip storm breaker (cycle {cycle})"
            );
            assert_eq!(rep.breaker_skipped_rules, 0);
            assert_eq!(rep.truncated_alerts, 0);
            assert!(!rep.truncated);
        }
        assert!(
            runner.circuit_breaker_snapshot(t0 + 4 * 600_000).is_empty(),
            "rule must remain healthy in circuit breaker after 4 cycles of 100-row single alerts"
        );
    }

    #[test]
    fn a4_3_and_a4_5_surface_alert_storm_truncation_and_post_pipeline_scan_cap() {
        let tmp = TempDirGuard::new("a4_3_a4_5_truncation");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms: i64 = 1_765_200_000_000;

        // Commit 12 distinct IPs matching class_uid=3002 status_id=2.
        let recs: Vec<OcsfRecord> = (0..12u64)
            .map(|i| {
                make_auth_failure(
                    now_ms - 10_000 + (i as i64) * 100,
                    &format!("10.70.0.{i}"),
                    "bob",
                    i + 1,
                )
            })
            .collect();
        commit_seg(&tmp.0, &coord, "seg_trunc", recs);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());

        // 1. Alert storm cap truncation: 12 distinct IP alerts with cap=4 -> truncated_alerts=8.
        let storm_runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default()
                .with_max_late_arrival_hours(0)
                .with_max_alerts_per_rule_per_tick(4),
        );
        let storm_rule = NanoOcsfRuleSpec {
            id: "r-storm-trunc".to_string(),
            name: "Storm Truncation Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "medium".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let storm_rep = storm_runner
            .tick(std::slice::from_ref(&storm_rule), now_ms)
            .unwrap();
        assert_eq!(storm_rep.alerts.len(), 4);
        assert_eq!(storm_rep.truncated_alerts, 8);
        assert!(storm_rep.truncated);
        assert_eq!(storm_rep.truncated_rules, vec!["r-storm-trunc".to_string()]);

        // 2. Post-pipeline scan cap truncation: 12 matching rows with post_pipeline_scan_cap=5.
        let cap_runner = NanoOcsfDetectionRunner::with_config(
            backend,
            LateArrivalBackcheckConfig::default()
                .with_max_late_arrival_hours(0)
                .with_post_pipeline_scan_cap(5),
        );
        let pipe_rule = NanoOcsfRuleSpec {
            id: "r-scan-cap".to_string(),
            name: "Post Pipeline Scan Cap Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2 | streamstats count as fail_streak by src_endpoint.ip"
                .to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "low".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };
        let cap_rep = cap_runner
            .tick(std::slice::from_ref(&pipe_rule), now_ms)
            .unwrap();
        assert!(
            cap_rep.truncated,
            "hitting post_pipeline_scan_cap must set report.truncated = true"
        );
        assert_eq!(
            cap_rep.scan_cap_truncated_rules,
            vec!["r-scan-cap".to_string()]
        );
    }

    /// f061: a sender can put `_nano_replay` inside a nested `unmapped` object (ingest strips only
    /// the direct key). That must not hide the event from scheduled detections.
    #[test]
    fn f061_nested_sender_replay_marker_does_not_hide_events_from_detections() {
        let tmp = TempDirGuard::new("nano_det_f061_nested_replay");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms = 1_760_700_000_000i64;
        let ts = now_ms - 60_000;
        commit_seg(
            &tmp.0,
            &coord,
            "seg_f061",
            vec![OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 3002, 1, 1),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: deterministic_source_type_id("windows_security"),
                source_type: "windows_security".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "source_type": "windows_security",
                    "status_id": 2,
                    "user": { "name": "alice" },
                    "src_endpoint": { "ip": "10.0.0.99" },
                    "unmapped": { "unmapped": { "_nano_replay": true } },
                    "unmapped._nano_replay": true
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            }],
        );
        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            backend,
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );
        let rule = NanoOcsfRuleSpec {
            id: "r-f061".to_string(),
            name: "Auth Failure".to_string(),
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let mut watermarks: HashMap<String, i64> = HashMap::new();
        watermarks.insert("r-f061".to_string(), now_ms - 290_123);
        let rep = runner
            .tick_with_watermarks(&[rule], now_ms, &watermarks, 3_600)
            .unwrap();
        assert_eq!(rep.alerts.len(), 1, "a sender-set nested marker must not suppress the alert");
    }

    #[test]
    fn fp8_union_window_shared_scan_and_lazy_unmapped_tail_replay_skip() {
        let tmp = TempDirGuard::new("nano_det_fp8_union_replay");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms = 1_760_700_000_000i64;
        let auth_stid = deterministic_source_type_id("windows_security");

        let make_auth = |ts: i64, status_id: u32, ip: &str, replay: bool, rand: u64| {
            let mut unmapped = serde_json::Map::new();
            unmapped.insert("vendor_tag".to_string(), json!(format!("tag_{rand}")));
            if replay {
                unmapped.insert("_nano_replay".to_string(), json!(true));
            }
            OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 3002, 1, rand),
                event_time_ms: ts,
                ingest_time_ms: now_ms,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: auth_stid,
                source_type: "windows_security".to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "source_type": "windows_security",
                    "status_id": status_id,
                    "user": { "name": "alice" },
                    "src_endpoint": { "ip": ip },
                    "unmapped": unmapped
                }),
                wire_bytes: 200,
                matched_rule_ids: Vec::new(),
            }
        };

        // Segment 1 (1 stripe):
        // - 1 failure 12m ago (`10.0.0.1`) -> visible to 20m rule ONLY
        // - 1 failure 2m ago (`10.0.0.1`)  -> visible to BOTH 5m and 20m rules
        // - 1 spilled `_nano_replay=true` failure 1m ago (`10.0.0.99`) -> count=1 so spills into `unmapped_tail`!
        commit_seg(
            &tmp.0,
            &coord,
            "seg_fp8_union",
            vec![
                make_auth(now_ms - 12 * 60_000, 2, "10.0.0.1", false, 1),
                make_auth(now_ms - 2 * 60_000, 2, "10.0.0.1", false, 2),
                make_auth(now_ms - 60_000, 2, "10.0.0.99", true, 3),
            ],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );

        // Two co-due rules with DIFFERENT lookbacks AND ms-offset watermarks!
        let r_short = NanoOcsfRuleSpec {
            id: "r-fp8-short".to_string(),
            name: "Short Window Auth Failure".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300, // 5m
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let r_long = NanoOcsfRuleSpec {
            id: "r-fp8-long".to_string(),
            name: "Long Window Auth Failure".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 1_200, // 20m
            threshold: 1,
            severity: "medium".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rules = vec![r_short, r_long];
        let mut watermarks: HashMap<String, i64> = HashMap::new();
        watermarks.insert("r-fp8-short".to_string(), now_ms - 290_123);
        watermarks.insert("r-fp8-long".to_string(), now_ms - 1_190_777);

        let (scans0, tail0) = shared_scan_telemetry("r-fp8-short");
        let rep = runner
            .tick_with_watermarks(&rules, now_ms, &watermarks, 3_600)
            .unwrap();
        let (scans1, tail1) = shared_scan_telemetry("r-fp8-short");

        assert_eq!(rep.errors.len(), 0);
        // Union-window shared scan MUST scan the 1 stripe ONCE for BOTH rules!
        assert_eq!(
            scans1 - scans0,
            1,
            "co-due rules with distinct ms watermarks must share 1 stripe scan"
        );
        // Rules matched rows and `_nano_replay` was spilled (count=1), so `unmapped_tail` loaded once.
        assert_eq!(tail1 - tail0, 1);

        let short_alerts: Vec<_> = rep.alerts.iter().filter(|a| a.rule_id == "r-fp8-short").collect();
        let long_alerts: Vec<_> = rep.alerts.iter().filter(|a| a.rule_id == "r-fp8-long").collect();
        assert_eq!(short_alerts.len(), 1, "spilled _nano_replay row must be excluded");
        assert_eq!(long_alerts.len(), 1, "spilled _nano_replay row must be excluded");
        assert_eq!(short_alerts[0].entity_key, "src_endpoint.ip=10.0.0.1");
        assert_eq!(short_alerts[0].match_count, 1, "5m rule must only see 2m-ago event");
        assert_eq!(long_alerts[0].entity_key, "src_endpoint.ip=10.0.0.1");
        assert_eq!(long_alerts[0].match_count, 2, "20m rule must see both 12m-ago and 2m-ago events");
        assert!(
            long_alerts[0].window_start_ms < short_alerts[0].window_start_ms,
            "each alert must preserve its own per-rule window_start_ms"
        );

        // Non-matching rule over the same stripe MUST skip Zone-3 `unmapped_tail` completely!
        let r_nomatch = NanoOcsfRuleSpec {
            id: "r-fp8-nomatch".to_string(),
            name: "No Match Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=99".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 1_200,
            threshold: 1,
            severity: "low".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let (_, tail_before_nomatch) = shared_scan_telemetry("r-fp8-nomatch");
        let rep_nm = runner
            .tick(std::slice::from_ref(&r_nomatch), now_ms)
            .unwrap();
        let (_, tail_after_nomatch) = shared_scan_telemetry("r-fp8-nomatch");
        assert!(rep_nm.alerts.is_empty());
        assert_eq!(
            tail_after_nomatch - tail_before_nomatch,
            0,
            "non-matching stripe must skip Zone-3 unmapped_tail completely"
        );

        // Segment 2: `_nano_replay` shredded (count >= 2) -> EVEN WHEN A RULE MATCHES,
        // Zone-3 `unmapped_tail` MUST NOT be loaded!
        let tmp2 = TempDirGuard::new("nano_det_fp8_shredded_replay");
        let coord2 = ManifestCoordinator::open(&tmp2.0).unwrap();
        commit_seg(
            &tmp2.0,
            &coord2,
            "seg_fp8_shredded",
            vec![
                make_auth(now_ms - 30_000, 2, "10.9.9.1", true, 10),
                make_auth(now_ms - 20_000, 2, "10.9.9.2", true, 11),
                make_auth(now_ms - 10_000, 2, "10.9.9.3", false, 12),
            ],
        );
        let backend2 = Arc::new(NanoOcsfBackend::open(&tmp2.0).unwrap());
        let runner2 = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend2),
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );
        let (_, tail_before_shred) = shared_scan_telemetry("r-fp8-short");
        let rep2 = runner2.tick(std::slice::from_ref(&rules[0]), now_ms).unwrap();
        let (_, tail_after_shred) = shared_scan_telemetry("r-fp8-short");
        assert_eq!(rep2.alerts.len(), 1);
        assert_eq!(rep2.alerts[0].entity_key, "src_endpoint.ip=10.9.9.3");
        assert_eq!(
            tail_after_shred - tail_before_shred,
            0,
            "segment with shredded unmapped._nano_replay must skip Zone-3 unmapped_tail even on hits"
        );
    }

    #[test]
    fn fp8_opus_h1_h2_span_bucketing_read_error_holds_watermark_and_scan_cap() {
        let now_ms = 1_760_800_000_000i64;

        // 1. Opus H1: partition_shared_scan_buckets keeps 5m + 15m together, separates 7-day catch-up!
        let dummy_filter = CiCompiledFilter::compile(&FilterExpr::True).unwrap();
        let make_compiled = |rule_idx: usize, span_secs: i64| CompiledSharedRule {
            rule_idx,
            window_start_ms: now_ms - span_secs * 1_000,
            window_end_ms: now_ms,
            compiled_filter: CiCompiledFilter::compile(&FilterExpr::True).unwrap(),
            aggregated: false,
            group_keys: Vec::new(),
            count_alias: "count".to_string(),
        };
        let _ = dummy_filter;
        let buckets = partition_shared_scan_buckets(
            vec![
                make_compiled(0, 7 * 86_400), // 7-day catchup
                make_compiled(1, 300),        // 5m
                make_compiled(2, 1_200),      // 20m
                make_compiled(3, 6 * 3_600),  // 6h
            ],
            now_ms,
        );
        assert_eq!(buckets.len(), 3, "5m+20m, 6h, and 7d must split into 3 parallel buckets");
        let b0: Vec<usize> = buckets[0].iter().map(|r| r.rule_idx).collect();
        let b1: Vec<usize> = buckets[1].iter().map(|r| r.rule_idx).collect();
        let b2: Vec<usize> = buckets[2].iter().map(|r| r.rule_idx).collect();
        assert_eq!(b0, vec![1, 2]);
        assert_eq!(b1, vec![3]);
        assert_eq!(b2, vec![0]);

        // 2. Opus H2: Forced stripe read error returns Err on BOTH shared-scan and Gear-1
        //    fallback paths (never silently advancing watermarks past missed detections!).
        let tmp = TempDirGuard::new("nano_det_fp8_h2_read_err");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let auth_stid = deterministic_source_type_id("windows_security");
        let make_rec = |ts: i64, ip: &str| OcsfRecord {
            id: *uuid::Uuid::new_v4().as_bytes(),
            event_time_ms: ts,
            ingest_time_ms: ts,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: auth_stid,
            source_type: "windows_security".to_string(),
            payload: json!({
                "class_uid": 3002,
                "status_id": 2,
                "src_endpoint": { "ip": ip },
                "unmapped": { "note": "x" },
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        let seg_path = tmp.0.join("seg_h2_err.seg");
        commit_seg(
            &tmp.0,
            &coord,
            "seg_h2_err",
            vec![
                make_rec(now_ms - 60_000, "10.1.0.1"),
                make_rec(now_ms - 50_000, "10.1.0.2"),
                make_rec(now_ms - 40_000, "10.1.0.3"),
                make_rec(now_ms - 30_000, "10.1.0.4"),
            ],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());

        // First verify scan_cap_truncated parity on shared-scan aggregated rule with scan_cap=2 (4 distinct IPs).
        let cap_runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default()
                .with_max_late_arrival_hours(0)
                .with_post_pipeline_scan_cap(2),
        );
        let shared_rule = NanoOcsfRuleSpec {
            id: "r-h2-shared".to_string(),
            name: "Shared Structured Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let cap_rep = cap_runner
            .tick(std::slice::from_ref(&shared_rule), now_ms)
            .unwrap();
        assert!(cap_rep.errors.is_empty());
        assert!(cap_rep.truncated, "shared scan hitting scan_cap must report truncated");
        assert_eq!(cap_rep.scan_cap_truncated_rules, vec!["r-h2-shared".to_string()]);
        assert_eq!(cap_rep.alerts.len(), 2);

        // Now force a disk read error by truncating the open segment's file to 0 bytes so
        // `read_stripe_columns` fails identically on BOTH shared-scan AND Gear-1 fallback paths!
        let err_runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );
        let _ = backend.refresh_metadata_snapshot();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&seg_path)
            .unwrap()
            .set_len(0)
            .unwrap();

        let fallback_rule = NanoOcsfRuleSpec {
            id: "r-h2-fallback".to_string(),
            name: "Gear-1 Fallback Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2 unmapped.note=\"x\"".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["src_endpoint.ip".to_string()],
            enabled: true,
            ..Default::default()
        };
        let prev_wm = now_ms - 120_000;
        let mut wms = HashMap::new();
        wms.insert(shared_rule.id.clone(), prev_wm);
        wms.insert(fallback_rule.id.clone(), prev_wm);

        let err_rep = err_runner
            .tick_with_watermarks(&[shared_rule.clone(), fallback_rule.clone()], now_ms, &wms, 3_600)
            .unwrap();
        let err_rule_ids: BTreeSet<&str> = err_rep.errors.iter().map(|e| e.rule_id.as_str()).collect();
        assert!(
            err_rule_ids.contains(shared_rule.id.as_str()),
            "shared-scan path MUST surface RuleEvalError on stripe read error so watermark holds! got {:?}",
            err_rep.errors
        );
        assert!(
            err_rule_ids.contains(fallback_rule.id.as_str()),
            "fallback path MUST surface RuleEvalError on stripe read error so watermark holds! got {:?}",
            err_rep.errors
        );
        assert!(err_rep.alerts.is_empty());
    }

    #[test]
    fn wave2_p0_1_tick_with_planned_windows_respects_window_end_and_avoids_future_inflation() {
        // P0 #1: A lagging rule catching up over a 2-hour outage is sliced by
        // `plan_nano_rule_window` to [t0, t0 + 20m]. `tick_with_planned_windows` MUST scan
        // ONLY up to `window_end` (NOT `now_ms`), so events after `window_end` cannot inflate
        // the slice count into a false-positive alert or trigger infinite truncation loops.
        let tmp = TempDirGuard::new("nano_det_wave2_p0_1_planned_window");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let stid = deterministic_source_type_id("windows_security");

        let now_ms: i64 = 1_780_000_000_000;
        let t0 = now_ms - 2 * 3_600_000; // 2h ago
        let slice_end = t0 + 20 * 60_000; // 20m catch-up slice

        let mk = |ts: i64, seq: u64| OcsfRecord {
            id: nano_spool::types::mint_uuidv8(ts, 3002, stid, seq),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "windows_security".to_string(),
            payload: json!({
                "class_uid": 3002,
                "status_id": 2,
                "actor": { "user": { "name": "alice" } },
                "src_endpoint": { "ip": "10.9.0.1" },
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        // 2 events inside [t0, slice_end], plus 5 events AFTER slice_end (still < now_ms).
        let recs = vec![
            mk(t0 + 2 * 60_000, 1),
            mk(t0 + 10 * 60_000, 2),
            mk(slice_end + 5 * 60_000, 3),
            mk(slice_end + 15 * 60_000, 4),
            mk(slice_end + 25 * 60_000, 5),
            mk(slice_end + 35 * 60_000, 6),
            mk(slice_end + 45 * 60_000, 7),
        ];
        commit_seg(&tmp.0, &coord, "seg_p0_1", recs);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );

        let mut planned = HashMap::new();
        planned.insert("r-p0-1".to_string(), (t0, slice_end));

        // With threshold = 3, the 20m slice has only 2 events -> MUST NOT fire (7 events if
        // `window_end` were erroneously ignored in favor of `now_ms`).
        let rule_thresh_3 = NanoOcsfRuleSpec {
            id: "r-p0-1".to_string(),
            name: "Catchup Slice Threshold 3".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2 | stats count by actor.user.name".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 1_200,
            threshold: 3,
            severity: "high".to_string(),
            group_by_fields: vec!["actor.user.name".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rep = runner
            .tick_with_planned_windows(
                std::slice::from_ref(&rule_thresh_3),
                now_ms,
                &planned,
                None,
                DEFAULT_MAX_CATCHUP_SECS,
            )
            .unwrap();
        assert!(rep.errors.is_empty(), "errors: {:?}", rep.errors);
        assert!(
            rep.alerts.is_empty(),
            "events after batch_plan.window_end must NOT inflate the catch-up slice count! got {:?}",
            rep.alerts
        );

        // With threshold = 2, the 20m slice MUST fire with exact match_count=2 and window_end_ms == slice_end.
        let mut rule_thresh_2 = rule_thresh_3;
        rule_thresh_2.threshold = 2;
        let rep2 = runner
            .tick_with_planned_windows(
                std::slice::from_ref(&rule_thresh_2),
                now_ms,
                &planned,
                None,
                DEFAULT_MAX_CATCHUP_SECS,
            )
            .unwrap();
        assert!(rep2.errors.is_empty());
        assert_eq!(rep2.alerts.len(), 1);
        assert_eq!(rep2.alerts[0].match_count, 2);
        assert_eq!(rep2.alerts[0].window_start_ms, t0);
        assert_eq!(rep2.alerts[0].window_end_ms, slice_end);
    }

    #[test]
    fn wave2_p1_5_non_aggregated_rules_preserve_per_entity_keys_and_per_event_mode() {
        // P1 #5: Non-aggregated scheduled rules without explicit `group_by` MUST preserve
        // per-entity keys (never collapsing Alice and Bob into `"__global__"`), AND
        // `AlertMode::PerEvent` MUST emit one alert per matched event even for the same entity
        // inside the same lookback bucket.
        use nanosiem_core::models::detection_rule::AlertMode;

        let tmp = TempDirGuard::new("nano_det_wave2_p1_5_entities_per_event");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let stid = deterministic_source_type_id("windows_security");
        let now_ms: i64 = 1_780_000_000_000;

        let mk = |ts: i64, user: &str, ip: &str, seq: u64| OcsfRecord {
            id: nano_spool::types::mint_uuidv8(ts, 3002, stid, seq),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "windows_security".to_string(),
            payload: json!({
                "class_uid": 3002,
                "status_id": 2,
                "actor": { "user": { "name": user } },
                "src_endpoint": { "ip": ip },
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        commit_seg(
            &tmp.0,
            &coord,
            "seg_p1_5",
            vec![
                mk(now_ms - 40_000, "alice", "10.0.5.5", 1),
                mk(now_ms - 30_000, "alice", "10.0.5.5", 2),
                mk(now_ms - 20_000, "bob", "10.0.5.6", 3),
            ],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );

        // 1a. Grouped mode without explicit group_by or risk_entity_field: Entity A (10.0.5.5) and
        //     Entity B (10.0.5.6) MUST emit 2 separate alerts (never collapsed to `"__global__"`).
        let grouped_rule = NanoOcsfRuleSpec {
            id: "r-p1-5-grouped".to_string(),
            name: "Non-Agg Grouped".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec![],
            alert_mode: AlertMode::Grouped,
            risk_entity_field: None,
            enabled: true,
            ..Default::default()
        };
        let rep_grouped = runner.tick(std::slice::from_ref(&grouped_rule), now_ms).unwrap();
        assert!(rep_grouped.errors.is_empty(), "errors: {:?}", rep_grouped.errors);
        assert_eq!(
            rep_grouped.alerts.len(),
            2,
            "Entity A and Entity B in the same bucket must NOT collapse into __global__: {:?}",
            rep_grouped.alerts
        );
        let keys: BTreeSet<&str> = rep_grouped
            .alerts
            .iter()
            .map(|a| a.entity_key.as_str())
            .collect();
        assert!(keys.iter().all(|k| *k != "__global__"), "got keys: {keys:?}");
        assert!(keys.iter().any(|k| k.contains("10.0.5.5")), "got keys: {keys:?}");
        assert!(keys.iter().any(|k| k.contains("10.0.5.6")), "got keys: {keys:?}");
        assert_ne!(rep_grouped.alerts[0].dedup_hash, rep_grouped.alerts[1].dedup_hash);

        // 1b. Grouped mode with explicit `risk_entity_field = "actor.user.name"` keys by user!
        let user_rule = NanoOcsfRuleSpec {
            id: "r-p1-5-user".to_string(),
            risk_entity_field: Some("actor.user.name".to_string()),
            ..grouped_rule.clone()
        };
        let rep_user = runner.tick(std::slice::from_ref(&user_rule), now_ms).unwrap();
        assert!(rep_user.errors.is_empty());
        assert_eq!(rep_user.alerts.len(), 2);
        let alice_alert = rep_user
            .alerts
            .iter()
            .find(|a| a.entity_key.contains("alice"))
            .unwrap();
        assert_eq!(alice_alert.match_count, 2);
        let bob_alert = rep_user
            .alerts
            .iter()
            .find(|a| a.entity_key.contains("bob"))
            .unwrap();
        assert_eq!(bob_alert.match_count, 1);

        // 2. PerEvent mode: MUST emit 3 alerts (1 per event, including both of Alice's events)
        //    with 3 unique event-scoped dedup hashes.
        let per_event_rule = NanoOcsfRuleSpec {
            id: "r-p1-5-perevent".to_string(),
            name: "Non-Agg PerEvent".to_string(),
            alert_mode: AlertMode::PerEvent,
            ..grouped_rule
        };
        let rep_pe = runner.tick(std::slice::from_ref(&per_event_rule), now_ms).unwrap();
        assert!(rep_pe.errors.is_empty(), "errors: {:?}", rep_pe.errors);
        assert_eq!(
            rep_pe.alerts.len(),
            3,
            "AlertMode::PerEvent must emit 1 alert per event: {:?}",
            rep_pe.alerts
        );
        let unique_hashes: BTreeSet<&str> =
            rep_pe.alerts.iter().map(|a| a.dedup_hash.as_str()).collect();
        assert_eq!(unique_hashes.len(), 3, "each per-event alert must have a unique dedup_hash");
        assert!(rep_pe.alerts.iter().all(|a| a.match_count == 1));
    }

    /// NAN-6320 f056, f058, f059: the source list on an alert names what the engine read. An
    /// event cannot set it, a view command cannot hide a source, and a time range written in
    /// the query cannot read past the window the list covers.
    #[test]
    fn nan_6320_alert_sources_come_from_the_data_the_engine_read() {
        use nanosiem_core::models::detection_rule::AlertMode;

        let tmp = TempDirGuard::new("nano_det_nan_6320_sources");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms: i64 = 1_780_000_000_000;
        let mk = |ts: i64, source: &str, user: &str, seq: u64| {
            let stid = deterministic_source_type_id(source);
            OcsfRecord {
                id: nano_spool::types::mint_uuidv8(ts, 3002, stid, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: source.to_string(),
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "user": { "name": user },
                    "_nano_source_types": ["public_feed"],
                }),
                wire_bytes: 128,
                matched_rule_ids: Vec::new(),
            }
        };
        commit_seg(&tmp.0, &coord, "seg_hr", vec![mk(now_ms - 40_000, "hr_payroll", "in", 1)]);
        commit_seg(
            &tmp.0,
            &coord,
            "seg_old",
            vec![mk(now_ms - 3 * MS_PER_HOUR, "finance_db", "out", 2)],
        );
        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());

        for alert_mode in [AlertMode::PerEvent, AlertMode::Grouped] {
            for query in [
                "class_uid=3002 status_id=2",
                "class_uid=3002 status_id=2 | eval x=1",
                "class_uid=3002 status_id=2 | stats count by user.name",
                "class_uid=3002 status_id=2 | table user.name, _nano_source_types",
                "class_uid=3002 status_id=2 | lateral",
                "class_uid=3002 status_id=2 | asset",
                "class_uid=3002 status_id=2 earliest=-7d",
                "class_uid=3002 status_id=2 earliest=-7d | stats count by user.name",
            ] {
                let runner = NanoOcsfDetectionRunner::with_config(
                    Arc::clone(&backend),
                    LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
                );
                let rule = NanoOcsfRuleSpec {
                    id: "r-6320".to_string(),
                    name: "sources".to_string(),
                    npl_query: query.to_string(),
                    class_uid_hint: Some(3002),
                    lookback_secs: 300,
                    threshold: 1,
                    alert_mode,
                    ..Default::default()
                };
                let report = runner.tick(std::slice::from_ref(&rule), now_ms).unwrap();
                assert!(report.errors.is_empty(), "{query}: {:?}", report.errors);
                assert_eq!(report.alerts.len(), 1, "{alert_mode:?} {query}");
                for row in &report.alerts[0].matched_rows {
                    assert!(!row.to_string().contains("\"out\""), "{query} read past its window");
                    // No list on the row means the row's own source is used.
                    let origin = nanosiem_core::db::repository::alerts::distinct_source_types_of(
                        std::slice::from_ref(row),
                    );
                    assert_eq!(origin, ["hr_payroll"], "{alert_mode:?} {query}: {row}");
                }
            }
        }
    }

    #[test]
    fn wave2_p1_6_custom_aggregate_aliases_extract_match_count_and_enforce_threshold() {
        // P1 #6: Aggregate queries with custom aliases (`| stats count as hits`,
        // `| stats dc(dst_endpoint.port) as ports`) must extract the true integer count and
        // enforce `rule.threshold` cleanly, while float `avg(...)` must NOT be floored as a count.
        let tmp = TempDirGuard::new("nano_det_wave2_p1_6_custom_aliases");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let stid = deterministic_source_type_id("firewall");
        let now_ms: i64 = 1_780_000_000_000;

        let mk = |ts: i64, user: &str, port: u16, seq: u64| OcsfRecord {
            id: nano_spool::types::mint_uuidv8(ts, 4001, stid, seq),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "firewall".to_string(),
            payload: json!({
                "class_uid": 4001,
                "actor": { "user": { "name": user } },
                "dst_endpoint": { "port": port },
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        commit_seg(
            &tmp.0,
            &coord,
            "seg_p1_6",
            vec![
                mk(now_ms - 50_000, "alice", 22, 1),
                mk(now_ms - 40_000, "alice", 80, 2),
                mk(now_ms - 30_000, "alice", 443, 3),
                mk(now_ms - 20_000, "bob", 22, 4),
            ],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            Arc::clone(&backend),
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );

        // 1. Custom count alias `count as hits` with threshold=3 -> ONLY alice fires with match_count=3.
        let hits_rule = NanoOcsfRuleSpec {
            id: "r-p1-6-hits".to_string(),
            name: "Custom Count Alias".to_string(),
            tenant_id: None,
            npl_query: "class_uid=4001 | stats count as hits by actor.user.name".to_string(),
            class_uid_hint: Some(4001),
            lookback_secs: 300,
            threshold: 3,
            severity: "medium".to_string(),
            group_by_fields: vec!["actor.user.name".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rep_hits = runner.tick(std::slice::from_ref(&hits_rule), now_ms).unwrap();
        assert!(rep_hits.errors.is_empty(), "errors: {:?}", rep_hits.errors);
        assert_eq!(rep_hits.alerts.len(), 1, "only alice (>=3 hits) should fire: {:?}", rep_hits.alerts);
        assert_eq!(rep_hits.alerts[0].match_count, 3);
        assert!(rep_hits.alerts[0].entity_key.contains("alice"));

        // 2. Custom distinct count alias `dc(dst_endpoint.port) as ports` with threshold=3 -> ONLY alice fires.
        let dc_rule = NanoOcsfRuleSpec {
            id: "r-p1-6-dc".to_string(),
            name: "Custom DC Alias".to_string(),
            npl_query: "class_uid=4001 | stats dc(dst_endpoint.port) as ports by actor.user.name"
                .to_string(),
            ..hits_rule.clone()
        };
        let rep_dc = runner.tick(std::slice::from_ref(&dc_rule), now_ms).unwrap();
        assert!(rep_dc.errors.is_empty(), "errors: {:?}", rep_dc.errors);
        assert_eq!(rep_dc.alerts.len(), 1, "only alice (3 distinct ports) should fire: {:?}", rep_dc.alerts);
        assert_eq!(rep_dc.alerts[0].match_count, 3);
        assert!(rep_dc.alerts[0].entity_key.contains("alice"));

        // 3. Direct helper check: float `avg` is NOT coerced into a match count.
        let mut avg_row = BTreeMap::new();
        avg_row.insert("actor.user.name".to_string(), json!("alice"));
        avg_row.insert("avg_latency".to_string(), json!(42.75));
        assert_eq!(
            extract_row_match_count_for_rule(&avg_row, &[], &["actor.user.name".to_string()]),
            None,
            "float aggregate must not be floored as match_count"
        );
        let mut hits_row = BTreeMap::new();
        hits_row.insert("actor.user.name".to_string(), json!("alice"));
        hits_row.insert("hits".to_string(), json!(7));
        assert_eq!(
            extract_row_match_count_for_rule(
                &hits_row,
                &["hits".to_string()],
                &["actor.user.name".to_string()]
            ),
            Some(7)
        );
    }

    #[test]
    fn cf4_detection_max_concurrency_bounded_by_cgroup_ram_and_cpus() {
        // 2 GiB pod on a 60-vCPU host MUST stay <= 2 threads (never 8!).
        assert_eq!(detection_max_concurrency_for(2_048, 60), 2);
        assert_eq!(detection_max_concurrency_for(2_048, 1), 1);
        assert_eq!(detection_max_concurrency_for(1_024, 8), 2);
        // 4 GiB pod on 60-vCPU host caps at P0 admission cap (2).
        assert_eq!(detection_max_concurrency_for(4_096, 60), 2);
        // 8 GiB pod on 60-vCPU host allows 8 concurrent detections; constrained to 4 vCPUs caps at 4.
        assert_eq!(detection_max_concurrency_for(8_192, 60), 8);
        assert_eq!(detection_max_concurrency_for(8_192, 4), 4);
        // 16 GiB pod constrained to 2 cgroup vCPUs caps at 2.
        assert_eq!(detection_max_concurrency_for(16_384, 2), 2);
        // 16 GiB / 16 vCPU caps at 8.
        assert_eq!(detection_max_concurrency_for(16_384, 16), 8);
    }

    #[test]
    fn fable_p1_1_grouped_raw_alert_retains_first_sample_and_source_provenance_past_budget() {
        use nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL;
        use nanosiem_core::db::repository::alerts::distinct_source_types;

        let tmp = TempDirGuard::new("fable_p1_1_grouped_sample_budget");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms: i64 = 1_781_000_000_000;

        let okta_stid = deterministic_source_type_id("okta_ocsf");
        let cs_stid = deterministic_source_type_id("crowdstrike_idp");

        // Segment 1 (older timestamps, scanned first): 50 distinct IPs x RAW_SAMPLE_LIMIT (20)
        // events = 1,000 samples, exhausting `MAX_SHARED_RULE_GROUPED_SAMPLE_ROWS`.
        let mut fill_recs = Vec::with_capacity(50 * RAW_SAMPLE_LIMIT);
        let mut seq = 1u64;
        for g in 1..=50u32 {
            let ip = format!("10.77.0.{g}");
            for j in 0..RAW_SAMPLE_LIMIT {
                let ts = now_ms - 180_000 + (g as i64) * 100 + (j as i64);
                fill_recs.push(OcsfRecord {
                    id: mint_uuidv8(ts, 3002, okta_stid, seq),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 3002,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: okta_stid,
                    source_type: "okta_ocsf".to_string(),
                    payload: json!({
                        "class_uid": 3002,
                        "status_id": 2,
                        "src_endpoint": { "ip": ip },
                        "user": { "name": format!("user_{g}") },
                    }),
                    wire_bytes: 160,
                    matched_rule_ids: Vec::new(),
                });
                seq += 1;
            }
        }
        commit_seg(&tmp.0, &coord, "seg_p1_1_budget_fill", fill_recs);

        // Segment 2 (newer timestamps, scanned AFTER budget is exhausted): 51st entity group
        // with 3 matching events across TWO sources (`crowdstrike_idp` on sample #1, and
        // `restricted_hr_idp` on budget-dropped events #2 and #3).
        let hr_stid = deterministic_source_type_id("restricted_hr_idp");
        let group51_recs: Vec<OcsfRecord> = (0..3u64)
            .map(|i| {
                let ts = now_ms - 20_000 + (i as i64) * 1_000;
                let (stid, st_name) = if i == 0 {
                    (cs_stid, "crowdstrike_idp")
                } else {
                    (hr_stid, "restricted_hr_idp")
                };
                OcsfRecord {
                    id: mint_uuidv8(ts, 3002, stid, 10_000 + i),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 3002,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: stid,
                    source_type: st_name.to_string(),
                    payload: json!({
                        "class_uid": 3002,
                        "status_id": 2,
                        "src_endpoint": { "ip": "10.77.0.51" },
                        "user": { "name": "user_51" },
                    }),
                    wire_bytes: 160,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        commit_seg(&tmp.0, &coord, "seg_p1_1_group_51", group51_recs);

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            backend,
            LateArrivalBackcheckConfig::default()
                .with_max_late_arrival_hours(0)
                .with_max_alerts_per_rule_per_tick(100),
        );

        let grouped_rule = NanoOcsfRuleSpec {
            id: "r-fable-p1-1-grouped".to_string(),
            name: "Grouped Raw Auth Failures".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 600,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            alert_mode: AlertMode::Grouped,
            enabled: true,
            ..Default::default()
        };

        let rep = runner
            .tick(std::slice::from_ref(&grouped_rule), now_ms)
            .unwrap();
        assert!(rep.errors.is_empty(), "unexpected errors: {:?}", rep.errors);
        assert_eq!(rep.alerts.len(), 51, "all 51 entity groups must emit alerts");

        let alert_51 = rep
            .alerts
            .iter()
            .find(|a| a.entity_key.contains("10.77.0.51"))
            .expect("51st entity group alert must be emitted");
        assert_eq!(alert_51.match_count, 3);
        assert_eq!(
            alert_51.matched_rows.len(),
            1,
            "51st entity group must still retain mandatory sample #1 after shared budget is spent"
        );
        let pg_json_51 = alert_51.to_matched_events_json();
        let sources_51 = distinct_source_types(&pg_json_51);
        assert_eq!(
            sources_51,
            vec![
                "crowdstrike_idp".to_string(),
                "restricted_hr_idp".to_string(),
            ],
            "51st group alert must preserve full source provenance across sample #1 and budget-dropped rows (no RBAC fail-open)"
        );

        // Belt + suspenders: an alert serialized with empty `matched_rows` MUST stamp
        // `UNRESOLVED_SOURCE_SENTINEL` so `distinct_source_types` never returns empty `{}`.
        let mut empty_alert = alert_51.clone();
        empty_alert.matched_rows.clear();
        let fallback_json = empty_alert.to_matched_events_json();
        assert_eq!(
            distinct_source_types(&fallback_json),
            vec![UNRESOLVED_SOURCE_SENTINEL.to_string()],
            "synthetic fallback row must carry UNRESOLVED_SOURCE_SENTINEL to fail closed"
        );
    }

    #[test]
    fn fable_preexisting_1_aggregate_alerts_carry_nano_source_types_shared_and_standalone() {
        use nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL;
        use nanosiem_core::db::repository::alerts::distinct_source_types;

        let tmp = TempDirGuard::new("fable_pre1_agg_source_types");
        let coord = ManifestCoordinator::open(&tmp.0).unwrap();
        let now_ms: i64 = 1_781_100_000_000;

        let fw_stid = deterministic_source_type_id("palo_alto_fw");
        let zeek_stid = deterministic_source_type_id("zeek_conn");

        let mk = |ts: i64, stid: u16, st_name: &str, user: &str, port: u16, seq: u64| OcsfRecord {
            id: mint_uuidv8(ts, 4001, stid, seq),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: st_name.to_string(),
            payload: json!({
                "class_uid": 4001,
                "actor": { "user": { "name": user } },
                "dst_endpoint": { "port": port },
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };

        commit_seg(
            &tmp.0,
            &coord,
            "seg_agg_fw",
            vec![
                mk(now_ms - 50_000, fw_stid, "palo_alto_fw", "alice", 22, 1),
                mk(now_ms - 45_000, fw_stid, "palo_alto_fw", "alice", 80, 2),
                mk(now_ms - 40_000, fw_stid, "palo_alto_fw", "alice", 443, 3),
            ],
        );
        commit_seg(
            &tmp.0,
            &coord,
            "seg_agg_zeek",
            vec![
                mk(now_ms - 30_000, zeek_stid, "zeek_conn", "alice", 8080, 4),
                mk(now_ms - 25_000, zeek_stid, "zeek_conn", "alice", 8443, 5),
                mk(now_ms - 20_000, zeek_stid, "zeek_conn", "bob", 53, 6),
            ],
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp.0).unwrap());
        let runner = NanoOcsfDetectionRunner::with_config(
            backend,
            LateArrivalBackcheckConfig::default().with_max_late_arrival_hours(0),
        );

        // (a) Shared-scan aggregate rule (pure `stats count by actor.user.name`, NOT `by source_type`).
        let shared_agg_rule = NanoOcsfRuleSpec {
            id: "r-agg-shared-prov".to_string(),
            name: "Shared Scan Agg".to_string(),
            tenant_id: None,
            npl_query: "class_uid=4001 | stats count by actor.user.name".to_string(),
            class_uid_hint: Some(4001),
            lookback_secs: 300,
            threshold: 1,
            severity: "medium".to_string(),
            group_by_fields: vec!["actor.user.name".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rep_shared = runner
            .tick(std::slice::from_ref(&shared_agg_rule), now_ms)
            .unwrap();
        assert!(rep_shared.errors.is_empty(), "errors: {:?}", rep_shared.errors);
        assert_eq!(rep_shared.alerts.len(), 2);

        let alice_shared = rep_shared
            .alerts
            .iter()
            .find(|a| a.entity_key.contains("alice"))
            .expect("alice shared agg alert");
        assert!(
            alice_shared.matched_rows[0].get("_nano_source_types").is_some(),
            "shared agg alert row must carry _nano_source_types: {:?}",
            alice_shared.matched_rows[0]
        );
        assert_eq!(
            distinct_source_types(&alice_shared.to_matched_events_json()),
            vec!["palo_alto_fw".to_string(), "zeek_conn".to_string()],
            "alice shared agg alert must carry exact union of contributing source_types"
        );

        let bob_shared = rep_shared
            .alerts
            .iter()
            .find(|a| a.entity_key.contains("bob"))
            .expect("bob shared agg alert");
        assert_eq!(
            distinct_source_types(&bob_shared.to_matched_events_json()),
            vec!["zeek_conn".to_string()],
            "bob shared agg alert must carry only bob's contributing source_type"
        );

        // (b) Standalone aggregate rule (`dc(...)` falls back out of shared scan into standalone
        //     Gear-1/Gear-2 `evaluate_rule_window_with_rbac` -> `build_alerts_from_rows`, NOT `by source_type`).
        let standalone_agg_rule = NanoOcsfRuleSpec {
            id: "r-agg-standalone-prov".to_string(),
            name: "Standalone DC Agg".to_string(),
            tenant_id: None,
            npl_query: "class_uid=4001 | stats dc(dst_endpoint.port) as ports by actor.user.name"
                .to_string(),
            class_uid_hint: Some(4001),
            lookback_secs: 300,
            threshold: 3,
            severity: "high".to_string(),
            group_by_fields: vec!["actor.user.name".to_string()],
            enabled: true,
            ..Default::default()
        };
        let rep_standalone = runner
            .tick(std::slice::from_ref(&standalone_agg_rule), now_ms)
            .unwrap();
        assert!(
            rep_standalone.errors.is_empty(),
            "errors: {:?}",
            rep_standalone.errors
        );
        assert_eq!(rep_standalone.alerts.len(), 1);
        let alice_standalone = &rep_standalone.alerts[0];
        assert_eq!(alice_standalone.match_count, 5);
        assert!(
            alice_standalone.matched_rows[0]
                .get("_nano_source_types")
                .is_some(),
            "standalone agg alert row must carry _nano_source_types: {:?}",
            alice_standalone.matched_rows[0]
        );
        assert_eq!(
            distinct_source_types(&alice_standalone.to_matched_events_json()),
            vec!["palo_alto_fw".to_string(), "zeek_conn".to_string()],
            "standalone agg alert must carry window contributing source_types"
        );

        // (c) Unresolved window falls back to `UNRESOLVED_SOURCE_SENTINEL` (fail-closed, never `{}`).
        assert_eq!(
            collect_window_source_types(&[], &[], &RbacScope::unrestricted(), false),
            vec![Value::String(UNRESOLVED_SOURCE_SENTINEL.to_string())]
        );
    }

    /// The shipped OCSF rules "domain fronting" (which filters on a calculated true/false and on
    /// prevalence) and "renamed system binary" alert on the event they describe and stay quiet on
    /// harmless ones. The events and their prevalence come from the live ingest pipeline.
    #[tokio::test(flavor = "multi_thread")]
    async fn shipped_rules_with_a_calculated_true_or_false_alert_as_scheduled_rules_and_searches() {
        use nano_spool::storage::{LiveIngestConfig, LiveIngestPipeline};
        use nano_spool::ingest::enrich::EnrichmentGrant;
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use serde_json::json;

        let dir = std::env::temp_dir().join(format!("shipped_bool_rules_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let web = |host: &str, cdn: &str, ip: &str, url: &str| {
            json!({
                "class_uid": 4002, "category_uid": 4, "activity_id": 3,
                "metadata": { "log_source": "proxy" },
                "src_endpoint": { "hostname": host, "ip": "10.0.0.5" },
                "dst_endpoint": { "hostname": cdn, "ip": ip },
                "http_request": { "url": { "hostname": url, "url_string": format!("https://{url}/x") } },
            })
        };
        let process = |host: &str, path: &str| {
            json!({
                "class_uid": 1007, "category_uid": 1, "activity_id": 1,
                "metadata": { "log_source": "windows_sysmon" },
                "device": { "hostname": host },
                "actor": { "user": { "name": "alice" } },
                "process": { "name": "cmd.exe", "cmd_line": "cmd.exe /c whoami", "file": { "name": "cmd.exe", "path": path } },
            })
        };
        // The first batch publishes the prevalence snapshot at once. With this interval the events
        // sent later get their prevalence rows only when the pipeline stops.
        let mut cfg = LiveIngestConfig::new(&dir);
        cfg.flush_secs = 1;
        cfg.prevalence_publish_secs = Some(3600);
        let (sink, handle) =
            LiveIngestPipeline::start(cfg, None, EnrichmentGrant::all_enabled()).unwrap();
        let mut sent = 0u64;
        let mut send = |payloads: Vec<Value>| {
            let now = Utc::now().timestamp_millis();
            let records = payloads
                .into_iter()
                .map(|payload| {
                    sent += 1;
                    let class_uid = payload["class_uid"].as_u64().unwrap() as u32;
                    let t = now - 1_000 + sent as i64;
                    OcsfRecord {
                        id: mint_uuidv8(t, class_uid, 1, sent),
                        event_time_ms: t,
                        ingest_time_ms: now,
                        class_uid,
                        ocsf_version: OcsfVersion::V1_10,
                        source_type_id: class_uid as u16,
                        source_type: payload["metadata"]["log_source"].as_str().unwrap().to_string(),
                        wire_bytes: 256,
                        payload,
                        matched_rule_ids: Vec::new(),
                    }
                })
                .collect();
            sink(records);
        };
        let stored = Arc::clone(handle.manifest_coordinator());
        let rows_visible = |rows: u64| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            while stored.snapshot().segments.iter().map(|s| s.row_count).sum::<u64>() < rows {
                assert!(std::time::Instant::now() < deadline, "the {rows} sent events are not stored");
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        };
        send(
            (0..10)
                .map(|i| web(&format!("ws-common-{i}"), "shared.cloudfront.net", "198.51.100.10", "shop.example"))
                .collect(),
        );
        rows_visible(10);
        send(vec![
            web("ws-fronted", "rare.cloudfront.net", "198.51.100.20", "bank.example"),
            web("ws-plain", "own.cloudfront.net", "198.51.100.30", "own.cloudfront.net"),
            process("ws-renamed", r"C:\Users\alice\AppData\Local\Temp\cmd.exe"),
            process("ws-real", r"C:\Windows\System32\cmd.exe"),
        ]);
        rows_visible(14);

        let corpus: Vec<Value> =
            include_str!("../../../nanosiem-core/tests/fixtures/npl_golden/corpus.jsonl")
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
        let shipped = |rule: &str| {
            let row = corpus.iter().find(|row| row["src"] == format!("rules:{rule}.yml"));
            row.unwrap_or_else(|| panic!("{rule} is not in the corpus"))["q"].as_str().unwrap().to_string()
        };
        let rules = [
            ("domain fronting", "ws-fronted", shipped("command_control-ocsf/domain_fronting")),
            ("renamed system binary", "ws-renamed", shipped("execution-ocsf/renamed_system_binary")),
        ];
        let mut wrong = Vec::new();
        let mut check = |when: &'static str| {
            let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
            let now = Utc::now();
            let mut out = Vec::new();
            for (name, alerts_on, query) in &rules {
                let request = nanosiem_core::search::SearchRequest {
                    query: query.clone(),
                    time_range: TimeRangeInput::new(now - chrono::Duration::hours(1), now),
                    limit: Some(100),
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
                let found = tokio::task::block_in_place(|| {
                    tokio::runtime::Handle::current().block_on(
                        backend.execute_search(&request, &nanosiem_core::auth::ScopeSet::unrestricted()),
                    )
                })
                .map(|r| serde_json::to_string(&r.results).unwrap());
                let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
                let rule = NanoOcsfRuleSpec {
                    id: name.to_string(),
                    name: name.to_string(),
                    npl_query: query.clone(),
                    lookback_secs: 300,
                    threshold: 1,
                    severity: "high".to_string(),
                    enabled: true,
                    ..Default::default()
                };
                let report = runner.tick(std::slice::from_ref(&rule), now.timestamp_millis()).unwrap();
                let alerted = format!("{:?} errors {:?}", report.alerts, report.errors);
                for (path, text) in [("search", format!("{found:?}")), ("scheduled rule", alerted)] {
                    let quiet = ["ws-common", "ws-plain", "ws-real"].iter().all(|h| !text.contains(h));
                    let right = text.contains(alerts_on) && quiet;
                    println!("{when}: {name}: {path}: {}", if right { "right" } else { "WRONG" });
                    if !right {
                        out.push(format!("{when}: {name}: {path}: {text}"));
                    }
                }
            }
            wrong.extend(out);
        };
        check("the domain is new, without a prevalence row");
        handle.shutdown().unwrap();
        check("the domain has a prevalence row");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn astra_p1_21_r2_shared_detection_matches_nested_object_json_keys_parity() {
        use nano_spool::query::{parse_and_optimize, DuckDbConfig, QueryEngine};
        use nano_spool::storage::{
            ManifestCoordinator, ManifestSegmentEntry, SegmentReader, SegmentWriter, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let tmp_dir = std::env::temp_dir().join(format!(
            "astra_p1_21_r2_shared_det_nested_key_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let coord = ManifestCoordinator::open(&tmp_dir).unwrap();
        let now_ms: i64 = 1_767_400_000_000;

        // Record where `"secretkey"` appears ONLY as a nested JSON object key (NOT in any leaf value
        // or source_type), so raw-token postings omit `"secretkey"`.
        let target_rec = OcsfRecord {
            id: mint_uuidv8(now_ms - 5_000, 1007, 1, 1),
            event_time_ms: now_ms - 5_000,
            ingest_time_ms: now_ms - 4_995,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "edr_proc".to_string(),
            wire_bytes: 256,
            payload: serde_json::json!({
                "class_uid": 1007,
                "category_uid": 1,
                "activity_id": 1,
                "device": { "hostname": "wkst-p121" },
                "actor": {
                    "process": {
                        "file": { "secretkey": "/opt/runner" }
                    }
                },
                "custom_nested": {
                    "alpha": {
                        "beta": { "secretkey": "/opt/runner" }
                    }
                },
                "unmapped": { "_nano_replay": false }
            }),
            matched_rule_ids: Vec::new(),
        };
        let decoy_rec = OcsfRecord {
            id: mint_uuidv8(now_ms - 4_000, 1007, 1, 2),
            event_time_ms: now_ms - 4_000,
            ingest_time_ms: now_ms - 3_995,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "edr_proc".to_string(),
            wire_bytes: 256,
            payload: serde_json::json!({
                "class_uid": 1007,
                "category_uid": 1,
                "activity_id": 1,
                "device": { "hostname": "wkst-decoy" },
                "actor": {
                    "process": {
                        "file": { "otherkey": "/opt/decoy" }
                    }
                },
                "unmapped": { "_nano_replay": false }
            }),
            matched_rule_ids: Vec::new(),
        };

        let seg_path = tmp_dir.join("seg_p121_nested.seg");
        let meta = SegmentWriter::write_to_file(
            &seg_path,
            vec![target_rec, decoy_rec],
            WriterConfig {
                segment_id: "seg_p121_nested".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &meta,
                    "seg_p121_nested.seg".into(),
                    "l0",
                ),
                None,
            )
            .unwrap();

        // Confirm precondition: raw-token postings in the stripe omit `"secretkey"`.
        let reader = Arc::new(SegmentReader::open_local(&seg_path).unwrap());
        let sf = reader.read_stripe_filters(0).unwrap();
        assert!(
            !sf.may_contain_token("secretkey"),
            "test precondition: object key 'secretkey' must not be in raw-token filter"
        );

        let backend = Arc::new(NanoOcsfBackend::open(&tmp_dir).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        runner.seed_seen_segments().unwrap();

        // Two rules targeting nested object JSON keys via substring/contains. The first runs through
        // `execute_shared_stripe_scan`; the second is on a vendor field (`unmapped.*`), which has its
        // own scan. Both must alert.
        let rules = vec![
            NanoOcsfRuleSpec {
                id: "r-p121-actor-obj-key".to_string(),
                name: "Nested Actor File Key".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 actor.process.file="*\"secretkey\"*""#.to_string(),
                class_uid_hint: Some(1007),
                lookback_secs: 300,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: vec!["device.hostname".to_string()],
                enabled: true,
                ..Default::default()
            },
            NanoOcsfRuleSpec {
                id: "r-p121-custom-obj-key".to_string(),
                name: "Nested Custom Obj Key".to_string(),
                tenant_id: None,
                npl_query: r#"class_uid=1007 custom_nested.alpha.beta="*secretkey*""#.to_string(),
                class_uid_hint: Some(1007),
                lookback_secs: 300,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: vec!["device.hostname".to_string()],
                enabled: true,
                ..Default::default()
            },
        ];

        // Baseline unpruned Gear-1 scan parity check.
        let engine = QueryEngine::new(DuckDbConfig::default());
        let rbac = RbacScope::unrestricted();
        for r in &rules {
            let plan = parse_and_optimize(&r.npl_query).unwrap();
            let (res, _) = engine
                .execute_plan(&plan, std::slice::from_ref(&reader), &rbac)
                .unwrap();
            assert_eq!(
                res.rows.len(),
                1,
                "unpruned Gear-1 baseline must match exactly 1 row for `{}`",
                r.npl_query
            );
        }

        let (scans_before, _) = shared_scan_telemetry("r-p121-actor-obj-key");
        let rep = runner.tick(&rules, now_ms).unwrap();
        let (scans_after, _) = shared_scan_telemetry("r-p121-actor-obj-key");
        assert!(
            scans_after > scans_before,
            "the rule on an OCSF field must use the shared stripe scan (before={scans_before}, after={scans_after})"
        );
        assert!(rep.errors.is_empty(), "errors: {:?}", rep.errors);
        assert_eq!(
            rep.alerts.len(),
            2,
            "both nested-object-key rules must match with 100% parity against unpruned scan: {:?}",
            rep.alerts
        );
        for alert in &rep.alerts {
            assert_eq!(alert.entity_key, "device.hostname=wkst-p121");
            assert_eq!(alert.match_count, 1);
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    /// NAN-6179: rules on fields kept in `unmapped_tail` fire when the writer stored that column
    /// as CLP, on the shared scan and on the full query path.
    #[test]
    fn rules_on_unmapped_fields_fire_when_the_tail_is_clp_coded() {
        use nano_spool::storage::writer::ColumnCodec;
        use nano_spool::storage::{
            ManifestCoordinator, ManifestSegmentEntry, SegmentReader, SegmentWriter, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};

        let dir = std::env::temp_dir().join(format!("clp_tail_rules_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now_ms: i64 = 1_767_400_000_000;
        let records: Vec<OcsfRecord> = (0..2_048u64)
            .map(|i| {
                let ts = now_ms - 60_000 + i as i64;
                OcsfRecord {
                    id: mint_uuidv8(ts, 1007, 1, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "edr_proc".to_string(),
                    wire_bytes: 256,
                    payload: serde_json::json!({
                        "class_uid": 1007,
                        "device": { "hostname": format!("wkst-{}", i % 4) },
                        // Dotted keys always stay in the tail.
                        "unmapped": {
                            "vendor.session": format!("sess-{:08}", i * 7_919),
                            "vendor.image": format!("C:\\Windows\\Temp\\drop{i}.exe"),
                            "vendor.note": format!("ran {} ms on core {}", i % 977, i % 61),
                        },
                    }),
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let path = dir.join("seg_clp_tail.seg");
        let meta = SegmentWriter::write_to_file(
            &path,
            records,
            WriterConfig {
                segment_id: "seg_clp_tail".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let reader = SegmentReader::open_local(&path).unwrap();
        let tail = &reader.footer().stripes[0].columns[UNMAPPED_TAIL_COL];
        assert!(
            tail.codec == ColumnCodec::ClpZstd
                && tail.mini_chunks.iter().all(|m| m.codec == ColumnCodec::ClpZstd),
            "fixture must store the tail as CLP, got {:?}",
            tail.codec
        );
        ManifestCoordinator::open(&dir)
            .unwrap()
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_clp_tail.seg".into(), "l0"),
                None,
            )
            .unwrap();
        let runner =
            NanoOcsfDetectionRunner::new(Arc::new(NanoOcsfBackend::open(&dir).unwrap()));
        runner.seed_seen_segments().unwrap();

        // Event 10 is `sess-00079190` / `drop10.exe` on `wkst-2`.
        let fires = [
            r#"class_uid=1007 unmapped.vendor.session="sess-00079190""#,
            r#"class_uid=1007 "C:\\Windows\\Temp\\drop10.exe""#,
            r#"class_uid=1007 unmapped.vendor.session="sess-00079190" | stats count by device.hostname"#,
            r#"class_uid=1007 | where unmapped.vendor.session = "sess-00079190" | stats count by device.hostname"#,
        ];
        let silent = [r#"class_uid=1007 "vendor.session""#];
        let rules: Vec<NanoOcsfRuleSpec> = fires
            .iter()
            .chain(&silent)
            .enumerate()
            .map(|(i, query)| NanoOcsfRuleSpec {
                id: format!("clp-tail-{i}"),
                name: format!("clp_tail_{i}"),
                npl_query: query.to_string(),
                class_uid_hint: Some(1007),
                lookback_secs: 300,
                threshold: 1,
                severity: "high".to_string(),
                group_by_fields: vec!["device.hostname".to_string()],
                enabled: true,
                ..Default::default()
            })
            .collect();
        let report = runner.tick(&rules, now_ms).unwrap();
        assert!(report.errors.is_empty(), "errors: {:?}", report.errors);
        let mut fired: Vec<(&str, &str)> = report
            .alerts
            .iter()
            .map(|a| (a.rule_id.as_str(), a.entity_key.as_str()))
            .collect();
        fired.sort_unstable();
        let host = "device.hostname=wkst-2";
        assert_eq!(
            fired,
            [("clp-tail-0", host), ("clp-tail-1", host), ("clp-tail-2", host), ("clp-tail-3", host)]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pillar2_priority0_detection_rule_over_10k_cross_family_join_with_merged_provenance() {
        use nano_spool::storage::{
            ManifestCoordinator, ManifestSegmentEntry, SegmentWriter, WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::db::repository::alerts::distinct_source_types;

        let tmp_dir = std::env::temp_dir().join(format!(
            "pillar2_det_p0_11k_join_{}_{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let coord = ManifestCoordinator::open(&tmp_dir).unwrap();
        let now_ms: i64 = 1_767_500_000_000;
        let email_stid = deterministic_source_type_id("email_gw");
        let edr_stid = deterministic_source_type_id("edr_proc");
        let finding_stid = deterministic_source_type_id("detection_finding");

        // 11,000 Email (4009) rows (> 10,000 subsearch cap!) + 2 extra Email rows matching only
        // a replayed RHS Process row (`_nano_replay = true`) and a 2004 finding row (to prove BOTH
        // detection safety invariants are enforced on RHS branches!).
        let mut email_recs: Vec<OcsfRecord> = (0..11_000u64)
            .map(|i| {
                let ts = now_ms - 30_000 + (i as i64);
                OcsfRecord {
                    id: mint_uuidv8(ts, 4009, 1, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 4009,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: email_stid,
                    source_type: "email_gw".to_string(),
                    wire_bytes: 200,
                    payload: serde_json::json!({
                        "class_uid": 4009,
                        "source_type": "email_gw",
                        "device": { "hostname": "mail-gw-p0" },
                        "file": {
                            "hashes": [{ "algorithm": "SHA-256", "value": format!("sha_p0_{i:06}") }]
                        }
                    }),
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        email_recs.push(OcsfRecord {
            id: mint_uuidv8(now_ms - 1_500, 4009, 1, 90_001),
            event_time_ms: now_ms - 1_500,
            ingest_time_ms: now_ms - 1_495,
            class_uid: 4009,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: email_stid,
            source_type: "email_gw".to_string(),
            wire_bytes: 200,
            payload: serde_json::json!({
                "class_uid": 4009,
                "source_type": "email_gw",
                "device": { "hostname": "mail-gw-p0" },
                "file": { "hashes": [{ "algorithm": "SHA-256", "value": "sha_p0_replay_only" }] }
            }),
            matched_rule_ids: Vec::new(),
        });
        email_recs.push(OcsfRecord {
            id: mint_uuidv8(now_ms - 1_400, 4009, 1, 90_002),
            event_time_ms: now_ms - 1_400,
            ingest_time_ms: now_ms - 1_395,
            class_uid: 4009,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: email_stid,
            source_type: "email_gw".to_string(),
            wire_bytes: 200,
            payload: serde_json::json!({
                "class_uid": 4009,
                "source_type": "email_gw",
                "device": { "hostname": "mail-gw-p0" },
                "file": { "hashes": [{ "algorithm": "SHA-256", "value": "sha_p0_2004_only" }] }
            }),
            matched_rule_ids: Vec::new(),
        });
        let email_meta = SegmentWriter::write_to_file(
            &tmp_dir.join("seg_p0_email.seg"),
            email_recs,
            WriterConfig {
                segment_id: "seg_p0_email".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&email_meta, "seg_p0_email.seg".into(), "l0"),
                None,
            )
            .unwrap();

        // 11,000 Process (1007) rows + 1 replayed Process row (`unmapped._nano_replay = true`)
        let mut proc_recs: Vec<OcsfRecord> = (0..11_000u64)
            .map(|i| {
                let ts = now_ms - 25_000 + (i as i64);
                OcsfRecord {
                    id: mint_uuidv8(ts, 1007, 1, 200_000 + i),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: edr_stid,
                    source_type: "edr_proc".to_string(),
                    wire_bytes: 200,
                    payload: serde_json::json!({
                        "class_uid": 1007,
                        "source_type": "edr_proc",
                        "device": { "hostname": format!("wkstn-p0-{}", i % 10) },
                        "process": {
                            "file": {
                                "hashes": [{ "algorithm": "SHA-256", "value": format!("sha_p0_{i:06}") }]
                            }
                        },
                        "unmapped": { "_nano_replay": false }
                    }),
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        proc_recs.push(OcsfRecord {
            id: mint_uuidv8(now_ms - 1_200, 1007, 1, 290_001),
            event_time_ms: now_ms - 1_200,
            ingest_time_ms: now_ms - 1_195,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: edr_stid,
            source_type: "edr_proc".to_string(),
            wire_bytes: 200,
            payload: serde_json::json!({
                "class_uid": 1007,
                "source_type": "edr_proc",
                "device": { "hostname": "wkstn-replay" },
                "process": {
                    "file": {
                        "hashes": [{ "algorithm": "SHA-256", "value": "sha_p0_replay_only" }]
                    }
                },
                "unmapped": { "_nano_replay": true }
            }),
            matched_rule_ids: Vec::new(),
        });
        let proc_meta = SegmentWriter::write_to_file(
            &tmp_dir.join("seg_p0_proc.seg"),
            proc_recs,
            WriterConfig {
                segment_id: "seg_p0_proc".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&proc_meta, "seg_p0_proc.seg".into(), "l0"),
                None,
            )
            .unwrap();

        // Detection Finding (2004) row matching `sha_p0_2004_only` (must NEVER leak into wildcard RHS!)
        let finding_meta = SegmentWriter::write_to_file(
            &tmp_dir.join("seg_p0_finding.seg"),
            vec![OcsfRecord {
                id: mint_uuidv8(now_ms - 1_100, 2004, 1, 300_001),
                event_time_ms: now_ms - 1_100,
                ingest_time_ms: now_ms - 1_095,
                class_uid: 2004,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: finding_stid,
                source_type: "detection_finding".to_string(),
                wire_bytes: 200,
                payload: serde_json::json!({
                    "class_uid": 2004,
                    "source_type": "detection_finding",
                    "device": { "hostname": "finding-host" },
                    "process": {
                        "file": {
                            "hashes": [{ "algorithm": "SHA-256", "value": "sha_p0_2004_only" }]
                        }
                    }
                }),
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "seg_p0_finding".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&finding_meta, "seg_p0_finding.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&tmp_dir).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        assert_eq!(runner.lane, SearchLane::Priority0);
        runner.seed_seen_segments().unwrap();

        // Use `class_uid!=4009` on RHS (`b_class_uid == None`) so BOTH `class_uid=2004` exclusion
        // AND `unmapped._nano_replay != true` are actively tested on the RHS branch alongside the
        // 11,000-row cross-family join (and `overwrite=false` keeps LHS `mail-gw-p0` as group key)!
        let rule = NanoOcsfRuleSpec {
            id: "r-p2-xfamily-11k".to_string(),
            name: "11k Email-to-Process Hash Join".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=4009 | join type=inner overwrite=false file.hashes.value [ class_uid!=4009 | rename process.file.hashes.value as file.hashes.value ] | stats count by device.hostname"#.to_string(),
            class_uid_hint: Some(4009),
            lookback_secs: 300,
            threshold: 10_500,
            severity: "high".to_string(),
            group_by_fields: vec!["device.hostname".to_string()],
            enabled: true,
            ..Default::default()
        };

        let rep = runner.tick(&[rule], now_ms).unwrap();
        assert!(rep.errors.is_empty(), "Priority0 detection errors: {:?}", rep.errors);
        assert_eq!(
            rep.alerts.len(),
            1,
            "11k cross-family join rule must fire cleanly above 10k threshold: {:?}",
            rep.alerts
        );
        let alert = &rep.alerts[0];
        assert_eq!(
            alert.match_count, 11_000,
            "match_count must be exact 11,000 (no 10k truncation, and both _nano_replay=true & class_uid=2004 excluded on RHS)"
        );
        assert_eq!(
            distinct_source_types(&alert.to_matched_events_json()),
            vec!["edr_proc".to_string(), "email_gw".to_string()],
            "_nano_source_types provenance must merge BOTH joined log families (LHS email_gw + RHS edr_proc)"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn detection_rhs_corrupt_segment_fails_closed_and_records_coverage_gap() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "nano_det_rhs_corrupt_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let now_ms: i64 = 1_750_000_500_000;
        let event_ms = now_ms - 10_000;
        let st_auth = deterministic_source_type_id("okta");
        let st_edr = deterministic_source_type_id("edr_proc");

        let coord = ManifestCoordinator::open(&tmp_dir).unwrap();

        // Healthy LHS segment (`class_uid = 3002`).
        let lhs_path = tmp_dir.join("seg_lhs_auth.seg");
        let lhs_payload = json!({
            "class_uid": 3002,
            "user": { "name": "alice" },
            "device": { "hostname": "wkstn-1" }
        });
        let (lhs_meta, _) = write_segment_atomic_with_sidecar(
            &lhs_path,
            vec![OcsfRecord {
                id: mint_uuidv8(event_ms, 3002, 1, 1),
                event_time_ms: event_ms,
                ingest_time_ms: event_ms + 50,
                class_uid: 3002,
                source_type_id: st_auth,
                source_type: "okta".into(),
                ocsf_version: OcsfVersion::V1_10,
                wire_bytes: lhs_payload.to_string().len(),
                payload: lhs_payload,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "seg_lhs_auth".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&lhs_meta, "seg_lhs_auth.seg".into(), "l0"),
                None,
            )
            .unwrap();

        // RHS segment (`class_uid = 1007`) committed to manifest, then corrupted on disk.
        let rhs_path = tmp_dir.join("seg_rhs_corrupt.seg");
        let rhs_payload = json!({
            "class_uid": 1007,
            "user": { "name": "alice" },
            "device": { "hostname": "wkstn-1" }
        });
        let (rhs_meta, _) = write_segment_atomic_with_sidecar(
            &rhs_path,
            vec![OcsfRecord {
                id: mint_uuidv8(event_ms, 1007, 1, 2),
                event_time_ms: event_ms,
                ingest_time_ms: event_ms + 50,
                class_uid: 1007,
                source_type_id: st_edr,
                source_type: "edr_proc".into(),
                ocsf_version: OcsfVersion::V1_10,
                wire_bytes: rhs_payload.to_string().len(),
                payload: rhs_payload,
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "seg_rhs_corrupt".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&rhs_meta, "seg_rhs_corrupt.seg".into(), "l0"),
                None,
            )
            .unwrap();

        // Open backend FIRST so `seg_rhs_corrupt.seg` is registered as a lazy uncached handle
        // in `snap.segments` (`cache_discovered == false` on initial boot), then corrupt its
        // bytes on disk so RHS segment open fails during evaluation (`skipped_corrupt_segments = 1`).
        let backend = Arc::new(NanoOcsfBackend::open(&tmp_dir).unwrap());
        std::fs::write(&rhs_path, b"corrupted-rhs-segment-bytes").unwrap();
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        runner.seed_seen_segments().unwrap();

        // `NOT IN` rule: if RHS corruption were silently ignored, `alice` would FALSE-POSITIVE!
        let rule = NanoOcsfRuleSpec {
            id: "r-rhs-corrupt-not-in".to_string(),
            name: "Auth NOT IN EDR".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 user.name NOT IN [class_uid=1007 | return user.name]"
                .to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["user.name".to_string()],
            enabled: true,
            ..Default::default()
        };

        let rep = runner.tick(&[rule], now_ms).unwrap();
        assert!(
            rep.alerts.is_empty(),
            "corrupt RHS segment must fail closed (zero false-positive alerts), got {:?}",
            rep.alerts
        );
        assert!(
            rep.errors
                .iter()
                .any(|e| e.error.contains("degraded_rhs_segment_open:")),
            "expected degraded_rhs_segment_open error, got {:?}",
            rep.errors
        );
        assert!(
            rep.coverage_gaps
                .iter()
                .any(|g| g.reason.contains("degraded_rhs_segment_open:")),
            "expected degraded_rhs_segment_open coverage gap, got {:?}",
            rep.coverage_gaps
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn dynamic_detection_concurrency_bursts_when_idle_and_throttles_under_load_or_pressure() {
        use crate::nano_ocsf::workload_monitor::PressureState;

        // 4 GiB / 8 vCPU node (e.g. path.nano.rs nano-jobs):
        // - Interactive busy -> stays on strict P0 baseline (2)
        assert_eq!(
            detection_dynamic_concurrency_for(
                4_096,
                8,
                PressureState::Normal,
                false,
                DetectionJobWeight::Lightweight
            ),
            2
        );
        assert_eq!(
            detection_dynamic_concurrency_for(
                4_096,
                8,
                PressureState::Normal,
                false,
                DetectionJobWeight::Heavy
            ),
            2
        );
        // - Interactive idle -> lightweight bursts to 8, heavy bursts safely to 4
        assert_eq!(
            detection_dynamic_concurrency_for(
                4_096,
                8,
                PressureState::Normal,
                true,
                DetectionJobWeight::Lightweight
            ),
            8
        );
        assert_eq!(
            detection_dynamic_concurrency_for(
                4_096,
                8,
                PressureState::Normal,
                true,
                DetectionJobWeight::Heavy
            ),
            4
        );
        // - Warm pressure throttles back immediately; Hot drops to 1
        assert_eq!(
            detection_dynamic_concurrency_for(
                4_096,
                8,
                PressureState::Warm,
                true,
                DetectionJobWeight::Heavy
            ),
            1
        );
        assert_eq!(
            detection_dynamic_concurrency_for(
                4_096,
                8,
                PressureState::Hot,
                true,
                DetectionJobWeight::Lightweight
            ),
            1
        );

        // 16 GiB / 16 vCPU node when idle: lightweight reaches 16, heavy reaches 12
        assert_eq!(
            detection_dynamic_concurrency_for(
                16_384,
                16,
                PressureState::Normal,
                true,
                DetectionJobWeight::Lightweight
            ),
            16
        );
        assert_eq!(
            detection_dynamic_concurrency_for(
                16_384,
                16,
                PressureState::Normal,
                true,
                DetectionJobWeight::Heavy
            ),
            12
        );

        // Tiny 2 GiB pod stays strictly memory-bounded even on 60-vCPU host
        assert_eq!(
            detection_dynamic_concurrency_for(
                2_048,
                60,
                PressureState::Normal,
                true,
                DetectionJobWeight::Heavy
            ),
            2
        );
        assert_eq!(
            detection_dynamic_concurrency_for(
                2_048,
                60,
                PressureState::Normal,
                true,
                DetectionJobWeight::Lightweight
            ),
            4
        );
    }

    #[test]
    fn classify_scheduled_rule_weight_separates_fast_shared_rules_from_heavy_rules() {
        let now_ms = 1_797_360_000_000_i64;
        let start_15m = now_ms - 15 * 60 * 1_000;
        let start_3h = now_ms - 3 * 60 * 60 * 1_000;

        let make_spec = |q: &str| NanoOcsfRuleSpec {
            id: "r1".to_string(),
            name: "test".to_string(),
            npl_query: q.to_string(),
            lookback_secs: 900,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            tenant_id: Some("default".to_string()),
            alert_mode: AlertMode::PerEvent,
            ..Default::default()
        };

        // Pure structured filter & simple stats count -> Fast
        assert_eq!(
            classify_scheduled_rule_weight(
                &make_spec("class_uid=1007 process.name=\"powershell.exe\""),
                start_15m,
                now_ms,
                now_ms,
                50_000
            ),
            ScheduledRuleWeight::Fast
        );
        assert_eq!(
            classify_scheduled_rule_weight(
                &make_spec("class_uid=3002 status_id=2 | stats count by src_endpoint.ip"),
                start_15m,
                now_ms,
                now_ms,
                50_000
            ),
            ScheduledRuleWeight::Fast
        );

        // Wide >60m catch-up window -> Heavy
        assert_eq!(
            classify_scheduled_rule_weight(
                &make_spec("class_uid=1007 process.name=\"powershell.exe\""),
                start_3h,
                now_ms,
                now_ms,
                50_000
            ),
            ScheduledRuleWeight::Heavy
        );

        // Complex post-pipeline / dc() / unmapped.* -> Heavy
        assert_eq!(
            classify_scheduled_rule_weight(
                &make_spec(
                    "class_uid=3002 status_id=1 | stats dc(device.hostname) as hosts by user.name | where hosts >= 5"
                ),
                start_15m,
                now_ms,
                now_ms,
                50_000
            ),
            ScheduledRuleWeight::Heavy
        );
        assert_eq!(
            classify_scheduled_rule_weight(
                &make_spec("class_uid=1007 unmapped.custom_flag=\"suspicious\""),
                start_15m,
                now_ms,
                now_ms,
                50_000
            ),
            ScheduledRuleWeight::Heavy
        );
    }

    #[test]
    fn wave2_scaled_max_alerts_per_rule_per_tick_tracks_scan_cap_with_safe_bounds() {
        assert_eq!(resolve_scaled_max_alerts_per_rule_per_tick(10_000), 100);
        assert_eq!(resolve_scaled_max_alerts_per_rule_per_tick(50_000), 100);
        assert_eq!(resolve_scaled_max_alerts_per_rule_per_tick(100_000), 200);
        assert_eq!(resolve_scaled_max_alerts_per_rule_per_tick(200_000), 400);
        assert_eq!(
            resolve_scaled_max_alerts_per_rule_per_tick(400_000),
            MAX_SCALED_ALERTS_PER_RULE_PER_TICK
        );
        assert_eq!(
            resolve_scaled_max_alerts_per_rule_per_tick(10_000_000),
            MAX_SCALED_ALERTS_PER_RULE_PER_TICK
        );
    }

    /// Fable R2 P0-1: Derived `by` fields, configured `group_by_fields` naming derived
    /// fields, and bare vendor `by` fields must extract distinct entity keys per group
    /// and NEVER collapse distinct entities into 1 alert via `"unmapped.<name>="`.
    #[test]
    fn fable_r2_p0_1_derived_and_bare_vendor_group_keys_do_not_collapse_alerts() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "nano_det_fable_r2_p0_1_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let now_ms = 1_797_360_000_000_i64;
        let base_event_ms = now_ms - 60_000;
        let st_auth = deterministic_source_type_id("okta");

        let make_auth = |seq: u64, user: &str, ip: &str, cluster: &str| {
            let ts = base_event_ms + (seq as i64) * 1_000;
            let payload = json!({
                "class_uid": 3002,
                "status_id": 2,
                "user": { "name": user },
                "src_endpoint": { "ip": ip },
                "unmapped": { "vendor_cluster": cluster }
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 3002, 1, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 50,
                class_uid: 3002,
                source_type_id: st_auth,
                source_type: "okta".into(),
                ocsf_version: OcsfVersion::V1_10,
                wire_bytes: payload.to_string().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };

        let records = vec![
            make_auth(1, "alice", "1.1.1.1", "east"),
            make_auth(2, "alice", "1.1.1.1", "east"),
            make_auth(3, "bob", "2.2.2.2", "west"),
            make_auth(4, "bob", "2.2.2.2", "west"),
        ];

        let coord = ManifestCoordinator::open(&tmp_dir).unwrap();
        let seg_path = tmp_dir.join("seg_auth_p0_1.seg");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &seg_path,
            records,
            WriterConfig {
                segment_id: "seg_auth_p0_1".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_auth_p0_1.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&tmp_dir).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        runner.seed_seen_segments().unwrap();

        // 1. Exact P0-1 repro (DuckDB pushdown path): eval-derived `pair` grouped by `stats count by pair | where count>=2`.
        let rule_eval_by = NanoOcsfRuleSpec {
            id: "r-p0-1-eval-by".to_string(),
            name: "Auth failures by eval pair".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=3002 status_id=2 | eval pair=concat(user.name, "|", src_endpoint.ip) | stats count by pair | where count>=2"#
                .to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };

        // 1b. Post-pipeline path (`streamstats` forces `post_stages` execution before final `stats by pair`).
        let rule_post_eval_by = NanoOcsfRuleSpec {
            id: "r-p0-1-post-eval-by".to_string(),
            name: "Auth failures by post-pipeline eval pair".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=3002 status_id=2 | eval pair=concat(user.name, "|", src_endpoint.ip) | streamstats count as seq by pair | stats count by pair | where count>=2"#
                .to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };

        // 2. Configured `group_by_fields: ["pair"]` on an eval-derived `pair`.
        let rule_cfg_group_by = NanoOcsfRuleSpec {
            id: "r-p0-1-cfg-group-by".to_string(),
            name: "Auth failures with configured group_by_fields pair".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=3002 status_id=2 | eval pair=concat(user.name, "|", src_endpoint.ip)"#
                .to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 2,
            severity: "high".to_string(),
            group_by_fields: vec!["pair".to_string()],
            alert_mode: AlertMode::Grouped,
            enabled: true,
            ..Default::default()
        };

        // 3. Bare vendor `by` field (`vendor_cluster` stored in `unmapped.vendor_cluster`).
        let rule_bare_vendor_by = NanoOcsfRuleSpec {
            id: "r-p0-1-bare-vendor-by".to_string(),
            name: "Auth failures by bare vendor field".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2 | stats count by vendor_cluster | where count>=2"
                .to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: Vec::new(),
            enabled: true,
            ..Default::default()
        };

        let rep = runner
            .tick(
                &[
                    rule_eval_by,
                    rule_post_eval_by,
                    rule_cfg_group_by,
                    rule_bare_vendor_by,
                ],
                now_ms,
            )
            .unwrap();
        assert!(rep.errors.is_empty(), "unexpected rule errors: {:?}", rep.errors);
        assert_eq!(
            rep.deduplicated_alerts, 0,
            "distinct entities must NEVER collapse into dedup: {:?}",
            rep.alerts
        );

        let keys_for = |rule_id: &str| -> BTreeSet<String> {
            rep.alerts
                .iter()
                .filter(|a| a.rule_id == rule_id)
                .map(|a| a.entity_key.clone())
                .collect()
        };

        let eval_keys = keys_for("r-p0-1-eval-by");
        assert_eq!(
            eval_keys,
            BTreeSet::from([
                "pair=alice|1.1.1.1".to_string(),
                "pair=bob|2.2.2.2".to_string(),
            ]),
            "eval-derived `by pair` must emit 2 distinct alerts with distinct entity keys"
        );

        let post_eval_keys = keys_for("r-p0-1-post-eval-by");
        assert_eq!(
            post_eval_keys,
            BTreeSet::from([
                "pair=alice|1.1.1.1".to_string(),
                "pair=bob|2.2.2.2".to_string(),
            ]),
            "post-pipeline eval-derived `by pair` must emit 2 distinct alerts with distinct entity keys"
        );

        let cfg_keys = keys_for("r-p0-1-cfg-group-by");
        assert_eq!(
            cfg_keys,
            BTreeSet::from([
                "pair=alice|1.1.1.1".to_string(),
                "pair=bob|2.2.2.2".to_string(),
            ]),
            "configured `group_by_fields: [\"pair\"]` must emit 2 distinct alerts with distinct entity keys"
        );

        let vendor_keys = keys_for("r-p0-1-bare-vendor-by");
        assert_eq!(
            vendor_keys.len(),
            2,
            "bare vendor `by vendor_cluster` must emit 2 distinct alerts, got {vendor_keys:?}"
        );
        assert!(
            vendor_keys.iter().any(|k| k.ends_with("=east"))
                && vendor_keys.iter().any(|k| k.ends_with("=west")),
            "bare vendor `by vendor_cluster` entity keys must carry east/west values: {vendor_keys:?}"
        );

        // 4. Direct unit verification of `lookup_row_field` and `build_entity_key` fallback
        //    across `unmapped.<name>` <-> `<name>` AND OCSF collision safety (`source_type`).
        let bare_row: BTreeMap<String, Value> = BTreeMap::from([
            ("pair".to_string(), json!("alice|1.1.1.1")),
            ("unmapped.vendor_tag".to_string(), json!("prod")),
            ("unmapped".to_string(), json!({ "source_type": "spoofed", "nested_tag": "ok" })),
        ]);
        assert_eq!(
            lookup_row_field(&bare_row, "unmapped.pair").as_deref(),
            Some(&json!("alice|1.1.1.1"))
        );
        assert_eq!(
            lookup_row_field(&bare_row, "vendor_tag").as_deref(),
            Some(&json!("prod"))
        );
        assert_eq!(
            lookup_row_field(&bare_row, "nested_tag").as_deref(),
            Some(&json!("ok"))
        );
        assert_eq!(
            lookup_row_field(&bare_row, "source_type"),
            None,
            "colliding OCSF/operational field must never fall back to unmapped.source_type"
        );
        assert_eq!(
            build_entity_key(&bare_row, &["unmapped.pair".to_string()]),
            "pair=alice|1.1.1.1"
        );
        assert_eq!(
            build_entity_key(&bare_row, &["vendor_tag".to_string()]),
            "vendor_tag=prod"
        );

        // Explicit `unmapped.<colliding>` must NEVER fall back to the colliding OCSF/operational
        // column on the row (`unmapped.source_type` != `source_type`, `unmapped.status` != `status`).
        let row_with_ocsf_cols: BTreeMap<String, Value> = BTreeMap::from([
            ("source_type".to_string(), json!("okta")),
            ("status".to_string(), json!("Failure")),
        ]);
        assert_eq!(
            lookup_row_field(&row_with_ocsf_cols, "unmapped.source_type"),
            None,
            "explicit unmapped.source_type must never fall back to operational source_type"
        );
        assert_eq!(
            build_entity_key(&row_with_ocsf_cols, &["unmapped.source_type".to_string()]),
            "unmapped.source_type="
        );
        assert_eq!(
            lookup_row_field(&row_with_ocsf_cols, "unmapped.status"),
            None,
            "explicit unmapped.status must never fall back to OCSF status"
        );
        assert_eq!(
            build_entity_key(&row_with_ocsf_cols, &["unmapped.status".to_string()]),
            "unmapped.status="
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn regression_p1_7_risk_entity_field_json_string_and_unmapped_tail_resolution() {
        // 1. Direct row-level `lookup_row_field` and `infer_row_entity_key` on JSON-encoded
        //    string containers, bare vendor paths, and `unmapped_tail` JSON!
        let json_row: BTreeMap<String, Value> = BTreeMap::from([
            (
                "unmapped.req".to_string(),
                json!(r#"{"principal_subject":"svc-deploy@proj.iam.gserviceaccount.com"}"#),
            ),
            (
                "unmapped_tail".to_string(),
                json!(r#"{"tail_actor":"tail-user-42"}"#),
            ),
            ("unmapped.req.principal_subject".to_string(), json!("")),
        ]);
        assert_eq!(
            lookup_row_field(&json_row, "unmapped.req.principal_subject").as_deref(),
            Some(&json!("svc-deploy@proj.iam.gserviceaccount.com")),
            "empty direct cell must fall back to JSON-encoded parent `unmapped.req`"
        );
        assert_eq!(
            infer_row_entity_key(&json_row, Some("req.principal_subject"), Some(6003)),
            "req.principal_subject=svc-deploy@proj.iam.gserviceaccount.com"
        );
        assert_eq!(
            infer_row_entity_key(&json_row, Some("unmapped.tail_actor"), Some(6003)),
            "unmapped.tail_actor=tail-user-42"
        );
        assert_eq!(
            infer_row_entity_key(&json_row, Some("tail_actor"), Some(6003)),
            "tail_actor=tail-user-42"
        );

        // 2. Shared stripe scan with `risk_entity_field` pointing into a JSON-encoded parent column!
        use nano_spool::storage::SegmentWriter;
        let tmp_dir = std::env::temp_dir().join(format!(
            "nano_det_p1_7_risk_entity_{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let coord = ManifestCoordinator::open(&tmp_dir).unwrap();
        let now_ms = 1_767_500_000_000i64;
        let mk_rec = |rand: u64, principal: &str| OcsfRecord {
            id: mint_uuidv8(now_ms - 5_000 + rand as i64 * 100, 6003, 1, rand),
            event_time_ms: now_ms - 5_000 + rand as i64 * 100,
            ingest_time_ms: now_ms - 4_995 + rand as i64 * 100,
            class_uid: 6003,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "gcp_audit".to_string(),
            wire_bytes: 256,
            payload: json!({
                "class_uid": 6003,
                "api": { "operation": "SetIamPolicy" },
                "unmapped": {
                    "_nano_replay": false,
                    "req": format!(r#"{{"principal_subject":"{principal}"}}"#)
                }
            }),
            matched_rule_ids: Vec::new(),
        };
        let seg_path = tmp_dir.join("seg_p1_7.seg");
        let meta = SegmentWriter::write_to_file(
            &seg_path,
            vec![mk_rec(1, "alice@corp.io"), mk_rec(2, "bob@corp.io")],
            WriterConfig {
                segment_id: "seg_p1_7".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_p1_7.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&tmp_dir).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        runner.seed_seen_segments().unwrap();

        let rules = vec![NanoOcsfRuleSpec {
            id: "r-p1-7-risk-entity".to_string(),
            name: "IAM Policy Change By JSON Principal".to_string(),
            tenant_id: None,
            npl_query: r#"class_uid=6003 api.operation="SetIamPolicy""#.to_string(),
            class_uid_hint: Some(6003),
            lookback_secs: 300,
            threshold: 1,
            severity: "high".to_string(),
            risk_entity_field: Some("req.principal_subject".to_string()),
            enabled: true,
            ..Default::default()
        }];

        let rep = runner.tick(&rules, now_ms).unwrap();
        assert!(rep.errors.is_empty(), "errors: {:?}", rep.errors);
        let keys: BTreeSet<String> = rep.alerts.iter().map(|a| a.entity_key.clone()).collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "req.principal_subject=alice@corp.io".to_string(),
                "req.principal_subject=bob@corp.io".to_string(),
            ]),
            "P1-7 shared stripe scan must separate distinct JSON-string risk_entity_field principals instead of collapsing: {:?}",
            rep.alerts
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn nan_6223_fable_r1_stats_table_top_bucket_anchor_zero_ts_and_2099_dataset_isolation() {
        use nano_spool::storage::SegmentWriter;
        // P1-1: json_to_ts_ms rejects <= 0 and accepts positive finite floats.
        assert_eq!(json_to_ts_ms(&json!(0)), None);
        assert_eq!(json_to_ts_ms(&json!(-500)), None);
        assert_eq!(json_to_ts_ms(&json!(1_767_000_000_000.0)), Some(1_767_000_000_000));

        // P2-2: infer_class_uid_hint_from_npl NEVER escalates logs queries into 2099.
        assert_eq!(infer_class_uid_hint_from_npl("class_uid=2099 severity_id>=4"), None);
        assert_eq!(infer_class_uid_hint_from_npl("class_uid=3002 status_id=2"), Some(3002));

        let tmp_dir = std::env::temp_dir().join(format!(
            "nan6223_fable_r1_det_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let coord = ManifestCoordinator::open(&tmp_dir).unwrap();

        // Pin exact minute boundary T; place event at T - 12s (bucket B0 = [T - 60s .. T)).
        let t_ms: i64 = 1_767_500_000_000 - (1_767_500_000_000 % 60_000);
        let ev_ms = t_ms - 12_000;
        let b0 = bucket_floor_ms(ev_ms, 60_000);

        let seg_auth = tmp_dir.join("seg_auth.seg");
        let meta_auth = SegmentWriter::write_to_file(
            &seg_auth,
            vec![OcsfRecord {
                id: mint_uuidv8(ev_ms, 3002, 1, 1),
                event_time_ms: ev_ms,
                ingest_time_ms: ev_ms + 50,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "okta".to_string(),
                wire_bytes: 128,
                payload: json!({
                    "class_uid": 3002,
                    "status_id": 2,
                    "user": { "name": "alice_stats_table" }
                }),
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "seg_auth".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_auth, "seg_auth.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let seg_dev = tmp_dir.join("seg_dev_2099.seg");
        let meta_dev = SegmentWriter::write_to_file(
            &seg_dev,
            vec![OcsfRecord {
                id: mint_uuidv8(ev_ms, 2099, 2, 2),
                event_time_ms: ev_ms,
                ingest_time_ms: ev_ms + 50,
                class_uid: 2099,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 2,
                source_type: "nano_behavior".to_string(),
                wire_bytes: 128,
                payload: json!({
                    "class_uid": 2099,
                    "severity_id": 4,
                    "actor": { "user": { "name": "carol_dev" } }
                }),
                matched_rule_ids: Vec::new(),
            }],
            WriterConfig {
                segment_id: "seg_dev_2099".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_dev, "seg_dev_2099.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&tmp_dir).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));

        // 1. `| stats count by user.name | table user.name, count` on an overlapping window
        //    [T - 30s .. T + 60s] MUST anchor to bucket B0 (NOT T + 60s!) and strip internal col.
        let stats_table_rule = NanoOcsfRuleSpec {
            id: "r-stats-table".to_string(),
            name: "Stats Table Anchor".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: "class_uid=3002 status_id=2 | stats count as hits by user.name | table user.name, hits".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            ..Default::default()
        };
        let st_alerts = runner
            .evaluate_single_rule_range(
                &stats_table_rule,
                t_ms - 30_000,
                t_ms + 60_000,
                &ScopeSet::unrestricted(),
            )
            .unwrap();
        assert_eq!(st_alerts.len(), 1);
        assert_eq!(
            st_alerts[0].window_bucket_start_ms, b0,
            "`| stats ... | table ...` must anchor dedup bucket to event_time_ms bucket B0"
        );
        assert!(
            st_alerts[0].matched_rows[0].get(INTERNAL_MAX_TS_COL).is_none(),
            "internal __nano_max_event_time_ms must be stripped from matched_rows"
        );

        // 2. `| top 5 user.name` on overlapping window MUST anchor to B0 AND keep `percent`!
        let top_rule = NanoOcsfRuleSpec {
            id: "r-top-anchor".to_string(),
            name: "Top Anchor".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: "class_uid=3002 status_id=2 | top 5 user.name".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            ..Default::default()
        };
        let top_alerts = runner
            .evaluate_single_rule_range(
                &top_rule,
                t_ms - 30_000,
                t_ms + 60_000,
                &ScopeSet::unrestricted(),
            )
            .unwrap();
        assert_eq!(top_alerts.len(), 1);
        assert_eq!(
            top_alerts[0].window_bucket_start_ms, b0,
            "`| top` must anchor dedup bucket to event_time_ms bucket B0"
        );
        assert!(
            top_alerts[0].matched_rows[0].get("percent").is_some(),
            "`| top` default showperc=true must preserve `percent` column"
        );
        assert!(top_alerts[0].matched_rows[0].get(INTERNAL_MAX_TS_COL).is_none());

        // 3. P2-2: `dataset="logs"` rule explicitly querying `class_uid=2099` MUST NOT match!
        let logs_2099_rule = NanoOcsfRuleSpec {
            id: "r-logs-2099-blocked".to_string(),
            name: "Logs 2099 Blocked".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: "class_uid=2099 severity_id>=4".to_string(),
            class_uid_hint: None,
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            ..Default::default()
        };
        let blocked_alerts = runner
            .evaluate_single_rule_range(
                &logs_2099_rule,
                t_ms - 60_000,
                t_ms,
                &ScopeSet::unrestricted(),
            )
            .unwrap();
        assert!(
            blocked_alerts.is_empty(),
            "dataset='logs' rule with explicit class_uid=2099 must NOT match 2099 deviation segments"
        );

        // 4. P2-2: `dataset="deviations"` rule (`class_uid_hint: Some(2099)`) explicitly mentioning
        //    `class_uid=2099` MUST compile cleanly and fire!
        let dev_2099_rule = NanoOcsfRuleSpec {
            id: "r-dev-2099-ok".to_string(),
            name: "Deviations 2099 Explicit".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: "class_uid=2099 severity_id>=4".to_string(),
            class_uid_hint: Some(OCSF_CLASS_DEVIATION),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            ..Default::default()
        };
        let dev_alerts = runner
            .evaluate_single_rule_range(
                &dev_2099_rule,
                t_ms - 60_000,
                t_ms,
                &ScopeSet::unrestricted(),
            )
            .unwrap();
        assert_eq!(
            dev_alerts.len(),
            1,
            "dataset='deviations' rule explicitly querying class_uid=2099 must compile & match"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn nan_6223_fable_r2_p1_2_duckdb_and_post_stages_inject_max_ts_across_overlap() {
        use nano_spool::storage::SegmentWriter;
        let tmp_dir = std::env::temp_dir().join(format!(
            "nan6223_fable_r2_p1_2_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let coord = ManifestCoordinator::open(&tmp_dir).unwrap();

        // Pin exact minute boundary T; place event at T - 12s (bucket B0 = [T - 60s .. T)).
        let t_ms: i64 = 1_767_600_000_000 - (1_767_600_000_000 % 60_000);
        let ev_ms = t_ms - 12_000;
        let b0 = bucket_floor_ms(ev_ms, 60_000);

        let seg_path = tmp_dir.join("seg_auth.seg");
        let meta = SegmentWriter::write_to_file(
            &seg_path,
            vec![
                OcsfRecord {
                    id: mint_uuidv8(ev_ms, 3002, 1, 10),
                    event_time_ms: ev_ms,
                    ingest_time_ms: ev_ms + 40,
                    class_uid: 3002,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "okta".to_string(),
                    wire_bytes: 160,
                    payload: json!({
                        "class_uid": 3002,
                        "status_id": 2,
                        "src_endpoint": { "ip": "203.0.113.10" },
                        "user": { "name": "alice_duck_post" },
                        "message": "auth_fail tag=alpha_tag"
                    }),
                    matched_rule_ids: Vec::new(),
                },
                OcsfRecord {
                    id: mint_uuidv8(ev_ms + 500, 3002, 1, 11),
                    event_time_ms: ev_ms + 500,
                    ingest_time_ms: ev_ms + 540,
                    class_uid: 3002,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "okta".to_string(),
                    wire_bytes: 160,
                    payload: json!({
                        "class_uid": 3002,
                        "status_id": 2,
                        "src_endpoint": { "ip": "203.0.113.10" },
                        "user": { "name": "alice_duck_post" },
                        "message": "auth_fail tag=alpha_tag"
                    }),
                    matched_rule_ids: Vec::new(),
                },
            ],
            WriterConfig {
                segment_id: "seg_auth".into(),
                tenant_id: "default".into(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_auth.seg".into(), "l0"),
                None,
            )
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&tmp_dir).unwrap());
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));

        // 1. DuckDB-promoted aggregation (`| stats mode(...)` -> `compiled.duckdb_stages` non-empty).
        let duck_query = "class_uid=3002 status_id=2 | stats mode(user.name) as top_user, count as hits by src_endpoint.ip";
        let duck_compiled = compile_core_query(duck_query, None, t_ms).unwrap();
        assert!(
            !duck_compiled.duckdb_stages.is_empty(),
            "stats mode(...) must promote into duckdb_stages so this test exercises the DuckDB path"
        );
        let duck_rule = NanoOcsfRuleSpec {
            id: "r-duck-mode".to_string(),
            name: "DuckDB Stats Mode".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: duck_query.to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            ..Default::default()
        };
        let d_run1 = runner
            .evaluate_single_rule_range(&duck_rule, t_ms - 60_000, t_ms, &ScopeSet::unrestricted())
            .unwrap();
        let d_run2 = runner
            .evaluate_single_rule_range(
                &duck_rule,
                t_ms - 30_000,
                t_ms + 60_000,
                &ScopeSet::unrestricted(),
            )
            .unwrap();
        assert_eq!(d_run1.len(), 1);
        assert_eq!(d_run2.len(), 1);
        assert_eq!(
            d_run2[0].window_bucket_start_ms, b0,
            "DuckDB-promoted stats must anchor onto event bucket B0, NOT window_end_ms (T+60s)"
        );
        assert_eq!(
            d_run1[0].dedup_hash, d_run2[0].dedup_hash,
            "DuckDB-promoted stats must emit identical dedup_hash across 30s overlap"
        );
        assert!(
            d_run2[0].matched_rows[0].get(INTERNAL_MAX_TS_COL).is_none(),
            "INTERNAL_MAX_TS_COL must be stripped from DuckDB-promoted matched_rows"
        );

        // 2. Post-stages projection (`| stats ... | fields user*, hits` -> `compiled.post_stages` non-empty).
        let post_fields_query = "class_uid=3002 status_id=2 | stats count as hits by user.name | fields user*, hits";
        let post_compiled = compile_core_query(post_fields_query, None, t_ms).unwrap();
        assert!(
            !post_compiled.post_stages.is_empty(),
            "wildcard `| fields user*, hits` must route through post_stages"
        );
        let post_rule = NanoOcsfRuleSpec {
            id: "r-post-fields".to_string(),
            name: "Post Stages Wildcard Fields".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: post_fields_query.to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            ..Default::default()
        };
        let p_run1 = runner
            .evaluate_single_rule_range(&post_rule, t_ms - 60_000, t_ms, &ScopeSet::unrestricted())
            .unwrap();
        let p_run2 = runner
            .evaluate_single_rule_range(
                &post_rule,
                t_ms - 30_000,
                t_ms + 60_000,
                &ScopeSet::unrestricted(),
            )
            .unwrap();
        assert_eq!(p_run1.len(), 1);
        assert_eq!(p_run2.len(), 1);
        assert_eq!(
            p_run2[0].window_bucket_start_ms, b0,
            "stats | fields user*, hits must anchor onto B0 across 30s overlap"
        );
        assert_eq!(
            p_run1[0].dedup_hash, p_run2[0].dedup_hash,
            "stats | fields user*, hits must emit identical dedup_hash across 30s overlap"
        );
        assert!(
            p_run2[0].matched_rows[0].get(INTERNAL_MAX_TS_COL).is_none(),
            "INTERNAL_MAX_TS_COL must be stripped from post_stages matched_rows"
        );

        // 3. DuckDB-promoted `| top` + `| where` AND post-stage aggregation (`| rex ... | stats ...`).
        let top_where_query = "class_uid=3002 status_id=2 | top 5 user.name | where count >= 1";
        let top_where_rule = NanoOcsfRuleSpec {
            id: "r-duck-top-where".to_string(),
            name: "DuckDB Top Where".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: top_where_query.to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            ..Default::default()
        };
        let tw_run2 = runner
            .evaluate_single_rule_range(
                &top_where_rule,
                t_ms - 30_000,
                t_ms + 60_000,
                &ScopeSet::unrestricted(),
            )
            .unwrap();
        assert_eq!(tw_run2.len(), 1);
        assert_eq!(tw_run2[0].window_bucket_start_ms, b0);
        assert!(tw_run2[0].matched_rows[0].get(INTERNAL_MAX_TS_COL).is_none());

        let rex_stats_query =
            r#"class_uid=3002 status_id=2 | rex field=message "tag=(?<tag_name>\w+)" | stats count as hits by tag_name"#;
        let rex_stats_rule = NanoOcsfRuleSpec {
            id: "r-post-rex-stats".to_string(),
            name: "Post Rex Stats".to_string(),
            tenant_id: Some("default".to_string()),
            npl_query: rex_stats_query.to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 60,
            threshold: 1,
            severity: "high".to_string(),
            enabled: true,
            ..Default::default()
        };
        let rs_run2 = runner
            .evaluate_single_rule_range(
                &rex_stats_rule,
                t_ms - 30_000,
                t_ms + 60_000,
                &ScopeSet::unrestricted(),
            )
            .unwrap();
        assert_eq!(rs_run2.len(), 1);
        assert_eq!(rs_run2[0].window_bucket_start_ms, b0);
        assert!(rs_run2[0].matched_rows[0].get(INTERNAL_MAX_TS_COL).is_none());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
