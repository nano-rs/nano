// SPDX-License-Identifier: AGPL-3.0-or-later

//! Proactive 85% capacity headroom evaluator, Prometheus telemetry exporter,
//! and deduplicated cooldown-gated operator alerting loop.
//!
//! Periodically evaluates every capped resource across `nano` and `nano/spool`,
//! emits `nano_headroom_utilization_ratio{resource=...}` Prometheus gauges,
//! logs structured `WARN` (>=85%) / `ERROR` (>=95%, captured by Sentry), and
//! publishes deduplicated operator notifications + `system_health_events` with
//! hysteresis (75% recovery) and per-resource cooldown to prevent alert storms.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::Deserialize;

use nanosiem_core::db::{
    probe_pg_stat_statements_headroom_default, PgSlowQueryProbeStatus,
};
use nanosiem_core::enrichment::nano_feeds::resolve_nano_internal_control_token;
use nanosiem_core::health::disk_monitor::{self, PostgresCapacity};
use nanosiem_core::health::repository::{HealthNotification, HealthRepository};
use nanosiem_core::models::notification::NotificationType;
use nanosiem_core::system_health::headroom::{
    bounded_dir_used_bytes, build_headroom_report, detect_local_process_label,
    is_informational_cache_resource, read_local_process_memory,
    resolve_compaction_backlog_cap_from_env, resolve_duckdb_max_temp_bytes_from_env,
    resolve_max_open_readers_from_env, sanitize_resource_key, DiskHeadroomInput,
    HeadroomCategory, HeadroomInputs, HeadroomItem,
    HeadroomReport, HeadroomStatus, PgPoolHeadroomInput, ProcessMemorySample, QueryLaneSnapshot,
    SpillHeadroomInput, SpoolSegmentsInput, DEFAULT_DUCKDB_MAX_TEMP_BYTES,
};
use nanosiem_core::system_health::{
    FeedSlaConfig, HealthSeverity, PublishHealthEvent, ReliabilityStatusSnapshot,
    SystemHealthEvent, SystemHealthRepository,
};

use super::AppState;

/// Default periodic headroom evaluation cadence (60 seconds; env `NANO_HEADROOM_INTERVAL_SECS`).
pub const DEFAULT_HEADROOM_INTERVAL_SECS: u64 = 60;
/// Minimum allowed headroom evaluation cadence (10 seconds).
const MIN_HEADROOM_INTERVAL_SECS: u64 = 10;
/// Maximum allowed headroom evaluation cadence (1 hour).
const MAX_HEADROOM_INTERVAL_SECS: u64 = 3_600;

/// Default per-resource alert cooldown (30 minutes; env `NANO_HEADROOM_ALERT_COOLDOWN_SECS`).
pub const DEFAULT_HEADROOM_COOLDOWN_SECS: u64 = 1_800;
/// Minimum allowed per-resource alert cooldown (60 seconds).
const MIN_HEADROOM_COOLDOWN_SECS: u64 = 60;

/// Maximum distinct resources retained in [`HeadroomAlertTracker`] (prevents unbounded growth).
const MAX_TRACKED_RESOURCES: usize = 256;

/// Short TTL cache for `GET /api/system/headroom` so rapid admin polling cannot overload probes.
const API_HEADROOM_CACHE_TTL: Duration = Duration::from_secs(5);

/// Bounded recursive walk limits for scratch/spill directory sizing.
const SCRATCH_WALK_MAX_DEPTH: usize = 8;
const SCRATCH_WALK_MAX_ENTRIES: usize = 20_000;

/// Timeout for HTTP probe against `nano/spool`'s `/health` endpoint.
const SPOOL_HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Timeout for PostgreSQL disk-size queries.
const PG_SIZE_QUERY_TIMEOUT: Duration = Duration::from_secs(3);

/// Timeout for periodic PostgreSQL `pg_stat_statements` slow-query headroom probes.
const PG_SLOW_QUERY_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout for Track 4 active reliability summary query (`feed freshness` / `auth circuits` / `credential expiry`).
const RELIABILITY_STATUS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

/// Issue type key stored in `health_issue_tracker` for proactive headroom alerts.
const HEADROOM_ISSUE_TYPE: &str = "headroom";

/// Maximum concurrent `nano/spool` `/health` endpoints probed in a single headroom pass.
const MAX_SPOOL_PROBE_ENDPOINTS: usize = 64;

/// Bounded pagination when seeding active `headroom:%` rows from `system_health_events` on boot/failover.
const HEADROOM_SEED_PAGE_SIZE: i64 = 200;
const HEADROOM_SEED_MAX_PAGES: usize = 5;

/// Returns `true` when `item` represents a disk volume whose alerting lifecycle
/// (`NotificationType::DiskPressureWarning` + `system_health_events` `storage:disk:*`)
/// is already owned by `disk_monitor` (`start_nano_health_scheduler` / `HealthScheduler`).
///
/// Those volumes remain visible in `GET /api/system/headroom` and Prometheus gauges,
/// while `headroom_monitor` skips duplicate `system_health_events` / admin notifications
/// to avoid double-paging PagerDuty/Slack. Volumes NOT covered by `disk_monitor`
/// (`disk_spool_nvme_data`, `disk_scratch_cache`, `disk_cache`, etc.) continue alerting normally.
pub(crate) fn is_disk_monitor_owned(item: &HeadroomItem) -> bool {
    if item.category != HeadroomCategory::Disk {
        return false;
    }
    matches!(item.resource.as_str(), "disk_nvme_data" | "disk_postgres")
        || item.resource.starts_with("disk_clickhouse")
        || item.resource.starts_with("disk_nanostore")
        || item.resource.starts_with("disk_vector_buffer")
        || item.resource.starts_with("disk_postgres_")
}

/// Returns `true` when `resource` depends on `nano/spool` `/health` probes and therefore
/// must NOT emit `Resolved` while one or more configured `nano/spool` endpoints are unreachable
/// (preventing a silent/timed-out worst node from falsely clearing its active Critical alert).
pub(crate) fn is_spool_probe_resource(resource: &str, has_local_nano: bool) -> bool {
    resource.starts_with("spool_")
        || resource == "disk_spool_nvme_data"
        || (!has_local_nano && resource == "duckdb_spill_bytes")
}

/// Best-effort `QueryLane::Background` queue and permit-age telemetry sampled alongside
/// `LaneHeadroomSnapshot` so `headroom_monitor` distinguishes healthy bounded throughput
/// (`2/2` slots busy, `waiting == 0`, zero new rejections, jobs turning over cleanly) from
/// genuine queue starvation, admission rejections, or stuck/leaked slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackgroundLanePressure {
    /// Queries currently queued waiting for a `QueryLane::Background` permit.
    pub waiting: usize,
    /// Cumulative admission rejections/timeouts recorded on `QueryLane::Background`.
    pub rejected_total: u64,
    /// Age (seconds) of the oldest currently in-flight `QueryLane::Background` permit (`0` if idle).
    pub oldest_inflight_secs: u64,
    /// Effective stuck-slot ceiling (seconds) derived from `max(300, configured_background_search_timeout)`.
    /// Defaults to `BACKGROUND_STUCK_SLOT_SECS` (`300s`) when zero/unset.
    pub stuck_slot_threshold_secs: u64,
}

/// Default minimum age threshold (seconds) above which a continuously held
/// `QueryLane::Background` permit counts as stuck/wedged even when `waiting == 0` and
/// `rejected_total` has not increased. Matches `DEFAULT_BACKGROUND_SEARCH_TIMEOUT_SECS` (300s).
pub(crate) const BACKGROUND_STUCK_SLOT_SECS: u64 = 300;

/// Resolve the effective stuck-slot ceiling (seconds) for `query_lane_background`:
/// `max(BACKGROUND_STUCK_SLOT_SECS, configured_bg_timeout_secs)` so operators raising
/// `NANO_SEARCH_BACKGROUND_TIMEOUT_SECS` (e.g. to 600s) do not receive false stuck-slot alerts
/// at 300s (`NAN-6196` Fable P2).
pub(crate) fn resolve_background_stuck_slot_secs(configured_bg_timeout_secs: u64) -> u64 {
    configured_bg_timeout_secs.max(BACKGROUND_STUCK_SLOT_SECS)
}

fn effective_background_stuck_slot_secs() -> u64 {
    resolve_background_stuck_slot_secs(
        nanosiem_search::nano_ocsf::backend::configured_background_search_timeout().as_secs(),
    )
}

/// Live queue and permit-age telemetry for a DuckDB execution concurrency gate
/// (`query_lane_duckdb_priority0`, `query_lane_duckdb_interactive`, `query_lane_duckdb_heavy`)
/// sampled alongside [`nanosiem_search::LaneHeadroomSnapshot`].
///
/// On small 2–4 GiB containers where whole-process auto-sizing legitimately sizes
/// `max_concurrent_duckdb = 1` or `2` (`limit <= 2.0`), utilization jumps straight to `100%`
/// whenever slots are occupied. This telemetry lets `headroom_monitor`:
/// - Filter healthy `1/1` single-query execution (`waiting == 0`, `NAN-6203`) and transient
///   sub-5s bounded overlaps (`oldest_inflight_secs < 5s`, `waiting <= limit`, `NAN-6276`).
/// - Cap polite queueing on small (`limit <= 2.0`) gates (`waiting < SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH`,
///   `oldest_inflight_secs < stuck_slot_threshold_secs`) at `Alert` (`WARN`, no Sentry `CRITICAL`
///   page) (`NAN-6468`).
/// - Escalate to `Critical` (`ERROR` -> Sentry page) immediately when a slot wedges
///   (`oldest_inflight_secs >= stuck_slot_threshold_secs`) or when callers sustain an extreme
///   queue pileup (`waiting >= SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DuckDbGatePressure {
    /// Callers currently waiting for a slot on this DuckDB concurrency gate.
    pub waiting: usize,
    /// Age (seconds) of the oldest currently active execution slot (`0` if idle).
    pub oldest_inflight_secs: u64,
    /// Effective stuck-slot ceiling (seconds) above which an active slot counts as wedged
    /// even when `waiting == 0`.
    pub stuck_slot_threshold_secs: u64,
}

/// Default minimum age threshold (seconds) above which an active slot on the interactive or
/// Priority 0 DuckDB concurrency gate counts as stuck/wedged even when `waiting == 0`.
pub(crate) const DUCKDB_INTERACTIVE_STUCK_SLOT_SECS: u64 = 180;

/// Minimum active-slot age (seconds) before a small (`limit <= 2.0`) DuckDB concurrency gate
/// or small (`limit <= 2.0`) `query_lane_priority0` overlap counts toward sustained saturation.
///
/// On small 2–4 GiB VMs (`duckdb_priority0` 1/1, `query_lane_priority0` 2/2), minute-aligned
/// scheduled detection rules complete in ~50–200ms and can briefly overlap across consecutive
/// 60s monitor ticks with `waiting >= 1` and `oldest_inflight_secs == 0`. Requiring
/// `oldest_inflight_secs >= 5s` filters sub-5s burst overlaps while preserving alerts for
/// genuine queueing contention (`>= 5s`), admission rejections, and wedged slots
/// (`>= stuck_slot_threshold_secs`) (`NAN-6276`).
pub(crate) const SMALL_DUCKDB_GATE_MIN_QUEUE_WAIT_SECS: u64 = 5;

/// Sustained queue depth (`waiting >= 8`) on a small (`limit <= 2.0`) DuckDB execution gate
/// that escalates from `Alert` (`WARN`) to `Critical` (`ERROR` -> Sentry page) even before any
/// single active slot reaches `stuck_slot_threshold_secs`.
///
/// Unlike [`Priority0LanePressure`] (which exposes `rejected_total` from the upstream priority
/// admission lane), [`nano_spool::query::DuckDbConcurrencyGate`] tracks only active slots,
/// waiting callers, and oldest active slot age (no rejection counter). On 2–4 GiB hosted
/// containers (`limit = 1` or `2`), normal interactive Hunts, dashboard panels, or minute-aligned
/// scheduled detections can politely queue `1..=7` callers while slots turn over cleanly in
/// `5..179s`; those stay capped at `Alert` (`WARN`). An extreme sustained pileup (`waiting >= 8`,
/// i.e. 4–8x gate capacity across consecutive ticks) or any wedged slot
/// (`oldest_inflight_secs >= stuck_slot_threshold_secs`) escalates to `Critical` (`NAN-6468`).
pub(crate) const SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH: usize = 8;

/// Live queue, rejection, and permit-age telemetry for `QueryLane::Priority0`
/// (`query_lane_priority0`) sampled alongside [`nanosiem_search::LaneHeadroomSnapshot`].
///
/// On small 2–4 GiB containers where whole-process auto-sizing sets `priority0_max_concurrent = 2`
/// (`limit == 2.0`), two fast scheduled detection rules overlapping at a minute boundary occupy
/// `2/2` (`100%`) with zero rejections and `oldest_inflight_secs == 0`. This telemetry lets
/// `headroom_monitor` filter transient sub-5s overlaps, cap sustained zero-rejection `2/2`
/// occupancy at `Alert` (`WARN`, no Sentry `CRITICAL` noise), and immediately escalate to
/// `Critical` when admission rejections increment or a slot wedges past its timeout (`NAN-6276`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Priority0LanePressure {
    /// Queries currently queued waiting for a `QueryLane::Priority0` permit.
    pub waiting: usize,
    /// Cumulative admission rejections/timeouts recorded on `QueryLane::Priority0`.
    pub rejected_total: u64,
    /// Age (seconds) of the oldest currently in-flight `QueryLane::Priority0` permit (`0` if idle).
    pub oldest_inflight_secs: u64,
    /// Effective stuck-slot ceiling (seconds) derived from `max(180, configured_priority0_search_timeout)`.
    /// Defaults to `DUCKDB_INTERACTIVE_STUCK_SLOT_SECS` (`180s`) when zero/unset.
    pub stuck_slot_threshold_secs: u64,
}

/// Per-item live pressure telemetry passed into [`HeadroomAlertTracker::evaluate_with_lane_pressure`],
/// health event construction, and breach logging.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LanePressureContext {
    pub background: Option<BackgroundLanePressure>,
    pub priority0: Option<Priority0LanePressure>,
    pub duckdb: Option<DuckDbGatePressure>,
}

/// Resolve the effective stuck-slot ceiling (seconds) for interactive / Priority 0 DuckDB gates:
/// `max(DUCKDB_INTERACTIVE_STUCK_SLOT_SECS, configured_timeout_secs)` so operator-raised query
/// timeouts never trigger false stuck-slot alerts.
pub(crate) fn resolve_duckdb_interactive_stuck_slot_secs(configured_timeout_secs: u64) -> u64 {
    configured_timeout_secs.max(DUCKDB_INTERACTIVE_STUCK_SLOT_SECS)
}

fn effective_duckdb_priority0_stuck_slot_secs() -> u64 {
    resolve_duckdb_interactive_stuck_slot_secs(
        nanosiem_search::nano_ocsf::backend::configured_priority0_search_timeout().as_secs(),
    )
}

fn effective_duckdb_interactive_stuck_slot_secs(interactive_handoff_secs: u64) -> u64 {
    let configured = nanosiem_search::nano_ocsf::backend::configured_interactive_search_timeout()
        .as_secs()
        .max(interactive_handoff_secs);
    resolve_duckdb_interactive_stuck_slot_secs(configured)
}

/// Returns `true` iff `resource` is one of the three DuckDB execution concurrency gates.
pub(crate) fn is_duckdb_gate_resource(resource: &str) -> bool {
    matches!(
        resource,
        "query_lane_duckdb_priority0" | "query_lane_duckdb_interactive" | "query_lane_duckdb_heavy"
    )
}

/// Resolve the effective stuck-slot ceiling (seconds) for a DuckDB concurrency gate resource,
/// applying the lane-appropriate minimum floor (`300s` for heavy, `180s` for interactive/priority0).
pub(crate) fn resolve_duckdb_gate_stuck_slot_secs(
    resource: &str,
    configured_threshold_secs: u64,
) -> u64 {
    if resource == "query_lane_duckdb_heavy" {
        resolve_background_stuck_slot_secs(configured_threshold_secs)
    } else {
        resolve_duckdb_interactive_stuck_slot_secs(configured_threshold_secs)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DuckDbGatePressures {
    priority0: Option<DuckDbGatePressure>,
    interactive: Option<DuckDbGatePressure>,
    heavy: Option<DuckDbGatePressure>,
}

impl DuckDbGatePressures {
    fn for_resource(&self, resource: &str) -> Option<DuckDbGatePressure> {
        match resource {
            "query_lane_duckdb_priority0" => self.priority0,
            "query_lane_duckdb_interactive" => self.interactive,
            "query_lane_duckdb_heavy" => self.heavy,
            _ => None,
        }
    }

    fn clear_for_lane_key(&mut self, lane_key: &str) {
        match lane_key {
            "duckdb_priority0" => self.priority0 = None,
            "duckdb_interactive" => self.interactive = None,
            "duckdb_heavy" => self.heavy = None,
            _ => {}
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct LocalLanePressures {
    background: Option<BackgroundLanePressure>,
    priority0: Option<Priority0LanePressure>,
    duckdb: Option<DuckDbGatePressures>,
}

impl LocalLanePressures {
    fn for_resource(&self, resource: &str) -> LanePressureContext {
        LanePressureContext {
            background: (resource == "query_lane_background")
                .then_some(self.background)
                .flatten(),
            priority0: (resource == "query_lane_priority0")
                .then_some(self.priority0)
                .flatten(),
            duckdb: self.duckdb.and_then(|d| d.for_resource(resource)),
        }
    }

    /// Clear any local pressure entry whose sanitized lane key was overwritten by an external
    /// `extra_lanes` snapshot so local telemetry can never mismatch an external lane item.
    fn clear_for_lane_key(&mut self, lane_key: &str) {
        match lane_key {
            "background" => self.background = None,
            "priority0" => self.priority0 = None,
            "duckdb_priority0" | "duckdb_interactive" | "duckdb_heavy" => {
                if let Some(ref mut duckdb) = self.duckdb {
                    duckdb.clear_for_lane_key(lane_key);
                }
            }
            _ => {}
        }
    }
}

/// Returns `true` when a small DuckDB execution gate is in a healthy or transient burst state
/// (caller has already verified `oldest_inflight_secs < stuck_slot_threshold_secs`):
/// - Single-slot gate (`limit <= 1.0`) running 1 healthy query with zero waiters (`NAN-6203`).
/// - Small gate (`limit <= 2.0`) experiencing a fast sub-5s overlap
///   (`oldest_inflight_secs < SMALL_DUCKDB_GATE_MIN_QUEUE_WAIT_SECS`) with bounded small-burst
///   waiters (`waiting <= limit.max(1.0) as usize`), such as two fast minute-aligned Priority-0
///   rules overlapping briefly (`NAN-6276`, `NANO-SERVER-3D`). Deeper queues (`waiting > limit`)
///   are not suppressed: moderate queues (`waiting < SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH`)
///   surface as `Alert` (`WARN`), while extreme pileups (`>= SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH`)
///   escalate to `Critical` (`NAN-6468`).
pub(crate) fn is_small_duckdb_gate_benign_occupancy(
    limit: f64,
    pressure: DuckDbGatePressure,
) -> bool {
    if limit <= 1.0 && pressure.waiting == 0 {
        return true;
    }
    if limit <= 2.0 && pressure.oldest_inflight_secs < SMALL_DUCKDB_GATE_MIN_QUEUE_WAIT_SECS {
        let max_benign_waiters = limit.max(1.0) as usize;
        return pressure.waiting <= max_benign_waiters;
    }
    false
}

/// Returns `true` when best-effort `query_lane_background` exhibits genuine saturation or a
/// stuck/leaked permit rather than healthy bounded throughput:
/// - `waiting > 0` (callers actively queued behind full slots), OR
/// - `rejected_total` increased since the previous evaluation tick, OR
/// - `oldest_inflight_secs >= stuck_threshold_secs` (a slot held past the background ceiling).
pub(crate) fn is_best_effort_background_lane_saturated(
    pressure: BackgroundLanePressure,
    prev_rejected_total: Option<u64>,
) -> bool {
    let stuck_threshold = resolve_background_stuck_slot_secs(pressure.stuck_slot_threshold_secs);
    let new_rejections = pressure.rejected_total > prev_rejected_total.unwrap_or(0);
    pressure.waiting > 0 || new_rejections || pressure.oldest_inflight_secs >= stuck_threshold
}

/// Snapshot of a single resource's state inside [`HeadroomAlertTracker`] so failed PG
/// persistence (`publish` / `remind_if_due` / `resolve_by_dedup_key`) can roll back cleanly
/// and retry on the very next tick instead of suppressing permanently.
#[derive(Debug, Clone, Copy)]
pub struct ResourceTrackerSnapshot {
    prev_active: Option<TrackedAlertState>,
    prev_pending_streak: Option<u32>,
    prev_last_background_rejected_total: Option<u64>,
    prev_last_priority0_rejected_total: Option<u64>,
}

/// Consecutive alerting (`>= 85%`) evaluation ticks required before firing an alert.
///
/// Instantaneous concurrency gauges (`HeadroomCategory::QueryLanes` and `pg_pool_utilization`)
/// and transient compaction waves (`HeadroomCategory::Compaction`) routinely spike for a single
/// evaluation interval before draining, so they require sustained saturation (`>= 2` consecutive
/// ticks) before alerting, while still reporting live utilization in `GET /api/system/headroom`
/// and Prometheus. Small (`limit <= 2`) lanes (`query_lane_background`, `query_lane_duckdb_heavy`,
/// and `query_lane_priority0`) require 3 consecutive ticks so normal 2-slot overlaps on 2–4 GiB
/// VMs do not page (`NAN-6276`).
pub(crate) fn required_consecutive_ticks(item: &HeadroomItem) -> u32 {
    if item.category == HeadroomCategory::QueryLanes
        && item.limit <= 2.0
        && matches!(
            item.resource.as_str(),
            "query_lane_background" | "query_lane_duckdb_heavy" | "query_lane_priority0"
        )
    {
        3
    } else if item.category == HeadroomCategory::QueryLanes
        || item.category == HeadroomCategory::Compaction
        || item.resource == "pg_pool_utilization"
    {
        2
    } else {
        1
    }
}

/// Decision produced by [`HeadroomAlertTracker::evaluate`] for a single [`HeadroomItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadroomAlertAction {
    /// Healthy or within warning band without an active alert lifecycle.
    None,
    /// Resource crossed the proactive alert threshold (`>= 85%`) for the first time.
    Trigger { severity: HeadroomStatus },
    /// Already-alerting resource escalated from `Alert` (`85..95%`) to `Critical` (`>= 95%`).
    /// Always fires immediately even inside the cooldown window.
    Escalate {
        from: HeadroomStatus,
        to: HeadroomStatus,
    },
    /// Resource remained at `>= 85%` past the cooldown window; send a single reminder.
    Remind { severity: HeadroomStatus },
    /// Resource remained at `>= 85%` (or in hysteresis band `75..85%`) within cooldown; suppressed.
    Suppressed,
    /// Previously alerting resource recovered below `75%` (`Ok`); resolve active lifecycle.
    Resolved,
}

#[derive(Debug, Clone, Copy)]
struct TrackedAlertState {
    highest_status: HeadroomStatus,
    last_notified_at: DateTime<Utc>,
}

/// Pure, bounded, cooldown-, hysteresis-, and sustained-tick-aware deduplication state machine
/// for headroom alerts.
///
/// Rules:
/// - Capacity gauges trigger on tick 1 when entering `Alert` (`>= 85%`) or `Critical` (`>= 95%`);
///   instantaneous concurrency gauges (`QueryLanes`, `pg_pool_utilization`) require `>= 2`
///   consecutive alerting ticks to filter out normal sub-second bursts.
/// - Escalate immediately if an active `Alert` crosses into `Critical` (`>= 95%`), bypassing cooldown.
/// - Suppress duplicate alerts at the same or lower alerting tier while within `cooldown`.
/// - Send one reminder when a sustained breach exceeds `cooldown`, then reset the cooldown clock.
/// - Apply hysteresis: once alerting (`>= 85%`), stay armed while in `Warn` (`75..85%`) and
///   only emit [`HeadroomAlertAction::Resolved`] after dropping cleanly below `75%` (`Ok`).
/// - Can be seeded from active `headroom:%` rows in `system_health_events` on boot / leader
///   failover so recovered alerts resolve cleanly and ongoing breaches respect cooldown.
/// - Strictly bounded at [`MAX_TRACKED_RESOURCES`] entries.
#[derive(Debug, Clone)]
pub struct HeadroomAlertTracker {
    cooldown: chrono::Duration,
    active: HashMap<String, TrackedAlertState>,
    pending_streaks: HashMap<String, u32>,
    last_background_rejected_total: Option<u64>,
    last_priority0_rejected_total: Option<u64>,
}

impl HeadroomAlertTracker {
    pub fn new(cooldown: chrono::Duration) -> Self {
        let min_cd = chrono::Duration::seconds(1);
        Self {
            cooldown: if cooldown < min_cd { min_cd } else { cooldown },
            active: HashMap::new(),
            pending_streaks: HashMap::new(),
            last_background_rejected_total: None,
            last_priority0_rejected_total: Some(0),
        }
    }

    #[cfg(test)]
    #[inline]
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// Seed active headroom alerts from persisted `system_health_events` rows (`dedup_key = "headroom:<res>"`).
    ///
    /// Called on initial leader boot and after leader failover so alerts that recovered across a
    /// restart cleanly emit [`HeadroomAlertAction::Resolved`], and alerts that are still active
    /// respect their persisted `last_notified_at` cooldown instead of firing a boot error storm.
    pub fn seed_active_from_events(&mut self, events: &[SystemHealthEvent]) {
        self.active.clear();
        self.pending_streaks.clear();
        self.last_background_rejected_total = None;
        self.last_priority0_rejected_total = None;
        for ev in events {
            if ev.status != "active" {
                continue;
            }
            let Some(resource) = ev.dedup_key.strip_prefix("headroom:") else {
                continue;
            };
            if resource.is_empty() {
                continue;
            }
            let highest_status = if ev.severity.eq_ignore_ascii_case("critical") {
                HeadroomStatus::Critical
            } else {
                HeadroomStatus::Alert
            };
            let last_notified_at = ev.last_notified_at.unwrap_or(ev.last_seen_at);
            self.evict_if_full();
            self.active.insert(
                resource.to_string(),
                TrackedAlertState {
                    highest_status,
                    last_notified_at,
                },
            );
        }
    }

    /// Snapshot a resource's tracker state before evaluating so failed PG persistence
    /// (`publish` / `remind_if_due` / `resolve_by_dedup_key`) can roll back cleanly and retry.
    pub fn snapshot_resource(&self, resource: &str) -> ResourceTrackerSnapshot {
        ResourceTrackerSnapshot {
            prev_active: self.active.get(resource).copied(),
            prev_pending_streak: self.pending_streaks.get(resource).copied(),
            prev_last_background_rejected_total: self.last_background_rejected_total,
            prev_last_priority0_rejected_total: self.last_priority0_rejected_total,
        }
    }

    /// Roll back a resource's tracker state to `snap` when PG persistence fails.
    pub fn rollback_resource(&mut self, resource: &str, snap: ResourceTrackerSnapshot) {
        match snap.prev_active {
            Some(st) => {
                self.active.insert(resource.to_string(), st);
            }
            None => {
                self.active.remove(resource);
            }
        }
        match snap.prev_pending_streak {
            Some(streak) => {
                self.pending_streaks.insert(resource.to_string(), streak);
            }
            None => {
                self.pending_streaks.remove(resource);
            }
        }
        if resource == "query_lane_background" {
            self.last_background_rejected_total = snap.prev_last_background_rejected_total;
        } else if resource == "query_lane_priority0" {
            self.last_priority0_rejected_total = snap.prev_last_priority0_rejected_total;
        }
    }

    /// Evaluate one [`HeadroomItem`] at timestamp `now` and return the deduplicated alert action.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn evaluate(&mut self, item: &HeadroomItem, now: DateTime<Utc>) -> HeadroomAlertAction {
        self.evaluate_with_options(item, now, false)
    }

    /// Evaluate one [`HeadroomItem`] at timestamp `now`.
    ///
    /// - Informational bounded LRU cache gauges (`spool_open_reader_fds`, `spool_active_segments`)
    ///   never alert (always return [`HeadroomAlertAction::None`]).
    /// - When `hold_resolution` is `true` (e.g. one or more `nano/spool` endpoints timed out),
    ///   an already-active alert is held in `Suppressed` state rather than falsely emitting
    ///   [`HeadroomAlertAction::Resolved`].
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn evaluate_with_options(
        &mut self,
        item: &HeadroomItem,
        now: DateTime<Utc>,
        hold_resolution: bool,
    ) -> HeadroomAlertAction {
        self.evaluate_with_background_pressure(item, now, hold_resolution, None)
    }

    /// Evaluate one [`HeadroomItem`] with optional live [`BackgroundLanePressure`] context.
    ///
    /// For the best-effort `query_lane_background` pool, running at full capacity (`2/2`) with
    /// zero waiters, zero new rejections, and healthy slot turnover (`oldest_inflight_secs < 300s`)
    /// is healthy work rather than capacity starvation — live utilization still appears in
    /// `GET /api/system/headroom` and Prometheus, while Sentry/operator alerts fire only on real
    /// queueing, rejections, or wedged slots (`NAN-6196`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn evaluate_with_background_pressure(
        &mut self,
        item: &HeadroomItem,
        now: DateTime<Utc>,
        hold_resolution: bool,
        background_pressure: Option<BackgroundLanePressure>,
    ) -> HeadroomAlertAction {
        self.evaluate_with_pressure(item, now, hold_resolution, background_pressure, None)
    }

    /// Evaluate one [`HeadroomItem`] with optional live [`BackgroundLanePressure`] and
    /// [`DuckDbGatePressure`] context.
    ///
    /// Delegates to [`Self::evaluate_with_lane_pressure`].
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn evaluate_with_pressure(
        &mut self,
        item: &HeadroomItem,
        now: DateTime<Utc>,
        hold_resolution: bool,
        background_pressure: Option<BackgroundLanePressure>,
        duckdb_pressure: Option<DuckDbGatePressure>,
    ) -> HeadroomAlertAction {
        self.evaluate_with_lane_pressure(
            item,
            now,
            hold_resolution,
            LanePressureContext {
                background: background_pressure,
                priority0: None,
                duckdb: duckdb_pressure,
            },
        )
    }

    /// Evaluate one [`HeadroomItem`] with optional live [`LanePressureContext`] covering
    /// `query_lane_background`, `query_lane_priority0`, and the three DuckDB execution gates.
    ///
    /// - Best-effort `query_lane_background`: ignores healthy full utilization with zero waiters,
    ///   zero new rejections, and healthy slot turnover (`NAN-6196`).
    /// - Small (`limit <= 2.0`) `query_lane_priority0`: suppresses transient sub-5s overlaps with
    ///   zero new rejections, caps sustained zero-rejection full occupancy at `Alert` (`WARN`, no
    ///   Sentry `CRITICAL` noise), and immediately escalates to `Critical` on new admission
    ///   rejections or wedged slots (`NAN-6276`).
    /// - Small (`limit <= 2.0`) DuckDB execution gates (`query_lane_duckdb_priority0`,
    ///   `query_lane_duckdb_interactive`, `query_lane_duckdb_heavy`): suppresses healthy `1/1`
    ///   single-query execution (`waiting == 0`, `NAN-6203`) and transient sub-5s bounded overlaps
    ///   (`oldest_inflight_secs < 5s`, `waiting <= limit`, `NAN-6276`), caps polite queueing
    ///   (`waiting < SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH`, `< stuck_slot_threshold_secs`) at
    ///   `Alert` (`WARN`, no Sentry `CRITICAL` page, `NAN-6468`), and escalates to `Critical` on
    ///   extreme sustained queue pileup (`waiting >= SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH`) or
    ///   immediately on tick 1 when a slot wedges (`oldest_inflight_secs >= stuck_slot_threshold_secs`).
    ///   Larger multi-slot gates (`limit > 2.0`) preserve standard 2-tick `Critical` saturation alerting.
    pub fn evaluate_with_lane_pressure(
        &mut self,
        item: &HeadroomItem,
        now: DateTime<Utc>,
        hold_resolution: bool,
        lane_pressure: LanePressureContext,
    ) -> HeadroomAlertAction {
        if is_informational_cache_resource(&item.resource) {
            self.pending_streaks.remove(&item.resource);
            return HeadroomAlertAction::None;
        }
        let mut effective_status = item.status;
        let mut bypass_consecutive_ticks = false;
        if item.resource == "query_lane_background" {
            if let Some(pressure) = lane_pressure.background {
                let prev_rejected = self.last_background_rejected_total;
                self.last_background_rejected_total = Some(pressure.rejected_total);
                let stuck_threshold =
                    resolve_background_stuck_slot_secs(pressure.stuck_slot_threshold_secs);
                if pressure.oldest_inflight_secs >= stuck_threshold {
                    // Partial-slot stuck/leaked permit defense (`NAN-6196` Fable P2):
                    // even at 1/2 (50% Ok) or 3/4 (75% Warn), a permit held past the
                    // background execution deadline indicates a leaked/wedged slot ->
                    // elevate to `Alert` (or preserve `Critical` at >=95%).
                    effective_status = if item.status == HeadroomStatus::Critical {
                        HeadroomStatus::Critical
                    } else {
                        HeadroomStatus::Alert
                    };
                } else if matches!(
                    item.status,
                    HeadroomStatus::Warn | HeadroomStatus::Alert | HeadroomStatus::Critical
                ) && !is_best_effort_background_lane_saturated(pressure, prev_rejected)
                {
                    return self.clear_or_resolve(&item.resource, hold_resolution);
                }
            }
        } else if item.resource == "query_lane_priority0" {
            if let Some(pressure) = lane_pressure.priority0 {
                let prev_rejected = self.last_priority0_rejected_total;
                self.last_priority0_rejected_total = Some(pressure.rejected_total);
                let stuck_threshold =
                    resolve_duckdb_interactive_stuck_slot_secs(pressure.stuck_slot_threshold_secs);
                // After `seed_active_from_events` (boot/failover), `prev_rejected == None` always
                // establishes the cumulative `rejected_total` baseline on tick 1 without falsely
                // triggering or escalating from pre-failover/historical rejections.
                let new_rejections =
                    prev_rejected.is_some_and(|prev| pressure.rejected_total > prev);
                if pressure.oldest_inflight_secs >= stuck_threshold {
                    // Stuck/wedged Priority 0 permit defense: preserve `Critical` at >=95%
                    // or elevate partial occupancy (e.g. 1/2) to `Alert`, and bypass the
                    // multi-tick pending wait because the slot has already exceeded its timeout.
                    effective_status = if item.status == HeadroomStatus::Critical {
                        HeadroomStatus::Critical
                    } else {
                        HeadroomStatus::Alert
                    };
                    bypass_consecutive_ticks = true;
                } else if new_rejections {
                    // Active admission rejections on Priority 0 mean detections are being dropped
                    // after waiting the full admission timeout; alert immediately on tick 1.
                    bypass_consecutive_ticks = true;
                } else if item.limit <= 2.0
                    && matches!(
                        item.status,
                        HeadroomStatus::Warn | HeadroomStatus::Alert | HeadroomStatus::Critical
                    )
                {
                    let max_benign_waiters = item.limit.max(1.0) as usize;
                    if pressure.oldest_inflight_secs < SMALL_DUCKDB_GATE_MIN_QUEUE_WAIT_SECS
                        && pressure.waiting <= max_benign_waiters
                    {
                        // Small (<=2 slot) Priority 0 lane with a fast sub-5s bounded overlap and
                        // zero new rejections (`NAN-6276`): clear pending streak and resolve.
                        return self.clear_or_resolve(&item.resource, hold_resolution);
                    }
                    // Sustained full occupancy (or deep sub-5s queue) on a small (<=2 slot)
                    // Priority 0 lane with zero new rejections: cap at `Alert` (WARN, no Sentry
                    // CRITICAL) so operators see headroom warnings without error noise; escalates
                    // immediately to `Critical` if rejections increment or a slot wedges.
                    if effective_status == HeadroomStatus::Critical {
                        effective_status = HeadroomStatus::Alert;
                    }
                }
            }
        } else if is_duckdb_gate_resource(&item.resource) {
            if let Some(pressure) = lane_pressure.duckdb {
                let stuck_threshold = resolve_duckdb_gate_stuck_slot_secs(
                    &item.resource,
                    pressure.stuck_slot_threshold_secs,
                );
                if pressure.oldest_inflight_secs >= stuck_threshold {
                    // Stuck/wedged DuckDB slot defense (`NAN-6203`, `NAN-6468`): preserve
                    // `Critical` at >=95% (e.g. 1/1 or 2/2) or elevate partial occupancy
                    // (e.g. 1/2) to `Alert`, and bypass the multi-tick pending wait because
                    // the slot has already exceeded its timeout.
                    effective_status = if item.status == HeadroomStatus::Critical {
                        HeadroomStatus::Critical
                    } else {
                        HeadroomStatus::Alert
                    };
                    bypass_consecutive_ticks = true;
                } else if item.limit <= 2.0
                    && matches!(
                        item.status,
                        HeadroomStatus::Warn | HeadroomStatus::Alert | HeadroomStatus::Critical
                    )
                {
                    if is_small_duckdb_gate_benign_occupancy(item.limit, pressure) {
                        // Single-slot (`limit <= 1`) gate running 1 healthy query with zero
                        // waiters (`NAN-6203`), or small (`limit <= 2`) gate experiencing a
                        // fast sub-5s bounded overlap (`oldest_inflight_secs < 5s`,
                        // `waiting <= limit`, `NAN-6276`): clear any pending streak and
                        // resolve cleanly if previously active.
                        return self.clear_or_resolve(&item.resource, hold_resolution);
                    }
                    // Polite queueing on a small (`limit <= 2`) DuckDB gate with healthy slot
                    // progress (`oldest_inflight_secs < stuck_threshold`): cap at `Alert`
                    // (`WARN`, no Sentry `CRITICAL` page) unless callers pile up past
                    // `SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH` (`NAN-6468`).
                    if effective_status == HeadroomStatus::Critical
                        && pressure.waiting < SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH
                    {
                        effective_status = HeadroomStatus::Alert;
                    }
                }
            }
        }
        match effective_status {
            HeadroomStatus::Ok => self.clear_or_resolve(&item.resource, hold_resolution),
            HeadroomStatus::Warn => {
                // Dropping below 85% breaks any un-triggered sustained-saturation streak.
                self.pending_streaks.remove(&item.resource);
                // Hysteresis: if already alerting, stay armed in the 75..85% band without
                // flapping Resolved/Trigger on small oscillations around 85%.
                if self.active.contains_key(&item.resource) {
                    HeadroomAlertAction::Suppressed
                } else {
                    HeadroomAlertAction::None
                }
            }
            HeadroomStatus::Alert | HeadroomStatus::Critical => {
                if let Some(existing) = self.active.get_mut(&item.resource) {
                    self.pending_streaks.remove(&item.resource);
                    if effective_status > existing.highest_status {
                        let prev = existing.highest_status;
                        existing.highest_status = effective_status;
                        existing.last_notified_at = now;
                        return HeadroomAlertAction::Escalate {
                            from: prev,
                            to: effective_status,
                        };
                    }
                    let elapsed = now.signed_duration_since(existing.last_notified_at);
                    if elapsed >= self.cooldown {
                        existing.last_notified_at = now;
                        existing.highest_status = effective_status;
                        HeadroomAlertAction::Remind {
                            severity: effective_status,
                        }
                    } else {
                        HeadroomAlertAction::Suppressed
                    }
                } else {
                    let required = if bypass_consecutive_ticks {
                        1
                    } else {
                        required_consecutive_ticks(item)
                    };
                    if required > 1 {
                        let streak = self
                            .pending_streaks
                            .get(&item.resource)
                            .copied()
                            .unwrap_or(0)
                            .saturating_add(1);
                        if streak < required {
                            if self.pending_streaks.len() < MAX_TRACKED_RESOURCES
                                || self.pending_streaks.contains_key(&item.resource)
                            {
                                self.pending_streaks.insert(item.resource.clone(), streak);
                            }
                            return HeadroomAlertAction::None;
                        }
                    }
                    self.pending_streaks.remove(&item.resource);
                    self.evict_if_full();
                    self.active.insert(
                        item.resource.clone(),
                        TrackedAlertState {
                            highest_status: effective_status,
                            last_notified_at: now,
                        },
                    );
                    HeadroomAlertAction::Trigger {
                        severity: effective_status,
                    }
                }
            }
        }
    }

    /// Clear any pending streak and resolve an active alert unless `hold_resolution` is armed.
    fn clear_or_resolve(&mut self, resource: &str, hold_resolution: bool) -> HeadroomAlertAction {
        self.pending_streaks.remove(resource);
        if hold_resolution && self.active.contains_key(resource) {
            HeadroomAlertAction::Suppressed
        } else if self.active.remove(resource).is_some() {
            HeadroomAlertAction::Resolved
        } else {
            HeadroomAlertAction::None
        }
    }

    /// Evict the oldest tracked entry if the bounded cap is reached (defense against dynamic keys).
    fn evict_if_full(&mut self) {
        if self.active.len() < MAX_TRACKED_RESOURCES {
            return;
        }
        if let Some(oldest_key) = self
            .active
            .iter()
            .min_by_key(|(_, st)| st.last_notified_at)
            .map(|(k, _)| k.clone())
        {
            self.active.remove(&oldest_key);
        }
    }
}

/// Resolve periodic headroom evaluation interval (seconds), clamped to `10..=3600s` (default `60s`).
pub(crate) fn resolve_headroom_interval_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.clamp(MIN_HEADROOM_INTERVAL_SECS, MAX_HEADROOM_INTERVAL_SECS))
        .unwrap_or(DEFAULT_HEADROOM_INTERVAL_SECS)
}

/// Resolve per-resource alert cooldown (seconds), clamped to `>= 60s` (default `1800s` / 30m).
pub(crate) fn resolve_headroom_cooldown_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .map(|v| v.max(MIN_HEADROOM_COOLDOWN_SECS))
        .unwrap_or(DEFAULT_HEADROOM_COOLDOWN_SECS)
}

/// Subset of `nano/spool`'s `GET /health` JSON consumed for proactive headroom reporting.
/// All fields are optional with `#[serde(default)]` so we accurately distinguish an authorized
/// empty node (`active_segments_total: Some(0)`) from an unauthenticated / token-mismatch / N-1
/// `/health` response that omits headroom telemetry (`None`).
#[derive(Debug, Clone, Default, Deserialize)]
struct SpoolHealthHeadroomPayload {
    #[serde(default)]
    active_segments_total: Option<u64>,
    #[serde(default)]
    l0_segments: Option<u64>,
    #[serde(default)]
    l1_segments: Option<u64>,
    #[serde(default)]
    l2_segments: Option<u64>,
    #[serde(default)]
    tombstoned_segments: Option<u64>,
    #[serde(default)]
    compaction_pending_segments: Option<u64>,
    #[serde(default)]
    process_rss_bytes: Option<u64>,
    #[serde(default)]
    cgroup_memory_limit_bytes: Option<u64>,
    #[serde(default)]
    cgroup_memory_current_bytes: Option<u64>,
    #[serde(default)]
    cgroup_memory_working_set_bytes: Option<u64>,
    #[serde(default)]
    scratch_used_bytes: Option<u64>,
    #[serde(default)]
    scratch_cap_bytes: Option<u64>,
    #[serde(default)]
    data_dir_disk_usage_fraction: Option<f64>,
    #[serde(default)]
    data_dir_total_bytes: Option<u64>,
    #[serde(default)]
    data_dir_used_bytes: Option<u64>,
}

impl SpoolHealthHeadroomPayload {
    /// Returns `true` when the `/health` response actually included headroom telemetry
    /// (authorized rc.8+ node, even with `active_segments_total == Some(0)`).
    /// Returns `false` when headroom fields were omitted (unauthenticated / token rotation
    /// mismatch, or N-1 binary).
    fn has_headroom_telemetry(&self) -> bool {
        self.active_segments_total.is_some()
            || self.l0_segments.is_some()
            || self.l1_segments.is_some()
            || self.l2_segments.is_some()
            || self.tombstoned_segments.is_some()
            || self.compaction_pending_segments.is_some()
            || self.process_rss_bytes.is_some()
            || self.cgroup_memory_limit_bytes.is_some()
            || self.cgroup_memory_working_set_bytes.is_some()
            || self.scratch_used_bytes.is_some()
            || self.data_dir_disk_usage_fraction.is_some()
            || self.data_dir_total_bytes.is_some()
    }
}

/// Aggregated multi-node `nano/spool` headroom view:
/// - Worst-node effective memory utilization (`working_set.max(rss) / cgroup_limit`)
/// - Worst-node NVMe data disk utilization
/// - Worst-node scratch spill utilization
/// - Worst-node active / tier / tombstoned segments (evaluated against per-node
///   `max_cached_segment_readers` so healthy multi-node clusters never false-alert),
///   alongside cluster-wide totals for operator diagnostics
/// - Max-node pending compaction backlog (detects any stalled compactor node without dilution,
///   alongside total cluster pending count for diagnostics)
/// - Count of unreachable/timed-out endpoints so partial failures hold active alert state
///   rather than falsely resolving alerts from a silent worst node
#[derive(Debug, Clone)]
struct AggregatedSpoolHeadroom {
    payload: SpoolHealthHeadroomPayload,
    node_count: usize,
    unreachable_nodes: usize,
    cluster_active_segments_total: u64,
    cluster_l0_segments: u64,
    cluster_l1_segments: u64,
    cluster_l2_segments: u64,
    cluster_tombstoned_segments: u64,
    total_compaction_pending_segments: u64,
    all_loopback: bool,
}

struct SpoolProbeOutcome {
    aggregated: Option<AggregatedSpoolHeadroom>,
    unreachable_nodes: usize,
    notes: Vec<String>,
}

/// Resolve the internal control token presented to `nano/spool` `GET /health`
/// (`X-Nano-Internal-Token` + `Authorization: Bearer`), strictly matching `authorize_telemetry`
/// (`NANO_INTERNAL_CONTROL_TOKEN` / `NANO_OCSF_INTERNAL_TOKEN` only — never forwarding unrelated
/// secrets such as `METRICS_AUTH_TOKEN` or `NANO_SERVICE_TOKEN` to `nano/spool`).
#[cfg(test)]
pub(crate) fn resolve_spool_telemetry_token_from(
    internal_control: Option<&str>,
    ocsf_internal: Option<&str>,
) -> Option<String> {
    nanosiem_core::enrichment::nano_feeds::resolve_nano_internal_control_token_from(
        internal_control,
        ocsf_internal,
    )
}

fn resolve_spool_telemetry_token() -> Option<String> {
    resolve_nano_internal_control_token()
}

fn is_loopback_url(raw: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(raw) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let stripped = host.trim_start_matches('[').trim_end_matches(']');
    stripped
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn resolve_spool_health_urls_from(
    base_urls: Vec<String>,
    fallback_probe_url: Option<String>,
    has_local_nano: bool,
) -> Vec<String> {
    let mut urls = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for base in base_urls {
        let trimmed = base.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        let health_url = if trimmed.ends_with("/health") {
            trimmed.to_string()
        } else {
            format!("{trimmed}/health")
        };
        if seen.insert(health_url.clone()) {
            urls.push(health_url);
            if urls.len() >= MAX_SPOOL_PROBE_ENDPOINTS {
                break;
            }
        }
    }
    if urls.is_empty() && has_local_nano {
        if let Some(fb) = fallback_probe_url {
            let trimmed = fb.trim();
            if !trimmed.is_empty() {
                urls.push(trimmed.to_string());
            }
        }
    }
    urls
}

async fn resolve_spool_health_urls(state: &AppState) -> Vec<String> {
    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool).await;
    let fallback = if base_urls.is_empty() && state.nano_ocsf.is_some() {
        Some(crate::handlers::health::nano_ocsf_ingest_probe_url(|k| {
            std::env::var(k).ok()
        }))
    } else {
        None
    };
    resolve_spool_health_urls_from(base_urls, fallback, state.nano_ocsf.is_some())
}

fn payload_effective_memory_bytes(p: &SpoolHealthHeadroomPayload) -> Option<u64> {
    let ws = if p.cgroup_memory_limit_bytes.is_some_and(|l| l > 0) {
        p.cgroup_memory_working_set_bytes
    } else {
        None
    };
    match (p.process_rss_bytes, ws) {
        (Some(rss), Some(w)) => Some(w.max(rss)),
        (Some(rss), None) => Some(rss),
        (None, Some(w)) => Some(w),
        (None, None) => None,
    }
}

fn payload_disk_fraction(p: &SpoolHealthHeadroomPayload) -> Option<f64> {
    match (
        p.data_dir_used_bytes,
        p.data_dir_total_bytes,
        p.data_dir_disk_usage_fraction,
    ) {
        (Some(used), Some(total), _) if total > 0 => Some((used as f64 / total as f64).clamp(0.0, 1.0)),
        (_, _, Some(frac)) if frac.is_finite() && frac >= 0.0 => Some(frac.clamp(0.0, 1.0)),
        _ => None,
    }
}

fn aggregate_spool_headroom_payloads(
    payloads: &[SpoolHealthHeadroomPayload],
    all_loopback: bool,
    unreachable_nodes: usize,
) -> Option<AggregatedSpoolHeadroom> {
    if payloads.is_empty() {
        return None;
    }

    let mut telemetry_nodes = 0usize;
    let mut omitted_nodes = 0usize;
    let mut any_segment_fields = false;
    let mut any_compaction_fields = false;

    let mut cluster_active_total = 0u64;
    let mut cluster_l0_total = 0u64;
    let mut cluster_l1_total = 0u64;
    let mut cluster_l2_total = 0u64;
    let mut cluster_tombstoned_total = 0u64;
    let mut max_compaction_pending = 0u64;
    let mut total_compaction_pending = 0u64;

    // Worst active-segments node (compared against per-node `max_cached_segment_readers`).
    // Tie-break by higher tombstoned count so nodes with only tombstones still surface cleanly.
    let mut worst_seg_sample: Option<&SpoolHealthHeadroomPayload> = None;

    // Worst memory node: prefer highest ratio against finite cgroup limit; fallback to highest RSS.
    let mut worst_mem_ratio: Option<f64> = None;
    let mut worst_mem_sample: Option<&SpoolHealthHeadroomPayload> = None;
    let mut max_rss_only: Option<&SpoolHealthHeadroomPayload> = None;

    // Worst NVMe disk node by usage fraction.
    let mut worst_disk_frac: Option<f64> = None;
    let mut worst_disk_sample: Option<&SpoolHealthHeadroomPayload> = None;

    // Worst scratch spill node by used/cap ratio (breaking ties by larger used_bytes).
    let mut worst_spill_key: Option<(f64, u64)> = None;
    let mut worst_spill_vals: Option<(u64, Option<u64>)> = None;

    for p in payloads {
        if !p.has_headroom_telemetry() {
            omitted_nodes += 1;
            continue;
        }
        telemetry_nodes += 1;

        if p.active_segments_total.is_some()
            || p.l0_segments.is_some()
            || p.l1_segments.is_some()
            || p.l2_segments.is_some()
            || p.tombstoned_segments.is_some()
        {
            any_segment_fields = true;
            let active = p.active_segments_total.unwrap_or(0);
            let tomb = p.tombstoned_segments.unwrap_or(0);
            cluster_active_total = cluster_active_total.saturating_add(active);
            cluster_l0_total = cluster_l0_total.saturating_add(p.l0_segments.unwrap_or(0));
            cluster_l1_total = cluster_l1_total.saturating_add(p.l1_segments.unwrap_or(0));
            cluster_l2_total = cluster_l2_total.saturating_add(p.l2_segments.unwrap_or(0));
            cluster_tombstoned_total = cluster_tombstoned_total.saturating_add(tomb);
            if worst_seg_sample.is_none_or(|prev| {
                (active, tomb)
                    > (
                        prev.active_segments_total.unwrap_or(0),
                        prev.tombstoned_segments.unwrap_or(0),
                    )
            }) {
                worst_seg_sample = Some(p);
            }
        }
        if let Some(pending) = p.compaction_pending_segments {
            any_compaction_fields = true;
            max_compaction_pending = max_compaction_pending.max(pending);
            total_compaction_pending = total_compaction_pending.saturating_add(pending);
        }

        if let (Some(used), Some(limit)) = (
            payload_effective_memory_bytes(p),
            p.cgroup_memory_limit_bytes.filter(|&l| l > 0),
        ) {
            let ratio = used as f64 / limit as f64;
            if worst_mem_ratio.is_none_or(|prev| ratio > prev) {
                worst_mem_ratio = Some(ratio);
                worst_mem_sample = Some(p);
            }
        } else if let Some(rss) = p.process_rss_bytes {
            if max_rss_only
                .and_then(|prev| prev.process_rss_bytes)
                .is_none_or(|prev| rss > prev)
            {
                max_rss_only = Some(p);
            }
        }

        if let Some(frac) = payload_disk_fraction(p) {
            if worst_disk_frac.is_none_or(|prev| frac > prev) {
                worst_disk_frac = Some(frac);
                worst_disk_sample = Some(p);
            }
        }

        if let Some(used) = p.scratch_used_bytes {
            let cap = p
                .scratch_cap_bytes
                .filter(|&c| c > 0)
                .unwrap_or(DEFAULT_DUCKDB_MAX_TEMP_BYTES);
            let ratio = used as f64 / cap as f64;
            let key = (ratio, used);
            if worst_spill_key.is_none_or(|prev| key > prev) {
                worst_spill_key = Some(key);
                worst_spill_vals = Some((used, p.scratch_cap_bytes));
            }
        }
    }

    if telemetry_nodes == 0 {
        return None;
    }

    let mem_src = worst_mem_sample.or(max_rss_only);
    let (scratch_used_bytes, scratch_cap_bytes) = match worst_spill_vals {
        Some((used, cap)) => (Some(used), cap),
        None => (None, payloads.iter().find_map(|p| p.scratch_cap_bytes)),
    };

    Some(AggregatedSpoolHeadroom {
        payload: SpoolHealthHeadroomPayload {
            active_segments_total: any_segment_fields
                .then(|| worst_seg_sample.and_then(|s| s.active_segments_total).unwrap_or(0)),
            l0_segments: any_segment_fields
                .then(|| worst_seg_sample.and_then(|s| s.l0_segments).unwrap_or(0)),
            l1_segments: any_segment_fields
                .then(|| worst_seg_sample.and_then(|s| s.l1_segments).unwrap_or(0)),
            l2_segments: any_segment_fields
                .then(|| worst_seg_sample.and_then(|s| s.l2_segments).unwrap_or(0)),
            tombstoned_segments: any_segment_fields
                .then(|| worst_seg_sample.and_then(|s| s.tombstoned_segments).unwrap_or(0)),
            compaction_pending_segments: any_compaction_fields.then_some(max_compaction_pending),
            process_rss_bytes: mem_src.and_then(|p| p.process_rss_bytes),
            cgroup_memory_limit_bytes: mem_src.and_then(|p| p.cgroup_memory_limit_bytes),
            cgroup_memory_current_bytes: mem_src.and_then(|p| p.cgroup_memory_current_bytes),
            cgroup_memory_working_set_bytes: mem_src
                .and_then(|p| p.cgroup_memory_working_set_bytes),
            scratch_used_bytes,
            scratch_cap_bytes,
            data_dir_disk_usage_fraction: worst_disk_sample
                .and_then(|p| p.data_dir_disk_usage_fraction)
                .or(worst_disk_frac),
            data_dir_total_bytes: worst_disk_sample.and_then(|p| p.data_dir_total_bytes),
            data_dir_used_bytes: worst_disk_sample.and_then(|p| p.data_dir_used_bytes),
        },
        node_count: telemetry_nodes,
        unreachable_nodes: unreachable_nodes.saturating_add(omitted_nodes),
        cluster_active_segments_total: cluster_active_total,
        cluster_l0_segments: cluster_l0_total,
        cluster_l1_segments: cluster_l1_total,
        cluster_l2_segments: cluster_l2_total,
        cluster_tombstoned_segments: cluster_tombstoned_total,
        total_compaction_pending_segments: total_compaction_pending,
        all_loopback,
    })
}

/// Returns `true` ONLY when `jobs`'s local `NanoOcsfBackend` data directory is a real
/// non-placeholder mount that actually holds the spool's local segments (`manifest_summary.0 > 0`),
/// distinguishing single-host shared mounts (bare-metal / Docker Compose) from split Helm
/// deployments where `jobs` points at a writable cache volume (e.g. `/var/cache/nanostore`)
/// with zero local spool segments.
fn local_shares_spool_nvme(
    data_dir: &str,
    nvme_fs: Option<(u64, u64)>,
    manifest_summary: Option<(u64, u64, u64, u64, u64, u64)>,
) -> bool {
    let is_placeholder_dir = Path::new(data_dir)
        .file_name()
        .and_then(|s| s.to_str())
        == Some("local_empty");
    !is_placeholder_dir && nvme_fs.is_some() && manifest_summary.is_some_and(|m| m.0 > 0)
}

/// Build the `nano/spool` NVMe data disk [`DiskHeadroomInput`].
///
/// - When `has_local_shared_nvme` is `true` and there is a single `nano/spool` node
///   (`node_count + unreachable_nodes <= 1`), `start_nano_health_scheduler` already monitors
///   and alerts on that exact shared local NVMe mount (`disk_nvme_data`), even in Docker Compose
///   where `nano/spool` is addressed at a non-loopback service name (`http://nano-spool:18080`).
///   Returns `None` to prevent duplicate `disk_spool_nvme_data` alerts.
/// - Otherwise (multi-node `NANO_OCSF_INGEST_URLS`, or remote `nano/spool` without a real local
///   NVMe mount such as multi-VM `local_empty`), emits under `spool_nvme_data`
///   (`disk_spool_nvme_data`), which is **NOT** muted by `is_disk_monitor_owned`.
fn build_spool_nvme_disk_input(
    agg: &AggregatedSpoolHeadroom,
    has_local_shared_nvme: bool,
) -> Option<DiskHeadroomInput> {
    let total_nodes = agg.node_count.saturating_add(agg.unreachable_nodes);
    if has_local_shared_nvme && total_nodes <= 1 {
        return None;
    }

    let sp = &agg.payload;
    let (used, total) = match (
        sp.data_dir_used_bytes,
        sp.data_dir_total_bytes,
        sp.data_dir_disk_usage_fraction,
    ) {
        (Some(used), Some(total), _) if total > 0 => (used, total),
        (_, _, Some(frac)) if frac.is_finite() && frac >= 0.0 => {
            let scaled = (frac.clamp(0.0, 1.0) * 10_000.0).round() as u64;
            (scaled, 10_000)
        }
        _ => return None,
    };

    let display = if total_nodes > 1 {
        "nano/spool remote NVMe data (worst node)"
    } else {
        "nano/spool remote NVMe data"
    };
    Some(DiskHeadroomInput {
        name: "spool_nvme_data".to_string(),
        display_name: display.to_string(),
        used_bytes: used,
        total_bytes: total,
        path: None,
    })
}

/// Build the `nano/spool` scratch-spill [`SpillHeadroomInput`], deduplicating strictly on
/// topology (`!agg.all_loopback`) when `local_nano` is also present.
///
/// Never suppresses remote `spool_scratch_spill_bytes` when `used == 0` so a remote node that
/// recovers from `>= 85%` back to `0` emits `0 / cap` (`Ok`), resets its Prometheus gauge to
/// `0.0`, and cleanly resolves any active alert in `system_health_events`.
fn build_spool_spill_input(
    agg: &AggregatedSpoolHeadroom,
    has_local_nano: bool,
    duckdb_cap: u64,
) -> Option<SpillHeadroomInput> {
    let used = agg.payload.scratch_used_bytes?;
    let cap = agg.payload.scratch_cap_bytes.unwrap_or(duckdb_cap);
    if has_local_nano {
        if agg.all_loopback {
            return None;
        }
        Some(SpillHeadroomInput {
            resource: "spool_scratch_spill_bytes".to_string(),
            label: "nano/spool scratch spill".to_string(),
            used_bytes: used,
            cap_bytes: cap,
        })
    } else {
        Some(SpillHeadroomInput {
            resource: "duckdb_spill_bytes".to_string(),
            label: "nano/spool scratch spill".to_string(),
            used_bytes: used,
            cap_bytes: cap,
        })
    }
}

async fn probe_single_spool_health(
    client: &reqwest::Client,
    url: &str,
    auth_token: Option<&str>,
) -> Result<SpoolHealthHeadroomPayload, String> {
    let mut req = client.get(url);
    if let Some(tok) = auth_token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.header("X-Nano-Internal-Token", tok).bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|_| "nano/spool /health endpoint unreachable".to_string())?;
    let status = resp.status();
    // Accept 200 OK and 503 Service Unavailable because degraded/backpressured nodes still return
    // valid HealthResponse JSON with headroom telemetry.
    if !status.is_success() && status != reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return Err(format!("nano/spool /health returned HTTP {}", status.as_u16()));
    }
    let payload = resp
        .json::<SpoolHealthHeadroomPayload>()
        .await
        .map_err(|_| "nano/spool /health returned non-JSON payload".to_string())?;
    if !payload.has_headroom_telemetry() {
        return Err(
            "nano/spool /health omitted headroom telemetry (verify NANO_INTERNAL_CONTROL_TOKEN or N-1 upgrade)"
                .to_string(),
        );
    }
    Ok(payload)
}

async fn probe_spool_health_headroom_all(urls: Vec<String>) -> SpoolProbeOutcome {
    if urls.is_empty() {
        return SpoolProbeOutcome {
            aggregated: None,
            unreachable_nodes: 0,
            notes: Vec::new(),
        };
    }
    let total_targets = urls.len();
    let all_loopback = urls.iter().all(|u| is_loopback_url(u));
    let auth_token = resolve_spool_telemetry_token();
    let client = match nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(SPOOL_HEALTH_PROBE_TIMEOUT)
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            return SpoolProbeOutcome {
                aggregated: None,
                unreachable_nodes: total_targets,
                notes: vec![
                    "nano/spool probe skipped: failed to construct internal HTTP client"
                        .to_string(),
                ],
            };
        }
    };

    let mut join_set = tokio::task::JoinSet::new();
    for url in urls {
        let c = client.clone();
        let tok = auth_token.clone();
        join_set.spawn(async move { probe_single_spool_health(&c, &url, tok.as_deref()).await });
    }

    let mut payloads = Vec::with_capacity(total_targets);
    let mut failed = 0usize;
    let mut first_err: Option<String> = None;
    while let Some(res) = join_set.join_next().await {
        match res {
            Ok(Ok(p)) => payloads.push(p),
            Ok(Err(e)) => {
                failed += 1;
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
            Err(_) => {
                failed += 1;
                if first_err.is_none() {
                    first_err = Some("nano/spool probe task cancelled".to_string());
                }
            }
        }
    }

    let mut notes = Vec::new();
    if payloads.is_empty() {
        let err = first_err.unwrap_or_else(|| "all nano/spool endpoints unreachable".to_string());
        notes.push(format!("nano/spool probe skipped: {err}"));
        return SpoolProbeOutcome {
            aggregated: None,
            unreachable_nodes: failed.max(total_targets),
            notes,
        };
    }
    if failed > 0 {
        let reason = first_err
            .as_deref()
            .map(|e| format!(": {e}"))
            .unwrap_or_default();
        notes.push(format!(
            "nano/spool probe partial failure: {failed}/{total_targets} endpoint(s) missing telemetry{reason} (holding active spool alert resolutions until all nodes answer)"
        ));
    }

    SpoolProbeOutcome {
        aggregated: aggregate_spool_headroom_payloads(&payloads, all_loopback, failed),
        unreachable_nodes: failed,
        notes,
    }
}

fn summarize_manifest_compaction_and_tombstones(data_dir: &Path) -> Option<(u64, u64, u64, u64, u64, u64)> {
    use nano_spool::storage::live_store::{
        SegmentManifest, DEFAULT_COMPACT_THRESHOLD, DEFAULT_L2_COMPACT_THRESHOLD, TIER_L1,
        TIER_L2,
    };

    let manifest = SegmentManifest::load(data_dir).ok().flatten()?;
    let mut l0 = 0u64;
    let mut l1 = 0u64;
    let mut l2 = 0u64;
    let mut l0_groups: HashMap<(&str, u32, nano_spool::types::OcsfVersion, i64), u64> =
        HashMap::new();
    let mut l1_groups: HashMap<(&str, u32, nano_spool::types::OcsfVersion, i64), u64> =
        HashMap::new();

    for seg in &manifest.segments {
        let utc_day = seg.max_event_time_ms.div_euclid(86_400_000);
        let key = (
            seg.tenant_id.as_str(),
            seg.class_uid,
            seg.ocsf_version,
            utc_day,
        );
        match seg.tier.as_str() {
            TIER_L2 => l2 += 1,
            TIER_L1 => {
                l1 += 1;
                *l1_groups.entry(key).or_insert(0) += 1;
            }
            _ => {
                l0 += 1;
                *l0_groups.entry(key).or_insert(0) += 1;
            }
        }
    }
    let l1_threshold = std::env::var("NANO_OCSF_L2_COMPACT_THRESHOLD")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_L2_COMPACT_THRESHOLD);
    let pending_l0: u64 = if DEFAULT_COMPACT_THRESHOLD >= 2 {
        l0_groups
            .values()
            .copied()
            .filter(|&n| n >= DEFAULT_COMPACT_THRESHOLD as u64)
            .sum()
    } else {
        0
    };
    let pending_l1: u64 = if l1_threshold >= 2 {
        l1_groups
            .values()
            .copied()
            .filter(|&n| n >= l1_threshold as u64)
            .sum()
    } else {
        0
    };
    let active = l0.saturating_add(l1).saturating_add(l2);
    let tombstoned = manifest.pending_delete.len() as u64;
    Some((
        active,
        l0,
        l1,
        l2,
        tombstoned,
        pending_l0.saturating_add(pending_l1),
    ))
}

struct LocalNanoHeadroomSample {
    data_dir: String,
    scratch_dir: String,
    data_dir_dev: Option<u64>,
    scratch_dir_dev: Option<u64>,
    nvme_fs: Option<(u64, u64)>,
    scratch_fs: Option<(u64, u64)>,
    scratch_used_bytes: u64,
    scratch_quota_max_bytes: u64,
    manifest_summary: Option<(u64, u64, u64, u64, u64, u64)>,
    fallback_segments: (u64, u64, u64, u64),
    open_reader_fds: u64,
    max_open_reader_fds: u64,
    max_cached_segment_readers: u64,
    query_lanes: Vec<QueryLaneSnapshot>,
    background_lane_pressure: BackgroundLanePressure,
    priority0_lane_pressure: Priority0LanePressure,
    duckdb_gate_pressures: DuckDbGatePressures,
    cache_dir_disk: Option<(String, Option<u64>, u64, u64)>,
}

fn path_device_id(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| m.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Measure on-disk DuckDB spill bytes strictly inside `spill_root` (`<scratch_dir>/duckdb_spill`)
/// plus sibling `<scratch_dir>/duckdb_spill_pooled` (if present). Never walks `scratch_dir`
/// directly (which can equal `data_dir` on single-VM deploys and contains `cold_cache`/`otel_remote`).
fn measure_local_duckdb_spill_bytes(spill_root: &Path) -> u64 {
    let mut total =
        bounded_dir_used_bytes(spill_root, SCRATCH_WALK_MAX_DEPTH, SCRATCH_WALK_MAX_ENTRIES)
            .unwrap_or(0);
    if spill_root.file_name().and_then(|s| s.to_str()) == Some("duckdb_spill") {
        if let Some(parent) = spill_root.parent() {
            let pooled = parent.join("duckdb_spill_pooled");
            if let Some(pooled_bytes) =
                bounded_dir_used_bytes(&pooled, SCRATCH_WALK_MAX_DEPTH, SCRATCH_WALK_MAX_ENTRIES)
            {
                total = total.saturating_add(pooled_bytes);
            }
        }
    }
    total
}

/// Convert a Track 2 [`nanosiem_search::LaneHeadroomSnapshot`] into Track 3
/// [`QueryLaneSnapshot`] entries covering all three priority admission lanes
/// (`priority0`, `interactive`, `background`) and all three DuckDB execution gates
/// (`duckdb_priority0`, `duckdb_interactive`, `duckdb_heavy`).
fn query_lanes_from_lane_headroom_snapshot(
    snap: &nanosiem_search::LaneHeadroomSnapshot,
) -> Vec<QueryLaneSnapshot> {
    let mut query_lanes = Vec::with_capacity(6);
    for lane in snap.lanes() {
        if lane.capacity > 0 {
            query_lanes.push(QueryLaneSnapshot {
                lane: lane.lane.clone(),
                in_flight: lane.inflight,
                capacity: lane.capacity,
                rejected_total: lane.rejected_total,
            });
        }
    }
    if snap.priority0_duckdb_capacity > 0 {
        query_lanes.push(QueryLaneSnapshot {
            lane: "duckdb_priority0".to_string(),
            in_flight: snap.priority0_duckdb_inflight,
            capacity: snap.priority0_duckdb_capacity,
            rejected_total: 0,
        });
    }
    if snap.interactive_duckdb_capacity > 0 {
        query_lanes.push(QueryLaneSnapshot {
            lane: "duckdb_interactive".to_string(),
            in_flight: snap.interactive_duckdb_inflight,
            capacity: snap.interactive_duckdb_capacity,
            rejected_total: 0,
        });
    }
    if snap.background_duckdb_capacity > 0 {
        query_lanes.push(QueryLaneSnapshot {
            lane: "duckdb_heavy".to_string(),
            in_flight: snap.background_duckdb_inflight,
            capacity: snap.background_duckdb_capacity,
            rejected_total: 0,
        });
    }
    query_lanes
}

fn collect_local_nano_sample(nano: &nanosiem_search::NanoOcsfBackend) -> LocalNanoHeadroomSample {
    let store = nano.store();
    let stats = nano.storage_stats();
    let workload = nano.workload_snapshot();
    let scratch_dir = nano.scratch_dir().to_path_buf();
    let data_dir = store.data_dir().to_path_buf();
    let data_dir_dev = path_device_id(&data_dir);
    let scratch_dir_dev = path_device_id(&scratch_dir);

    let quota = nano.scratch_quota();
    let on_disk_spill_bytes = measure_local_duckdb_spill_bytes(quota.root());
    let scratch_used_bytes = on_disk_spill_bytes.max(quota.reserved_bytes());
    let scratch_quota_max_bytes = quota.max_total_bytes();

    let nvme_fs = stats
        .fs_stats
        .filter(|fs| fs.total_bytes > 0)
        .map(|fs| (fs.used_bytes, fs.total_bytes));

    let scratch_fs = match (workload.scratch_total_bytes, workload.scratch_available_bytes) {
        (Some(total), Some(avail)) if total > 0 => Some((total.saturating_sub(avail), total)),
        _ => nano_spool::storage::live_store::query_fs_stats(&scratch_dir)
            .filter(|fs| fs.total_bytes > 0)
            .map(|fs| (fs.used_bytes(), fs.total_bytes)),
    };

    let manifest_summary = summarize_manifest_compaction_and_tombstones(&data_dir);
    let lane_snap = nano.lane_headroom_snapshot();
    let background_lane_pressure = BackgroundLanePressure {
        waiting: lane_snap.background.waiting,
        rejected_total: lane_snap.background.rejected_total,
        oldest_inflight_secs: nano
            .lane_controller()
            .lane_oldest_inflight_age(nanosiem_search::QueryLane::Background)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        stuck_slot_threshold_secs: effective_background_stuck_slot_secs(),
    };
    let priority0_lane_pressure = Priority0LanePressure {
        waiting: lane_snap.priority0.waiting,
        rejected_total: lane_snap.priority0.rejected_total,
        oldest_inflight_secs: nano
            .lane_controller()
            .lane_oldest_inflight_age(nanosiem_search::QueryLane::Priority0)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        stuck_slot_threshold_secs: effective_duckdb_priority0_stuck_slot_secs(),
    };
    let interactive_handoff_secs = nano.background_jobs().interactive_handoff().as_secs();
    let duckdb_gate_pressures = DuckDbGatePressures {
        priority0: Some(DuckDbGatePressure {
            waiting: lane_snap.priority0_duckdb_waiting,
            oldest_inflight_secs: lane_snap.priority0_duckdb_oldest_inflight_secs,
            stuck_slot_threshold_secs: effective_duckdb_priority0_stuck_slot_secs(),
        }),
        interactive: Some(DuckDbGatePressure {
            waiting: lane_snap.interactive_duckdb_waiting,
            oldest_inflight_secs: lane_snap.interactive_duckdb_oldest_inflight_secs,
            stuck_slot_threshold_secs: effective_duckdb_interactive_stuck_slot_secs(
                interactive_handoff_secs,
            ),
        }),
        heavy: Some(DuckDbGatePressure {
            waiting: lane_snap.background_duckdb_waiting,
            oldest_inflight_secs: lane_snap.background_duckdb_oldest_inflight_secs,
            stuck_slot_threshold_secs: effective_background_stuck_slot_secs(),
        }),
    };
    let query_lanes = query_lanes_from_lane_headroom_snapshot(&lane_snap);

    let cache_dir_disk = std::env::var("NANO_CACHE_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && Path::new(s) != scratch_dir.as_path() && Path::new(s) != data_dir.as_path())
        .and_then(|dir| {
            let dev = path_device_id(Path::new(&dir));
            nano_spool::storage::live_store::query_fs_stats(Path::new(&dir))
                .filter(|fs| fs.total_bytes > 0)
                .map(|fs| (dir, dev, fs.used_bytes(), fs.total_bytes))
        });

    LocalNanoHeadroomSample {
        data_dir: stats.data_dir,
        scratch_dir: scratch_dir.display().to_string(),
        data_dir_dev,
        scratch_dir_dev,
        nvme_fs,
        scratch_fs,
        scratch_used_bytes,
        scratch_quota_max_bytes,
        manifest_summary,
        fallback_segments: (
            stats.segment_count,
            stats.l0_segments,
            stats.l1_segments,
            stats.l2_segments,
        ),
        open_reader_fds: store.open_reader_count() as u64,
        max_open_reader_fds: store.max_open_readers() as u64,
        max_cached_segment_readers: store.max_cached_segment_readers() as u64,
        query_lanes,
        background_lane_pressure,
        priority0_lane_pressure,
        duckdb_gate_pressures,
        cache_dir_disk,
    }
}

struct CollectedHeadroom {
    report: HeadroomReport,
    /// When `true`, one or more `nano/spool` endpoints failed to answer (or we fell back to
    /// local manifest counts during a probe failure), so active `spool_*` / `disk_spool_nvme_data`
    /// alerts MUST NOT emit `Resolved` until every configured endpoint answers again.
    hold_spool_resolutions: bool,
    has_local_nano: bool,
    lane_pressures: LocalLanePressures,
}

/// Append concise Track 4 reliability summary notes (open auth circuits, feed format
/// regressions, stale/failing feeds, expiring credentials) to [`HeadroomInputs::notes`].
fn append_reliability_headroom_notes(
    snap: &ReliabilityStatusSnapshot,
    notes: &mut Vec<String>,
) {
    if snap.open_auth_circuits > 0 {
        notes.push(format!(
            "reliability: {} open authentication circuit breaker(s) — check /api/system-health/events",
            snap.open_auth_circuits
        ));
    }
    if snap.feed_format_regressions > 0 {
        notes.push(format!(
            "reliability: {} enrichment feed format regression(s) quarantined (serving last-known-good)",
            snap.feed_format_regressions
        ));
    }
    if snap.stale_or_failing_feeds > 0 {
        notes.push(format!(
            "reliability: {} stale or failing enrichment/rule feed(s)",
            snap.stale_or_failing_feeds
        ));
    }
    if snap.expiring_or_expired_credentials > 0 {
        notes.push(format!(
            "reliability: {} expiring or expired credential(s)",
            snap.expiring_or_expired_credentials
        ));
    }
}

/// Collect a live [`HeadroomReport`] across all local and `nano/spool` resources.
///
/// Accepts optional `extra_lanes` so `@priority-lanes` (`lane_headroom_snapshot()`) can be
/// plugged in cleanly without modifying core headroom types.
pub async fn collect_headroom_report(
    state: &AppState,
    extra_lanes: Option<Vec<QueryLaneSnapshot>>,
) -> HeadroomReport {
    collect_headroom_snapshot(state, extra_lanes).await.report
}

async fn collect_headroom_snapshot(
    state: &AppState,
    extra_lanes: Option<Vec<QueryLaneSnapshot>>,
) -> CollectedHeadroom {
    let mut inputs = HeadroomInputs {
        local_process_label: Some(detect_local_process_label()),
        ..HeadroomInputs::default()
    };

    // 1. Local service process working-set / RSS vs cgroup limit
    inputs.local_memory = Some(read_local_process_memory());

    // 2. PostgreSQL connection pool utilization
    let pg_total = state.pool.size();
    let pg_idle = u32::try_from(state.pool.num_idle()).unwrap_or(pg_total);
    let pg_active = pg_total.saturating_sub(pg_idle);
    let pg_max = state.pool.options().get_max_connections();
    inputs.pg_pool = Some(PgPoolHeadroomInput {
        active_connections: pg_active,
        idle_connections: pg_idle,
        total_connections: pg_total,
        max_connections: pg_max,
    });

    // 3 + 4 + PG volume: run independent network, blocking FS, and DB probes concurrently so
    // worst-case wall time is bounded by a single 3s timeout instead of summing sequentially.
    let spool_urls = resolve_spool_health_urls(state).await;
    let probe_spool_enabled = !spool_urls.is_empty();
    let pg_capacity = PostgresCapacity::from_env(|k| std::env::var(k).ok());
    let pg_vol_bytes_opt = match pg_capacity {
        PostgresCapacity::VolumeBytes(b) if b > 0 => Some(b),
        _ => None,
    };

    let spool_probe_fut = async move {
        if probe_spool_enabled {
            probe_spool_health_headroom_all(spool_urls).await
        } else {
            SpoolProbeOutcome {
                aggregated: None,
                unreachable_nodes: 0,
                notes: Vec::new(),
            }
        }
    };
    let local_nano_fut = async {
        if let Some(ref nano) = state.nano_ocsf {
            let nano_arc = Arc::clone(nano);
            tokio::task::spawn_blocking(move || collect_local_nano_sample(&nano_arc))
                .await
                .ok()
        } else {
            None
        }
    };
    let pg_disk_fut = async {
        let vol_bytes = pg_vol_bytes_opt?;
        let db_bytes = tokio::time::timeout(
            PG_SIZE_QUERY_TIMEOUT,
            sqlx::query_scalar::<_, i64>("SELECT pg_database_size(current_database())")
                .fetch_one(&state.pool),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|n| n.max(0) as u64)?;
        let wal_bytes = tokio::time::timeout(
            PG_SIZE_QUERY_TIMEOUT,
            sqlx::query_scalar::<_, i64>(
                "SELECT COALESCE(sum(size), 0)::bigint FROM pg_ls_waldir()",
            )
            .fetch_one(&state.pool),
        )
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|n| n.max(0) as u64)
        .unwrap_or(0);
        Some((db_bytes.saturating_add(wal_bytes), vol_bytes))
    };

    let (spool_outcome, local_nano, pg_disk_res) =
        tokio::join!(spool_probe_fut, local_nano_fut, pg_disk_fut);
    inputs.notes.extend(spool_outcome.notes);

    let spool_agg = spool_outcome.aggregated;
    let unreachable_nodes = spool_outcome.unreachable_nodes;
    let spool_probe = spool_agg.as_ref().map(|a| &a.payload);
    let has_local_nano = local_nano.is_some();

    if let Some(ref agg) = spool_agg {
        if agg.node_count > 1 || agg.unreachable_nodes > 0 {
            inputs.notes.push(format!(
                "nano/spool multi-node headroom aggregated across {} reachable node(s) ({} unreachable; worst-node memory/disk/segments/backlog; cluster totals: active={}, L0={}, L1={}, L2={}, tombstoned={}, compaction_pending={})",
                agg.node_count,
                agg.unreachable_nodes,
                agg.cluster_active_segments_total,
                agg.cluster_l0_segments,
                agg.cluster_l1_segments,
                agg.cluster_l2_segments,
                agg.cluster_tombstoned_segments,
                agg.total_compaction_pending_segments,
            ));
        }
    }

    if let Some(sp) = spool_probe {
        inputs.spool_memory = Some(ProcessMemorySample {
            rss_bytes: sp.process_rss_bytes,
            cgroup_limit_bytes: sp.cgroup_memory_limit_bytes,
            cgroup_current_bytes: sp.cgroup_memory_current_bytes,
            cgroup_working_set_bytes: sp.cgroup_memory_working_set_bytes,
        });
    }

    let duckdb_cap = resolve_duckdb_max_temp_bytes_from_env();
    let backlog_cap = resolve_compaction_backlog_cap_from_env();

    // DuckDB / scratch spill:
    // Local `NanoOcsfBackend` compares `on_disk.max(reserved_bytes)` inside `<scratch_dir>/duckdb_spill`
    // against `scratch_quota().max_total_bytes()` (falling back to `duckdb_cap` only if 0).
    if let Some(ref ln) = local_nano {
        let cap = if ln.scratch_quota_max_bytes > 0 {
            ln.scratch_quota_max_bytes
        } else {
            duckdb_cap
        };
        inputs.spills.push(SpillHeadroomInput {
            resource: "duckdb_spill_bytes".to_string(),
            label: "DuckDB local scratch spill".to_string(),
            used_bytes: ln.scratch_used_bytes,
            cap_bytes: cap,
        });
    }
    if let Some(ref agg) = spool_agg {
        if let Some(spill_input) = build_spool_spill_input(agg, has_local_nano, duckdb_cap) {
            inputs.spills.push(spill_input);
        }
    }

    // nano/spool active segments, reader/FD pool, and compaction backlog.
    // Prefer live nano/spool `/health` telemetry when present (including authorized empty nodes
    // with `active_segments_total == Some(0)`), falling back to local `NanoOcsfBackend` manifest
    // counts during N-1 rolling upgrades or failed/unauthenticated probes.
    let mut fell_back_to_local_segments = false;
    let spool_has_segment_fields = spool_probe.is_some_and(|sp| {
        sp.active_segments_total.is_some()
            || sp.tombstoned_segments.is_some()
            || sp.compaction_pending_segments.is_some()
    });
    if spool_has_segment_fields {
        if let Some(sp) = spool_probe {
            let (open_fds, max_open_fds, max_cached) = match local_nano.as_ref() {
                Some(ln) => (
                    Some(ln.open_reader_fds),
                    ln.max_open_reader_fds,
                    ln.max_cached_segment_readers,
                ),
                None => (
                    None,
                    resolve_max_open_readers_from_env(),
                    nano_spool::sizing::resolved_max_cached_segment_readers() as u64,
                ),
            };
            inputs.spool_segments = Some(SpoolSegmentsInput {
                active_segments_total: sp.active_segments_total.unwrap_or(0),
                l0_segments: sp.l0_segments.unwrap_or(0),
                l1_segments: sp.l1_segments.unwrap_or(0),
                l2_segments: sp.l2_segments.unwrap_or(0),
                tombstoned_segments: sp.tombstoned_segments.unwrap_or(0),
                compaction_pending_segments: sp.compaction_pending_segments.unwrap_or(0),
                max_cached_segment_readers: max_cached,
                open_reader_fds: open_fds,
                max_open_reader_fds: max_open_fds,
                compaction_backlog_cap: backlog_cap,
            });
        }
    } else if let Some(ref ln) = local_nano {
        if probe_spool_enabled && unreachable_nodes > 0 {
            fell_back_to_local_segments = true;
        }
        let (active, l0, l1, l2, tombstoned, pending) = ln.manifest_summary.unwrap_or((
            ln.fallback_segments.0,
            ln.fallback_segments.1,
            ln.fallback_segments.2,
            ln.fallback_segments.3,
            0,
            0,
        ));
        inputs.spool_segments = Some(SpoolSegmentsInput {
            active_segments_total: active,
            l0_segments: l0,
            l1_segments: l1,
            l2_segments: l2,
            tombstoned_segments: tombstoned,
            compaction_pending_segments: pending,
            max_cached_segment_readers: ln.max_cached_segment_readers,
            open_reader_fds: Some(ln.open_reader_fds),
            max_open_reader_fds: ln.max_open_reader_fds,
            compaction_backlog_cap: backlog_cap,
        });
    }

    // 5. Disk usage (local NVMe data volume, remote nano/spool NVMe volume, scratch/cache, PG, CH)
    let mut has_local_shared_nvme = false;
    if let Some(ref ln) = local_nano {
        let is_placeholder_dir = Path::new(&ln.data_dir)
            .file_name()
            .and_then(|s| s.to_str())
            == Some("local_empty");
        if let Some((used, total)) = ln.nvme_fs {
            if !is_placeholder_dir {
                has_local_shared_nvme =
                    local_shares_spool_nvme(&ln.data_dir, ln.nvme_fs, ln.manifest_summary);
                inputs.disks.push(DiskHeadroomInput {
                    name: "nvme_data".to_string(),
                    display_name: "nano/spool NVMe data".to_string(),
                    used_bytes: used,
                    total_bytes: total,
                    path: Some(ln.data_dir.clone()),
                });
            }
        }
        if let Some((used, total)) = ln.scratch_fs {
            // Avoid duplicating identical volume alerts only when both paths reside on the exact
            // same mounted filesystem device (`st_dev`), never merely because two PVCs have equal size.
            let same_fs = match (ln.data_dir_dev, ln.scratch_dir_dev) {
                (Some(a), Some(b)) => a == b,
                _ => ln.data_dir == ln.scratch_dir,
            };
            if !same_fs {
                inputs.disks.push(DiskHeadroomInput {
                    name: "scratch_cache".to_string(),
                    display_name: "Scratch / spill volume".to_string(),
                    used_bytes: used,
                    total_bytes: total,
                    path: Some(ln.scratch_dir.clone()),
                });
            }
        }
        if let Some((ref dir, cache_dev, used, total)) = ln.cache_dir_disk {
            let same_nvme = match (ln.data_dir_dev, cache_dev) {
                (Some(a), Some(b)) => a == b,
                _ => ln.data_dir == *dir,
            };
            let same_scratch = match (ln.scratch_dir_dev, cache_dev) {
                (Some(a), Some(b)) => a == b,
                _ => ln.scratch_dir == *dir,
            };
            if !same_nvme && !same_scratch {
                inputs.disks.push(DiskHeadroomInput {
                    name: "cache".to_string(),
                    display_name: "Cache volume".to_string(),
                    used_bytes: used,
                    total_bytes: total,
                    path: Some(dir.clone()),
                });
            }
        }
    }
    if let Some(ref agg) = spool_agg {
        if let Some(disk_input) = build_spool_nvme_disk_input(agg, has_local_shared_nvme) {
            inputs.disks.push(disk_input);
        }
    }

    // PostgreSQL disk usage (computed concurrently above when NANO_POSTGRES_VOLUME_SIZE is configured)
    match pg_capacity {
        PostgresCapacity::VolumeBytes(_) => {
            if let Some((used_bytes, vol_bytes)) = pg_disk_res {
                inputs.disks.push(DiskHeadroomInput {
                    name: "postgres".to_string(),
                    display_name: "PostgreSQL volume".to_string(),
                    used_bytes,
                    total_bytes: vol_bytes,
                    path: None,
                });
            }
        }
        PostgresCapacity::SharesClickHouseDisk => {
            inputs.notes.push(
                "disk_postgres: shares host data volume (covered by primary data disk headroom)"
                    .to_string(),
            );
        }
        PostgresCapacity::Unknown => {}
    }

    // ClickHouse & Vector disk volumes when running in ClickHouse mode
    if state.nano_ocsf.is_none() && !probe_spool_enabled {
        let ch_disk = disk_monitor::cached_disk_health(state.dual_pool()).await;
        for vol in ch_disk.volumes.into_iter().filter(|v| v.shared_with.is_none()) {
            if let (Some(used), Some(total)) = (vol.used_bytes, vol.total_bytes) {
                if total > 0 {
                    inputs.disks.push(DiskHeadroomInput {
                        name: vol.key(),
                        display_name: vol.display_name(),
                        used_bytes: used,
                        total_bytes: total,
                        path: vol.path,
                    });
                }
            }
        }
    }

    // 6. Query lanes: merge local DuckDB lanes with optional external Priority-0/Interactive lanes
    let mut lane_map: HashMap<String, QueryLaneSnapshot> = HashMap::new();
    let mut lane_pressures = LocalLanePressures {
        background: local_nano.as_ref().map(|ln| ln.background_lane_pressure),
        priority0: local_nano.as_ref().map(|ln| ln.priority0_lane_pressure),
        duckdb: local_nano.as_ref().map(|ln| ln.duckdb_gate_pressures),
    };
    if let Some(ln) = local_nano {
        for lane in ln.query_lanes {
            lane_map.insert(sanitize_resource_key(&lane.lane), lane);
        }
    }
    if let Some(lanes) = extra_lanes {
        for lane in lanes {
            let key = sanitize_resource_key(&lane.lane);
            lane_pressures.clear_for_lane_key(&key);
            lane_map.insert(key, lane);
        }
    }
    inputs.query_lanes = lane_map.into_values().collect();

    // 7. Track 4 <-> Track 3 seam: attach concise active feed-freshness / auth-circuit /
    //    credential-expiry summary notes so operators inspect capacity + reliability together.
    let rel_repo = SystemHealthRepository::new(state.pool.clone());
    let sla = FeedSlaConfig::from_env();
    if let Ok(Ok(rel_snap)) = tokio::time::timeout(
        RELIABILITY_STATUS_QUERY_TIMEOUT,
        rel_repo.active_reliability_status(&sla, Utc::now()),
    )
    .await
    {
        append_reliability_headroom_notes(&rel_snap, &mut inputs.notes);
    }

    let report = build_headroom_report(&inputs, Utc::now());
    CollectedHeadroom {
        report,
        hold_spool_resolutions: unreachable_nodes > 0 || fell_back_to_local_segments,
        has_local_nano,
        lane_pressures,
    }
}

static API_HEADROOM_CACHE: OnceLock<tokio::sync::Mutex<Option<(Instant, HeadroomReport)>>> =
    OnceLock::new();

/// Cached headroom snapshot for `GET /api/system/headroom` (5s TTL to protect downstream probes).
pub async fn cached_headroom_report(state: &AppState) -> HeadroomReport {
    let lock = API_HEADROOM_CACHE.get_or_init(|| tokio::sync::Mutex::new(None));
    let mut guard = lock.lock().await;
    if let Some((at, ref report)) = *guard {
        if at.elapsed() < API_HEADROOM_CACHE_TTL {
            return report.clone();
        }
    }
    let report = collect_headroom_report(state, None).await;
    emit_headroom_metrics(&report);
    *guard = Some((Instant::now(), report.clone()));
    report
}

/// Emit `nano_headroom_utilization_ratio{resource=...}` and summary Prometheus gauges.
pub fn emit_headroom_metrics(report: &HeadroomReport) {
    for item in &report.items {
        let ratio = if item.utilization_pct.is_finite() {
            (item.utilization_pct / 100.0).max(0.0)
        } else {
            1.0
        };
        metrics::gauge!(
            "nano_headroom_utilization_ratio",
            "resource" => item.resource.clone(),
            "category" => item.category.as_str().to_string(),
        )
        .set(ratio);
    }
    metrics::gauge!("nano_headroom_alerting_resources").set(report.alerting_count as f64);
    metrics::gauge!("nano_headroom_warning_resources").set(report.warning_count as f64);
}

fn health_severity_for(status: HeadroomStatus) -> HealthSeverity {
    match status {
        HeadroomStatus::Critical => HealthSeverity::Critical,
        HeadroomStatus::Alert => HealthSeverity::High,
        HeadroomStatus::Warn => HealthSeverity::Medium,
        HeadroomStatus::Ok => HealthSeverity::Informational,
    }
}

fn notification_type_for(category: HeadroomCategory) -> NotificationType {
    match category {
        HeadroomCategory::Disk | HeadroomCategory::Spill => NotificationType::DiskPressureWarning,
        _ => NotificationType::System,
    }
}

fn format_headroom_breach_detail(
    item: &HeadroomItem,
    lane_pressure: LanePressureContext,
) -> String {
    if is_duckdb_gate_resource(&item.resource) {
        if let Some(p) = lane_pressure.duckdb {
            return format!(
                "{} (waiting={}, oldest_inflight={}s)",
                item.detail, p.waiting, p.oldest_inflight_secs
            );
        }
    } else if item.resource == "query_lane_priority0" {
        if let Some(p) = lane_pressure.priority0 {
            return format!(
                "{} (waiting={}, oldest_inflight={}s)",
                item.detail, p.waiting, p.oldest_inflight_secs
            );
        }
    }
    item.detail.clone()
}

fn build_headroom_health_event(
    item: &HeadroomItem,
    effective_severity: HeadroomStatus,
    lane_pressure: LanePressureContext,
) -> PublishHealthEvent {
    let dedup_key = format!("headroom:{}", item.resource);
    let sev = health_severity_for(effective_severity);
    let label = if effective_severity == HeadroomStatus::Critical {
        "CRITICAL"
    } else {
        "High"
    };
    let title = format!(
        "{label} capacity headroom: {} at {:.1}%",
        item.resource, item.utilization_pct
    );
    let detail = format_headroom_breach_detail(item, lane_pressure);
    let mut event = PublishHealthEvent::new(
        dedup_key,
        item.category.to_health_category(),
        sev,
        title,
        detail,
        "headroom",
        "headroom_monitor",
    );
    event.resource_id = Some(item.resource.clone());
    event.resource_name = Some(item.resource.clone());
    event.remediation = Some(item.remediation.clone());
    let mut diag = serde_json::json!({
        "resource": item.resource,
        "category": item.category.as_str(),
        "current": item.current,
        "limit": item.limit,
        "unit": item.unit,
        "utilization_pct": item.utilization_pct,
        "status": effective_severity.as_str(),
    });
    if item.resource == "query_lane_background" {
        if let (Some(p), Some(obj)) = (lane_pressure.background, diag.as_object_mut()) {
            obj.insert("waiting".to_string(), serde_json::json!(p.waiting));
            obj.insert("rejected_total".to_string(), serde_json::json!(p.rejected_total));
            obj.insert(
                "oldest_inflight_secs".to_string(),
                serde_json::json!(p.oldest_inflight_secs),
            );
            obj.insert(
                "stuck_slot_threshold_secs".to_string(),
                serde_json::json!(resolve_background_stuck_slot_secs(
                    p.stuck_slot_threshold_secs
                )),
            );
        }
    } else if item.resource == "query_lane_priority0" {
        if let (Some(p), Some(obj)) = (lane_pressure.priority0, diag.as_object_mut()) {
            obj.insert("waiting".to_string(), serde_json::json!(p.waiting));
            obj.insert("rejected_total".to_string(), serde_json::json!(p.rejected_total));
            obj.insert(
                "oldest_inflight_secs".to_string(),
                serde_json::json!(p.oldest_inflight_secs),
            );
            obj.insert(
                "stuck_slot_threshold_secs".to_string(),
                serde_json::json!(resolve_duckdb_interactive_stuck_slot_secs(
                    p.stuck_slot_threshold_secs
                )),
            );
        }
    } else if is_duckdb_gate_resource(&item.resource) {
        if let (Some(p), Some(obj)) = (lane_pressure.duckdb, diag.as_object_mut()) {
            obj.insert("waiting".to_string(), serde_json::json!(p.waiting));
            obj.insert(
                "oldest_inflight_secs".to_string(),
                serde_json::json!(p.oldest_inflight_secs),
            );
            obj.insert(
                "stuck_slot_threshold_secs".to_string(),
                serde_json::json!(resolve_duckdb_gate_stuck_slot_secs(
                    &item.resource,
                    p.stuck_slot_threshold_secs
                )),
            );
        }
    }
    event.diagnostic_context = diag;
    event
}

fn build_headroom_notification(
    item: &HeadroomItem,
    effective_severity: HeadroomStatus,
    reminder: bool,
) -> HealthNotification {
    let prefix = if effective_severity == HeadroomStatus::Critical {
        "CRITICAL Headroom"
    } else if reminder {
        "Headroom Reminder"
    } else {
        "Headroom Alert"
    };
    HealthNotification {
        notification_type: notification_type_for(item.category),
        title: format!("{prefix}: {} at {:.1}%", item.resource, item.utilization_pct),
        message: Some(format!("{} — {}", item.detail, item.remediation)),
        link: Some("/settings/storage".to_string()),
        metadata: serde_json::json!({
            "resource": item.resource,
            "category": item.category.as_str(),
            "utilization_pct": item.utilization_pct,
            "status": effective_severity.as_str(),
            "current": item.current,
            "limit": item.limit,
            "unit": item.unit,
        }),
    }
}

async fn seed_tracker_from_active_events(
    tracker: &mut HeadroomAlertTracker,
    system_health_repo: &SystemHealthRepository,
) -> Result<usize, String> {
    let mut active_events = Vec::new();
    for page in 0..HEADROOM_SEED_MAX_PAGES {
        let offset = (page as i64) * HEADROOM_SEED_PAGE_SIZE;
        let (batch, _total) = system_health_repo
            .list(Some("active"), None, None, HEADROOM_SEED_PAGE_SIZE, offset)
            .await
            .map_err(|e| e.to_string())?;
        let batch_len = batch.len();
        active_events.extend(batch);
        if (batch_len as i64) < HEADROOM_SEED_PAGE_SIZE {
            break;
        }
    }
    tracker.seed_active_from_events(&active_events);
    Ok(tracker.active.len())
}

#[allow(clippy::too_many_arguments)]
async fn process_headroom_report_alerts(
    report: &HeadroomReport,
    hold_spool_resolutions: bool,
    has_local_nano: bool,
    lane_pressures: LocalLanePressures,
    tracker: &mut HeadroomAlertTracker,
    health_repo: &HealthRepository,
    system_health_repo: &SystemHealthRepository,
    cooldown: Duration,
) {
    let now = report.generated_at;

    for item in &report.items {
        // Bounded LRU caches (`spool_open_reader_fds`, `spool_active_segments`) are
        // informational only; volumes owned by `disk_monitor` (`disk_nvme_data`,
        // `disk_postgres*`, `disk_clickhouse*`, `disk_nanostore*`, `disk_vector_buffer*`) are already paged
        // by `HealthScheduler` / `start_nano_health_scheduler`.
        // Remote `disk_spool_nvme_data`, `disk_scratch_cache`, and `disk_cache` alert normally.
        if is_informational_cache_resource(&item.resource) || is_disk_monitor_owned(item) {
            continue;
        }
        let snap = tracker.snapshot_resource(&item.resource);
        let hold_res =
            hold_spool_resolutions && is_spool_probe_resource(&item.resource, has_local_nano);
        let item_pressure = lane_pressures.for_resource(&item.resource);
        let action =
            tracker.evaluate_with_lane_pressure(item, now, hold_res, item_pressure);
        let dedup_key = format!("headroom:{}", item.resource);
        match action {
            HeadroomAlertAction::None | HeadroomAlertAction::Suppressed => {}
            HeadroomAlertAction::Trigger { severity } => {
                log_headroom_breach(item, severity, false, item_pressure);
                let event = build_headroom_health_event(item, severity, item_pressure);
                if let Err(err) = system_health_repo.publish(&event).await {
                    tracing::warn!(
                        error = %err,
                        resource = %item.resource,
                        "Failed to publish headroom system health event; rolling back tracker to retry next tick"
                    );
                    tracker.rollback_resource(&item.resource, snap);
                    continue;
                }
                let issue_key = format!("{}:{}", item.resource, severity.as_str());
                let notif = build_headroom_notification(item, severity, false);
                if let Err(err) = health_repo
                    .notify_issue_once(HEADROOM_ISSUE_TYPE, &issue_key, &notif)
                    .await
                {
                    tracing::warn!(
                        error = %err,
                        resource = %item.resource,
                        "Failed to create headroom operator notification"
                    );
                }
            }
            HeadroomAlertAction::Escalate { from, to } => {
                let detail = format_headroom_breach_detail(item, item_pressure);
                tracing::error!(
                    resource = %item.resource,
                    category = %item.category.as_str(),
                    from_status = %from.as_str(),
                    status = %to.as_str(),
                    utilization_pct = item.utilization_pct,
                    current = item.current,
                    limit = item.limit,
                    unit = %item.unit,
                    bg_waiting = item_pressure.background.map(|p| p.waiting),
                    bg_rejected_total = item_pressure.background.map(|p| p.rejected_total),
                    bg_oldest_inflight_secs = item_pressure.background.map(|p| p.oldest_inflight_secs),
                    p0_waiting = item_pressure.priority0.map(|p| p.waiting),
                    p0_rejected_total = item_pressure.priority0.map(|p| p.rejected_total),
                    p0_oldest_inflight_secs = item_pressure.priority0.map(|p| p.oldest_inflight_secs),
                    duckdb_waiting = item_pressure.duckdb.map(|p| p.waiting),
                    duckdb_oldest_inflight_secs = item_pressure.duckdb.map(|p| p.oldest_inflight_secs),
                    remediation = %item.remediation,
                    "CRITICAL capacity headroom escalation (>=95%): {}",
                    detail
                );
                let event = build_headroom_health_event(item, to, item_pressure);
                if let Err(err) = system_health_repo.publish(&event).await {
                    tracing::warn!(
                        error = %err,
                        resource = %item.resource,
                        "Failed to publish escalated headroom system health event; rolling back tracker to retry next tick"
                    );
                    tracker.rollback_resource(&item.resource, snap);
                    continue;
                }
                let issue_key = format!("{}:{}", item.resource, to.as_str());
                let notif = build_headroom_notification(item, to, false);
                if let Err(err) = health_repo
                    .notify_issue_once(HEADROOM_ISSUE_TYPE, &issue_key, &notif)
                    .await
                {
                    tracing::warn!(
                        error = %err,
                        resource = %item.resource,
                        "Failed to create escalated headroom operator notification"
                    );
                }
            }
            HeadroomAlertAction::Remind { severity } => {
                // Gate in-app admin reminder on durable DB `remind_if_due` claim so leader
                // failovers never double-notify within the cooldown window.
                match system_health_repo.remind_if_due(&dedup_key, cooldown).await {
                    Ok(true) => {
                        log_headroom_breach(item, severity, true, item_pressure);
                        let notif = build_headroom_notification(item, severity, true);
                        if let Err(err) = health_repo.notify_admins(&notif).await {
                            tracing::warn!(
                                error = %err,
                                resource = %item.resource,
                                "Failed to send headroom reminder notification"
                            );
                        }
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            resource = %item.resource,
                            "Failed to check durable headroom reminder cooldown; rolling back tracker to retry next tick"
                        );
                        tracker.rollback_resource(&item.resource, snap);
                        log_headroom_breach(item, severity, true, item_pressure);
                    }
                }
            }
            HeadroomAlertAction::Resolved => {
                tracing::info!(
                    resource = %item.resource,
                    category = %item.category.as_str(),
                    utilization_pct = item.utilization_pct,
                    "Capacity headroom recovered below 75%: {}",
                    item.detail
                );
                let mut resolved_ok = true;
                for lvl in ["alert", "critical"] {
                    let issue_key = format!("{}:{lvl}", item.resource);
                    if let Err(err) = health_repo
                        .resolve_issue(HEADROOM_ISSUE_TYPE, &issue_key)
                        .await
                    {
                        tracing::warn!(
                            error = %err,
                            resource = %item.resource,
                            "Failed to resolve headroom issue tracker row"
                        );
                        resolved_ok = false;
                    }
                }
                if let Err(err) = system_health_repo.resolve_by_dedup_key(&dedup_key).await {
                    tracing::warn!(
                        error = %err,
                        resource = %item.resource,
                        "Failed to resolve headroom system health event"
                    );
                    resolved_ok = false;
                }
                if !resolved_ok {
                    tracker.rollback_resource(&item.resource, snap);
                }
            }
        }
    }
}

fn log_headroom_breach(
    item: &HeadroomItem,
    severity: HeadroomStatus,
    reminder: bool,
    lane_pressure: LanePressureContext,
) {
    let detail = format_headroom_breach_detail(item, lane_pressure);
    if severity == HeadroomStatus::Critical {
        tracing::error!(
            resource = %item.resource,
            category = %item.category.as_str(),
            status = %severity.as_str(),
            reminder,
            utilization_pct = item.utilization_pct,
            current = item.current,
            limit = item.limit,
            unit = %item.unit,
            bg_waiting = lane_pressure.background.map(|p| p.waiting),
            bg_rejected_total = lane_pressure.background.map(|p| p.rejected_total),
            bg_oldest_inflight_secs = lane_pressure.background.map(|p| p.oldest_inflight_secs),
            p0_waiting = lane_pressure.priority0.map(|p| p.waiting),
            p0_rejected_total = lane_pressure.priority0.map(|p| p.rejected_total),
            p0_oldest_inflight_secs = lane_pressure.priority0.map(|p| p.oldest_inflight_secs),
            duckdb_waiting = lane_pressure.duckdb.map(|p| p.waiting),
            duckdb_oldest_inflight_secs = lane_pressure.duckdb.map(|p| p.oldest_inflight_secs),
            remediation = %item.remediation,
            "CRITICAL capacity headroom alert (>=95%): {}",
            detail
        );
    } else {
        tracing::warn!(
            resource = %item.resource,
            category = %item.category.as_str(),
            status = %severity.as_str(),
            reminder,
            utilization_pct = item.utilization_pct,
            current = item.current,
            limit = item.limit,
            unit = %item.unit,
            bg_waiting = lane_pressure.background.map(|p| p.waiting),
            bg_rejected_total = lane_pressure.background.map(|p| p.rejected_total),
            bg_oldest_inflight_secs = lane_pressure.background.map(|p| p.oldest_inflight_secs),
            p0_waiting = lane_pressure.priority0.map(|p| p.waiting),
            p0_rejected_total = lane_pressure.priority0.map(|p| p.rejected_total),
            p0_oldest_inflight_secs = lane_pressure.priority0.map(|p| p.oldest_inflight_secs),
            duckdb_waiting = lane_pressure.duckdb.map(|p| p.waiting),
            duckdb_oldest_inflight_secs = lane_pressure.duckdb.map(|p| p.oldest_inflight_secs),
            remediation = %item.remediation,
            "Proactive capacity headroom alert (>=85%): {}",
            detail
        );
    }
}

impl AppState {
    /// Start the leader-only proactive 85% capacity headroom monitor.
    ///
    /// Periodically computes [`HeadroomReport`], updates `nano_headroom_utilization_ratio{resource=...}`
    /// Prometheus gauges, emits structured `WARN`/`ERROR` logs (automatically forwarded to Sentry),
    /// and delivers deduplicated cooldown-gated operator notifications + system-health events.
    pub fn start_headroom_monitor(&self) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        let pool = self.pool.clone();
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();

        let interval_secs = resolve_headroom_interval_secs(
            std::env::var("NANO_HEADROOM_INTERVAL_SECS").ok().as_deref(),
        );
        let cooldown_secs = resolve_headroom_cooldown_secs(
            std::env::var("NANO_HEADROOM_ALERT_COOLDOWN_SECS")
                .ok()
                .as_deref(),
        );

        tokio::spawn(async move {
            let health_repo = HealthRepository::new(pool.clone());
            let system_health_repo = SystemHealthRepository::new(pool.clone());
            let cooldown_std = Duration::from_secs(cooldown_secs);
            let mut tracker =
                HeadroomAlertTracker::new(chrono::Duration::seconds(cooldown_secs as i64));

            tracing::info!(
                interval_secs,
                cooldown_secs,
                "Proactive headroom monitor task running (warn=75%, alert=85%, critical=95%)"
            );

            // Brief startup delay so boot migrations and warmups settle before first probe.
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(Duration::from_secs(10)) => {}
            }

            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut needs_seed = true;
            let mut pg_slow_unavailable_logged = false;

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }
                if !fence.still_leader(&pool).await {
                    needs_seed = true;
                    continue;
                }

                if needs_seed {
                    match seed_tracker_from_active_events(&mut tracker, &system_health_repo).await {
                        Ok(seeded) => {
                            if seeded > 0 {
                                tracing::info!(
                                    seeded,
                                    "Seeded headroom alert tracker from active system_health_events"
                                );
                            }
                            needs_seed = false;
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                "Failed to seed headroom alert tracker from active system_health_events; will retry on next tick"
                            );
                        }
                    }
                }

                let collected = collect_headroom_snapshot(&state, None).await;
                emit_headroom_metrics(&collected.report);
                process_headroom_report_alerts(
                    &collected.report,
                    collected.hold_spool_resolutions,
                    collected.has_local_nano,
                    collected.lane_pressures,
                    &mut tracker,
                    &health_repo,
                    &system_health_repo,
                    cooldown_std,
                )
                .await;

                // Track 5 <-> Track 3 seam: periodically probe pg_stat_statements delta headroom
                // on the leader so Prometheus slow-query gauges and 15m cooldown-throttled WARN
                // logs stay live without mutating delta baselines during GET /api/system/headroom.
                match tokio::time::timeout(
                    PG_SLOW_QUERY_PROBE_TIMEOUT,
                    probe_pg_stat_statements_headroom_default(&pool),
                )
                .await
                {
                    Ok(Ok(pg_slow)) => match pg_slow.status {
                        PgSlowQueryProbeStatus::Available => {
                            pg_slow_unavailable_logged = false;
                        }
                        PgSlowQueryProbeStatus::ExtensionUnavailable
                        | PgSlowQueryProbeStatus::PermissionDenied => {
                            if !pg_slow_unavailable_logged {
                                tracing::info!(
                                    status = ?pg_slow.status,
                                    detail = pg_slow.detail.as_deref().unwrap_or(""),
                                    "PostgreSQL pg_stat_statements slow-query headroom probe unavailable; skipping until enabled"
                                );
                                pg_slow_unavailable_logged = true;
                            }
                        }
                    },
                    Ok(Err(err)) => {
                        tracing::debug!(
                            error = %err,
                            "PostgreSQL pg_stat_statements slow-query headroom probe failed"
                        );
                    }
                    Err(_) => {
                        tracing::warn!(
                            timeout_secs = PG_SLOW_QUERY_PROBE_TIMEOUT.as_secs(),
                            "PostgreSQL pg_stat_statements slow-query headroom probe timed out"
                        );
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn make_item_with_category(
        resource: &str,
        category: HeadroomCategory,
        pct: f64,
    ) -> HeadroomItem {
        HeadroomItem::from_values(
            resource,
            category,
            pct,
            100.0,
            "percent",
            format!("{resource} at {pct:.1}%"),
            "Scale capacity",
        )
        .unwrap()
    }

    fn make_item(resource: &str, pct: f64) -> HeadroomItem {
        make_item_with_category(resource, HeadroomCategory::Memory, pct)
    }

    #[test]
    fn tracker_triggers_at_85_suppresses_within_cooldown_and_reminds_after_cooldown() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        // Below 85% (Ok and Warn) never alerts.
        assert_eq!(
            tracker.evaluate(&make_item("service_process_memory_rss", 50.0), t0),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate(&make_item("service_process_memory_rss", 84.9), t0),
            HeadroomAlertAction::None
        );

        // Crossing 85% triggers immediately.
        assert_eq!(
            tracker.evaluate(&make_item("service_process_memory_rss", 85.0), t0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );

        // Repeated ticks inside 30m cooldown are suppressed (no alert storm!).
        assert_eq!(
            tracker.evaluate(
                &make_item("service_process_memory_rss", 88.0),
                t0 + chrono::Duration::minutes(5)
            ),
            HeadroomAlertAction::Suppressed
        );
        assert_eq!(
            tracker.evaluate(
                &make_item("service_process_memory_rss", 92.0),
                t0 + chrono::Duration::minutes(29)
            ),
            HeadroomAlertAction::Suppressed
        );

        // Once 30m cooldown elapses, a single reminder is emitted.
        assert_eq!(
            tracker.evaluate(
                &make_item("service_process_memory_rss", 89.0),
                t0 + chrono::Duration::minutes(30)
            ),
            HeadroomAlertAction::Remind {
                severity: HeadroomStatus::Alert
            }
        );

        // Immediately silenced again for the next 30m cooldown window.
        assert_eq!(
            tracker.evaluate(
                &make_item("service_process_memory_rss", 89.0),
                t0 + chrono::Duration::minutes(31)
            ),
            HeadroomAlertAction::Suppressed
        );
    }

    #[test]
    fn tracker_escalates_to_critical_immediately_bypassing_cooldown() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        assert_eq!(
            tracker.evaluate(&make_item("disk_nvme_data", 86.0), t0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );

        // 2 minutes later, crossing 95% escalates IMMEDIATELY despite 30m cooldown!
        assert_eq!(
            tracker.evaluate(
                &make_item("disk_nvme_data", 95.5),
                t0 + chrono::Duration::minutes(2)
            ),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical,
            }
        );

        // Subsequent critical ticks within cooldown from escalation time are suppressed.
        assert_eq!(
            tracker.evaluate(
                &make_item("disk_nvme_data", 97.0),
                t0 + chrono::Duration::minutes(5)
            ),
            HeadroomAlertAction::Suppressed
        );
    }

    #[test]
    fn tracker_hysteresis_prevents_flapping_around_85_and_resolves_below_75() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        // Breach at 85.2% -> Trigger.
        assert_eq!(
            tracker.evaluate(&make_item("duckdb_spill_bytes", 85.2), t0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );

        // Dip to 84.5% (Warn band): hysteresis keeps alert armed, NO resolve!
        assert_eq!(
            tracker.evaluate(
                &make_item("duckdb_spill_bytes", 84.5),
                t0 + chrono::Duration::minutes(1)
            ),
            HeadroomAlertAction::Suppressed
        );
        // Bounce back to 85.4%: suppressed because still within cooldown & armed!
        assert_eq!(
            tracker.evaluate(
                &make_item("duckdb_spill_bytes", 85.4),
                t0 + chrono::Duration::minutes(2)
            ),
            HeadroomAlertAction::Suppressed
        );

        // Drop cleanly below 75% (Ok) -> Resolved!
        assert_eq!(
            tracker.evaluate(
                &make_item("duckdb_spill_bytes", 70.0),
                t0 + chrono::Duration::minutes(3)
            ),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(tracker.active_count(), 0);

        // A subsequent genuine breach triggers fresh immediately.
        assert_eq!(
            tracker.evaluate(
                &make_item("duckdb_spill_bytes", 87.0),
                t0 + chrono::Duration::minutes(4)
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );
    }

    #[test]
    fn tracker_bounds_memory_at_max_tracked_resources() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        for i in 0..(MAX_TRACKED_RESOURCES + 64) {
            let item = make_item(&format!("res_{i}"), 90.0);
            let _ = tracker.evaluate(&item, t0 + chrono::Duration::seconds(i as i64));
        }
        assert!(tracker.active_count() <= MAX_TRACKED_RESOURCES);
    }

    #[test]
    fn tracker_preserves_cooldown_across_transient_probe_absence() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        assert_eq!(
            tracker.evaluate(&make_item("spool_process_memory_rss", 88.0), t0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );
        // Simulate a tick where nano/spool was restarting (only another resource evaluated).
        assert_eq!(
            tracker.evaluate(
                &make_item("pg_pool_utilization", 20.0),
                t0 + chrono::Duration::minutes(1)
            ),
            HeadroomAlertAction::None
        );
        // When nano/spool returns 2 minutes later at 88%, cooldown MUST still suppress re-trigger!
        assert_eq!(
            tracker.evaluate(
                &make_item("spool_process_memory_rss", 88.0),
                t0 + chrono::Duration::minutes(2)
            ),
            HeadroomAlertAction::Suppressed
        );
    }

    #[test]
    fn interval_and_cooldown_env_parsers_clamp_safely() {
        assert_eq!(resolve_headroom_interval_secs(None), 60);
        assert_eq!(resolve_headroom_interval_secs(Some("1")), 10);
        assert_eq!(resolve_headroom_interval_secs(Some("99999")), 3_600);
        assert_eq!(resolve_headroom_interval_secs(Some("120")), 120);

        assert_eq!(resolve_headroom_cooldown_secs(None), 1_800);
        assert_eq!(resolve_headroom_cooldown_secs(Some("5")), 60);
        assert_eq!(resolve_headroom_cooldown_secs(Some("900")), 900);
    }

    #[test]
    fn build_headroom_health_event_produces_valid_bounded_payload() {
        let item = make_item("spool_compaction_backlog", 91.5);
        let ev = build_headroom_health_event(&item, item.status, LanePressureContext::default());
        assert_eq!(ev.dedup_key, "headroom:spool_compaction_backlog");
        assert_eq!(ev.severity, HealthSeverity::High);
        assert_eq!(ev.resource_type, "headroom");
        assert!(ev.title.contains("91.5%"));
        assert!(ev.diagnostic_context.is_object());
    }

    #[test]
    fn measure_local_duckdb_spill_excludes_segments_cold_cache_and_otel_remote() {
        let scratch = tempfile::tempdir().unwrap();
        let spill_root = scratch.path().join("duckdb_spill");
        let pooled_root = scratch.path().join("duckdb_spill_pooled/lane_a");
        let cold_cache = scratch.path().join("cold_cache");
        let otel_remote = scratch.path().join("otel_remote");
        std::fs::create_dir_all(&spill_root).unwrap();
        std::fs::create_dir_all(&pooled_root).unwrap();
        std::fs::create_dir_all(&cold_cache).unwrap();
        std::fs::create_dir_all(&otel_remote).unwrap();

        // Actual DuckDB spill files (must be summed: 4096 + 2048 = 6144 bytes).
        std::fs::write(spill_root.join("exec_1.tmp"), vec![1u8; 4096]).unwrap();
        std::fs::write(pooled_root.join("pooled.tmp"), vec![2u8; 2048]).unwrap();
        // Non-spill data living under scratch_dir / data_dir (must be completely excluded!).
        std::fs::write(scratch.path().join("0001.seg"), vec![3u8; 200_000]).unwrap();
        std::fs::write(cold_cache.join("warm.parquet"), vec![4u8; 300_000]).unwrap();
        std::fs::write(otel_remote.join("trace.parquet"), vec![5u8; 400_000]).unwrap();

        assert_eq!(measure_local_duckdb_spill_bytes(&spill_root), 6144);
    }

    #[test]
    fn disk_monitor_owned_skips_nvme_postgres_clickhouse_vector_but_alerts_scratch_and_cache() {
        assert!(is_disk_monitor_owned(&make_item_with_category(
            "disk_nvme_data",
            HeadroomCategory::Disk,
            92.0
        )));
        assert!(is_disk_monitor_owned(&make_item_with_category(
            "disk_postgres",
            HeadroomCategory::Disk,
            90.0
        )));
        assert!(is_disk_monitor_owned(&make_item_with_category(
            "disk_clickhouse_default",
            HeadroomCategory::Disk,
            88.0
        )));
        assert!(is_disk_monitor_owned(&make_item_with_category(
            "disk_nanostore_nanostore",
            HeadroomCategory::Disk,
            88.0
        )));
        assert!(is_disk_monitor_owned(&make_item_with_category(
            "disk_vector_buffer_main",
            HeadroomCategory::Disk,
            88.0
        )));
        // Scratch & cache volumes are NOT covered by disk_monitor and MUST alert!
        assert!(!is_disk_monitor_owned(&make_item_with_category(
            "disk_scratch_cache",
            HeadroomCategory::Disk,
            91.0
        )));
        assert!(!is_disk_monitor_owned(&make_item_with_category(
            "disk_cache",
            HeadroomCategory::Disk,
            91.0
        )));
        // Spill & memory categories are never disk_monitor owned.
        assert!(!is_disk_monitor_owned(&make_item_with_category(
            "duckdb_spill_bytes",
            HeadroomCategory::Spill,
            95.0
        )));
    }

    #[test]
    fn tracker_requires_sustained_two_ticks_for_instantaneous_concurrency_gauges() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        // 1. Sub-second 100% burst on duckdb_heavy lane (1 tick) -> NO alert!
        let heavy_full =
            make_item_with_category("query_lane_duckdb_heavy", HeadroomCategory::QueryLanes, 100.0);
        let heavy_warn =
            make_item_with_category("query_lane_duckdb_heavy", HeadroomCategory::QueryLanes, 80.0);
        assert_eq!(tracker.evaluate(&heavy_full, t0), HeadroomAlertAction::None);
        // Dipping below 85% on tick 2 clears the streak (never paged!).
        assert_eq!(
            tracker.evaluate(&heavy_warn, t0 + chrono::Duration::minutes(1)),
            HeadroomAlertAction::None
        );
        // Another isolated 1-tick burst still does NOT alert.
        assert_eq!(
            tracker.evaluate(&heavy_full, t0 + chrono::Duration::minutes(2)),
            HeadroomAlertAction::None
        );
        // Sustained 2nd consecutive alerting tick DOES trigger!
        assert_eq!(
            tracker.evaluate(&heavy_full, t0 + chrono::Duration::minutes(3)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );

        // 2. pg_pool_utilization also requires 2 consecutive alerting ticks.
        let pg_full =
            make_item_with_category("pg_pool_utilization", HeadroomCategory::Database, 95.0);
        assert_eq!(tracker.evaluate(&pg_full, t0), HeadroomAlertAction::None);
        assert_eq!(
            tracker.evaluate(&pg_full, t0 + chrono::Duration::minutes(1)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );

        // 3. Capacity gauges (memory/spill/segments) still trigger immediately on tick 1.
        assert_eq!(
            tracker.evaluate(&make_item("service_process_memory_rss", 88.0), t0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );
    }

    #[test]
    fn tracker_seeded_from_active_events_resolves_recovered_and_suppresses_boot_error_storm() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let make_ev = |dedup_key: &str, severity: &str, last_notified: DateTime<Utc>| {
            SystemHealthEvent {
                id: uuid::Uuid::new_v4(),
                tenant_id: "default".to_string(),
                dedup_key: dedup_key.to_string(),
                category: "resource".to_string(),
                severity: severity.to_string(),
                status: "active".to_string(),
                title: "test".to_string(),
                summary: "test".to_string(),
                resource_type: "headroom".to_string(),
                resource_id: None,
                resource_name: None,
                diagnostic_context: serde_json::json!({}),
                remediation: None,
                source: "headroom_monitor".to_string(),
                occurrence_count: 1,
                first_seen_at: last_notified,
                last_seen_at: last_notified,
                last_notified_at: Some(last_notified),
                acknowledged_at: None,
                acknowledged_by: None,
                resolved_at: None,
                created_at: last_notified,
                updated_at: last_notified,
            }
        };

        let events = vec![
            // Recovered across restart -> must emit Resolved on first tick!
            make_ev(
                "headroom:duckdb_spill_bytes",
                "high",
                t0 - chrono::Duration::minutes(10),
            ),
            // Still Critical within 30m cooldown -> must be Suppressed (no boot Sentry ERROR storm!).
            make_ev(
                "headroom:service_process_memory_rss",
                "critical",
                t0 - chrono::Duration::minutes(5),
            ),
            // Was High (Alert), escalated to Critical across restart -> Escalate immediately!
            make_ev(
                "headroom:spool_compaction_backlog",
                "high",
                t0 - chrono::Duration::minutes(5),
            ),
            // Non-headroom system health event must be ignored.
            make_ev(
                "storage:disk:nvme_data",
                "critical",
                t0 - chrono::Duration::minutes(5),
            ),
        ];

        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        tracker.seed_active_from_events(&events);
        assert_eq!(tracker.active_count(), 3);

        assert_eq!(
            tracker.evaluate(&make_item("duckdb_spill_bytes", 15.0), t0),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(
            tracker.evaluate(&make_item("service_process_memory_rss", 96.0), t0),
            HeadroomAlertAction::Suppressed
        );
        assert_eq!(
            tracker.evaluate(&make_item("spool_compaction_backlog", 97.0), t0),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical,
            }
        );
    }

    #[test]
    fn multi_node_spool_url_resolution_and_worst_node_aggregation() {
        let urls = resolve_spool_health_urls_from(
            vec![
                "http://spool-1:18080".to_string(),
                "http://spool-2:18080/".to_string(),
                "http://spool-1:18080".to_string(), // duplicate deduped
            ],
            None,
            true,
        );
        assert_eq!(
            urls,
            vec![
                "http://spool-1:18080/health".to_string(),
                "http://spool-2:18080/health".to_string(),
            ]
        );
        assert!(is_loopback_url("http://127.0.0.1:18080/health"));
        assert!(is_loopback_url("http://localhost:18080/health"));
        assert!(is_loopback_url("http://[::1]:18080/health"));
        assert!(!is_loopback_url("http://spool-1:18080/health"));

        // Aggregate 3 heterogeneous nano/spool nodes:
        // - Node 1: healthy memory (25%), low disk (30%), 400 segments, 12 compaction pending
        // - Node 2: critical working-set memory (95% via working-set!), 91% disk, 500 segments, 118 pending
        // - Node 3: high spill (8 GB / 10 GB = 80%), 300 segments, 16 pending
        let n1 = SpoolHealthHeadroomPayload {
            active_segments_total: Some(400),
            l0_segments: Some(40),
            l1_segments: Some(60),
            l2_segments: Some(300),
            tombstoned_segments: Some(5),
            compaction_pending_segments: Some(12),
            process_rss_bytes: Some(1_000_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_current_bytes: Some(1_200_000_000),
            cgroup_memory_working_set_bytes: Some(1_000_000_000),
            scratch_used_bytes: Some(0),
            scratch_cap_bytes: Some(10_000_000_000),
            data_dir_disk_usage_fraction: Some(0.30),
            data_dir_total_bytes: Some(1_000_000_000_000),
            data_dir_used_bytes: Some(300_000_000_000),
        };
        let n2 = SpoolHealthHeadroomPayload {
            active_segments_total: Some(500),
            l0_segments: Some(150),
            l1_segments: Some(100),
            l2_segments: Some(250),
            tombstoned_segments: Some(10),
            compaction_pending_segments: Some(118),
            process_rss_bytes: Some(800_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_current_bytes: Some(4_300_000_000),
            cgroup_memory_working_set_bytes: Some(3_800_000_000), // 95% working-set!
            scratch_used_bytes: Some(1_000_000_000),
            scratch_cap_bytes: Some(10_000_000_000),
            data_dir_disk_usage_fraction: Some(0.91),
            data_dir_total_bytes: Some(1_000_000_000_000),
            data_dir_used_bytes: Some(910_000_000_000),
        };
        let n3 = SpoolHealthHeadroomPayload {
            active_segments_total: Some(300),
            l0_segments: Some(20),
            l1_segments: Some(80),
            l2_segments: Some(200),
            tombstoned_segments: Some(2),
            compaction_pending_segments: Some(16),
            process_rss_bytes: Some(1_600_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_current_bytes: Some(1_800_000_000),
            cgroup_memory_working_set_bytes: Some(1_600_000_000),
            scratch_used_bytes: Some(8_000_000_000), // 80% spill!
            scratch_cap_bytes: Some(10_000_000_000),
            data_dir_disk_usage_fraction: Some(0.55),
            data_dir_total_bytes: Some(1_000_000_000_000),
            data_dir_used_bytes: Some(550_000_000_000),
        };

        let agg = aggregate_spool_headroom_payloads(&[n1, n2, n3], false, 0).unwrap();
        assert_eq!(agg.node_count, 3);
        // Active segments evaluated against per-node `max_cached_segment_readers` use the
        // worst node (Node 2 = 500) so healthy multi-node clusters never false-alert, while
        // cluster-wide totals remain tracked for diagnostics.
        assert_eq!(agg.payload.active_segments_total, Some(500));
        assert_eq!(agg.payload.l0_segments, Some(150));
        assert_eq!(agg.payload.l1_segments, Some(100));
        assert_eq!(agg.payload.l2_segments, Some(250));
        assert_eq!(agg.payload.tombstoned_segments, Some(10));
        assert_eq!(agg.cluster_active_segments_total, 1_200);
        assert_eq!(agg.cluster_l0_segments, 210);
        assert_eq!(agg.cluster_l1_segments, 240);
        assert_eq!(agg.cluster_l2_segments, 750);
        assert_eq!(agg.cluster_tombstoned_segments, 17);
        // Compaction backlog uses worst node (118) while tracking cluster sum (146).
        assert_eq!(agg.payload.compaction_pending_segments, Some(118));
        assert_eq!(agg.total_compaction_pending_segments, 146);
        // Worst memory node is Node 2 (working-set 3.8 GB / 4 GB = 95%).
        assert_eq!(agg.payload.cgroup_memory_working_set_bytes, Some(3_800_000_000));
        // Worst NVMe disk node is Node 2 (91%).
        assert_eq!(agg.payload.data_dir_used_bytes, Some(910_000_000_000));
        // Worst spill node is Node 3 (8 GB / 10 GB).
        assert_eq!(agg.payload.scratch_used_bytes, Some(8_000_000_000));

        // Healthy 4-node cluster with 500 segments/node (2,000 cluster total) must stay Ok
        // (500 / 2,048 = 24.41%), NOT false-Critical (2,000 / 2,048 = 97.66%)!
        let healthy_node = SpoolHealthHeadroomPayload {
            active_segments_total: Some(500),
            l0_segments: Some(50),
            l1_segments: Some(100),
            l2_segments: Some(350),
            ..SpoolHealthHeadroomPayload::default()
        };
        let healthy_4 = aggregate_spool_headroom_payloads(
            &[
                healthy_node.clone(),
                healthy_node.clone(),
                healthy_node.clone(),
                healthy_node,
            ],
            false,
            0,
        )
        .unwrap();
        assert_eq!(healthy_4.payload.active_segments_total, Some(500));
        assert_eq!(healthy_4.cluster_active_segments_total, 2_000);
        let report_4 = build_headroom_report(
            &HeadroomInputs {
                spool_segments: Some(SpoolSegmentsInput {
                    active_segments_total: healthy_4.payload.active_segments_total.unwrap_or(0),
                    l0_segments: healthy_4.payload.l0_segments.unwrap_or(0),
                    l1_segments: healthy_4.payload.l1_segments.unwrap_or(0),
                    l2_segments: healthy_4.payload.l2_segments.unwrap_or(0),
                    tombstoned_segments: healthy_4.payload.tombstoned_segments.unwrap_or(0),
                    compaction_pending_segments: healthy_4
                        .payload
                        .compaction_pending_segments
                        .unwrap_or(0),
                    max_cached_segment_readers: 2_048,
                    open_reader_fds: None,
                    max_open_reader_fds: 512,
                    compaction_backlog_cap: 128,
                }),
                ..HeadroomInputs::default()
            },
            Utc::now(),
        );
        let seg_item = report_4
            .items
            .iter()
            .find(|i| i.resource == "spool_active_segments")
            .unwrap();
        assert_eq!(seg_item.status, HeadroomStatus::Ok);
        assert!((seg_item.utilization_pct - 24.41).abs() < 0.05);
    }

    #[test]
    fn remote_spool_spill_recovers_to_zero_and_resolves_while_loopback_dedups() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let cap = 10_000_000_000u64;

        // 1. Loopback nano/spool alongside local_nano is deduplicated by topology.
        let loopback_agg = aggregate_spool_headroom_payloads(
            &[SpoolHealthHeadroomPayload {
                scratch_used_bytes: Some(9_000_000_000),
                scratch_cap_bytes: Some(cap),
                ..SpoolHealthHeadroomPayload::default()
            }],
            true,
            0,
        )
        .unwrap();
        assert!(build_spool_spill_input(&loopback_agg, true, cap).is_none());

        // 2. Remote nano/spool (`all_loopback = false`) alongside local_nano triggers at 90%,
        //    then emits 0 / cap (`0.0%` Ok) upon recovery so tracker emits Resolved (and
        //    Prometheus gauge resets to 0.0 instead of freezing at 0.90!).
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        let remote_hot = aggregate_spool_headroom_payloads(
            &[SpoolHealthHeadroomPayload {
                scratch_used_bytes: Some(9_000_000_000),
                scratch_cap_bytes: Some(cap),
                ..SpoolHealthHeadroomPayload::default()
            }],
            false,
            0,
        )
        .unwrap();
        let hot_input = build_spool_spill_input(&remote_hot, true, cap).unwrap();
        assert_eq!(hot_input.resource, "spool_scratch_spill_bytes");
        let hot_report = build_headroom_report(
            &HeadroomInputs {
                spills: vec![hot_input],
                ..HeadroomInputs::default()
            },
            t0,
        );
        assert_eq!(
            tracker.evaluate(&hot_report.items[0], t0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );

        let remote_recovered = aggregate_spool_headroom_payloads(
            &[SpoolHealthHeadroomPayload {
                scratch_used_bytes: Some(0),
                scratch_cap_bytes: Some(cap),
                ..SpoolHealthHeadroomPayload::default()
            }],
            false,
            0,
        )
        .unwrap();
        let rec_input = build_spool_spill_input(&remote_recovered, true, cap)
            .expect("remote spool spill at 0 bytes must still emit so alerts resolve and gauges reset");
        assert_eq!(rec_input.resource, "spool_scratch_spill_bytes");
        assert_eq!(rec_input.used_bytes, 0);
        let rec_report = build_headroom_report(
            &HeadroomInputs {
                spills: vec![rec_input],
                ..HeadroomInputs::default()
            },
            t0 + chrono::Duration::minutes(1),
        );
        assert_eq!(rec_report.items[0].utilization_pct, 0.0);
        assert_eq!(rec_report.items[0].status, HeadroomStatus::Ok);
        assert_eq!(
            tracker.evaluate(&rec_report.items[0], t0 + chrono::Duration::minutes(1)),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(tracker.active_count(), 0);
    }

    #[test]
    fn tracker_never_alerts_on_informational_lru_cache_resources() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        // Even if manually constructed at 100% Critical, bounded LRU cache gauges never alert.
        let full_fds =
            make_item_with_category("spool_open_reader_fds", HeadroomCategory::Segments, 100.0);
        let full_segs =
            make_item_with_category("spool_active_segments", HeadroomCategory::Segments, 100.0);
        assert_eq!(tracker.evaluate(&full_fds, t0), HeadroomAlertAction::None);
        assert_eq!(tracker.evaluate(&full_segs, t0), HeadroomAlertAction::None);
        assert_eq!(tracker.active_count(), 0);

        // Actionable compaction backlog still alerts after 2 consecutive alerting ticks
        // (hysteresis filters out single-tick transient bursts).
        let backlog = make_item_with_category(
            "spool_compaction_backlog",
            HeadroomCategory::Compaction,
            90.0,
        );
        assert_eq!(tracker.evaluate(&backlog, t0), HeadroomAlertAction::None);
        assert_eq!(
            tracker.evaluate(&backlog, t0 + chrono::Duration::minutes(1)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );
    }

    #[test]
    fn tracker_requires_two_consecutive_ticks_for_compaction_backlog_hysteresis() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        let crit = make_item_with_category(
            "spool_compaction_backlog",
            HeadroomCategory::Compaction,
            100.0,
        );
        let warn = make_item_with_category(
            "spool_compaction_backlog",
            HeadroomCategory::Compaction,
            80.0,
        );
        assert_eq!(required_consecutive_ticks(&crit), 2);
        // Single transient 100% spike does NOT trigger Sentry Critical.
        assert_eq!(tracker.evaluate(&crit, t0), HeadroomAlertAction::None);
        // Dropping below 85% clears the streak cleanly.
        assert_eq!(
            tracker.evaluate(&warn, t0 + chrono::Duration::minutes(1)),
            HeadroomAlertAction::None
        );
        // Another isolated 1-tick spike still does not fire.
        assert_eq!(
            tracker.evaluate(&crit, t0 + chrono::Duration::minutes(2)),
            HeadroomAlertAction::None
        );
        // Two consecutive alerting ticks DO fire Critical.
        assert_eq!(
            tracker.evaluate(&crit, t0 + chrono::Duration::minutes(3)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );
    }

    #[test]
    fn tracker_requires_three_consecutive_ticks_for_small_background_query_lanes() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        let mut bg_small = make_item_with_category(
            "query_lane_background",
            HeadroomCategory::QueryLanes,
            100.0,
        );
        bg_small.current = 2.0;
        bg_small.limit = 2.0;
        assert_eq!(required_consecutive_ticks(&bg_small), 3);

        // Larger lanes (>= 3 slots) and interactive lane still alert at 2 ticks.
        let mut bg_large = bg_small.clone();
        bg_large.current = 4.0;
        bg_large.limit = 4.0;
        assert_eq!(required_consecutive_ticks(&bg_large), 2);

        let mut interactive_small = make_item_with_category(
            "query_lane_interactive",
            HeadroomCategory::QueryLanes,
            100.0,
        );
        interactive_small.current = 2.0;
        interactive_small.limit = 2.0;
        assert_eq!(required_consecutive_ticks(&interactive_small), 2);

        // 2 consecutive ticks on small background lane do NOT trigger; 3rd consecutive tick DOES.
        assert_eq!(tracker.evaluate(&bg_small, t0), HeadroomAlertAction::None);
        assert_eq!(
            tracker.evaluate(&bg_small, t0 + chrono::Duration::minutes(1)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate(&bg_small, t0 + chrono::Duration::minutes(2)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );
    }

    #[test]
    fn unreachable_worst_spool_node_holds_active_critical_alert_without_false_resolve() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        let hot_node = SpoolHealthHeadroomPayload {
            process_rss_bytes: Some(3_880_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_working_set_bytes: Some(3_880_000_000), // 97% Critical!
            ..SpoolHealthHeadroomPayload::default()
        };
        let cool_node = SpoolHealthHeadroomPayload {
            process_rss_bytes: Some(800_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_working_set_bytes: Some(800_000_000), // 20% Ok
            ..SpoolHealthHeadroomPayload::default()
        };
        let recovered_node = SpoolHealthHeadroomPayload {
            process_rss_bytes: Some(1_600_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_working_set_bytes: Some(1_600_000_000), // 40% Ok
            ..SpoolHealthHeadroomPayload::default()
        };

        let eval_mem = |agg: &AggregatedSpoolHeadroom, now: DateTime<Utc>, tr: &mut HeadroomAlertTracker| {
            let report = build_headroom_report(
                &HeadroomInputs {
                    spool_memory: Some(ProcessMemorySample {
                        rss_bytes: agg.payload.process_rss_bytes,
                        cgroup_limit_bytes: agg.payload.cgroup_memory_limit_bytes,
                        cgroup_current_bytes: agg.payload.cgroup_memory_current_bytes,
                        cgroup_working_set_bytes: agg.payload.cgroup_memory_working_set_bytes,
                    }),
                    ..HeadroomInputs::default()
                },
                now,
            );
            let item = &report.items[0];
            let hold = agg.unreachable_nodes > 0 && is_spool_probe_resource(&item.resource, true);
            tr.evaluate_with_options(item, now, hold)
        };

        // Tick 1: [97%, 20%], 0 unreachable -> Critical Trigger!
        let agg1 = aggregate_spool_headroom_payloads(&[hot_node.clone(), cool_node.clone()], false, 0)
            .unwrap();
        assert_eq!(
            eval_mem(&agg1, t0, &mut tracker),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );

        // Tick 2: [timeout, 20%], 1 unreachable -> MUST NOT emit Resolved!
        let agg2 = aggregate_spool_headroom_payloads(&[cool_node.clone()], false, 1).unwrap();
        assert_eq!(agg2.unreachable_nodes, 1);
        assert_eq!(
            eval_mem(&agg2, t0 + chrono::Duration::minutes(1), &mut tracker),
            HeadroomAlertAction::Suppressed
        );
        assert_eq!(tracker.active_count(), 1);

        // Tick 3: [97%, 20%] returns within cooldown -> Suppressed (no duplicate Critical storm!).
        let agg3 = aggregate_spool_headroom_payloads(&[hot_node, cool_node.clone()], false, 0)
            .unwrap();
        assert_eq!(
            eval_mem(&agg3, t0 + chrono::Duration::minutes(2), &mut tracker),
            HeadroomAlertAction::Suppressed
        );

        // Tick 4: [40%, 20%], 0 unreachable -> cleanly emits Resolved!
        let agg4 =
            aggregate_spool_headroom_payloads(&[recovered_node, cool_node], false, 0).unwrap();
        assert_eq!(
            eval_mem(&agg4, t0 + chrono::Duration::minutes(3), &mut tracker),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(tracker.active_count(), 0);
    }

    #[test]
    fn remote_spool_nvme_disk_emits_distinct_alertable_disk_spool_nvme_data() {
        let hot_disk = SpoolHealthHeadroomPayload {
            data_dir_total_bytes: Some(1_000_000_000_000),
            data_dir_used_bytes: Some(920_000_000_000), // 92% Alert!
            data_dir_disk_usage_fraction: Some(0.92),
            ..SpoolHealthHeadroomPayload::default()
        };
        let cool_disk = SpoolHealthHeadroomPayload {
            data_dir_total_bytes: Some(1_000_000_000_000),
            data_dir_used_bytes: Some(300_000_000_000), // 30% Ok
            data_dir_disk_usage_fraction: Some(0.30),
            ..SpoolHealthHeadroomPayload::default()
        };

        // 1. Single-host Docker Compose (`http://nano-spool:18080`, NOT loopback!) sharing
        //    the local NVMe mount WITH live local segments (`manifest_summary.0 > 0`, 1 node):
        //    must NOT emit duplicate `disk_spool_nvme_data` (`start_nano_health_scheduler` owns it!).
        let compose_shares = local_shares_spool_nvme(
            "/var/lib/nanostore",
            Some((920_000_000_000, 1_000_000_000_000)),
            Some((42, 10, 12, 20, 0, 0)),
        );
        assert!(compose_shares);
        let compose_agg =
            aggregate_spool_headroom_payloads(&[hot_disk.clone()], false, 0).unwrap();
        assert!(build_spool_nvme_disk_input(&compose_agg, compose_shares).is_none());

        // 2. Split Helm deployment (1 remote `nano/spool` node + writable non-placeholder `jobs`
        //    cache dir `/var/cache/nanostore` with `manifest_summary = None` or `0` local segments):
        //    MUST NOT classify cache dir as shared -> MUST emit alertable `disk_spool_nvme_data`!
        let helm_none = local_shares_spool_nvme(
            "/var/cache/nanostore",
            Some((10_000_000_000, 100_000_000_000)),
            None,
        );
        let helm_zero = local_shares_spool_nvme(
            "/var/cache/nanostore",
            Some((10_000_000_000, 100_000_000_000)),
            Some((0, 0, 0, 0, 0, 0)),
        );
        assert!(!helm_none);
        assert!(!helm_zero);
        let single_remote = build_spool_nvme_disk_input(&compose_agg, helm_none)
            .expect("split Helm remote nano/spool with empty local cache dir must emit disk_spool_nvme_data");
        assert_eq!(single_remote.name, "spool_nvme_data");
        assert!(build_spool_nvme_disk_input(&compose_agg, helm_zero).is_some());

        // 3. Multi-node cluster (2+ nodes) ALWAYS emits alertable `disk_spool_nvme_data`
        //    even when `jobs` has a local NVMe mount!
        let multi_agg =
            aggregate_spool_headroom_payloads(&[hot_disk.clone(), cool_disk], false, 0).unwrap();
        let disk_input = build_spool_nvme_disk_input(&multi_agg, true)
            .expect("multi-node nano/spool NVMe disk must emit disk_spool_nvme_data");
        assert_eq!(disk_input.name, "spool_nvme_data");

        let report = build_headroom_report(
            &HeadroomInputs {
                disks: vec![disk_input],
                ..HeadroomInputs::default()
            },
            Utc::now(),
        );
        let item = &report.items[0];
        assert_eq!(item.resource, "disk_spool_nvme_data");
        assert_eq!(item.status, HeadroomStatus::Alert);
        // Remote nano/spool NVMe disk is NOT muted by disk_monitor ownership!
        assert!(!is_disk_monitor_owned(item));
        assert!(is_spool_probe_resource(&item.resource, true));

        // 4. Loopback single-node alongside local NVMe disk also stays deduplicated.
        let loopback_agg = aggregate_spool_headroom_payloads(&[hot_disk], true, 0).unwrap();
        assert!(build_spool_nvme_disk_input(&loopback_agg, true).is_none());
    }

    #[test]
    fn resolve_spool_telemetry_token_follows_precedence() {
        assert_eq!(
            resolve_spool_telemetry_token_from(Some("ctrl"), Some("alias")),
            Some("ctrl".to_string())
        );
        assert_eq!(
            resolve_spool_telemetry_token_from(Some("  "), Some("alias")),
            Some("alias".to_string())
        );
        assert_eq!(resolve_spool_telemetry_token_from(None, None), None);
    }

    #[test]
    fn tracker_rollback_retries_failed_pg_publish_escalate_and_resolve_on_next_tick() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        // 1. 2-tick pg_pool_utilization saturates PG on tick 2 -> publish fails -> rollback!
        let pg_crit =
            make_item_with_category("pg_pool_utilization", HeadroomCategory::Database, 96.0);
        let pg_ok =
            make_item_with_category("pg_pool_utilization", HeadroomCategory::Database, 20.0);
        assert_eq!(tracker.evaluate(&pg_crit, t0), HeadroomAlertAction::None); // streak = 1

        let snap_trigger = tracker.snapshot_resource(&pg_crit.resource);
        assert_eq!(
            tracker.evaluate(&pg_crit, t0 + chrono::Duration::minutes(1)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );
        // Simulate PG pool timeout on publish -> rollback restores streak=1 & removes active!
        tracker.rollback_resource(&pg_crit.resource, snap_trigger);
        assert_eq!(tracker.active_count(), 0);

        // Next tick retries Trigger immediately (no silent suppression, no extra 2-tick wait!).
        assert_eq!(
            tracker.evaluate(&pg_crit, t0 + chrono::Duration::minutes(2)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );
        assert_eq!(tracker.active_count(), 1);

        // 2. Simulate failed PG resolve_by_dedup_key -> rollback keeps alert active & retries!
        let snap_resolve = tracker.snapshot_resource(&pg_ok.resource);
        assert_eq!(
            tracker.evaluate(&pg_ok, t0 + chrono::Duration::minutes(3)),
            HeadroomAlertAction::Resolved
        );
        tracker.rollback_resource(&pg_ok.resource, snap_resolve);
        assert_eq!(tracker.active_count(), 1);
        assert_eq!(
            tracker.evaluate(&pg_ok, t0 + chrono::Duration::minutes(4)),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(tracker.active_count(), 0);

        // 3. Simulate failed PG publish on Alert -> Critical escalation -> retries Escalate!
        let mem_alert = make_item("service_process_memory_rss", 88.0);
        let mem_crit = make_item("service_process_memory_rss", 97.0);
        assert_eq!(
            tracker.evaluate(&mem_alert, t0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );
        let snap_esc = tracker.snapshot_resource(&mem_crit.resource);
        assert_eq!(
            tracker.evaluate(&mem_crit, t0 + chrono::Duration::minutes(1)),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            }
        );
        tracker.rollback_resource(&mem_crit.resource, snap_esc);
        assert_eq!(
            tracker.evaluate(&mem_crit, t0 + chrono::Duration::minutes(2)),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            }
        );
    }

    #[test]
    fn omitted_telemetry_200_ok_during_token_rotation_holds_critical_without_false_resolve() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));

        // 1. Minimal 200 OK `/health` with headroom fields omitted (unauthenticated / rotated token / N-1).
        let omitted: SpoolHealthHeadroomPayload =
            serde_json::from_str(r#"{"status":"ok","ready":true}"#).unwrap();
        assert!(!omitted.has_headroom_telemetry());
        // All-omitted cluster yields None (never all-zero fake healthy payload!).
        assert!(aggregate_spool_headroom_payloads(&[omitted.clone()], false, 0).is_none());

        // 2. Authorized empty node explicitly reports 0 segments -> has_headroom_telemetry() == true!
        let auth_empty: SpoolHealthHeadroomPayload = serde_json::from_str(
            r#"{"status":"ok","ready":true,"active_segments_total":0,"compaction_pending_segments":0}"#,
        )
        .unwrap();
        assert!(auth_empty.has_headroom_telemetry());
        let empty_agg = aggregate_spool_headroom_payloads(&[auth_empty], false, 0).unwrap();
        assert_eq!(empty_agg.unreachable_nodes, 0);
        assert_eq!(empty_agg.payload.active_segments_total, Some(0));
        assert_eq!(empty_agg.payload.compaction_pending_segments, Some(0));

        // 3. 2-node cluster: [Node 1 (97% RAM + 120 compaction pending), Node 2 (20% RAM + 0 pending)]
        //    -> Node 1 rotates token so its /health returns 200 OK with omitted telemetry.
        //    Both active Critical/Alert spool alerts MUST be held (Suppressed), never falsely Resolved!
        let hot_node = SpoolHealthHeadroomPayload {
            active_segments_total: Some(500),
            compaction_pending_segments: Some(120), // 93.75% Alert vs 128
            process_rss_bytes: Some(3_880_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_working_set_bytes: Some(3_880_000_000), // 97% Critical
            ..SpoolHealthHeadroomPayload::default()
        };
        let cool_node = SpoolHealthHeadroomPayload {
            active_segments_total: Some(100),
            compaction_pending_segments: Some(0),
            process_rss_bytes: Some(800_000_000),
            cgroup_memory_limit_bytes: Some(4_000_000_000),
            cgroup_memory_working_set_bytes: Some(800_000_000), // 20% Ok
            ..SpoolHealthHeadroomPayload::default()
        };

        let eval_all = |agg: &AggregatedSpoolHeadroom, now: DateTime<Utc>, tr: &mut HeadroomAlertTracker| {
            let report = build_headroom_report(
                &HeadroomInputs {
                    spool_memory: Some(ProcessMemorySample {
                        rss_bytes: agg.payload.process_rss_bytes,
                        cgroup_limit_bytes: agg.payload.cgroup_memory_limit_bytes,
                        cgroup_current_bytes: agg.payload.cgroup_memory_current_bytes,
                        cgroup_working_set_bytes: agg.payload.cgroup_memory_working_set_bytes,
                    }),
                    spool_segments: Some(SpoolSegmentsInput {
                        active_segments_total: agg.payload.active_segments_total.unwrap_or(0),
                        l0_segments: agg.payload.l0_segments.unwrap_or(0),
                        l1_segments: agg.payload.l1_segments.unwrap_or(0),
                        l2_segments: agg.payload.l2_segments.unwrap_or(0),
                        tombstoned_segments: agg.payload.tombstoned_segments.unwrap_or(0),
                        compaction_pending_segments: agg
                            .payload
                            .compaction_pending_segments
                            .unwrap_or(0),
                        max_cached_segment_readers: 2_048,
                        open_reader_fds: None,
                        max_open_reader_fds: 512,
                        compaction_backlog_cap: 128,
                    }),
                    ..HeadroomInputs::default()
                },
                now,
            );
            let hold = agg.unreachable_nodes > 0;
            let mem_item = report
                .items
                .iter()
                .find(|i| i.resource == "spool_process_memory_rss")
                .unwrap();
            let comp_item = report
                .items
                .iter()
                .find(|i| i.resource == "spool_compaction_backlog")
                .unwrap();
            (
                tr.evaluate_with_options(mem_item, now, hold && is_spool_probe_resource(&mem_item.resource, false)),
                tr.evaluate_with_options(comp_item, now, hold && is_spool_probe_resource(&comp_item.resource, false)),
            )
        };

        // Tick 1: both nodes answer -> Critical OOM triggers immediately; compaction backlog starts
        // its 2-tick sustained streak.
        let agg1 = aggregate_spool_headroom_payloads(&[hot_node, cool_node.clone()], false, 0)
            .unwrap();
        assert_eq!(agg1.unreachable_nodes, 0);
        assert_eq!(
            eval_all(&agg1, t0, &mut tracker),
            (
                HeadroomAlertAction::Trigger {
                    severity: HeadroomStatus::Critical
                },
                HeadroomAlertAction::None,
            )
        );
        // Tick 2: sustained compaction backlog now triggers Alert (OOM suppressed inside cooldown).
        assert_eq!(
            eval_all(&agg1, t0 + chrono::Duration::minutes(1), &mut tracker),
            (
                HeadroomAlertAction::Suppressed,
                HeadroomAlertAction::Trigger {
                    severity: HeadroomStatus::Alert
                },
            )
        );

        // Tick 3: Node 1 returns 200 OK with omitted telemetry -> unreachable_nodes == 1 -> BOTH HELD!
        let agg2 = aggregate_spool_headroom_payloads(&[omitted, cool_node], false, 0).unwrap();
        assert_eq!(agg2.node_count, 1);
        assert_eq!(agg2.unreachable_nodes, 1);
        assert_eq!(
            eval_all(&agg2, t0 + chrono::Duration::minutes(2), &mut tracker),
            (
                HeadroomAlertAction::Suppressed,
                HeadroomAlertAction::Suppressed,
            )
        );
        assert_eq!(tracker.active_count(), 2);
    }

    #[test]
    fn lane_headroom_snapshot_maps_all_priority_and_duckdb_lanes() {
        use nanosiem_search::nano_ocsf::LaneStatusSnapshot;
        use nanosiem_search::LaneHeadroomSnapshot;

        let snap = LaneHeadroomSnapshot {
            priority0: LaneStatusSnapshot {
                lane: "priority0".to_string(),
                inflight: 2,
                capacity: 4,
                waiting: 0,
                utilization_pct: 50.0,
                admitted_total: 120,
                rejected_total: 0,
                peak_inflight: 3,
            },
            interactive: LaneStatusSnapshot {
                lane: "interactive".to_string(),
                inflight: 7,
                capacity: 8,
                waiting: 1,
                utilization_pct: 87.5,
                admitted_total: 500,
                rejected_total: 3,
                peak_inflight: 8,
            },
            background: LaneStatusSnapshot {
                lane: "background".to_string(),
                inflight: 1,
                capacity: 2,
                waiting: 0,
                utilization_pct: 50.0,
                admitted_total: 40,
                rejected_total: 1,
                peak_inflight: 2,
            },
            priority0_duckdb_inflight: 1,
            priority0_duckdb_capacity: 2,
            priority0_duckdb_waiting: 0,
            priority0_duckdb_oldest_inflight_secs: 0,
            interactive_duckdb_inflight: 2,
            interactive_duckdb_capacity: 2,
            interactive_duckdb_waiting: 0,
            interactive_duckdb_oldest_inflight_secs: 0,
            background_duckdb_inflight: 0,
            background_duckdb_capacity: 1,
            background_duckdb_waiting: 0,
            background_duckdb_oldest_inflight_secs: 0,
            elevation_denied_total: 4,
        };

        let mapped = query_lanes_from_lane_headroom_snapshot(&snap);
        assert_eq!(mapped.len(), 6);
        let by_name: HashMap<String, QueryLaneSnapshot> =
            mapped.into_iter().map(|l| (l.lane.clone(), l)).collect();

        assert_eq!(by_name["priority0"].in_flight, 2);
        assert_eq!(by_name["priority0"].capacity, 4);
        assert_eq!(by_name["interactive"].in_flight, 7);
        assert_eq!(by_name["interactive"].rejected_total, 3);
        assert_eq!(by_name["background"].rejected_total, 1);
        assert_eq!(by_name["duckdb_priority0"].in_flight, 1);
        assert_eq!(by_name["duckdb_priority0"].capacity, 2);
        assert_eq!(by_name["duckdb_interactive"].in_flight, 2);
        assert_eq!(by_name["duckdb_heavy"].capacity, 1);

        let report = build_headroom_report(
            &HeadroomInputs {
                query_lanes: by_name.into_values().collect(),
                ..HeadroomInputs::default()
            },
            Utc::now(),
        );
        let p0 = report
            .items
            .iter()
            .find(|i| i.resource == "query_lane_priority0")
            .expect("query_lane_priority0 item");
        assert_eq!(p0.status, HeadroomStatus::Ok);
        let inter = report
            .items
            .iter()
            .find(|i| i.resource == "query_lane_interactive")
            .expect("query_lane_interactive item");
        assert_eq!(inter.status, HeadroomStatus::Alert);
        assert!(inter.detail.contains("3 rejected total"));
    }

    #[test]
    fn reliability_headroom_notes_surface_active_track4_conditions_without_noise_when_clean() {
        let mut notes = Vec::new();
        let clean = ReliabilityStatusSnapshot {
            open_auth_circuits: 0,
            feed_format_regressions: 0,
            stale_or_failing_feeds: 0,
            expiring_or_expired_credentials: 0,
            conditions: Vec::new(),
        };
        append_reliability_headroom_notes(&clean, &mut notes);
        assert!(notes.is_empty());

        let active = ReliabilityStatusSnapshot {
            open_auth_circuits: 2,
            feed_format_regressions: 1,
            stale_or_failing_feeds: 3,
            expiring_or_expired_credentials: 1,
            conditions: Vec::new(),
        };
        append_reliability_headroom_notes(&active, &mut notes);
        assert_eq!(notes.len(), 4);
        assert!(notes[0].contains("2 open authentication circuit breaker(s)"));
        assert!(notes[1].contains("1 enrichment feed format regression(s)"));
        assert!(notes[2].contains("3 stale or failing enrichment/rule feed(s)"));
        assert!(notes[3].contains("1 expiring or expired credential(s)"));
    }

    #[test]
    fn best_effort_background_lane_ignores_healthy_full_utilization_but_alerts_on_pressure_or_stuck_slot() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 26, 8, 0, 0).unwrap();
        let bg_full = HeadroomItem::from_values(
            "query_lane_background",
            HeadroomCategory::QueryLanes,
            2.0,
            2.0,
            "slots",
            "Query lane 'background' has 2/2 concurrent slots in flight",
            "Inspect background jobs",
        )
        .unwrap();
        assert_eq!(bg_full.status, HeadroomStatus::Critical);

        // 1. Healthy 2/2 throughput (waiting == 0, rejected_total flat, jobs turning over in 12s)
        //    MUST NEVER page Sentry across 10 consecutive ticks.
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let healthy = BackgroundLanePressure {
            waiting: 0,
            rejected_total: 0,
            oldest_inflight_secs: 12,
            stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
        };
        for tick in 0..10 {
            let act = tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(tick),
                false,
                Some(healthy),
            );
            assert_eq!(
                act,
                HeadroomAlertAction::None,
                "healthy 2/2 best-effort background throughput must not alert on tick {tick}"
            );
        }
        assert_eq!(tracker.active_count(), 0);

        // 2. Real queue pressure (`waiting > 0`) for 3 consecutive ticks DOES trigger Critical,
        //    and cleanly resolves once queue pressure clears even if 2/2 slots remain busy.
        let queued = BackgroundLanePressure {
            waiting: 3,
            rejected_total: 0,
            oldest_inflight_secs: 20,
            stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
        };
        assert_eq!(
            tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(11),
                false,
                Some(queued),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(12),
                false,
                Some(queued),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(13),
                false,
                Some(queued),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );
        // Once waiting drains back to 0 and slots are turning over cleanly, resolve immediately.
        assert_eq!(
            tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(14),
                false,
                Some(healthy),
            ),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(tracker.active_count(), 0);

        // 3. Sustained new admission rejections (`rejected_total` incrementing each tick) trigger Critical,
        //    and a single historical rejection does NOT stay stuck alerting forever once flat.
        let mut rej_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        for (i, rej) in [1u64, 2, 3].into_iter().enumerate() {
            let act = rej_tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(i as i64),
                false,
                Some(BackgroundLanePressure {
                    waiting: 0,
                    rejected_total: rej,
                    oldest_inflight_secs: 15,
                    stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
                }),
            );
            if i < 2 {
                assert_eq!(act, HeadroomAlertAction::None);
            } else {
                assert_eq!(
                    act,
                    HeadroomAlertAction::Trigger {
                        severity: HeadroomStatus::Critical
                    }
                );
            }
        }
        // Rejections stop incrementing (stays at 3) and slots are healthy -> resolves cleanly.
        assert_eq!(
            rej_tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(4),
                false,
                Some(BackgroundLanePressure {
                    waiting: 0,
                    rejected_total: 3,
                    oldest_inflight_secs: 10,
                    stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
                }),
            ),
            HeadroomAlertAction::Resolved
        );

        // 4. Stuck / leaked permit (`oldest_inflight_secs >= BACKGROUND_STUCK_SLOT_SECS`, even with
        //    `waiting == 0` and `rejected_total == 0`) MUST trigger Critical!
        let mut stuck_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let stuck = BackgroundLanePressure {
            waiting: 0,
            rejected_total: 0,
            oldest_inflight_secs: BACKGROUND_STUCK_SLOT_SECS,
            stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
        };
        assert_eq!(
            stuck_tracker.evaluate_with_background_pressure(&bg_full, t0, false, Some(stuck)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            stuck_tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(1),
                false,
                Some(stuck),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            stuck_tracker.evaluate_with_background_pressure(
                &bg_full,
                t0 + chrono::Duration::minutes(2),
                false,
                Some(stuck),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );

        // 5. Dropping from active Critical into Warn (e.g. 3/4 = 75%) with healthy zero-queue
        //    pressure must also resolve monotonically (never stuck in Warn hysteresis).
        let bg_warn = HeadroomItem::from_values(
            "query_lane_background",
            HeadroomCategory::QueryLanes,
            3.0,
            4.0,
            "slots",
            "Query lane 'background' has 3/4 concurrent slots in flight",
            "Inspect background jobs",
        )
        .unwrap();
        assert_eq!(bg_warn.status, HeadroomStatus::Warn);
        assert_eq!(
            stuck_tracker.evaluate_with_background_pressure(
                &bg_warn,
                t0 + chrono::Duration::minutes(3),
                false,
                Some(healthy),
            ),
            HeadroomAlertAction::Resolved
        );

        // 6. Partial-slot leaked permit (`1/2 = 50%` Ok, held for 4 hours) MUST alert (`Alert`)
        //    after 3 ticks, and raising the configured background timeout (e.g. 600s) prevents
        //    false stuck-slot alerts for legitimate 400s jobs!
        assert_eq!(resolve_background_stuck_slot_secs(60), BACKGROUND_STUCK_SLOT_SECS);
        assert_eq!(resolve_background_stuck_slot_secs(600), 600);
        let bg_half = HeadroomItem::from_values(
            "query_lane_background",
            HeadroomCategory::QueryLanes,
            1.0,
            2.0,
            "slots",
            "Query lane 'background' has 1/2 concurrent slots in flight",
            "Inspect background jobs",
        )
        .unwrap();
        assert_eq!(bg_half.status, HeadroomStatus::Ok);
        let mut partial_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let leaked_4h = BackgroundLanePressure {
            waiting: 0,
            rejected_total: 0,
            oldest_inflight_secs: 4 * 3600,
            stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
        };
        assert_eq!(
            partial_tracker.evaluate_with_background_pressure(&bg_half, t0, false, Some(leaked_4h)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            partial_tracker.evaluate_with_background_pressure(
                &bg_half,
                t0 + chrono::Duration::minutes(1),
                false,
                Some(leaked_4h),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            partial_tracker.evaluate_with_background_pressure(
                &bg_half,
                t0 + chrono::Duration::minutes(2),
                false,
                Some(leaked_4h),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "single leaked slot at 1/2 (50% Ok) for 4 hours must trigger Alert"
        );
        // Health event for partial-slot stuck permit carries `High` (Alert), NOT `Informational`!
        let partial_ev = build_headroom_health_event(
            &bg_half,
            HeadroomStatus::Alert,
            LanePressureContext {
                background: Some(leaked_4h),
                ..LanePressureContext::default()
            },
        );
        assert_eq!(partial_ev.severity, HealthSeverity::High);
        // Once the leaked slot finally unwinds, alert resolves cleanly.
        assert_eq!(
            partial_tracker.evaluate_with_background_pressure(
                &bg_half,
                t0 + chrono::Duration::minutes(3),
                false,
                Some(healthy),
            ),
            HeadroomAlertAction::Resolved
        );
        // Operator-raised timeout (600s): a 400s running background job at 2/2 does NOT alert!
        let mut raised_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let long_ok_job = BackgroundLanePressure {
            waiting: 0,
            rejected_total: 0,
            oldest_inflight_secs: 400,
            stuck_slot_threshold_secs: 600,
        };
        for tick in 0..5 {
            assert_eq!(
                raised_tracker.evaluate_with_background_pressure(
                    &bg_full,
                    t0 + chrono::Duration::minutes(tick),
                    false,
                    Some(long_ok_job),
                ),
                HeadroomAlertAction::None
            );
        }

        // 7. Rollback & leadership re-seed restore/reset `last_background_rejected_total`.
        let mut rb_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let snap = rb_tracker.snapshot_resource("query_lane_background");
        assert_eq!(
            rb_tracker.evaluate_with_background_pressure(
                &bg_full,
                t0,
                false,
                Some(BackgroundLanePressure {
                    waiting: 0,
                    rejected_total: 1,
                    oldest_inflight_secs: 5,
                    stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
                }),
            ),
            HeadroomAlertAction::None
        );
        rb_tracker.rollback_resource("query_lane_background", snap);
        assert_eq!(rb_tracker.last_background_rejected_total, None);
        rb_tracker.last_background_rejected_total = Some(9);
        rb_tracker.seed_active_from_events(&[]);
        assert_eq!(rb_tracker.last_background_rejected_total, None);
    }

    #[test]
    fn single_slot_duckdb_gates_ignore_healthy_1_of_1_but_alert_on_waiters_stuck_slots_and_multi_slot() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 26, 15, 0, 0).unwrap();
        let make_gate_item = |resource: &str, lane_label: &str, current: f64, limit: f64| {
            HeadroomItem::from_values(
                resource,
                HeadroomCategory::QueryLanes,
                current,
                limit,
                "slots",
                format!(
                    "Query lane '{lane_label}' has {}/{} concurrent slots in flight",
                    current as usize, limit as usize
                ),
                "Inspect slow queries or scale DuckDB concurrency",
            )
            .unwrap()
        };

        let inter_1_of_1 =
            make_gate_item("query_lane_duckdb_interactive", "duckdb_interactive", 1.0, 1.0);
        assert_eq!(inter_1_of_1.status, HeadroomStatus::Critical);

        // 1. Healthy 1/1 single-slot execution (waiting == 0, oldest_inflight_secs == 5)
        //    MUST NEVER fire a CRITICAL headroom alert across 10 consecutive ticks.
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let healthy_1 = DuckDbGatePressure {
            waiting: 0,
            oldest_inflight_secs: 5,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        for tick in 0..10 {
            let act = tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(tick),
                false,
                None,
                Some(healthy_1),
            );
            assert_eq!(
                act,
                HeadroomAlertAction::None,
                "healthy 1/1 duckdb_interactive with 0 waiters must not alert on tick {tick}"
            );
        }
        assert_eq!(tracker.active_count(), 0);

        // Also holds for single-slot `duckdb_priority0` and `duckdb_heavy`.
        let p0_1_of_1 =
            make_gate_item("query_lane_duckdb_priority0", "duckdb_priority0", 1.0, 1.0);
        let heavy_1_of_1 = make_gate_item("query_lane_duckdb_heavy", "duckdb_heavy", 1.0, 1.0);
        for tick in 0..5 {
            assert_eq!(
                tracker.evaluate_with_pressure(
                    &p0_1_of_1,
                    t0 + chrono::Duration::minutes(tick),
                    false,
                    None,
                    Some(healthy_1),
                ),
                HeadroomAlertAction::None
            );
            assert_eq!(
                tracker.evaluate_with_pressure(
                    &heavy_1_of_1,
                    t0 + chrono::Duration::minutes(tick),
                    false,
                    None,
                    Some(DuckDbGatePressure {
                        waiting: 0,
                        oldest_inflight_secs: 30,
                        stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
                    }),
                ),
                HeadroomAlertAction::None
            );
        }

        // 2. Contended 1/1 `query_lane_duckdb_interactive` with polite queueing (`waiting == 2`,
        //    `oldest_inflight_secs == 15s < 180s`) across 2 consecutive ticks triggers `Alert`
        //    (`WARN`, no Sentry `CRITICAL` page, `NAN-6468`), and resolves cleanly once waiters drain.
        let contended = DuckDbGatePressure {
            waiting: 2,
            oldest_inflight_secs: 15,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(11),
                false,
                None,
                Some(contended),
            ),
            HeadroomAlertAction::None
        );
        // Transient 1-tick wait cleared by a healthy tick resets the streak.
        assert_eq!(
            tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(12),
                false,
                None,
                Some(healthy_1),
            ),
            HeadroomAlertAction::None
        );
        // Sustained 2 consecutive contended ticks trigger Alert (WARN, not Critical)!
        assert_eq!(
            tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(13),
                false,
                None,
                Some(contended),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(14),
                false,
                None,
                Some(contended),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );
        // Event carries High (Alert) severity plus waiting & oldest_inflight_secs in both
        // summary and diagnostic_context.
        let contended_ev = build_headroom_health_event(
            &inter_1_of_1,
            HeadroomStatus::Alert,
            LanePressureContext {
                duckdb: Some(contended),
                ..LanePressureContext::default()
            },
        );
        assert_eq!(contended_ev.severity, HealthSeverity::High);
        assert!(contended_ev.summary.contains("waiting=2"));
        assert!(contended_ev.summary.contains("oldest_inflight=15s"));
        assert_eq!(contended_ev.diagnostic_context["waiting"], 2);
        assert_eq!(contended_ev.diagnostic_context["oldest_inflight_secs"], 15);
        assert_eq!(
            contended_ev.diagnostic_context["stuck_slot_threshold_secs"],
            DUCKDB_INTERACTIVE_STUCK_SLOT_SECS
        );

        // `hold_resolution == true` holds an active single-slot alert as Suppressed.
        assert_eq!(
            tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(15),
                true,
                None,
                Some(healthy_1),
            ),
            HeadroomAlertAction::Suppressed
        );
        // Once waiters drain with `hold_resolution == false`, resolves even while 1/1 is active.
        assert_eq!(
            tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(16),
                false,
                None,
                Some(healthy_1),
            ),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(tracker.active_count(), 0);

        // Single-slot `query_lane_duckdb_heavy` requires 3 consecutive contended ticks and caps
        // healthy queueing (`waiting == 1`, `oldest == 45s < 300s`) at `Alert` (`WARN`).
        let heavy_contended = DuckDbGatePressure {
            waiting: 1,
            oldest_inflight_secs: 45,
            stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
        };
        assert_eq!(
            tracker.evaluate_with_pressure(
                &heavy_1_of_1,
                t0 + chrono::Duration::minutes(17),
                false,
                None,
                Some(heavy_contended),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate_with_pressure(
                &heavy_1_of_1,
                t0 + chrono::Duration::minutes(18),
                false,
                None,
                Some(heavy_contended),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate_with_pressure(
                &heavy_1_of_1,
                t0 + chrono::Duration::minutes(19),
                false,
                None,
                Some(heavy_contended),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );

        // 3. Stuck 1/1 `query_lane_duckdb_interactive` (`waiting == 0`, `oldest_inflight_secs >= 180s`)
        //    MUST trigger Critical immediately on tick 1 (catches leaked/wedged permits!) and
        //    honors operator-raised ceilings.
        let mut stuck_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let stuck_1 = DuckDbGatePressure {
            waiting: 0,
            oldest_inflight_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            stuck_tracker.evaluate_with_pressure(&inter_1_of_1, t0, false, None, Some(stuck_1)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "wedged 1/1 DuckDB slot past stuck threshold must trigger Critical immediately on tick 1 even with 0 waiters"
        );
        // Once the wedged slot unwinds (fresh healthy query), alert resolves cleanly.
        assert_eq!(
            stuck_tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(healthy_1),
            ),
            HeadroomAlertAction::Resolved
        );
        // Operator-raised timeout (300s): 200s healthy query on 1/1 does NOT alert.
        assert_eq!(
            resolve_duckdb_gate_stuck_slot_secs("query_lane_duckdb_interactive", 45),
            DUCKDB_INTERACTIVE_STUCK_SLOT_SECS
        );
        assert_eq!(
            resolve_duckdb_gate_stuck_slot_secs("query_lane_duckdb_interactive", 300),
            300
        );
        assert_eq!(
            resolve_duckdb_gate_stuck_slot_secs("query_lane_duckdb_heavy", 0),
            BACKGROUND_STUCK_SLOT_SECS
        );
        let raised_ok = DuckDbGatePressure {
            waiting: 0,
            oldest_inflight_secs: 200,
            stuck_slot_threshold_secs: 300,
        };
        for tick in 0..4 {
            assert_eq!(
                stuck_tracker.evaluate_with_pressure(
                    &inter_1_of_1,
                    t0 + chrono::Duration::minutes(10 + tick),
                    false,
                    None,
                    Some(raised_ok),
                ),
                HeadroomAlertAction::None
            );
        }

        // 4. Small 2-slot (`limit == 2.0`) `query_lane_duckdb_interactive` (2/2) with healthy
        //    slot turnover (`oldest == 5s < 180s`, `waiting == 0`) caps at 2-tick `Alert` (`WARN`),
        //    while larger multi-slot (`limit > 2.0`, e.g. 4/4) preserves standard 2-tick `Critical`!
        let inter_2_of_2 =
            make_gate_item("query_lane_duckdb_interactive", "duckdb_interactive", 2.0, 2.0);
        let mut small_2_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            small_2_tracker.evaluate_with_pressure(&inter_2_of_2, t0, false, None, Some(healthy_1)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            small_2_tracker.evaluate_with_pressure(
                &inter_2_of_2,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(healthy_1),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "small 2/2 DuckDB gate with healthy progress must cap at Alert (WARN), not Critical"
        );
        let inter_4_of_4 =
            make_gate_item("query_lane_duckdb_interactive", "duckdb_interactive", 4.0, 4.0);
        let mut large_multi_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            large_multi_tracker.evaluate_with_pressure(
                &inter_4_of_4,
                t0,
                false,
                None,
                Some(healthy_1),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            large_multi_tracker.evaluate_with_pressure(
                &inter_4_of_4,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(healthy_1),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "larger multi-slot 4/4 (limit > 2.0) DuckDB gate must preserve standard 2-tick Critical alerting"
        );
        // Partial-slot wedged permit on a multi-slot gate (`1/2 = 50% Ok` held >= 180s) elevates
        // immediately on tick 1 to Alert, and escalates to Critical if 2/2 remains wedged.
        let inter_1_of_2 =
            make_gate_item("query_lane_duckdb_interactive", "duckdb_interactive", 1.0, 2.0);
        assert_eq!(inter_1_of_2.status, HeadroomStatus::Ok);
        let mut partial_multi_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            partial_multi_tracker.evaluate_with_pressure(
                &inter_1_of_2,
                t0,
                false,
                None,
                Some(stuck_1),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "leaked 1/2 DuckDB slot past stuck threshold must trigger Alert immediately on tick 1"
        );
        assert_eq!(
            partial_multi_tracker.evaluate_with_pressure(
                &inter_2_of_2,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(stuck_1),
            ),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            },
            "wedged 2/2 DuckDB gate after 1/2 Alert must escalate immediately to Critical"
        );
    }

    #[test]
    fn small_duckdb_gates_suppress_sub_5s_overlaps_but_alert_on_sustained_queueing_and_stuck_slots() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 28, 6, 0, 0).unwrap();
        let make_gate_item = |resource: &str, lane_label: &str, current: f64, limit: f64| {
            HeadroomItem::from_values(
                resource,
                HeadroomCategory::QueryLanes,
                current,
                limit,
                "slots",
                format!(
                    "Query lane '{lane_label}' has {}/{} concurrent slots in flight",
                    current as usize, limit as usize
                ),
                "Inspect slow queries or scale DuckDB concurrency",
            )
            .unwrap()
        };

        let p0_1_of_1 =
            make_gate_item("query_lane_duckdb_priority0", "duckdb_priority0", 1.0, 1.0);
        let p0_2_of_2 =
            make_gate_item("query_lane_duckdb_priority0", "duckdb_priority0", 2.0, 2.0);
        let p0_4_of_4 =
            make_gate_item("query_lane_duckdb_priority0", "duckdb_priority0", 4.0, 4.0);
        let inter_2_of_2 =
            make_gate_item("query_lane_duckdb_interactive", "duckdb_interactive", 2.0, 2.0);

        // 1. Sentry NANO-SERVER-3D regression: `1/1` `duckdb_priority0` with `waiting=1` and
        //    `oldest_inflight_secs=0` (and up to `4s`) MUST NEVER trigger CRITICAL across 5+ ticks!
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        for (tick, secs) in [0u64, 0, 1, 3, SMALL_DUCKDB_GATE_MIN_QUEUE_WAIT_SECS - 1]
            .into_iter()
            .enumerate()
        {
            let transient = DuckDbGatePressure {
                waiting: 1,
                oldest_inflight_secs: secs,
                stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            };
            assert_eq!(
                tracker.evaluate_with_pressure(
                    &p0_1_of_1,
                    t0 + chrono::Duration::minutes(tick as i64),
                    false,
                    None,
                    Some(transient),
                ),
                HeadroomAlertAction::None,
                "transient {secs}s 1/1 duckdb_priority0 overlap (waiting=1) must not trigger Critical"
            );
        }
        assert_eq!(tracker.active_count(), 0);

        // Small 2-slot (`2/2`) DuckDB gates with sub-5s overlap (waiting=0 or 1) also stay silent.
        let transient_0s = DuckDbGatePressure {
            waiting: 1,
            oldest_inflight_secs: 0,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        for tick in 0..4 {
            assert_eq!(
                tracker.evaluate_with_pressure(
                    &p0_2_of_2,
                    t0 + chrono::Duration::minutes(10 + tick),
                    false,
                    None,
                    Some(transient_0s),
                ),
                HeadroomAlertAction::None
            );
            assert_eq!(
                tracker.evaluate_with_pressure(
                    &inter_2_of_2,
                    t0 + chrono::Duration::minutes(10 + tick),
                    false,
                    None,
                    Some(transient_0s),
                ),
                HeadroomAlertAction::None
            );
        }
        assert_eq!(tracker.active_count(), 0);

        // 2. Sustained >=5s queueing (`waiting=1, oldest_inflight_secs=6`) on `1/1` `duckdb_priority0`
        //    triggers `Alert` (`WARN`, no Sentry `CRITICAL` page, `NAN-6468`) across consecutive
        //    ticks, a transient 0s tick resets the pending streak, and returning to 0s overlap
        //    resolves an active alert cleanly.
        let sustained_6s = DuckDbGatePressure {
            waiting: 1,
            oldest_inflight_secs: 6,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        let boundary_5s = DuckDbGatePressure {
            waiting: 1,
            oldest_inflight_secs: SMALL_DUCKDB_GATE_MIN_QUEUE_WAIT_SECS,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        // Tick 1 at 6s starts streak; tick 2 at 0s clears streak (no false trigger).
        assert_eq!(
            tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(20),
                false,
                None,
                Some(sustained_6s),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(21),
                false,
                None,
                Some(transient_0s),
            ),
            HeadroomAlertAction::None
        );
        // Two consecutive >=5s ticks (5s boundary then 6s) trigger Alert (WARN, not Critical)!
        assert_eq!(
            tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(22),
                false,
                None,
                Some(boundary_5s),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(23),
                false,
                None,
                Some(sustained_6s),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "sustained >=5s polite queueing on 1/1 duckdb_priority0 must cap at Alert (WARN)"
        );
        // Active alert honors hold_resolution, then resolves cleanly once queries turn over (<5s).
        assert_eq!(
            tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(24),
                true,
                None,
                Some(transient_0s),
            ),
            HeadroomAlertAction::Suppressed
        );
        assert_eq!(
            tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(25),
                false,
                None,
                Some(transient_0s),
            ),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(tracker.active_count(), 0);

        // 3. Wedged slot (`oldest_inflight_secs >= stuck_threshold`, even with `waiting == 0`)
        //    bypasses all small-gate suppression and triggers Critical immediately on tick 1.
        let wedged = DuckDbGatePressure {
            waiting: 0,
            oldest_inflight_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        let mut stuck_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            stuck_tracker.evaluate_with_pressure(&p0_1_of_1, t0, false, None, Some(wedged)),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "wedged 1/1 duckdb_priority0 slot past stuck threshold must trigger Critical immediately on tick 1"
        );

        // 4. Queue backlog above benign burst (`waiting > limit`, e.g. `waiting=4, oldest=2s`)
        //    MUST NOT be suppressed as a transient overlap — triggers `Alert` (`WARN`) across 2
        //    ticks, while an extreme pileup (`waiting >= SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH`)
        //    escalates to `Critical`!
        assert!(is_small_duckdb_gate_benign_occupancy(
            1.0,
            DuckDbGatePressure {
                waiting: 1,
                oldest_inflight_secs: 2,
                stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            },
        ));
        assert!(!is_small_duckdb_gate_benign_occupancy(
            1.0,
            DuckDbGatePressure {
                waiting: 2,
                oldest_inflight_secs: 2,
                stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            },
        ));
        assert!(is_small_duckdb_gate_benign_occupancy(
            2.0,
            DuckDbGatePressure {
                waiting: 2,
                oldest_inflight_secs: 2,
                stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            },
        ));
        assert!(!is_small_duckdb_gate_benign_occupancy(
            2.0,
            DuckDbGatePressure {
                waiting: 3,
                oldest_inflight_secs: 2,
                stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            },
        ));
        let moderate_queue_2s = DuckDbGatePressure {
            waiting: 4,
            oldest_inflight_secs: 2,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        let mut deep_queue_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            deep_queue_tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0,
                false,
                None,
                Some(moderate_queue_2s),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            deep_queue_tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(moderate_queue_2s),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "moderate queue (waiting=4, oldest=2s) on 1/1 duckdb_priority0 must alert at Alert (WARN), not suppress or fire Critical"
        );
        let extreme_pileup_2s = DuckDbGatePressure {
            waiting: SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH,
            oldest_inflight_secs: 2,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            deep_queue_tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(2),
                false,
                None,
                Some(extreme_pileup_2s),
            ),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            },
            "extreme pileup (waiting>=8) on 1/1 duckdb_priority0 must escalate immediately to Critical"
        );

        // 5. Larger DuckDB gates (`limit > 2.0`, e.g. 4/4) preserve standard 2-tick Critical alerting
        //    even when `oldest_inflight_secs == 0`.
        let mut large_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            large_tracker.evaluate_with_pressure(&p0_4_of_4, t0, false, None, Some(transient_0s)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            large_tracker.evaluate_with_pressure(
                &p0_4_of_4,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(transient_0s),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "large 4/4 duckdb_priority0 gate must preserve standard 2-tick Critical alerting"
        );
    }

    #[test]
    fn small_duckdb_gates_cap_healthy_queueing_at_alert_and_escalate_on_wedged_or_pileup() {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 31, 14, 0, 0).unwrap();
        let make_gate_item = |resource: &str, lane_label: &str, current: f64, limit: f64| {
            HeadroomItem::from_values(
                resource,
                HeadroomCategory::QueryLanes,
                current,
                limit,
                "slots",
                format!(
                    "Query lane '{lane_label}' has {}/{} concurrent slots in flight",
                    current as usize, limit as usize
                ),
                "Inspect slow queries or scale DuckDB concurrency",
            )
            .unwrap()
        };

        let inter_1_of_1 =
            make_gate_item("query_lane_duckdb_interactive", "duckdb_interactive", 1.0, 1.0);
        let p0_1_of_1 =
            make_gate_item("query_lane_duckdb_priority0", "duckdb_priority0", 1.0, 1.0);
        let heavy_1_of_1 = make_gate_item("query_lane_duckdb_heavy", "duckdb_heavy", 1.0, 1.0);
        let inter_3_of_3 =
            make_gate_item("query_lane_duckdb_interactive", "duckdb_interactive", 3.0, 3.0);

        // 1. Sentry NANO-SERVER-3W repro: `1/1`, `waiting=1`, `oldest_inflight=17s` on
        //    `query_lane_duckdb_interactive` caps at `Alert` (`WARN`, no Sentry `CRITICAL` page),
        //    stays `Alert` on cooldown reminders, and escalates immediately if the slot wedges.
        let mut inter_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let polite_17s = DuckDbGatePressure {
            waiting: 1,
            oldest_inflight_secs: 17,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            inter_tracker.evaluate_with_pressure(&inter_1_of_1, t0, false, None, Some(polite_17s)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            inter_tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(polite_17s),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "1/1 duckdb_interactive waiting=1 oldest_inflight=17s must cap at Alert (WARN), not Critical"
        );
        let warn_ev = build_headroom_health_event(
            &inter_1_of_1,
            HeadroomStatus::Alert,
            LanePressureContext {
                duckdb: Some(polite_17s),
                ..LanePressureContext::default()
            },
        );
        assert_eq!(warn_ev.severity, HealthSeverity::High);
        assert_eq!(warn_ev.diagnostic_context["status"], "alert");
        assert!(warn_ev.summary.contains("waiting=1"));
        assert!(warn_ev.summary.contains("oldest_inflight=17s"));
        // Reminder after 30m cooldown remains `Alert` (WARN, never escalates to Critical).
        assert_eq!(
            inter_tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(31),
                false,
                None,
                Some(polite_17s),
            ),
            HeadroomAlertAction::Remind {
                severity: HeadroomStatus::Alert
            }
        );
        // Slot wedges at 180s inside cooldown -> immediate Escalate to Critical!
        let wedged_with_waiter = DuckDbGatePressure {
            waiting: 1,
            oldest_inflight_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            inter_tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(32),
                false,
                None,
                Some(wedged_with_waiter),
            ),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            },
            "wedged 1/1 duckdb_interactive slot (180s) must immediately escalate to Critical"
        );

        // 2. Sentry NANO-SERVER-3T repro: `1/1`, `waiting=3`, `oldest_inflight=10s` on
        //    `query_lane_duckdb_priority0` caps at `Alert` (`WARN`, NOT `Critical`).
        let mut p0_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let p0_polite_queue = DuckDbGatePressure {
            waiting: 3,
            oldest_inflight_secs: 10,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            p0_tracker.evaluate_with_pressure(&p0_1_of_1, t0, false, None, Some(p0_polite_queue)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            p0_tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(p0_polite_queue),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "1/1 duckdb_priority0 waiting=3 oldest_inflight=10s must cap at Alert (WARN), not Critical"
        );

        // 3. Cold-start wedged slot (`oldest_inflight=180s`) on `1/1` with `waiting=0` OR `waiting=1`
        //    immediately triggers `Critical` on tick 1.
        let mut wedged_0_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            wedged_0_tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0,
                false,
                None,
                Some(DuckDbGatePressure {
                    waiting: 0,
                    oldest_inflight_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                    stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                }),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "1/1 waiting=0 oldest_inflight=180s must trigger Critical immediately on tick 1"
        );
        let mut wedged_1_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            wedged_1_tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0,
                false,
                None,
                Some(wedged_with_waiter),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "1/1 waiting=1 oldest_inflight=180s must trigger Critical immediately on tick 1"
        );

        // 4. Sub-5s burst (`1/1`, `waiting=1`, `oldest_inflight=2s`) stays filtered (Ok/None)
        //    and cleanly resolves any active Alert once contention drops below 5s.
        let burst_2s = DuckDbGatePressure {
            waiting: 1,
            oldest_inflight_secs: 2,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        let mut burst_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        for tick in 0..5 {
            assert_eq!(
                burst_tracker.evaluate_with_pressure(
                    &inter_1_of_1,
                    t0 + chrono::Duration::minutes(tick),
                    false,
                    None,
                    Some(burst_2s),
                ),
                HeadroomAlertAction::None,
                "sub-5s burst (waiting=1, oldest=2s) on 1/1 duckdb_interactive must stay filtered"
            );
        }
        assert_eq!(
            p0_tracker.evaluate_with_pressure(
                &p0_1_of_1,
                t0 + chrono::Duration::minutes(2),
                false,
                None,
                Some(burst_2s),
            ),
            HeadroomAlertAction::Resolved,
            "returning to sub-5s burst (waiting=1, oldest=2s) must resolve active Alert"
        );

        // 5. `query_lane_duckdb_heavy` (`1/1`) caps polite queueing at `Alert` (3 ticks) and
        //    escalates immediately to `Critical` when wedged at `>= 300s`.
        let mut heavy_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let heavy_queue = DuckDbGatePressure {
            waiting: 2,
            oldest_inflight_secs: 60,
            stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
        };
        assert_eq!(
            heavy_tracker.evaluate_with_pressure(&heavy_1_of_1, t0, false, None, Some(heavy_queue)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            heavy_tracker.evaluate_with_pressure(
                &heavy_1_of_1,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(heavy_queue),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            heavy_tracker.evaluate_with_pressure(
                &heavy_1_of_1,
                t0 + chrono::Duration::minutes(2),
                false,
                None,
                Some(heavy_queue),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );
        assert_eq!(
            heavy_tracker.evaluate_with_pressure(
                &heavy_1_of_1,
                t0 + chrono::Duration::minutes(3),
                false,
                None,
                Some(DuckDbGatePressure {
                    waiting: 0,
                    oldest_inflight_secs: BACKGROUND_STUCK_SLOT_SECS,
                    stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
                }),
            ),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            }
        );

        // 6. Extreme queue pileup boundary (`SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH - 1` -> `Alert`,
        //    `SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH` -> `Critical` after 2 ticks on cold start).
        let mut boundary_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let below_pileup = DuckDbGatePressure {
            waiting: SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH - 1,
            oldest_inflight_secs: 15,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        let at_pileup = DuckDbGatePressure {
            waiting: SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH,
            oldest_inflight_secs: 15,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            boundary_tracker.evaluate_with_pressure(&inter_1_of_1, t0, false, None, Some(below_pileup)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            boundary_tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(below_pileup),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            }
        );
        // Crossing `SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH` inside cooldown escalates immediately.
        assert_eq!(
            boundary_tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(2),
                false,
                None,
                Some(at_pileup),
            ),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            }
        );
        let mut cold_pileup_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            cold_pileup_tracker.evaluate_with_pressure(&inter_1_of_1, t0, false, None, Some(at_pileup)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            cold_pileup_tracker.evaluate_with_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(at_pileup),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "sustained extreme pileup (waiting >= SMALL_DUCKDB_GATE_CRITICAL_QUEUE_DEPTH) must trigger Critical"
        );

        // 7. Larger multi-slot gate (`3/3`, `limit > 2.0`) and missing live telemetry (`duckdb: None`)
        //    both preserve standard 2-tick `Critical` alerting with no capping.
        let mut large_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            large_tracker.evaluate_with_pressure(&inter_3_of_3, t0, false, None, Some(polite_17s)),
            HeadroomAlertAction::None
        );
        assert_eq!(
            large_tracker.evaluate_with_pressure(
                &inter_3_of_3,
                t0 + chrono::Duration::minutes(1),
                false,
                None,
                Some(polite_17s),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );
        let mut no_telemetry_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            no_telemetry_tracker.evaluate_with_lane_pressure(
                &inter_1_of_1,
                t0,
                false,
                LanePressureContext::default(),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            no_telemetry_tracker.evaluate_with_lane_pressure(
                &inter_1_of_1,
                t0 + chrono::Duration::minutes(1),
                false,
                LanePressureContext::default(),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );
    }

    #[test]
    fn small_priority0_lane_suppresses_transient_overlaps_caps_zero_rejection_at_alert_and_escalates_on_rejections()
    {
        let t0 = Utc.with_ymd_and_hms(2026, 12, 28, 6, 30, 0).unwrap();
        let make_p0_item = |current: f64, limit: f64, rejected_total: u64| {
            let detail = if rejected_total > 0 {
                format!(
                    "Query lane 'priority0' has {}/{} concurrent slots in flight ({} rejected total)",
                    current as usize, limit as usize, rejected_total
                )
            } else {
                format!(
                    "Query lane 'priority0' has {}/{} concurrent slots in flight",
                    current as usize, limit as usize
                )
            };
            HeadroomItem::from_values(
                "query_lane_priority0",
                HeadroomCategory::QueryLanes,
                current,
                limit,
                "slots",
                detail,
                "Inspect Priority 0 detection lane reservation",
            )
            .unwrap()
        };

        let p0_2_of_2 = make_p0_item(2.0, 2.0, 0);
        let p0_2_of_2_rej = make_p0_item(2.0, 2.0, 1);
        let p0_1_of_2 = make_p0_item(1.0, 2.0, 0);
        let p0_4_of_4 = make_p0_item(4.0, 4.0, 0);
        assert_eq!(required_consecutive_ticks(&p0_2_of_2), 3);
        assert_eq!(required_consecutive_ticks(&p0_4_of_4), 2);

        let eval_p0 = |tr: &mut HeadroomAlertTracker,
                       item: &HeadroomItem,
                       at: DateTime<Utc>,
                       p: Priority0LanePressure| {
            tr.evaluate_with_lane_pressure(
                item,
                at,
                false,
                LanePressureContext {
                    priority0: Some(p),
                    ..LanePressureContext::default()
                },
            )
        };

        // 1. Transient sub-5s `2/2` overlap with `rejected_total == 0` MUST NEVER trigger across
        //    10 consecutive ticks (even with `waiting == 1`).
        let mut tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        let transient_0s = Priority0LanePressure {
            waiting: 1,
            rejected_total: 0,
            oldest_inflight_secs: 0,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        for tick in 0..10 {
            assert_eq!(
                eval_p0(
                    &mut tracker,
                    &p0_2_of_2,
                    t0 + chrono::Duration::minutes(tick),
                    transient_0s,
                ),
                HeadroomAlertAction::None,
                "transient 0s 2/2 query_lane_priority0 overlap must not alert on tick {tick}"
            );
        }
        assert_eq!(tracker.active_count(), 0);

        // 2. Sustained `2/2` (`oldest_inflight_secs >= 5s`) with `rejected_total == 0` caps at
        //    `Alert` (WARN, no Sentry CRITICAL) after 3 consecutive ticks, and IMMEDIATELY
        //    escalates to `Critical` (bypassing cooldown) as soon as `rejected_total` increases!
        let sustained_zero_rej = Priority0LanePressure {
            waiting: 1,
            rejected_total: 0,
            oldest_inflight_secs: 12,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            eval_p0(&mut tracker, &p0_2_of_2, t0 + chrono::Duration::minutes(11), sustained_zero_rej),
            HeadroomAlertAction::None
        );
        assert_eq!(
            eval_p0(&mut tracker, &p0_2_of_2, t0 + chrono::Duration::minutes(12), sustained_zero_rej),
            HeadroomAlertAction::None
        );
        assert_eq!(
            eval_p0(&mut tracker, &p0_2_of_2, t0 + chrono::Duration::minutes(13), sustained_zero_rej),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "2/2 query_lane_priority0 with rejected_total=0 must cap at Alert (WARN), not Critical"
        );
        let warn_ev = build_headroom_health_event(
            &p0_2_of_2,
            HeadroomStatus::Alert,
            LanePressureContext {
                priority0: Some(sustained_zero_rej),
                ..LanePressureContext::default()
            },
        );
        assert_eq!(warn_ev.severity, HealthSeverity::High);
        assert!(warn_ev.summary.contains("waiting=1"));
        assert!(warn_ev.summary.contains("oldest_inflight=12s"));
        assert_eq!(warn_ev.diagnostic_context["rejected_total"], 0);

        // Rejected query (`rejected_total` increases 0 -> 1) escalates IMMEDIATELY to Critical!
        let rej_1 = Priority0LanePressure {
            waiting: 2,
            rejected_total: 1,
            oldest_inflight_secs: 30,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        let snap_esc = tracker.snapshot_resource("query_lane_priority0");
        assert_eq!(
            eval_p0(&mut tracker, &p0_2_of_2_rej, t0 + chrono::Duration::minutes(14), rej_1),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            },
            "increasing rejected_total on 2/2 query_lane_priority0 must immediately escalate to Critical"
        );
        // Failed PG publish rollback restores `last_priority0_rejected_total` so next tick retries Escalate!
        tracker.rollback_resource("query_lane_priority0", snap_esc);
        assert_eq!(tracker.last_priority0_rejected_total, Some(0));
        assert_eq!(
            eval_p0(&mut tracker, &p0_2_of_2_rej, t0 + chrono::Duration::minutes(15), rej_1),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            }
        );

        // Returning to fast sub-5s turnover with flat rejected_total resolves cleanly.
        let recovered_fast = Priority0LanePressure {
            waiting: 0,
            rejected_total: 1,
            oldest_inflight_secs: 0,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        assert_eq!(
            eval_p0(&mut tracker, &p0_2_of_2_rej, t0 + chrono::Duration::minutes(16), recovered_fast),
            HeadroomAlertAction::Resolved
        );
        assert_eq!(tracker.active_count(), 0);

        // 3. Active rejection burst on `2/2` triggers Critical IMMEDIATELY on tick 1 (bypassing
        //    the 3-tick wait so a short rejection burst is never missed or downgraded on tick 2).
        let mut rej_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            eval_p0(
                &mut rej_tracker,
                &make_p0_item(2.0, 2.0, 1),
                t0,
                Priority0LanePressure {
                    waiting: 1,
                    rejected_total: 1,
                    oldest_inflight_secs: 25,
                    stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                },
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "new admission rejections on 2/2 query_lane_priority0 must trigger Critical on tick 1"
        );
        // Also bypasses remaining pending streak if rejections start mid-streak (tick 2 of 3).
        let mut mid_streak_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            eval_p0(&mut mid_streak_tracker, &p0_2_of_2, t0, sustained_zero_rej),
            HeadroomAlertAction::None
        );
        assert_eq!(
            eval_p0(
                &mut mid_streak_tracker,
                &p0_2_of_2_rej,
                t0 + chrono::Duration::minutes(1),
                rej_1,
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "rejection burst during pending 3-tick window must trigger Critical immediately"
        );

        // 4. Wedged `1/2` and `2/2` Priority 0 permits (`oldest_inflight_secs >= 180s`, even with
        //    `rejected_total == 0`) trigger IMMEDIATELY on tick 1 (`Alert` for `1/2`, `Critical` for `2/2`).
        let wedged_p0 = Priority0LanePressure {
            waiting: 0,
            rejected_total: 0,
            oldest_inflight_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
            stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
        };
        let mut wedged_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            eval_p0(&mut wedged_tracker, &p0_1_of_2, t0, wedged_p0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Alert
            },
            "already-wedged 1/2 Priority 0 permit must trigger Alert immediately on tick 1"
        );
        // Full `2/2` wedged slot escalates active `Alert` immediately to `Critical` (even with 0 rejections).
        assert_eq!(
            eval_p0(&mut wedged_tracker, &p0_2_of_2, t0 + chrono::Duration::minutes(1), wedged_p0),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            }
        );
        let mut wedged_full_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            eval_p0(&mut wedged_full_tracker, &p0_2_of_2, t0, wedged_p0),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "already-wedged 2/2 Priority 0 permit must trigger Critical immediately on tick 1"
        );

        // 5. Leader failover seeding an active `Alert` establishes `rejected_total` baseline on
        //    tick 1 (no false escalation from pre-failover rejections), then escalates on new ones.
        let mut seeded_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        seeded_tracker.seed_active_from_events(&[SystemHealthEvent {
            id: uuid::Uuid::new_v4(),
            tenant_id: "default".to_string(),
            dedup_key: "headroom:query_lane_priority0".to_string(),
            category: "query".to_string(),
            severity: "high".to_string(),
            status: "active".to_string(),
            title: "High capacity headroom: query_lane_priority0 at 100.0%".to_string(),
            summary: "test".to_string(),
            resource_type: "headroom".to_string(),
            resource_id: None,
            resource_name: None,
            diagnostic_context: serde_json::json!({}),
            remediation: None,
            source: "headroom_monitor".to_string(),
            occurrence_count: 1,
            first_seen_at: t0 - chrono::Duration::minutes(5),
            last_seen_at: t0 - chrono::Duration::minutes(5),
            last_notified_at: Some(t0 - chrono::Duration::minutes(5)),
            acknowledged_at: None,
            acknowledged_by: None,
            resolved_at: None,
            created_at: t0 - chrono::Duration::minutes(5),
            updated_at: t0 - chrono::Duration::minutes(5),
        }]);
        assert_eq!(seeded_tracker.last_priority0_rejected_total, None);
        assert_eq!(
            eval_p0(
                &mut seeded_tracker,
                &make_p0_item(2.0, 2.0, 5),
                t0,
                Priority0LanePressure {
                    waiting: 1,
                    rejected_total: 5,
                    oldest_inflight_secs: 15,
                    stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                },
            ),
            HeadroomAlertAction::Suppressed,
            "first tick after failover seed must baseline historical rejected_total without false Escalate"
        );
        assert_eq!(
            eval_p0(
                &mut seeded_tracker,
                &make_p0_item(2.0, 2.0, 6),
                t0 + chrono::Duration::minutes(1),
                Priority0LanePressure {
                    waiting: 2,
                    rejected_total: 6,
                    oldest_inflight_secs: 30,
                    stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                },
            ),
            HeadroomAlertAction::Escalate {
                from: HeadroomStatus::Alert,
                to: HeadroomStatus::Critical
            }
        );

        // 5b. Leader failover seeding with NO active alert (`seed_active_from_events(&[])`) also
        //     baselines historical `rejected_total` cleanly without firing a false tick-1 Critical
        //     on a 0s overlap, then fires Critical immediately on tick 2 if rejections increment!
        let mut reseed_empty_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        reseed_empty_tracker.seed_active_from_events(&[]);
        assert_eq!(reseed_empty_tracker.last_priority0_rejected_total, None);
        assert_eq!(
            eval_p0(
                &mut reseed_empty_tracker,
                &make_p0_item(2.0, 2.0, 5),
                t0,
                Priority0LanePressure {
                    waiting: 1,
                    rejected_total: 5,
                    oldest_inflight_secs: 0,
                    stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                },
            ),
            HeadroomAlertAction::None,
            "post-reseed tick 1 with historical rejected_total=5 on 0s overlap must baseline cleanly"
        );
        assert_eq!(reseed_empty_tracker.last_priority0_rejected_total, Some(5));
        assert_eq!(
            eval_p0(
                &mut reseed_empty_tracker,
                &make_p0_item(2.0, 2.0, 6),
                t0 + chrono::Duration::minutes(1),
                Priority0LanePressure {
                    waiting: 1,
                    rejected_total: 6,
                    oldest_inflight_secs: 0,
                    stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                },
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "new rejection (5 -> 6) after post-reseed baseline must trigger Critical immediately"
        );

        // 6. Larger `4/4` (`limit > 2.0`) `query_lane_priority0` preserves standard 2-tick Critical.
        let mut large_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            eval_p0(&mut large_tracker, &p0_4_of_4, t0, transient_0s),
            HeadroomAlertAction::None
        );
        assert_eq!(
            eval_p0(&mut large_tracker, &p0_4_of_4, t0 + chrono::Duration::minutes(1), transient_0s),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            }
        );

        // 7. Missing live telemetry (`priority0: None`, e.g. external `extra_lanes` snapshot)
        //    falls back to 3-tick `Critical` with zero suppression or Alert capping.
        let mut no_pressure_tracker = HeadroomAlertTracker::new(chrono::Duration::minutes(30));
        assert_eq!(
            no_pressure_tracker.evaluate_with_lane_pressure(
                &p0_2_of_2,
                t0,
                false,
                LanePressureContext::default(),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            no_pressure_tracker.evaluate_with_lane_pressure(
                &p0_2_of_2,
                t0 + chrono::Duration::minutes(1),
                false,
                LanePressureContext::default(),
            ),
            HeadroomAlertAction::None
        );
        assert_eq!(
            no_pressure_tracker.evaluate_with_lane_pressure(
                &p0_2_of_2,
                t0 + chrono::Duration::minutes(2),
                false,
                LanePressureContext::default(),
            ),
            HeadroomAlertAction::Trigger {
                severity: HeadroomStatus::Critical
            },
            "2/2 query_lane_priority0 without live pressure telemetry must trigger 3-tick Critical"
        );

        // 8. `LocalLanePressures::clear_for_lane_key` clears only overwritten external lanes
        //    without disturbing sibling local lane telemetry.
        let mut local_pressures = LocalLanePressures {
            background: Some(BackgroundLanePressure {
                waiting: 0,
                rejected_total: 0,
                oldest_inflight_secs: 5,
                stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
            }),
            priority0: Some(sustained_zero_rej),
            duckdb: Some(DuckDbGatePressures {
                priority0: Some(DuckDbGatePressure {
                    waiting: 1,
                    oldest_inflight_secs: 0,
                    stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                }),
                interactive: Some(DuckDbGatePressure {
                    waiting: 0,
                    oldest_inflight_secs: 5,
                    stuck_slot_threshold_secs: DUCKDB_INTERACTIVE_STUCK_SLOT_SECS,
                }),
                heavy: Some(DuckDbGatePressure {
                    waiting: 0,
                    oldest_inflight_secs: 10,
                    stuck_slot_threshold_secs: BACKGROUND_STUCK_SLOT_SECS,
                }),
            }),
        };
        local_pressures.clear_for_lane_key("priority0");
        local_pressures.clear_for_lane_key("duckdb_priority0");
        assert!(local_pressures.for_resource("query_lane_priority0").priority0.is_none());
        assert!(local_pressures.for_resource("query_lane_duckdb_priority0").duckdb.is_none());
        assert!(local_pressures.for_resource("query_lane_background").background.is_some());
        assert!(local_pressures.for_resource("query_lane_duckdb_interactive").duckdb.is_some());
        assert!(local_pressures.for_resource("query_lane_duckdb_heavy").duckdb.is_some());
    }
}
