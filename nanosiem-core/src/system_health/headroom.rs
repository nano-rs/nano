// SPDX-License-Identifier: AGPL-3.0-or-later

//! Proactive capacity headroom modeling, evaluation, and Linux memory/cgroup readers.
//!
//! Built from the 20 TB/day scale-hardening postmortem where every capacity outage spent
//! days within a few percent of its hard ceiling before failing. Every capped resource in
//! `nano` and `nano/spool` is evaluated uniformly against:
//! - `Ok`:       `<  75%`
//! - `Warn`:     `75% .. 85%`
//! - `Alert`:    `85% .. 95%` (proactive operator notification + `WARN` log)
//! - `Critical`: `>= 95%`     (immediate escalation + `ERROR` log)

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use super::types::HealthCategory;

/// Warning threshold percentage (`75%`).
pub const HEADROOM_WARN_PCT: f64 = 75.0;
/// Proactive alert threshold percentage (`85%`).
pub const HEADROOM_ALERT_PCT: f64 = 85.0;
/// Critical threshold percentage (`95%`).
pub const HEADROOM_CRITICAL_PCT: f64 = 95.0;

/// Default `nano/spool` cached segment reader metadata cap (`NANO_OCSF_MAX_CACHED_SEGMENT_READERS`).
pub const DEFAULT_MAX_CACHED_SEGMENT_READERS: u64 = 2_048;
/// Default `nano/spool` open segment reader FD pool cap (`NANO_OCSF_MAX_OPEN_READERS`).
pub const DEFAULT_MAX_OPEN_READER_FDS: u64 = 512;
/// Default `nano/spool` pending compaction segment backlog ceiling (`NANO_HEADROOM_COMPACTION_BACKLOG_CAP`).
///
/// Sized for 20+ active OCSF classes under `DEFAULT_COMPACT_THRESHOLD = 8` (a single normal
/// multi-class flush wave reaches `16..20 × 8 = 128..160` segments before draining) while still
/// catching genuine sustained compaction stalls cleanly.
pub const DEFAULT_COMPACTION_BACKLOG_CAP: u64 = 256;
/// Default DuckDB temporary spill ceiling when `NANO_OCSF_DUCKDB_MAX_TEMP_SIZE` is unset (`10 GiB`).
pub const DEFAULT_DUCKDB_MAX_TEMP_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Cgroup memory limit sentinel threshold (`1 EiB`). Linux cgroup v1 exposes unlimited
/// containers as `(i64::MAX / page_size) * page_size` (e.g. `9223372036854771712`); anything
/// at or above `1 EiB` is treated as unlimited (`None`).
const CGROUP_UNLIMITED_THRESHOLD_BYTES: u64 = 1u64 << 60;

/// Severity band for a single resource's headroom utilization.
///
/// Ordered from healthiest to most severe so `.max()` yields the worst status.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HeadroomStatus {
    /// Utilization `< 75%`.
    Ok,
    /// Utilization `75% .. 85%`.
    Warn,
    /// Utilization `85% .. 95%` (proactive alert threshold).
    Alert,
    /// Utilization `>= 95%` (imminent exhaustion).
    Critical,
}

impl HeadroomStatus {
    /// Classify a utilization percentage (`0.0..=100.0+`) into its headroom band.
    pub fn classify(utilization_pct: f64) -> Self {
        if utilization_pct.is_nan() || utilization_pct < 0.0 {
            return Self::Ok;
        }
        if !utilization_pct.is_finite() || utilization_pct >= HEADROOM_CRITICAL_PCT {
            Self::Critical
        } else if utilization_pct >= HEADROOM_ALERT_PCT {
            Self::Alert
        } else if utilization_pct >= HEADROOM_WARN_PCT {
            Self::Warn
        } else {
            Self::Ok
        }
    }

    /// True when at or above the 85% proactive alert threshold (`Alert` or `Critical`).
    #[inline]
    pub fn is_alerting(self) -> bool {
        matches!(self, Self::Alert | Self::Critical)
    }

    /// Lowercase snake_case representation for logs and Prometheus labels.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Alert => "alert",
            Self::Critical => "critical",
        }
    }
}

/// Logical resource category for grouping headroom items and mapping to system-health alerts.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum HeadroomCategory {
    Memory,
    Disk,
    Spill,
    Segments,
    Compaction,
    QueryLanes,
    Database,
}

impl HeadroomCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Disk => "disk",
            Self::Spill => "spill",
            Self::Segments => "segments",
            Self::Compaction => "compaction",
            Self::QueryLanes => "query_lanes",
            Self::Database => "database",
        }
    }

    /// Map this headroom category to the durable `system_health_events` category.
    pub fn to_health_category(self) -> HealthCategory {
        match self {
            Self::Memory | Self::Database => HealthCategory::Service,
            Self::Disk | Self::Spill | Self::Segments | Self::Compaction => HealthCategory::Storage,
            Self::QueryLanes => HealthCategory::Query,
        }
    }
}

/// Single resource headroom measurement inside a [`HeadroomReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HeadroomItem {
    /// Stable snake_case identifier (used as Prometheus `resource` label and alert dedup key).
    pub resource: String,
    /// Resource subsystem category.
    pub category: HeadroomCategory,
    /// Current measured usage in `unit`.
    pub current: f64,
    /// Configured or detected ceiling in `unit`.
    pub limit: f64,
    /// Measurement unit (e.g. `"bytes"`, `"segments"`, `"fds"`, `"slots"`, `"connections"`).
    pub unit: String,
    /// Percentage of `limit` currently consumed (`(current / limit) * 100.0`, rounded to 2 decimals).
    pub utilization_pct: f64,
    /// Classified headroom status band (`ok`, `warn`, `alert`, `critical`).
    pub status: HeadroomStatus,
    /// Human-readable explanation of current occupancy and context.
    pub detail: String,
    /// Concrete operator remediation steps before the limit is hit.
    pub remediation: String,
}

impl HeadroomItem {
    /// Construct a [`HeadroomItem`] from raw `current` and `limit`, returning `None` if `limit <= 0`
    /// or either value is non-finite.
    #[allow(clippy::too_many_arguments)]
    pub fn from_values(
        resource: impl Into<String>,
        category: HeadroomCategory,
        current: f64,
        limit: f64,
        unit: impl Into<String>,
        detail: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Option<Self> {
        if !current.is_finite() || !limit.is_finite() || limit <= 0.0 {
            return None;
        }
        let clamped_current = current.max(0.0);
        let raw_pct = (clamped_current / limit) * 100.0;
        let (utilization_pct, status) = if raw_pct.is_finite() {
            let rounded = (raw_pct * 100.0).round() / 100.0;
            (rounded, HeadroomStatus::classify(rounded))
        } else {
            (100.0, HeadroomStatus::Critical)
        };
        Some(Self {
            resource: resource.into(),
            category,
            current: clamped_current,
            limit,
            unit: unit.into(),
            utilization_pct,
            status,
            detail: detail.into(),
            remediation: remediation.into(),
        })
    }

    /// Construct a non-alerting informational [`HeadroomItem`] (for bounded LRU caches whose
    /// steady-state occupancy naturally sits near 100% on healthy systems).
    ///
    /// Preserves exact `current`, `limit`, and `utilization_pct` for capacity visibility and
    /// Prometheus gauges while classifying `status` as [`HeadroomStatus::Ok`].
    #[allow(clippy::too_many_arguments)]
    pub fn informational_from_values(
        resource: impl Into<String>,
        category: HeadroomCategory,
        current: f64,
        limit: f64,
        unit: impl Into<String>,
        detail: impl Into<String>,
        remediation: impl Into<String>,
    ) -> Option<Self> {
        let mut item = Self::from_values(
            resource,
            category,
            current,
            limit,
            unit,
            detail,
            remediation,
        )?;
        item.status = HeadroomStatus::Ok;
        Some(item)
    }
}

/// Returns `true` for bounded LRU cache occupancy resources (`spool_open_reader_fds` and
/// `spool_active_segments`) that naturally sit near 100% on healthy steady-state systems
/// because caches only evict once full.
///
/// Kept in `GET /api/system/headroom` and Prometheus for capacity visibility, but non-alerting.
pub fn is_informational_cache_resource(resource: &str) -> bool {
    matches!(resource, "spool_open_reader_fds" | "spool_active_segments")
}

/// Detect the active service process name (`nanosiem-jobs`, `nanosiem-api`, `nanosiem-search`, etc.)
/// from `std::env::current_exe()` so headroom details accurately name whichever process runs the probe.
pub fn detect_local_process_label() -> String {
    let raw = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "nano service".to_string();
    }
    if trimmed.starts_with("nanosiem-jobs") || trimmed == "jobs" {
        "nanosiem-jobs".to_string()
    } else if trimmed.starts_with("nanosiem-api") || trimmed == "api" {
        "nanosiem-api".to_string()
    } else if trimmed.starts_with("nanosiem-search") || trimmed == "search" {
        "nanosiem-search".to_string()
    } else {
        "nano service".to_string()
    }
}

/// Unified proactive capacity headroom report returned by `GET /api/system/headroom`
/// and evaluated periodically by the headroom monitor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct HeadroomReport {
    pub generated_at: DateTime<Utc>,
    /// Worst status across all evaluated resources (`ok` when no resources are degraded).
    pub overall_status: HeadroomStatus,
    /// Warning threshold percentage (`75.0`).
    pub warn_threshold_pct: f64,
    /// Proactive alert threshold percentage (`85.0`).
    pub alert_threshold_pct: f64,
    /// Critical threshold percentage (`95.0`).
    pub critical_threshold_pct: f64,
    /// Count of resources at `alert` (`>=85%`) or `critical` (`>=95%`).
    pub alerting_count: usize,
    /// Count of resources at `warn` (`75..85%`).
    pub warning_count: usize,
    /// Evaluated resource headroom entries, ordered worst-status / highest-utilization first.
    pub items: Vec<HeadroomItem>,
    /// Non-fatal notes explaining skipped/unlimited probes (e.g. macOS or unlimited cgroup).
    #[serde(default)]
    pub notes: Vec<String>,
}

/// Process RSS and container cgroup memory limit sample.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMemorySample {
    /// Process resident set size in bytes (`/proc/self/status` `VmRSS`).
    pub rss_bytes: Option<u64>,
    /// Container cgroup memory limit in bytes (`None` when unlimited or on macOS).
    pub cgroup_limit_bytes: Option<u64>,
    /// Optional container cgroup current memory usage in bytes.
    pub cgroup_current_bytes: Option<u64>,
    /// Optional container working-set memory in bytes (`memory.current - inactive_file`),
    /// capturing child processes and non-reclaimable memory counted by the Linux OOM killer.
    #[serde(default)]
    pub cgroup_working_set_bytes: Option<u64>,
}

impl ProcessMemorySample {
    /// Effective memory usage in bytes against the container OOM ceiling.
    ///
    /// When running inside a finite cgroup with readable `memory.current` and `memory.stat`
    /// (`inactive_file`), Linux OOM-kills on cgroup working-set memory (including child
    /// processes and shmem), so we take `cgroup_working_set_bytes.max(rss_bytes)`.
    /// Falls back cleanly to `rss_bytes` when cgroup working-set stats are unavailable.
    pub fn effective_used_bytes(&self) -> Option<u64> {
        let working_set = if self.cgroup_limit_bytes.is_some_and(|l| l > 0) {
            self.cgroup_working_set_bytes
        } else {
            None
        };
        match (self.rss_bytes, working_set) {
            (Some(rss), Some(ws)) => Some(ws.max(rss)),
            (Some(rss), None) => Some(rss),
            (None, Some(ws)) => Some(ws),
            (None, None) => None,
        }
    }
}

/// DuckDB / scratch spill directory usage vs configured ceiling (`NANO_OCSF_DUCKDB_MAX_TEMP_SIZE`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpillHeadroomInput {
    pub resource: String,
    pub label: String,
    pub used_bytes: u64,
    pub cap_bytes: u64,
}

/// `nano/spool` segment inventory, reader/FD pool occupancy, and L0/L1 compaction backlog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolSegmentsInput {
    pub active_segments_total: u64,
    pub l0_segments: u64,
    pub l1_segments: u64,
    pub l2_segments: u64,
    pub tombstoned_segments: u64,
    pub compaction_pending_segments: u64,
    /// Cached segment reader metadata ceiling (`NANO_OCSF_MAX_CACHED_SEGMENT_READERS`, default 2048).
    pub max_cached_segment_readers: u64,
    /// Current open segment reader file descriptors held in the bounded FD pool (if available locally).
    pub open_reader_fds: Option<u64>,
    /// Bounded open segment reader FD pool ceiling (`NANO_OCSF_MAX_OPEN_READERS`, default 512).
    pub max_open_reader_fds: u64,
    /// Compaction pending-segment ceiling before alerting (`NANO_HEADROOM_COMPACTION_BACKLOG_CAP`, default 128).
    pub compaction_backlog_cap: u64,
}

/// Disk volume occupancy input (NVMe data volume, PostgreSQL volume, scratch/cache volume).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskHeadroomInput {
    /// Logical volume identifier (e.g. `"nvme_data"`, `"postgres"`, `"scratch_cache"`).
    pub name: String,
    /// Human-readable volume display name.
    pub display_name: String,
    pub used_bytes: u64,
    pub total_bytes: u64,
    pub path: Option<String>,
}

/// Point-in-time query admission lane occupancy snapshot.
///
/// Designed to accept lane snapshots directly from `nanosiem-search` (both built-in DuckDB
/// pools and Priority-0 / Interactive / Background query lane isolators).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct QueryLaneSnapshot {
    pub lane: String,
    pub in_flight: usize,
    pub capacity: usize,
    #[serde(default)]
    pub rejected_total: u64,
}

/// PostgreSQL connection pool utilization snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PgPoolHeadroomInput {
    /// Connections currently checked out and executing queries (`size - idle`).
    pub active_connections: u32,
    /// Open idle connections currently pooled.
    pub idle_connections: u32,
    /// Total open connections (`active + idle`).
    pub total_connections: u32,
    /// Configured `PgPoolOptions::max_connections` ceiling.
    pub max_connections: u32,
}

/// Complete, pure input bundle for [`build_headroom_report`].
#[derive(Debug, Clone, Default)]
pub struct HeadroomInputs {
    /// Human-readable active process label (e.g. `"nanosiem-jobs"` or `"nanosiem-api"`).
    /// Defaults to `"nano service"` when unset.
    pub local_process_label: Option<String>,
    pub local_memory: Option<ProcessMemorySample>,
    pub spool_memory: Option<ProcessMemorySample>,
    pub spills: Vec<SpillHeadroomInput>,
    pub spool_segments: Option<SpoolSegmentsInput>,
    pub disks: Vec<DiskHeadroomInput>,
    pub query_lanes: Vec<QueryLaneSnapshot>,
    pub pg_pool: Option<PgPoolHeadroomInput>,
    pub notes: Vec<String>,
}

/// Build a deterministic, sorted [`HeadroomReport`] from collected capacity snapshots.
pub fn build_headroom_report(inputs: &HeadroomInputs, now: DateTime<Utc>) -> HeadroomReport {
    let mut items: Vec<HeadroomItem> = Vec::new();
    let mut notes = inputs.notes.clone();

    // 1. Local service process working-set / RSS vs container cgroup limit
    if let Some(mem) = inputs.local_memory {
        let proc_label = inputs
            .local_process_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("nano service");
        let subject = format!("{proc_label} process");
        push_memory_item(
            &mut items,
            &mut notes,
            "service_process_memory_rss",
            &subject,
            mem,
            "Increase container memory limit or investigate high-cardinality queries / in-memory caches before OOMKill.",
        );
    }

    // 2. nano/spool process RSS vs container cgroup limit
    if let Some(mem) = inputs.spool_memory {
        push_memory_item(
            &mut items,
            &mut notes,
            "spool_process_memory_rss",
            "nano/spool process",
            mem,
            "Increase nano/spool container memory limit, lower NANO_OCSF_COMPACTION_MAX_BATCH_RAW_BYTES, or scale out ingest replicas.",
        );
    }

    // 3. DuckDB / scratch spill directory usage vs configured cap
    for spill in &inputs.spills {
        if spill.cap_bytes == 0 {
            notes.push(format!(
                "{}: DuckDB spill cap is zero/unconfigured; skipping utilization ratio",
                spill.resource
            ));
            continue;
        }
        let detail = format!(
            "{}: {} used of {} configured cap (NANO_OCSF_DUCKDB_MAX_TEMP_SIZE)",
            spill.label,
            format_bytes(spill.used_bytes),
            format_bytes(spill.cap_bytes),
        );
        if let Some(item) = HeadroomItem::from_values(
            spill.resource.clone(),
            HeadroomCategory::Spill,
            spill.used_bytes as f64,
            spill.cap_bytes as f64,
            "bytes",
            detail,
            "Inspect long-running high-cardinality DuckDB aggregations, verify orphan spill cleanup, or raise NANO_OCSF_DUCKDB_MAX_TEMP_SIZE with backing NVMe capacity.",
        ) {
            items.push(item);
        }
    }

    // 4. nano/spool active segments vs reader cache, open FD pool, and L0/L1 compaction backlog.
    // Bounded LRU cache occupancy gauges (`spool_active_segments`, `spool_open_reader_fds`)
    // naturally fill to 100% on healthy steady-state systems, so they are reported as
    // informational non-alerting capacity gauges; actionable segment pressure pages via
    // `spool_compaction_backlog`.
    if let Some(ref seg) = inputs.spool_segments {
        if seg.max_cached_segment_readers > 0 {
            let detail = format!(
                "{} active segments (L0={}, L1={}, L2={}, tombstoned={}) vs {} cached segment reader metadata cap (informational LRU cache occupancy — non-alerting)",
                seg.active_segments_total,
                seg.l0_segments,
                seg.l1_segments,
                seg.l2_segments,
                seg.tombstoned_segments,
                seg.max_cached_segment_readers,
            );
            if let Some(item) = HeadroomItem::informational_from_values(
                "spool_active_segments",
                HeadroomCategory::Segments,
                seg.active_segments_total as f64,
                seg.max_cached_segment_readers as f64,
                "segments",
                detail,
                "Informational cache ratio. Monitor spool_compaction_backlog for actionable compaction lag, or raise NANO_OCSF_MAX_CACHED_SEGMENT_READERS if footer re-reads increase.",
            ) {
                items.push(item);
            }
        }

        if let Some(open_fds) = seg.open_reader_fds {
            if seg.max_open_reader_fds > 0 {
                let detail = format!(
                    "{} open segment reader FDs vs {} bounded LRU FD pool limit ({} active segments total; informational LRU cache occupancy — non-alerting)",
                    open_fds, seg.max_open_reader_fds, seg.active_segments_total,
                );
                if let Some(item) = HeadroomItem::informational_from_values(
                    "spool_open_reader_fds",
                    HeadroomCategory::Segments,
                    open_fds as f64,
                    seg.max_open_reader_fds as f64,
                    "fds",
                    detail,
                    "Informational bounded LRU FD cache occupancy (naturally sits near 100% when hot segment count exceeds pool size). Raise NANO_OCSF_MAX_OPEN_READERS alongside ulimit -n only if FD churn is observed.",
                ) {
                    items.push(item);
                }
            }
        }

        if seg.compaction_backlog_cap > 0 {
            let detail = format!(
                "{} segments pending L0/L1 compaction vs {} backlog threshold (L0={}, L1={}, L2={}, tombstoned={})",
                seg.compaction_pending_segments,
                seg.compaction_backlog_cap,
                seg.l0_segments,
                seg.l1_segments,
                seg.l2_segments,
                seg.tombstoned_segments,
            );
            if let Some(item) = HeadroomItem::from_values(
                "spool_compaction_backlog",
                HeadroomCategory::Compaction,
                seg.compaction_pending_segments as f64,
                seg.compaction_backlog_cap as f64,
                "segments",
                detail,
                "Increase NANO_OCSF_COMPACTION_WORKERS (on nodes with RAM headroom) and check NVMe disk headroom or compaction error logs.",
            ) {
                items.push(item);
            }
        }
    }

    // 5. NVMe / PostgreSQL / cache disk usage %
    for disk in &inputs.disks {
        if disk.total_bytes == 0 {
            notes.push(format!(
                "disk_{}: capacity unknown (total_bytes=0); skipping utilization ratio",
                sanitize_resource_key(&disk.name)
            ));
            continue;
        }
        let path_suffix = disk
            .path
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .map(|p| format!(" ({p})"))
            .unwrap_or_default();
        let detail = format!(
            "{}{} at {} used of {}",
            disk.display_name,
            path_suffix,
            format_bytes(disk.used_bytes),
            format_bytes(disk.total_bytes),
        );
        let resource = format!("disk_{}", sanitize_resource_key(&disk.name));
        if let Some(item) = HeadroomItem::from_values(
            resource,
            HeadroomCategory::Disk,
            disk.used_bytes as f64,
            disk.total_bytes as f64,
            "bytes",
            detail,
            "Expand volume capacity, lower hot retention days, verify cold-tier offload and orphan spill cleanup before hitting disk emergency pause.",
        ) {
            items.push(item);
        }
    }

    // 6. Query lane saturation (built-in DuckDB pools + optional Priority-0/Interactive/Background lanes)
    for lane in &inputs.query_lanes {
        if lane.capacity == 0 {
            continue;
        }
        let resource = format!("query_lane_{}", sanitize_resource_key(&lane.lane));
        let detail = if lane.rejected_total > 0 {
            format!(
                "Query lane '{}' has {}/{} concurrent slots in flight ({} rejected total)",
                lane.lane, lane.in_flight, lane.capacity, lane.rejected_total
            )
        } else {
            format!(
                "Query lane '{}' has {}/{} concurrent slots in flight",
                lane.lane, lane.in_flight, lane.capacity
            )
        };
        if let Some(item) = HeadroomItem::from_values(
            resource,
            HeadroomCategory::QueryLanes,
            lane.in_flight as f64,
            lane.capacity as f64,
            "slots",
            detail,
            "Inspect expensive or looping interactive searches, verify Priority 0 detection lane reservation, or scale nanosiem-search concurrency.",
        ) {
            items.push(item);
        }
    }

    // 7. PostgreSQL connection pool utilization
    if let Some(pg) = inputs.pg_pool {
        if pg.max_connections > 0 {
            let detail = format!(
                "{}/{} active PostgreSQL connections checked out (total open={}, idle={})",
                pg.active_connections, pg.max_connections, pg.total_connections, pg.idle_connections
            );
            if let Some(item) = HeadroomItem::from_values(
                "pg_pool_utilization",
                HeadroomCategory::Database,
                pg.active_connections as f64,
                pg.max_connections as f64,
                "connections",
                detail,
                "Check pg_stat_activity for slow queries or unindexed joins holding pool slots, and verify PG max_connections / pool sizing.",
            ) {
                items.push(item);
            }
        }
    }

    // Sort deterministically: worst status first, then highest utilization %, then resource name.
    items.sort_by(|a, b| {
        b.status
            .cmp(&a.status)
            .then_with(|| {
                b.utilization_pct
                    .partial_cmp(&a.utilization_pct)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.resource.cmp(&b.resource))
    });

    let overall_status = items
        .iter()
        .map(|i| i.status)
        .max()
        .unwrap_or(HeadroomStatus::Ok);
    let alerting_count = items.iter().filter(|i| i.status.is_alerting()).count();
    let warning_count = items
        .iter()
        .filter(|i| i.status == HeadroomStatus::Warn)
        .count();

    HeadroomReport {
        generated_at: now,
        overall_status,
        warn_threshold_pct: HEADROOM_WARN_PCT,
        alert_threshold_pct: HEADROOM_ALERT_PCT,
        critical_threshold_pct: HEADROOM_CRITICAL_PCT,
        alerting_count,
        warning_count,
        items,
        notes,
    }
}

fn push_memory_item(
    items: &mut Vec<HeadroomItem>,
    notes: &mut Vec<String>,
    resource: &str,
    subject: &str,
    sample: ProcessMemorySample,
    remediation: &str,
) {
    let effective_used = sample.effective_used_bytes();
    match (effective_used, sample.cgroup_limit_bytes.filter(|&l| l > 0)) {
        (Some(used), Some(limit)) => {
            let detail = match (sample.cgroup_working_set_bytes, sample.rss_bytes) {
                (Some(_ws), Some(rss)) => {
                    let cur_suffix = sample
                        .cgroup_current_bytes
                        .map(|c| format!(", cgroup memory.current={}", format_bytes(c)))
                        .unwrap_or_default();
                    format!(
                        "{subject} working-set {} (RSS {}{cur_suffix}) vs cgroup limit {}",
                        format_bytes(used),
                        format_bytes(rss),
                        format_bytes(limit),
                    )
                }
                (Some(_ws), None) => format!(
                    "{subject} cgroup working-set {} vs cgroup limit {}",
                    format_bytes(used),
                    format_bytes(limit),
                ),
                (None, Some(rss)) => {
                    let cgroup_suffix = sample
                        .cgroup_current_bytes
                        .map(|c| format!(" (cgroup memory.current={})", format_bytes(c)))
                        .unwrap_or_default();
                    format!(
                        "{subject} RSS {} vs cgroup limit {}{cgroup_suffix}",
                        format_bytes(rss),
                        format_bytes(limit),
                    )
                }
                (None, None) => format!(
                    "{subject} memory {} vs cgroup limit {}",
                    format_bytes(used),
                    format_bytes(limit),
                ),
            };
            if let Some(item) = HeadroomItem::from_values(
                resource,
                HeadroomCategory::Memory,
                used as f64,
                limit as f64,
                "bytes",
                detail,
                remediation,
            ) {
                items.push(item);
            }
        }
        (Some(used), None) => {
            notes.push(format!(
                "{resource}: {subject} RSS is {} with no finite cgroup memory limit (unlimited or non-Linux host)",
                format_bytes(used)
            ));
        }
        (None, Some(limit)) => {
            notes.push(format!(
                "{resource}: cgroup memory limit is {}, but process VmRSS and cgroup working-set are unavailable on this host",
                format_bytes(limit)
            ));
        }
        (None, None) => {
            notes.push(format!(
                "{resource}: Linux /proc/self/status VmRSS and cgroup memory limit unavailable (macOS or unlimited host)"
            ));
        }
    }
}

/// Sanitize a dynamic resource suffix into a bounded lowercase `[a-z0-9_]` Prometheus-safe token.
pub fn sanitize_resource_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_end_matches('_');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Format byte counts cleanly for human-readable headroom details.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

/// Parse `VmRSS:` from Linux `/proc/self/status` contents into bytes.
pub fn parse_proc_status_vm_rss_bytes(contents: &str) -> Option<u64> {
    for line in contents.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let mut parts = rest.split_whitespace();
        let val = parts.next()?.parse::<u64>().ok()?;
        let mult: u64 = match parts.next().unwrap_or("kB").to_ascii_lowercase().as_str() {
            "b" => 1,
            "kb" | "kib" => 1024,
            "mb" | "mib" => 1024 * 1024,
            "gb" | "gib" => 1024 * 1024 * 1024,
            _ => 1024,
        };
        return Some(val.saturating_mul(mult));
    }
    None
}

/// Parse Linux cgroup v2 `memory.max` or cgroup v1 `memory.limit_in_bytes` into bytes.
///
/// Returns `None` for `"max"`, empty strings, `0`, unparseable inputs, or values `>= 1 EiB`
/// (which catches cgroup v1's `(i64::MAX / 4096) * 4096` unlimited sentinel).
pub fn parse_cgroup_memory_limit_bytes(contents: &str) -> Option<u64> {
    let trimmed = contents.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let bytes = trimmed.parse::<u64>().ok()?;
    if bytes == 0 || bytes >= CGROUP_UNLIMITED_THRESHOLD_BYTES {
        None
    } else {
        Some(bytes)
    }
}

/// Maximum ancestor directory hops walked from a leaf cgroup up to the cgroup mount root.
const MAX_CGROUP_ANCESTOR_DEPTH: usize = 32;

/// Validate and normalize a cgroup relative path from `/proc/self/cgroup`.
///
/// Strips leading `/` and rejects path-traversal components (`..`, NUL, root/prefix segments).
fn sanitize_cgroup_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    if trimmed.contains('\0') {
        return None;
    }
    let mut normalized = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            std::path::Component::Normal(seg) => normalized.push(seg),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    Some(normalized.to_string_lossy().into_owned())
}

/// Parse `/proc/self/cgroup` into `(cgroup_v2_rel_path, cgroup_v1_memory_rel_path)`.
///
/// - Unified cgroup v2 entry: `0::<path>` (e.g. `0::/system.slice/nanosiem-api.service`)
/// - Legacy cgroup v1 memory entry: `<id>:<controllers-containing-memory>:<path>`
///   (e.g. `6:memory:/docker/abc123` or `4:cpu,memory:/kubepods/pod1/ctr`)
pub fn parse_proc_cgroup_paths(contents: &str) -> (Option<String>, Option<String>) {
    let mut v2_rel = None;
    let mut v1_rel = None;
    for line in contents.lines() {
        let mut parts = line.splitn(3, ':');
        let Some(hier_id) = parts.next() else {
            continue;
        };
        let Some(controllers) = parts.next() else {
            continue;
        };
        let Some(path_raw) = parts.next() else {
            continue;
        };
        if hier_id.trim() == "0" && controllers.trim().is_empty() {
            if v2_rel.is_none() {
                v2_rel = sanitize_cgroup_rel_path(path_raw);
            }
        } else if controllers.split(',').any(|c| c.trim() == "memory") && v1_rel.is_none() {
            v1_rel = sanitize_cgroup_rel_path(path_raw);
        }
    }
    (v2_rel, v1_rel)
}

/// Parse reclaimable inactive file cache bytes from Linux cgroup `memory.stat`.
///
/// - cgroup v2: `inactive_file <bytes>`
/// - cgroup v1: prefers `total_inactive_file <bytes>` (includes child cgroups), falling back to `inactive_file`.
pub fn parse_cgroup_inactive_file_bytes(contents: &str, is_v2: bool) -> Option<u64> {
    let mut fallback_inactive = None;
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        if is_v2 {
            if key == "inactive_file" {
                return Some(val);
            }
        } else if key == "total_inactive_file" {
            return Some(val);
        } else if key == "inactive_file" {
            fallback_inactive = Some(val);
        }
    }
    fallback_inactive
}

/// Walk from `leaf_dir` up to `root_dir` (inclusive, bounded) to find the tightest finite
/// cgroup memory limit and read `current` + `working_set` (`current - inactive_file`) from
/// the limiting cgroup directory.
fn read_cgroup_hierarchy_memory(
    root_dir: &Path,
    rel_path: Option<&str>,
    limit_file: &str,
    current_file: &str,
    is_v2: bool,
) -> Option<(Option<u64>, Option<u64>, Option<u64>)> {
    let leaf_dir = match rel_path {
        Some(rel) if !rel.is_empty() => {
            let candidate = root_dir.join(rel);
            if candidate.join(limit_file).is_file() {
                candidate
            } else if root_dir.join(limit_file).is_file() {
                root_dir.to_path_buf()
            } else {
                return None;
            }
        }
        _ => {
            if root_dir.join(limit_file).is_file() {
                root_dir.to_path_buf()
            } else {
                return None;
            }
        }
    };

    let mut tightest_limit: Option<u64> = None;
    let mut limiting_dir: Option<PathBuf> = None;
    let mut cursor = leaf_dir.clone();
    for _ in 0..=MAX_CGROUP_ANCESTOR_DEPTH {
        if let Ok(raw_limit) = std::fs::read_to_string(cursor.join(limit_file)) {
            if let Some(limit) = parse_cgroup_memory_limit_bytes(&raw_limit) {
                if tightest_limit.is_none_or(|prev| limit < prev) {
                    tightest_limit = Some(limit);
                    limiting_dir = Some(cursor.clone());
                }
            }
        }
        if cursor == root_dir {
            break;
        }
        let Some(parent) = cursor.parent() else {
            break;
        };
        if !parent.starts_with(root_dir) {
            break;
        }
        cursor = parent.to_path_buf();
    }

    let stats_dir = limiting_dir.as_deref().unwrap_or(&leaf_dir);
    let current = std::fs::read_to_string(stats_dir.join(current_file))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok());
    let inactive_file = std::fs::read_to_string(stats_dir.join("memory.stat"))
        .ok()
        .and_then(|s| parse_cgroup_inactive_file_bytes(&s, is_v2));
    let working_set = match (current, inactive_file) {
        (Some(cur), Some(inact)) => Some(cur.saturating_sub(inact)),
        _ => None,
    };

    Some((tightest_limit, current, working_set))
}

/// Read local process RSS and Linux cgroup v2/v1 memory limit + container working-set bytes
/// by resolving the process's actual hierarchy from `proc_cgroup_path` under `cgroup_root`.
///
/// Handles both `--cgroupns=private` (container root `/sys/fs/cgroup/memory.max`) and
/// `--cgroupns=host` / systemd slices (`/sys/fs/cgroup/<rel_path>/memory.max` + ancestor caps).
/// Pure safe Rust; returns `None` fields cleanly on macOS or unlimited containers.
pub fn read_process_memory_from_roots(
    proc_status_path: &Path,
    proc_cgroup_path: &Path,
    cgroup_root: &Path,
) -> ProcessMemorySample {
    let rss_bytes = std::fs::read_to_string(proc_status_path)
        .ok()
        .and_then(|s| parse_proc_status_vm_rss_bytes(&s));

    let (v2_rel, v1_rel) = std::fs::read_to_string(proc_cgroup_path)
        .ok()
        .map(|s| parse_proc_cgroup_paths(&s))
        .unwrap_or((None, None));

    let (cgroup_limit_bytes, cgroup_current_bytes, cgroup_working_set_bytes) =
        if let Some(v2) = read_cgroup_hierarchy_memory(
            cgroup_root,
            v2_rel.as_deref(),
            "memory.max",
            "memory.current",
            true,
        ) {
            v2
        } else if let Some(v1) = read_cgroup_hierarchy_memory(
            &cgroup_root.join("memory"),
            v1_rel.as_deref(),
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
            false,
        ) {
            v1
        } else {
            (None, None, None)
        };

    ProcessMemorySample {
        rss_bytes,
        cgroup_limit_bytes,
        cgroup_current_bytes,
        cgroup_working_set_bytes,
    }
}

/// Read local process RSS and cgroup v2 (or v1 fallback) memory limit from explicit file paths.
///
/// Pure safe Rust; returns `None` fields cleanly on macOS or unlimited containers.
pub fn read_process_memory_from_paths(
    proc_status_path: &Path,
    cgroup_v2_max_path: &Path,
    cgroup_v2_current_path: &Path,
    cgroup_v1_limit_path: &Path,
    cgroup_v1_usage_path: &Path,
) -> ProcessMemorySample {
    let rss_bytes = std::fs::read_to_string(proc_status_path)
        .ok()
        .and_then(|s| parse_proc_status_vm_rss_bytes(&s));

    let (cgroup_limit_bytes, cgroup_current_bytes, cgroup_working_set_bytes) =
        match std::fs::read_to_string(cgroup_v2_max_path) {
            Ok(v2_max) => {
                let limit = parse_cgroup_memory_limit_bytes(&v2_max);
                let current = std::fs::read_to_string(cgroup_v2_current_path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                let inactive_file = cgroup_v2_max_path
                    .parent()
                    .and_then(|d| std::fs::read_to_string(d.join("memory.stat")).ok())
                    .and_then(|s| parse_cgroup_inactive_file_bytes(&s, true));
                let working_set = match (current, inactive_file) {
                    (Some(cur), Some(inact)) => Some(cur.saturating_sub(inact)),
                    _ => None,
                };
                (limit, current, working_set)
            }
            Err(_) => {
                let limit = std::fs::read_to_string(cgroup_v1_limit_path)
                    .ok()
                    .and_then(|s| parse_cgroup_memory_limit_bytes(&s));
                let current = std::fs::read_to_string(cgroup_v1_usage_path)
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok());
                let inactive_file = cgroup_v1_limit_path
                    .parent()
                    .and_then(|d| std::fs::read_to_string(d.join("memory.stat")).ok())
                    .and_then(|s| parse_cgroup_inactive_file_bytes(&s, false));
                let working_set = match (current, inactive_file) {
                    (Some(cur), Some(inact)) => Some(cur.saturating_sub(inact)),
                    _ => None,
                };
                (limit, current, working_set)
            }
        };

    ProcessMemorySample {
        rss_bytes,
        cgroup_limit_bytes,
        cgroup_current_bytes,
        cgroup_working_set_bytes,
    }
}

/// Read the current process's `/proc/self/status` `VmRSS` and Linux cgroup memory limit +
/// container working-set by resolving `/proc/self/cgroup` under `/sys/fs/cgroup` (falling back
/// to `/sys/fs/cgroup/memory.max` and cgroup v1 `/sys/fs/cgroup/memory/memory.limit_in_bytes`).
/// Gracefully yields `None` fields on macOS or unlimited containers.
pub fn read_local_process_memory() -> ProcessMemorySample {
    read_process_memory_from_roots(
        Path::new("/proc/self/status"),
        Path::new("/proc/self/cgroup"),
        Path::new("/sys/fs/cgroup"),
    )
}

/// Parse human-readable byte sizes such as `"10GB"`, `"4GiB"`, `"512MB"`, `"1.5GB"`, `"1048576"`.
pub fn parse_human_byte_size(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(v) = s.parse::<u64>() {
        return Some(v);
    }
    let upper = s.to_ascii_uppercase();
    let suffixes: &[(&str, u64)] = &[
        ("TIB", 1024 * 1024 * 1024 * 1024),
        ("TB", 1024 * 1024 * 1024 * 1024),
        ("GIB", 1024 * 1024 * 1024),
        ("GB", 1024 * 1024 * 1024),
        ("G", 1024 * 1024 * 1024),
        ("MIB", 1024 * 1024),
        ("MB", 1024 * 1024),
        ("M", 1024 * 1024),
        ("KIB", 1024),
        ("KB", 1024),
        ("K", 1024),
        ("B", 1),
    ];
    for &(sfx, mult) in suffixes {
        if let Some(num_str) = upper.strip_suffix(sfx) {
            let trimmed = num_str.trim();
            if let Ok(n) = trimmed.parse::<u64>() {
                return Some(n.saturating_mul(mult));
            }
            if let Ok(f) = trimmed.parse::<f64>() {
                if f.is_finite() && f >= 0.0 {
                    let prod = f * (mult as f64);
                    if prod.is_finite() && prod >= 0.0 {
                        return Some(prod.min(u64::MAX as f64) as u64);
                    }
                }
            }
            return None;
        }
    }
    None
}

/// Bounded iterative directory byte counter (never follows symlinks; bounded depth and entry count).
pub fn bounded_dir_used_bytes(root: &Path, max_depth: usize, max_entries: usize) -> Option<u64> {
    let meta = std::fs::symlink_metadata(root).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let mut total = 0u64;
    let mut visited = 0usize;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > max_entries {
                return Some(total);
            }
            let path = entry.path();
            let Ok(m) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.is_file() {
                total = total.saturating_add(m.len());
            } else if m.is_dir() && depth < max_depth {
                stack.push((path, depth + 1));
            }
        }
    }
    Some(total)
}

/// Resolve DuckDB spill cap in bytes from `NANO_OCSF_DUCKDB_MAX_TEMP_SIZE` (default `10 GiB`).
pub fn resolve_duckdb_max_temp_bytes_from_env() -> u64 {
    std::env::var("NANO_OCSF_DUCKDB_MAX_TEMP_SIZE")
        .ok()
        .and_then(|v| parse_human_byte_size(&v))
        .filter(|&b| b > 0)
        .unwrap_or(DEFAULT_DUCKDB_MAX_TEMP_BYTES)
}

/// Resolve `nano/spool` cached segment reader cap from `NANO_OCSF_MAX_CACHED_SEGMENT_READERS` (default `2048`).
pub fn resolve_max_cached_segment_readers_from_env() -> u64 {
    std::env::var("NANO_OCSF_MAX_CACHED_SEGMENT_READERS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_CACHED_SEGMENT_READERS)
}

/// Resolve `nano/spool` bounded open reader FD pool cap from `NANO_OCSF_MAX_OPEN_READERS` (default `512`).
pub fn resolve_max_open_readers_from_env() -> u64 {
    std::env::var("NANO_OCSF_MAX_OPEN_READERS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_MAX_OPEN_READER_FDS)
}

/// Resolve `nano/spool` pending compaction backlog ceiling from `NANO_HEADROOM_COMPACTION_BACKLOG_CAP` (default `256`).
pub fn resolve_compaction_backlog_cap_from_env() -> u64 {
    std::env::var("NANO_HEADROOM_COMPACTION_BACKLOG_CAP")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_COMPACTION_BACKLOG_CAP)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn status_classification_respects_exact_75_85_95_boundaries() {
        assert_eq!(HeadroomStatus::classify(-5.0), HeadroomStatus::Ok);
        assert_eq!(HeadroomStatus::classify(f64::NAN), HeadroomStatus::Ok);
        assert_eq!(HeadroomStatus::classify(0.0), HeadroomStatus::Ok);
        assert_eq!(HeadroomStatus::classify(74.99), HeadroomStatus::Ok);
        assert_eq!(HeadroomStatus::classify(75.0), HeadroomStatus::Warn);
        assert_eq!(HeadroomStatus::classify(84.99), HeadroomStatus::Warn);
        assert_eq!(HeadroomStatus::classify(85.0), HeadroomStatus::Alert);
        assert_eq!(HeadroomStatus::classify(94.99), HeadroomStatus::Alert);
        assert_eq!(HeadroomStatus::classify(95.0), HeadroomStatus::Critical);
        assert_eq!(HeadroomStatus::classify(115.0), HeadroomStatus::Critical);
        assert_eq!(HeadroomStatus::classify(f64::INFINITY), HeadroomStatus::Critical);

        assert!(!HeadroomStatus::Ok.is_alerting());
        assert!(!HeadroomStatus::Warn.is_alerting());
        assert!(HeadroomStatus::Alert.is_alerting());
        assert!(HeadroomStatus::Critical.is_alerting());

        // Serialized rounded utilization_pct and status must never disagree at threshold edges.
        let edge = HeadroomItem::from_values(
            "edge",
            HeadroomCategory::Memory,
            84_996.0,
            100_000.0,
            "bytes",
            "edge",
            "fix",
        )
        .unwrap();
        assert_eq!(edge.utilization_pct, 85.0);
        assert_eq!(edge.status, HeadroomStatus::Alert);
    }

    #[test]
    fn build_report_covers_all_resources_and_sorts_worst_first() {
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 12, 0, 0).unwrap();
        let inputs = HeadroomInputs {
            local_process_label: Some("nanosiem-jobs".to_string()),
            local_memory: Some(ProcessMemorySample {
                rss_bytes: Some(3_400_000_000),
                cgroup_limit_bytes: Some(4_000_000_000),
                cgroup_current_bytes: Some(3_500_000_000),
                cgroup_working_set_bytes: None,
            }), // 85.0% -> Alert
            spool_memory: Some(ProcessMemorySample {
                rss_bytes: Some(1_000_000_000),
                cgroup_limit_bytes: Some(4_000_000_000),
                cgroup_current_bytes: None,
                cgroup_working_set_bytes: None,
            }), // 25.0% -> Ok
            spills: vec![SpillHeadroomInput {
                resource: "duckdb_spill_bytes".to_string(),
                label: "DuckDB spill".to_string(),
                used_bytes: 9_600_000_000,
                cap_bytes: 10_000_000_000,
            }], // 96.0% -> Critical
            spool_segments: Some(SpoolSegmentsInput {
                active_segments_total: 1_600,
                l0_segments: 120,
                l1_segments: 80,
                l2_segments: 1_400,
                tombstoned_segments: 15,
                compaction_pending_segments: 112,
                max_cached_segment_readers: 2_048, // 78.125% -> Warn
                open_reader_fds: Some(460),
                max_open_reader_fds: 512,          // 89.84% -> Alert
                compaction_backlog_cap: 128,       // 87.5% -> Alert
            }),
            disks: vec![
                DiskHeadroomInput {
                    name: "nvme_data".to_string(),
                    display_name: "nano/spool NVMe".to_string(),
                    used_bytes: 820_000_000_000,
                    total_bytes: 1_000_000_000_000,
                    path: Some("/var/lib/nano".to_string()),
                }, // 82.0% -> Warn
                DiskHeadroomInput {
                    name: "postgres".to_string(),
                    display_name: "PostgreSQL".to_string(),
                    used_bytes: 20_000_000_000,
                    total_bytes: 100_000_000_000,
                    path: None,
                }, // 20.0% -> Ok
            ],
            query_lanes: vec![
                QueryLaneSnapshot {
                    lane: "interactive".to_string(),
                    in_flight: 6,
                    capacity: 6,
                    rejected_total: 4,
                }, // 100.0% -> Critical
                QueryLaneSnapshot {
                    lane: "priority0".to_string(),
                    in_flight: 1,
                    capacity: 4,
                    rejected_total: 0,
                }, // 25.0% -> Ok
            ],
            pg_pool: Some(PgPoolHeadroomInput {
                active_connections: 17,
                idle_connections: 3,
                total_connections: 20,
                max_connections: 20,
            }), // 85.0% -> Alert
            notes: Vec::new(),
        };

        let report = build_headroom_report(&inputs, now);
        assert_eq!(report.generated_at, now);
        assert_eq!(report.overall_status, HeadroomStatus::Critical);
        assert_eq!(report.warn_threshold_pct, 75.0);
        assert_eq!(report.alert_threshold_pct, 85.0);
        assert_eq!(report.critical_threshold_pct, 95.0);
        // Critical: query_lane_interactive (100%), duckdb_spill_bytes (96%) = 2
        // Alert: spool_compaction_backlog (87.5%), service_process_memory_rss (85%),
        //        pg_pool_utilization (85%) = 3
        // (spool_open_reader_fds and spool_active_segments are informational LRU caches -> Ok!)
        assert_eq!(report.alerting_count, 5);
        // Warn: disk_nvme_data (82%) = 1
        assert_eq!(report.warning_count, 1);
        assert_eq!(report.items.len(), 11);

        // Verify sorting order: highest severity + utilization first.
        assert_eq!(report.items[0].resource, "query_lane_interactive");
        assert_eq!(report.items[0].status, HeadroomStatus::Critical);
        assert_eq!(report.items[1].resource, "duckdb_spill_bytes");
        assert_eq!(report.items[1].status, HeadroomStatus::Critical);
        assert_eq!(report.items[2].resource, "spool_compaction_backlog");
        assert_eq!(report.items[2].status, HeadroomStatus::Alert);

        // Verify accurate process label in detail and informational LRU cache classification.
        let proc_item = report
            .items
            .iter()
            .find(|i| i.resource == "service_process_memory_rss")
            .unwrap();
        assert!(proc_item.detail.contains("nanosiem-jobs process"));
        let fd_item = report
            .items
            .iter()
            .find(|i| i.resource == "spool_open_reader_fds")
            .unwrap();
        assert_eq!(fd_item.status, HeadroomStatus::Ok);
        assert!((fd_item.utilization_pct - 89.84).abs() < 0.05);
        let seg_item = report
            .items
            .iter()
            .find(|i| i.resource == "spool_active_segments")
            .unwrap();
        assert_eq!(seg_item.status, HeadroomStatus::Ok);
        assert!((seg_item.utilization_pct - 78.13).abs() < 0.05);
        assert!(report.items.iter().all(|i| !i.remediation.is_empty()));
        assert!(report.items.iter().all(|i| !i.detail.is_empty()));
    }

    #[test]
    fn full_lru_caches_on_healthy_system_report_100_pct_without_alerting() {
        let report = build_headroom_report(
            &HeadroomInputs {
                spool_segments: Some(SpoolSegmentsInput {
                    active_segments_total: 1_024,
                    l0_segments: 4,
                    l1_segments: 20,
                    l2_segments: 1_000,
                    tombstoned_segments: 0,
                    compaction_pending_segments: 0,
                    max_cached_segment_readers: 1_024, // 100% cache occupancy
                    open_reader_fds: Some(512),
                    max_open_reader_fds: 512, // 100% LRU FD pool occupancy
                    compaction_backlog_cap: 128,
                }),
                ..HeadroomInputs::default()
            },
            Utc::now(),
        );
        assert_eq!(report.overall_status, HeadroomStatus::Ok);
        assert_eq!(report.alerting_count, 0);
        assert_eq!(report.warning_count, 0);
        let fd = report
            .items
            .iter()
            .find(|i| i.resource == "spool_open_reader_fds")
            .unwrap();
        assert_eq!(fd.utilization_pct, 100.0);
        assert_eq!(fd.status, HeadroomStatus::Ok);
        let seg = report
            .items
            .iter()
            .find(|i| i.resource == "spool_active_segments")
            .unwrap();
        assert_eq!(seg.utilization_pct, 100.0);
        assert_eq!(seg.status, HeadroomStatus::Ok);
    }

    #[test]
    fn unlimited_cgroup_and_macos_missing_procfs_produce_clean_notes_without_false_alerts() {
        let now = Utc::now();
        let inputs = HeadroomInputs {
            local_process_label: None,
            local_memory: Some(ProcessMemorySample {
                rss_bytes: Some(256 * 1024 * 1024),
                cgroup_limit_bytes: None,
                cgroup_current_bytes: None,
                cgroup_working_set_bytes: None,
            }),
            spool_memory: Some(ProcessMemorySample {
                rss_bytes: None,
                cgroup_limit_bytes: None,
                cgroup_current_bytes: None,
                cgroup_working_set_bytes: None,
            }),
            ..HeadroomInputs::default()
        };
        let report = build_headroom_report(&inputs, now);
        assert_eq!(report.overall_status, HeadroomStatus::Ok);
        assert!(report.items.is_empty());
        assert_eq!(report.notes.len(), 2);
        assert!(report.notes[0].contains("service_process_memory_rss"));
        assert!(report.notes[1].contains("spool_process_memory_rss"));
    }

    #[test]
    fn procfs_and_cgroup_v2_v1_readers_handle_all_linux_formats() {
        let proc_text = "Name:\tnanosiem-api\nVmSize:\t4096000 kB\nVmRSS:\t1048576 kB\n";
        assert_eq!(
            parse_proc_status_vm_rss_bytes(proc_text),
            Some(1_048_576 * 1024)
        );
        assert_eq!(parse_cgroup_memory_limit_bytes("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit_bytes("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_memory_limit_bytes("4294967296\n"), Some(4_294_967_296));

        let dir = tempfile::tempdir().unwrap();
        let proc_p = dir.path().join("status");
        let v2_max = dir.path().join("memory.max");
        let v2_cur = dir.path().join("memory.current");
        let v1_lim = dir.path().join("memory.limit_in_bytes");
        let v1_use = dir.path().join("memory.usage_in_bytes");

        std::fs::write(&proc_p, proc_text).unwrap();
        std::fs::write(&v1_lim, "2147483648\n").unwrap();
        std::fs::write(&v1_use, "1073741824\n").unwrap();

        // Fallback to cgroup v1 when v2 file does not exist.
        let s1 = read_process_memory_from_paths(&proc_p, &v2_max, &v2_cur, &v1_lim, &v1_use);
        assert_eq!(s1.rss_bytes, Some(1_048_576 * 1024));
        assert_eq!(s1.cgroup_limit_bytes, Some(2_147_483_648));
        assert_eq!(s1.cgroup_current_bytes, Some(1_073_741_824));

        // Cgroup v2 "max" -> unlimited (`None`), does NOT fall back to stale v1.
        std::fs::write(&v2_max, "max\n").unwrap();
        std::fs::write(&v2_cur, "536870912\n").unwrap();
        let s2 = read_process_memory_from_paths(&proc_p, &v2_max, &v2_cur, &v1_lim, &v1_use);
        assert_eq!(s2.cgroup_limit_bytes, None);
        assert_eq!(s2.cgroup_current_bytes, Some(536_870_912));

        // Cgroup v2 concrete cap -> preferred.
        std::fs::write(&v2_max, "8589934592\n").unwrap();
        let s3 = read_process_memory_from_paths(&proc_p, &v2_max, &v2_cur, &v1_lim, &v1_use);
        assert_eq!(s3.cgroup_limit_bytes, Some(8_589_934_592));
    }

    #[test]
    fn parse_human_size_and_bounded_dir_walk_work_safely() {
        assert_eq!(parse_human_byte_size("10GB"), Some(10 * 1024 * 1024 * 1024));
        assert_eq!(parse_human_byte_size("2.5GiB"), Some(2_684_354_560));
        assert_eq!(parse_human_byte_size("256MB"), Some(256 * 1024 * 1024));
        assert_eq!(parse_human_byte_size("8192"), Some(8192));
        assert_eq!(parse_human_byte_size("nope"), None);

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/one.tmp"), vec![0u8; 3000]).unwrap();
        std::fs::write(dir.path().join("a/b/two.tmp"), vec![0u8; 2000]).unwrap();
        assert_eq!(bounded_dir_used_bytes(dir.path(), 4, 100), Some(5000));
        // Entry cap bounds traversal cleanly without hanging.
        assert!(bounded_dir_used_bytes(dir.path(), 4, 1).is_some());
        assert_eq!(bounded_dir_used_bytes(&dir.path().join("absent"), 4, 100), None);
    }

    #[test]
    fn sanitize_resource_key_normalizes_to_prometheus_safe_token() {
        assert_eq!(sanitize_resource_key("NVMe / Data-01"), "nvme_data_01");
        assert_eq!(sanitize_resource_key("Priority 0"), "priority_0");
        assert_eq!(sanitize_resource_key("   "), "unknown");
    }

    #[test]
    fn proc_cgroup_non_root_hierarchy_v2_v1_and_working_set_oom_math() {
        // 1. Parse v2, v1, hybrid, colon-containing paths, and reject traversal attempts.
        assert_eq!(
            parse_proc_cgroup_paths("0::/system.slice/nanosiem-api.service\n"),
            (Some("system.slice/nanosiem-api.service".to_string()), None)
        );
        assert_eq!(
            parse_proc_cgroup_paths(
                "12:pids:/docker/abc\n6:cpu,memory:/kubepods/burstable/pod1/ctr\n0::/../../etc\n"
            ),
            (None, Some("kubepods/burstable/pod1/ctr".to_string()))
        );
        assert_eq!(
            parse_cgroup_inactive_file_bytes("anon 100\ninactive_file 250\nfile 400\n", true),
            Some(250)
        );
        assert_eq!(
            parse_cgroup_inactive_file_bytes(
                "inactive_file 100\ntotal_inactive_file 350\n",
                false
            ),
            Some(350)
        );

        // 2. Host-cgroupns / systemd slice (cgroup v2): host root has "max", real limit is
        //    under `/sys/fs/cgroup/system.slice/nano.service`, and child processes push
        //    working-set (`memory.current - inactive_file`) to 90% even though parent VmRSS is 12.5%.
        let dir = tempfile::tempdir().unwrap();
        let cg_root = dir.path().join("cgroup");
        let slice_dir = cg_root.join("system.slice/nano.service");
        std::fs::create_dir_all(&slice_dir).unwrap();

        let proc_status = dir.path().join("status");
        let proc_cgroup = dir.path().join("cgroup.proc");
        std::fs::write(&proc_status, "Name:\tnanosiem-api\nVmRSS:\t524288 kB\n").unwrap(); // 512 MiB
        std::fs::write(&proc_cgroup, "0::/system.slice/nano.service\n").unwrap();
        std::fs::write(cg_root.join("memory.max"), "max\n").unwrap();
        std::fs::write(slice_dir.join("memory.max"), "4294967296\n").unwrap(); // 4 GiB
        // 5.6 GiB total current - 2.0 GiB clean inactive_file = 3.6 GiB working-set (90% of 4 GiB!)
        std::fs::write(slice_dir.join("memory.current"), "6012954214\n").unwrap();
        std::fs::write(
            slice_dir.join("memory.stat"),
            "anon 3865470566\ninactive_file 2147483648\n",
        )
        .unwrap();

        let sample = read_process_memory_from_roots(&proc_status, &proc_cgroup, &cg_root);
        assert_eq!(sample.rss_bytes, Some(512 * 1024 * 1024));
        assert_eq!(sample.cgroup_limit_bytes, Some(4 * 1024 * 1024 * 1024));
        assert_eq!(
            sample.cgroup_working_set_bytes,
            Some(6_012_954_214 - 2_147_483_648)
        );
        assert_eq!(
            sample.effective_used_bytes(),
            Some(6_012_954_214 - 2_147_483_648)
        );

        let report = build_headroom_report(
            &HeadroomInputs {
                local_memory: Some(sample),
                ..HeadroomInputs::default()
            },
            Utc::now(),
        );
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].status, HeadroomStatus::Alert); // 90.0%
        assert!(report.items[0].detail.contains("working-set"));

        // 3. Leaf "max" inheriting tighter parent pod slice limit.
        let pod_dir = cg_root.join("kubepods.slice/pod1.slice");
        let leaf_dir = pod_dir.join("cri-containerd-leaf.scope");
        std::fs::create_dir_all(&leaf_dir).unwrap();
        std::fs::write(&proc_cgroup, "0::/kubepods.slice/pod1.slice/cri-containerd-leaf.scope\n")
            .unwrap();
        std::fs::write(pod_dir.join("memory.max"), "2147483648\n").unwrap(); // 2 GiB
        std::fs::write(pod_dir.join("memory.current"), "1900000000\n").unwrap();
        std::fs::write(pod_dir.join("memory.stat"), "inactive_file 1500000000\n").unwrap(); // 400 MB ws
        std::fs::write(leaf_dir.join("memory.max"), "max\n").unwrap();
        let pod_sample = read_process_memory_from_roots(&proc_status, &proc_cgroup, &cg_root);
        assert_eq!(pod_sample.cgroup_limit_bytes, Some(2 * 1024 * 1024 * 1024));
        // Clean page cache subtracted: working-set 400 MB < VmRSS 512 MiB -> max(ws, rss) = 512 MiB (25% Ok!)
        assert_eq!(pod_sample.effective_used_bytes(), Some(512 * 1024 * 1024));

        // 4. Cgroup v1 non-root memory hierarchy fallback.
        let v1_root = dir.path().join("cg_v1");
        let v1_ctr = v1_root.join("memory/docker/ctr99");
        std::fs::create_dir_all(&v1_ctr).unwrap();
        std::fs::write(&proc_cgroup, "6:memory:/docker/ctr99\n").unwrap();
        std::fs::write(v1_ctr.join("memory.limit_in_bytes"), "2147483648\n").unwrap();
        std::fs::write(v1_ctr.join("memory.usage_in_bytes"), "2000000000\n").unwrap();
        std::fs::write(v1_ctr.join("memory.stat"), "total_inactive_file 100000000\n").unwrap();
        let v1_sample = read_process_memory_from_roots(&proc_status, &proc_cgroup, &v1_root);
        assert_eq!(v1_sample.cgroup_limit_bytes, Some(2_147_483_648));
        assert_eq!(v1_sample.cgroup_working_set_bytes, Some(1_900_000_000));
        assert_eq!(v1_sample.effective_used_bytes(), Some(1_900_000_000));
    }

    #[test]
    fn default_compaction_backlog_cap_accommodates_multi_class_waves_while_catching_stalls() {
        assert_eq!(DEFAULT_COMPACTION_BACKLOG_CAP, 256);
        // 20 active OCSF classes reaching threshold 8 simultaneously (= 160 segments) stays Ok.
        let normal_wave = build_headroom_report(
            &HeadroomInputs {
                spool_segments: Some(SpoolSegmentsInput {
                    active_segments_total: 400,
                    l0_segments: 160,
                    l1_segments: 40,
                    l2_segments: 200,
                    tombstoned_segments: 50,
                    compaction_pending_segments: 160,
                    max_cached_segment_readers: 2_048,
                    open_reader_fds: None,
                    max_open_reader_fds: 512,
                    compaction_backlog_cap: DEFAULT_COMPACTION_BACKLOG_CAP,
                }),
                ..HeadroomInputs::default()
            },
            Utc::now(),
        );
        let wave_item = normal_wave
            .items
            .iter()
            .find(|i| i.resource == "spool_compaction_backlog")
            .unwrap();
        assert_eq!(wave_item.status, HeadroomStatus::Ok);

        // Sustained runaway stall (248 pending segments >= 95% of 256) triggers Critical.
        let stalled = build_headroom_report(
            &HeadroomInputs {
                spool_segments: Some(SpoolSegmentsInput {
                    active_segments_total: 600,
                    l0_segments: 220,
                    l1_segments: 28,
                    l2_segments: 352,
                    tombstoned_segments: 50,
                    compaction_pending_segments: 248,
                    max_cached_segment_readers: 2_048,
                    open_reader_fds: None,
                    max_open_reader_fds: 512,
                    compaction_backlog_cap: DEFAULT_COMPACTION_BACKLOG_CAP,
                }),
                ..HeadroomInputs::default()
            },
            Utc::now(),
        );
        let stall_item = stalled
            .items
            .iter()
            .find(|i| i.resource == "spool_compaction_backlog")
            .unwrap();
        assert_eq!(stall_item.status, HeadroomStatus::Critical);
    }
}
