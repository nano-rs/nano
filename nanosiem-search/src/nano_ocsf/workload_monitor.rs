// SPDX-License-Identifier: AGPL-3.0-or-later

//! Adaptive Search Workload Monitor (`#309`), `<100 us` Pre-Flight Cost Gate,
//! Adaptive Velocity ETA Elevation, Live `SearchJobProgress` Tracker, and
//! `ScratchQuotaManager` for `nano_ocsf` mode (NAN-6092 Part B).
//!
//! Strictly pure safe Rust (ZERO `unsafe`, ZERO ClickHouse, ZERO mid-query
//! `duckdb_memory()` polling): reads Linux cgroup v2 `/sys/fs/cgroup/memory.current`
//! + `memory.max` with `/proc/self/status` `VmRSS` fallback, scratch filesystem
//! capacity via `live_store::query_fs_stats`, DuckDB permit gate saturation, and
//! active inflight query counts.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration as StdDuration, SystemTime, UNIX_EPOCH};

use nano_spool::query::gear1::QueryTelemetry;
use nano_spool::query::gear2_duckdb::{
    global_duckdb_concurrency_gate, heavy_duckdb_concurrency_gate,
};
use nano_spool::query::{prune_cold_segments, AggFunc, PipeStage};
use nano_spool::storage::live_store::{query_fs_stats, FsDiskStats};
use nano_spool::storage::{NvmeLruCache, SegmentFormat};
use nano_spool::types::{CmpOp, FilterExpr, RbacScope};
use nanosiem_core::query::Command;
use nanosiem_core::search::SearchJobProgress;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::adapter::CompiledUiQuery;
use super::backend::NanoMetadataSnapshot;
use super::pipes::PostPipeStage;

/// Background sampling cadence for [`WorkloadMonitor`].
pub const WORKLOAD_SAMPLE_INTERVAL: StdDuration = StdDuration::from_millis(250);

/// Default maximum authorized rows allowed on the interactive lane under `Normal` pressure.
pub const DEFAULT_PREFLIGHT_MAX_INTERACTIVE_ROWS_NORMAL: u64 = 10_000_000;
/// Default maximum authorized rows allowed on the interactive lane under `Warm` or `Hot` pressure.
pub const DEFAULT_PREFLIGHT_MAX_INTERACTIVE_ROWS_PRESSURED: u64 = 2_000_000;
/// Default maximum uncached cold Parquet bytes allowed on the interactive lane (`512 MiB`).
pub const DEFAULT_PREFLIGHT_MAX_COLD_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum surviving cold Parquet files allowed on the interactive lane.
pub const DEFAULT_PREFLIGHT_MAX_COLD_FILES: usize = 32;

/// Default delay before checking query velocity ETA (`2.5s`).
pub const DEFAULT_VELOCITY_CHECK_MS: u64 = 2_500;
/// Default projected interactive wall-time SLA under `Normal` pressure (`15s`).
pub const DEFAULT_VELOCITY_SLA_NORMAL_MS: u64 = 15_000;
/// Default projected interactive wall-time SLA under `Warm`/`Hot` pressure (`4s`).
pub const DEFAULT_VELOCITY_SLA_PRESSURED_MS: u64 = 4_000;

/// Default global DuckDB scratch byte quota (`32 GiB`).
pub const DEFAULT_MAX_TOTAL_SCRATCH_BYTES: u64 = 32 * 1024 * 1024 * 1024;
/// Default bounded wait for a cooperative scratch reservation (`30s`, env
/// `NANO_OCSF_SCRATCH_ACQUIRE_WAIT_MS`). Queued dashboard panels wait for a lease to free
/// instead of failing with `QuotaExceeded` (kestrel P0, 2026-12-05).
pub const DEFAULT_SCRATCH_ACQUIRE_WAIT_MS: u64 = 30_000;
/// Default number of concurrent per-query scratch slots the non-Priority-0 budget must hold
/// (env `NANO_OCSF_INTERACTIVE_SCRATCH_SLOTS`). Per-query interactive reservations are clamped
/// to `interactive_max_bytes / slots` so a legacy `NANO_OCSF_DUCKDB_MAX_TEMP_SIZE=10GB` can no
/// longer limit a 32 GiB scratch volume to two concurrent queries.
pub const DEFAULT_INTERACTIVE_SCRATCH_SLOTS: u64 = 8;
/// Floor for a clamped per-query scratch reservation (`64 MiB`).
pub const MIN_PER_QUERY_SCRATCH_BYTES: u64 = 64 * 1024 * 1024;

/// Floor for the permanent spill-directory lease held by each long-lived `QueryEngine`
/// (`engine` / `cold_duckdb_p0_engine` / `heavy_duckdb_engine`, `64 MiB`).
pub const ENGINE_SPILL_LEASE_BYTES: u64 = 64 * 1024 * 1024;

/// Ceiling for each permanent long-lived `QueryEngine` DuckDB disk-spill lease (`1 GiB`).
/// On 4 GiB containers (where DuckDB RAM `memory_limit` is `384 MiB`), legitimate hot Gear-2
/// `timechart` / `streamstats` / `sort` queries need NVMe spill headroom above `64 MiB` so
/// disk spilling completes cleanly instead of returning `503 RESOURCE_EXHAUSTED`.
pub const MAX_ENGINE_SPILL_LEASE_BYTES: u64 = 1024 * 1024 * 1024;

/// Compute the per-engine permanent DuckDB disk-spill lease (`[64 MiB ..= 1 GiB]`, bounded to
/// `<= 1/16` of `max_total_scratch_bytes` so all three permanent engines together use at most
/// `3/16` of the scratch volume). The engine's DuckDB `max_temp_directory_size` is pinned 1:1
/// to this exact byte count via [`format_duckdb_size`].
pub fn engine_spill_lease_bytes_for_scratch(max_total_scratch_bytes: u64) -> u64 {
    let sixteenth = align_scratch_bytes(max_total_scratch_bytes / 16);
    sixteenth.clamp(ENGINE_SPILL_LEASE_BYTES, MAX_ENGINE_SPILL_LEASE_BYTES)
}

/// Clamp a configured per-query DuckDB spill size so `slots` concurrent reservations fit inside
/// `budget_bytes`. The result never exceeds `configured_bytes` (an operator's smaller cap is
/// never raised to the [`MIN_PER_QUERY_SCRATCH_BYTES`] floor) nor `budget_bytes`, and is aligned
/// by [`align_scratch_bytes`] so the exact same value can be handed to DuckDB
/// `SET max_temp_directory_size` (see [`format_duckdb_size`]) and reserved 1:1.
pub fn clamp_per_query_scratch_bytes(configured_bytes: u64, budget_bytes: u64, slots: u64) -> u64 {
    let per_slot = budget_bytes / slots.max(1);
    let floor = MIN_PER_QUERY_SCRATCH_BYTES.min(budget_bytes);
    let clamped = configured_bytes.min(per_slot.max(floor));
    align_scratch_bytes(clamped)
}

/// Round a scratch byte count DOWN to a whole MiB (or, below 1 MiB, keep it exact) so it can
/// be rendered as a DuckDB size literal without rounding up past a reservation.
pub fn align_scratch_bytes(bytes: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    if bytes >= MIB {
        (bytes / MIB) * MIB
    } else {
        bytes
    }
}

/// Format a MiB-aligned byte count as a DuckDB size literal (`"2048MiB"`).
pub fn format_mib_size(bytes: u64) -> String {
    format!("{}MiB", bytes / (1024 * 1024))
}

/// Canonical DuckDB `max_temp_directory_size` literal for an exact byte count, using binary
/// (`1024`-based) units DuckDB and [`parse_size_bytes`] agree on (`"2GiB"`, `"1600MiB"`,
/// `"512KiB"`, `"100B"`). `parse_size_bytes(&format_duckdb_size(b)) == Some(b)` for every `b`,
/// so the DuckDB spill cap and the [`ScratchQuotaManager`] reservation can never diverge.
pub fn format_duckdb_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes > 0 && bytes % GIB == 0 {
        format!("{}GiB", bytes / GIB)
    } else if bytes > 0 && bytes % MIB == 0 {
        format!("{}MiB", bytes / MIB)
    } else if bytes > 0 && bytes % KIB == 0 {
        format!("{}KiB", bytes / KIB)
    } else {
        format!("{bytes}B")
    }
}

/// Resolve `NANO_OCSF_INTERACTIVE_SCRATCH_SLOTS` (default [`DEFAULT_INTERACTIVE_SCRATCH_SLOTS`]).
pub fn interactive_scratch_slots_from_env() -> u64 {
    std::env::var("NANO_OCSF_INTERACTIVE_SCRATCH_SLOTS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(DEFAULT_INTERACTIVE_SCRATCH_SLOTS)
}

/// Minimum required free disk percentage on the scratch filesystem (`10%`, decoupled from the 80% hot-tier eviction watermark).
pub const DEFAULT_MIN_SCRATCH_FREE_DISK_PCT: f64 = 10.0;
/// Default WLM `Hot` disk free-percentage threshold (`10.0%`, env `NANO_OCSF_WLM_HOT_SCRATCH_FREE_PCT`).
pub const DEFAULT_WLM_HOT_SCRATCH_FREE_PCT: f64 = 10.0;
/// Default WLM `Hot` disk free-bytes threshold (`25 GiB`, env `NANO_OCSF_WLM_HOT_SCRATCH_FREE_BYTES`).
pub const DEFAULT_WLM_HOT_SCRATCH_FREE_BYTES: u64 = 25 * 1024 * 1024 * 1024;

/// Reason tag stamped in logs/diagnostics when pre-flight cost gate escalates a query.
pub const ESCALATION_REASON_PREFLIGHT_COST: &str = "preflight_cost";
/// Reason tag stamped in logs/diagnostics when velocity ETA auto-escalates a query.
pub const ESCALATION_REASON_VELOCITY_ETA: &str = "velocity_eta";

/// Lock-free search node pressure state published by [`WorkloadMonitor`].
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureState {
    Normal = 0,
    Warm = 1,
    Hot = 2,
}

impl PressureState {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Warm,
            2 => Self::Hot,
            _ => Self::Normal,
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Warm => "warm",
            Self::Hot => "hot",
        }
    }

    #[inline]
    pub const fn is_pressured(self) -> bool {
        !matches!(self, Self::Normal)
    }
}

/// Diagnostic snapshot emitted by [`WorkloadMonitor::snapshot`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkloadSnapshot {
    pub pressure: PressureState,
    pub cgroup_memory_current_bytes: Option<u64>,
    pub cgroup_memory_max_bytes: Option<u64>,
    pub cgroup_ram_pct: Option<f64>,
    pub process_rss_bytes: Option<u64>,
    pub scratch_total_bytes: Option<u64>,
    pub scratch_available_bytes: Option<u64>,
    pub scratch_free_pct: Option<f64>,
    pub interactive_duckdb_active: usize,
    pub interactive_duckdb_max: usize,
    pub heavy_duckdb_active: usize,
    pub heavy_duckdb_max: usize,
    pub active_inflight_queries: u64,
    pub sampled_at_ms: u64,
}

impl Default for WorkloadSnapshot {
    fn default() -> Self {
        Self {
            pressure: PressureState::Normal,
            cgroup_memory_current_bytes: None,
            cgroup_memory_max_bytes: None,
            cgroup_ram_pct: None,
            process_rss_bytes: None,
            scratch_total_bytes: None,
            scratch_available_bytes: None,
            scratch_free_pct: None,
            interactive_duckdb_active: 0,
            interactive_duckdb_max: 0,
            heavy_duckdb_active: 0,
            heavy_duckdb_max: 0,
            active_inflight_queries: 0,
            sampled_at_ms: 0,
        }
    }
}

#[inline]
pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Pure safe Linux cgroup v2 memory reader (`/sys/fs/cgroup/memory.current` + `memory.max`).
///
/// Returns `(current_bytes, max_bytes_opt)`. When `memory.max` contains `"max"` (unlimited)
/// or cannot be parsed as a positive integer, `max_bytes_opt` is `None`.
pub fn read_cgroup_memory_from_paths(
    current_path: &Path,
    max_path: &Path,
) -> Option<(u64, Option<u64>)> {
    let current_raw = std::fs::read_to_string(current_path).ok()?;
    let current = current_raw.trim().parse::<u64>().ok()?;
    let max = std::fs::read_to_string(max_path)
        .ok()
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("max") {
                None
            } else {
                trimmed.parse::<u64>().ok().filter(|&v| v > 0)
            }
        });
    Some((current, max))
}

/// Parse `VmRSS:` (in kB) from Linux `/proc/self/status` contents into bytes
/// (delegated to `nano_budget`).
pub fn parse_proc_status_vm_rss_bytes(contents: &str) -> Option<u64> {
    nano_budget::parse_proc_status_vm_rss_bytes(contents)
}

/// Pure safe Linux `/proc/self/status` `VmRSS` reader (fallback when cgroup v2 is absent).
pub fn read_proc_status_vm_rss_from_path(status_path: &Path) -> Option<u64> {
    let contents = std::fs::read_to_string(status_path).ok()?;
    parse_proc_status_vm_rss_bytes(&contents)
}

/// Parse `MemTotal:` and `MemAvailable:` from Linux `/proc/meminfo` contents into
/// `(mem_total_bytes, mem_available_bytes)` (delegated to `nano_budget`).
pub fn parse_proc_meminfo_bytes(contents: &str) -> Option<(u64, u64)> {
    nano_budget::parse_proc_meminfo_bytes(contents)
}

/// Pure safe Linux `/proc/meminfo` reader (fallback when cgroup v2 `memory.max == "max"` and
/// `NANO_OCSF_MEMORY_BUDGET_BYTES` is unset).
pub fn read_proc_meminfo_from_path(meminfo_path: &Path) -> Option<(u64, u64)> {
    let contents = std::fs::read_to_string(meminfo_path).ok()?;
    parse_proc_meminfo_bytes(&contents)
}

/// Resolve `(cgroup_current, cgroup_max, effective_ram_pct)` for the production sampler path.
///
/// When `budget.memory_source` is [`nano_budget::BudgetSource::HostRam`] or
/// [`nano_budget::BudgetSource::Fallback`] (no finite cgroup cap and no explicit memory override),
/// prefer `/proc/meminfo` `MemAvailable` (which excludes reclaimable Linux page cache) instead of
/// dividing an uncapped cgroup's `memory.current` (which includes page cache) by a role-share
/// fraction of host RAM (P2-4).
fn resolve_production_memory_pressure(
    budget: &nano_budget::RuntimeResourceBudget,
    cgroup_current: Option<u64>,
    proc_rss: Option<u64>,
    fallback_memory_budget_bytes: Option<u64>,
    proc_meminfo: Option<(u64, u64)>,
) -> (Option<u64>, Option<u64>, Option<f64>) {
    let uncapped_host = matches!(
        budget.memory_source,
        nano_budget::BudgetSource::HostRam | nano_budget::BudgetSource::Fallback
    );
    if uncapped_host && fallback_memory_budget_bytes.is_none() {
        if let Some((total, avail)) = proc_meminfo {
            if total > 0 {
                let used = total.saturating_sub(avail);
                let pct = ((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0);
                return (cgroup_current, None, Some(pct));
            }
        }
        // Non-Linux (e.g. macOS) where `/proc/meminfo` is absent: compare process RSS only
        // (never uncapped cgroup `memory.current` containing host page cache).
        let limit = Some(budget.effective_memory_bytes);
        let pct = match (proc_rss, limit) {
            (Some(used), Some(lim)) if lim > 0 => {
                Some(((used as f64 / lim as f64) * 100.0).clamp(0.0, 100.0))
            }
            _ => None,
        };
        return (cgroup_current, limit, pct);
    }

    let max = fallback_memory_budget_bytes
        .map(|explicit| explicit.min(budget.effective_memory_bytes))
        .or(Some(budget.effective_memory_bytes));
    let pct = match (cgroup_current.or(proc_rss), max) {
        (Some(used), Some(limit)) if limit > 0 => {
            Some(((used as f64 / limit as f64) * 100.0).clamp(0.0, 100.0))
        }
        _ => proc_meminfo.and_then(|(total, avail)| {
            if total > 0 {
                let used = total.saturating_sub(avail);
                Some(((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0))
            } else {
                None
            }
        }),
    };
    (cgroup_current, max, pct)
}

/// Dual-condition disk `PressureState::Hot` thresholds (NAN-6099):
/// disk pressure triggers `Hot` ONLY when BOTH `scratch_free_pct < min_free_pct`
/// AND `scratch_available_bytes < min_free_bytes`, preventing false `Hot` flaps on
/// large disks hovering near the 80% hot-tier eviction watermark.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WlmDiskHotThresholds {
    pub min_free_pct: f64,
    pub min_free_bytes: u64,
}

impl Default for WlmDiskHotThresholds {
    fn default() -> Self {
        Self {
            min_free_pct: DEFAULT_WLM_HOT_SCRATCH_FREE_PCT,
            min_free_bytes: DEFAULT_WLM_HOT_SCRATCH_FREE_BYTES,
        }
    }
}

impl WlmDiskHotThresholds {
    pub fn from_env() -> Self {
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with<F>(get_env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let min_free_pct = get_env("NANO_OCSF_WLM_HOT_SCRATCH_FREE_PCT")
            .and_then(|s| s.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0 && *v < 100.0)
            .unwrap_or(DEFAULT_WLM_HOT_SCRATCH_FREE_PCT);
        let min_free_bytes = get_env("NANO_OCSF_WLM_HOT_SCRATCH_FREE_BYTES")
            .and_then(|s| parse_size_bytes(s.trim()))
            .filter(|&b| b > 0)
            .unwrap_or(DEFAULT_WLM_HOT_SCRATCH_FREE_BYTES);
        Self {
            min_free_pct,
            min_free_bytes,
        }
    }
}

/// Pure classification function mapping resource telemetry to [`PressureState`]:
/// - `Hot`: `cgroup_ram_pct > 80%` OR (`scratch_free_pct < min_free_pct` AND `scratch_available_bytes < min_free_bytes`)
/// - `Warm`: `cgroup_ram_pct > 65%` OR interactive DuckDB permits `>= 4/6` (proportionally `>= 2/3`)
/// - `Normal`: otherwise.
pub fn classify_pressure_with_thresholds(
    cgroup_ram_pct: Option<f64>,
    scratch_free_pct: Option<f64>,
    scratch_available_bytes: Option<u64>,
    interactive_active: usize,
    interactive_max: usize,
    disk_hot: WlmDiskHotThresholds,
) -> PressureState {
    let disk_hot_triggered = scratch_free_pct.is_some_and(|free| free < disk_hot.min_free_pct)
        && scratch_available_bytes.is_some_and(|avail| avail < disk_hot.min_free_bytes);
    if cgroup_ram_pct.is_some_and(|pct| pct > 80.0) || disk_hot_triggered {
        return PressureState::Hot;
    }
    let duckdb_warm =
        interactive_max > 0 && interactive_active.saturating_mul(6) >= interactive_max.saturating_mul(4);
    if cgroup_ram_pct.is_some_and(|pct| pct > 65.0) || duckdb_warm {
        return PressureState::Warm;
    }
    PressureState::Normal
}

/// Backwards-compatible helper classifying pressure with default [`WlmDiskHotThresholds`]
/// (treats an omitted `scratch_available_bytes` as `0` so pure percentage-only callers test `<10%`).
pub fn classify_pressure(
    cgroup_ram_pct: Option<f64>,
    scratch_free_pct: Option<f64>,
    interactive_active: usize,
    interactive_max: usize,
) -> PressureState {
    let avail = scratch_free_pct.map(|_| 0u64);
    classify_pressure_with_thresholds(
        cgroup_ram_pct,
        scratch_free_pct,
        avail,
        interactive_active,
        interactive_max,
        WlmDiskHotThresholds::default(),
    )
}

#[derive(Debug, Clone)]
struct SamplerPaths {
    cgroup_current: PathBuf,
    cgroup_max: PathBuf,
    proc_status: PathBuf,
    proc_meminfo: PathBuf,
    scratch_dir: PathBuf,
    fallback_memory_budget_bytes: Option<u64>,
    disk_hot_thresholds: WlmDiskHotThresholds,
    fs_stats_override: Option<FsDiskStats>,
    /// `true` only when unit tests inject synthetic `/tmp` cgroup/proc paths.
    use_test_probe_paths: bool,
}

impl SamplerPaths {
    fn for_scratch_dir(scratch_dir: PathBuf) -> Self {
        let fallback_memory_budget_bytes = std::env::var(nano_budget::ENV_MEMORY_BUDGET_BYTES)
            .ok()
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| parse_size_bytes(s.trim()))
            .filter(|&b| b > 0)
            .or_else(|| {
                std::env::var("NANO_OCSF_MEMORY_BUDGET_BYTES")
                    .ok()
                    .filter(|s| !nano_budget::is_auto_or_empty(s))
                    .and_then(|s| parse_size_bytes(s.trim()))
                    .filter(|&b| b > 0)
            });
        Self {
            cgroup_current: PathBuf::from("/sys/fs/cgroup/memory.current"),
            cgroup_max: PathBuf::from("/sys/fs/cgroup/memory.max"),
            proc_status: PathBuf::from("/proc/self/status"),
            proc_meminfo: PathBuf::from("/proc/meminfo"),
            scratch_dir,
            fallback_memory_budget_bytes,
            disk_hot_thresholds: WlmDiskHotThresholds::from_env(),
            fs_stats_override: None,
            use_test_probe_paths: false,
        }
    }
}

/// Shared inner state polled by the `250ms` background thread and read lock-free on the hot path.
struct WorkloadMonitorInner {
    pressure: AtomicU8,
    active_inflight: AtomicU64,
    queries_completed: AtomicU64,
    last_pool_evict_ms: AtomicU64,
    latest: RwLock<WorkloadSnapshot>,
    paths: RwLock<SamplerPaths>,
    stop_lock: Mutex<bool>,
    stop_cvar: Condvar,
    started: AtomicBool,
}

impl WorkloadMonitorInner {
    fn sample_once(&self) -> WorkloadSnapshot {
        let paths = self
            .paths
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone());

        let proc_rss = read_proc_status_vm_rss_from_path(&paths.proc_status);
        let (cgroup_current, cgroup_max, effective_ram_pct) = if paths.use_test_probe_paths {
            let (cur, max) =
                match read_cgroup_memory_from_paths(&paths.cgroup_current, &paths.cgroup_max) {
                    Some((cur, max)) => (Some(cur), max),
                    None => (None, None),
                };
            let pct = match (cur, max) {
                (Some(c), Some(m)) if m > 0 => {
                    Some(((c as f64 / m as f64) * 100.0).clamp(0.0, 100.0))
                }
                _ => match (cur.or(proc_rss), paths.fallback_memory_budget_bytes) {
                    (Some(used), Some(budget)) if budget > 0 => {
                        Some(((used as f64 / budget as f64) * 100.0).clamp(0.0, 100.0))
                    }
                    _ => read_proc_meminfo_from_path(&paths.proc_meminfo).and_then(
                        |(total, avail)| {
                            if total > 0 {
                                let used = total.saturating_sub(avail);
                                Some(((used as f64 / total as f64) * 100.0).clamp(0.0, 100.0))
                            } else {
                                None
                            }
                        },
                    ),
                },
            };
            (cur, max, pct)
        } else {
            // Production path: hierarchical cgroup v2/v1 + host RAM via `nano-budget`
            // (fixes cgroup v1 K8s nodes, Docker `--cgroupns=host`, bare-metal Linux, and macOS).
            let budget = nano_budget::RuntimeResourceBudget::detect();
            let cur = nano_budget::read_current_memory_usage_bytes();
            let meminfo = read_proc_meminfo_from_path(&paths.proc_meminfo);
            resolve_production_memory_pressure(
                budget,
                cur,
                proc_rss,
                paths.fallback_memory_budget_bytes,
                meminfo,
            )
        };

        let (scratch_total_bytes, scratch_available_bytes, scratch_free_pct) =
            match paths.fs_stats_override.or_else(|| query_fs_stats(&paths.scratch_dir)) {
                Some(fs) if fs.total_bytes > 0 => {
                    let free_pct =
                        ((fs.available_bytes as f64 / fs.total_bytes as f64) * 100.0).clamp(0.0, 100.0);
                    (Some(fs.total_bytes), Some(fs.available_bytes), Some(free_pct))
                }
                _ => (None, None, None),
            };

        let int_gate = global_duckdb_concurrency_gate();
        let heavy_gate = heavy_duckdb_concurrency_gate();
        let interactive_active = int_gate.active_count();
        let interactive_max = int_gate.max_concurrent();
        let heavy_active = heavy_gate.active_count();
        let heavy_max = heavy_gate.max_concurrent();
        let active_inflight_queries = self.active_inflight.load(Ordering::Relaxed);

        let pressure = classify_pressure_with_thresholds(
            effective_ram_pct,
            scratch_free_pct,
            scratch_available_bytes,
            interactive_active,
            interactive_max,
            paths.disk_hot_thresholds,
        );

        let sampled_at_ms = now_epoch_ms();
        let snap = WorkloadSnapshot {
            pressure,
            cgroup_memory_current_bytes: cgroup_current,
            cgroup_memory_max_bytes: cgroup_max,
            cgroup_ram_pct: effective_ram_pct,
            process_rss_bytes: proc_rss,
            scratch_total_bytes,
            scratch_available_bytes,
            scratch_free_pct,
            interactive_duckdb_active: interactive_active,
            interactive_duckdb_max: interactive_max,
            heavy_duckdb_active: heavy_active,
            heavy_duckdb_max: heavy_max,
            active_inflight_queries,
            sampled_at_ms,
        };
        let prev_pressure = PressureState::from_u8(
            self.pressure.swap(pressure.as_u8(), Ordering::AcqRel),
        );
        if let Ok(mut guard) = self.latest.write() {
            *guard = snap.clone();
        }
        // Carbon #480 #2: proactively evict idle DuckDB connection pools (Interactive, Heavy,
        // ColdParquet, Priority0, and QueryEngine pools) and trim glibc C++ arenas whenever
        // memory/slot pressure enters `Warm` or `Hot`, and periodically (every 2s) while pressured.
        if pressure.is_pressured() {
            let escalated = pressure > prev_pressure;
            let last_ms = self.last_pool_evict_ms.load(Ordering::Acquire);
            if escalated || sampled_at_ms.saturating_sub(last_ms) >= 2_000 {
                self.last_pool_evict_ms
                    .store(sampled_at_ms, Ordering::Release);
                let evicted_core = nano_spool::query::gear2_duckdb::evict_all_idle_duckdb_pools();
                let evicted_p0 = super::lanes::evict_priority0_duckdb_pool();
                let total_evicted = evicted_core.saturating_add(evicted_p0);
                if total_evicted > 0 {
                    tracing::info!(
                        pressure = pressure.as_str(),
                        evicted_idle_duckdb_conns = total_evicted,
                        "Evicted idle DuckDB pools under workload pressure"
                    );
                }
            }
        }
        snap
    }
}

/// Adaptive Search Workload Monitor (`#309`) with a clean `250ms` background sampler and
/// lock-free `AtomicU8` pressure state reads on the search hot path.
pub struct WorkloadMonitor {
    inner: Arc<WorkloadMonitorInner>,
    sampler_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl WorkloadMonitor {
    /// Construct a new [`WorkloadMonitor`] for `scratch_dir` and take an initial synchronous sample.
    pub fn new(scratch_dir: PathBuf) -> Self {
        let inner = Arc::new(WorkloadMonitorInner {
            pressure: AtomicU8::new(PressureState::Normal.as_u8()),
            active_inflight: AtomicU64::new(0),
            queries_completed: AtomicU64::new(0),
            last_pool_evict_ms: AtomicU64::new(0),
            latest: RwLock::new(WorkloadSnapshot::default()),
            paths: RwLock::new(SamplerPaths::for_scratch_dir(scratch_dir)),
            stop_lock: Mutex::new(false),
            stop_cvar: Condvar::new(),
            started: AtomicBool::new(false),
        });
        inner.sample_once();
        Self {
            inner,
            sampler_handle: Mutex::new(None),
        }
    }

    /// Start the `250ms` background sampler thread (idempotent). Automatically stopped and joined on `Drop`.
    pub fn start_sampler(&self) {
        if self.inner.started.swap(true, Ordering::AcqRel) {
            return;
        }
        {
            let mut stopped = self
                .inner
                .stop_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *stopped = false;
        }
        let inner = Arc::clone(&self.inner);
        let spawned = std::thread::Builder::new()
            .name("nano-workload-monitor".to_string())
            .spawn(move || {
                loop {
                    inner.sample_once();
                    let guard = inner.stop_lock.lock().unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                    let (guard, _) = inner
                        .stop_cvar
                        .wait_timeout(guard, WORKLOAD_SAMPLE_INTERVAL)
                        .unwrap_or_else(|e| e.into_inner());
                    if *guard {
                        break;
                    }
                }
            });
        match spawned {
            Ok(handle) => {
                let mut slot = self
                    .sampler_handle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *slot = Some(handle);
            }
            Err(err) => {
                self.inner.started.store(false, Ordering::Release);
                tracing::warn!(error = %err, "Failed to spawn WorkloadMonitor sampler thread");
            }
        }
    }

    /// Stop and join the background sampler thread cleanly (idempotent).
    pub fn stop_sampler(&self) {
        {
            let mut stopped = self
                .inner
                .stop_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            self.inner.stop_cvar.notify_all();
        }
        let handle = self
            .sampler_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        self.inner.started.store(false, Ordering::Release);
    }

    /// Lock-free `O(1)` read of the active [`PressureState`].
    #[inline]
    pub fn pressure_state(&self) -> PressureState {
        PressureState::from_u8(self.inner.pressure.load(Ordering::Acquire))
    }

    /// Latest diagnostic [`WorkloadSnapshot`].
    pub fn snapshot(&self) -> WorkloadSnapshot {
        self.inner
            .latest
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    /// Trigger an immediate synchronous refresh sample and return the new snapshot.
    pub fn sample_now(&self) -> WorkloadSnapshot {
        self.inner.sample_once()
    }

    /// Active inflight query count tracked by this monitor.
    #[inline]
    pub fn active_inflight_queries(&self) -> u64 {
        self.inner.active_inflight.load(Ordering::Relaxed)
    }

    /// Monotonic count of completed tracked search queries (used by idle maintenance tasks
    /// such as jemalloc arena purging so sub-tick bursts are never missed).
    #[inline]
    pub fn total_completed_queries(&self) -> u64 {
        self.inner.queries_completed.load(Ordering::Relaxed)
    }

    /// Track an active search query; decrements automatically when the returned guard drops.
    pub fn track_inflight_query(&self) -> InflightQueryGuard {
        self.inner.active_inflight.fetch_add(1, Ordering::Relaxed);
        InflightQueryGuard {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Apply a synthetic telemetry reading directly (used by unit tests & diagnostics).
    pub fn apply_synthetic_sample(
        &self,
        cgroup_ram_pct: Option<f64>,
        scratch_free_pct: Option<f64>,
        interactive_active: usize,
        interactive_max: usize,
    ) -> WorkloadSnapshot {
        let pressure = classify_pressure(
            cgroup_ram_pct,
            scratch_free_pct,
            interactive_active,
            interactive_max,
        );
        let snap = WorkloadSnapshot {
            pressure,
            cgroup_memory_current_bytes: None,
            cgroup_memory_max_bytes: None,
            cgroup_ram_pct,
            process_rss_bytes: None,
            scratch_total_bytes: None,
            scratch_available_bytes: None,
            scratch_free_pct,
            interactive_duckdb_active: interactive_active,
            interactive_duckdb_max: interactive_max,
            heavy_duckdb_active: 0,
            heavy_duckdb_max: 0,
            active_inflight_queries: self.active_inflight_queries(),
            sampled_at_ms: now_epoch_ms(),
        };
        self.inner.pressure.store(pressure.as_u8(), Ordering::Release);
        if let Ok(mut guard) = self.inner.latest.write() {
            *guard = snap.clone();
        }
        snap
    }

    /// Override scratch filesystem stats for deterministic unit tests (bypasses host `statvfs`).
    pub fn set_fs_stats_override(&self, stats: Option<FsDiskStats>) {
        if let Ok(mut paths) = self.inner.paths.write() {
            paths.fs_stats_override = stats;
        }
    }

    /// Override filesystem paths for cgroup/proc readings (for deterministic unit tests).
    #[cfg(test)]
    pub(crate) fn set_probe_paths_for_test(
        &self,
        cgroup_current: PathBuf,
        cgroup_max: PathBuf,
        proc_status: PathBuf,
        fallback_memory_budget_bytes: Option<u64>,
    ) {
        if let Ok(mut paths) = self.inner.paths.write() {
            paths.cgroup_current = cgroup_current;
            paths.cgroup_max = cgroup_max;
            paths.proc_status = proc_status;
            paths.fallback_memory_budget_bytes = fallback_memory_budget_bytes;
            paths.use_test_probe_paths = true;
        }
    }

    /// Override `/proc/meminfo` path for deterministic host-RAM fallback unit tests.
    #[cfg(test)]
    pub(crate) fn set_proc_meminfo_path_for_test(&self, proc_meminfo: PathBuf) {
        if let Ok(mut paths) = self.inner.paths.write() {
            paths.proc_meminfo = proc_meminfo;
            paths.use_test_probe_paths = true;
        }
    }
}

impl Drop for WorkloadMonitor {
    fn drop(&mut self) {
        self.stop_sampler();
    }
}

/// RAII guard incrementing/decrementing `WorkloadMonitor::active_inflight_queries`.
pub struct InflightQueryGuard {
    inner: Arc<WorkloadMonitorInner>,
}

impl Drop for InflightQueryGuard {
    fn drop(&mut self) {
        let _ = self
            .inner
            .active_inflight
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            });
        self.inner.queries_completed.fetch_add(1, Ordering::Relaxed);
    }
}

// ============================================================================
// Pre-Flight Cost Gate (<100 us, ZERO disk/S3 I/O)
// ============================================================================

/// Env-configurable thresholds for the `<100 us` Pre-Flight Cost Gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreflightCostConfig {
    pub max_interactive_rows_normal: u64,
    pub max_interactive_rows_pressured: u64,
    pub max_cold_bytes: u64,
    pub max_cold_files: usize,
}

impl Default for PreflightCostConfig {
    fn default() -> Self {
        Self {
            max_interactive_rows_normal: DEFAULT_PREFLIGHT_MAX_INTERACTIVE_ROWS_NORMAL,
            max_interactive_rows_pressured: DEFAULT_PREFLIGHT_MAX_INTERACTIVE_ROWS_PRESSURED,
            max_cold_bytes: DEFAULT_PREFLIGHT_MAX_COLD_BYTES,
            max_cold_files: DEFAULT_PREFLIGHT_MAX_COLD_FILES,
        }
    }
}

impl PreflightCostConfig {
    pub fn from_env() -> Self {
        Self::from_env_with_budget(
            nano_budget::RuntimeResourceBudget::detect(),
            |k| std::env::var(k).ok(),
        )
    }

    pub fn from_env_with<F>(get_env: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        Self::from_env_with_budget(nano_budget::RuntimeResourceBudget::detect(), get_env)
    }

    pub fn from_env_with_budget<F>(
        budget: &nano_budget::RuntimeResourceBudget,
        get_env: F,
    ) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let normal_rows = get_env("NANO_OCSF_PREFLIGHT_MAX_INTERACTIVE_ROWS")
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| budget.preflight_max_interactive_rows());
        let pressured_rows = get_env("NANO_OCSF_PREFLIGHT_MAX_INTERACTIVE_ROWS_WARM")
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| (normal_rows / 5).max(1));
        let max_cold_bytes = get_env("NANO_OCSF_PREFLIGHT_MAX_COLD_BYTES")
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| parse_size_bytes(s.trim()))
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                DEFAULT_PREFLIGHT_MAX_COLD_BYTES
                    .saturating_mul(budget.scale_tier_multiplier() as u64)
            });
        let max_cold_files = get_env("NANO_OCSF_PREFLIGHT_MAX_COLD_FILES")
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&v| v > 0)
            .unwrap_or_else(|| budget.preflight_max_cold_files());
        Self {
            max_interactive_rows_normal: normal_rows,
            max_interactive_rows_pressured: pressured_rows,
            max_cold_bytes,
            max_cold_files,
        }
    }

    #[inline]
    pub fn max_rows_for_pressure(&self, pressure: PressureState) -> u64 {
        match pressure {
            PressureState::Normal => self.max_interactive_rows_normal,
            PressureState::Warm | PressureState::Hot => self.max_interactive_rows_pressured,
        }
    }
}

/// Output of the `<100 us` in-memory pre-flight cost estimator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightCostEstimate {
    pub surviving_hot_segs: usize,
    pub surviving_cold_segs: usize,
    pub est_authorized_rows: u64,
    pub uncached_cold_parquet_bytes: u64,
    pub has_blocking_stage: bool,
    pub select_all_fields: bool,
    pub header_only_eligible: bool,
    pub pressure: PressureState,
    pub should_escalate: bool,
    pub reason: Option<String>,
    pub detail: Option<String>,
}

fn is_header_only_field_name(name: &str) -> bool {
    matches!(
        name,
        "class_uid" | "_class_uid" | "source_type" | "_source_type"
    )
}

fn pipe_stage_is_blocking(stage: &PipeStage) -> bool {
    matches!(
        stage,
        PipeStage::Stats { .. }
            | PipeStage::Timechart { .. }
            | PipeStage::Sort(_)
            | PipeStage::Dedup { .. }
            | PipeStage::Top { .. }
            | PipeStage::Rare { .. }
            | PipeStage::Join { .. }
            | PipeStage::AsofJoin { .. }
    )
}

fn command_is_blocking(cmd: &Command) -> bool {
    matches!(
        cmd,
        Command::Stats { .. }
            | Command::EventStats { .. }
            | Command::StreamStats { .. }
            | Command::Chart { .. }
            | Command::Timechart { .. }
            | Command::Sort { .. }
            | Command::Dedup { .. }
            | Command::Top { .. }
            | Command::Rare { .. }
            | Command::Join { .. }
            | Command::Append { .. }
            | Command::Transaction { .. }
            | Command::Sequence { .. }
            | Command::Anomaly { .. }
            | Command::Tail { .. }
            | Command::Reverse
            | Command::Bin { .. }
    )
}

fn query_has_blocking_stage(compiled: &CompiledUiQuery) -> bool {
    if compiled.is_aggregation {
        return true;
    }
    if compiled.plan.stages.iter().any(pipe_stage_is_blocking) {
        return true;
    }
    if compiled.duckdb_stages.iter().any(command_is_blocking) {
        return true;
    }
    compiled.post_stages.iter().any(|st| match st {
        PostPipeStage::Command(cmd) => command_is_blocking(cmd),
        PostPipeStage::Transaction { .. } => true,
        PostPipeStage::Prevalence { .. } | PostPipeStage::Rex { .. } => false,
    })
}

fn filter_is_tautological_for_segments(
    expr: &FilterExpr,
    meta: &NanoMetadataSnapshot,
    surviving_hot_indices: &[usize],
) -> bool {
    match expr {
        FilterExpr::True => true,
        FilterExpr::And(children) => children
            .iter()
            .all(|c| filter_is_tautological_for_segments(c, meta, surviving_hot_indices)),
        FilterExpr::Compare { field, op, value } if field == "event_time_ms" => {
            let Ok(bound) = value.trim().parse::<i64>() else {
                return false;
            };
            surviving_hot_indices.iter().all(|&idx| {
                let seg = &meta.hot_segments[idx];
                match op {
                    CmpOp::Gte => seg.min_event_time_ms >= bound,
                    CmpOp::Gt => seg.min_event_time_ms > bound,
                    CmpOp::Lte => seg.max_event_time_ms <= bound,
                    CmpOp::Lt => seg.max_event_time_ms < bound,
                    _ => false,
                }
            })
        }
        _ => false,
    }
}

fn preflight_is_header_only_eligible(
    compiled: &CompiledUiQuery,
    meta: &NanoMetadataSnapshot,
    rbac: &RbacScope,
    surviving_hot_indices: &[usize],
    surviving_cold_segs: usize,
) -> bool {
    if surviving_cold_segs > 0
        || !compiled.duckdb_stages.is_empty()
        || !compiled.post_stages.is_empty()
    {
        return false;
    }
    let plan = &compiled.plan;
    if !filter_is_tautological_for_segments(&plan.scan_filter, meta, surviving_hot_indices)
        || plan.stages.is_empty()
    {
        return false;
    }
    if !plan.stages[1..].iter().all(|s| {
        matches!(
            s,
            PipeStage::Sort(_) | PipeStage::Head(_) | PipeStage::Table(_) | PipeStage::Rename(_)
        )
    }) {
        return false;
    }
    let (group_fields, valid_stage0) = match &plan.stages[0] {
        PipeStage::Stats { aggs, by } => {
            let all_count = aggs.iter().all(|a| matches!(a.func, AggFunc::Count));
            let all_header = by.iter().all(|b| is_header_only_field_name(b));
            (by.as_slice(), all_count && all_header)
        }
        PipeStage::Top { fields, .. } | PipeStage::Rare { fields, .. } => {
            let valid = !fields.is_empty() && fields.iter().all(|f| is_header_only_field_name(f));
            (fields.as_slice(), valid)
        }
        _ => (&[][..], false),
    };
    if !valid_stage0 {
        return false;
    }
    let needs_per_stid = group_fields
        .iter()
        .any(|f| matches!(f.as_str(), "source_type" | "_source_type"))
        || rbac.is_source_restricted();
    if needs_per_stid {
        for &idx in surviving_hot_indices {
            let seg = &meta.hot_segments[idx];
            if seg.row_count > 0 && seg.source_type_counts.is_empty() {
                return false;
            }
        }
    }
    true
}

/// Estimate query execution cost purely from in-memory [`NanoMetadataSnapshot`] +
/// [`CompiledUiQuery`] (`<100 us`, ZERO disk or S3 I/O).
#[allow(clippy::too_many_arguments)]
pub fn estimate_preflight_cost(
    meta: &NanoMetadataSnapshot,
    compiled: &CompiledUiQuery,
    rbac: &RbacScope,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
    cold_cache: Option<&NvmeLruCache>,
    pressure: PressureState,
    cfg: &PreflightCostConfig,
    skip_histogram: bool,
) -> PreflightCostEstimate {
    let class_hint = compiled.class_uid_hint.or(compiled.plan.class_uid_hint);
    let mut surviving_hot_indices: Vec<usize> = Vec::new();
    let mut est_authorized_rows: u64 = 0;

    for (idx, seg) in meta.hot_segments.iter().enumerate() {
        let tenant_ok = rbac.tenant_id.as_deref().is_none_or(|t| {
            if !seg.tenant_ids.is_empty() {
                seg.tenant_ids.iter().any(|ct| ct.eq_ignore_ascii_case(t))
            } else {
                seg.tenant_id.eq_ignore_ascii_case(t)
            }
        });
        if !tenant_ok {
            continue;
        }
        if !rbac.allows_segment(&seg.tenant_id, &seg.source_type_ids)
            && !seg.source_type_ids.iter().any(|&id| rbac.allows(id))
        {
            continue;
        }
        if let Some(cls) = class_hint {
            if seg.class_uid != cls {
                continue;
            }
        }
        if let Some(s) = start_ms {
            if seg.max_event_time_ms < s {
                continue;
            }
        }
        if let Some(e) = end_ms {
            if seg.min_event_time_ms > e {
                continue;
            }
        }
        surviving_hot_indices.push(idx);
        let seg_rows = if rbac.is_source_restricted() && !seg.source_type_counts.is_empty() {
            seg.source_type_counts
                .iter()
                .filter(|(&st_id, _)| rbac.allows(st_id))
                .map(|(_, &cnt)| cnt)
                .sum()
        } else {
            seg.row_count
        };
        est_authorized_rows = est_authorized_rows.saturating_add(seg_rows);
    }

    let (surviving_cold, _) = prune_cold_segments(
        &meta.cold_segments,
        class_hint,
        (start_ms, end_ms),
        rbac,
    );
    let surviving_cold_segs = surviving_cold.len();
    let mut uncached_cold_parquet_bytes: u64 = 0;
    for cref in &surviving_cold {
        let cref_rows = if rbac.is_source_restricted() && !cref.source_type_counts.is_empty() {
            cref.source_type_counts
                .iter()
                .filter(|(&st_id, _)| rbac.allows(st_id))
                .map(|(_, &cnt)| cnt)
                .sum()
        } else {
            cref.row_count
        };
        est_authorized_rows = est_authorized_rows.saturating_add(cref_rows);
        let is_cached = cold_cache
            .is_some_and(|c| c.contains(&cref.sha256, SegmentFormat::Parquet));
        if !is_cached {
            uncached_cold_parquet_bytes = uncached_cold_parquet_bytes.saturating_add(cref.bytes);
        }
    }

    let surviving_hot_segs = surviving_hot_indices.len();
    let has_blocking_stage = query_has_blocking_stage(compiled);
    let select_all_fields = compiled.plan.select_all_fields;
    let header_only_eligible = preflight_is_header_only_eligible(
        compiled,
        meta,
        rbac,
        &surviving_hot_indices,
        surviving_cold_segs,
    );

    let max_rows = cfg.max_rows_for_pressure(pressure);
    let narrow_fast_head_only = !has_blocking_stage
        && !select_all_fields
        && surviving_cold_segs == 0
        && compiled.has_explicit_limit
        && skip_histogram;

    let mut detail: Option<String> = None;
    if !header_only_eligible {
        if surviving_cold_segs > cfg.max_cold_files {
            detail = Some(format!(
                "surviving_cold_segs={surviving_cold_segs} exceeds max_cold_files={}",
                cfg.max_cold_files
            ));
        } else if uncached_cold_parquet_bytes > cfg.max_cold_bytes {
            detail = Some(format!(
                "uncached_cold_parquet_bytes={uncached_cold_parquet_bytes} exceeds max_cold_bytes={}",
                cfg.max_cold_bytes
            ));
        } else if !narrow_fast_head_only && est_authorized_rows > max_rows {
            detail = Some(format!(
                "est_authorized_rows={est_authorized_rows} exceeds max_interactive_rows={max_rows} (pressure={})",
                pressure.as_str()
            ));
        }
    }

    let should_escalate = detail.is_some();
    PreflightCostEstimate {
        surviving_hot_segs,
        surviving_cold_segs,
        est_authorized_rows,
        uncached_cold_parquet_bytes,
        has_blocking_stage,
        select_all_fields,
        header_only_eligible,
        pressure,
        should_escalate,
        reason: should_escalate.then(|| ESCALATION_REASON_PREFLIGHT_COST.to_string()),
        detail,
    }
}

// ============================================================================
// Live SearchProgressTracker & Adaptive Velocity ETA Elevation (2.5s check)
// ============================================================================

/// Configuration for adaptive velocity ETA auto-escalation on interactive async-capable searches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VelocityElevationConfig {
    pub check_after_ms: u64,
    pub normal_sla_ms: u64,
    pub pressured_sla_ms: u64,
}

impl Default for VelocityElevationConfig {
    fn default() -> Self {
        Self {
            check_after_ms: DEFAULT_VELOCITY_CHECK_MS,
            normal_sla_ms: DEFAULT_VELOCITY_SLA_NORMAL_MS,
            pressured_sla_ms: DEFAULT_VELOCITY_SLA_PRESSURED_MS,
        }
    }
}

impl VelocityElevationConfig {
    pub fn from_env() -> Self {
        let check_after_ms = std::env::var("NANO_OCSF_VELOCITY_CHECK_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_VELOCITY_CHECK_MS);
        let normal_sla_ms = std::env::var("NANO_OCSF_VELOCITY_SLA_NORMAL_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_VELOCITY_SLA_NORMAL_MS);
        let pressured_sla_ms = std::env::var("NANO_OCSF_VELOCITY_SLA_PRESSURED_MS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_VELOCITY_SLA_PRESSURED_MS);
        Self {
            check_after_ms,
            normal_sla_ms,
            pressured_sla_ms,
        }
    }

    #[inline]
    pub fn sla_ms_for_pressure(&self, pressure: PressureState) -> u64 {
        match pressure {
            PressureState::Normal => self.normal_sla_ms,
            PressureState::Warm | PressureState::Hot => self.pressured_sla_ms,
        }
    }
}

/// Point-in-time snapshot of a [`SearchProgressTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchProgressSnapshot {
    pub stripes_done: u64,
    pub stripes_total: u64,
    pub rows_scanned: u64,
    pub rows_total: u64,
    pub decompressed_bytes: u64,
    pub started_at_ms: u64,
    pub elapsed_ms: u64,
    pub percent: u8,
    pub projected_total_wall_ms: Option<u64>,
}

/// Lock-free per-query progress tracker (relaxed `AtomicU64` counters) flushed into
/// `NanoBackgroundJobs` `SearchJobProgress` every `1s` and sampled by the `2.5s` adaptive
/// velocity ETA elevation gate on interactive searches.
#[derive(Debug)]
pub struct SearchProgressTracker {
    pub stripes_done: AtomicU64,
    pub stripes_total: AtomicU64,
    pub rows_scanned: AtomicU64,
    pub rows_total: AtomicU64,
    pub decompressed_bytes: AtomicU64,
    pub started_at_ms: AtomicU64,
    /// Shared per-stripe telemetry fed directly by `gear1.rs` and `duckdb_pushdown.rs`.
    pub query_telemetry: Arc<QueryTelemetry>,
}

impl SearchProgressTracker {
    pub fn new(started_at_ms: u64) -> Self {
        Self {
            stripes_done: AtomicU64::new(0),
            stripes_total: AtomicU64::new(0),
            rows_scanned: AtomicU64::new(0),
            rows_total: AtomicU64::new(0),
            decompressed_bytes: AtomicU64::new(0),
            started_at_ms: AtomicU64::new(started_at_ms),
            query_telemetry: Arc::new(QueryTelemetry::new(started_at_ms)),
        }
    }

    pub fn start_now() -> Self {
        Self::new(now_epoch_ms())
    }

    #[inline]
    pub fn set_totals(&self, stripes_total: u64, rows_total: u64) {
        self.stripes_total.store(stripes_total, Ordering::Relaxed);
        self.rows_total.store(rows_total, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_progress(&self, stripes_delta: u64, rows_delta: u64, decompressed_bytes_delta: u64) {
        if stripes_delta > 0 {
            self.stripes_done.fetch_add(stripes_delta, Ordering::Relaxed);
        }
        if rows_delta > 0 {
            self.rows_scanned.fetch_add(rows_delta, Ordering::Relaxed);
        }
        if decompressed_bytes_delta > 0 {
            self.decompressed_bytes
                .fetch_add(decompressed_bytes_delta, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn set_progress(&self, stripes_done: u64, rows_scanned: u64, decompressed_bytes: u64) {
        self.stripes_done.store(stripes_done, Ordering::Relaxed);
        self.rows_scanned.store(rows_scanned, Ordering::Relaxed);
        self.decompressed_bytes
            .store(decompressed_bytes, Ordering::Relaxed);
    }

    pub fn snapshot(&self, now_ms: u64) -> SearchProgressSnapshot {
        let qt = self.query_telemetry.snapshot();
        let stripes_done = self.stripes_done.load(Ordering::Relaxed).max(qt.stripes_done);
        let stripes_total = self.stripes_total.load(Ordering::Relaxed).max(qt.stripes_total);
        let rows_scanned = self.rows_scanned.load(Ordering::Relaxed).max(qt.rows_scanned);
        let rows_total = self.rows_total.load(Ordering::Relaxed);
        let decompressed_bytes = self
            .decompressed_bytes
            .load(Ordering::Relaxed)
            .max(qt.decompressed_bytes);
        let started_at_ms = self.started_at_ms.load(Ordering::Relaxed);
        let elapsed_ms = now_ms.saturating_sub(started_at_ms);

        let percent = if stripes_total > 0 {
            if stripes_done >= stripes_total {
                100
            } else {
                (((stripes_done as u128) * 100) / (stripes_total as u128)).min(99) as u8
            }
        } else if rows_total > 0 {
            if rows_scanned >= rows_total {
                100
            } else {
                (((rows_scanned as u128) * 100) / (rows_total as u128)).min(99) as u8
            }
        } else {
            0
        };

        let projected_total_wall_ms = if stripes_done > 0 && stripes_total > 0 && elapsed_ms > 0 {
            let proj = ((elapsed_ms as u128) * (stripes_total as u128)) / (stripes_done as u128);
            Some(proj.min(u64::MAX as u128) as u64)
        } else {
            None
        };

        SearchProgressSnapshot {
            stripes_done,
            stripes_total,
            rows_scanned,
            rows_total,
            decompressed_bytes,
            started_at_ms,
            elapsed_ms,
            percent,
            projected_total_wall_ms,
        }
    }

    pub fn to_job_progress(&self, now_ms: u64) -> SearchJobProgress {
        let s = self.snapshot(now_ms);
        SearchJobProgress {
            rows_scanned: s.rows_scanned,
            rows_total: s.rows_total,
            percent: s.percent,
            elapsed_ms: s.elapsed_ms,
        }
    }

    /// Return `true` when `t >= check_after_ms` (`2.5s`), `0 < stripes_done < stripes_total`,
    /// and projected total wall time exceeds the adaptive interactive SLA (`15s` Normal, `4s` Warm/Hot).
    pub fn should_velocity_escalate(
        &self,
        now_ms: u64,
        pressure: PressureState,
        cfg: &VelocityElevationConfig,
    ) -> bool {
        let s = self.snapshot(now_ms);
        if s.elapsed_ms < cfg.check_after_ms {
            return false;
        }
        if s.stripes_done == 0 || s.stripes_total == 0 || s.stripes_done >= s.stripes_total {
            return false;
        }
        let Some(projected) = s.projected_total_wall_ms else {
            return false;
        };
        projected > cfg.sla_ms_for_pressure(pressure)
    }
}

// ============================================================================
// ScratchQuotaManager (DuckDB spill quota + 15% free-disk breaker + orphan sweep)
// ============================================================================

/// Error returned when a DuckDB spill allocation violates [`ScratchQuotaManager`] bounds.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ScratchQuotaError {
    #[error(
        "Scratch filesystem free space ({free_pct:.1}%) is below the {min_free_pct:.1}% safety circuit breaker"
    )]
    DiskSpaceLow { free_pct: u32, min_free_pct: u32 },
    #[error(
        "Global scratch byte quota exceeded (reserved={reserved_bytes}, requested={requested_bytes}, max={max_bytes})"
    )]
    QuotaExceeded {
        reserved_bytes: u64,
        requested_bytes: u64,
        max_bytes: u64,
    },
    #[error("Failed creating scratch spill directory: {0}")]
    Io(String),
    #[error("Query cancelled while waiting for scratch spill quota")]
    Cancelled,
}

impl ScratchQuotaError {
    /// `true` for transient contention a caller should retry (backpressure, not a fault).
    pub fn is_retryable_backpressure(&self) -> bool {
        matches!(self, Self::QuotaExceeded { .. })
    }
}

/// Summary returned by [`ScratchQuotaManager::sweep_orphans`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OrphanSweepReport {
    pub removed_dirs: usize,
    pub reclaimed_bytes: u64,
}

static QUOTA_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

const ORPHAN_SPILL_PREFIXES: &[&str] = &[
    "cold_duckdb_",
    "heavy_duckdb_",
    "agentlane_duckdb_",
    "duckdb_spill_pooled",
    "engine_",
    "exec_",
];

#[derive(Default)]
struct ScratchBudgetCounters {
    total_reserved: u64,
    non_priority0_reserved: u64,
}

/// Global scratch spill directory manager enforcing:
/// - Total scratch byte quota (`NANO_OCSF_MAX_TOTAL_SCRATCH_BYTES`),
/// - Optional guaranteed `Priority0` reserve partition strictly inside `max_total_bytes`
///   (zero overcommit: Interactive/Heavy spills cannot consume the reserved slice while
///   combined reservations across all lanes never exceed `max_total_bytes`),
/// - `15%` free-disk circuit breaker via `live_store::query_fs_stats`,
/// - RAII [`ScratchLeaseGuard`] cleanup on drop, and
/// - Startup orphan cleanup for abandoned `cold_duckdb_*` / `heavy_duckdb_*` temp dirs.
pub struct ScratchQuotaManager {
    root: PathBuf,
    max_total_bytes: u64,
    priority0_reserve_bytes: u64,
    min_free_disk_pct: f64,
    budget_lock: Mutex<ScratchBudgetCounters>,
    /// Notified whenever reserved bytes are released so cooperative waiters can retry.
    budget_cvar: Condvar,
    /// Bounded wait (ms) used by [`ScratchQuotaManager::acquire_with_wait`] callers.
    acquire_wait_ms: AtomicU64,
    /// Total cooperative waits observed (diagnostics).
    total_waits: AtomicU64,
    reserved_bytes: AtomicU64,
    non_priority0_reserved_bytes: AtomicU64,
    /// Bytes held by permanent (process-lifetime) leases such as the long-lived `QueryEngine`
    /// spill dirs, across all lanes / non-Priority-0 only. Subtracted from the per-query slot
    /// budget so `slots` concurrent queries (and a HeavyLongHaul job) truly fit.
    pinned_total_bytes: AtomicU64,
    pinned_non_priority0_bytes: AtomicU64,
    active_leases: AtomicU64,
    active_dirs: Mutex<HashSet<PathBuf>>,
    fs_stats_override: RwLock<Option<FsDiskStats>>,
}

/// Pure helper sizing the auto DuckDB scratch cap from a [`nano_budget::DiskBudget`], accounting
/// for co-located NVMe cache on the same filesystem (`same_device`) and enforcing the safe
/// `2 GiB` scratch floor (clamped to `70%` of `total_bytes`) so a transiently full disk at boot
/// never freezes a 1-byte scratch quota (P2-7 + R2-20).
fn resolve_auto_scratch_cap_from_budget(
    budget: nano_budget::DiskBudget,
    same_device: bool,
    existing_cache_bytes: u64,
    existing_scratch_bytes: u64,
) -> u64 {
    let raw_cap = if same_device {
        let partitioned = nano_budget::partition_shared_volume_caps_with_existing(
            budget,
            &[
                (nano_budget::DiskConsumer::NvmeCache, existing_cache_bytes),
                (nano_budget::DiskConsumer::DuckDbScratch, existing_scratch_bytes),
            ],
        );
        partitioned
            .into_iter()
            .find_map(|(consumer, cap)| {
                (consumer == nano_budget::DiskConsumer::DuckDbScratch).then_some(cap)
            })
            .unwrap_or(0)
    } else {
        budget.duckdb_scratch_cap_bytes_with_existing(existing_scratch_bytes)
    };
    nano_budget::apply_duckdb_scratch_floor(raw_cap, budget.total_bytes)
}

/// Compute the auto-sized global DuckDB scratch byte quota for `scratch_dir` relative to
/// `cache_dir` using [`nano_budget::resolve_shared_disk_caps`] (P2-7 + R2-20).
///
/// - When `cache_dir` and `scratch_dir` share one filesystem (`st_dev`), both split a single
///   `<= 85%` shared volume budget (crediting back their own existing on-disk usage) instead of
///   claiming `75% + 70% = 145%`.
/// - When on separate mounts, `scratch_dir` retains its dedicated `70%` cap (up to `512 GiB`).
/// - Always preserves the safe minimum DuckDB scratch floor (`min(2 GiB, 70% of total_bytes)`).
pub fn resolve_auto_scratch_cap_bytes(scratch_dir: &Path, cache_dir: &Path) -> u64 {
    let _ = std::fs::create_dir_all(scratch_dir);
    let _ = std::fs::create_dir_all(cache_dir);
    let resolved = nano_budget::resolve_shared_disk_caps(&[
        (nano_budget::DiskConsumer::NvmeCache, cache_dir),
        (nano_budget::DiskConsumer::DuckDbScratch, scratch_dir),
    ]);
    let scratch_cap = resolved
        .into_iter()
        .find_map(|(consumer, cap)| {
            (consumer == nano_budget::DiskConsumer::DuckDbScratch).then_some(cap)
        })
        .flatten();
    match (scratch_cap, nano_budget::disk_budget(scratch_dir)) {
        (Some(cap), Some(fs)) => nano_budget::apply_duckdb_scratch_floor(cap, fs.total_bytes),
        (Some(cap), None) => cap.max(nano_budget::MIN_DUCKDB_SCRATCH_BYTES),
        (None, Some(fs)) => {
            fs.duckdb_scratch_cap_bytes_with_existing(nano_budget::dir_usage_bytes(scratch_dir))
        }
        (None, None) => DEFAULT_MAX_TOTAL_SCRATCH_BYTES,
    }
}

impl ScratchQuotaManager {
    pub fn from_env(root: PathBuf) -> Self {
        let max_total_bytes = std::env::var("NANO_OCSF_MAX_TOTAL_SCRATCH_BYTES")
            .ok()
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| parse_size_bytes(s.trim()))
            .filter(|&v| v > 0)
            .unwrap_or_else(|| {
                let scratch_base = root.parent().unwrap_or(&root);
                let cache_dir = super::backend::resolve_cache_dir(scratch_base);
                resolve_auto_scratch_cap_bytes(&root, &cache_dir)
            });
        let wait_ms = std::env::var("NANO_OCSF_SCRATCH_ACQUIRE_WAIT_MS")
            .ok()
            .filter(|s| !nano_budget::is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_SCRATCH_ACQUIRE_WAIT_MS);
        let mgr = Self::new(root, max_total_bytes, DEFAULT_MIN_SCRATCH_FREE_DISK_PCT);
        mgr.acquire_wait_ms.store(wait_ms, Ordering::Relaxed);
        mgr
    }

    pub fn new(root: PathBuf, max_total_bytes: u64, min_free_disk_pct: f64) -> Self {
        let _ = std::fs::create_dir_all(&root);
        Self {
            root,
            max_total_bytes: max_total_bytes.max(1),
            priority0_reserve_bytes: 0,
            min_free_disk_pct: min_free_disk_pct.clamp(0.0, 99.0),
            budget_lock: Mutex::new(ScratchBudgetCounters::default()),
            budget_cvar: Condvar::new(),
            acquire_wait_ms: AtomicU64::new(DEFAULT_SCRATCH_ACQUIRE_WAIT_MS),
            total_waits: AtomicU64::new(0),
            reserved_bytes: AtomicU64::new(0),
            non_priority0_reserved_bytes: AtomicU64::new(0),
            pinned_total_bytes: AtomicU64::new(0),
            pinned_non_priority0_bytes: AtomicU64::new(0),
            active_leases: AtomicU64::new(0),
            active_dirs: Mutex::new(HashSet::new()),
            fs_stats_override: RwLock::new(None),
        }
    }

    /// Carve a guaranteed `Priority0` scratch reserve strictly inside `max_total_bytes`
    /// (clamped to `<= max_total_bytes / 2` so Interactive/Heavy always retains at least
    /// half the configured scratch budget and combined usage can never exceed `max_total_bytes`).
    pub fn with_priority0_reserve_bytes(mut self, reserve_bytes: u64) -> Self {
        self.priority0_reserve_bytes = reserve_bytes.min(self.max_total_bytes / 2);
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn max_total_bytes(&self) -> u64 {
        self.max_total_bytes
    }

    /// Bytes strictly reserved inside `max_total_bytes` exclusively for Priority 0 spills.
    pub fn priority0_reserve_bytes(&self) -> u64 {
        self.priority0_reserve_bytes
    }

    /// Maximum scratch bytes consumable by Interactive / HeavyLongHaul queries without
    /// encroaching on the reserved Priority 0 partition.
    pub fn interactive_max_bytes(&self) -> u64 {
        self.max_total_bytes.saturating_sub(self.priority0_reserve_bytes)
    }

    /// Combined scratch bytes currently reserved across ALL lanes (Interactive + Heavy + Priority 0).
    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes.load(Ordering::Acquire)
    }

    /// Scratch bytes currently reserved by non-Priority-0 (Interactive / Heavy) leases.
    pub fn non_priority0_reserved_bytes(&self) -> u64 {
        self.non_priority0_reserved_bytes.load(Ordering::Acquire)
    }

    pub fn active_leases(&self) -> u64 {
        self.active_leases.load(Ordering::Acquire)
    }

    /// Bounded cooperative wait applied by [`Self::acquire_with_wait`] callers.
    pub fn acquire_wait(&self) -> StdDuration {
        StdDuration::from_millis(self.acquire_wait_ms.load(Ordering::Relaxed))
    }

    /// Override the bounded cooperative wait (tests / operators).
    pub fn set_acquire_wait(&self, wait: StdDuration) {
        self.acquire_wait_ms
            .store(wait.as_millis().min(u64::MAX as u128) as u64, Ordering::Relaxed);
    }

    /// Number of acquisitions that had to wait for a lease to be released.
    pub fn total_waits(&self) -> u64 {
        self.total_waits.load(Ordering::Relaxed)
    }

    /// Bytes currently held by permanent leases (see [`Self::try_acquire_pinned`]).
    pub fn pinned_bytes(&self) -> u64 {
        self.pinned_total_bytes.load(Ordering::Acquire)
    }

    /// Scratch bytes per-query Interactive / HeavyLongHaul leases can actually share: the
    /// non-Priority-0 partition minus permanent non-Priority-0 leases, further bounded by the
    /// combined budget minus ALL permanent leases.
    pub fn non_priority0_slot_budget_bytes(&self) -> u64 {
        let partition = self
            .interactive_max_bytes()
            .saturating_sub(self.pinned_non_priority0_bytes.load(Ordering::Acquire));
        let total = self.max_total_bytes.saturating_sub(self.pinned_bytes());
        partition.min(total)
    }

    /// Scratch bytes per-query Priority 0 leases can share (combined budget minus permanent leases).
    pub fn priority0_slot_budget_bytes(&self) -> u64 {
        self.max_total_bytes.saturating_sub(self.pinned_bytes())
    }

    /// Per-query interactive reservation for a configured DuckDB spill size, clamped so `slots`
    /// concurrent leases fit inside [`Self::non_priority0_slot_budget_bytes`].
    pub fn clamp_non_priority0_request(&self, configured_bytes: u64, slots: u64) -> u64 {
        clamp_per_query_scratch_bytes(configured_bytes, self.non_priority0_slot_budget_bytes(), slots)
    }

    /// HeavyLongHaul reservation for a configured DuckDB spill size, clamped so ONE heavy lease
    /// always fits the non-Priority-0 slot budget next to the permanent engine leases (an
    /// unclamped `12 GiB` on a `<= 20 GiB` scratch volume could otherwise never fit and would
    /// stall the full acquire wait before failing).
    pub fn clamp_heavy_request(&self, configured_bytes: u64) -> u64 {
        clamp_per_query_scratch_bytes(configured_bytes, self.non_priority0_slot_budget_bytes(), 1)
    }

    /// Per-query Priority 0 reservation, clamped so `slots` leases fit
    /// [`Self::priority0_slot_budget_bytes`].
    pub fn clamp_priority0_request(&self, configured_bytes: u64, slots: u64) -> u64 {
        clamp_per_query_scratch_bytes(configured_bytes, self.priority0_slot_budget_bytes(), slots)
    }

    /// Override filesystem stats for deterministic unit tests (bypasses host `statvfs`).
    pub fn set_fs_stats_override(&self, stats: Option<FsDiskStats>) {
        if let Ok(mut guard) = self.fs_stats_override.write() {
            *guard = stats;
        }
    }

    fn effective_fs_stats(&self) -> Option<FsDiskStats> {
        if let Ok(guard) = self.fs_stats_override.read() {
            if let Some(ov) = *guard {
                return Some(ov);
            }
        }
        query_fs_stats(&self.root)
    }

    /// Acquire a scoped spill directory guarded by both the `15%` free-disk circuit breaker
    /// and the Interactive/Heavy partition ceiling (`max_total_bytes - priority0_reserve_bytes`).
    /// The returned [`ScratchLeaseGuard`] removes the temp dir and releases its byte reservation
    /// on `Drop`.
    pub fn try_acquire(
        self: &Arc<Self>,
        prefix: &str,
        requested_bytes: u64,
    ) -> Result<ScratchLeaseGuard, ScratchQuotaError> {
        self.try_acquire_inner(prefix, requested_bytes, false)
    }

    /// Acquire a scoped spill directory for a `Priority0` detection/scorer query against the
    /// full `max_total_bytes` budget (including the reserved `priority0_reserve_bytes` slice
    /// that Interactive/Heavy spills can never consume), while enforcing the exact same
    /// `max_total_bytes` ceiling and `15%` free-disk circuit breaker (zero overcommit).
    pub fn try_acquire_priority0(
        self: &Arc<Self>,
        prefix: &str,
        requested_bytes: u64,
    ) -> Result<ScratchLeaseGuard, ScratchQuotaError> {
        self.try_acquire_inner(prefix, requested_bytes, true)
    }

    /// Cooperative variant of [`Self::try_acquire`] / [`Self::try_acquire_priority0`]: when
    /// the byte budget is momentarily full, waits (bounded by `max_wait`) on a condvar that is
    /// notified each time a [`ScratchLeaseGuard`] drops, polling `is_cancelled` every `<= 25ms`.
    ///
    /// A request that can NEVER fit (larger than its partition ceiling) and the free-disk
    /// breaker both fail immediately; only transient contention waits.
    ///
    /// With `is_cancelled = None` the wait sleeps on the condvar until a release (or the
    /// deadline) instead of waking every 25ms.
    pub fn acquire_with_wait(
        self: &Arc<Self>,
        prefix: &str,
        requested_bytes: u64,
        is_priority0: bool,
        max_wait: StdDuration,
        is_cancelled: Option<&dyn Fn() -> bool>,
    ) -> Result<ScratchLeaseGuard, ScratchQuotaError> {
        self.acquire_impl(prefix, requested_bytes, is_priority0, max_wait, is_cancelled)
    }

    /// Acquire a PERMANENT (process-lifetime) lease, e.g. a long-lived `QueryEngine` spill dir.
    /// Its bytes are tracked as pinned and excluded from the per-query slot budgets
    /// ([`Self::non_priority0_slot_budget_bytes`] / [`Self::priority0_slot_budget_bytes`]) until
    /// the guard drops. Never waits.
    pub fn try_acquire_pinned(
        self: &Arc<Self>,
        prefix: &str,
        requested_bytes: u64,
        is_priority0: bool,
    ) -> Result<ScratchLeaseGuard, ScratchQuotaError> {
        let mut guard = self.acquire_impl(prefix, requested_bytes, is_priority0, StdDuration::ZERO, None)?;
        guard.pinned = true;
        self.pinned_total_bytes
            .fetch_add(requested_bytes, Ordering::AcqRel);
        if !is_priority0 {
            self.pinned_non_priority0_bytes
                .fetch_add(requested_bytes, Ordering::AcqRel);
        }
        Ok(guard)
    }

    fn try_acquire_inner(
        self: &Arc<Self>,
        prefix: &str,
        requested_bytes: u64,
        is_priority0: bool,
    ) -> Result<ScratchLeaseGuard, ScratchQuotaError> {
        self.acquire_impl(prefix, requested_bytes, is_priority0, StdDuration::ZERO, None)
    }

    /// Try to reserve `requested_bytes` under `counters`; returns the `QuotaExceeded` error
    /// describing the binding ceiling on failure.
    fn try_reserve_locked(
        &self,
        counters: &mut ScratchBudgetCounters,
        requested_bytes: u64,
        is_priority0: bool,
    ) -> Result<(), ScratchQuotaError> {
        let next_total = counters.total_reserved.saturating_add(requested_bytes);
        if next_total > self.max_total_bytes {
            return Err(ScratchQuotaError::QuotaExceeded {
                reserved_bytes: counters.total_reserved,
                requested_bytes,
                max_bytes: self.max_total_bytes,
            });
        }
        if !is_priority0 {
            let interactive_cap = self.interactive_max_bytes();
            let next_non_p0 = counters
                .non_priority0_reserved
                .saturating_add(requested_bytes);
            if next_non_p0 > interactive_cap {
                return Err(ScratchQuotaError::QuotaExceeded {
                    reserved_bytes: counters.non_priority0_reserved,
                    requested_bytes,
                    max_bytes: interactive_cap,
                });
            }
            counters.non_priority0_reserved = next_non_p0;
            self.non_priority0_reserved_bytes
                .store(next_non_p0, Ordering::Release);
        }
        counters.total_reserved = next_total;
        self.reserved_bytes.store(next_total, Ordering::Release);
        Ok(())
    }

    fn acquire_impl(
        self: &Arc<Self>,
        prefix: &str,
        requested_bytes: u64,
        is_priority0: bool,
        max_wait: StdDuration,
        is_cancelled: Option<&dyn Fn() -> bool>,
    ) -> Result<ScratchLeaseGuard, ScratchQuotaError> {
        // 1. Free-disk circuit breaker (15% minimum free space). Never waits: a full disk is a
        //    real fault an operator must see, not transient contention.
        if let Some(fs) = self.effective_fs_stats() {
            if fs.total_bytes > 0 {
                let free_pct = (fs.available_bytes as f64 / fs.total_bytes as f64) * 100.0;
                if free_pct < self.min_free_disk_pct {
                    return Err(ScratchQuotaError::DiskSpaceLow {
                        free_pct: free_pct.floor().max(0.0) as u32,
                        min_free_pct: self.min_free_disk_pct.ceil() as u32,
                    });
                }
            }
        }

        // 2. Atomic reservation against combined `max_total_bytes` AND (for non-Priority-0)
        //    the `interactive_max_bytes()` partition ceiling, waiting cooperatively (bounded)
        //    for releases when the request could fit an empty budget.
        {
            let partition_cap = if is_priority0 {
                self.max_total_bytes
            } else {
                self.interactive_max_bytes()
            };
            let can_ever_fit = requested_bytes <= partition_cap;
            let deadline = std::time::Instant::now().checked_add(max_wait);
            let mut counters = self.budget_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut counted_wait = false;
            loop {
                if is_cancelled.is_some_and(|f| f()) {
                    return Err(ScratchQuotaError::Cancelled);
                }
                match self.try_reserve_locked(&mut counters, requested_bytes, is_priority0) {
                    Ok(()) => break,
                    Err(err) => {
                        let remaining = deadline
                            .map(|d| d.saturating_duration_since(std::time::Instant::now()))
                            .unwrap_or(StdDuration::from_secs(60));
                        if !can_ever_fit || max_wait.is_zero() || remaining.is_zero() {
                            return Err(err);
                        }
                        if !counted_wait {
                            self.total_waits.fetch_add(1, Ordering::Relaxed);
                            counted_wait = true;
                        }
                        let step = if is_cancelled.is_some() {
                            remaining.min(StdDuration::from_millis(25))
                        } else {
                            remaining
                        };
                        let (guard, _) = self
                            .budget_cvar
                            .wait_timeout(counters, step)
                            .unwrap_or_else(|e| e.into_inner());
                        counters = guard;
                    }
                }
            }
        }

        let seq = QUOTA_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let boot_id = nano_spool::query::gear2_duckdb::process_spill_boot_id();
        let dir_path = self.root.join(format!("{prefix}_{boot_id}_{seq}"));
        let active_lock =
            match nano_spool::query::spill_cleanup::ActiveSpillDirLock::acquire(&dir_path) {
                Ok(lock) => Some(lock),
                Err(err) => {
                    if let Err(io_err) = std::fs::create_dir_all(&dir_path) {
                        self.release_bytes(requested_bytes, is_priority0);
                        return Err(ScratchQuotaError::Io(io_err.to_string()));
                    }
                    tracing::warn!(
                        path = %dir_path.display(),
                        error = %err,
                        "failed to acquire advisory .active lock on scratch lease dir; proceeding with in-process tracking"
                    );
                    None
                }
            };

        self.active_leases.fetch_add(1, Ordering::Relaxed);
        {
            let mut active = self.active_dirs.lock().unwrap_or_else(|e| e.into_inner());
            active.insert(dir_path.clone());
        }

        Ok(ScratchLeaseGuard {
            manager: Arc::clone(self),
            path: dir_path,
            reserved_bytes: requested_bytes,
            is_priority0,
            pinned: false,
            _active_lock: active_lock,
        })
    }

    fn release_bytes(&self, bytes: u64, is_priority0: bool) {
        let mut counters = self.budget_lock.lock().unwrap_or_else(|e| e.into_inner());
        counters.total_reserved = counters.total_reserved.saturating_sub(bytes);
        self.reserved_bytes
            .store(counters.total_reserved, Ordering::Release);
        if !is_priority0 {
            counters.non_priority0_reserved = counters.non_priority0_reserved.saturating_sub(bytes);
            self.non_priority0_reserved_bytes
                .store(counters.non_priority0_reserved, Ordering::Release);
        }
        drop(counters);
        self.budget_cvar.notify_all();
    }

    fn release_lease(&self, path: &Path, bytes: u64, is_priority0: bool) {
        {
            let mut active = self.active_dirs.lock().unwrap_or_else(|e| e.into_inner());
            active.remove(path);
        }
        let _ = std::fs::remove_dir_all(path);
        self.release_bytes(bytes, is_priority0);
        let _ = self.active_leases.try_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |v| Some(v.saturating_sub(1)),
        );
    }

    /// Sweep orphaned spill directories (`cold_duckdb_*`, `heavy_duckdb_*`, `agentlane_duckdb_*`,
    /// `engine_*`) left behind by crashed or restarted processes. Safe to invoke on startup.
    pub fn sweep_orphans(&self) -> OrphanSweepReport {
        self.sweep_orphans_with_min_age(StdDuration::from_secs(60))
    }

    /// Sweep orphaned spill directories older than `min_age` (or belonging to a foreign process
    /// boot nonce / dead or legacy numeric PID — D30-8 K8s PID-1 safe).
    /// Passing `Duration::ZERO` sweeps every non-active matching foreign/legacy spill directory
    /// immediately. Also sweeps orphaned `exec_*` subdirectories inside the sibling
    /// `duckdb_spill_pooled/<lane>/` hierarchy when `self.root` ends in `duckdb_spill`.
    pub fn sweep_orphans_with_min_age(&self, min_age: StdDuration) -> OrphanSweepReport {
        let mut report = OrphanSweepReport::default();
        let active_snapshot: HashSet<PathBuf> = self
            .active_dirs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.sweep_dir_entries(&self.root, &active_snapshot, min_age, &mut report);

        // D30-8: pooled DuckDB connections create `exec_<boot_id>_<seq>` under the sibling
        // `<scratch_dir>/duckdb_spill_pooled/<lane_subdir>/` directory. Sweep foreign-boot and
        // legacy numeric-PID `exec_*` subdirs inside those persistent lane dirs too!
        if self.root.file_name().and_then(|s| s.to_str()) == Some("duckdb_spill") {
            if let Some(parent) = self.root.parent() {
                let pooled_root = parent.join("duckdb_spill_pooled");
                if pooled_root.is_dir() {
                    self.sweep_dir_entries(&pooled_root, &active_snapshot, min_age, &mut report);
                    if let Ok(lanes) = std::fs::read_dir(&pooled_root) {
                        for lane_entry in lanes.flatten() {
                            let lane_path = lane_entry.path();
                            if lane_path.is_dir() {
                                self.sweep_dir_entries(
                                    &lane_path,
                                    &active_snapshot,
                                    min_age,
                                    &mut report,
                                );
                            }
                        }
                    }
                }
            }
        }
        report
    }

    fn sweep_dir_entries(
        &self,
        dir: &Path,
        active_snapshot: &HashSet<PathBuf>,
        min_age: StdDuration,
        report: &mut OrphanSweepReport,
    ) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let my_boot_id = nano_spool::query::gear2_duckdb::process_spill_boot_id();
        let my_pid = std::process::id();
        let has_procfs = Path::new("/proc").is_dir();

        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let path = entry.path();
            if active_snapshot.contains(&path) {
                continue;
            }
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !ORPHAN_SPILL_PREFIXES.iter().any(|p| name.starts_with(p)) {
                continue;
            }
            // Shared-mount safety: never remove a directory (or parent directory) while a live
            // process holds an advisory `.active` lock on it or any descendant executor subdir.
            if nano_spool::query::spill_cleanup::dir_has_active_lock(&path) {
                continue;
            }
            let owner = extract_spill_dir_owner(name);
            let is_orphan = match owner {
                SpillDirOwner::BootId(boot_id) => {
                    // Any directory stamped with a foreign process boot nonce is unconditionally
                    // orphaned (handles K8s PID-1 OOMKill restarts immediately). Directories
                    // belonging to the live process's own boot_id are never swept out from under
                    // active pooled executors or sibling backends.
                    boot_id != my_boot_id
                }
                SpillDirOwner::LegacyPid(pid) => {
                    // This binary exclusively stamps `b<8-hex>` boot nonces, NEVER numeric PIDs.
                    // Therefore any numeric-PID dir — including `pid == my_pid` (PID 1 in K8s!) —
                    // was left behind by a prior crashed pod or older binary. Only spare a
                    // DIFFERENT live PID on a shared Linux host with `/proc`.
                    if pid != my_pid && has_procfs {
                        !Path::new(&format!("/proc/{pid}")).exists()
                    } else {
                        true
                    }
                }
                SpillDirOwner::Unknown => {
                    if min_age.is_zero() {
                        true
                    } else {
                        entry
                            .metadata()
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .and_then(|mt| SystemTime::now().duration_since(mt).ok())
                            .is_some_and(|age| age >= min_age)
                    }
                }
            };
            if !is_orphan {
                continue;
            }
            let bytes = dir_size_bytes(&path);
            if std::fs::remove_dir_all(&path).is_ok() {
                report.removed_dirs += 1;
                report.reclaimed_bytes = report.reclaimed_bytes.saturating_add(bytes);
            }
        }
    }
}

/// RAII spill directory lease returned by [`ScratchQuotaManager::try_acquire`].
/// Deletes the spill directory and releases its quota reservation on `Drop`.
pub struct ScratchLeaseGuard {
    manager: Arc<ScratchQuotaManager>,
    path: PathBuf,
    reserved_bytes: u64,
    is_priority0: bool,
    /// Permanent lease registered via [`ScratchQuotaManager::try_acquire_pinned`].
    pinned: bool,
    /// Advisory `.active` lock held until AFTER `release_lease` removes `path` in `Drop`,
    /// protecting this spill directory from sibling containers sharing the scratch mount.
    _active_lock: Option<nano_spool::query::spill_cleanup::ActiveSpillDirLock>,
}

impl std::fmt::Debug for ScratchLeaseGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScratchLeaseGuard")
            .field("path", &self.path)
            .field("reserved_bytes", &self.reserved_bytes)
            .field("is_priority0", &self.is_priority0)
            .finish()
    }
}

impl ScratchLeaseGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }
}

impl Drop for ScratchLeaseGuard {
    fn drop(&mut self) {
        if self.pinned {
            let sub = |a: &AtomicU64| {
                let _ = a.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
                    Some(v.saturating_sub(self.reserved_bytes))
                });
            };
            sub(&self.manager.pinned_total_bytes);
            if !self.is_priority0 {
                sub(&self.manager.pinned_non_priority0_bytes);
            }
        }
        self.manager
            .release_lease(&self.path, self.reserved_bytes, self.is_priority0);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SpillDirOwner<'a> {
    BootId(&'a str),
    LegacyPid(u32),
    Unknown,
}

fn is_boot_id_token(token: &str) -> bool {
    token.len() == 9
        && token.starts_with('b')
        && token.as_bytes()[1..].iter().all(|b| b.is_ascii_hexdigit())
}

fn extract_spill_dir_owner(name: &str) -> SpillDirOwner<'_> {
    // Patterns:
    // - Current (D30-8): `<prefix>_b<8hex>_<seq>`
    // - Legacy: `<prefix>_<pid>_<seq>` or `<prefix>_<pid>`
    let mut parts = name.rsplit('_');
    let Some(last) = parts.next() else {
        return SpillDirOwner::Unknown;
    };
    if let Some(second_last) = parts.next() {
        if last.parse::<u64>().is_ok() {
            if is_boot_id_token(second_last) {
                return SpillDirOwner::BootId(second_last);
            }
            if let Ok(pid) = second_last.parse::<u32>() {
                return SpillDirOwner::LegacyPid(pid);
            }
        }
    }
    if is_boot_id_token(last) {
        return SpillDirOwner::BootId(last);
    }
    if let Ok(pid) = last.parse::<u32>() {
        return SpillDirOwner::LegacyPid(pid);
    }
    SpillDirOwner::Unknown
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            } else if meta.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            }
        }
    }
    total
}

/// Parse human-readable byte sizes such as `"512MB"`, `"4GB"`, `"25GiB"`, `"1048576"`.
pub fn parse_size_bytes(raw: &str) -> Option<u64> {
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
            let num_str = num_str.trim();
            if let Ok(num) = num_str.parse::<u64>() {
                return Some(num.saturating_mul(mult));
            }
            // Fractional sizes (`"10.5GiB"`): floor to whole bytes. Rejects `NaN`/`inf`/negatives.
            let num = num_str.parse::<f64>().ok()?;
            if !num.is_finite() || num < 0.0 || !num_str.chars().all(|c| c.is_ascii_digit() || c == '.') {
                return None;
            }
            let bytes = num * mult as f64;
            return Some(if bytes >= u64::MAX as f64 { u64::MAX } else { bytes as u64 });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use nano_spool::storage::{
        ColdSegmentRef, ColdTierManifestState, ColdTierProvider, LiveStoreSnapshot, LiveStoreStats,
    };
    use nano_spool::types::OcsfVersion;
    use nanosiem_core::TimeRangeInput;
    use std::collections::BTreeMap;

    use crate::nano_ocsf::adapter::compile_core_query_with_dataset;
    use crate::nano_ocsf::backend::NanoSegmentMetaSummary;

    #[test]
    fn workload_monitor_pressure_state_transitions_and_safe_cgroup_proc_parsing() {
        // Pure state classification transitions: Normal -> Warm -> Hot.
        assert_eq!(classify_pressure(Some(40.0), Some(80.0), 0, 6), PressureState::Normal);
        assert_eq!(classify_pressure(Some(65.0), Some(80.0), 3, 6), PressureState::Normal);
        // Warm at >65% cgroup RAM or >=4/6 interactive DuckDB permits.
        assert_eq!(classify_pressure(Some(66.0), Some(80.0), 0, 6), PressureState::Warm);
        assert_eq!(classify_pressure(Some(30.0), Some(80.0), 4, 6), PressureState::Warm);
        // Hot at >80% cgroup RAM or <10% scratch free (with <25 GiB free).
        assert_eq!(classify_pressure(Some(81.0), Some(80.0), 0, 6), PressureState::Hot);
        assert_eq!(classify_pressure(Some(20.0), Some(18.0), 0, 6), PressureState::Normal);
        assert_eq!(classify_pressure(Some(20.0), Some(9.5), 0, 6), PressureState::Hot);
        // Hot dominates Warm.
        assert_eq!(classify_pressure(Some(85.0), Some(5.0), 5, 6), PressureState::Hot);

        // Safe cgroup v2 & `/proc/self/status` VmRSS file parsing.
        let tmp = std::env::temp_dir().join(format!("wlm_cgroup_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cg_cur = tmp.join("memory.current");
        let cg_max = tmp.join("memory.max");
        let proc_status = tmp.join("status");

        std::fs::write(&cg_cur, "700000000\n").unwrap();
        std::fs::write(&cg_max, "1000000000\n").unwrap();
        std::fs::write(&proc_status, "Name:\tnanosiem-search\nVmRSS:\t   262144 kB\n").unwrap();

        assert_eq!(
            read_cgroup_memory_from_paths(&cg_cur, &cg_max),
            Some((700_000_000, Some(1_000_000_000)))
        );
        assert_eq!(
            read_proc_status_vm_rss_from_path(&proc_status),
            Some(262_144 * 1024)
        );

        let monitor = WorkloadMonitor::new(tmp.clone());
        monitor.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000_000_000,
            available_bytes: 600_000_000, // 60% free — isolate cgroup RAM tests from host disk state
        }));
        monitor.set_probe_paths_for_test(cg_cur.clone(), cg_max.clone(), proc_status.clone(), None);
        let snap_warm = monitor.sample_now();
        assert_eq!(snap_warm.pressure, PressureState::Warm);
        assert_eq!(monitor.pressure_state(), PressureState::Warm);

        // Bump cgroup usage to 85% -> Hot.
        std::fs::write(&cg_cur, "850000000\n").unwrap();
        let snap_hot = monitor.sample_now();
        assert_eq!(snap_hot.pressure, PressureState::Hot);
        assert_eq!(monitor.pressure_state(), PressureState::Hot);

        // Unlimited cgroup (`max`) falls back cleanly to VmRSS + fallback budget -> Normal.
        std::fs::write(&cg_max, "max\n").unwrap();
        monitor.set_probe_paths_for_test(
            tmp.join("missing_cur"),
            cg_max.clone(),
            proc_status.clone(),
            Some(512 * 1024 * 1024), // 256 MiB / 512 MiB = 50% -> Normal
        );
        let snap_norm = monitor.sample_now();
        assert_eq!(snap_norm.process_rss_bytes, Some(262_144 * 1024));
        assert_eq!(
            classify_pressure(
                snap_norm.cgroup_ram_pct,
                snap_norm.scratch_free_pct,
                0,
                snap_norm.interactive_duckdb_max
            ),
            PressureState::Normal
        );
        if snap_norm.interactive_duckdb_active.saturating_mul(6)
            < snap_norm.interactive_duckdb_max.saturating_mul(4)
        {
            assert_eq!(snap_norm.pressure, PressureState::Normal);
        }

        // Low scratch disk (<10% free AND <25 GiB available) transitions Normal -> Hot even when RAM is healthy!
        monitor.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000_000_000,
            available_bytes: 80_000_000, // 8% free (<10%) AND 80 MB (<25 GiB) -> Hot!
        }));
        let snap_disk_hot = monitor.sample_now();
        assert_eq!(snap_disk_hot.pressure, PressureState::Hot);
        assert_eq!(monitor.pressure_state(), PressureState::Hot);

        // Background 250ms sampler starts & drops cleanly without hanging.
        monitor.start_sampler();
        {
            let _g = monitor.track_inflight_query();
            assert_eq!(monitor.active_inflight_queries(), 1);
        }
        assert_eq!(monitor.active_inflight_queries(), 0);
        monitor.stop_sampler();

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn nan_6099_wlm_decoupled_disk_hot_trigger_and_proc_meminfo_fallback() {
        const GIB: u64 = 1024 * 1024 * 1024;
        let def = WlmDiskHotThresholds::default();
        assert_eq!(def.min_free_pct, 10.0);
        assert_eq!(def.min_free_bytes, 25 * GIB);

        // 1. Env override parsing (`NANO_OCSF_WLM_HOT_SCRATCH_FREE_PCT` + `NANO_OCSF_WLM_HOT_SCRATCH_FREE_BYTES`).
        let custom = WlmDiskHotThresholds::from_env_with(|k| match k {
            "NANO_OCSF_WLM_HOT_SCRATCH_FREE_PCT" => Some("12.5".to_string()),
            "NANO_OCSF_WLM_HOT_SCRATCH_FREE_BYTES" => Some("40GiB".to_string()),
            _ => None,
        });
        assert_eq!(custom.min_free_pct, 12.5);
        assert_eq!(custom.min_free_bytes, 40 * GIB);

        // 2. 1 TB disk with 180 GiB free (18% free, >= 25 GiB) -> Normal (no 80% collision!).
        assert_eq!(
            classify_pressure_with_thresholds(Some(30.0), Some(18.0), Some(180 * GIB), 0, 6, def),
            PressureState::Normal
        );
        // 1 TB disk with 80 GiB free (8% < 10%, but 80 GiB >= 25 GiB) -> STILL Normal!
        assert_eq!(
            classify_pressure_with_thresholds(Some(30.0), Some(8.0), Some(80 * GIB), 0, 6, def),
            PressureState::Normal
        );
        // 100 GiB disk with 15 GiB free (15% >= 10%, 15 GiB < 25 GiB) -> STILL Normal!
        assert_eq!(
            classify_pressure_with_thresholds(Some(30.0), Some(15.0), Some(15 * GIB), 0, 6, def),
            PressureState::Normal
        );
        // 100 GiB disk with 8 GiB free (8% < 10% AND 8 GiB < 25 GiB) -> Hot!
        assert_eq!(
            classify_pressure_with_thresholds(Some(30.0), Some(8.0), Some(8 * GIB), 0, 6, def),
            PressureState::Hot
        );

        // 3. `/proc/meminfo` fallback when cgroup `memory.max == "max"` and `NANO_OCSF_MEMORY_BUDGET_BYTES` is unset!
        let tmp = std::env::temp_dir().join(format!("wlm_meminfo_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cg_cur = tmp.join("memory.current");
        let cg_max = tmp.join("memory.max");
        let proc_status = tmp.join("status");
        let proc_meminfo = tmp.join("meminfo");

        std::fs::write(&cg_cur, "500000000\n").unwrap();
        std::fs::write(&cg_max, "max\n").unwrap();
        std::fs::write(&proc_status, "Name:\tnanosiem-search\nVmRSS:\t   102400 kB\n").unwrap();
        // MemTotal = 16 GiB (16_777_216 kB), MemAvailable = 2 GiB (2_097_152 kB) -> 87.5% used -> Hot!
        std::fs::write(
            &proc_meminfo,
            "MemTotal:       16777216 kB\nMemFree:         1000000 kB\nMemAvailable:    2097152 kB\n",
        )
        .unwrap();

        let monitor = WorkloadMonitor::new(tmp.clone());
        monitor.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000 * GIB,
            available_bytes: 180 * GIB, // 18% free, 180 GiB -> Normal on disk!
        }));
        monitor.set_probe_paths_for_test(cg_cur.clone(), cg_max.clone(), proc_status.clone(), None);
        monitor.set_proc_meminfo_path_for_test(proc_meminfo.clone());

        let snap_hot = monitor.sample_now();
        assert!(snap_hot.cgroup_ram_pct.is_some_and(|p| (p - 87.5).abs() < 0.1));
        assert_eq!(snap_hot.pressure, PressureState::Hot);

        // Drop host RAM usage to 75% (MemAvailable = 4 GiB) -> Warm!
        std::fs::write(
            &proc_meminfo,
            "MemTotal:       16777216 kB\nMemAvailable:    4194304 kB\n",
        )
        .unwrap();
        let snap_warm = monitor.sample_now();
        assert!(snap_warm.cgroup_ram_pct.is_some_and(|p| (p - 75.0).abs() < 0.1));
        assert_eq!(snap_warm.pressure, PressureState::Warm);

        // Drop host RAM usage to 37.5% (MemAvailable = 10 GiB) -> Normal (even with 18% free on 1 TB disk)!
        std::fs::write(
            &proc_meminfo,
            "MemTotal:       16777216 kB\nMemAvailable:   10485760 kB\n",
        )
        .unwrap();
        let snap_norm = monitor.sample_now();
        assert!(snap_norm.cgroup_ram_pct.is_some_and(|p| (p - 37.5).abs() < 0.1));
        if snap_norm.interactive_duckdb_active.saturating_mul(6)
            < snap_norm.interactive_duckdb_max.saturating_mul(4)
        {
            assert_eq!(snap_norm.pressure, PressureState::Normal);
        }

        let _ = std::fs::remove_dir_all(&tmp);
    }

    const GIB: u64 = 1024 * 1024 * 1024;

    fn kestrel_like_manager(tag: &str) -> (Arc<ScratchQuotaManager>, PathBuf) {
        let tmp = std::env::temp_dir().join(format!("wlm_{tag}_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();
        // Prod kestrel: 32 GiB total scratch, ~10 GiB Priority 0 reserve -> ~22 GiB non-P0.
        let mgr = Arc::new(
            ScratchQuotaManager::new(tmp.clone(), 32 * GIB, 10.0)
                .with_priority0_reserve_bytes(32 * GIB - 23_689_428_992),
        );
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000 * GIB,
            available_bytes: 800 * GIB,
        }));
        assert_eq!(mgr.interactive_max_bytes(), 23_689_428_992);
        (mgr, tmp)
    }

    #[test]
    fn clamp_per_query_scratch_is_mib_aligned_and_fits_slots() {
        // Legacy 10GB per query clamps to budget/8, MiB-aligned, and 8 slots fit the budget.
        let budget = 23_689_428_992;
        let clamped = clamp_per_query_scratch_bytes(10 * GIB, budget, 8);
        assert!(clamped < 10 * GIB);
        assert_eq!(clamped % (1024 * 1024), 0);
        assert!(clamped * 8 <= budget);
        // The DuckDB literal round-trips to the exact reserved bytes (1:1 alignment).
        assert_eq!(parse_size_bytes(&format_mib_size(clamped)), Some(clamped));
        // The 2GiB default is untouched when it already fits.
        assert_eq!(clamp_per_query_scratch_bytes(2 * GIB, budget, 8), 2 * GIB);
        // Tiny budgets never clamp to zero, and never round UP past the budget.
        assert_eq!(clamp_per_query_scratch_bytes(2 * GIB, 10, 8), 10);
    }

    #[test]
    fn clamp_never_raises_a_smaller_operator_cap_and_never_exceeds_sub_mib_budget() {
        const MIB: u64 = 1024 * 1024;
        // Operator cap below the 64 MiB floor stays as configured (was clamped UP to 64 MiB).
        assert_eq!(clamp_per_query_scratch_bytes(32 * MIB, 32 * GIB, 8), 32 * MIB);
        assert_eq!(clamp_per_query_scratch_bytes(16 * MIB, 100 * MIB, 8), 16 * MIB);
        // Budget/slots below the floor: floor applies but never above the configured cap.
        assert_eq!(clamp_per_query_scratch_bytes(2 * GIB, 100 * MIB, 8), 64 * MIB);
        assert_eq!(clamp_per_query_scratch_bytes(40 * MIB, 100 * MIB, 8), 40 * MIB);
        // < 1 MiB budget: no rounding up to 1 MiB.
        let b = clamp_per_query_scratch_bytes(2 * GIB, 512 * 1024, 8);
        assert!(b <= 512 * 1024, "{b}");
        assert_eq!(parse_size_bytes(&format_duckdb_size(b)), Some(b));
        // Non-MiB-aligned configured values floor to MiB (never up).
        assert_eq!(clamp_per_query_scratch_bytes(5 * MIB + 7, 32 * GIB, 8), 5 * MIB);
    }

    #[test]
    fn format_duckdb_size_round_trips_and_parse_accepts_fractions() {
        const MIB: u64 = 1024 * 1024;
        assert_eq!(format_duckdb_size(2 * GIB), "2GiB");
        assert_eq!(format_duckdb_size(12 * GIB), "12GiB");
        assert_eq!(format_duckdb_size(64 * MIB), "64MiB");
        assert_eq!(format_duckdb_size(1600 * MIB), "1600MiB");
        assert_eq!(format_duckdb_size(512 * 1024), "512KiB");
        assert_eq!(format_duckdb_size(10), "10B");
        for b in [1, 10, 1024, 777 * 1024, MIB, 3 * MIB, 2 * GIB, 21 * GIB + 512 * MIB] {
            assert_eq!(parse_size_bytes(&format_duckdb_size(b)), Some(b), "{b}");
        }
        assert_eq!(parse_size_bytes("10.5GiB"), Some(10 * GIB + 512 * MIB));
        assert_eq!(parse_size_bytes("0.5 GiB"), Some(512 * MIB));
        assert_eq!(parse_size_bytes("90%"), None);
        assert_eq!(parse_size_bytes("-1GiB"), None);
        assert_eq!(parse_size_bytes("NaNGiB"), None);
        assert_eq!(parse_size_bytes("infGiB"), None);
        assert_eq!(parse_size_bytes("1e3MiB"), None);
    }

    /// Model of the prod boot sequence: both long-lived engines pin a 64 MiB lease, the P0
    /// reserve is sized from the clamped per-query spill.
    fn boot_like_manager(tag: &str, total: u64, p0_reserve: u64) -> (Arc<ScratchQuotaManager>, PathBuf, Vec<ScratchLeaseGuard>) {
        let tmp = std::env::temp_dir().join(format!("wlm_{tag}_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();
        let mgr = Arc::new(
            ScratchQuotaManager::new(tmp.clone(), total, 10.0).with_priority0_reserve_bytes(p0_reserve),
        );
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000 * GIB,
            available_bytes: 800 * GIB,
        }));
        mgr.set_acquire_wait(StdDuration::from_secs(30));
        let engine = mgr.try_acquire_pinned("engine", ENGINE_SPILL_LEASE_BYTES, false).unwrap();
        let p0_engine = mgr
            .try_acquire_pinned("cold_duckdb_p0_engine", ENGINE_SPILL_LEASE_BYTES, true)
            .unwrap();
        (mgr, tmp, vec![engine, p0_engine])
    }

    #[test]
    fn heavy_long_haul_acquires_immediately_on_16_and_20_gib_scratch_with_engine_leases() {
        for (total, p0_reserve) in [(16 * GIB, 0), (16 * GIB, 4 * GIB), (20 * GIB, 8 * GIB), (20 * GIB, 0)] {
            let (mgr, tmp, pins) = boot_like_manager("heavy_small", total, p0_reserve);
            assert_eq!(mgr.pinned_bytes(), 2 * ENGINE_SPILL_LEASE_BYTES);
            let heavy = mgr.clamp_heavy_request(12 * GIB);
            assert!(heavy <= mgr.non_priority0_slot_budget_bytes());
            let t0 = std::time::Instant::now();
            let lease = mgr
                .acquire_with_wait("heavy_duckdb", heavy, false, mgr.acquire_wait(), None)
                .unwrap_or_else(|e| panic!("total={total} reserve={p0_reserve}: {e}"));
            assert!(t0.elapsed() < StdDuration::from_secs(1), "heavy waited on a pinned lease");
            assert_eq!(mgr.total_waits(), 0);
            // Old behaviour: an unclamped 12 GiB on a 12 GiB partition with a pinned engine
            // lease can never fit, yet `can_ever_fit` says yes, so it stalls the full wait.
            if mgr.interactive_max_bytes() == 12 * GIB {
                assert!(mgr.try_acquire("heavy_duckdb", 12 * GIB).is_err());
            }
            drop(lease);
            drop(pins);
            assert_eq!(mgr.reserved_bytes(), 0);
            assert_eq!(mgr.pinned_bytes(), 0);
            assert_eq!(mgr.non_priority0_slot_budget_bytes(), mgr.interactive_max_bytes());
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn engine_spill_lease_scales_with_scratch_volume_for_4gib_containers() {
        assert_eq!(engine_spill_lease_bytes_for_scratch(512 * 1024 * 1024), ENGINE_SPILL_LEASE_BYTES);
        assert_eq!(engine_spill_lease_bytes_for_scratch(2 * GIB), 128 * 1024 * 1024);
        assert_eq!(engine_spill_lease_bytes_for_scratch(8 * GIB), 512 * 1024 * 1024);
        assert_eq!(engine_spill_lease_bytes_for_scratch(32 * GIB), MAX_ENGINE_SPILL_LEASE_BYTES);
        assert_eq!(engine_spill_lease_bytes_for_scratch(128 * GIB), MAX_ENGINE_SPILL_LEASE_BYTES);
    }

    #[test]
    fn interactive_slots_all_fit_concurrently_next_to_pinned_engine_leases() {
        for total in [16 * GIB, 20 * GIB, 32 * GIB] {
            let (mgr, tmp, _pins) = boot_like_manager("slots", total, 0);
            let per_query = mgr.clamp_non_priority0_request(10 * GIB, DEFAULT_INTERACTIVE_SCRATCH_SLOTS);
            // Every one of the 8 slots reserves without waiting (was: 8th waited on the engine lease).
            let leases: Vec<_> = (0..DEFAULT_INTERACTIVE_SCRATCH_SLOTS)
                .map(|i| {
                    mgr.try_acquire("cold_duckdb", per_query)
                        .unwrap_or_else(|e| panic!("slot {i} of total={total}: {e}"))
                })
                .collect();
            assert_eq!(leases.len() as u64, DEFAULT_INTERACTIVE_SCRATCH_SLOTS);
            // And a Priority 0 per-query lease still fits beside them.
            let p0 = mgr.clamp_priority0_request(2 * GIB, DEFAULT_INTERACTIVE_SCRATCH_SLOTS);
            assert!(p0 <= mgr.priority0_slot_budget_bytes());
            drop(leases);
            let _ = std::fs::remove_dir_all(&tmp);
        }
    }

    #[test]
    fn nested_subsearch_acquire_succeeds_when_outer_lease_released_first() {
        // Budget fits exactly ONE per-query lease (P0-4 model: `| join` subsearch acquires
        // while the parent query is in its post-pipeline).
        let tmp = std::env::temp_dir().join(format!("wlm_nested_{}", uuid::Uuid::now_v7()));
        let mgr = Arc::new(ScratchQuotaManager::new(tmp.clone(), 100 * 1024 * 1024, 10.0));
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000 * GIB,
            available_bytes: 800 * GIB,
        }));
        let per_query = mgr.clamp_non_priority0_request(2 * GIB, 8);
        assert_eq!(per_query, 64 * 1024 * 1024);
        let outer = mgr.try_acquire("cold_duckdb", per_query).unwrap();
        // Holding the outer lease the nested acquire can only wait (the old deadlock).
        let held = mgr.acquire_with_wait("cold_duckdb", per_query, false, StdDuration::from_millis(50), None);
        assert!(held.unwrap_err().is_retryable_backpressure());
        drop(outer);
        let t0 = std::time::Instant::now();
        let inner = mgr
            .acquire_with_wait("cold_duckdb", per_query, false, StdDuration::from_secs(30), None)
            .unwrap();
        assert!(t0.elapsed() < StdDuration::from_millis(500));
        drop(inner);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn non_cancellable_wait_is_woken_by_release_not_polling() {
        let tmp = std::env::temp_dir().join(format!("wlm_nocancel_{}", uuid::Uuid::now_v7()));
        let mgr = Arc::new(ScratchQuotaManager::new(tmp.clone(), 100 * 1024 * 1024, 10.0));
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000 * GIB,
            available_bytes: 800 * GIB,
        }));
        let hog = mgr.try_acquire("cold_duckdb", 64 * 1024 * 1024).unwrap();
        std::thread::scope(|sc| {
            let m = Arc::clone(&mgr);
            let waiter = sc.spawn(move || {
                m.acquire_with_wait("cold_duckdb", 64 * 1024 * 1024, false, StdDuration::from_secs(30), None)
            });
            std::thread::sleep(StdDuration::from_millis(60));
            drop(hog);
            let t0 = std::time::Instant::now();
            let lease = waiter.join().unwrap().expect("woken by the release");
            assert!(t0.elapsed() < StdDuration::from_secs(5));
            drop(lease);
        });
        assert_eq!(mgr.total_waits(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ten_concurrent_interactive_queries_with_legacy_10gb_and_one_duckdb_slot_all_complete() {
        // kestrel.nano.rs P0: NANO_OCSF_DUCKDB_MAX_TEMP_SIZE=10GB + max_concurrent_duckdb=1 used to
        // reject dashboard panels 3..10 with `Global scratch byte quota exceeded`.
        let (mgr, tmp) = kestrel_like_manager("ten_panels");
        let configured = parse_size_bytes("10GB").unwrap();
        let per_query = mgr.clamp_non_priority0_request(configured, DEFAULT_INTERACTIVE_SCRATCH_SLOTS);
        let gate = Arc::new(nano_spool::query::gear2_duckdb::DuckDbConcurrencyGate::new(1));
        let ok = Arc::new(AtomicU64::new(0));
        let handles: Vec<_> = (0..10)
            .map(|_| {
                let mgr = Arc::clone(&mgr);
                let gate = Arc::clone(&gate);
                let ok = Arc::clone(&ok);
                std::thread::spawn(move || {
                    // Same order as production: reserve scratch, then queue on the DuckDB gate.
                    let lease = mgr
                        .acquire_with_wait(
                            "cold_duckdb",
                            per_query,
                            false,
                            StdDuration::from_secs(30),
                            Some(&|| false),
                        )
                        .expect("no `Global scratch byte quota exceeded` for queued panels");
                    let _permit = gate.acquire();
                    std::thread::sleep(StdDuration::from_millis(15));
                    drop(lease);
                    ok.fetch_add(1, Ordering::Relaxed);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(ok.load(Ordering::Relaxed), 10);
        assert_eq!(mgr.reserved_bytes(), 0);
        assert_eq!(mgr.active_leases(), 0);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unclamped_10gib_reservations_wait_instead_of_failing() {
        // Even WITHOUT the clamp (older binary semantics: 10 GiB per query), cooperative waiting
        // turns the 3rd..10th reservation into backpressure that completes, not a hard error.
        let (mgr, tmp) = kestrel_like_manager("unclamped");
        let first = mgr.try_acquire("cold_duckdb", 10 * GIB).unwrap();
        let second = mgr.try_acquire("cold_duckdb", 10 * GIB).unwrap();
        // Immediate try still reports the exact prod error shape.
        let err = mgr.try_acquire("cold_duckdb", 10 * GIB).unwrap_err();
        assert!(err.is_retryable_backpressure());
        assert!(err.to_string().contains("Global scratch byte quota exceeded"));

        let ok = Arc::new(AtomicU64::new(0));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let mgr = Arc::clone(&mgr);
                let ok = Arc::clone(&ok);
                std::thread::spawn(move || {
                    let lease = mgr
                        .acquire_with_wait("cold_duckdb", 10 * GIB, false, StdDuration::from_secs(30), Some(&|| false))
                        .unwrap();
                    std::thread::sleep(StdDuration::from_millis(5));
                    drop(lease);
                    ok.fetch_add(1, Ordering::Relaxed);
                })
            })
            .collect();
        std::thread::sleep(StdDuration::from_millis(30));
        drop(first);
        drop(second);
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(ok.load(Ordering::Relaxed), 8);
        assert!(mgr.total_waits() >= 1);
        assert_eq!(mgr.reserved_bytes(), 0);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scratch_wait_is_bounded_cancellable_and_never_waits_on_impossible_or_low_disk() {
        let (mgr, tmp) = kestrel_like_manager("bounded");
        let _hog = mgr.try_acquire("heavy_duckdb", 20 * GIB).unwrap();
        // Bounded: times out with QuotaExceeded.
        let t0 = std::time::Instant::now();
        let err = mgr
            .acquire_with_wait("cold_duckdb", 5 * GIB, false, StdDuration::from_millis(80), Some(&|| false))
            .unwrap_err();
        assert!(matches!(err, ScratchQuotaError::QuotaExceeded { .. }));
        assert!(t0.elapsed() >= StdDuration::from_millis(70));
        // Cancellable: returns promptly with Cancelled.
        let cancelled = AtomicBool::new(false);
        let t1 = std::time::Instant::now();
        std::thread::scope(|sc| {
            sc.spawn(|| {
                std::thread::sleep(StdDuration::from_millis(40));
                cancelled.store(true, Ordering::Release);
            });
            let err = mgr
                .acquire_with_wait("cold_duckdb", 5 * GIB, false, StdDuration::from_secs(30), Some(&|| {
                    cancelled.load(Ordering::Acquire)
                }))
                .unwrap_err();
            assert_eq!(err, ScratchQuotaError::Cancelled);
        });
        assert!(t1.elapsed() < StdDuration::from_secs(5));
        // Impossible request (bigger than the partition) fails immediately, no 30s stall.
        let t2 = std::time::Instant::now();
        let err = mgr
            .acquire_with_wait("cold_duckdb", 30 * GIB, false, StdDuration::from_secs(30), Some(&|| false))
            .unwrap_err();
        assert!(matches!(err, ScratchQuotaError::QuotaExceeded { .. }));
        assert!(t2.elapsed() < StdDuration::from_secs(1));
        // DiskSpaceLow stays loud and immediate (never converted into a wait).
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 100 * GIB,
            available_bytes: GIB,
        }));
        let err = mgr
            .acquire_with_wait("cold_duckdb", GIB, false, StdDuration::from_secs(30), Some(&|| false))
            .unwrap_err();
        assert!(matches!(err, ScratchQuotaError::DiskSpaceLow { .. }));
        assert!(!err.is_retryable_backpressure());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn scratch_quota_manager_enforces_byte_quota_free_disk_breaker_and_orphan_sweep() {
        let tmp = std::env::temp_dir().join(format!("wlm_scratch_{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();

        let mgr = Arc::new(ScratchQuotaManager::new(
            tmp.clone(),
            100 * 1024 * 1024, // 100 MiB total quota
            15.0,
        ));
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000_000_000,
            available_bytes: 500_000_000, // 50% free
        }));

        // Acquire 60 MiB lease -> succeeds; second 60 MiB exceeds 100 MiB quota -> QuotaExceeded.
        let lease1 = mgr.try_acquire("cold_duckdb", 60 * 1024 * 1024).unwrap();
        let lease1_path = lease1.path().to_path_buf();
        assert!(lease1_path.is_dir());
        assert_eq!(mgr.reserved_bytes(), 60 * 1024 * 1024);
        assert_eq!(mgr.active_leases(), 1);

        let err = mgr.try_acquire("cold_duckdb", 60 * 1024 * 1024).unwrap_err();
        assert!(matches!(err, ScratchQuotaError::QuotaExceeded { .. }));

        // Drop lease1 -> temp dir cleaned up & bytes released -> second lease now succeeds!
        drop(lease1);
        assert!(!lease1_path.exists());
        assert_eq!(mgr.reserved_bytes(), 0);
        assert_eq!(mgr.active_leases(), 0);

        let lease2 = mgr.try_acquire("cold_duckdb", 60 * 1024 * 1024).unwrap();
        assert_eq!(mgr.active_leases(), 1);

        // Drop free disk below 15% circuit breaker -> DiskSpaceLow.
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000_000_000,
            available_bytes: 100_000_000, // 10% free < 15%
        }));
        let low = mgr.try_acquire("cold_duckdb", 10 * 1024 * 1024).unwrap_err();
        assert!(matches!(low, ScratchQuotaError::DiskSpaceLow { .. }));

        // Orphan sweep deletes stale `cold_duckdb_*` dirs while keeping active `lease2` intact!
        let orphan_dir = tmp.join("cold_duckdb_999999_1");
        std::fs::create_dir_all(&orphan_dir).unwrap();
        std::fs::write(orphan_dir.join("spill.tmp"), vec![0u8; 4096]).unwrap();
        let unrelated_dir = tmp.join("keep_me");
        std::fs::create_dir_all(&unrelated_dir).unwrap();

        let report = mgr.sweep_orphans_with_min_age(StdDuration::ZERO);
        assert_eq!(report.removed_dirs, 1);
        assert!(report.reclaimed_bytes >= 4096);
        assert!(!orphan_dir.exists(), "orphan cold_duckdb_* dir must be swept");
        assert!(lease2.path().exists(), "active lease dir must NOT be swept");
        assert!(unrelated_dir.exists(), "unrelated dir must NOT be swept");

        drop(lease2);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn preflight_cost_gate_and_velocity_eta_escalation() {
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let tr = TimeRangeInput::new(
            now - chrono::Duration::hours(24),
            now + chrono::Duration::minutes(1),
        );

        let compiled_agg = compile_core_query_with_dataset(
            "class_uid=1007 | stats count by device.hostname",
            None,
            Some(&tr),
            now_ms,
        )
        .unwrap();
        let compiled_header_only = compile_core_query_with_dataset(
            "* | stats count by class_uid",
            None,
            Some(&tr),
            now_ms,
        )
        .unwrap();

        let make_meta = |hot_rows: u64, cold_files: usize, cold_bytes_each: u64| {
            let hot_segments = if hot_rows > 0 {
                vec![NanoSegmentMetaSummary {
                    segment_id: "seg_hot_1".into(),
                    tenant_id: "default".into(),
                    tenant_ids: vec!["default".into()],
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    min_event_time_ms: now_ms - 10_000,
                    max_event_time_ms: now_ms - 1_000,
                    row_count: hot_rows,
                    bytes: hot_rows * 64,
                    raw_wire_bytes: hot_rows * 64,
                    source_type_ids: vec![1],
                    source_type_names: BTreeMap::from([(1, "sysmon".into())]),
                    source_type_counts: BTreeMap::from([(1, hot_rows)]),
                    is_cold: false,
                    compaction_level: 1,
                    created_at_ms: now_ms - 1_000,
                }]
            } else {
                Vec::new()
            };
            let cold_segments: Vec<ColdSegmentRef> = (0..cold_files)
                .map(|i| ColdSegmentRef {
                    segment_id: format!("cold_{i}"),
                    object_key: format!("cold/cold_{i}.parquet"),
                    object_uri: format!("s3://b/cold/cold_{i}.parquet"),
                    provider: ColdTierProvider::S3,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    min_event_time_ms: now_ms - 3_600_000,
                    max_event_time_ms: now_ms - 1_000,
                    row_count: 10_000,
                    raw_wire_bytes: cold_bytes_each,
                    bytes: cold_bytes_each,
                    source_type_ids: vec![1],
                    source_type_names: BTreeMap::from([(1, "sysmon".into())]),
                    source_type_counts: BTreeMap::new(),
                    tenant_ids: vec!["default".into()],
                    sha256: format!("{:064x}", i + 1),
                    tiered_at_ms: now_ms - 5_000,
                    trailer_sha256: None,
                })
                .collect();
            NanoMetadataSnapshot {
                generation: 1,
                hot_segments,
                cold_segments,
                stats: LiveStoreStats::default(),
                total_rows: hot_rows + (cold_files as u64) * 10_000,
                live_metadata_snapshot: Arc::new(LiveStoreSnapshot {
                    generation: 1,
                    segments: Vec::new(),
                    cold_segments: Vec::new(),
                    cold_tier: ColdTierManifestState::default(),
                    stats: LiveStoreStats::default(),
                    prevalence: None,
                    prevalence_index: None,
                    entity_directory: None,
                    total_rows: 0,
                    committed_flush_ids: Arc::new(std::collections::HashSet::new()),
                }),
            }
        };

        let rbac = RbacScope::unrestricted();
        let cfg = PreflightCostConfig::default();

        // 1. 3M hot rows: Normal (cap 10M) -> interactive; Warm (cap 2M) -> escalate!
        let meta_3m = make_meta(3_000_000, 0, 0);
        let est_normal = estimate_preflight_cost(
            &meta_3m,
            &compiled_agg,
            &rbac,
            Some(tr.start.timestamp_millis()),
            Some(tr.end.timestamp_millis()),
            None,
            PressureState::Normal,
            &cfg,
            false,
        );
        assert!(!est_normal.should_escalate);
        assert_eq!(est_normal.est_authorized_rows, 3_000_000);
        assert!(est_normal.has_blocking_stage);

        let est_warm = estimate_preflight_cost(
            &meta_3m,
            &compiled_agg,
            &rbac,
            Some(tr.start.timestamp_millis()),
            Some(tr.end.timestamp_millis()),
            None,
            PressureState::Warm,
            &cfg,
            false,
        );
        assert!(est_warm.should_escalate);
        assert_eq!(est_warm.reason.as_deref(), Some(ESCALATION_REASON_PREFLIGHT_COST));

        // 2. Header-only query over 20M hot rows -> NEVER escalates!
        let meta_20m = make_meta(20_000_000, 0, 0);
        let est_hdr = estimate_preflight_cost(
            &meta_20m,
            &compiled_header_only,
            &rbac,
            Some(tr.start.timestamp_millis()),
            Some(tr.end.timestamp_millis()),
            None,
            PressureState::Hot,
            &cfg,
            false,
        );
        assert!(est_hdr.header_only_eligible);
        assert!(!est_hdr.should_escalate);

        // 3. Cold file count (>32) & uncached cold bytes (>512 MiB) trigger preflight escalation.
        let meta_35_cold = make_meta(0, 35, 1024 * 1024);
        let est_files = estimate_preflight_cost(
            &meta_35_cold,
            &compiled_agg,
            &rbac,
            Some(tr.start.timestamp_millis()),
            Some(tr.end.timestamp_millis()),
            None,
            PressureState::Normal,
            &cfg,
            false,
        );
        assert!(est_files.should_escalate);
        assert_eq!(est_files.surviving_cold_segs, 35);

        let meta_big_cold = make_meta(0, 4, 200 * 1024 * 1024); // 800 MiB > 512 MiB
        let est_bytes = estimate_preflight_cost(
            &meta_big_cold,
            &compiled_agg,
            &rbac,
            Some(tr.start.timestamp_millis()),
            Some(tr.end.timestamp_millis()),
            None,
            PressureState::Normal,
            &cfg,
            false,
        );
        assert!(est_bytes.should_escalate);
        assert_eq!(est_bytes.uncached_cold_parquet_bytes, 800 * 1024 * 1024);

        // 4. Adaptive velocity ETA elevation (`t >= 2.5s`, SLA 15s Normal / 4s Warm-Hot).
        let tracker = SearchProgressTracker::new(1_000);
        tracker.set_totals(100, 1_000_000);
        tracker.add_progress(25, 250_000, 8_000_000);
        let vcfg = VelocityElevationConfig::default();

        // At t = 2.0s (< 2.5s): never escalates even if projected = 8s.
        assert!(!tracker.should_velocity_escalate(3_000, PressureState::Warm, &vcfg));
        // At t = 2.5s (elapsed 2500ms, 25/100 done -> projected 10_000ms):
        // Normal SLA 15s -> stays interactive; Warm SLA 4s -> escalates!
        assert!(!tracker.should_velocity_escalate(3_500, PressureState::Normal, &vcfg));
        assert!(tracker.should_velocity_escalate(3_500, PressureState::Warm, &vcfg));
        // Slow progress (5/100 done at 2.5s -> projected 50_000ms > 15s Normal SLA) -> escalates!
        let slow = SearchProgressTracker::new(1_000);
        slow.set_totals(100, 1_000_000);
        slow.add_progress(5, 50_000, 1_000_000);
        assert!(slow.should_velocity_escalate(3_500, PressureState::Normal, &vcfg));
        let prog = slow.to_job_progress(3_500);
        assert_eq!(prog.percent, 5);
        assert_eq!(prog.rows_scanned, 50_000);
        assert_eq!(prog.rows_total, 1_000_000);
        assert_eq!(prog.elapsed_ms, 2_500);
    }

    #[test]
    fn d30_8_k8s_pid1_duckdb_scratch_orphan_sweep_reclaims_foreign_boot_and_legacy_same_pid() {
        let scratch_base =
            std::env::temp_dir().join(format!("wlm_d30_8_{}", uuid::Uuid::now_v7()));
        let spill_root = scratch_base.join("duckdb_spill");
        let pooled_lane = scratch_base.join("duckdb_spill_pooled").join("cold_duckdb");
        std::fs::create_dir_all(&spill_root).unwrap();
        std::fs::create_dir_all(&pooled_lane).unwrap();

        let mgr = Arc::new(ScratchQuotaManager::new(
            spill_root.clone(),
            512 * 1024 * 1024,
            15.0,
        ));
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000_000_000,
            available_bytes: 600_000_000,
        }));

        let my_boot = nano_spool::query::gear2_duckdb::process_spill_boot_id();
        let foreign_boot = if my_boot == "bdeadbeef" {
            "bcafebabe"
        } else {
            "bdeadbeef"
        };
        let my_pid = std::process::id();

        // Active lease stamped with our own boot_id + active pooled exec dir with our own boot_id.
        let active_lease = mgr.try_acquire("cold_duckdb", 16 * 1024 * 1024).unwrap();
        assert!(
            active_lease
                .path()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .contains(my_boot),
            "new leases must stamp process_spill_boot_id"
        );
        let live_pooled_exec = pooled_lane.join(format!("exec_{my_boot}_7"));
        std::fs::create_dir_all(&live_pooled_exec).unwrap();

        // Orphans to sweep immediately even with default 60s `sweep_orphans()`!
        let foreign_cold = spill_root.join(format!("cold_duckdb_{foreign_boot}_1"));
        let foreign_exec = spill_root.join(format!("exec_{foreign_boot}_2"));
        let legacy_same_pid_cold = spill_root.join(format!("cold_duckdb_{my_pid}_3"));
        let legacy_same_pid_exec = spill_root.join(format!("exec_{my_pid}_4"));
        let pooled_foreign_exec = pooled_lane.join(format!("exec_{foreign_boot}_5"));
        let pooled_legacy_same_pid_exec = pooled_lane.join(format!("exec_{my_pid}_6"));
        for d in [
            &foreign_cold,
            &foreign_exec,
            &legacy_same_pid_cold,
            &legacy_same_pid_exec,
            &pooled_foreign_exec,
            &pooled_legacy_same_pid_exec,
        ] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("duckdb_temp.tmp"), vec![7u8; 2048]).unwrap();
        }

        // Standard 60s `sweep_orphans()` MUST reclaim all 6 foreign-boot and legacy same-PID dirs immediately!
        let report = mgr.sweep_orphans();
        assert_eq!(report.removed_dirs, 6);
        assert!(report.reclaimed_bytes >= 6 * 2048);
        assert!(!foreign_cold.exists());
        assert!(!foreign_exec.exists());
        assert!(!legacy_same_pid_cold.exists());
        assert!(!legacy_same_pid_exec.exists());
        assert!(!pooled_foreign_exec.exists());
        assert!(!pooled_legacy_same_pid_exec.exists());

        // Live boot_id dirs & persistent pooled lane parent must remain untouched!
        assert!(active_lease.path().exists());
        assert!(live_pooled_exec.exists());
        assert!(pooled_lane.exists());

        drop(active_lease);
        let _ = std::fs::remove_dir_all(&scratch_base);
    }

    #[test]
    fn scratch_quota_orphan_sweep_respects_sibling_active_locks_and_descendant_locks() {
        let scratch_base =
            std::env::temp_dir().join(format!("wlm_flock_guard_{}", uuid::Uuid::now_v7()));
        let spill_root = scratch_base.join("duckdb_spill");
        std::fs::create_dir_all(&spill_root).unwrap();

        let mgr = Arc::new(ScratchQuotaManager::new(
            spill_root.clone(),
            512 * 1024 * 1024,
            15.0,
        ));
        mgr.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 1_000_000_000,
            available_bytes: 600_000_000,
        }));

        let my_boot = nano_spool::query::gear2_duckdb::process_spill_boot_id();
        let foreign_boot = if my_boot == "bdeadbeef" {
            "bcafebabe"
        } else {
            "bdeadbeef"
        };

        // 1. Live foreign-boot sibling holding an OS flock on `.active` directly.
        let sibling_cold = spill_root.join(format!("cold_duckdb_{foreign_boot}_1"));
        std::fs::create_dir_all(&sibling_cold).unwrap();
        let sibling_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(
                sibling_cold.join(nano_spool::query::spill_cleanup::ACTIVE_SPILL_LOCK_FILENAME),
            )
            .unwrap();
        sibling_lock.try_lock().expect("sibling acquires flock");

        // 2. Unlocked foreign-boot parent `engine_*` with a live locked child `eng_*`.
        let sibling_engine = spill_root.join(format!("engine_{foreign_boot}_2"));
        let sibling_child = sibling_engine.join(format!("eng_{foreign_boot}_9"));
        std::fs::create_dir_all(&sibling_child).unwrap();
        let child_lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(
                sibling_child.join(nano_spool::query::spill_cleanup::ACTIVE_SPILL_LOCK_FILENAME),
            )
            .unwrap();
        child_lock.try_lock().expect("child acquires flock");

        // 3. Crashed foreign-boot dir whose `.active` lock was already released.
        let crashed_cold = spill_root.join(format!("cold_duckdb_{foreign_boot}_3"));
        {
            let _lock =
                nano_spool::query::spill_cleanup::ActiveSpillDirLock::acquire(&crashed_cold)
                    .unwrap();
            std::fs::write(crashed_cold.join("spill.tmp"), vec![9u8; 1024]).unwrap();
        }

        // Sweep with Duration::ZERO: ONLY crashed dir is removed; BOTH live sibling trees survive!
        let rep = mgr.sweep_orphans_with_min_age(StdDuration::ZERO);
        assert_eq!(rep.removed_dirs, 1);
        assert!(!crashed_cold.exists());
        assert!(sibling_cold.is_dir(), "live sibling with .active flock must survive");
        assert!(
            sibling_engine.is_dir() && sibling_child.is_dir(),
            "parent containing live locked child must survive"
        );

        // Once sibling locks drop (SIGKILL), subsequent sweep reclaims both cleanly.
        drop(sibling_lock);
        drop(child_lock);
        let rep2 = mgr.sweep_orphans_with_min_age(StdDuration::ZERO);
        assert_eq!(rep2.removed_dirs, 2);
        assert!(!sibling_cold.exists());
        assert!(!sibling_engine.exists());

        let _ = std::fs::remove_dir_all(&scratch_base);
    }

    #[test]
    fn carbon_480_workload_monitor_evicts_idle_duckdb_pools_on_warm_and_hot_pressure() {
        let dir = std::env::temp_dir().join(format!(
            "wlm_pool_evict_{}",
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cg_cur = dir.join("memory.current");
        let cg_max = dir.join("memory.max");
        // Start under Normal pressure (20% RAM).
        std::fs::write(&cg_max, format!("{}", 4 * 1024 * 1024 * 1024u64)).unwrap();
        std::fs::write(&cg_cur, format!("{}", 800 * 1024 * 1024u64)).unwrap();

        let mon = WorkloadMonitor::new(dir.clone());
        mon.set_probe_paths_for_test(
            cg_cur.clone(),
            cg_max.clone(),
            dir.join("nonexistent_status"),
            None,
        );
        mon.set_proc_meminfo_path_for_test(dir.join("nonexistent_meminfo"));
        mon.set_fs_stats_override(Some(FsDiskStats {
            total_bytes: 100 * 1024 * 1024 * 1024,
            available_bytes: 80 * 1024 * 1024 * 1024,
        }));
        let _initial = mon.sample_now();

        // Warm one idle connection in interactive_duckdb_pool and one in priority0_duckdb_pool.
        {
            let _c1 = nano_spool::query::gear2_duckdb::interactive_duckdb_pool()
                .acquire_stream(nano_spool::query::gear2_duckdb::DuckDbConfig::default())
                .unwrap();
            let _c2 = crate::nano_ocsf::lanes::priority0_duckdb_pool()
                .acquire_stream(nano_spool::query::gear2_duckdb::DuckDbConfig::default())
                .unwrap();
        }
        assert!(
            nano_spool::query::gear2_duckdb::interactive_duckdb_pool().stats().idle_count >= 1
                || crate::nano_ocsf::lanes::priority0_duckdb_pool().stats().idle_count >= 1
        );

        // Escalate RAM to 96% (`Hot`, strictly higher than `Normal`/`Warm`) -> sample_now()
        // MUST proactively evict idle DuckDB pools immediately!
        std::fs::write(&cg_cur, format!("{}", 3_932 * 1024 * 1024u64)).unwrap();
        let snap = mon.sample_now();
        assert_eq!(
            snap.pressure,
            PressureState::Hot,
            "expected Hot pressure at 96% cgroup RAM"
        );
        assert_eq!(
            nano_spool::query::gear2_duckdb::interactive_duckdb_pool().stats().idle_count,
            0,
            "interactive_duckdb_pool must be evicted under pressure"
        );
        assert_eq!(
            crate::nano_ocsf::lanes::priority0_duckdb_pool().stats().idle_count,
            0,
            "priority0_duckdb_pool must be evicted under pressure"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p2_4_uncapped_host_uses_proc_meminfo_available_not_page_cache_against_role_share() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // 64 GiB bare-metal / uncapped host with 35% role share (22.4 GiB effective budget),
        // cgroup memory.current = 50 GiB (mostly reclaimable page cache), but /proc/meminfo
        // reports 52 GiB MemAvailable (only 12 GiB real active usage = 18.75% of 64 GiB).
        let host_budget = nano_budget::RuntimeResourceBudget {
            effective_memory_bytes: (64 * GIB as u128 * 35 / 100) as u64,
            effective_cpus: 16,
            memory_source: nano_budget::BudgetSource::HostRam,
            cpus_from_cgroup: false,
            role_memory_share_pct: 35,
        };
        let (cur, max, pct) = resolve_production_memory_pressure(
            &host_budget,
            Some(50 * GIB),
            Some(4 * GIB),
            None,
            Some((64 * GIB, 52 * GIB)),
        );
        assert_eq!(cur, Some(50 * GIB));
        assert_eq!(max, None);
        let pct_val = pct.expect("meminfo pressure percentage");
        assert!(
            (pct_val - 18.75).abs() < 0.01,
            "expected ~18.75% from MemAvailable, got {pct_val}"
        );
        assert_eq!(
            classify_pressure(pct, Some(50.0), 0, 6),
            PressureState::Normal
        );

        // Fallback source also reads /proc/meminfo MemAvailable.
        let fallback_budget = nano_budget::RuntimeResourceBudget {
            effective_memory_bytes: 4 * GIB,
            effective_cpus: 4,
            memory_source: nano_budget::BudgetSource::Fallback,
            cpus_from_cgroup: false,
            role_memory_share_pct: 100,
        };
        let (_, fb_max, fb_pct) = resolve_production_memory_pressure(
            &fallback_budget,
            Some(10 * GIB),
            Some(1 * GIB),
            None,
            Some((32 * GIB, 24 * GIB)),
        );
        assert_eq!(fb_max, None);
        assert!((fb_pct.unwrap() - 25.0).abs() < 0.01);

        // Real host pressure via MemAvailable still classifies as Hot.
        let (_, _, hot_pct) = resolve_production_memory_pressure(
            &host_budget,
            Some(60 * GIB),
            Some(10 * GIB),
            None,
            Some((64 * GIB, 6 * GIB)),
        );
        assert_eq!(
            classify_pressure(hot_pct, Some(50.0), 0, 6),
            PressureState::Hot
        );

        // Finite cgroup v2 container still uses cgroup_current / cgroup_limit directly.
        let cgroup_budget = nano_budget::RuntimeResourceBudget::for_testing(16 * GIB, 8);
        let (_, cg_max, cg_pct) = resolve_production_memory_pressure(
            &cgroup_budget,
            Some(14 * GIB),
            Some(12 * GIB),
            None,
            Some((64 * GIB, 52 * GIB)),
        );
        assert_eq!(cg_max, Some(16 * GIB));
        assert!((cg_pct.unwrap() - 87.5).abs() < 0.01);
        assert_eq!(
            classify_pressure(cg_pct, Some(50.0), 0, 6),
            PressureState::Hot
        );
    }

    #[test]
    fn p2_7_and_r2_20_shared_disk_wiring_partitions_cache_and_scratch_and_keeps_scratch_floor() {
        const GIB: u64 = 1024 * 1024 * 1024;
        // 1. Same PVC (100 GiB total, 100 GiB free): cache (75) + scratch (70) must split a single
        //    85% shared ceiling instead of claiming 75% + 70% = 145%!
        let budget = nano_budget::DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 100 * GIB,
        };
        let shared_scratch = resolve_auto_scratch_cap_from_budget(budget, true, 0, 0);
        let dedicated_scratch = resolve_auto_scratch_cap_from_budget(budget, false, 0, 0);
        assert_eq!(dedicated_scratch, 70 * GIB);
        assert!(
            shared_scratch < 45 * GIB && shared_scratch >= 40 * GIB,
            "co-located scratch should get ~41 GiB (70/145 of 85 GiB), got {shared_scratch}"
        );

        // 2. Nearly full disk at boot (100 GiB total, 1 byte free) must preserve the 2 GiB floor
        //    instead of freezing a 1-byte scratch quota!
        let full_disk = nano_budget::DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 1,
        };
        assert_eq!(
            resolve_auto_scratch_cap_from_budget(full_disk, true, 0, 0),
            nano_budget::MIN_DUCKDB_SCRATCH_BYTES
        );
        assert_eq!(
            resolve_auto_scratch_cap_from_budget(full_disk, false, 0, 0),
            nano_budget::MIN_DUCKDB_SCRATCH_BYTES
        );

        // 3. Real-filesystem `resolve_auto_scratch_cap_bytes` with sibling cache + scratch on the
        //    same volume must stay strictly below the dedicated 70% cap (when volume > ~4 GiB)
        //    and never drop below the safe floor.
        let base = std::env::temp_dir().join(format!(
            "wlm_shared_pvc_{}",
            uuid::Uuid::now_v7()
        ));
        let cache = base.join("nvme_cache");
        let scratch = base.join("duckdb_spill");
        let cap = resolve_auto_scratch_cap_bytes(&scratch, &cache);
        let fs = nano_budget::disk_budget(&scratch).expect("temp_dir statvfs");
        let expected_floor = nano_budget::apply_duckdb_scratch_floor(0, fs.total_bytes);
        assert!(
            cap >= expected_floor,
            "resolved scratch cap {cap} fell below safe floor {expected_floor}"
        );
        if fs.total_bytes >= 10 * GIB && fs.available_bytes >= 6 * GIB {
            assert!(
                cap <= ((fs.total_bytes as u128 * nano_budget::SHARED_VOLUME_MAX_PCT as u128) / 100)
                    as u64,
                "shared scratch cap {cap} exceeded 85% shared ceiling"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
