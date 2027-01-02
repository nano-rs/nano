// SPDX-License-Identifier: AGPL-3.0-or-later

//! Explicit query admission lanes and reserved Priority 0 isolation for `nano/spool`.
//!
//! Protects scheduled Tier-1 detection rules, tuning scorers, and authenticated
//! internal/service queries from starvation when heavy or looping interactive
//! console searches saturate concurrency slots or DuckDB execution pools:
//!
//! - **`Priority0`** (`lane="priority0"`): dedicated reserved fair-FIFO admission
//!   slots (`NANO_SEARCH_PRIORITY0_MAX_CONCURRENT`, default `available_parallelism`
//!   clamped `4..=16` so multi-CPU detection workers never self-contend) paired with
//!   ONE unified reserved `DuckDbConcurrencyGate` (`NANO_SEARCH_PRIORITY0_DUCKDB_MAX_CONCURRENT`
//!   or `NANO_OCSF_MAX_CONCURRENT_DUCKDB.clamp(1, 4)`), dedicated `DuckDbConnectionPool`,
//!   dedicated `QueryEngine`, and a reserved scratch partition strictly inside
//!   `NANO_OCSF_MAX_TOTAL_SCRATCH_BYTES` (zero overcommit). Interactive and background
//!   queries can NEVER consume Priority 0 permits or resources.
//! - **`Interactive`** (`lane="interactive"`): bounded interactive analyst lane
//!   (`NANO_SEARCH_INTERACTIVE_MAX_CONCURRENT`, default `8`).
//! - **`Background`** (`lane="background"`): bounded lane reserved for durable
//!   `NanoBackgroundJobs` and authenticated internal batch analytics
//!   (`NANO_SEARCH_BACKGROUND_MAX_CONCURRENT`, default `4`). Untrusted HTTP callers
//!   specifying `priority="analytics"` remain on `Interactive` so user traffic can
//!   never starve background search jobs.
//!
//! Security boundary: untrusted HTTP/UI/API callers CANNOT self-elevate to
//! `Priority0` via `SearchRequest.priority` or request headers. Elevation is
//! granted ONLY to in-process trusted callers or HTTP requests authenticated
//! with a constant-time verified internal/service token (`X-Nano-Internal-Token`
//! matching `NANO_INTERNAL_CONTROL_TOKEN`, or `X-Nano-Service-Token` matching
//! `NANO_SERVICE_TOKEN` — NEVER `METRICS_AUTH_TOKEN`). Untrusted requests asking
//! for Priority 0 are silently clamped to `Interactive`.

use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use metrics::{counter, gauge, histogram};
use nano_spool::query::gear2_duckdb::{
    duckdb_idle_ttl, global_duckdb_concurrency_gate, heavy_duckdb_concurrency_gate,
    max_concurrent_duckdb, DuckDbConcurrencyGate, DuckDbConnectionPool,
};
use nanosiem_core::auth::service_credential::{
    constant_time_eq, LoopbackPolicy, ServiceCredential,
};
use nanosiem_core::search::{QueryPriority, SearchRequest};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::error::SearchError;

use super::agentlane::AgentLaneCancelToken;
use super::duckdb_pushdown::SearchLane;

/// Canonical `SearchRequest.priority` tag for Priority 0 queries.
pub const PRIORITY_0_VALUE: &str = "priority0";
/// Canonical `SearchRequest.priority` tag for scheduled detection queries (Priority 0).
pub const PRIORITY_DETECTION_VALUE: &str = "detection";

/// Internal control token header (shared across `nanosiem-api` and `nano/spool` internal calls).
pub const INTERNAL_TOKEN_HEADER: &str = "x-nano-internal-token";
/// Internal service token header (matched ONLY against `NANO_SERVICE_TOKEN`).
pub const SERVICE_TOKEN_HEADER: &str = "x-nano-service-token";
/// Optional explicit lane request header honored ONLY for authenticated internal/service callers.
pub const PRIORITY_LANE_HEADER: &str = "x-nano-priority-lane";
/// Env var storing the shared internal control token.
pub const INTERNAL_CONTROL_TOKEN_ENV: &str = "NANO_INTERNAL_CONTROL_TOKEN";
/// Env var storing the internal service token (strictly separate from `METRICS_AUTH_TOKEN`).
pub const SERVICE_TOKEN_ENV: &str = "NANO_SERVICE_TOKEN";

/// Env var overriding reserved Priority 0 admission concurrency capacity.
pub const PRIORITY0_MAX_CONCURRENT_ENV: &str = "NANO_SEARCH_PRIORITY0_MAX_CONCURRENT";
/// Env var overriding reserved Priority 0 active DuckDB concurrency capacity.
pub const PRIORITY0_DUCKDB_MAX_CONCURRENT_ENV: &str =
    "NANO_SEARCH_PRIORITY0_DUCKDB_MAX_CONCURRENT";
/// Env var overriding interactive console search concurrency capacity.
pub const INTERACTIVE_MAX_CONCURRENT_ENV: &str = "NANO_SEARCH_INTERACTIVE_MAX_CONCURRENT";
/// Env var overriding reserved Interactive Tier-A (zero-I/O metadata) admission concurrency capacity.
pub const TIER_A_ADMISSION_ENV: &str = "NANO_OCSF_TIER_A_ADMISSION";
/// Env var overriding reserved Interactive Fast-Wave admission concurrency capacity.
pub const FAST_WAVE_ADMISSION_ENV: &str = "NANO_OCSF_FAST_WAVE_ADMISSION";
/// Env var overriding background / analytics search concurrency capacity.
pub const BACKGROUND_MAX_CONCURRENT_ENV: &str = "NANO_SEARCH_BACKGROUND_MAX_CONCURRENT";
/// Env var overriding bounded lane admission wait timeout (milliseconds).
pub const LANE_WAIT_TIMEOUT_MS_ENV: &str = "NANO_SEARCH_LANE_WAIT_TIMEOUT_MS";

/// Default upper cap for reserved Priority 0 active DuckDB executions (clamped down
/// to `NANO_OCSF_MAX_CONCURRENT_DUCKDB` on small 1–2 slot containers to prevent OOM).
pub const DEFAULT_PRIORITY0_DUCKDB_MAX_CONCURRENT: usize = 4;
/// Fallback default for Priority 0 admission concurrency when `available_parallelism()` is unavailable.
pub const DEFAULT_PRIORITY0_MAX_CONCURRENT: usize = 8;
/// Default concurrent slots for Interactive analyst console searches.
pub const DEFAULT_INTERACTIVE_MAX_CONCURRENT: usize = 8;
/// Default concurrent slots for Interactive Tier-A zero-I/O header-only metadata searches.
pub const DEFAULT_TIER_A_MAX_CONCURRENT: usize = 32;
/// Default concurrent slots for Background / durable job queries.
pub const DEFAULT_BACKGROUND_MAX_CONCURRENT: usize = 4;
/// Default bounded lane wait timeout (30 seconds).
pub const DEFAULT_LANE_WAIT_TIMEOUT_MS: u64 = 30_000;

/// Explicit `nano/spool` query admission lane.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum QueryLane {
    /// Reserved high-priority lane for scheduled Tier-1 detections, tuning scorers,
    /// and authenticated internal/service callers. Interactive searches can never
    /// acquire permits from this lane.
    Priority0,
    /// Dedicated isolated interactive lane for zero-I/O Tier-A header-only metadata queries
    /// (e.g., `* | stats count() by class_uid`), preventing HoL starvation behind heavy scans.
    InteractiveTierA,
    /// Dedicated isolated interactive lane for bounded Gear-1 fast-wave queries
    /// (e.g., `| head K`), preventing HoL starvation behind heavy scans.
    InteractiveFastWave,
    /// Interactive console / analyst searches (default for user/API callers).
    #[default]
    Interactive,
    /// Durable background search jobs and authenticated internal batch analytics.
    Background,
}

impl QueryLane {
    /// Stable low-cardinality Prometheus / JSON label for this lane.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Priority0 => "priority0",
            Self::InteractiveTierA => "interactive_tier_a",
            Self::InteractiveFastWave => "interactive_fast_wave",
            Self::Interactive => "interactive",
            Self::Background => "background",
        }
    }

    /// Map a DuckDB [`SearchLane`] to its corresponding [`QueryLane`].
    #[inline]
    pub const fn from_search_lane(lane: SearchLane) -> Self {
        match lane {
            SearchLane::Priority0 => Self::Priority0,
            SearchLane::Interactive => Self::Interactive,
            SearchLane::Background | SearchLane::HeavyLongHaul => Self::Background,
        }
    }

    /// Map this [`QueryLane`] to its default synchronous DuckDB [`SearchLane`].
    ///
    /// NAN-6531: `Background` synchronous queries MUST NEVER fall back onto
    /// `SearchLane::Interactive` (`global_duckdb_concurrency_gate()`) where hunts,
    /// sensors, and background sweeps could starve interactive analyst searches.
    /// Instead they route to `SearchLane::Background`, which keeps bounded
    /// interactive RAM (`512MB` default, never amplifying to `HeavyLongHaul`'s
    /// `2GB`) while executing strictly on the dedicated background DuckDB gate
    /// (`heavy_duckdb_concurrency_gate()`) and pool (`heavy_duckdb_pool()`).
    /// Both `InteractiveTierA` and `InteractiveFastWave` execute on
    /// `SearchLane::Interactive`.
    #[inline]
    pub const fn default_search_lane(self) -> SearchLane {
        match self {
            Self::Priority0 => SearchLane::Priority0,
            Self::InteractiveTierA | Self::InteractiveFastWave | Self::Interactive => {
                SearchLane::Interactive
            }
            Self::Background => SearchLane::Background,
        }
    }
}

impl std::fmt::Display for QueryLane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure RAM- and CPU-bounded default Priority 0 admission concurrency (`2..=16`).
///
/// Keeps `<= 5_120 MiB` (2–4 GiB) containers at `2` busy Priority 0 slots so scheduled
/// detections preserve their busy-vs-idle step-down (`2` busy -> `4` heavy / `8` fast idle
/// burst) without overcommitting RAM alongside 4 Interactive + 2 Background lanes on 4 GiB pods.
pub fn default_priority0_admission_for(mem_mib: u64, cpus: usize) -> usize {
    if mem_mib <= 5_120 {
        return 2;
    }
    let ram_cap = if mem_mib <= 10_240 {
        8
    } else if mem_mib <= 20_480 {
        12
    } else {
        16
    };
    cpus.clamp(4, 16).min(ram_cap).max(4)
}

/// Pure RAM- and CPU-bounded default Interactive admission concurrency (`2..=32`).
///
/// Keeps tiny `<= 2 GiB` pods at `2` and smooths `4 GiB` pods to `4` Rust Gear-1 slots so
/// interactive search pages do not self-queue behind a 2-slot cliff while DuckDB Gear-2
/// stays memory-capped by `max_concurrent_duckdb()`.
pub fn default_interactive_admission_for(mem_mib: u64, cpus: usize) -> usize {
    if mem_mib <= 2_560 {
        return 2;
    }
    if mem_mib <= 5_120 {
        return 4;
    }
    let ram_cap = if mem_mib <= 10_240 {
        8
    } else if mem_mib <= 20_480 {
        12
    } else if mem_mib <= 36_864 {
        20
    } else {
        32
    };
    let cpu_target = (cpus / 2).clamp(DEFAULT_INTERACTIVE_MAX_CONCURRENT, 32);
    cpu_target.min(ram_cap).max(4)
}

/// Pure RAM- and CPU-bounded default Background admission concurrency (`1..=16`).
///
/// Keeps tiny `<= 2 GiB` pods at `1` and allows `2` concurrent Rust Gear-1 background
/// workers on `4 GiB` pods (matching `default_bg_workers_for`).
pub fn default_background_admission_for(mem_mib: u64, cpus: usize) -> usize {
    if mem_mib <= 2_560 {
        return 1;
    }
    if mem_mib <= 5_120 {
        return 2;
    }
    let ram_cap = if mem_mib <= 10_240 {
        4
    } else if mem_mib <= 20_480 {
        6
    } else if mem_mib <= 36_864 {
        10
    } else {
        16
    };
    let cpu_target = (cpus / 4).clamp(DEFAULT_BACKGROUND_MAX_CONCURRENT, 16);
    cpu_target.min(ram_cap).max(2)
}

/// Default Priority 0 admission concurrency sized to effective container/host RAM & CPUs via
/// [`nano_budget::RuntimeResourceBudget::detect`].
pub fn default_priority0_admission_concurrent() -> usize {
    let budget = nano_budget::RuntimeResourceBudget::detect();
    default_priority0_admission_for(budget.memory_mib(), budget.effective_cpus)
}

/// Default Interactive admission concurrency sized to effective container/host RAM & CPUs via
/// [`nano_budget::RuntimeResourceBudget::detect`].
pub fn default_interactive_admission_concurrent() -> usize {
    let budget = nano_budget::RuntimeResourceBudget::detect();
    default_interactive_admission_for(budget.memory_mib(), budget.effective_cpus)
}

/// Default Background admission concurrency sized to effective container/host RAM & CPUs via
/// [`nano_budget::RuntimeResourceBudget::detect`].
pub fn default_background_admission_concurrent() -> usize {
    let budget = nano_budget::RuntimeResourceBudget::detect();
    default_background_admission_for(budget.memory_mib(), budget.effective_cpus)
}

/// Pure RAM- and CPU-bounded default Interactive Fast-Wave admission concurrency (`12..=24`),
/// giving bounded fast-wave searches a dedicated slot pool completely isolated from heavy
/// `QueryLane::Interactive` scans.
pub fn default_fast_wave_admission_for(mem_mib: u64, cpus: usize) -> usize {
    default_interactive_admission_for(mem_mib, cpus).clamp(12, 24)
}

/// Resolve Interactive Tier-A (zero-I/O metadata) admission concurrency from lookup
/// (`NANO_OCSF_TIER_A_ADMISSION`, default `32`, clamped `4..=128`).
pub fn resolve_tier_a_admission_concurrent<F>(lookup: F) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    lookup(TIER_A_ADMISSION_ENV)
        .filter(|v| !nano_spool::sizing::is_auto_or_empty(v))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_TIER_A_MAX_CONCURRENT)
        .clamp(4, 128)
}

/// Default Interactive Tier-A (zero-I/O metadata) admission concurrency from process env.
pub fn default_tier_a_admission_concurrent() -> usize {
    resolve_tier_a_admission_concurrent(|k| std::env::var(k).ok())
}

/// Default Interactive Fast-Wave admission concurrency from host budget (pure, zero env I/O).
pub fn default_fast_wave_admission_from_budget() -> usize {
    let budget = nano_budget::RuntimeResourceBudget::detect();
    default_fast_wave_admission_for(budget.memory_mib(), budget.effective_cpus)
}

/// Resolve Interactive Fast-Wave admission concurrency from lookup
/// (`NANO_OCSF_FAST_WAVE_ADMISSION`, default RAM/CPU-scaled `12..=24`, clamped `2..=64`).
pub fn resolve_fast_wave_admission_concurrent<F>(lookup: F) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    let default_cap = default_fast_wave_admission_from_budget();
    lookup(FAST_WAVE_ADMISSION_ENV)
        .filter(|v| !nano_spool::sizing::is_auto_or_empty(v))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_cap)
        .clamp(2, 64)
}

/// Default Interactive Fast-Wave admission concurrency from process env and host budget.
pub fn default_fast_wave_admission_concurrent() -> usize {
    resolve_fast_wave_admission_concurrent(|k| std::env::var(k).ok())
}

/// Pure configuration for the isolated interactive fast lanes (`InteractiveTierA` and
/// `InteractiveFastWave`), keeping `QueryLaneConfig`'s 4 public fields backwards-compatible
/// while decoupling `QueryLaneController::new` from `std::env::var`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FastLaneConfig {
    /// Dedicated concurrency cap for `QueryLane::InteractiveTierA` (default `32`, clamped `4..=128`).
    pub tier_a_admission: usize,
    /// Dedicated concurrency cap for `QueryLane::InteractiveFastWave` (default RAM/CPU-scaled `12..=24`, clamped `2..=64`).
    pub fast_wave_admission: usize,
}

impl Default for FastLaneConfig {
    fn default() -> Self {
        Self {
            tier_a_admission: DEFAULT_TIER_A_MAX_CONCURRENT,
            fast_wave_admission: default_fast_wave_admission_from_budget(),
        }
    }
}

impl FastLaneConfig {
    /// Load fast-lane capacities from process environment variables.
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Pure env-lookup constructor (used by unit tests and `QueryLaneController::from_lookup`).
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        Self {
            tier_a_admission: resolve_tier_a_admission_concurrent(&lookup),
            fast_wave_admission: resolve_fast_wave_admission_concurrent(&lookup),
        }
    }
}

/// Resolve the DuckDB temporary scratch spill cap for `scratch_dir` via [`nano_budget::disk_budget`]
/// (`clamp(70% of filesystem capacity, 2 GiB, 512 GiB)`), falling back to `fallback_bytes`.
pub fn default_scratch_cap_bytes_for_dir(scratch_dir: &std::path::Path, fallback_bytes: u64) -> u64 {
    nano_budget::disk_budget(scratch_dir)
        .map(|d| d.duckdb_scratch_cap_bytes())
        .unwrap_or(fallback_bytes)
}

/// Configuration for `nano/spool` query admission lanes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryLaneConfig {
    /// Dedicated reserved concurrency slots for `Priority0` (detections & scorers).
    pub priority0_max_concurrent: usize,
    /// Bounded concurrency cap for `Interactive` console searches.
    pub interactive_max_concurrent: usize,
    /// Bounded concurrency cap for `Background` / durable job queries.
    pub background_max_concurrent: usize,
    /// Maximum wait duration before rejecting a saturated lane with `AdmissionDenied`.
    pub wait_timeout: Duration,
}

impl Default for QueryLaneConfig {
    fn default() -> Self {
        Self {
            priority0_max_concurrent: default_priority0_admission_concurrent(),
            interactive_max_concurrent: default_interactive_admission_concurrent(),
            background_max_concurrent: default_background_admission_concurrent(),
            wait_timeout: Duration::from_millis(DEFAULT_LANE_WAIT_TIMEOUT_MS),
        }
    }
}

impl QueryLaneConfig {
    /// Load lane capacities and wait timeout from process environment variables.
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Pure env-lookup constructor (used by unit tests without mutating process env).
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let parse_usize = |key: &str, default: usize, min: usize, max: usize| -> usize {
            lookup(key)
                .filter(|v| !nano_spool::sizing::is_auto_or_empty(v))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .filter(|&n| n > 0)
                .unwrap_or(default)
                .clamp(min, max)
        };
        let wait_ms = lookup(LANE_WAIT_TIMEOUT_MS_ENV)
            .filter(|v| !nano_spool::sizing::is_auto_or_empty(v))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(DEFAULT_LANE_WAIT_TIMEOUT_MS)
            .clamp(50, 300_000);
        Self {
            priority0_max_concurrent: parse_usize(
                PRIORITY0_MAX_CONCURRENT_ENV,
                default_priority0_admission_concurrent(),
                1,
                32,
            ),
            interactive_max_concurrent: parse_usize(
                INTERACTIVE_MAX_CONCURRENT_ENV,
                default_interactive_admission_concurrent(),
                1,
                64,
            ),
            background_max_concurrent: parse_usize(
                BACKGROUND_MAX_CONCURRENT_ENV,
                default_background_admission_concurrent(),
                1,
                32,
            ),
            wait_timeout: Duration::from_millis(wait_ms),
        }
    }
}

/// Pure resolver for the reserved Priority 0 active DuckDB concurrency cap.
///
/// - When `NANO_SEARCH_PRIORITY0_DUCKDB_MAX_CONCURRENT` is set (>0), honors it (`1..=32`).
/// - Else when `NANO_SEARCH_PRIORITY0_MAX_CONCURRENT` is set (>0), uses it clamped to
///   `host_duckdb_cap` so cgroup RAM bounds on 1–2 slot containers are preserved.
/// - Else defaults to `host_duckdb_cap.clamp(1, DEFAULT_PRIORITY0_DUCKDB_MAX_CONCURRENT)`
///   so small 2G/4G boxes with `NANO_OCSF_MAX_CONCURRENT_DUCKDB=1` or `2` never OOM, while
///   6+ slot production nodes get `4` dedicated Priority 0 DuckDB slots.
pub fn resolve_priority0_duckdb_max_concurrent<F>(lookup: F, host_duckdb_cap: usize) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    let host_cap = host_duckdb_cap.max(1);
    if let Some(explicit_duckdb) = lookup(PRIORITY0_DUCKDB_MAX_CONCURRENT_ENV)
        .filter(|s| !nano_spool::sizing::is_auto_or_empty(s))
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
    {
        return explicit_duckdb.clamp(1, 32);
    }
    if let Some(explicit_p0) = lookup(PRIORITY0_MAX_CONCURRENT_ENV)
        .filter(|s| !nano_spool::sizing::is_auto_or_empty(s))
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
    {
        return explicit_p0.min(host_cap).clamp(1, 32);
    }
    host_cap.clamp(1, DEFAULT_PRIORITY0_DUCKDB_MAX_CONCURRENT)
}

/// Resolve the configured reserved Priority 0 active DuckDB concurrency cap from env.
pub fn priority0_duckdb_max_concurrent() -> usize {
    resolve_priority0_duckdb_max_concurrent(|k| std::env::var(k).ok(), max_concurrent_duckdb())
}

/// Compute the guaranteed Priority 0 scratch reserve strictly INSIDE `total_budget`
/// (`NANO_OCSF_MAX_TOTAL_SCRATCH_BYTES`), preventing any scratch overcommit while
/// preserving Interactive / HeavyLongHaul headroom on both 25 GiB defaults and smaller
/// operator-capped scratch budgets.
pub fn compute_priority0_scratch_reserve_bytes(
    total_budget: u64,
    per_p0_scratch: u64,
    p0_duckdb_cap: usize,
) -> u64 {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    let engine_overhead = 64 * MIB;
    let half_budget = total_budget / 2;

    // Hard non-Priority-0 floor: NEVER reduce `interactive_max_bytes()` below room for at
    // least `2 * per_p0_scratch` (plus engine spill dir) OR — on >= 24 GiB hosts — 1 concurrent
    // HeavyLongHaul background job (`12 GiB`) + 1 interactive query + engine spill dir.
    // Returns `0` cleanly if `total_budget <= min_non_p0_floor` rather than blocking interactive.
    let heavy_plus_interactive = if total_budget >= 24 * GIB {
        (12 * GIB)
            .saturating_add(per_p0_scratch)
            .saturating_add(engine_overhead)
    } else {
        0
    };
    let min_non_p0_floor = per_p0_scratch
        .saturating_mul(2)
        .saturating_add(engine_overhead)
        .max(heavy_plus_interactive);
    let hard_ceiling = total_budget
        .saturating_sub(min_non_p0_floor)
        .min(half_budget);
    if hard_ceiling == 0 {
        return 0;
    }

    let min_p0 = per_p0_scratch
        .saturating_add(engine_overhead)
        .min(hard_ceiling);
    let ideal_p0 = (p0_duckdb_cap.max(1) as u64)
        .saturating_mul(per_p0_scratch)
        .saturating_add(engine_overhead);
    // On >= 32 GiB defaults with small per-query scratch (2 GiB), also preserve >= 26.5 GiB
    // (1x 2 GiB interactive + 2x 12 GiB heavy + engine) as the soft cap.
    let soft_cap = if total_budget >= 32 * GIB {
        total_budget
            .saturating_sub(26 * GIB + 512 * MIB)
            .min(hard_ceiling)
    } else {
        hard_ceiling
    };
    ideal_p0.min(soft_cap).max(min_p0).min(hard_ceiling)
}

static PRIORITY0_DUCKDB_CONCURRENCY_GATE: LazyLock<Arc<DuckDbConcurrencyGate>> = LazyLock::new(
    || {
        Arc::new(
            DuckDbConcurrencyGate::new(priority0_duckdb_max_concurrent()).without_per_tenant_cap(),
        )
    },
);

/// Process-wide unified reserved DuckDB concurrency gate dedicated EXCLUSIVELY to
/// `Priority0` (shared across `NanoOcsfBackend.priority0_engine`, `SearchLane::Priority0`
/// pushdowns, federated cold-tier plans, and `lane_headroom_snapshot()`). Interactive
/// console searches and HeavyLongHaul background jobs NEVER acquire permits from this gate.
pub fn priority0_duckdb_concurrency_gate() -> &'static Arc<DuckDbConcurrencyGate> {
    &PRIORITY0_DUCKDB_CONCURRENCY_GATE
}

static PRIORITY0_DUCKDB_POOL: OnceLock<DuckDbConnectionPool> = OnceLock::new();
static PRIORITY0_DUCKDB_REAPER_STARTED: AtomicBool = AtomicBool::new(false);

fn ensure_priority0_duckdb_pool_reaper() {
    if PRIORITY0_DUCKDB_REAPER_STARTED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let sweep_interval =
        (duckdb_idle_ttl() / 2).clamp(Duration::from_secs(1), Duration::from_secs(15));
    if std::thread::Builder::new()
        .name("duckdb-p0-pool-reaper".to_string())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || loop {
            std::thread::sleep(sweep_interval);
            if let Some(pool) = PRIORITY0_DUCKDB_POOL.get() {
                pool.evict_expired();
            }
        })
        .is_err()
    {
        PRIORITY0_DUCKDB_REAPER_STARTED.store(false, Ordering::Release);
    }
}

/// Process-wide reserved [`DuckDbConnectionPool`] dedicated exclusively to `Priority0`
/// queries (both pushdown AND federated cold-tier Parquet reads), completely decoupled
/// from `interactive_duckdb_pool()`, `heavy_duckdb_pool()`, and `cold_parquet_duckdb_pool()`.
pub fn priority0_duckdb_pool() -> &'static DuckDbConnectionPool {
    let pool = PRIORITY0_DUCKDB_POOL.get_or_init(|| {
        let mem_mib = nano_spool::sizing::effective_container_memory_mib();
        let max_idle = nano_spool::query::gear2_duckdb::auto_duckdb_pool_max_idle_for_mem_mib(
            priority0_duckdb_max_concurrent().min(8),
            mem_mib,
            1,
        );
        DuckDbConnectionPool::new(max_idle)
    });
    ensure_priority0_duckdb_pool_reaper();
    pool
}

/// Immediately drop all idle connections from [`PRIORITY0_DUCKDB_POOL`] (if initialized) when
/// `WorkloadMonitor` enters memory pressure (`Warm` / `Hot`, Carbon #480 #2).
pub fn evict_priority0_duckdb_pool() -> usize {
    let Some(pool) = PRIORITY0_DUCKDB_POOL.get() else {
        return 0;
    };
    let before = pool.stats().idle_count;
    if before > 0 {
        pool.clear();
    }
    before
}

// ============================================================================
// Thread-local active SearchLane propagation for synchronous nested subsearches
// ============================================================================

thread_local! {
    static ACTIVE_SYNC_SEARCH_LANE: Cell<Option<SearchLane>> = const { Cell::new(None) };
}

struct ActiveSearchLaneGuard(Option<SearchLane>);

impl Drop for ActiveSearchLaneGuard {
    fn drop(&mut self) {
        ACTIVE_SYNC_SEARCH_LANE.with(|slot| slot.set(self.0));
    }
}

/// Bind `lane` for synchronous execution on the current blocking worker thread so nested
/// subsearches (`IN [...]`, `| join`, `| append`) and helper queries automatically inherit
/// the parent lane (especially `SearchLane::Priority0`) without falling back to
/// `SearchLane::Interactive`.
pub fn with_active_search_lane<R>(lane: SearchLane, f: impl FnOnce() -> R) -> R {
    let prev = ACTIVE_SYNC_SEARCH_LANE.with(|slot| slot.replace(Some(lane)));
    let _guard = ActiveSearchLaneGuard(prev);
    f()
}

/// Return the currently scoped synchronous [`SearchLane`] on this worker thread, if any.
pub fn current_active_search_lane() -> Option<SearchLane> {
    ACTIVE_SYNC_SEARCH_LANE.with(Cell::get)
}

static NEXT_LANE_CONTROLLER_ID: AtomicU64 = AtomicU64::new(1);

tokio::task_local! {
    static HELD_QUERY_LANE: (u64, QueryLane);
}

/// Scope `(controller_id, lane)` as already held on the current async task so nested
/// view/helper queries invoked inside an already-admitted search (`| asset`, `| tree`,
/// `| lateral`, `| cloud`, `| baseline`, `| retro`) reuse the outer admission permit on
/// the SAME controller instead of double-acquiring and self-deadlocking a bounded lane.
pub async fn scope_held_query_lane<F: std::future::Future>(
    controller_id: u64,
    lane: QueryLane,
    fut: F,
) -> F::Output {
    HELD_QUERY_LANE.scope((controller_id, lane), fut).await
}

/// Return the currently held async `(controller_id, QueryLane)` on this task, if any.
#[inline]
pub fn current_held_query_lane() -> Option<(u64, QueryLane)> {
    HELD_QUERY_LANE.try_with(|l| *l).ok()
}

thread_local! {
    static ACTIVE_BLOCKING_HELD_QUERY_LANE: Cell<Option<(u64, QueryLane)>> = const { Cell::new(None) };
}

struct ActiveBlockingHeldQueryLaneGuard(Option<(u64, QueryLane)>);

impl Drop for ActiveBlockingHeldQueryLaneGuard {
    fn drop(&mut self) {
        ACTIVE_BLOCKING_HELD_QUERY_LANE.with(|slot| slot.set(self.0));
    }
}

/// Bind `(controller_id, lane)` as already held on the current synchronous blocking worker
/// thread so nested helper/subsearch calls executing on the SAME controller reuse the outer
/// permit instead of double-acquiring and self-deadlocking on bounded (`capacity = 1..=2`) lanes.
pub fn with_held_blocking_query_lane<R>(
    controller_id: u64,
    lane: QueryLane,
    f: impl FnOnce() -> R,
) -> R {
    let prev =
        ACTIVE_BLOCKING_HELD_QUERY_LANE.with(|slot| slot.replace(Some((controller_id, lane))));
    let _guard = ActiveBlockingHeldQueryLaneGuard(prev);
    f()
}

/// Return the currently held synchronous `(controller_id, QueryLane)` on this worker thread, if any.
#[inline]
pub fn current_held_blocking_query_lane() -> Option<(u64, QueryLane)> {
    ACTIVE_BLOCKING_HELD_QUERY_LANE.with(Cell::get)
}

/// Decide whether a task/thread already holding `held_lane` may reentrantly satisfy a
/// nested acquisition targeting `requested_lane` on the SAME [`QueryLaneController`].
///
/// Safety invariants (`NAN-6196` Fable P2):
/// - Same-lane reentrancy is always allowed (never consumes a second slot on the same lane).
/// - Non-`Priority0` scopes can NEVER reentrantly enter `Priority0`.
/// - Fast-lane scopes (`InteractiveTierA`, `InteractiveFastWave`) can NEVER reentrantly
///   bypass `Interactive`, `Background`, or `Priority0` concurrency caps.
/// - Core admitted scopes (`Priority0`, `Interactive`, `Background`) MAY satisfy nested
///   `Interactive` / fast-lane view helper acquisitions on the same controller (and
///   `Priority0` / `Interactive` may satisfy `Background` when `QueryClass::Agent` clamps
///   nested view helpers).
#[inline]
fn may_reenter_query_lane(held_lane: QueryLane, requested_lane: QueryLane) -> bool {
    if held_lane == requested_lane {
        return true;
    }
    match (held_lane, requested_lane) {
        (_, QueryLane::Priority0) => false,
        (QueryLane::InteractiveTierA | QueryLane::InteractiveFastWave, _) => false,
        (
            QueryLane::Priority0 | QueryLane::Interactive | QueryLane::Background,
            QueryLane::Interactive | QueryLane::InteractiveTierA | QueryLane::InteractiveFastWave,
        ) => true,
        (QueryLane::Priority0 | QueryLane::Interactive, QueryLane::Background) => true,
        _ => false,
    }
}

// ============================================================================
// Priority parsing & fail-closed HTTP authentication boundary
// ============================================================================

/// Returns `true` iff `raw` denotes a Priority 0 / detection / critical request.
pub fn is_priority0_priority(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "0" | "p0"
            | "priority0"
            | "priority_0"
            | "priority-0"
            | "detection"
            | "critical"
            | "near_realtime"
            | "scorer"
            | "tuning"
    )
}

/// Returns `true` iff `raw` denotes a Background / analytics / batch request.
pub fn is_background_priority(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "analytics" | "background" | "bg" | "batch" | "low" | "2"
    )
}

/// Resolve `(QueryLane, SearchLane)` for a trusted in-process caller (such as
/// `NanoOcsfBackend::execute_search`, `NanoOcsfDetectionRunner`, or the internal
/// `NanoOcsfCoreSearchExecutor` spine).
pub fn resolve_inprocess_lanes(priority: Option<&str>) -> (QueryLane, SearchLane) {
    match priority {
        Some(raw) if is_priority0_priority(raw) => (QueryLane::Priority0, SearchLane::Priority0),
        Some(raw) if is_background_priority(raw) => {
            (QueryLane::Background, SearchLane::Background)
        }
        _ => (QueryLane::Interactive, SearchLane::Interactive),
    }
}

/// Extract a single, non-repeated UTF-8 header value (rejecting duplicate headers to
/// prevent HTTP header-smuggling ambiguity).
fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut all = headers.get_all(name).iter();
    match (all.next(), all.next()) {
        (Some(val), None) => val.to_str().ok().map(str::trim).filter(|s| !s.is_empty()),
        _ => None,
    }
}

/// Build a [`ServiceCredential`] strictly from `NANO_SERVICE_TOKEN` (NEVER falling back
/// to `METRICS_AUTH_TOKEN`, so Prometheus scrape tokens cannot elevate search priority).
pub fn service_credential_for_priority_auth<F>(lookup: F) -> ServiceCredential
where
    F: Fn(&str) -> Option<String>,
{
    ServiceCredential::new(lookup(SERVICE_TOKEN_ENV), None)
}

/// Verify whether an HTTP request carries a valid internal/service credential authorizing
/// Priority 0 lane admission.
///
/// Fail-closed contract:
/// - Returns `false` if neither `NANO_INTERNAL_CONTROL_TOKEN` nor `NANO_SERVICE_TOKEN`
///   is configured (`METRICS_AUTH_TOKEN` is NEVER accepted).
/// - Rejects duplicate `X-Nano-Internal-Token` / `X-Nano-Service-Token` headers.
/// - Performs constant-time comparison; NEVER trusts loopback IP without a token and
///   NEVER logs token values.
pub fn authorize_internal_priority_caller(
    headers: &HeaderMap,
    configured_internal_token: Option<&str>,
    service_credential: &ServiceCredential,
) -> bool {
    if let Some(expected) = configured_internal_token
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(presented) = single_header_str(headers, INTERNAL_TOKEN_HEADER) {
            if constant_time_eq(presented.as_bytes(), expected.as_bytes()) {
                return true;
            }
        }
    }

    if service_credential.is_configured() {
        if let Some(presented) = single_header_str(headers, SERVICE_TOKEN_HEADER) {
            let bearer = format!("Bearer {presented}");
            if service_credential
                .admit(Some(&bearer), None, LoopbackPolicy::RequireToken)
                .is_allowed()
            {
                return true;
            }
        }
    }

    false
}

/// Resolve `NANO_INTERNAL_CONTROL_TOKEN` and `NANO_SERVICE_TOKEN` (strictly excluding
/// `METRICS_AUTH_TOKEN`) and verify whether `headers` authenticates an internal/service
/// caller for Priority 0 / Background lane admission.
pub fn authorize_internal_priority_caller_from_env(headers: &HeaderMap) -> bool {
    let internal_token = std::env::var(INTERNAL_CONTROL_TOKEN_ENV).ok();
    let service_cred = service_credential_for_priority_auth(|k| std::env::var(k).ok());
    authorize_internal_priority_caller(headers, internal_token.as_deref(), &service_cred)
}

/// Fully resolved admission lanes & priority for an HTTP `/api/search*` request after
/// enforcing the internal/service authentication boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedHttpLanes {
    /// Query admission lane on `QueryLaneController`.
    pub query_lane: QueryLane,
    /// DuckDB execution lane on `NanoOcsfBackend`.
    pub search_lane: SearchLane,
    /// Admission priority for `nanosiem_core::search::AdmissionController`.
    pub admission_priority: QueryPriority,
    /// `true` iff an untrusted caller attempted to request Priority 0 and was silently
    /// clamped to `Interactive`.
    pub downgraded_from_priority0: bool,
}

/// Resolve lanes and admission priority for an HTTP request, enforcing that ONLY
/// authenticated internal/service callers may enter `Priority0` or `Background`.
///
/// - Untrusted user/UI/API callers specifying `priority: "0"` / `"priority0"` /
///   `"detection"` / `"critical"` or `x-nano-priority-lane: priority0` are silently
///   downgraded to `Interactive` (`downgraded_from_priority0 = true`).
/// - Untrusted user/UI/API callers specifying `priority: "analytics"` / `"background"`
///   keep `admission_priority = QueryPriority::Analytics` for core queue ordering, but
///   stay on `QueryLane::Interactive` so user traffic can NEVER saturate the `Background`
///   lane reserved for durable `NanoBackgroundJobs`.
pub fn resolve_http_lanes(
    request_priority: Option<&str>,
    headers: &HeaderMap,
    is_internal_authenticated: bool,
) -> ResolvedHttpLanes {
    let header_lane = single_header_str(headers, PRIORITY_LANE_HEADER);
    let requested_priority0 = request_priority.is_some_and(is_priority0_priority)
        || header_lane.is_some_and(is_priority0_priority);

    if requested_priority0 {
        if is_internal_authenticated {
            return ResolvedHttpLanes {
                query_lane: QueryLane::Priority0,
                search_lane: SearchLane::Priority0,
                admission_priority: QueryPriority::Detection,
                downgraded_from_priority0: false,
            };
        }
        return ResolvedHttpLanes {
            query_lane: QueryLane::Interactive,
            search_lane: SearchLane::Interactive,
            admission_priority: QueryPriority::Interactive,
            downgraded_from_priority0: true,
        };
    }

    let requested_background = request_priority.is_some_and(is_background_priority)
        || header_lane.is_some_and(is_background_priority);
    if requested_background {
        let (query_lane, search_lane) = if is_internal_authenticated {
            (QueryLane::Background, SearchLane::Background)
        } else {
            (QueryLane::Interactive, SearchLane::Interactive)
        };
        return ResolvedHttpLanes {
            query_lane,
            search_lane,
            admission_priority: QueryPriority::Analytics,
            downgraded_from_priority0: false,
        };
    }

    ResolvedHttpLanes {
        query_lane: QueryLane::Interactive,
        search_lane: SearchLane::Interactive,
        admission_priority: QueryPriority::Interactive,
        downgraded_from_priority0: false,
    }
}

/// Clamp `request.priority` after HTTP authorization so no downstream component
/// (in-flight coalescing, result caching, background jobs, or backend helpers) can
/// observe an untrusted caller's Priority 0 request string.
pub fn clamp_untrusted_request_priority(
    request: &mut SearchRequest,
    resolved: &ResolvedHttpLanes,
) {
    if resolved.query_lane != QueryLane::Priority0
        && request
            .priority
            .as_deref()
            .is_some_and(is_priority0_priority)
    {
        request.priority = None;
    }
}

// ============================================================================
// Headroom Snapshot & Fair-FIFO Per-Lane Admission Controller
// ============================================================================

/// Point-in-time utilization and contention snapshot for a single query admission lane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LaneStatusSnapshot {
    /// Stable lane identifier (`"priority0"`, `"interactive"`, or `"background"`).
    pub lane: String,
    /// Currently admitted in-flight queries holding a permit in this lane.
    pub inflight: usize,
    /// Configured maximum concurrent permits for this lane.
    pub capacity: usize,
    /// Queries currently waiting in the lane queue for a permit.
    pub waiting: usize,
    /// Utilization percentage (`0.0..=100.0`) = `(inflight / capacity) * 100.0`.
    pub utilization_pct: f64,
    /// Cumulative queries admitted in this lane since startup.
    pub admitted_total: u64,
    /// Cumulative queries rejected / timed out in this lane since startup.
    pub rejected_total: u64,
    /// Peak observed concurrent in-flight queries in this lane since startup.
    pub peak_inflight: usize,
}

/// Consolidated query-lane and DuckDB-gate headroom snapshot for the Proactive
/// Headroom Report (`GET /api/system/headroom`) and Prometheus telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct LaneHeadroomSnapshot {
    /// Reserved Priority 0 detection & scorer lane.
    pub priority0: LaneStatusSnapshot,
    /// Interactive console search lane.
    pub interactive: LaneStatusSnapshot,
    /// Background / durable search jobs lane.
    pub background: LaneStatusSnapshot,
    /// Active DuckDB executions on the unified reserved Priority 0 DuckDB gate.
    pub priority0_duckdb_inflight: usize,
    /// Configured capacity of the unified reserved Priority 0 DuckDB gate.
    pub priority0_duckdb_capacity: usize,
    /// Queries currently waiting on the unified reserved Priority 0 DuckDB gate.
    #[serde(default)]
    pub priority0_duckdb_waiting: usize,
    /// Age (seconds) of the oldest active execution on the Priority 0 DuckDB gate (`0` when idle).
    #[serde(default)]
    pub priority0_duckdb_oldest_inflight_secs: u64,
    /// Active DuckDB executions on the Interactive DuckDB gate.
    pub interactive_duckdb_inflight: usize,
    /// Configured capacity of the Interactive DuckDB gate.
    pub interactive_duckdb_capacity: usize,
    /// Queries currently waiting on the Interactive DuckDB gate.
    #[serde(default)]
    pub interactive_duckdb_waiting: usize,
    /// Age (seconds) of the oldest active execution on the Interactive DuckDB gate (`0` when idle).
    #[serde(default)]
    pub interactive_duckdb_oldest_inflight_secs: u64,
    /// Active DuckDB executions on the Background / HeavyLongHaul DuckDB gate.
    pub background_duckdb_inflight: usize,
    /// Configured capacity of the Background / HeavyLongHaul DuckDB gate.
    pub background_duckdb_capacity: usize,
    /// Queries currently waiting on the Background / HeavyLongHaul DuckDB gate.
    #[serde(default)]
    pub background_duckdb_waiting: usize,
    /// Age (seconds) of the oldest active execution on the Background / HeavyLongHaul DuckDB gate (`0` when idle).
    #[serde(default)]
    pub background_duckdb_oldest_inflight_secs: u64,
    /// Cumulative untrusted Priority 0 elevation attempts downgraded to Interactive.
    pub elevation_denied_total: u64,
}

impl LaneHeadroomSnapshot {
    /// Iterate over all three query admission lane snapshots in priority order.
    pub fn lanes(&self) -> [&LaneStatusSnapshot; 3] {
        [&self.priority0, &self.interactive, &self.background]
    }

    /// Maximum utilization percentage observed across all three admission lanes.
    pub fn max_utilization_pct(&self) -> f64 {
        self.lanes()
            .into_iter()
            .map(|l| l.utilization_pct)
            .fold(0.0_f64, f64::max)
    }
}

const WAITER_WAITING: u8 = 0;
const WAITER_GRANTED: u8 = 1;
const WAITER_CANCELLED: u8 = 2;

enum WaiterWake {
    Async(Arc<Notify>),
    Blocking(Arc<(Mutex<bool>, Condvar)>),
}

struct LaneWaiter {
    /// Mutated strictly under `LaneSlot::queue` mutex (`WAITING -> GRANTED` or `WAITING -> CANCELLED`).
    status: AtomicU8,
    /// Permit ID assigned under `LaneSlot::queue` mutex on `WAITING -> GRANTED` handoff so
    /// `cancel_waiter` and `QueryLanePermit::drop` keep `active_permits` exact.
    granted_permit_id: AtomicU64,
    wake: WaiterWake,
}

impl LaneWaiter {
    fn new_async() -> (Arc<Self>, Arc<Notify>) {
        let notify = Arc::new(Notify::new());
        let waiter = Arc::new(Self {
            status: AtomicU8::new(WAITER_WAITING),
            granted_permit_id: AtomicU64::new(0),
            wake: WaiterWake::Async(Arc::clone(&notify)),
        });
        (waiter, notify)
    }

    fn new_blocking() -> (Arc<Self>, Arc<(Mutex<bool>, Condvar)>) {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let waiter = Arc::new(Self {
            status: AtomicU8::new(WAITER_WAITING),
            granted_permit_id: AtomicU64::new(0),
            wake: WaiterWake::Blocking(Arc::clone(&gate)),
        });
        (waiter, gate)
    }

    fn wake(&self) {
        match &self.wake {
            WaiterWake::Async(notify) => notify.notify_one(),
            WaiterWake::Blocking(gate) => {
                let (lock, cvar) = &**gate;
                let mut signaled = lock.lock().unwrap_or_else(|e| e.into_inner());
                *signaled = true;
                cvar.notify_one();
            }
        }
    }
}

struct LaneQueueState {
    inflight: usize,
    next_permit_id: u64,
    /// Active `(permit_id, acquired_at)` pairs (size strictly `<= capacity`).
    /// Reset to a fresh `Instant::now()` on every FIFO handoff so healthy back-to-back
    /// turnover reports true per-query age while stuck/leaked slots age continuously.
    active_permits: Vec<(u64, Instant)>,
    waiters: VecDeque<Arc<LaneWaiter>>,
}

impl LaneQueueState {
    fn allocate_permit(&mut self) -> u64 {
        let mut next = self.next_permit_id.wrapping_add(1);
        if next == 0 {
            next = 1;
        }
        self.next_permit_id = next;
        self.active_permits.push((next, Instant::now()));
        next
    }

    fn remove_permit(&mut self, permit_id: u64) {
        if let Some(pos) = self.active_permits.iter().position(|(id, _)| *id == permit_id) {
            self.active_permits.swap_remove(pos);
        }
    }
}

struct LaneSlot {
    lane: QueryLane,
    capacity: usize,
    queue: Mutex<LaneQueueState>,
    inflight_atomic: AtomicUsize,
    waiting_atomic: AtomicUsize,
    peak_inflight: AtomicUsize,
    admitted_total: AtomicU64,
    rejected_total: AtomicU64,
}

impl LaneSlot {
    fn new(lane: QueryLane, capacity: usize) -> Self {
        let cap = capacity.max(1);
        gauge!("nano_search_lane_capacity", "lane" => lane.as_str()).set(cap as f64);
        gauge!("nano_search_lane_inflight", "lane" => lane.as_str()).set(0.0);
        Self {
            lane,
            capacity: cap,
            queue: Mutex::new(LaneQueueState {
                inflight: 0,
                next_permit_id: 0,
                active_permits: Vec::with_capacity(cap),
                waiters: VecDeque::new(),
            }),
            inflight_atomic: AtomicUsize::new(0),
            waiting_atomic: AtomicUsize::new(0),
            peak_inflight: AtomicUsize::new(0),
            admitted_total: AtomicU64::new(0),
            rejected_total: AtomicU64::new(0),
        }
    }

    fn finish_admitted(
        self: &Arc<Self>,
        permit_id: u64,
        now_inflight: usize,
        waited: Duration,
        fresh_increment: bool,
    ) -> QueryLanePermit {
        self.peak_inflight.fetch_max(now_inflight, Ordering::Relaxed);
        self.admitted_total.fetch_add(1, Ordering::Relaxed);
        let label = self.lane.as_str();
        gauge!("nano_search_lane_capacity", "lane" => label).set(self.capacity as f64);
        if fresh_increment {
            // Atomic increment on fresh slot acquisition; direct FIFO permit handoffs
            // keep `inflight` unchanged, and final release decrements atomically.
            gauge!("nano_search_lane_inflight", "lane" => label).increment(1.0);
        }
        histogram!("nano_search_lane_wait_seconds", "lane" => label).record(waited.as_secs_f64());
        QueryLanePermit {
            slot: Some(Arc::clone(self)),
            lane: self.lane,
            permit_id,
        }
    }

    fn try_acquire_fast(self: &Arc<Self>) -> Option<QueryLanePermit> {
        let (permit_id, now_inflight) = {
            let mut st = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            if st.inflight < self.capacity && st.waiters.is_empty() {
                st.inflight += 1;
                let pid = st.allocate_permit();
                self.inflight_atomic.store(st.inflight, Ordering::Release);
                (pid, st.inflight)
            } else {
                return None;
            }
        };
        Some(self.finish_admitted(permit_id, now_inflight, Duration::ZERO, true))
    }

    /// Release one held permit: hand it directly in strict FIFO order to the front live
    /// waiter (async OR blocking, with zero barging), or decrement `inflight` if idle.
    fn release_one(&self, released_permit_id: u64) {
        let target = {
            let mut st = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            self.release_locked(&mut st, released_permit_id)
        };
        if let Some(waiter) = target {
            waiter.wake();
        }
    }

    fn release_locked(
        &self,
        st: &mut LaneQueueState,
        released_permit_id: u64,
    ) -> Option<Arc<LaneWaiter>> {
        st.remove_permit(released_permit_id);
        while let Some(waiter) = st.waiters.pop_front() {
            if waiter.status.load(Ordering::Acquire) == WAITER_WAITING {
                let next_pid = st.allocate_permit();
                waiter.granted_permit_id.store(next_pid, Ordering::Release);
                waiter.status.store(WAITER_GRANTED, Ordering::Release);
                return Some(waiter);
            }
        }
        st.inflight = st.inflight.saturating_sub(1);
        self.inflight_atomic.store(st.inflight, Ordering::Release);
        gauge!("nano_search_lane_inflight", "lane" => self.lane.as_str()).decrement(1.0);
        None
    }

    /// Cancel a queued waiter (timeout, cancellation token, or dropped async future).
    /// If `release_one()` ALREADY transferred a permit to this waiter before cancellation,
    /// immediately hand that permit off to the next FIFO waiter (zero leaked permits!).
    fn cancel_waiter(&self, waiter: &Arc<LaneWaiter>) {
        let handoff = {
            let mut st = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            match waiter.status.load(Ordering::Acquire) {
                WAITER_GRANTED => {
                    let granted_id = waiter.granted_permit_id.load(Ordering::Acquire);
                    waiter.status.store(WAITER_CANCELLED, Ordering::Release);
                    self.release_locked(&mut st, granted_id)
                }
                WAITER_WAITING => {
                    waiter.status.store(WAITER_CANCELLED, Ordering::Release);
                    st.waiters.retain(|w| !Arc::ptr_eq(w, waiter));
                    None
                }
                _ => None,
            }
        };
        if let Some(next_waiter) = handoff {
            next_waiter.wake();
        }
    }

    /// Age of the oldest currently in-flight permit in this lane, or `None` if idle.
    fn oldest_inflight_age(&self) -> Option<Duration> {
        if self.inflight_atomic.load(Ordering::Acquire) == 0 {
            return None;
        }
        let st = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        st.active_permits
            .iter()
            .map(|(_, at)| now.saturating_duration_since(*at))
            .max()
    }

    fn record_rejected(&self) {
        self.rejected_total.fetch_add(1, Ordering::Relaxed);
        counter!("nano_search_lane_rejected_total", "lane" => self.lane.as_str()).increment(1);
    }

    fn snapshot(&self) -> LaneStatusSnapshot {
        let inflight = self.inflight_atomic.load(Ordering::Acquire);
        let waiting = self.waiting_atomic.load(Ordering::Acquire);
        let utilization_pct = if self.capacity > 0 {
            ((inflight as f64 / self.capacity as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        LaneStatusSnapshot {
            lane: self.lane.as_str().to_string(),
            inflight,
            capacity: self.capacity,
            waiting,
            utilization_pct,
            admitted_total: self.admitted_total.load(Ordering::Relaxed),
            rejected_total: self.rejected_total.load(Ordering::Relaxed),
            peak_inflight: self.peak_inflight.load(Ordering::Relaxed),
        }
    }
}

struct WaitingGuard<'a>(&'a AtomicUsize);

impl<'a> WaitingGuard<'a> {
    fn new(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for WaitingGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct WaiterDropGuard<'a> {
    slot: &'a LaneSlot,
    waiter: Arc<LaneWaiter>,
    armed: bool,
}

impl<'a> WaiterDropGuard<'a> {
    fn new(slot: &'a LaneSlot, waiter: Arc<LaneWaiter>) -> Self {
        Self {
            slot,
            waiter,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WaiterDropGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.slot.cancel_waiter(&self.waiter);
        }
    }
}

/// RAII concurrency permit for a single `nano/spool` [`QueryLane`].
///
/// Hands its slot directly in strict FIFO order to the next waiting async or blocking
/// caller (or decrements `inflight` and `nano_search_lane_inflight` if idle) on `Drop`.
/// Nested acquisitions inside [`scope_held_query_lane`] / [`with_held_blocking_query_lane`]
/// yield a zero-cost reentrant permit (`slot == None`) so views/subsearches never self-deadlock.
pub struct QueryLanePermit {
    slot: Option<Arc<LaneSlot>>,
    lane: QueryLane,
    permit_id: u64,
}

impl QueryLanePermit {
    #[inline]
    fn reentrant(lane: QueryLane) -> Self {
        Self {
            slot: None,
            lane,
            permit_id: 0,
        }
    }

    /// The lane this permit was admitted into.
    #[inline]
    pub fn lane(&self) -> QueryLane {
        self.lane
    }

    /// Returns `true` when this permit reused an already-held outer permit on the
    /// same task or blocking worker thread instead of consuming an additional slot.
    #[inline]
    pub fn is_reentrant(&self) -> bool {
        self.slot.is_none()
    }
}

impl Drop for QueryLanePermit {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            slot.release_one(self.permit_id);
        }
    }
}

/// Dedicated bounded fair-FIFO admission controller isolating `Priority0`,
/// `InteractiveTierA`, `InteractiveFastWave`, `Interactive`, and `Background` query lanes
/// in `nanosiem-search`.
pub struct QueryLaneController {
    id: u64,
    config: QueryLaneConfig,
    fast_lane_config: FastLaneConfig,
    priority0: Arc<LaneSlot>,
    interactive_tier_a: Arc<LaneSlot>,
    interactive_fast_wave: Arc<LaneSlot>,
    interactive: Arc<LaneSlot>,
    background: Arc<LaneSlot>,
    priority0_duckdb_gate: Arc<DuckDbConcurrencyGate>,
    elevation_denied_total: AtomicU64,
}

impl QueryLaneController {
    /// Construct a lane controller from environment variables (`QueryLaneConfig::from_env()` +
    /// `FastLaneConfig::from_env()`).
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Pure env-lookup constructor parsing all 5 lane capacities and wait timeout without
    /// touching process env (used by unit tests and [`Self::from_env`]).
    pub fn from_lookup<F>(lookup: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let config = QueryLaneConfig::from_lookup(&lookup);
        let fast = FastLaneConfig::from_lookup(&lookup);
        Self::new_with_fast_lanes(config, fast)
    }

    /// Construct a lane controller with explicit core capacities and pure non-env defaults for
    /// `InteractiveTierA` and `InteractiveFastWave`, wired to the unified process-wide
    /// `priority0_duckdb_concurrency_gate()`.
    pub fn new(config: QueryLaneConfig) -> Self {
        Self::new_with_fast_lanes(config, FastLaneConfig::default())
    }

    /// Construct a lane controller with explicit core AND fast-lane capacities (`tier_a_admission`,
    /// `fast_wave_admission`), zero process-env reads.
    pub fn new_with_fast_lanes(config: QueryLaneConfig, fast_lane_config: FastLaneConfig) -> Self {
        Self {
            id: NEXT_LANE_CONTROLLER_ID.fetch_add(1, Ordering::Relaxed),
            priority0: Arc::new(LaneSlot::new(
                QueryLane::Priority0,
                config.priority0_max_concurrent,
            )),
            interactive_tier_a: Arc::new(LaneSlot::new(
                QueryLane::InteractiveTierA,
                fast_lane_config.tier_a_admission,
            )),
            interactive_fast_wave: Arc::new(LaneSlot::new(
                QueryLane::InteractiveFastWave,
                fast_lane_config.fast_wave_admission,
            )),
            interactive: Arc::new(LaneSlot::new(
                QueryLane::Interactive,
                config.interactive_max_concurrent,
            )),
            background: Arc::new(LaneSlot::new(
                QueryLane::Background,
                config.background_max_concurrent,
            )),
            config,
            fast_lane_config,
            priority0_duckdb_gate: Arc::clone(priority0_duckdb_concurrency_gate()),
            elevation_denied_total: AtomicU64::new(0),
        }
    }

    /// Override isolated `InteractiveTierA` and `InteractiveFastWave` slot capacities
    /// (useful for deterministic unit tests and custom tuning).
    pub fn with_fast_lane_capacities(mut self, tier_a: usize, fast_wave: usize) -> Self {
        self.fast_lane_config = FastLaneConfig {
            tier_a_admission: tier_a.max(1),
            fast_wave_admission: fast_wave.max(1),
        };
        self.interactive_tier_a = Arc::new(LaneSlot::new(QueryLane::InteractiveTierA, tier_a));
        self.interactive_fast_wave =
            Arc::new(LaneSlot::new(QueryLane::InteractiveFastWave, fast_wave));
        self
    }

    /// Active fast-lane configuration (`InteractiveTierA` + `InteractiveFastWave`) for this controller.
    #[inline]
    pub fn fast_lane_config(&self) -> FastLaneConfig {
        self.fast_lane_config
    }

    /// Bind an explicit Priority 0 [`DuckDbConcurrencyGate`] onto this controller so
    /// `lane_headroom_snapshot()` observes the exact same gate as `priority0_engine`.
    pub fn with_priority0_duckdb_gate(mut self, gate: Arc<DuckDbConcurrencyGate>) -> Self {
        self.priority0_duckdb_gate = gate;
        self
    }

    /// Unified Priority 0 [`DuckDbConcurrencyGate`] observed by this controller.
    #[inline]
    pub fn priority0_duckdb_gate(&self) -> &Arc<DuckDbConcurrencyGate> {
        &self.priority0_duckdb_gate
    }

    /// Unique process-local controller identifier used to scope reentrant permits strictly
    /// to the owning [`QueryLaneController`] instance.
    #[inline]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Active configuration for this controller.
    #[inline]
    pub fn config(&self) -> QueryLaneConfig {
        self.config
    }

    #[inline]
    fn slot(&self, lane: QueryLane) -> &Arc<LaneSlot> {
        match lane {
            QueryLane::Priority0 => &self.priority0,
            QueryLane::InteractiveTierA => &self.interactive_tier_a,
            QueryLane::InteractiveFastWave => &self.interactive_fast_wave,
            QueryLane::Interactive => &self.interactive,
            QueryLane::Background => &self.background,
        }
    }

    /// Point-in-time status snapshot for any individual [`QueryLane`] (including
    /// `InteractiveTierA` and `InteractiveFastWave`).
    pub fn lane_status_snapshot(&self, lane: QueryLane) -> LaneStatusSnapshot {
        self.slot(lane).snapshot()
    }

    /// Age of the oldest currently in-flight permit in `lane`, or `None` when idle.
    ///
    /// Direct FIFO handoffs reset the handed-off permit's timestamp to `Instant::now()`, so
    /// healthy back-to-back turnover reports true per-query age while wedged/leaked slots
    /// grow continuously and surface in proactive headroom alerts.
    pub fn lane_oldest_inflight_age(&self, lane: QueryLane) -> Option<Duration> {
        self.slot(lane).oldest_inflight_age()
    }

    /// Current interactive query load across all three user-facing lanes (`Interactive`,
    /// `InteractiveFastWave`, and `InteractiveTierA`), counting both in-flight and queued
    /// callers. Pure lock-free atomic reads (zero allocations).
    pub fn interactive_in_flight(&self) -> usize {
        let count_slot = |slot: &LaneSlot| -> usize {
            slot.inflight_atomic
                .load(Ordering::Acquire)
                .saturating_add(slot.waiting_atomic.load(Ordering::Acquire))
        };
        count_slot(&self.interactive)
            .saturating_add(count_slot(&self.interactive_fast_wave))
            .saturating_add(count_slot(&self.interactive_tier_a))
    }

    /// Returns `true` when zero user-facing interactive queries are running or waiting.
    /// Used by `Priority0` detection scheduling to burst safely on idle nodes and yield
    /// immediately the instant human search traffic arrives.
    #[inline]
    pub fn is_interactive_idle(&self) -> bool {
        self.interactive_in_flight() == 0
    }

    /// Record an untrusted attempt to self-elevate into `Priority0` that was clamped to
    /// `Interactive`.
    pub fn record_elevation_denied(&self) {
        self.elevation_denied_total.fetch_add(1, Ordering::Relaxed);
        counter!("nano_search_lane_elevation_denied_total").increment(1);
    }

    #[inline]
    fn reentrant_held_lane(
        &self,
        requested_lane: QueryLane,
        prefer_blocking: bool,
    ) -> Option<QueryLane> {
        let (held_ctrl_id, held_lane) = if prefer_blocking {
            current_held_blocking_query_lane().or_else(current_held_query_lane)?
        } else {
            current_held_query_lane().or_else(current_held_blocking_query_lane)?
        };
        if held_ctrl_id != self.id || !may_reenter_query_lane(held_lane, requested_lane) {
            return None;
        }
        Some(held_lane)
    }

    /// Non-blocking attempt to acquire a permit in `lane`.
    pub fn try_acquire(&self, lane: QueryLane) -> Option<QueryLanePermit> {
        let lane = Self::clamp_lane_for_query_class(lane);
        if let Some(held) = self.reentrant_held_lane(lane, false) {
            return Some(QueryLanePermit::reentrant(held));
        }
        self.slot(lane).try_acquire_fast()
    }

    /// Asynchronously acquire a permit in `lane`, waiting fairly in FIFO order up to
    /// `config.wait_timeout` while honoring cooperative cancellation via `cancel`.
    ///
    /// Runs strictly BEFORE `tokio::task::spawn_blocking` so saturated `Interactive`
    /// traffic consumes zero Tokio blocking threads and can never starve `Priority0`.
    pub async fn acquire(
        &self,
        lane: QueryLane,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<QueryLanePermit, SearchError> {
        self.acquire_with_timeout(lane, Some(self.config.wait_timeout), cancel)
            .await
    }

    /// Asynchronously acquire a permit in `lane` in strict FIFO order (shared with
    /// blocking callers). Pass `timeout = None` for internal durable workers (e.g.
    /// `NanoBackgroundJobs`) that wait fairly with cancellation rather than failing on
    /// transient queue wait.
    /// Clamp interactive lanes to `QueryLane::Background` whenever the active task runs under
    /// `QueryClass::Agent`, guaranteeing agent credentials on companion endpoints (`field-stats`,
    /// `field-values`, `field-inventory`, `retro`, `prevalence-artifacts`, `log`, `tree-page`,
    /// `asset-events`, `cloud-events`) can never consume interactive analyst slots.
    #[inline]
    fn clamp_lane_for_query_class(lane: QueryLane) -> QueryLane {
        if nanosiem_core::search::admission::current_query_class()
            == nanosiem_core::search::admission::QueryClass::Agent
            && matches!(
                lane,
                QueryLane::Interactive | QueryLane::InteractiveTierA | QueryLane::InteractiveFastWave
            )
        {
            QueryLane::Background
        } else {
            lane
        }
    }

    pub async fn acquire_with_timeout(
        &self,
        lane: QueryLane,
        timeout: Option<Duration>,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<QueryLanePermit, SearchError> {
        if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let lane = Self::clamp_lane_for_query_class(lane);
        if let Some(held) = self.reentrant_held_lane(lane, false) {
            return Ok(QueryLanePermit::reentrant(held));
        }
        let slot = self.slot(lane);

        // Single atomic lock: either admit immediately (zero allocs) or enqueue in FIFO order.
        let started = Instant::now();
        let (waiter, waiter_notify) = {
            let mut st = slot.queue.lock().unwrap_or_else(|e| e.into_inner());
            if st.inflight < slot.capacity && st.waiters.is_empty() {
                st.inflight += 1;
                let permit_id = st.allocate_permit();
                let now_inflight = st.inflight;
                slot.inflight_atomic.store(now_inflight, Ordering::Release);
                drop(st);
                let permit = slot.finish_admitted(permit_id, now_inflight, Duration::ZERO, true);
                if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                    drop(permit);
                    return Err(SearchError::Cancelled);
                }
                return Ok(permit);
            }
            let (w, notify) = LaneWaiter::new_async();
            st.waiters.push_back(Arc::clone(&w));
            (w, notify)
        };

        let _waiting_guard = WaitingGuard::new(&slot.waiting_atomic);
        let mut drop_guard = WaiterDropGuard::new(slot, Arc::clone(&waiter));

        let (cancel_notify, _cancel_guard) = match cancel {
            Some(tok) => {
                let n = Arc::new(Notify::new());
                let n_cb = Arc::clone(&n);
                // `notify_one()` stores a permit on `Notify`, preventing any lost wakeup
                // if cancellation fires right before `select!` polls `notified()`.
                let g = tok.register_scoped_interrupt(move || n_cb.notify_one());
                (Some(n), Some(g))
            }
            None => (None, None),
        };

        let sleep_fut = timeout.map(tokio::time::sleep);
        tokio::pin!(sleep_fut);

        loop {
            if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if waiter.status.load(Ordering::Acquire) == WAITER_GRANTED {
                drop_guard.disarm();
                let permit_id = waiter.granted_permit_id.load(Ordering::Acquire);
                let inflight_now = slot.inflight_atomic.load(Ordering::Acquire);
                return Ok(slot.finish_admitted(permit_id, inflight_now, started.elapsed(), false));
            }

            match (&cancel_notify, sleep_fut.as_mut().as_pin_mut()) {
                (Some(c_notify), Some(sleep)) => {
                    tokio::select! {
                        biased;
                        _ = c_notify.notified() => return Err(SearchError::Cancelled),
                        _ = waiter_notify.notified() => {}
                        _ = sleep => {
                            slot.record_rejected();
                            return Err(SearchError::AdmissionDenied(format!(
                                "Query lane `{}` saturated (capacity={}); timed out after {}ms waiting for admission",
                                lane.as_str(),
                                slot.capacity,
                                timeout.unwrap_or_default().as_millis()
                            )));
                        }
                    }
                }
                (Some(c_notify), None) => {
                    tokio::select! {
                        biased;
                        _ = c_notify.notified() => return Err(SearchError::Cancelled),
                        _ = waiter_notify.notified() => {}
                    }
                }
                (None, Some(sleep)) => {
                    tokio::select! {
                        biased;
                        _ = waiter_notify.notified() => {}
                        _ = sleep => {
                            slot.record_rejected();
                            return Err(SearchError::AdmissionDenied(format!(
                                "Query lane `{}` saturated (capacity={}); timed out after {}ms waiting for admission",
                                lane.as_str(),
                                slot.capacity,
                                timeout.unwrap_or_default().as_millis()
                            )));
                        }
                    }
                }
                (None, None) => {
                    waiter_notify.notified().await;
                }
            }
        }
    }

    /// Synchronously acquire a permit in `lane` from a blocking worker thread, waiting
    /// fairly in the same FIFO queue as async callers up to `config.wait_timeout`.
    pub fn acquire_blocking(
        &self,
        lane: QueryLane,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<QueryLanePermit, SearchError> {
        self.acquire_blocking_with_timeout(lane, Some(self.config.wait_timeout), cancel)
    }

    /// Synchronously acquire a permit in `lane` in strict FIFO order (shared with async
    /// callers so async bursts can NEVER starve blocking detection workers).
    ///
    /// Pass `timeout = None` for internal scheduled Priority 0 detections so sibling
    /// detection workers queue fairly without tripping per-rule circuit breakers on
    /// transient congestion.
    pub fn acquire_blocking_with_timeout(
        &self,
        lane: QueryLane,
        timeout: Option<Duration>,
        cancel: Option<&AgentLaneCancelToken>,
    ) -> Result<QueryLanePermit, SearchError> {
        if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
            return Err(SearchError::Cancelled);
        }
        let lane = Self::clamp_lane_for_query_class(lane);
        if let Some(held) = self.reentrant_held_lane(lane, true) {
            return Ok(QueryLanePermit::reentrant(held));
        }
        let slot = self.slot(lane);
        let started = Instant::now();
        let (waiter, gate) = {
            let mut st = slot.queue.lock().unwrap_or_else(|e| e.into_inner());
            if st.inflight < slot.capacity && st.waiters.is_empty() {
                st.inflight += 1;
                let permit_id = st.allocate_permit();
                let now_inflight = st.inflight;
                slot.inflight_atomic.store(now_inflight, Ordering::Release);
                drop(st);
                let permit = slot.finish_admitted(permit_id, now_inflight, Duration::ZERO, true);
                if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                    drop(permit);
                    return Err(SearchError::Cancelled);
                }
                return Ok(permit);
            }
            let (w, g) = LaneWaiter::new_blocking();
            st.waiters.push_back(Arc::clone(&w));
            (w, g)
        };

        let _waiting_guard = WaitingGuard::new(&slot.waiting_atomic);
        let mut drop_guard = WaiterDropGuard::new(slot, Arc::clone(&waiter));

        let _cancel_guard = cancel.map(|tok| {
            let gate_cb = Arc::clone(&gate);
            tok.register_scoped_interrupt(move || {
                let (lock, cvar) = &*gate_cb;
                let mut signaled = lock.lock().unwrap_or_else(|e| e.into_inner());
                *signaled = true;
                cvar.notify_one();
            })
        });

        let deadline = timeout.and_then(|t| started.checked_add(t));
        let (lock, cvar) = &*gate;

        loop {
            if cancel.is_some_and(AgentLaneCancelToken::is_cancelled) {
                return Err(SearchError::Cancelled);
            }
            if waiter.status.load(Ordering::Acquire) == WAITER_GRANTED {
                drop_guard.disarm();
                let permit_id = waiter.granted_permit_id.load(Ordering::Acquire);
                let inflight_now = slot.inflight_atomic.load(Ordering::Acquire);
                return Ok(slot.finish_admitted(permit_id, inflight_now, started.elapsed(), false));
            }
            let remaining = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if remaining.is_some_and(|r| r.is_zero()) {
                slot.record_rejected();
                return Err(SearchError::AdmissionDenied(format!(
                    "Query lane `{}` saturated (capacity={}); timed out after {}ms waiting for admission",
                    lane.as_str(),
                    slot.capacity,
                    timeout.unwrap_or_default().as_millis()
                )));
            }

            let mut signaled = lock.lock().unwrap_or_else(|e| e.into_inner());
            if *signaled
                || waiter.status.load(Ordering::Acquire) == WAITER_GRANTED
                || cancel.is_some_and(AgentLaneCancelToken::is_cancelled)
            {
                *signaled = false;
                continue;
            }
            match remaining {
                Some(rem) => {
                    let (mut guard, _) = cvar
                        .wait_timeout(signaled, rem)
                        .unwrap_or_else(|e| e.into_inner());
                    *guard = false;
                }
                None => {
                    let mut guard = cvar.wait(signaled).unwrap_or_else(|e| e.into_inner());
                    *guard = false;
                }
            }
        }
    }

    /// Return a point-in-time [`LaneHeadroomSnapshot`] covering all three
    /// query admission lanes and their corresponding DuckDB execution gates.
    pub fn lane_headroom_snapshot(&self) -> LaneHeadroomSnapshot {
        let p0_gate = &self.priority0_duckdb_gate;
        let int_gate = global_duckdb_concurrency_gate();
        let bg_gate = heavy_duckdb_concurrency_gate();
        let (p0_inflight, p0_waiting, p0_oldest) = p0_gate.headroom_snapshot_counts();
        let (int_inflight, int_waiting, int_oldest) = int_gate.headroom_snapshot_counts();
        let (bg_inflight, bg_waiting, bg_oldest) = bg_gate.headroom_snapshot_counts();
        LaneHeadroomSnapshot {
            priority0: self.priority0.snapshot(),
            interactive: self.interactive.snapshot(),
            background: self.background.snapshot(),
            priority0_duckdb_inflight: p0_inflight,
            priority0_duckdb_capacity: p0_gate.max_concurrent(),
            priority0_duckdb_waiting: p0_waiting,
            priority0_duckdb_oldest_inflight_secs: p0_oldest,
            interactive_duckdb_inflight: int_inflight,
            interactive_duckdb_capacity: int_gate.max_concurrent(),
            interactive_duckdb_waiting: int_waiting,
            interactive_duckdb_oldest_inflight_secs: int_oldest,
            background_duckdb_inflight: bg_inflight,
            background_duckdb_capacity: bg_gate.max_concurrent(),
            background_duckdb_waiting: bg_waiting,
            background_duckdb_oldest_inflight_secs: bg_oldest,
            elevation_denied_total: self.elevation_denied_total.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    #[test]
    fn config_from_lookup_parses_and_clamps() {
        let cfg = QueryLaneConfig::from_lookup(|k| match k {
            PRIORITY0_MAX_CONCURRENT_ENV => Some("6".into()),
            INTERACTIVE_MAX_CONCURRENT_ENV => Some("12".into()),
            BACKGROUND_MAX_CONCURRENT_ENV => Some("3".into()),
            LANE_WAIT_TIMEOUT_MS_ENV => Some("5000".into()),
            _ => None,
        });
        assert_eq!(cfg.priority0_max_concurrent, 6);
        assert_eq!(cfg.interactive_max_concurrent, 12);
        assert_eq!(cfg.background_max_concurrent, 3);
        assert_eq!(cfg.wait_timeout, Duration::from_millis(5000));

        // Zero / invalid values fall back cleanly to safe defaults; huge values clamp.
        let clamped = QueryLaneConfig::from_lookup(|k| match k {
            PRIORITY0_MAX_CONCURRENT_ENV => Some("0".into()),
            INTERACTIVE_MAX_CONCURRENT_ENV => Some("9999".into()),
            BACKGROUND_MAX_CONCURRENT_ENV => Some("bogus".into()),
            LANE_WAIT_TIMEOUT_MS_ENV => Some("1".into()),
            _ => None,
        });
        assert_eq!(
            clamped.priority0_max_concurrent,
            default_priority0_admission_concurrent()
        );
        assert_eq!(clamped.interactive_max_concurrent, 64);
        assert_eq!(
            clamped.background_max_concurrent,
            default_background_admission_concurrent()
        );
        assert_eq!(clamped.wait_timeout, Duration::from_millis(50));

        // Tiny 2 GiB container stays tightly RAM-capped (2 / 2 / 1) even on 60 vCPUs.
        assert_eq!(default_priority0_admission_for(2 * 1024, 60), 2);
        assert_eq!(default_interactive_admission_for(2 * 1024, 60), 2);
        assert_eq!(default_background_admission_for(2 * 1024, 60), 1);

        // 4 GiB container smooths Interactive/BG Rust Gear-1 lanes to 4 / 2 while keeping
        // busy Priority 0 at 2 (preserving busy-vs-idle step-down and avoiding 4 GiB OOMs).
        assert_eq!(default_priority0_admission_for(4 * 1024, 60), 2);
        assert_eq!(default_interactive_admission_for(4 * 1024, 60), 4);
        assert_eq!(default_background_admission_for(4 * 1024, 60), 2);

        // 8 GiB container stays at classic 8 / 4 defaults even on 60 vCPUs.
        assert_eq!(default_priority0_admission_for(8 * 1024, 60), 8);
        assert_eq!(default_interactive_admission_for(8 * 1024, 60), 8);
        assert_eq!(default_background_admission_for(8 * 1024, 60), 4);

        // 64 GiB / 60-vCPU box unlocks full multi-CPU lane throughput.
        assert_eq!(default_priority0_admission_for(64 * 1024, 60), 16);
        assert_eq!(default_interactive_admission_for(64 * 1024, 60), 30);
        assert_eq!(default_background_admission_for(64 * 1024, 60), 15);
    }

    #[test]
    fn priority0_duckdb_cap_respects_small_host_cgroup_limit_and_explicit_override() {
        // Small 2G/4G host with NANO_OCSF_MAX_CONCURRENT_DUCKDB=1 or 2 must NOT exceed host cap.
        assert_eq!(resolve_priority0_duckdb_max_concurrent(|_| None, 1), 1);
        assert_eq!(resolve_priority0_duckdb_max_concurrent(|_| None, 2), 2);
        // 6+ slot production node gets DEFAULT_PRIORITY0_DUCKDB_MAX_CONCURRENT (4).
        assert_eq!(resolve_priority0_duckdb_max_concurrent(|_| None, 6), 4);
        assert_eq!(resolve_priority0_duckdb_max_concurrent(|_| None, 12), 4);
        // Explicit NANO_SEARCH_PRIORITY0_MAX_CONCURRENT still respects host DuckDB cap.
        assert_eq!(
            resolve_priority0_duckdb_max_concurrent(
                |k| (k == PRIORITY0_MAX_CONCURRENT_ENV).then(|| "8".into()),
                2
            ),
            2
        );
        // Explicit NANO_SEARCH_PRIORITY0_DUCKDB_MAX_CONCURRENT overrides directly (clamped 1..=32).
        assert_eq!(
            resolve_priority0_duckdb_max_concurrent(
                |k| (k == PRIORITY0_DUCKDB_MAX_CONCURRENT_ENV).then(|| "6".into()),
                2
            ),
            6
        );
    }

    #[test]
    fn scratch_partition_never_overcommits_configured_total_budget() {
        use super::super::workload_monitor::ScratchQuotaManager;

        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        const GB: u64 = 1_000 * 1_000 * 1_000;

        // 1. Default 32 GiB total, 2 GiB per query, 4 P0 DuckDB slots:
        //    preserves >= 26.5 GiB for 1 interactive + 2x 12 GiB heavy while reserving 5.5 GiB for P0.
        let r_def32 = compute_priority0_scratch_reserve_bytes(32 * GIB, 2 * GIB, 4);
        assert_eq!(r_def32, 5 * GIB + 512 * MIB);
        assert!(32 * GIB - r_def32 >= 26 * GIB + 512 * MIB);

        // 2. Compose default: 32 GiB total, 10 GB per query -> MUST fit 1 HeavyLongHaul (12 GiB)
        //    + 1 Interactive (10 GB) + engine (64 MiB) simultaneously AND still reserve P0 scratch!
        let r_compose32 = compute_priority0_scratch_reserve_bytes(32 * GIB, 10 * GB, 4);
        assert!(r_compose32 >= 10 * GB + 64 * MIB, "r_compose32={r_compose32}");
        assert!(
            32 * GIB - r_compose32 >= 12 * GIB + 10 * GB + 64 * MIB,
            "interactive+heavy floor breached: {}",
            32 * GIB - r_compose32
        );
        // End-to-end ScratchQuotaManager check on 32 GiB + 10 GB Compose profile:
        let dir = TestDir::new("compose32_scratch");
        let mgr = Arc::new(
            ScratchQuotaManager::new(dir.path().to_path_buf(), 32 * GIB, 0.0)
                .with_priority0_reserve_bytes(r_compose32),
        );
        let _eng = mgr.try_acquire("engine", 64 * MIB).expect("engine");
        let _p0_eng = mgr
            .try_acquire_priority0("cold_duckdb_p0_engine", 64 * MIB)
            .expect("p0 engine");
        let _heavy = mgr
            .try_acquire("heavy_duckdb", 12 * GIB)
            .expect("1 background HeavyLongHaul job must fit");
        let _interactive = mgr
            .try_acquire("cold_duckdb", 10 * GB)
            .expect("1 interactive query must fit simultaneously alongside 1 background job");
        let _p0 = mgr
            .try_acquire_priority0("cold_duckdb_p0", 10 * GB)
            .expect("1 Priority 0 query must STILL fit via reserved partition");
        assert!(mgr.reserved_bytes() <= mgr.max_total_bytes());

        // 3. 25 GiB total, 10 GB per query: still fits 1 heavy (12 GiB) + 1 interactive (10 GB) + engine,
        //    and reserves remaining 3.6+ GiB for P0 with zero overcommit.
        let r_compose25 = compute_priority0_scratch_reserve_bytes(25 * GIB, 10 * GB, 4);
        assert!(r_compose25 > 0);
        assert!(25 * GIB - r_compose25 >= 12 * GIB + 10 * GB + 64 * MIB);

        // 4. Operator-capped 20 GiB total, 10 GB per query: fits 2x 10 GB interactive + reserves remainder.
        let r_cap20 = compute_priority0_scratch_reserve_bytes(20 * GIB, 10 * GB, 4);
        assert!(r_cap20 > 0);
        assert!(20 * GIB - r_cap20 >= 2 * 10 * GB + 64 * MIB);

        // 5. Tiny cap where total <= 2 * per_query (e.g. 20 GiB total, 10 GiB per query):
        //    reserve degrades cleanly to 0 instead of blocking interactive searches!
        assert_eq!(
            compute_priority0_scratch_reserve_bytes(20 * GIB, 10 * GIB, 4),
            0
        );
    }

    #[test]
    fn priority0_duckdb_gate_exempts_per_tenant_subdivision_on_small_nodes() {
        // On a multi-slot normal gate, work-conserving `per_tenant_cap` lets a lone tenant
        // burst to `max_concurrent`, while immediately enforcing `per_tenant_cap` whenever a
        // sibling tenant is active. The Priority 0 gate disables per-tenant subdivision
        // completely so scheduled detections for one tenant can use all slots even alongside
        // sibling tenants.
        let normal = Arc::new(DuckDbConcurrencyGate::new(8));
        assert_eq!(normal.per_tenant_cap(), 6);
        let _a_held: Vec<_> = (0..6)
            .map(|_| normal.try_acquire_for(Some("tenant-a")).unwrap())
            .collect();
        let _b1 = normal.try_acquire_for(Some("tenant-b")).unwrap();
        assert!(
            normal.try_acquire_for(Some("tenant-a")).is_none(),
            "normal gate must enforce per_tenant_cap when a sibling tenant is active"
        );
        drop(_b1);
        let _a7 = normal
            .try_acquire_for(Some("tenant-a"))
            .expect("lone tenant must be allowed to burst above per_tenant_cap");
        let _a8 = normal
            .try_acquire_for(Some("tenant-a"))
            .expect("lone tenant must be allowed to burst to max_concurrent");
        assert_eq!(normal.active_count(), 8);

        let p0 = Arc::new(DuckDbConcurrencyGate::new(8).without_per_tenant_cap());
        assert_eq!(p0.per_tenant_cap(), 8);
        let _p_held: Vec<_> = (0..6)
            .map(|_| p0.try_acquire_for(Some("tenant-a")).unwrap())
            .collect();
        let _pb = p0.try_acquire_for(Some("tenant-b")).unwrap();
        let _p7 = p0
            .try_acquire_for(Some("tenant-a"))
            .expect("Priority 0 gate must allow all slots for one tenant even with sibling active");
        assert_eq!(p0.active_count(), 8);
        assert_eq!(
            priority0_duckdb_concurrency_gate().per_tenant_cap(),
            priority0_duckdb_concurrency_gate().max_concurrent()
        );
    }

    #[test]
    fn priority_string_classification_and_inprocess_resolution() {
        for p0 in [
            "0",
            "p0",
            "P0",
            "priority0",
            "PRIORITY_0",
            "priority-0",
            "detection",
            "CRITICAL",
            "near_realtime",
            "scorer",
            "tuning",
        ] {
            assert!(is_priority0_priority(p0), "expected Priority 0 for {p0}");
            assert_eq!(
                resolve_inprocess_lanes(Some(p0)),
                (QueryLane::Priority0, SearchLane::Priority0),
                "in-process resolution for {p0}"
            );
        }

        for bg in ["analytics", "ANALYTICS", "background", "bg", "batch", "low", "2"] {
            assert!(is_background_priority(bg), "expected Background for {bg}");
            assert_eq!(
                resolve_inprocess_lanes(Some(bg)),
                (QueryLane::Background, SearchLane::Background),
                "in-process resolution for {bg} must never fall back to SearchLane::Interactive"
            );
        }

        for inter in [None, Some(""), Some("interactive"), Some("1"), Some("unknown")] {
            assert_eq!(
                resolve_inprocess_lanes(inter),
                (QueryLane::Interactive, SearchLane::Interactive),
                "in-process resolution for {inter:?}"
            );
        }
    }

    #[test]
    fn http_auth_boundary_blocks_untrusted_priority0_metrics_token_and_analytics_background_starvation() {
        let cred = service_credential_for_priority_auth(|k| match k {
            SERVICE_TOKEN_ENV => Some("svc-secret-token".into()),
            "METRICS_AUTH_TOKEN" => Some("metrics-scrape-secret".into()),
            _ => None,
        });
        let configured_internal = Some("internal-control-secret");

        // 1. No headers -> fail closed, Priority 0 request silently clamped to Interactive.
        let empty = HeaderMap::new();
        assert!(!authorize_internal_priority_caller(&empty, configured_internal, &cred));
        let untrusted = resolve_http_lanes(Some("0"), &empty, false);
        assert_eq!(untrusted.query_lane, QueryLane::Interactive);
        assert_eq!(untrusted.search_lane, SearchLane::Interactive);
        assert_eq!(untrusted.admission_priority, QueryPriority::Interactive);
        assert!(untrusted.downgraded_from_priority0);

        // 1b. Untrusted HTTP `priority: "analytics"` stays on Interactive so user traffic
        //     can NEVER starve durable `NanoBackgroundJobs` on the `Background` lane!
        let untrusted_bg = resolve_http_lanes(Some("analytics"), &empty, false);
        assert_eq!(untrusted_bg.query_lane, QueryLane::Interactive);
        assert_eq!(untrusted_bg.admission_priority, QueryPriority::Analytics);
        assert!(!untrusted_bg.downgraded_from_priority0);

        // Authenticated internal caller requesting `analytics` MAY use Background
        // and MUST stay isolated on `SearchLane::Background` (never `Interactive`).
        let trusted_bg = resolve_http_lanes(Some("analytics"), &empty, true);
        assert_eq!(trusted_bg.query_lane, QueryLane::Background);
        assert_eq!(trusted_bg.search_lane, SearchLane::Background);
        assert_eq!(trusted_bg.admission_priority, QueryPriority::Analytics);

        // 1c. METRICS_AUTH_TOKEN must NEVER authorize Priority 0 elevation!
        let metrics_only_cred = service_credential_for_priority_auth(|k| match k {
            "METRICS_AUTH_TOKEN" => Some("metrics-scrape-secret".into()),
            _ => None,
        });
        let mut metrics_hdr = HeaderMap::new();
        metrics_hdr.insert(
            HeaderName::from_static(SERVICE_TOKEN_HEADER),
            HeaderValue::from_static("metrics-scrape-secret"),
        );
        assert!(!authorize_internal_priority_caller(
            &metrics_hdr,
            None,
            &metrics_only_cred
        ));
        assert!(!authorize_internal_priority_caller(
            &metrics_hdr,
            configured_internal,
            &cred
        ));

        // Also clamp header-based self-elevation attempts when unauthenticated.
        let mut spoofed_header = HeaderMap::new();
        spoofed_header.insert(
            HeaderName::from_static(PRIORITY_LANE_HEADER),
            HeaderValue::from_static("priority0"),
        );
        let untrusted_hdr = resolve_http_lanes(None, &spoofed_header, false);
        assert_eq!(untrusted_hdr.query_lane, QueryLane::Interactive);
        assert!(untrusted_hdr.downgraded_from_priority0);

        // 2. Wrong token -> rejected.
        let mut wrong = HeaderMap::new();
        wrong.insert(
            HeaderName::from_static(INTERNAL_TOKEN_HEADER),
            HeaderValue::from_static("wrong-secret"),
        );
        assert!(!authorize_internal_priority_caller(&wrong, configured_internal, &cred));

        // 3. Duplicate internal token header -> rejected (smuggling defense).
        let mut dup = HeaderMap::new();
        dup.append(
            HeaderName::from_static(INTERNAL_TOKEN_HEADER),
            HeaderValue::from_static("internal-control-secret"),
        );
        dup.append(
            HeaderName::from_static(INTERNAL_TOKEN_HEADER),
            HeaderValue::from_static("internal-control-secret"),
        );
        assert!(!authorize_internal_priority_caller(&dup, configured_internal, &cred));

        // 4. Unconfigured server env -> fail closed even if caller sends a token.
        let mut valid_internal = HeaderMap::new();
        valid_internal.insert(
            HeaderName::from_static(INTERNAL_TOKEN_HEADER),
            HeaderValue::from_static("internal-control-secret"),
        );
        assert!(!authorize_internal_priority_caller(
            &valid_internal,
            None,
            &ServiceCredential::default()
        ));

        // 5. Valid X-Nano-Internal-Token -> authorized for Priority 0!
        assert!(authorize_internal_priority_caller(
            &valid_internal,
            configured_internal,
            &ServiceCredential::default()
        ));
        let trusted = resolve_http_lanes(Some("detection"), &valid_internal, true);
        assert_eq!(trusted.query_lane, QueryLane::Priority0);
        assert_eq!(trusted.search_lane, SearchLane::Priority0);
        assert_eq!(trusted.admission_priority, QueryPriority::Detection);
        assert!(!trusted.downgraded_from_priority0);

        // 6. Valid X-Nano-Service-Token -> authorized for Priority 0!
        let mut valid_svc = HeaderMap::new();
        valid_svc.insert(
            HeaderName::from_static(SERVICE_TOKEN_HEADER),
            HeaderValue::from_static("svc-secret-token"),
        );
        valid_svc.insert(
            HeaderName::from_static(PRIORITY_LANE_HEADER),
            HeaderValue::from_static("priority0"),
        );
        assert!(authorize_internal_priority_caller(&valid_svc, None, &cred));
        let trusted_svc = resolve_http_lanes(None, &valid_svc, true);
        assert_eq!(trusted_svc.query_lane, QueryLane::Priority0);
        assert_eq!(trusted_svc.search_lane, SearchLane::Priority0);
        assert!(!trusted_svc.downgraded_from_priority0);
    }

    #[tokio::test]
    async fn priority0_admits_immediately_while_interactive_lane_is_100pct_saturated() {
        let ctrl = Arc::new(QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 2,
            interactive_max_concurrent: 2,
            background_max_concurrent: 1,
            wait_timeout: Duration::from_millis(80),
        }));

        // Saturate Interactive lane 100% (2/2 permits held).
        let _i1 = ctrl.acquire(QueryLane::Interactive, None).await.unwrap();
        let _i2 = ctrl.acquire(QueryLane::Interactive, None).await.unwrap();
        let snap = ctrl.lane_headroom_snapshot();
        assert_eq!(snap.interactive.inflight, 2);
        assert_eq!(snap.interactive.capacity, 2);
        assert!((snap.interactive.utilization_pct - 100.0).abs() < 0.01);
        assert_eq!(snap.priority0.inflight, 0);

        // A 3rd Interactive query must reject after timeout (proving Interactive is 100% saturated).
        let rejected = ctrl.acquire(QueryLane::Interactive, None).await;
        assert!(matches!(rejected, Err(SearchError::AdmissionDenied(_))));
        assert_eq!(ctrl.lane_headroom_snapshot().interactive.rejected_total, 1);

        // Simultaneously, Priority 0 admits immediately with near-zero latency!
        let t0 = Instant::now();
        let p0_a = ctrl
            .acquire(QueryLane::Priority0, None)
            .await
            .expect("Priority 0 must admit immediately even when Interactive is saturated");
        let p0_b = ctrl
            .acquire_blocking(QueryLane::Priority0, None)
            .expect("Blocking Priority 0 must also admit immediately");
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "Priority 0 waited unexpectedly: {:?}",
            t0.elapsed()
        );

        let during = ctrl.lane_headroom_snapshot();
        assert_eq!(during.priority0.inflight, 2);
        assert_eq!(during.priority0.peak_inflight, 2);
        assert_eq!(during.priority0.rejected_total, 0);

        drop(p0_a);
        drop(p0_b);
        assert_eq!(ctrl.lane_headroom_snapshot().priority0.inflight, 0);
    }

    #[tokio::test]
    async fn blocking_priority0_callers_share_fair_fifo_queue_with_async_callers() {
        // Reproduces Fable #4: 6 async P0 waiters hammering a 2-slot lane concurrently
        // with 4 blocking detection workers must serve BOTH fairly in FIFO order with
        // zero starvation and zero rejections.
        let ctrl = Arc::new(QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 2,
            interactive_max_concurrent: 1,
            background_max_concurrent: 1,
            wait_timeout: Duration::from_secs(3),
        }));

        let hold_1 = ctrl.acquire(QueryLane::Priority0, None).await.unwrap();
        let hold_2 = ctrl.acquire(QueryLane::Priority0, None).await.unwrap();

        let async_done = Arc::new(AtomicUsize::new(0));
        let blocking_done = Arc::new(AtomicUsize::new(0));

        let mut async_handles = Vec::new();
        for _ in 0..6 {
            let c = Arc::clone(&ctrl);
            let done = Arc::clone(&async_done);
            async_handles.push(tokio::spawn(async move {
                let permit = c
                    .acquire(QueryLane::Priority0, None)
                    .await
                    .expect("async P0 waiter must succeed");
                tokio::time::sleep(Duration::from_millis(12)).await;
                done.fetch_add(1, Ordering::AcqRel);
                drop(permit);
            }));
        }

        let mut blocking_handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&ctrl);
            let done = Arc::clone(&blocking_done);
            blocking_handles.push(tokio::task::spawn_blocking(move || {
                let permit = c
                    .acquire_blocking(QueryLane::Priority0, None)
                    .expect("blocking P0 caller must NOT starve behind async waiters");
                std::thread::sleep(Duration::from_millis(12));
                done.fetch_add(1, Ordering::AcqRel);
                drop(permit);
            }));
        }

        // Let waiters enqueue, then release initial holds.
        tokio::time::sleep(Duration::from_millis(25)).await;
        drop(hold_1);
        drop(hold_2);

        for h in async_handles {
            h.await.unwrap();
        }
        for h in blocking_handles {
            h.await.unwrap();
        }

        assert_eq!(async_done.load(Ordering::Acquire), 6);
        assert_eq!(blocking_done.load(Ordering::Acquire), 4);
        let snap = ctrl.lane_headroom_snapshot();
        assert_eq!(snap.priority0.inflight, 0);
        assert_eq!(snap.priority0.waiting, 0);
        assert_eq!(snap.priority0.rejected_total, 0);
        assert_eq!(snap.priority0.admitted_total, 12);
    }

    #[tokio::test]
    async fn cancelled_waiter_leaves_zero_leaked_waiting_or_inflight_permits() {
        let ctrl = Arc::new(QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 1,
            interactive_max_concurrent: 1,
            background_max_concurrent: 1,
            wait_timeout: Duration::from_secs(5),
        }));
        let held = ctrl.acquire(QueryLane::Interactive, None).await.unwrap();
        let cancel = Arc::new(AgentLaneCancelToken::new());
        let cancel_bg = Arc::clone(&cancel);
        let ctrl_bg = Arc::clone(&ctrl);

        let waiter = tokio::spawn(async move {
            ctrl_bg
                .acquire(QueryLane::Interactive, Some(cancel_bg.as_ref()))
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(ctrl.lane_headroom_snapshot().interactive.waiting, 1);

        cancel.cancel();
        let res = waiter.await.unwrap();
        assert!(matches!(res, Err(SearchError::Cancelled)));

        let after = ctrl.lane_headroom_snapshot();
        assert_eq!(after.interactive.waiting, 0);
        assert_eq!(after.interactive.inflight, 1);

        drop(held);
        assert_eq!(ctrl.lane_headroom_snapshot().interactive.inflight, 0);
    }

    #[test]
    fn prometheus_lane_metrics_are_emitted_with_exact_names_and_labels() {
        let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        let rendered_while_held = metrics::with_local_recorder(&recorder, || {
            let ctrl = QueryLaneController::new(QueryLaneConfig {
                priority0_max_concurrent: 2,
                interactive_max_concurrent: 1,
                background_max_concurrent: 1,
                wait_timeout: Duration::from_millis(50),
            });
            let _i1 = ctrl.acquire_blocking(QueryLane::Interactive, None).unwrap();
            // Trigger an Interactive lane timeout rejection -> increments rejected_total.
            let _ = ctrl.acquire_blocking(QueryLane::Interactive, None);
            // Trigger Priority 0 admission + drop + elevation denial metric.
            let p0 = ctrl.acquire_blocking(QueryLane::Priority0, None).unwrap();
            drop(p0);
            ctrl.record_elevation_denied();
            handle.render()
        });

        for expected in [
            "nano_search_lane_inflight{lane=\"priority0\"} 0",
            "nano_search_lane_inflight{lane=\"interactive\"} 1",
            "nano_search_lane_inflight{lane=\"background\"} 0",
            "nano_search_lane_capacity{lane=\"priority0\"} 2",
            "nano_search_lane_capacity{lane=\"interactive\"} 1",
            "nano_search_lane_capacity{lane=\"background\"} 1",
            "nano_search_lane_wait_seconds",
            "nano_search_lane_rejected_total{lane=\"interactive\"} 1",
            "nano_search_lane_elevation_denied_total 1",
        ] {
            assert!(
                rendered_while_held.contains(expected),
                "expected Prometheus metric `{expected}` in output:\n{rendered_while_held}"
            );
        }

        // After `_i1` dropped on closure exit, interactive inflight decrements cleanly to 0.
        let rendered_after_drop = handle.render();
        assert!(
            rendered_after_drop.contains("nano_search_lane_inflight{lane=\"interactive\"} 0"),
            "expected interactive inflight to return to 0 after permit drop:\n{rendered_after_drop}"
        );
    }

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new(prefix: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "nano_lanes_{prefix}_{}_{}",
                std::process::id(),
                uuid::Uuid::now_v7()
            ));
            std::fs::create_dir_all(&path).expect("create test dir");
            Self(path)
        }
        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn priority0_engine_pushdown_and_headroom_snapshot_share_one_unified_duckdb_gate() {
        use crate::nano_ocsf::NanoOcsfBackend;

        let dir = TestDir::new("unified_p0_gate");
        let backend = NanoOcsfBackend::open(dir.path())
            .expect("open backend")
            .with_lane_config(QueryLaneConfig {
                priority0_max_concurrent: 4,
                interactive_max_concurrent: 2,
                background_max_concurrent: 1,
                wait_timeout: Duration::from_millis(80),
            });

        let engine_gate = backend.engine_for_lane(SearchLane::Priority0).duckdb_gate();
        let pushdown_gate = SearchLane::Priority0.duckdb_gate();
        let ctrl_gate = backend.lane_controller().priority0_duckdb_gate();
        assert!(
            Arc::ptr_eq(engine_gate, pushdown_gate),
            "priority0_engine and SearchLane::Priority0 must share ONE DuckDbConcurrencyGate"
        );
        assert!(
            Arc::ptr_eq(engine_gate, ctrl_gate),
            "priority0_engine and lane_controller must share ONE DuckDbConcurrencyGate even after with_lane_config"
        );

        let before = backend.lane_headroom_snapshot().priority0_duckdb_inflight;
        let permit = engine_gate
            .try_acquire()
            .expect("acquire permit on priority0_engine gate");
        assert_eq!(
            backend.lane_headroom_snapshot().priority0_duckdb_inflight,
            before + 1,
            "priority0_engine DuckDB activity must be directly visible in lane_headroom_snapshot()"
        );
        drop(permit);
        assert_eq!(
            backend.lane_headroom_snapshot().priority0_duckdb_inflight,
            before
        );
    }

    #[tokio::test]
    async fn end_to_end_priority0_detection_and_search_never_starve_under_100pct_interactive_and_duckdb_saturation() {
        use chrono::{Duration as ChronoDuration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::TimeRangeInput;

        use crate::nano_ocsf::{NanoOcsfBackend, NanoOcsfDetectionRunner, NanoOcsfRuleSpec};

        let dir = TestDir::new("p0_starvation");
        let now_ms = Utc::now().timestamp_millis();
        let stid = deterministic_source_type_id("okta");
        let make_rec = |seq: u64, user: &str, offset_ms: i64| {
            let ts = now_ms - offset_ms;
            let payload = serde_json::json!({
                "class_uid": 3002,
                "category_uid": 3,
                "activity_id": 1,
                "type_uid": 300201,
                "severity_id": 1,
                "status_id": 2,
                "time": ts,
                "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
                "user": { "name": user },
                "src_endpoint": { "ip": "203.0.113.55" },
                "message": "Failed login"
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 3002, stid, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "okta".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("auth_p0_test.seg"),
            vec![
                make_rec(1, "alice@corp.local", 5_000),
                make_rec(2, "alice@corp.local", 2_000),
            ],
            WriterConfig {
                segment_id: "auth_p0_test".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "auth_p0_test.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend = Arc::new(
            NanoOcsfBackend::open(dir.path())
                .expect("open backend")
                .with_lane_config(QueryLaneConfig {
                    priority0_max_concurrent: 2,
                    interactive_max_concurrent: 2,
                    background_max_concurrent: 1,
                    wait_timeout: Duration::from_millis(80),
                }),
        );

        // 1. Saturate 100% of Interactive admission lane permits (2/2).
        let _int_lane_1 = backend
            .lane_controller()
            .acquire(QueryLane::Interactive, None)
            .await
            .unwrap();
        let _int_lane_2 = backend
            .lane_controller()
            .acquire(QueryLane::Interactive, None)
            .await
            .unwrap();

        // 2. Also saturate 100% of Interactive DuckDB concurrency gate permits!
        let int_duck_gate = SearchLane::Interactive.duckdb_gate();
        let mut held_duck_permits = Vec::new();
        while let Some(p) = int_duck_gate.try_acquire() {
            held_duck_permits.push(p);
        }
        assert_eq!(int_duck_gate.active_count(), int_duck_gate.max_concurrent());

        let scope = ScopeSet::unrestricted();
        let range = TimeRangeInput::new(
            Utc::now() - ChronoDuration::minutes(10),
            Utc::now() + ChronoDuration::minutes(1),
        );

        // 3. Another Interactive search MUST reject with AdmissionDenied (100% saturated).
        let interactive_req = SearchRequest {
            query: "class_uid=3002 | stats count by user.name".to_string(),
            time_range: range.clone(),
            limit: Some(10),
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
        let int_err = backend
            .execute_search(&interactive_req, &scope)
            .await
            .expect_err("saturated Interactive lane must reject");
        assert!(matches!(int_err, SearchError::AdmissionDenied(_)));

        // 4. Priority 0 DuckDB-pushdown search MUST admit immediately and succeed!
        let mut p0_req = interactive_req.clone();
        p0_req.priority = Some(PRIORITY_0_VALUE.to_string());
        let p0_resp = backend
            .execute_search(&p0_req, &scope)
            .await
            .expect("Priority 0 DuckDB-pushdown search must never starve behind Interactive");
        assert_eq!(p0_resp.results.len(), 1);
        assert_eq!(p0_resp.results[0]["user.name"], "alice@corp.local");
        assert_eq!(p0_resp.results[0]["count"], 2);

        // 5. Scheduled Tier-1 NanoOcsfDetectionRunner with a DuckDB-pushdown rule MUST admit
        //    immediately and fire the expected alert while Interactive + Interactive DuckDB are 100% full!
        let runner = NanoOcsfDetectionRunner::new(Arc::clone(&backend));
        let rule = NanoOcsfRuleSpec {
            id: "rule-p0-bruteforce".to_string(),
            name: "Priority 0 Brute Force".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 status_id=2 | stats count by user.name | where count >= 2"
                .to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 600,
            threshold: 1,
            severity: "high".to_string(),
            group_by_fields: vec!["user.name".to_string()],
            enabled: true,
            ..Default::default()
        };
        let tick_report = tokio::task::spawn_blocking(move || runner.tick(&[rule], now_ms))
            .await
            .expect("join detection runner")
            .expect("detection tick must succeed under interactive saturation");
        assert_eq!(tick_report.alerts.len(), 1);
        assert!(tick_report.errors.is_empty(), "{:?}", tick_report.errors);

        let headroom = backend.lane_headroom_snapshot();
        assert_eq!(headroom.interactive.inflight, 2);
        assert_eq!(headroom.interactive.rejected_total, 1);
        assert!(headroom.priority0.admitted_total >= 2);
        assert_eq!(headroom.priority0.rejected_total, 0);
        assert_eq!(headroom.priority0.inflight, 0);

        drop(held_duck_permits);
    }

    #[tokio::test]
    async fn nan6531_background_duckdb_never_acquires_interactive_duckdb_permit() {
        use chrono::{Duration as ChronoDuration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::admission::{with_query_class, QueryClass};
        use nanosiem_core::search::TimeRangeInput;

        use crate::nano_ocsf::NanoOcsfBackend;

        // 1. Pure lane/gate/pool isolation invariants: Background NEVER maps onto
        //    Interactive's DuckDB gate (`global_duckdb_concurrency_gate`) or pools.
        assert_eq!(QueryLane::Background.default_search_lane(), SearchLane::Background);
        assert_eq!(QueryLane::from_search_lane(SearchLane::Background), QueryLane::Background);
        assert!(
            !Arc::ptr_eq(
                SearchLane::Background.duckdb_gate(),
                SearchLane::Interactive.duckdb_gate()
            ),
            "SearchLane::Background must NEVER share Interactive's DuckDB gate"
        );
        assert!(
            Arc::ptr_eq(
                SearchLane::Background.duckdb_gate(),
                heavy_duckdb_concurrency_gate()
            ),
            "SearchLane::Background must use the dedicated background DuckDB gate"
        );
        assert!(!std::ptr::eq(
            SearchLane::Background.duckdb_pool(),
            SearchLane::Interactive.duckdb_pool()
        ));
        assert!(!std::ptr::eq(
            SearchLane::Background.cold_parquet_pool(),
            SearchLane::Interactive.cold_parquet_pool()
        ));

        let dir = TestDir::new("nan6531_bg_duckdb_isolation");
        let now_ms = Utc::now().timestamp_millis();
        let stid = deterministic_source_type_id("okta");
        let make_rec = |seq: u64, user: &str, offset_ms: i64| {
            let ts = now_ms - offset_ms;
            let payload = serde_json::json!({
                "class_uid": 3002,
                "category_uid": 3,
                "activity_id": 1,
                "type_uid": 300201,
                "severity_id": 1,
                "status_id": 2,
                "time": ts,
                "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
                "user": { "name": user },
                "src_endpoint": { "ip": "203.0.113.77" },
                "message": "Failed login"
            });
            OcsfRecord {
                id: mint_uuidv8(ts, 3002, stid, seq),
                event_time_ms: ts,
                ingest_time_ms: ts + 5,
                class_uid: 3002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: "okta".to_string(),
                wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
                payload,
                matched_rule_ids: Vec::new(),
            }
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("auth_bg_test.seg"),
            vec![
                make_rec(1, "Bob@Corp.Local", 5_000),
                make_rec(2, "bob@corp.local", 2_000),
            ],
            WriterConfig {
                segment_id: "auth_bg_test".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "auth_bg_test.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend = Arc::new(
            NanoOcsfBackend::open(dir.path())
                .expect("open backend")
                .with_lane_config(QueryLaneConfig {
                    priority0_max_concurrent: 2,
                    interactive_max_concurrent: 1,
                    background_max_concurrent: 2,
                    wait_timeout: Duration::from_millis(80),
                }),
        );
        assert!(
            Arc::ptr_eq(
                backend.engine_for_lane(SearchLane::Background).duckdb_gate(),
                heavy_duckdb_concurrency_gate()
            ),
            "background_engine must bind to the dedicated background DuckDB gate"
        );
        assert!(
            !Arc::ptr_eq(
                backend.engine_for_lane(SearchLane::Background).duckdb_gate(),
                SearchLane::Interactive.duckdb_gate()
            ),
            "background_engine must NEVER bind to Interactive's DuckDB gate"
        );

        // 2. Saturate 100% of Interactive admission AND 100% of Interactive DuckDB permits!
        let _int_lane = backend
            .lane_controller()
            .acquire(QueryLane::Interactive, None)
            .await
            .unwrap();
        let int_duck_gate = SearchLane::Interactive.duckdb_gate();
        let mut held_int_duck = Vec::new();
        while let Some(p) = int_duck_gate.try_acquire() {
            held_int_duck.push(p);
        }
        assert_eq!(int_duck_gate.active_count(), int_duck_gate.max_concurrent());

        let scope = ScopeSet::unrestricted();
        let range = TimeRangeInput::new(
            Utc::now() - ChronoDuration::minutes(10),
            Utc::now() + ChronoDuration::minutes(1),
        );

        // 3. Synchronous `priority = "background"` DuckDB-pushdown query (`eval lower(...)`
        //    forces Gear-2 DuckDB!) MUST succeed while Interactive DuckDB is 100% held,
        //    proving it NEVER acquires an Interactive DuckDB permit.
        let bg_req = SearchRequest {
            query: "class_uid=3002 | eval u=lower(user.name) | stats count by u".to_string(),
            time_range: range.clone(),
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some("background".to_string()),
            dataset: None,
            deep_scan: None,
        };
        let bg_resp = backend
            .execute_search(&bg_req, &scope)
            .await
            .expect("Background DuckDB query must succeed without acquiring Interactive DuckDB permits");
        assert_eq!(bg_resp.results.len(), 1);
        assert_eq!(bg_resp.results[0]["u"], "bob@corp.local");
        assert_eq!(bg_resp.results[0]["count"], 2);
        assert_eq!(int_duck_gate.active_count(), int_duck_gate.max_concurrent());

        // 4. `QueryClass::Agent` queries (priority: None, clamped to QueryLane::Background)
        //    MUST also clamp their DuckDB execution to SearchLane::Background and succeed
        //    without acquiring Interactive DuckDB permits!
        let mut agent_req = bg_req;
        agent_req.priority = None;
        let agent_resp = with_query_class(QueryClass::Agent, backend.execute_search(&agent_req, &scope))
            .await
            .expect("QueryClass::Agent DuckDB query must never steal Interactive DuckDB permits");
        assert_eq!(agent_resp.results.len(), 1);
        assert_eq!(agent_resp.results[0]["count"], 2);

        // 5. Fable P1-4: Companion endpoints (`field_values` under `QueryClass::Agent` and
        //    `scan_scoped_prevalence` under `with_active_search_lane(SearchLane::Background, ...)`)
        //    MUST route through `engine_for_lane(SearchLane::Background)` and succeed while
        //    100% of Interactive admission AND Interactive DuckDB permits are held!
        let fv_req = crate::handlers::FieldValuesRequest {
            field: "user.name".to_string(),
            query: "class_uid=3002".to_string(),
            start: range.start,
            end: range.end,
            limit: 10,
            dataset: None,
        };
        let fv_resp = with_query_class(
            QueryClass::Agent,
            backend.field_values(&fv_req, &scope),
        )
        .await
        .expect("QueryClass::Agent field_values must route via background_engine, never Interactive DuckDB");
        assert!(!fv_resp.values.is_empty());

        let snap = backend.current_live_snapshot();
        let rbac = backend.scope_set_to_rbac_for_snapshot(&scope, &snap);
        let prev_scan = with_active_search_lane(SearchLane::Background, || {
            backend.scan_scoped_prevalence(
                &snap,
                &rbac,
                &scope,
                None,
                range.start.timestamp_millis(),
                range.end.timestamp_millis(),
            )
        })
        .expect("Background scan_scoped_prevalence must route via background_engine");
        let _ = prev_scan;

        let headroom = backend.lane_headroom_snapshot();
        assert_eq!(headroom.interactive.inflight, 1);
        assert!(headroom.background.admitted_total >= 3);
        assert_eq!(headroom.background.inflight, 0);

        drop(held_int_duck);
    }

    #[test]
    fn priority0_scratch_partition_is_isolated_with_zero_total_overcommit() {
        use crate::nano_ocsf::NanoOcsfBackend;

        let dir = TestDir::new("p0_scratch");
        let backend = NanoOcsfBackend::open(dir.path()).expect("open backend");

        // Exhaust 100% of the Interactive/Heavy partition ceiling (`interactive_max_bytes()`).
        let quota = backend.scratch_quota();
        assert!(
            quota.priority0_reserve_bytes() > 0,
            "Priority 0 must have a reserved partition strictly inside max_total_bytes"
        );
        let remaining_interactive = quota
            .interactive_max_bytes()
            .saturating_sub(quota.non_priority0_reserved_bytes());
        let _exhaust_lease = backend
            .try_alloc_spill_dir("cold_duckdb_exhaust", remaining_interactive)
            .expect("exhaust interactive scratch partition");

        // Interactive DuckDB config now fails with ResourceExhausted.
        assert!(matches!(
            backend.try_duckdb_config_for_lane(SearchLane::Interactive),
            Err(SearchError::ResourceExhausted(_))
        ));

        // Priority 0 DuckDB config still succeeds cleanly via its reserved partition,
        // AND combined `reserved_bytes()` stays strictly <= `max_total_bytes()` (zero overcommit)!
        let (_p0_cfg, p0_guard) = backend
            .try_duckdb_config_for_lane(SearchLane::Priority0)
            .expect("Priority 0 scratch allocation must succeed in reserved partition");
        assert!(
            quota.reserved_bytes() <= quota.max_total_bytes(),
            "combined scratch reservations ({}) must never exceed configured max_total_bytes ({})",
            quota.reserved_bytes(),
            quota.max_total_bytes()
        );
        drop(p0_guard);
    }

    #[tokio::test]
    async fn special_view_inherits_priority0_lane_under_interactive_saturation_and_breaker_ignores_lane_timeouts() {
        use chrono::{Duration as ChronoDuration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::auth::ScopeSet;
        use nanosiem_core::search::TimeRangeInput;

        use crate::nano_ocsf::{NanoOcsfBackend, NanoOcsfDetectionRunner, NanoOcsfRuleSpec};

        let dir = TestDir::new("special_view_and_breaker");
        let now_ms = Utc::now().timestamp_millis();
        let stid = deterministic_source_type_id("okta");
        let payload = serde_json::json!({
            "class_uid": 3002,
            "category_uid": 3,
            "activity_id": 1,
            "type_uid": 300201,
            "severity_id": 1,
            "status_id": 2,
            "time": now_ms - 2_000,
            "metadata": { "version": "1.10.0", "product": { "name": "Okta" } },
            "user": { "name": "alice@corp.local" },
            "src_endpoint": { "ip": "198.51.100.77" },
            "message": "Failed login"
        });
        let rec = OcsfRecord {
            id: mint_uuidv8(now_ms - 2_000, 3002, stid, 1),
            event_time_ms: now_ms - 2_000,
            ingest_time_ms: now_ms - 1_995,
            class_uid: 3002,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: stid,
            source_type: "okta".to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        };
        let coord = ManifestCoordinator::open(dir.path()).expect("manifest");
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("special_view_p0.seg"),
            vec![rec],
            WriterConfig {
                segment_id: "special_view_p0".to_string(),
                ..Default::default()
            },
        )
        .expect("write segment");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "special_view_p0.seg".to_string(), "l0"),
                None,
            )
            .expect("commit segment");

        let backend = Arc::new(
            NanoOcsfBackend::open(dir.path())
                .expect("open backend")
                .with_lane_config(QueryLaneConfig {
                    priority0_max_concurrent: 2,
                    interactive_max_concurrent: 1,
                    background_max_concurrent: 1,
                    wait_timeout: Duration::from_millis(50),
                }),
        );

        // Saturate 100% of Interactive lane + 100% of Interactive DuckDB gate.
        let _int_permit = backend
            .lane_controller()
            .acquire(QueryLane::Interactive, None)
            .await
            .unwrap();
        let int_duck = SearchLane::Interactive.duckdb_gate();
        let mut held_duck = Vec::new();
        while let Some(p) = int_duck.try_acquire() {
            held_duck.push(p);
        }

        // 1. Priority 0 special view (`| retro`) must inherit Priority0 via `for_search_lane`
        //    and complete cleanly despite 100% Interactive & Interactive-DuckDB saturation!
        let range = TimeRangeInput::new(
            Utc::now() - ChronoDuration::minutes(10),
            Utc::now() + ChronoDuration::minutes(1),
        );
        let retro_req = SearchRequest {
            query: r#"ioc="198.51.100.77" | retro"#.to_string(),
            time_range: range,
            limit: Some(10),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: Some(PRIORITY_0_VALUE.to_string()),
            dataset: None,
            deep_scan: None,
        };
        let retro_resp = backend
            .execute_search(&retro_req, &ScopeSet::unrestricted())
            .await
            .expect("Priority 0 special view must execute on Priority0 lane without starving");
        assert!(retro_resp.results.len() >= 1);
        assert_eq!(backend.lane_headroom_snapshot().priority0.inflight, 0);

        // 2. Repeated transient lane AdmissionDenied timeouts on an Interactive runner must NOT
        //    trip the per-rule circuit breaker!
        let interactive_runner =
            NanoOcsfDetectionRunner::new(Arc::clone(&backend)).with_lane(SearchLane::Interactive);
        let rule = NanoOcsfRuleSpec {
            id: "rule-transient-congestion".to_string(),
            name: "Transient Congestion Rule".to_string(),
            tenant_id: None,
            npl_query: "class_uid=3002 | stats count by user.name".to_string(),
            class_uid_hint: Some(3002),
            lookback_secs: 600,
            threshold: 1,
            severity: "medium".to_string(),
            group_by_fields: vec!["user.name".to_string()],
            enabled: true,
            ..Default::default()
        };
        let trips = tokio::task::spawn_blocking(move || {
            let mut tripped = Vec::new();
            for i in 0..6 {
                let rep = interactive_runner
                    .tick(std::slice::from_ref(&rule), now_ms + i * 1_000)
                    .expect("tick returns report");
                assert!(
                    !rep.errors.is_empty(),
                    "saturated Interactive lane must report AdmissionDenied error"
                );
                tripped.extend(rep.breaker_tripped_rules);
            }
            tripped
        })
        .await
        .unwrap();
        assert!(
            trips.is_empty(),
            "transient lane AdmissionDenied timeouts must NOT trip per-rule circuit breaker: {trips:?}"
        );

        drop(held_duck);
    }

    #[tokio::test]
    async fn interactive_tier_a_and_fast_wave_admit_immediately_when_interactive_is_100pct_saturated() {
        assert_eq!(resolve_tier_a_admission_concurrent(|_| None), 32);
        assert_eq!(
            resolve_tier_a_admission_concurrent(|k| (k == TIER_A_ADMISSION_ENV).then(|| "48".into())),
            48
        );
        let from_lookup_ctrl = QueryLaneController::from_lookup(|k| match k {
            TIER_A_ADMISSION_ENV => Some("40".into()),
            FAST_WAVE_ADMISSION_ENV => Some("18".into()),
            _ => None,
        });
        assert_eq!(from_lookup_ctrl.fast_lane_config().tier_a_admission, 40);
        assert_eq!(from_lookup_ctrl.fast_lane_config().fast_wave_admission, 18);
        assert_eq!(
            from_lookup_ctrl
                .lane_status_snapshot(QueryLane::InteractiveTierA)
                .capacity,
            40
        );
        assert_eq!(
            from_lookup_ctrl
                .lane_status_snapshot(QueryLane::InteractiveFastWave)
                .capacity,
            18
        );
        assert_eq!(default_fast_wave_admission_for(4 * 1024, 8), 12);
        assert_eq!(default_fast_wave_admission_for(32 * 1024, 60), 20);
        assert_eq!(default_fast_wave_admission_for(64 * 1024, 60), 24);
        assert_eq!(
            QueryLane::InteractiveTierA.default_search_lane(),
            SearchLane::Interactive
        );
        assert_eq!(
            QueryLane::InteractiveFastWave.default_search_lane(),
            SearchLane::Interactive
        );

        let ctrl = Arc::new(
            QueryLaneController::new(QueryLaneConfig {
                priority0_max_concurrent: 2,
                interactive_max_concurrent: 2,
                background_max_concurrent: 1,
                wait_timeout: Duration::from_millis(80),
            })
            .with_fast_lane_capacities(4, 3),
        );

        // Saturate 100% of Interactive lane (2/2 permits held).
        let _i1 = ctrl.acquire(QueryLane::Interactive, None).await.unwrap();
        let _i2 = ctrl.acquire(QueryLane::Interactive, None).await.unwrap();
        let rejected = ctrl.acquire(QueryLane::Interactive, None).await;
        assert!(matches!(rejected, Err(SearchError::AdmissionDenied(_))));

        // Simultaneously, both `InteractiveTierA` and `InteractiveFastWave` MUST admit immediately!
        let t0 = Instant::now();
        let ta1 = ctrl
            .acquire(QueryLane::InteractiveTierA, None)
            .await
            .expect("InteractiveTierA must admit immediately under Interactive saturation");
        let ta2 = ctrl
            .try_acquire(QueryLane::InteractiveTierA)
            .expect("InteractiveTierA try_acquire must succeed");
        let fw1 = ctrl
            .acquire(QueryLane::InteractiveFastWave, None)
            .await
            .expect("InteractiveFastWave must admit immediately under Interactive saturation");
        let fw2 = ctrl
            .acquire_blocking(QueryLane::InteractiveFastWave, None)
            .expect("InteractiveFastWave blocking acquire must also admit immediately");
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "Fast interactive lanes waited unexpectedly: {:?}",
            t0.elapsed()
        );
        assert_eq!(ta1.lane(), QueryLane::InteractiveTierA);
        assert_eq!(fw1.lane(), QueryLane::InteractiveFastWave);

        let ta_snap = ctrl.lane_status_snapshot(QueryLane::InteractiveTierA);
        assert_eq!(ta_snap.lane, "interactive_tier_a");
        assert_eq!(ta_snap.inflight, 2);
        assert_eq!(ta_snap.capacity, 4);

        let fw_snap = ctrl.lane_status_snapshot(QueryLane::InteractiveFastWave);
        assert_eq!(fw_snap.lane, "interactive_fast_wave");
        assert_eq!(fw_snap.inflight, 2);
        assert_eq!(fw_snap.capacity, 3);

        drop((ta1, ta2, fw1, fw2));
        assert_eq!(
            ctrl.lane_status_snapshot(QueryLane::InteractiveTierA).inflight,
            0
        );
        assert_eq!(
            ctrl.lane_status_snapshot(QueryLane::InteractiveFastWave)
                .inflight,
            0
        );
    }

    #[test]
    fn interactive_idle_tracks_user_lanes_without_priority0_interference() {
        let ctrl = QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 2,
            interactive_max_concurrent: 4,
            background_max_concurrent: 2,
            wait_timeout: Duration::from_secs(1),
        });
        assert!(ctrl.is_interactive_idle());
        assert_eq!(ctrl.interactive_in_flight(), 0);

        // Priority0 & Background traffic must not make the controller look interactively busy.
        let p0 = ctrl.try_acquire(QueryLane::Priority0).unwrap();
        let bg = ctrl.try_acquire(QueryLane::Background).unwrap();
        assert!(ctrl.is_interactive_idle());
        assert_eq!(ctrl.interactive_in_flight(), 0);

        // Any interactive lane (standard, fast-wave, or Tier-A) immediately flips idle -> false.
        let interactive = ctrl.try_acquire(QueryLane::Interactive).unwrap();
        assert!(!ctrl.is_interactive_idle());
        assert_eq!(ctrl.interactive_in_flight(), 1);

        let fw = ctrl.try_acquire(QueryLane::InteractiveFastWave).unwrap();
        let ta = ctrl.try_acquire(QueryLane::InteractiveTierA).unwrap();
        assert_eq!(ctrl.interactive_in_flight(), 3);

        drop((interactive, fw, ta));
        assert!(ctrl.is_interactive_idle());
        assert_eq!(ctrl.interactive_in_flight(), 0);
        drop((p0, bg));
    }

    #[tokio::test]
    async fn reentrant_scope_prevents_self_deadlock_on_single_slot_lane_async_and_blocking() {
        let ctrl = Arc::new(QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 1,
            interactive_max_concurrent: 1,
            background_max_concurrent: 1,
            wait_timeout: Duration::from_millis(120),
        }));

        // Outer task holds the sole Background slot (1/1).
        let outer = ctrl
            .acquire_with_timeout(QueryLane::Background, None, None)
            .await
            .expect("outer background permit");
        assert!(!outer.is_reentrant());
        assert_eq!(ctrl.lane_status_snapshot(QueryLane::Background).inflight, 1);

        // Nested async acquisition inside `scope_held_query_lane` MUST return immediately
        // without deadlocking or incrementing inflight, even when requesting Interactive
        // (e.g. `| asset` / `| cloud` / `| retro` view helpers calling `run_gated_product_view_blocking`).
        let ctrl_async = Arc::clone(&ctrl);
        let ctrl_id = ctrl.id();
        scope_held_query_lane(ctrl_id, outer.lane(), async move {
            let inner = ctrl_async
                .acquire(QueryLane::Interactive, None)
                .await
                .expect("reentrant async permit must not deadlock");
            assert!(inner.is_reentrant());
            assert_eq!(inner.lane(), QueryLane::Background);
            assert_eq!(
                ctrl_async.lane_status_snapshot(QueryLane::Background).inflight,
                1
            );
            assert_eq!(
                ctrl_async
                    .lane_status_snapshot(QueryLane::Interactive)
                    .inflight,
                0
            );

            // Cancelled nested calls must still fail closed with `SearchError::Cancelled`.
            let cancelled = AgentLaneCancelToken::new();
            cancelled.cancel();
            let err = ctrl_async
                .acquire(QueryLane::Interactive, Some(&cancelled))
                .await;
            assert!(matches!(err, Err(SearchError::Cancelled)));
            drop(inner);
        })
        .await;

        // Dropping the reentrant inner permit must NOT release the outer permit!
        assert_eq!(ctrl.lane_status_snapshot(QueryLane::Background).inflight, 1);

        // Nested synchronous acquisition inside `with_held_blocking_query_lane` also succeeds
        // without double-acquiring or deadlocking.
        let ctrl_blk = Arc::clone(&ctrl);
        with_held_blocking_query_lane(ctrl_id, outer.lane(), || {
            let inner_blk = ctrl_blk
                .acquire_blocking_with_timeout(QueryLane::Background, None, None)
                .expect("reentrant blocking permit must not deadlock");
            assert!(inner_blk.is_reentrant());
            assert_eq!(
                ctrl_blk.lane_status_snapshot(QueryLane::Background).inflight,
                1
            );
            let inner_try = ctrl_blk
                .try_acquire(QueryLane::Background)
                .expect("reentrant try_acquire must succeed");
            assert!(inner_try.is_reentrant());
            drop((inner_blk, inner_try));
        });
        assert_eq!(ctrl.lane_status_snapshot(QueryLane::Background).inflight, 1);

        // Cross-controller isolation: holding a permit on `ctrl` MUST NOT bypass `other_ctrl`!
        let other_ctrl = Arc::new(QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 1,
            interactive_max_concurrent: 1,
            background_max_concurrent: 1,
            wait_timeout: Duration::from_millis(60),
        }));
        assert_ne!(ctrl.id(), other_ctrl.id());
        let _other_sat = other_ctrl
            .acquire(QueryLane::Background, None)
            .await
            .unwrap();
        let other_clone = Arc::clone(&other_ctrl);
        scope_held_query_lane(ctrl_id, QueryLane::Background, async move {
            let cross = other_clone.acquire(QueryLane::Background, None).await;
            assert!(
                matches!(cross, Err(SearchError::AdmissionDenied(_))),
                "controller A scope must NEVER bypass controller B admission"
            );
            assert!(other_clone.try_acquire(QueryLane::Background).is_none());
        })
        .await;
        drop(_other_sat);

        // Cross-lane isolation:
        // 1. Background / Interactive scopes MUST NOT reentrantly elevate into Priority0!
        let _p0_sat = ctrl.acquire(QueryLane::Priority0, None).await.unwrap();
        let ctrl_p0 = Arc::clone(&ctrl);
        scope_held_query_lane(ctrl_id, QueryLane::Background, async move {
            let err = ctrl_p0.acquire(QueryLane::Priority0, None).await;
            assert!(
                matches!(err, Err(SearchError::AdmissionDenied(_))),
                "Background scope must NOT reentrantly bypass Priority0 cap"
            );
        })
        .await;
        drop(_p0_sat);

        // 2. Fast-lane scopes (`InteractiveTierA` / `InteractiveFastWave`) MUST NOT reentrantly
        //    bypass `Interactive` or `Background` concurrency caps!
        let _int_sat = ctrl.acquire(QueryLane::Interactive, None).await.unwrap();
        let ctrl_fast = Arc::clone(&ctrl);
        scope_held_query_lane(ctrl_id, QueryLane::InteractiveFastWave, async move {
            let err_int = ctrl_fast.acquire(QueryLane::Interactive, None).await;
            assert!(
                matches!(err_int, Err(SearchError::AdmissionDenied(_))),
                "InteractiveFastWave scope must NOT bypass Interactive cap"
            );
            let err_bg = ctrl_fast.acquire(QueryLane::Background, None).await;
            assert!(
                matches!(err_bg, Err(SearchError::AdmissionDenied(_))),
                "InteractiveFastWave scope must NOT bypass Background cap"
            );
        })
        .await;
        drop(_int_sat);

        // Releasing outer permit cleanly returns inflight to 0.
        drop(outer);
        assert_eq!(ctrl.lane_status_snapshot(QueryLane::Background).inflight, 0);
        assert!(ctrl.lane_oldest_inflight_age(QueryLane::Background).is_none());
    }

    #[tokio::test]
    async fn lane_oldest_inflight_age_tracks_held_slots_and_resets_on_fifo_handoff() {
        let ctrl = Arc::new(QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 1,
            interactive_max_concurrent: 1,
            background_max_concurrent: 1,
            wait_timeout: Duration::from_secs(2),
        }));
        assert!(ctrl.lane_oldest_inflight_age(QueryLane::Background).is_none());

        let first = ctrl
            .acquire(QueryLane::Background, None)
            .await
            .expect("first permit");
        tokio::time::sleep(Duration::from_millis(60)).await;
        let age_before = ctrl
            .lane_oldest_inflight_age(QueryLane::Background)
            .expect("held slot must report age");
        assert!(
            age_before >= Duration::from_millis(50),
            "expected held slot age >= 50ms, got {:?}",
            age_before
        );

        // Queue a FIFO waiter, then drop `first` so the slot hands off directly without
        // ever decrementing `inflight`. The handed-off permit MUST stamp a fresh timestamp!
        let ctrl_waiter = Arc::clone(&ctrl);
        let waiter_task = tokio::spawn(async move {
            ctrl_waiter
                .acquire_with_timeout(QueryLane::Background, None, None)
                .await
                .expect("waiter permit")
        });
        // Give waiter a moment to enqueue.
        while ctrl.lane_status_snapshot(QueryLane::Background).waiting == 0 {
            tokio::task::yield_now().await;
        }
        drop(first);

        let second = waiter_task.await.unwrap();
        let age_after_handoff = ctrl
            .lane_oldest_inflight_age(QueryLane::Background)
            .expect("handed-off slot must report fresh age");
        assert!(
            age_after_handoff < Duration::from_millis(45),
            "FIFO handoff must reset oldest_inflight_age to fresh permit (got {:?}, prev {:?})",
            age_after_handoff,
            age_before
        );

        // Cancelled waiter after handoff must not leak active_permits or inflight.
        let ctrl_cancel = Arc::clone(&ctrl);
        let tok = Arc::new(AgentLaneCancelToken::new());
        let tok_task = Arc::clone(&tok);
        let cancel_task = tokio::spawn(async move {
            ctrl_cancel
                .acquire_with_timeout(QueryLane::Background, None, Some(tok_task.as_ref()))
                .await
        });
        while ctrl.lane_status_snapshot(QueryLane::Background).waiting == 0 {
            tokio::task::yield_now().await;
        }
        tok.cancel();
        let cancel_res = cancel_task.await.unwrap();
        assert!(matches!(cancel_res, Err(SearchError::Cancelled)));

        drop(second);
        assert_eq!(ctrl.lane_status_snapshot(QueryLane::Background).inflight, 0);
        assert!(ctrl.lane_oldest_inflight_age(QueryLane::Background).is_none());
    }

    #[tokio::test]
    async fn lane_headroom_snapshot_populates_duckdb_waiting_and_serde_defaults() {
        // 1. Backwards-compatible serde deserialization when new DuckDB fields are absent.
        let legacy_json = serde_json::json!({
            "priority0": {
                "lane": "priority0",
                "inflight": 1,
                "capacity": 2,
                "waiting": 0,
                "utilization_pct": 50.0,
                "admitted_total": 10,
                "rejected_total": 0,
                "peak_inflight": 1
            },
            "interactive": {
                "lane": "interactive",
                "inflight": 0,
                "capacity": 4,
                "waiting": 0,
                "utilization_pct": 0.0,
                "admitted_total": 5,
                "rejected_total": 0,
                "peak_inflight": 1
            },
            "background": {
                "lane": "background",
                "inflight": 0,
                "capacity": 2,
                "waiting": 0,
                "utilization_pct": 0.0,
                "admitted_total": 1,
                "rejected_total": 0,
                "peak_inflight": 1
            },
            "priority0_duckdb_inflight": 1,
            "priority0_duckdb_capacity": 1,
            "interactive_duckdb_inflight": 1,
            "interactive_duckdb_capacity": 1,
            "background_duckdb_inflight": 0,
            "background_duckdb_capacity": 1,
            "elevation_denied_total": 0
        });
        let decoded: LaneHeadroomSnapshot =
            serde_json::from_value(legacy_json).expect("legacy JSON must deserialize cleanly");
        assert_eq!(decoded.priority0_duckdb_waiting, 0);
        assert_eq!(decoded.priority0_duckdb_oldest_inflight_secs, 0);
        assert_eq!(decoded.interactive_duckdb_waiting, 0);
        assert_eq!(decoded.interactive_duckdb_oldest_inflight_secs, 0);
        assert_eq!(decoded.background_duckdb_waiting, 0);
        assert_eq!(decoded.background_duckdb_oldest_inflight_secs, 0);

        // 2. Live 1-slot DuckDB gate waiting count propagates through lane_headroom_snapshot().
        let p0_gate = Arc::new(DuckDbConcurrencyGate::new(1).without_per_tenant_cap());
        let ctrl = QueryLaneController::new(QueryLaneConfig {
            priority0_max_concurrent: 2,
            interactive_max_concurrent: 2,
            background_max_concurrent: 1,
            wait_timeout: Duration::from_secs(2),
        })
        .with_priority0_duckdb_gate(Arc::clone(&p0_gate));
        let held = p0_gate.acquire_async().await;
        let snap_no_waiters = ctrl.lane_headroom_snapshot();
        assert_eq!(snap_no_waiters.priority0_duckdb_inflight, 1);
        assert_eq!(snap_no_waiters.priority0_duckdb_capacity, 1);
        assert_eq!(snap_no_waiters.priority0_duckdb_waiting, 0);

        let g_wait = Arc::clone(&p0_gate);
        let waiter = tokio::spawn(async move {
            g_wait
                .acquire_timeout_async(Duration::from_secs(2), None)
                .await
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while ctrl.lane_headroom_snapshot().priority0_duckdb_waiting == 0
            && Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(ctrl.lane_headroom_snapshot().priority0_duckdb_waiting, 1);

        drop(held);
        let permit = waiter.await.unwrap().expect("waiter must acquire slot");
        assert_eq!(ctrl.lane_headroom_snapshot().priority0_duckdb_waiting, 0);
        drop(permit);
        assert_eq!(ctrl.lane_headroom_snapshot().priority0_duckdb_inflight, 0);
        assert_eq!(
            ctrl.lane_headroom_snapshot()
                .priority0_duckdb_oldest_inflight_secs,
            0
        );
    }
}
