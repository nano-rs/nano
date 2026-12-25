// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cgroup-aware runtime hardware auto-sizing for `nano/spool` and embedded DuckDB.
//!
//! Works uniformly across Kubernetes / Helm pods, Docker Compose single/multi-VM
//! containers, systemd slices, and bare-metal hosts:
//! - Detects the tightest effective memory bound across `NANO_OCSF_MEMORY_BUDGET_BYTES`,
//!   hierarchical cgroup v2 (`memory.max`) / cgroup v1 (`memory.limit_in_bytes`), and
//!   physical host RAM (`/proc/meminfo` on Linux, `sysctlbyname("hw.memsize")` on macOS).
//! - Detects the tightest effective CPU count across host `available_parallelism()`,
//!   hierarchical cgroup v2 (`cpu.max`), cgroup v1 (`cpu.cfs_quota_us` / `cpu.cfs_period_us`),
//!   and `cpuset.cpus.effective` / `cpuset.cpus`.
//! - Budgets ALL THREE independent DuckDB concurrency gates (`Interactive` + `Priority0` +
//!   `HeavyLongHaul`) jointly inside `<= 60%` of container RAM so simultaneous peak load across
//!   every gate still leaves `>= 40%` for Rust/Arrow/jemalloc/range cache/segment readers.
//! - Any environment variable that is unset, empty, or set to `"auto"` (case-insensitive)
//!   resolves automatically; explicit operator overrides are always respected verbatim.

use std::path::PathBuf;
use std::sync::OnceLock;

const MIB: u64 = nano_budget::MIB;
const MIN_EFFECTIVE_MEMORY_MIB: u64 = nano_budget::MIN_EFFECTIVE_MEMORY_MIB;
/// Priority 0 DuckDB gate caps at `min(max_concurrent_duckdb, 4)` by default (`lanes.rs`).
const DEFAULT_PRIORITY0_DUCKDB_CAP: usize = 4;

/// Detected effective hardware envelope for the current process / container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerResourceProfile {
    /// Effective memory budget in bytes (tightest of cgroup limit, host RAM, and optional budget env).
    pub memory_bytes: u64,
    /// `true` when `memory_bytes` came from a finite container cgroup limit (or explicit budget).
    pub memory_from_cgroup: bool,
    /// Effective CPU count (tightest of host CPUs, cgroup CPU quota, and cpuset affinity, >= 1).
    pub effective_cpus: usize,
    /// `true` when `effective_cpus` was strictly constrained below host CPUs by a cgroup quota/cpuset.
    pub cpus_from_cgroup: bool,
}

impl ContainerResourceProfile {
    pub fn memory_mib(&self) -> u64 {
        (self.memory_bytes / MIB).max(MIN_EFFECTIVE_MEMORY_MIB)
    }
}

/// Complete resolved `nano/spool` + DuckDB sizing parameters for this process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoSizedOcsfConfig {
    pub profile: ContainerResourceProfile,
    /// Interactive / Priority-0 per-connection DuckDB `memory_limit` string (e.g. `"384MB"`, `"2GB"`).
    pub duckdb_memory_limit: String,
    /// Parsed MiB value of `duckdb_memory_limit`.
    pub duckdb_memory_limit_mib: u64,
    /// Background / heavy DuckDB `memory_limit` string (e.g. `"768MB"`, `"4GB"`).
    pub bg_duckdb_memory_limit: String,
    /// Parsed MiB value of `bg_duckdb_memory_limit`.
    pub bg_duckdb_memory_limit_mib: u64,
    /// Maximum concurrent active Interactive DuckDB executions (`NANO_OCSF_MAX_CONCURRENT_DUCKDB`).
    pub max_concurrent_duckdb: usize,
    /// Maximum concurrent active HeavyLongHaul DuckDB executions (`NANO_OCSF_MAX_HEAVY_DUCKDB`).
    pub max_heavy_duckdb: usize,
    /// Maximum pooled idle DuckDB connections (`NANO_OCSF_DUCKDB_POOL_MAX` / `NANO_OCSF_MAX_POOLED_DUCKDB_CONNS`).
    pub duckdb_pool_max: usize,
    /// Interactive / Priority-0 DuckDB threads per connection (`NANO_OCSF_DUCKDB_THREADS`).
    pub duckdb_threads: usize,
    /// Background / heavy DuckDB threads per connection (`NANO_OCSF_BG_DUCKDB_THREADS`).
    pub bg_duckdb_threads: usize,
    /// Rayon Gear-1 query scan CPU thread pool size (`NANO_OCSF_CPU_THREADS`).
    pub query_cpu_threads: usize,
    /// Storage I/O thread pool size (`NANO_OCSF_IO_THREADS` / `NANO_OCSF_IO_POOL_THREADS`).
    pub io_pool_threads: usize,
    /// Bounded LRU cached `SegmentReader` metadata/footer entries (`NANO_OCSF_MAX_CACHED_SEGMENT_READERS`).
    pub max_cached_segment_readers: usize,
    /// Hard byte ceiling for the bounded LRU `SegmentReader` cache (`NANO_OCSF_READER_CACHE_MAX_BYTES`).
    pub reader_cache_max_bytes: usize,
    /// Process-wide byte ceiling for the sharded LRU `StripeFilters` cache (`NANO_OCSF_STRIPE_FILTER_CACHE_BYTES`).
    pub stripe_filter_cache_bytes: usize,
    /// Process-wide byte ceiling for the global LRU `RawTokenFilterCache` (`BinaryFuse16` segment
    /// raw-token summaries), scaled from `stripe_filter_cache_bytes` (`(stripe_filter_cache_bytes / 2).clamp(1 MiB, 128 MiB)`).
    pub raw_token_filter_cache_bytes: usize,
    /// Per-query Gear-2 Arrow/JSON result byte cap (`NANO_OCSF_GEAR2_MAX_RESULT_BYTES`; `0` disables).
    /// Cgroup-scaled: `32 MiB` on `<= 2 GiB`, `64 MiB` on `4 GiB`, `128 MiB` on `8 GiB`, `256 MiB` on `>= 16 GiB`.
    pub gear2_max_result_bytes: usize,
    /// Per-query Gear-1 pure-Rust grouped aggregation heap-byte cap (`NANO_GEAR1_AGG_MAX_HEAP_BYTES`,
    /// default `clamp(ram / 64, 64 MiB, 512 MiB)`).
    pub gear1_agg_max_heap_bytes: usize,
    /// Process-wide Gear-1 pure-Rust aggregation heap-byte pool cap across all concurrent queries
    /// (`NANO_GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES`, default `clamp(ram / 4, 256 MiB, 8 GiB)`, R3-11).
    pub gear1_agg_global_max_heap_bytes: usize,
    /// Cgroup-scaled memory, route-HLL, reducer, and disk budget for the Continuous Behavior Ledger
    /// (`NANO_BEHAVIOR_LEDGER_MAX_RAM_BYTES`, `NANO_BEHAVIOR_LEDGER_MAX_DISK_BYTES`).
    pub behavior_ledger_budget: nano_budget::BehaviorLedgerBudget,
}

impl AutoSizedOcsfConfig {
    /// Total simultaneous active DuckDB execution slots across Interactive, Priority 0, and HeavyLongHaul.
    pub fn worst_case_active_duckdb_slots(&self) -> u64 {
        let p0_slots = self
            .max_concurrent_duckdb
            .clamp(1, DEFAULT_PRIORITY0_DUCKDB_CAP) as u64;
        (self.max_concurrent_duckdb as u64)
            .saturating_add(p0_slots)
            .saturating_add(self.max_heavy_duckdb as u64)
    }

    /// Worst-case combined DuckDB buffer-pool MiB if Interactive, Priority 0, and HeavyLongHaul
    /// gates are simultaneously 100% saturated (using default Priority 0 cap `min(interactive, 4)`).
    pub fn worst_case_combined_duckdb_mib(&self) -> u64 {
        let p0_slots = self
            .max_concurrent_duckdb
            .clamp(1, DEFAULT_PRIORITY0_DUCKDB_CAP) as u64;
        let int_and_p0 = (self.max_concurrent_duckdb as u64)
            .saturating_add(p0_slots)
            .saturating_mul(self.duckdb_memory_limit_mib);
        let heavy = (self.max_heavy_duckdb as u64).saturating_mul(self.bg_duckdb_memory_limit_mib);
        int_and_p0.saturating_add(heavy)
    }

    /// Worst-case combined LIVE DuckDB executor MiB when EVERY simultaneous Interactive, Priority 0,
    /// and HeavyLongHaul permit runs a split federated pushdown (outer streaming executor + inner
    /// cold Parquet executor simultaneously, P2-10).
    pub fn worst_case_combined_federated_duckdb_mib(&self) -> u64 {
        let p0_slots = self
            .max_concurrent_duckdb
            .clamp(1, DEFAULT_PRIORITY0_DUCKDB_CAP) as u64;
        let (int_outer, int_cold) = split_duckdb_slot_memory_mib(self.duckdb_memory_limit_mib);
        let int_pair = int_outer.saturating_add(int_cold);
        let (bg_outer, bg_cold) = split_duckdb_slot_memory_mib(self.bg_duckdb_memory_limit_mib);
        let bg_pair = bg_outer.saturating_add(bg_cold);
        let int_and_p0 = (self.max_concurrent_duckdb as u64)
            .saturating_add(p0_slots)
            .saturating_mul(int_pair);
        let heavy = (self.max_heavy_duckdb as u64).saturating_mul(bg_pair);
        int_and_p0.saturating_add(heavy)
    }

    /// Worst-case combined DuckDB buffer-pool MiB PLUS simultaneous per-query Gear-2 result buffers
    /// across all active Interactive, Priority 0, and HeavyLongHaul slots.
    pub fn worst_case_combined_duckdb_and_result_mib(&self) -> u64 {
        let result_per_slot_mib = (self.gear2_max_result_bytes as u64).div_ceil(MIB);
        self.worst_case_combined_duckdb_mib().saturating_add(
            self.worst_case_active_duckdb_slots()
                .saturating_mul(result_per_slot_mib),
        )
    }

    /// Worst-case total explicitly budgeted memory MiB: DuckDB arenas + Gear-2 result buffers +
    /// bounded `SegmentReader` cache + sharded `StripeFilters` cache + global `RawTokenFilterCache`
    /// + Continuous Behavior Ledger RAM budget.
    pub fn worst_case_total_budgeted_mib(&self) -> u64 {
        let reader_mib = (self.reader_cache_max_bytes as u64).div_ceil(MIB);
        let filter_mib = (self.stripe_filter_cache_bytes as u64).div_ceil(MIB);
        let raw_token_filter_mib = (self.raw_token_filter_cache_bytes as u64).div_ceil(MIB);
        let behavior_ledger_mib = (self.behavior_ledger_budget.total_ram_bytes as u64).div_ceil(MIB);
        self.worst_case_combined_duckdb_and_result_mib()
            .saturating_add(reader_mib)
            .saturating_add(filter_mib)
            .saturating_add(raw_token_filter_mib)
            .saturating_add(behavior_ledger_mib)
    }
}

/// Returns `true` if an env var value is empty/whitespace or `"auto"` (ASCII case-insensitive).
pub fn is_auto_or_empty(raw: &str) -> bool {
    nano_budget::is_auto_or_empty(raw)
}

/// Parse a DuckDB / human memory string (e.g. `"256MB"`, `"1GB"`, `"1.5GiB"`, `"512M"`, or raw bytes)
/// into whole MiB (floored at 1 MiB when valid and positive).
pub fn parse_human_memory_mib(raw: &str) -> Option<u64> {
    nano_budget::parse_human_memory_mib(raw)
}

/// Parse a raw byte integer (e.g. `"67108864"`) or human memory string (e.g. `"48MB"`, `"128MiB"`,
/// `"1GB"`) into exact bytes. Returns `None` for empty / `"auto"` / malformed / zero values.
pub fn parse_human_memory_bytes(raw: &str) -> Option<usize> {
    nano_budget::parse_human_memory_bytes(raw)
}

/// Minimum per-executor DuckDB `memory_limit` (MiB) when splitting a single federated permit
/// across simultaneous outer streaming and inner cold Parquet executors (P2-10).
/// Chosen as half of the sub-1 GiB slot floor (`16 MiB`) so `outer_mib + cold_mib <= slot_mib`
/// holds for every auto-sized profile down to 256 MiB containers.
pub const MIN_SPLIT_DUCKDB_EXECUTOR_MIB: u64 = 8;

/// Split a single DuckDB permit's `slot_mib` budget evenly across simultaneous outer streaming
/// and inner cold Parquet executors so BOTH executors are charged against ONE permit budget
/// (`outer_mib + cold_mib <= slot_mib` for every `slot_mib >= 16 MiB`, P2-10).
#[inline]
pub fn split_duckdb_slot_memory_mib(slot_mib: u64) -> (u64, u64) {
    let effective = slot_mib.max(MIN_SPLIT_DUCKDB_EXECUTOR_MIB * 2);
    let outer_mib = (effective / 2).max(MIN_SPLIT_DUCKDB_EXECUTOR_MIB);
    let cold_mib = effective
        .saturating_sub(outer_mib)
        .max(MIN_SPLIT_DUCKDB_EXECUTOR_MIB);
    (outer_mib, cold_mib)
}

/// Format a MiB value into a clean DuckDB `SET memory_limit = '...'` string.
pub fn format_duckdb_memory_limit(mib: u64) -> String {
    let clamped = mib.max(MIN_SPLIT_DUCKDB_EXECUTOR_MIB);
    if clamped >= 1024 && clamped % 1024 == 0 {
        format!("{}GB", clamped / 1024)
    } else {
        format!("{clamped}MB")
    }
}

/// Parse `NANO_OCSF_GEAR2_MAX_RESULT_BYTES` uniformly across all Gear-1, Gear-2 DuckDB,
/// federated Parquet, and search pushdown paths (P2-08):
/// - `None`, empty, or `"auto"` (ASCII case-insensitive) -> `Ok(default_bytes)`
/// - `"0"` -> `Ok(0)` (explicitly disables the result byte cap)
/// - Human memory strings (`"96MB"`, `"128MiB"`, `"1GB"`) or bare unsigned byte counts -> `Ok(bytes)`
/// - Invalid explicit values -> `Err(message)` so callers log a warning and fall back safely.
pub fn parse_gear2_max_result_bytes_setting(
    raw: Option<&str>,
    default_bytes: usize,
) -> Result<usize, String> {
    let Some(raw) = raw else {
        return Ok(default_bytes);
    };
    let trimmed = raw.trim();
    if is_auto_or_empty(trimmed) {
        return Ok(default_bytes);
    }
    if trimmed == "0" {
        return Ok(0);
    }
    parse_human_memory_bytes(trimmed).ok_or_else(|| {
        format!(
            "invalid NANO_OCSF_GEAR2_MAX_RESULT_BYTES value `{trimmed}`; expected `0`, `auto`, bare byte count, or human size (e.g. `96MB`, `128MiB`); falling back to {default_bytes} bytes"
        )
    })
}

/// Parse Linux cgroup v2 `cpu.max` (`"<quota> <period>"`, e.g. `"200000 100000"` -> `Some(2)`).
/// Returns `None` for `"max <period>"` or malformed values.
pub fn parse_cgroup_v2_cpu_max(raw: &str) -> Option<usize> {
    nano_budget::parse_cgroup_v2_cpu_max(raw)
}

/// Parse Linux cgroup v1 `cpu.cfs_quota_us` and `cpu.cfs_period_us`.
pub fn parse_cgroup_v1_cpu_quota(quota_raw: &str, period_raw: &str) -> Option<usize> {
    nano_budget::parse_cgroup_v1_cpu_quota(quota_raw, period_raw)
}

/// Parse Linux cpuset list format (e.g. `"0-3"` -> 4, `"0,2,4-7"` -> 6) into CPU count.
pub fn parse_cpuset_cpu_count(raw: &str) -> Option<usize> {
    nano_budget::parse_cpuset_cpu_count(raw)
}

/// Build ordered candidate paths along `/proc/self/cgroup` (leaf -> ancestor -> root) for a
/// given cgroup v2 filename and cgroup v1 controller/filename pair.
pub fn cgroup_controller_candidate_paths(
    proc_self_cgroup: &str,
    v2_file: &str,
    v1_controller: &str,
    v1_mount: &str,
    v1_file: &str,
) -> Vec<PathBuf> {
    nano_budget::cgroup_controller_candidate_paths(
        proc_self_cgroup,
        v2_file,
        v1_controller,
        v1_mount,
        v1_file,
    )
}

/// Convert a [`nano_budget::RuntimeResourceBudget`] into a backwards-compatible
/// [`ContainerResourceProfile`].
impl From<nano_budget::RuntimeResourceBudget> for ContainerResourceProfile {
    fn from(budget: nano_budget::RuntimeResourceBudget) -> Self {
        Self {
            memory_bytes: budget.effective_memory_bytes,
            memory_from_cgroup: budget.memory_from_cgroup(),
            effective_cpus: budget.effective_cpus,
            cpus_from_cgroup: budget.cpus_from_cgroup,
        }
    }
}

/// Return the cached [`ContainerResourceProfile`] detected for this container/host
/// (delegated to [`nano_budget::RuntimeResourceBudget::detect`]).
pub fn detected_container_resources() -> ContainerResourceProfile {
    ContainerResourceProfile::from(*nano_budget::RuntimeResourceBudget::detect())
}

/// Return the container's effective CPU count (cgroup-quota & cpuset aware, >= 1).
pub fn effective_container_cpus() -> usize {
    detected_container_resources().effective_cpus
}

/// Return the container's effective memory budget in bytes (cgroup-limit aware).
pub fn effective_container_memory_bytes() -> u64 {
    detected_container_resources().memory_bytes
}

/// Return the container's effective memory budget in MiB (floored at 256 MiB).
pub fn effective_container_memory_mib() -> u64 {
    detected_container_resources().memory_mib()
}

fn auto_duckdb_memory_limit_mib(mem_mib: u64) -> u64 {
    if mem_mib < 1_024 {
        // P2-10: Scale proportionally on sub-1 GiB containers (256..1023 MiB) so joint
        // DuckDB + result + cache ceilings remain strictly inside the 60% container budget.
        ((mem_mib.saturating_mul(12) / 100) / 8 * 8).clamp(16, 128)
    } else if mem_mib <= 1_536 {
        128
    } else if mem_mib <= 2_560 {
        256
    } else if mem_mib <= 5_120 {
        384
    } else if mem_mib <= 10_240 {
        512
    } else if mem_mib <= 40_960 {
        1_024
    } else if mem_mib <= 81_920 {
        3_072
    } else if mem_mib <= 163_840 {
        4_096
    } else {
        8_192
    }
}

fn auto_max_heavy_duckdb(mem_mib: u64, cpus: usize) -> usize {
    if mem_mib > 163_840 && cpus >= 16 {
        8
    } else if mem_mib > 81_920 && cpus >= 12 {
        6
    } else if mem_mib > 40_960 && cpus >= 8 {
        4
    } else if mem_mib > 10_240 && cpus >= 4 {
        2
    } else {
        1
    }
}

fn auto_bg_duckdb_memory_limit_mib(mem_mib: u64, max_heavy: usize) -> u64 {
    if mem_mib < 1_024 {
        // P2-10 + L1-P1-5: Scale heavy slot proportionally on sub-1 GiB budgets (15% of RAM,
        // 8 MiB steps) so DuckDB + result + caches + behavior ledger stay strictly <= 60% RAM.
        return ((mem_mib.saturating_mul(15) / 100) / 8 * 8).clamp(16, 256);
    }
    // Allocate 20% of container RAM TOTAL across all heavy slots (not per connection!),
    // snapped to clean 64 MiB steps and bounded 256 MB ..= 6 GB per connection.
    let heavy_total_mib = (mem_mib.saturating_mul(20) / 100).max(256);
    let per_slot = (heavy_total_mib / (max_heavy.max(1) as u64)).clamp(256, 6_144);
    let snapped = (per_slot / 64) * 64;
    snapped.max(256)
}

/// Choose the largest Interactive DuckDB concurrency `n` in `1..=cpu_cap` such that the
/// **joint** simultaneous ceiling across Interactive (`n`), Priority 0 (`min(n, 4)`), AND
/// HeavyLongHaul (`max_heavy * bg_mem_mib`) fits strictly inside `60%` of container RAM.
fn auto_max_concurrent_duckdb(
    mem_mib: u64,
    cpus: usize,
    per_conn_mem_mib: u64,
    max_heavy: usize,
    bg_mem_mib: u64,
) -> usize {
    if mem_mib < 1_024 {
        // P2-10: Sub-1 GiB containers keep 1 interactive + 1 P0 + 1 heavy slot so combined
        // DuckDB + result + cache ceilings stay strictly <= 60% regardless of host CPU count.
        return 1;
    }
    let joint_budget_mib = mem_mib.saturating_mul(60) / 100;
    let heavy_reserved_mib = (max_heavy as u64).saturating_mul(bg_mem_mib);
    let int_p0_budget_mib = joint_budget_mib.saturating_sub(heavy_reserved_mib);
    let per_slot = per_conn_mem_mib.max(16);
    let cpu_cap = cpus.clamp(1, 16);

    let mut best = 1usize;
    for n in 1..=cpu_cap {
        let p0 = n.min(DEFAULT_PRIORITY0_DUCKDB_CAP);
        let total_int_p0 = ((n + p0) as u64).saturating_mul(per_slot);
        if total_int_p0 <= int_p0_budget_mib {
            best = n;
        } else {
            break;
        }
    }
    best
}

fn auto_duckdb_threads(mem_mib: u64, cpus: usize) -> usize {
    let cpu_target = if cpus <= 2 {
        cpus.max(1)
    } else if cpus <= 6 {
        cpus.min(4)
    } else if cpus <= 16 {
        4
    } else if cpus <= 32 {
        6
    } else {
        8
    };
    let ram_cap = if mem_mib <= 5_120 {
        2
    } else if mem_mib <= 10_240 {
        4
    } else {
        8
    };
    cpu_target.min(ram_cap).max(1)
}

fn auto_bg_duckdb_threads(mem_mib: u64, cpus: usize) -> usize {
    let cpu_target = (cpus / 2).clamp(2, 8).min(cpus.max(1));
    let ram_cap = if mem_mib <= 5_120 {
        2
    } else if mem_mib <= 10_240 {
        4
    } else {
        8
    };
    cpu_target.min(ram_cap).max(1)
}

fn auto_query_cpu_threads(mem_mib: u64, cpus: usize) -> usize {
    // Bound Gear-1 scan rayon threads by BOTH CPU and RAM so a 4–8 GiB container running on
    // a 60-vCPU host without a Docker CPU limit never spawns 32 worker arenas.
    if mem_mib <= 5_120 {
        cpus.clamp(2, 4)
    } else if mem_mib <= 10_240 {
        cpus.clamp(4, 12)
    } else if mem_mib <= 20_480 {
        cpus.clamp(4, 16)
    } else if mem_mib <= 40_960 {
        cpus.clamp(4, 32)
    } else {
        cpus.clamp(4, 64)
    }
}

fn auto_io_pool_threads(mem_mib: u64, cpus: usize) -> usize {
    // Bound `ocsf-seg-io-*` by BOTH cgroup RAM and effective CPUs so a 2–4 GiB container on a
    // 60-vCPU host never concurrently decompresses & JSON-parses 16 multi-MiB segment footers
    // (`~160–320 MiB` transient OOM spike).
    if mem_mib <= 2_560 {
        2
    } else if mem_mib <= 5_120 {
        cpus.clamp(2, 4)
    } else if mem_mib <= 10_240 {
        cpus.clamp(4, 8)
    } else if mem_mib <= 20_480 {
        cpus.clamp(4, 12)
    } else if mem_mib <= 40_960 {
        cpus.clamp(4, 16)
    } else {
        cpus.clamp(4, 32)
    }
}

fn auto_max_cached_segment_readers(mem_mib: u64) -> usize {
    if mem_mib < 1_024 {
        ((mem_mib.saturating_mul(128)) / 1_024).clamp(32, 128) as usize
    } else if mem_mib <= 1_536 {
        128
    } else if mem_mib <= 2_560 {
        256
    } else if mem_mib <= 5_120 {
        512
    } else if mem_mib <= 10_240 {
        1_024
    } else if mem_mib <= 20_480 {
        2_048
    } else if mem_mib <= 40_960 {
        4_096
    } else {
        // 512 entries per GiB above 40 GiB, capped at 32,768 on 64–256+ GiB hosts.
        ((mem_mib / 1_024).saturating_mul(512)).clamp(8_192, 32_768) as usize
    }
}

fn auto_reader_cache_max_bytes(mem_mib: u64) -> usize {
    let mib = if mem_mib < 1_024 {
        (mem_mib.saturating_mul(45) / 1_000).clamp(8, 48)
    } else if mem_mib <= 1_536 {
        48
    } else if mem_mib <= 2_560 {
        96
    } else if mem_mib <= 5_120 {
        192
    } else if mem_mib <= 10_240 {
        384
    } else if mem_mib <= 20_480 {
        768
    } else if mem_mib <= 40_960 {
        1_536
    } else {
        // 5% of RAM above 40 GiB up to 16 GiB (3.2 GiB at 64 GiB, 12.8 GiB at 256 GiB).
        (mem_mib.saturating_mul(5) / 100).clamp(2_048, 16_384)
    };
    (mib as usize).saturating_mul(MIB as usize)
}

fn auto_stripe_filter_cache_bytes(mem_mib: u64) -> usize {
    // ~2.5–3.5% of cgroup RAM: keeps hot recent stripe BinaryFuse8 filters resident without
    // letting wide historical scans pin gigabytes of filter heap.
    let mib = if mem_mib < 1_024 {
        (mem_mib.saturating_mul(30) / 1_000).clamp(4, 32)
    } else if mem_mib <= 1_536 {
        32
    } else if mem_mib <= 2_560 {
        48
    } else if mem_mib <= 5_120 {
        96
    } else if mem_mib <= 10_240 {
        192
    } else if mem_mib <= 20_480 {
        256
    } else if mem_mib <= 40_960 {
        384
    } else {
        // 3% of RAM above 40 GiB up to 8 GiB (1.92 GiB at 64 GiB, 7.68 GiB at 256 GiB).
        (mem_mib.saturating_mul(3) / 100).clamp(512, 8_192)
    };
    (mib as usize).saturating_mul(MIB as usize)
}

/// Compute the byte ceiling for `global_raw_token_filter_cache()` scaled with
/// `stripe_filter_cache_bytes`: `(stripe_filter_cache_bytes / 2).clamp(1 MiB, 128 MiB)`
/// (`48 MiB` @ 4 GiB, `96 MiB` @ 8 GiB, `128 MiB` @ >=16 GiB) so it stays explicitly budgeted
/// inside [`AutoSizedOcsfConfig::worst_case_total_budgeted_mib()`].
#[inline]
pub fn auto_raw_token_filter_cache_bytes(stripe_filter_cache_bytes: usize) -> usize {
    (stripe_filter_cache_bytes / 2).clamp(1024 * 1024, 128 * 1024 * 1024)
}

/// Cgroup-scaled per-query Gear-2 Arrow/JSON result byte cap:
/// proportional (~3% RAM, 4..=32 MiB) below 1 GiB, `32 MiB` on `1..=2.5 GiB`, `64 MiB` on `4 GiB`,
/// `128 MiB` on `8 GiB`, `256 MiB` on `16..=40 GiB`, `512 MiB` on `64 GiB`, `1 GiB` on `128 GiB`,
/// `2 GiB` on `>= 160 GiB`.
pub fn auto_gear2_max_result_bytes(mem_mib: u64) -> usize {
    let mib = if mem_mib < 1_024 {
        (mem_mib.saturating_mul(3) / 100).clamp(4, 32)
    } else if mem_mib <= 2_560 {
        32
    } else if mem_mib <= 5_120 {
        64
    } else if mem_mib <= 10_240 {
        128
    } else if mem_mib <= 40_960 {
        256
    } else if mem_mib <= 81_920 {
        512
    } else if mem_mib <= 163_840 {
        1_024
    } else {
        2_048
    };
    (mib as usize).saturating_mul(MIB as usize)
}

/// Auto-size the DuckDB `memory_limit` (in MiB) used by cold Parquet export connections
/// (`open_cold_parquet_export_conn`) from container/host memory budget:
/// - `< 1 GiB`      -> proportional 25% of RAM (clamped `64..=256 MiB`)
/// - `<= 2.5 GiB`   -> `256 MiB` (safe on 2 GiB hosts; file-backed export DB spills cleanly above 256 MiB)
/// - `<= 5 GiB`     -> `512 MiB`
/// - `<= 10 GiB`    -> `1024 MiB` (1 GB)
/// - `<= 20 GiB`    -> `1536 MiB`
/// - `<= 40 GiB`    -> `2048 MiB` (2 GB)
/// - `<= 80 GiB`    -> `4096 MiB` (4 GB)
/// - `<= 160 GiB`   -> `8192 MiB` (8 GB)
/// - `> 160 GiB`    -> `16384 MiB` (16 GB)
pub fn auto_parquet_export_memory_limit_mib(mem_mib: u64) -> u64 {
    if mem_mib < 1_024 {
        (mem_mib.saturating_mul(25) / 100).clamp(64, 256)
    } else if mem_mib <= 2_560 {
        256
    } else if mem_mib <= 5_120 {
        512
    } else if mem_mib <= 10_240 {
        1_024
    } else if mem_mib <= 20_480 {
        1_536
    } else if mem_mib <= 40_960 {
        2_048
    } else if mem_mib <= 81_920 {
        4_096
    } else if mem_mib <= 163_840 {
        8_192
    } else {
        16_384
    }
}

/// Resolve the DuckDB cold Parquet export `memory_limit` in MiB from `profile` and environment:
/// 1. Explicit `NANO_OCSF_PARQUET_EXPORT_MEMORY_MB` override (plain MiB integer like `1024` or
///    human string like `1GB`/`512MB`, clamped `64..=16_384`).
/// 2. Otherwise scales from `min(profile.memory_bytes, NANO_OCSF_MEMORY_BUDGET_BYTES)` via
///    [`auto_parquet_export_memory_limit_mib`].
pub fn resolve_parquet_export_memory_limit_mib<F>(
    profile: ContainerResourceProfile,
    lookup: F,
) -> u64
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(explicit) = lookup_non_auto(&lookup, "NANO_OCSF_PARQUET_EXPORT_MEMORY_MB") {
        let trimmed = explicit.trim();
        if let Ok(raw_mb) = trimmed.parse::<u64>() {
            if raw_mb > 0 {
                return raw_mb.clamp(64, 16_384);
            }
        } else if !trimmed.is_empty()
            && trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            // Unitless float (e.g. "512.5"): interpret as MiB rather than falling through to
            // byte-parsing `parse_human_memory_mib` (which would parse unitless values as bytes).
            if let Ok(f_mb) = trimmed.parse::<f64>() {
                if f_mb.is_finite() && f_mb > 0.0 {
                    return (f_mb.round() as u64).clamp(64, 16_384);
                }
            }
        } else if let Some(parsed_mib) = parse_human_memory_mib(trimmed) {
            return parsed_mib.clamp(64, 16_384);
        }
    }
    let explicit_budget = lookup(nano_budget::ENV_MEMORY_BUDGET_BYTES)
        .and_then(|s| nano_budget::parse_human_memory_bytes_u64(&s))
        .filter(|&b| b >= 256 * MIB)
        .or_else(|| {
            lookup("NANO_OCSF_MEMORY_BUDGET_BYTES")
                .and_then(|s| nano_budget::parse_human_memory_bytes_u64(&s))
                .filter(|&b| b >= 256 * MIB)
        });
    let eff_bytes = match explicit_budget {
        Some(budget) => profile.memory_bytes.min(budget),
        None => profile.memory_bytes,
    };
    let eff_mib = (eff_bytes / MIB).max(MIN_EFFECTIVE_MEMORY_MIB);
    auto_parquet_export_memory_limit_mib(eff_mib)
}

/// Resolve the current process's cold Parquet export DuckDB `memory_limit` in MiB.
pub fn resolved_parquet_export_memory_limit_mib() -> u64 {
    resolve_parquet_export_memory_limit_mib(detected_container_resources(), |k| {
        std::env::var(k).ok()
    })
}

/// Resolve the current process's cold Parquet export DuckDB `SET memory_limit = '...'` value.
pub fn resolved_parquet_export_memory_limit() -> String {
    format_duckdb_memory_limit(resolved_parquet_export_memory_limit_mib())
}

/// Environment variable overriding the per-query Gear-1 aggregation heap-byte cap
/// (`NANO_GEAR1_AGG_MAX_HEAP_BYTES`, default `clamp(ram / 64, 64 MiB, 512 MiB)`).
pub const GEAR1_AGG_MAX_HEAP_BYTES_ENV: &str = "NANO_GEAR1_AGG_MAX_HEAP_BYTES";
/// Environment variable overriding the process-wide Gear-1 aggregation heap-byte pool cap across
/// all concurrent queries (`NANO_GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES`, default
/// `clamp(ram / 4, 256 MiB, 8 GiB)`, R3-11).
pub const GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV: &str = "NANO_GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES";
/// Minimum accepted explicit Gear-1 aggregation heap cap (`1 MiB`).
pub const MIN_GEAR1_AGG_HEAP_BYTES: usize = 1024 * 1024;
/// Maximum accepted explicit per-query Gear-1 aggregation heap cap (`4 GiB`).
pub const MAX_GEAR1_AGG_PER_QUERY_HEAP_BYTES: usize = 4 * 1024 * 1024 * 1024;
/// Maximum accepted explicit process-wide Gear-1 aggregation heap pool cap (`64 GiB`).
pub const MAX_GEAR1_AGG_GLOBAL_HEAP_BYTES: usize = 64 * 1024 * 1024 * 1024;

/// Resolve the raw (unclamped-against-global) per-query Gear-1 grouped aggregation heap-byte cap
/// from `budget` and environment:
/// - Explicit `NANO_GEAR1_AGG_MAX_HEAP_BYTES` (human size like `"128MB"` or raw bytes, clamped
///   `1 MiB..=4 GiB`), ignoring empty / `"auto"`.
/// - Otherwise [`nano_budget::RuntimeResourceBudget::gear1_agg_heap_budget_bytes`]
///   (`clamp(ram / 64, 64 MiB, 512 MiB)`).
fn resolve_gear1_agg_max_heap_bytes_raw<F>(
    budget: &nano_budget::RuntimeResourceBudget,
    lookup: &F,
) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    lookup_non_auto(lookup, GEAR1_AGG_MAX_HEAP_BYTES_ENV)
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.clamp(MIN_GEAR1_AGG_HEAP_BYTES, MAX_GEAR1_AGG_PER_QUERY_HEAP_BYTES))
        .unwrap_or_else(|| budget.gear1_agg_heap_budget_bytes())
}

/// Resolve the per-query Gear-1 grouped aggregation heap-byte cap from `budget` and environment:
/// - Explicit `NANO_GEAR1_AGG_MAX_HEAP_BYTES` (human size like `"128MB"` or raw bytes, clamped
///   `1 MiB..=4 GiB`), ignoring empty / `"auto"`.
/// - Otherwise [`nano_budget::RuntimeResourceBudget::gear1_agg_heap_budget_bytes`]
///   (`clamp(ram / 64, 64 MiB, 512 MiB)`).
/// - Clamped to `<= resolve_gear1_agg_global_max_heap_bytes(budget, &lookup)` with a warning if an
///   operator configured the per-query cap above the global pool (`P3-7`).
pub fn resolve_gear1_agg_max_heap_bytes<F>(
    budget: &nano_budget::RuntimeResourceBudget,
    lookup: F,
) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    let raw_per_query = resolve_gear1_agg_max_heap_bytes_raw(budget, &lookup);
    let global = resolve_gear1_agg_global_max_heap_bytes(budget, &lookup);
    if raw_per_query > global {
        tracing::warn!(
            configured_per_query_bytes = raw_per_query,
            global_pool_bytes = global,
            "{GEAR1_AGG_MAX_HEAP_BYTES_ENV} ({raw_per_query} bytes) exceeds {GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV} ({global} bytes); clamping per-query cap to global pool size"
        );
        return global;
    }
    raw_per_query
}

/// Resolve the process-wide Gear-1 aggregation heap-byte pool cap across all concurrent queries
/// from `budget` and environment (R3-11):
/// - Explicit `NANO_GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES` (human size like `"4GB"` or raw bytes,
///   clamped `1 MiB..=64 GiB`), ignoring empty / `"auto"`.
/// - Otherwise [`nano_budget::RuntimeResourceBudget::gear1_agg_global_heap_budget_bytes`]
///   (`clamp(ram / 4, 256 MiB, 8 GiB)`).
pub fn resolve_gear1_agg_global_max_heap_bytes<F>(
    budget: &nano_budget::RuntimeResourceBudget,
    lookup: F,
) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    lookup_non_auto(&lookup, GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV)
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.clamp(MIN_GEAR1_AGG_HEAP_BYTES, MAX_GEAR1_AGG_GLOBAL_HEAP_BYTES))
        .unwrap_or_else(|| budget.gear1_agg_global_heap_budget_bytes())
}

/// Resolve the current process's per-query Gear-1 aggregation heap-byte cap (`<= global pool`).
pub fn resolved_gear1_agg_max_heap_bytes() -> usize {
    static CLAMP_WARNED: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    let budget = nano_budget::RuntimeResourceBudget::detect();
    let lookup = |k: &str| std::env::var(k).ok();
    let raw = resolve_gear1_agg_max_heap_bytes_raw(budget, &lookup);
    let global = resolve_gear1_agg_global_max_heap_bytes(budget, &lookup);
    if raw > global {
        if !CLAMP_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!(
                configured_per_query_bytes = raw,
                global_pool_bytes = global,
                "{GEAR1_AGG_MAX_HEAP_BYTES_ENV} ({raw} bytes) exceeds {GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV} ({global} bytes); clamping per-query cap to global pool size"
            );
        }
        return global;
    }
    raw
}

/// Resolve the current process's global Gear-1 aggregation heap-byte pool cap (R3-11).
pub fn resolved_gear1_agg_global_max_heap_bytes() -> usize {
    resolve_gear1_agg_global_max_heap_bytes(nano_budget::RuntimeResourceBudget::detect(), |k| {
        std::env::var(k).ok()
    })
}

/// Optional explicit total RAM cap override for the Continuous Behavior Ledger
/// (e.g. `"48MB"`, `"96MiB"`, `"256MB"`, clamped `8 MiB..=1 GiB`, ignoring empty/`"auto"`).
pub const BEHAVIOR_LEDGER_MAX_RAM_BYTES_ENV: &str = "NANO_BEHAVIOR_LEDGER_MAX_RAM_BYTES";
/// Optional explicit disk cap override for the Continuous Behavior Ledger
/// (e.g. `"256MB"`, `"4GB"`, clamped `32 MiB..=64 GiB`, ignoring empty/`"auto"`).
pub const BEHAVIOR_LEDGER_MAX_DISK_BYTES_ENV: &str = "NANO_BEHAVIOR_LEDGER_MAX_DISK_BYTES";
/// Optional explicit route-HLL capacity override (`128..=65_536`, ignoring empty/`"auto"`).
pub const BEHAVIOR_LEDGER_ROUTE_HLL_CAP_ENV: &str = "NANO_BEHAVIOR_LEDGER_ROUTE_HLL_CAP";

const MIN_BEHAVIOR_LEDGER_RAM_BYTES: usize = 8 * 1024 * 1024;
const MAX_BEHAVIOR_LEDGER_RAM_BYTES: usize = 1024 * 1024 * 1024;
const MIN_BEHAVIOR_LEDGER_DISK_BYTES: u64 = 32 * 1024 * 1024;
const MAX_BEHAVIOR_LEDGER_DISK_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// Resolve the [`nano_budget::BehaviorLedgerBudget`] from `budget` and environment overrides,
/// clamping overrides safely inside container RAM bounds so explicit env vars can never OOM.
pub fn resolve_behavior_ledger_budget<F>(
    budget: &nano_budget::RuntimeResourceBudget,
    lookup: F,
) -> nano_budget::BehaviorLedgerBudget
where
    F: Fn(&str) -> Option<String>,
{
    let base = budget.behavior_ledger_budget();
    // Never let an explicit RAM override exceed 25% of effective container RAM (floored at 8 MiB).
    let ram_ceiling = usize::try_from(budget.effective_memory_bytes / 4)
        .unwrap_or(MAX_BEHAVIOR_LEDGER_RAM_BYTES)
        .clamp(MIN_BEHAVIOR_LEDGER_RAM_BYTES, MAX_BEHAVIOR_LEDGER_RAM_BYTES);
    let total_ram_bytes = lookup_non_auto(&lookup, BEHAVIOR_LEDGER_MAX_RAM_BYTES_ENV)
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.clamp(MIN_BEHAVIOR_LEDGER_RAM_BYTES, ram_ceiling))
        .unwrap_or(base.total_ram_bytes);
    let (hot_profiles_bytes, reducer_bytes) = if total_ram_bytes == base.total_ram_bytes {
        (base.hot_profiles_bytes, base.reducer_bytes)
    } else {
        // Preserve the 25% hot-profiles / 25% reducer split from the base tier budgets.
        let quarter = (total_ram_bytes / 4).max(2 * 1024 * 1024);
        (quarter, quarter)
    };
    let route_hll_capacity = lookup_positive_usize(&lookup, BEHAVIOR_LEDGER_ROUTE_HLL_CAP_ENV)
        .map(|n| n.clamp(128, 65_536))
        .unwrap_or(base.route_hll_capacity);
    let disk_cap_bytes = lookup_non_auto(&lookup, BEHAVIOR_LEDGER_MAX_DISK_BYTES_ENV)
        .and_then(|s| nano_budget::parse_human_memory_bytes_u64(&s))
        .map(|b| b.clamp(MIN_BEHAVIOR_LEDGER_DISK_BYTES, MAX_BEHAVIOR_LEDGER_DISK_BYTES))
        .unwrap_or(base.disk_cap_bytes);
    nano_budget::BehaviorLedgerBudget::from_tiers(
        total_ram_bytes,
        hot_profiles_bytes,
        route_hll_capacity,
        reducer_bytes,
        disk_cap_bytes,
    )
}

/// Resolve the current process's cgroup-scaled [`nano_budget::BehaviorLedgerBudget`].
pub fn resolved_behavior_ledger_budget() -> nano_budget::BehaviorLedgerBudget {
    resolve_behavior_ledger_budget(nano_budget::RuntimeResourceBudget::detect(), |k| {
        std::env::var(k).ok()
    })
}

fn lookup_non_auto<F>(lookup: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    lookup(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !is_auto_or_empty(s))
}

fn lookup_positive_usize<F>(lookup: &F, key: &str) -> Option<usize>
where
    F: Fn(&str) -> Option<String>,
{
    lookup_non_auto(lookup, key)
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
}

/// Resolve every `nano/spool` + DuckDB sizing parameter from `profile` and environment lookup `lookup`.
///
/// Any variable that is unset, empty, or `"auto"` computes automatically from `profile` within
/// the joint `<= 60%` multi-gate DuckDB memory budget; explicit values are honored verbatim.
pub fn resolve_auto_sized_config<F>(
    profile: ContainerResourceProfile,
    lookup: F,
) -> AutoSizedOcsfConfig
where
    F: Fn(&str) -> Option<String>,
{
    let mem_mib = profile.memory_mib();
    let cpus = profile.effective_cpus.max(1);

    let max_heavy_duckdb = lookup_positive_usize(&lookup, "NANO_OCSF_MAX_HEAVY_DUCKDB")
        .map(|n| n.clamp(1, 32))
        .unwrap_or_else(|| auto_max_heavy_duckdb(mem_mib, cpus));

    let (duckdb_memory_limit, duckdb_memory_limit_mib) =
        match lookup_non_auto(&lookup, "NANO_OCSF_DUCKDB_MEMORY_LIMIT") {
            Some(explicit) => {
                let parsed = parse_human_memory_mib(&explicit)
                    .unwrap_or_else(|| auto_duckdb_memory_limit_mib(mem_mib));
                (explicit, parsed)
            }
            None => {
                let auto_mib = auto_duckdb_memory_limit_mib(mem_mib);
                (format_duckdb_memory_limit(auto_mib), auto_mib)
            }
        };

    let (bg_duckdb_memory_limit, bg_duckdb_memory_limit_mib) =
        match lookup_non_auto(&lookup, "NANO_OCSF_BG_DUCKDB_MEMORY_LIMIT") {
            Some(explicit) => {
                let parsed = parse_human_memory_mib(&explicit)
                    .unwrap_or_else(|| auto_bg_duckdb_memory_limit_mib(mem_mib, max_heavy_duckdb));
                (explicit, parsed)
            }
            None => {
                let auto_mib = auto_bg_duckdb_memory_limit_mib(mem_mib, max_heavy_duckdb);
                (format_duckdb_memory_limit(auto_mib), auto_mib)
            }
        };

    let max_concurrent_duckdb = lookup_positive_usize(&lookup, "NANO_OCSF_MAX_CONCURRENT_DUCKDB")
        .map(|n| n.clamp(1, 64))
        .unwrap_or_else(|| {
            auto_max_concurrent_duckdb(
                mem_mib,
                cpus,
                duckdb_memory_limit_mib,
                max_heavy_duckdb,
                bg_duckdb_memory_limit_mib,
            )
        });

    let duckdb_pool_max = lookup_positive_usize(&lookup, "NANO_OCSF_DUCKDB_POOL_MAX")
        .or_else(|| lookup_positive_usize(&lookup, "NANO_OCSF_MAX_POOLED_DUCKDB_CONNS"))
        .map(|n| n.clamp(1, 16))
        .unwrap_or_else(|| max_concurrent_duckdb.clamp(1, 16));

    let duckdb_threads = lookup_positive_usize(&lookup, "NANO_OCSF_DUCKDB_THREADS")
        .map(|n| n.clamp(1, 16))
        .unwrap_or_else(|| auto_duckdb_threads(mem_mib, cpus));

    let bg_duckdb_threads = lookup_positive_usize(&lookup, "NANO_OCSF_BG_DUCKDB_THREADS")
        .map(|n| n.clamp(1, 16))
        .unwrap_or_else(|| auto_bg_duckdb_threads(mem_mib, cpus));

    let query_cpu_threads = lookup_positive_usize(&lookup, "NANO_OCSF_CPU_THREADS")
        .map(|n| n.clamp(1, 64))
        .unwrap_or_else(|| auto_query_cpu_threads(mem_mib, cpus));

    let io_pool_threads = lookup_positive_usize(&lookup, "NANO_OCSF_IO_THREADS")
        .or_else(|| lookup_positive_usize(&lookup, "NANO_OCSF_IO_POOL_THREADS"))
        .map(|n| n.clamp(1, 512))
        .unwrap_or_else(|| auto_io_pool_threads(mem_mib, cpus));

    let max_cached_segment_readers =
        lookup_positive_usize(&lookup, "NANO_OCSF_MAX_CACHED_SEGMENT_READERS")
            .map(|n| n.clamp(1, 1_000_000))
            .unwrap_or_else(|| auto_max_cached_segment_readers(mem_mib));

    let reader_cache_max_bytes = lookup_non_auto(&lookup, "NANO_OCSF_READER_CACHE_MAX_BYTES")
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.max(64 * 1024))
        .unwrap_or_else(|| auto_reader_cache_max_bytes(mem_mib));

    let stripe_filter_cache_bytes = lookup_non_auto(&lookup, "NANO_OCSF_STRIPE_FILTER_CACHE_BYTES")
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.max(64 * 1024))
        .unwrap_or_else(|| auto_stripe_filter_cache_bytes(mem_mib));

    let raw_token_filter_cache_bytes = auto_raw_token_filter_cache_bytes(stripe_filter_cache_bytes);

    let default_result_bytes = auto_gear2_max_result_bytes(mem_mib);
    let gear2_max_result_bytes = match parse_gear2_max_result_bytes_setting(
        lookup("NANO_OCSF_GEAR2_MAX_RESULT_BYTES").as_deref(),
        default_result_bytes,
    ) {
        Ok(bytes) => bytes,
        Err(msg) => {
            tracing::warn!("{msg}");
            default_result_bytes
        }
    };

    let budget = nano_budget::RuntimeResourceBudget::for_testing(profile.memory_bytes, cpus);
    let gear1_agg_max_heap_bytes = resolve_gear1_agg_max_heap_bytes(&budget, &lookup);
    let gear1_agg_global_max_heap_bytes = resolve_gear1_agg_global_max_heap_bytes(&budget, &lookup);
    let behavior_ledger_budget = resolve_behavior_ledger_budget(&budget, &lookup);

    AutoSizedOcsfConfig {
        profile,
        duckdb_memory_limit,
        duckdb_memory_limit_mib,
        bg_duckdb_memory_limit,
        bg_duckdb_memory_limit_mib,
        max_concurrent_duckdb,
        max_heavy_duckdb,
        duckdb_pool_max,
        duckdb_threads,
        bg_duckdb_threads,
        query_cpu_threads,
        io_pool_threads,
        max_cached_segment_readers,
        reader_cache_max_bytes,
        stripe_filter_cache_bytes,
        raw_token_filter_cache_bytes,
        gear2_max_result_bytes,
        gear1_agg_max_heap_bytes,
        gear1_agg_global_max_heap_bytes,
        behavior_ledger_budget,
    }
}

#[cfg(test)]
thread_local! {
    static TEST_GEAR2_MAX_RESULT_BYTES_OVERRIDE: std::cell::RefCell<Option<Option<String>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct ScopedGear2MaxResultBytesOverride {
    prev: Option<Option<String>>,
}

#[cfg(test)]
impl Drop for ScopedGear2MaxResultBytesOverride {
    fn drop(&mut self) {
        TEST_GEAR2_MAX_RESULT_BYTES_OVERRIDE.with(|cell| {
            *cell.borrow_mut() = self.prev.take();
        });
    }
}

/// Thread-local test override for `NANO_OCSF_GEAR2_MAX_RESULT_BYTES` so unit tests can exercise
/// live `resolve_current_auto_sized_config()` / `DuckDbExecutor` / `DuckDbConnectionPool` paths
/// without mutating process-global environment variables across parallel test threads.
#[cfg(test)]
pub(crate) fn set_test_gear2_max_result_bytes_override(
    val: Option<&str>,
) -> ScopedGear2MaxResultBytesOverride {
    let prev = TEST_GEAR2_MAX_RESULT_BYTES_OVERRIDE.with(|cell| {
        std::mem::replace(
            &mut *cell.borrow_mut(),
            Some(val.map(ToString::to_string)),
        )
    });
    ScopedGear2MaxResultBytesOverride { prev }
}

/// Resolve current [`AutoSizedOcsfConfig`] against live process environment and detected cgroup/host resources.
pub fn resolve_current_auto_sized_config() -> AutoSizedOcsfConfig {
    resolve_auto_sized_config(detected_container_resources(), |k| {
        #[cfg(test)]
        if k == "NANO_OCSF_GEAR2_MAX_RESULT_BYTES" {
            if let Some(ov) = TEST_GEAR2_MAX_RESULT_BYTES_OVERRIDE.with(|c| c.borrow().clone()) {
                return ov;
            }
        }
        std::env::var(k).ok()
    })
}

pub fn resolved_duckdb_memory_limit() -> String {
    resolve_current_auto_sized_config().duckdb_memory_limit
}

pub fn resolved_bg_duckdb_memory_limit() -> String {
    resolve_current_auto_sized_config().bg_duckdb_memory_limit
}

pub fn resolved_max_concurrent_duckdb() -> usize {
    resolve_current_auto_sized_config().max_concurrent_duckdb
}

pub fn resolved_max_heavy_duckdb() -> usize {
    resolve_current_auto_sized_config().max_heavy_duckdb
}

pub fn resolved_duckdb_pool_max() -> usize {
    resolve_current_auto_sized_config().duckdb_pool_max
}

pub fn resolved_duckdb_threads() -> usize {
    resolve_current_auto_sized_config().duckdb_threads
}

pub fn resolved_bg_duckdb_threads() -> usize {
    resolve_current_auto_sized_config().bg_duckdb_threads
}

pub fn resolved_query_cpu_threads() -> usize {
    resolve_current_auto_sized_config().query_cpu_threads
}

pub fn resolved_io_pool_threads() -> usize {
    resolve_current_auto_sized_config().io_pool_threads
}

pub fn resolved_max_cached_segment_readers() -> usize {
    resolve_current_auto_sized_config().max_cached_segment_readers
}

pub fn resolved_reader_cache_max_bytes() -> usize {
    resolve_current_auto_sized_config().reader_cache_max_bytes
}

pub fn resolved_stripe_filter_cache_bytes() -> usize {
    resolve_current_auto_sized_config().stripe_filter_cache_bytes
}

pub fn resolved_raw_token_filter_cache_bytes() -> usize {
    resolve_current_auto_sized_config().raw_token_filter_cache_bytes
}

/// Cgroup-scaled per-query Gear-2 Arrow/JSON result byte budget (`NANO_OCSF_GEAR2_MAX_RESULT_BYTES`;
/// `0` disables). Defaults to `32 MiB` (`<= 2 GiB`), `64 MiB` (`4 GiB`), `128 MiB` (`8 GiB`),
/// or `256 MiB` (`>= 16 GiB`).
pub fn resolved_gear2_max_result_bytes() -> usize {
    resolve_current_auto_sized_config().gear2_max_result_bytes
}

/// Convenience alias for [`resolved_gear2_max_result_bytes`] used when configuring/resetting
/// pooled Gear-2 DuckDB executors.
pub fn configured_gear2_max_result_bytes() -> usize {
    resolved_gear2_max_result_bytes()
}

/// Snapshot of jemalloc allocator memory counters (bytes) read via `_rjem_mallctl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JemallocMemoryStats {
    pub allocated_bytes: u64,
    pub active_bytes: u64,
    pub resident_bytes: u64,
    pub mapped_bytes: u64,
    pub retained_bytes: u64,
}

type JemallocStatsFn = fn() -> Option<JemallocMemoryStats>;
type JemallocPurgeFn = fn() -> bool;

static JEMALLOC_STATS_HOOK: OnceLock<JemallocStatsFn> = OnceLock::new();
static JEMALLOC_PURGE_HOOK: OnceLock<JemallocPurgeFn> = OnceLock::new();

/// Register allocator stats + purge callbacks from binaries that install `tikv_jemallocator::Jemalloc`
/// as `#[global_allocator]` (via [`crate::install_rjem_allocator_hooks!`]), keeping the `nano-spool`
/// library crate free of hard `_rjem_mallctl` linker dependencies for non-jemalloc targets/tests.
pub fn register_jemalloc_hooks(stats: JemallocStatsFn, purge: JemallocPurgeFn) {
    let _ = JEMALLOC_STATS_HOOK.set(stats);
    let _ = JEMALLOC_PURGE_HOOK.set(purge);
}

/// Read current jemalloc memory counters after advancing jemalloc's stats `epoch`.
/// Returns `None` when the current binary has not installed jemalloc hooks.
pub fn read_jemalloc_stats() -> Option<JemallocMemoryStats> {
    JEMALLOC_STATS_HOOK.get().and_then(|f| f())
}

/// Explicitly purge unused dirty & muzzy pages across all jemalloc arenas (`arena.4096.purge`,
/// where `4096 == MALLCTL_ARENAS_ALL`) so post-burst RSS returns promptly to the OS even on
/// platforms without `background_thread:true` (macOS) or immediately after large compaction /
/// query bursts on Linux. Returns `false` when jemalloc hooks are not installed.
pub fn purge_jemalloc_unused_pages() -> bool {
    JEMALLOC_PURGE_HOOK.get().is_some_and(|f| f())
}

/// Wire `_rjem_mallctl` stats & arena-purge hooks into [`crate::sizing`] from any binary that sets
/// `#[global_allocator] static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;`.
#[macro_export]
macro_rules! install_rjem_allocator_hooks {
    () => {{
        #[cfg(not(target_env = "msvc"))]
        {
            fn rjem_read_stats() -> Option<$crate::sizing::JemallocMemoryStats> {
                use std::ffi::{c_char, c_int, c_void};

                extern "C" {
                    #[link_name = "_rjem_mallctl"]
                    fn rjem_mallctl(
                        name: *const c_char,
                        oldp: *mut c_void,
                        oldlenp: *mut usize,
                        newp: *mut c_void,
                        newlen: usize,
                    ) -> c_int;
                }

                unsafe {
                    let mut old_epoch: u64 = 0;
                    let mut new_epoch: u64 = 1;
                    let mut epoch_len = std::mem::size_of::<u64>();
                    let rc = rjem_mallctl(
                        c"epoch".as_ptr(),
                        std::ptr::addr_of_mut!(old_epoch).cast::<c_void>(),
                        &mut epoch_len,
                        std::ptr::addr_of_mut!(new_epoch).cast::<c_void>(),
                        std::mem::size_of::<u64>(),
                    );
                    if rc != 0 {
                        return None;
                    }

                    let read_usize = |key: &std::ffi::CStr| -> Option<u64> {
                        let mut val: usize = 0;
                        let mut len = std::mem::size_of::<usize>();
                        let r = rjem_mallctl(
                            key.as_ptr(),
                            (&mut val as *mut usize).cast::<c_void>(),
                            &mut len,
                            std::ptr::null_mut(),
                            0,
                        );
                        (r == 0).then_some(val as u64)
                    };

                    Some($crate::sizing::JemallocMemoryStats {
                        allocated_bytes: read_usize(c"stats.allocated")?,
                        active_bytes: read_usize(c"stats.active")?,
                        resident_bytes: read_usize(c"stats.resident")?,
                        mapped_bytes: read_usize(c"stats.mapped")?,
                        retained_bytes: read_usize(c"stats.retained").unwrap_or(0),
                    })
                }
            }

            fn rjem_purge_all_arenas() -> bool {
                use std::ffi::{c_char, c_int, c_void};

                extern "C" {
                    #[link_name = "_rjem_mallctl"]
                    fn rjem_mallctl(
                        name: *const c_char,
                        oldp: *mut c_void,
                        oldlenp: *mut usize,
                        newp: *mut c_void,
                        newlen: usize,
                    ) -> c_int;
                }

                // `MALLCTL_ARENAS_ALL` is 4096 in jemalloc 5.x (`tikv-jemalloc-sys`).
                let rc = unsafe {
                    rjem_mallctl(
                        c"arena.4096.purge".as_ptr(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        0,
                    )
                };
                rc == 0
            }

            $crate::sizing::register_jemalloc_hooks(rjem_read_stats, rjem_purge_all_arenas);
        }
    }};
}

static AUTO_SIZING_LOGGED: OnceLock<()> = OnceLock::new();

/// Emit a single structured startup log summarizing detected cgroup/host RAM & CPUs
/// and every resolved `nano/spool` + DuckDB sizing parameter.
pub fn log_resolved_auto_sizing_once() {
    AUTO_SIZING_LOGGED.get_or_init(|| {
        let cfg = resolve_current_auto_sized_config();
        tracing::info!(
            effective_memory_mib = cfg.profile.memory_mib(),
            memory_from_cgroup = cfg.profile.memory_from_cgroup,
            effective_cpus = cfg.profile.effective_cpus,
            cpus_from_cgroup = cfg.profile.cpus_from_cgroup,
            duckdb_memory_limit = %cfg.duckdb_memory_limit,
            bg_duckdb_memory_limit = %cfg.bg_duckdb_memory_limit,
            max_concurrent_duckdb = cfg.max_concurrent_duckdb,
            max_heavy_duckdb = cfg.max_heavy_duckdb,
            worst_case_combined_duckdb_mib = cfg.worst_case_combined_duckdb_mib(),
            worst_case_combined_duckdb_and_result_mib = cfg.worst_case_combined_duckdb_and_result_mib(),
            duckdb_pool_max = cfg.duckdb_pool_max,
            duckdb_threads = cfg.duckdb_threads,
            bg_duckdb_threads = cfg.bg_duckdb_threads,
            query_cpu_threads = cfg.query_cpu_threads,
            io_pool_threads = cfg.io_pool_threads,
            max_cached_segment_readers = cfg.max_cached_segment_readers,
            reader_cache_max_bytes = cfg.reader_cache_max_bytes,
            stripe_filter_cache_bytes = cfg.stripe_filter_cache_bytes,
            raw_token_filter_cache_bytes = cfg.raw_token_filter_cache_bytes,
            gear2_max_result_bytes = cfg.gear2_max_result_bytes,
            gear1_agg_max_heap_bytes = cfg.gear1_agg_max_heap_bytes,
            gear1_agg_global_max_heap_bytes = cfg.gear1_agg_global_max_heap_bytes,
            behavior_ledger_ram_bytes = cfg.behavior_ledger_budget.total_ram_bytes,
            "nano/spool runtime hardware auto-sizing resolved"
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const GIB: u64 = nano_budget::GIB;

    fn profile(gib: u64, cpus: usize) -> ContainerResourceProfile {
        ContainerResourceProfile {
            memory_bytes: gib * GIB,
            memory_from_cgroup: true,
            effective_cpus: cpus,
            cpus_from_cgroup: true,
        }
    }

    #[test]
    fn parses_cgroup_cpu_v2_v1_and_cpuset_cleanly() {
        assert_eq!(parse_cgroup_v2_cpu_max("200000 100000\n"), Some(2));
        assert_eq!(parse_cgroup_v2_cpu_max("50000 100000\n"), Some(1));
        assert_eq!(parse_cgroup_v2_cpu_max("150000 100000\n"), Some(2));
        assert_eq!(parse_cgroup_v2_cpu_max("6000000 100000\n"), Some(60));
        assert_eq!(parse_cgroup_v2_cpu_max("max 100000\n"), None);
        assert_eq!(parse_cgroup_v2_cpu_max("0 100000"), None);

        assert_eq!(parse_cgroup_v1_cpu_quota("400000\n", "100000\n"), Some(4));
        assert_eq!(parse_cgroup_v1_cpu_quota("-1\n", "100000\n"), None);
        assert_eq!(parse_cgroup_v1_cpu_quota("50000", "100000"), Some(1));

        assert_eq!(parse_cpuset_cpu_count("0-3\n"), Some(4));
        assert_eq!(parse_cpuset_cpu_count("0,2,4-7"), Some(6));
        assert_eq!(parse_cpuset_cpu_count("0-59"), Some(60));
        assert_eq!(parse_cpuset_cpu_count("5-2"), None);
        assert_eq!(parse_cpuset_cpu_count(""), None);

        let v2_paths = cgroup_controller_candidate_paths(
            "0::/kubepods.slice/kubepods-burstable.slice/pod123.scope\n",
            "cpu.max",
            "cpu",
            "/sys/fs/cgroup/cpu",
            "cpu.cfs_quota_us",
        );
        assert_eq!(
            v2_paths[0],
            PathBuf::from("/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/pod123.scope/cpu.max")
        );
        assert!(v2_paths.contains(&PathBuf::from("/sys/fs/cgroup/kubepods.slice/cpu.max")));
        assert!(v2_paths.contains(&PathBuf::from("/sys/fs/cgroup/cpu.max")));
    }

    #[test]
    fn parses_human_memory_strings_and_auto_sentinel() {
        assert!(is_auto_or_empty(""));
        assert!(is_auto_or_empty("  auto "));
        assert!(is_auto_or_empty("AUTO"));
        assert!(!is_auto_or_empty("512MB"));

        assert_eq!(parse_human_memory_mib("256MB"), Some(256));
        assert_eq!(parse_human_memory_mib("512M"), Some(512));
        assert_eq!(parse_human_memory_mib("1GB"), Some(1_024));
        assert_eq!(parse_human_memory_mib("2GiB"), Some(2_048));
        assert_eq!(parse_human_memory_mib("1.5GB"), Some(1_536));
        assert_eq!(parse_human_memory_mib("auto"), None);
        assert_eq!(parse_human_memory_mib("bogus"), None);
    }

    #[test]
    fn joint_multi_gate_duckdb_budget_never_exceeds_60_pct_across_all_tiers() {
        let empty = |_: &str| None;
        for gib in [1u64, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256] {
            for cpus in [1usize, 2, 4, 8, 16, 32, 60, 64] {
                let cfg = resolve_auto_sized_config(profile(gib, cpus), empty);
                let mem_mib = gib * 1024;
                let max_allowed = mem_mib * 60 / 100;
                let combined = cfg.worst_case_combined_duckdb_mib();
                assert!(
                    combined <= max_allowed,
                    "({gib} GiB, {cpus} vCPU): combined Interactive+P0+Heavy DuckDB = {combined} MiB > 60% budget ({max_allowed} MiB); cfg={cfg:?}"
                );
                assert!(
                    cfg.worst_case_total_budgeted_mib() <= mem_mib,
                    "({gib} GiB, {cpus} vCPU): total budgeted memory {} MiB > container RAM {mem_mib} MiB; cfg={cfg:?}",
                    cfg.worst_case_total_budgeted_mib()
                );
            }
        }

        // Also verify exact sub-GiB-boundary container sizes emitted by `install.sh`
        // `compute_nanostore_single_host_sizing_env` on 8 GiB, 12 GiB, and 16 GiB hosts
        // (api=1024M/1187M, jobs=1024M/1511M/2138M, search=1178M/2637M/3861M).
        for mem_mib in [1024u64, 1178, 1187, 1511, 2138, 2637, 3861] {
            for cpus in [2usize, 4, 8, 60] {
                let prof = ContainerResourceProfile {
                    memory_bytes: mem_mib * MIB,
                    memory_from_cgroup: true,
                    effective_cpus: cpus,
                    cpus_from_cgroup: false,
                };
                let cfg = resolve_auto_sized_config(prof, empty);
                let max_allowed = mem_mib * 60 / 100;
                let combined = cfg.worst_case_combined_duckdb_mib();
                assert!(
                    combined <= max_allowed,
                    "installer container ({mem_mib} MiB, {cpus} vCPU): combined DuckDB = {combined} MiB > 60% ({max_allowed} MiB); cfg={cfg:?}"
                );
            }
        }
    }

    #[test]
    fn hardware_tier_matrix_prevents_small_box_oom_and_unlocks_60_vcpu_boxes() {
        let empty = |_: &str| None;

        // 1 GiB / 1 vCPU tiny pod: 1*128 + 1*128 + 1*256 = 512 MiB (50%)
        let p1 = resolve_auto_sized_config(profile(1, 1), empty);
        assert_eq!(p1.duckdb_memory_limit, "128MB");
        assert_eq!(p1.max_concurrent_duckdb, 1);
        assert_eq!(p1.max_heavy_duckdb, 1);
        assert_eq!(p1.bg_duckdb_memory_limit, "256MB");
        assert_eq!(p1.duckdb_threads, 1);
        assert_eq!(p1.io_pool_threads, 2);
        assert_eq!(p1.max_cached_segment_readers, 128);
        assert_eq!(p1.reader_cache_max_bytes, 48 * MIB as usize);
        assert_eq!(p1.stripe_filter_cache_bytes, 32 * MIB as usize);

        // 2 GiB / 2 vCPU (`nano-api`): 1*256 + 1*256 + 1*384 = 896 MiB (43.8%)
        let p2 = resolve_auto_sized_config(profile(2, 2), empty);
        assert_eq!(p2.duckdb_memory_limit, "256MB");
        assert_eq!(p2.max_concurrent_duckdb, 1);
        assert_eq!(p2.max_heavy_duckdb, 1);
        assert_eq!(p2.bg_duckdb_memory_limit, "384MB");
        assert_eq!(p2.duckdb_threads, 2);
        assert_eq!(p2.io_pool_threads, 2);
        assert_eq!(p2.max_cached_segment_readers, 256);
        assert_eq!(p2.reader_cache_max_bytes, 96 * MIB as usize);
        assert_eq!(p2.stripe_filter_cache_bytes, 48 * MIB as usize);

        // 4 GiB / 4 vCPU (`nano-jobs`): 2*384 + 2*384 + 1*768 = 2304 MiB (56.3%)
        let p4 = resolve_auto_sized_config(profile(4, 4), empty);
        assert_eq!(p4.duckdb_memory_limit, "384MB");
        assert_eq!(p4.max_concurrent_duckdb, 2);
        assert_eq!(p4.max_heavy_duckdb, 1);
        assert_eq!(p4.bg_duckdb_memory_limit, "768MB");
        assert_eq!(p4.duckdb_threads, 2);
        assert_eq!(p4.query_cpu_threads, 4);
        assert_eq!(p4.io_pool_threads, 4);
        assert_eq!(p4.max_cached_segment_readers, 512);
        assert_eq!(p4.reader_cache_max_bytes, 192 * MIB as usize);
        assert_eq!(p4.stripe_filter_cache_bytes, 96 * MIB as usize);

        // 4 GiB container on a 60-vCPU host without CPU limit: RAM caps concurrency & scan/IO threads!
        let p4_60 = resolve_auto_sized_config(profile(4, 60), empty);
        assert_eq!(p4_60.max_concurrent_duckdb, 2);
        assert_eq!(p4_60.max_heavy_duckdb, 1);
        assert_eq!(p4_60.duckdb_threads, 2);
        assert_eq!(p4_60.bg_duckdb_threads, 2);
        assert_eq!(p4_60.query_cpu_threads, 4);
        assert_eq!(p4_60.io_pool_threads, 4);

        // 8 GiB container on a 60-vCPU host: scan threads stay <= 12 (never 32!)
        let p8_60 = resolve_auto_sized_config(profile(8, 60), empty);
        assert_eq!(p8_60.duckdb_memory_limit, "512MB");
        assert_eq!(p8_60.max_concurrent_duckdb, 3);
        assert_eq!(p8_60.max_heavy_duckdb, 1);
        assert_eq!(p8_60.bg_duckdb_memory_limit, "1600MB");
        assert_eq!(p8_60.query_cpu_threads, 12);
        assert_eq!(p8_60.io_pool_threads, 8);
        assert_eq!(p8_60.max_cached_segment_readers, 1_024);

        // 32 GiB / 32 vCPU (`nano-search`): 8*1GB + 4*1GB + 2*3264MB = 18.4 GiB (57.4%)
        let p32 = resolve_auto_sized_config(profile(32, 32), empty);
        assert_eq!(p32.duckdb_memory_limit, "1GB");
        assert_eq!(p32.max_concurrent_duckdb, 8);
        assert_eq!(p32.max_heavy_duckdb, 2);
        assert_eq!(p32.bg_duckdb_memory_limit, "3264MB");
        assert_eq!(p32.duckdb_threads, 6);
        assert_eq!(p32.query_cpu_threads, 32);
        assert_eq!(p32.io_pool_threads, 16);
        assert_eq!(p32.max_cached_segment_readers, 4_096);
        assert_eq!(p32.stripe_filter_cache_bytes, 384 * MIB as usize);

        // 64 GiB / 60 vCPU: 4*3GB + 4*3GB + 4*3264MB = 37,632 MiB (57.4% <= 60%)
        let p64 = resolve_auto_sized_config(profile(64, 60), empty);
        assert_eq!(p64.duckdb_memory_limit, "3GB");
        assert_eq!(p64.max_concurrent_duckdb, 4);
        assert_eq!(p64.max_heavy_duckdb, 4);
        assert_eq!(p64.bg_duckdb_memory_limit, "3264MB");
        assert_eq!(p64.duckdb_threads, 8);
        assert_eq!(p64.bg_duckdb_threads, 8);
        assert_eq!(p64.duckdb_pool_max, 4);
        assert_eq!(p64.query_cpu_threads, 60);
        assert_eq!(p64.io_pool_threads, 32);
        assert_eq!(p64.max_cached_segment_readers, 32_768);
        assert_eq!(p64.reader_cache_max_bytes, 3_276 * MIB as usize);
        assert_eq!(p64.stripe_filter_cache_bytes, 1_966 * MIB as usize);
        assert_eq!(p64.gear2_max_result_bytes, 512 * MIB as usize);

        // 256 GiB / 64 vCPU bare-metal: 9*8GB + 4*8GB + 8*6GB = 152 GiB (59.4% <= 60%)
        let p256 = resolve_auto_sized_config(profile(256, 64), empty);
        assert_eq!(p256.duckdb_memory_limit, "8GB");
        assert_eq!(p256.max_concurrent_duckdb, 9);
        assert_eq!(p256.max_heavy_duckdb, 8);
        assert_eq!(p256.bg_duckdb_memory_limit, "6GB");
        assert_eq!(p256.duckdb_threads, 8);
        assert_eq!(p256.bg_duckdb_threads, 8);
        assert_eq!(p256.duckdb_pool_max, 9);
        assert_eq!(p256.query_cpu_threads, 64);
        assert_eq!(p256.io_pool_threads, 32);
        assert_eq!(p256.max_cached_segment_readers, 32_768);
        assert_eq!(p256.reader_cache_max_bytes, 13_107 * MIB as usize);
        assert_eq!(p256.stripe_filter_cache_bytes, 7_864 * MIB as usize);
        assert_eq!(p256.gear2_max_result_bytes, 2_048 * MIB as usize);
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(64, 32), empty),
            4_096
        );
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(128, 32), empty),
            8_192
        );
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(256, 64), empty),
            16_384
        );

        // 16 GiB / 2 vCPU K8s pod: CPU limit constrains interactive AND heavy slots cleanly.
        let p16_2 = resolve_auto_sized_config(profile(16, 2), empty);
        assert_eq!(p16_2.max_concurrent_duckdb, 2);
        assert_eq!(p16_2.max_heavy_duckdb, 1);
        assert_eq!(p16_2.duckdb_threads, 2);
    }

    #[test]
    fn explicit_overrides_win_and_large_memory_override_clamps_auto_concurrency() {
        let mut env = HashMap::new();
        env.insert("NANO_OCSF_DUCKDB_MEMORY_LIMIT", "4GB".to_string());
        env.insert("NANO_OCSF_MAX_CONCURRENT_DUCKDB", "auto".to_string());
        env.insert("NANO_OCSF_MAX_HEAVY_DUCKDB", "auto".to_string());
        env.insert("NANO_OCSF_DUCKDB_THREADS", "AUTO".to_string());
        env.insert("NANO_OCSF_MAX_POOLED_DUCKDB_CONNS", "3".to_string());

        // On an 8 GiB / 8 vCPU box with explicit 4GB per query and auto concurrency,
        // joint budget enforces max_concurrent_duckdb = 1.
        let cfg = resolve_auto_sized_config(profile(8, 8), |k| env.get(k).cloned());
        assert_eq!(cfg.duckdb_memory_limit, "4GB");
        assert_eq!(cfg.duckdb_memory_limit_mib, 4_096);
        assert_eq!(cfg.max_concurrent_duckdb, 1);
        assert_eq!(cfg.max_heavy_duckdb, 1);
        assert_eq!(cfg.duckdb_threads, 4);
        assert_eq!(cfg.duckdb_pool_max, 3);

        // Explicit NANO_OCSF_DUCKDB_POOL_MAX, NANO_OCSF_MAX_CONCURRENT_DUCKDB, and
        // NANO_OCSF_MAX_HEAVY_DUCKDB always win over auto sizing.
        env.insert("NANO_OCSF_DUCKDB_POOL_MAX", "6".to_string());
        env.insert("NANO_OCSF_MAX_CONCURRENT_DUCKDB", "5".to_string());
        env.insert("NANO_OCSF_MAX_HEAVY_DUCKDB", "3".to_string());
        env.insert("NANO_OCSF_IO_POOL_THREADS", "7".to_string());
        env.insert("NANO_OCSF_READER_CACHE_MAX_BYTES", "64MB".to_string());
        env.insert("NANO_OCSF_STRIPE_FILTER_CACHE_BYTES", "33554432".to_string());
        let cfg2 = resolve_auto_sized_config(profile(8, 8), |k| env.get(k).cloned());
        assert_eq!(cfg2.max_concurrent_duckdb, 5);
        assert_eq!(cfg2.max_heavy_duckdb, 3);
        assert_eq!(cfg2.duckdb_pool_max, 6);
        assert_eq!(cfg2.io_pool_threads, 7);
        assert_eq!(cfg2.reader_cache_max_bytes, 64 * MIB as usize);
        assert_eq!(cfg2.stripe_filter_cache_bytes, 33_554_432);
    }

    #[test]
    fn cf4_gear2_max_result_bytes_scales_with_cgroup_and_fits_memory_budget() {
        let empty = |_: &str| None;

        // Verify exact cgroup tier scaling: 32 MiB (<=2G), 64 MiB (4G), 128 MiB (8G), 256 MiB (>=16G).
        for (gib, cpus, expected_mib) in [
            (1u64, 2usize, 32usize),
            (2, 2, 32),
            (4, 4, 64),
            (8, 8, 128),
            (16, 16, 256),
            (32, 32, 256),
        ] {
            let cfg = resolve_auto_sized_config(profile(gib, cpus), empty);
            assert_eq!(
                cfg.gear2_max_result_bytes,
                expected_mib * MIB as usize,
                "tier {gib}GiB/{cpus}c expected {expected_mib} MiB result cap"
            );
            assert!(
                cfg.worst_case_combined_duckdb_and_result_mib() <= cfg.profile.memory_mib(),
                "tier {gib}GiB/{cpus}c combined DuckDB + result bytes ({} MiB) exceeded container RAM ({} MiB)",
                cfg.worst_case_combined_duckdb_and_result_mib(),
                cfg.profile.memory_mib()
            );
            assert!(
                cfg.worst_case_total_budgeted_mib() <= cfg.profile.memory_mib(),
                "tier {gib}GiB/{cpus}c total budgeted memory ({} MiB) exceeded container RAM ({} MiB)",
                cfg.worst_case_total_budgeted_mib(),
                cfg.profile.memory_mib()
            );
        }

        // Verify explicit env overrides including `"0"` (unlimited).
        let mut env = HashMap::new();
        env.insert("NANO_OCSF_GEAR2_MAX_RESULT_BYTES", "96MB".to_string());
        let cfg_96 = resolve_auto_sized_config(profile(4, 4), |k| env.get(k).cloned());
        assert_eq!(cfg_96.gear2_max_result_bytes, 96 * MIB as usize);

        env.insert("NANO_OCSF_GEAR2_MAX_RESULT_BYTES", "0".to_string());
        let cfg_zero = resolve_auto_sized_config(profile(4, 4), |k| env.get(k).cloned());
        assert_eq!(cfg_zero.gear2_max_result_bytes, 0);
    }

    #[test]
    fn rc12_parquet_export_memory_limit_scales_with_budget_and_overrides() {
        let empty = |_: &str| None;

        // Tier scaling: <=2.5 GiB -> 256MB, 4 GiB -> 512MB, 8 GiB -> 1024MB, 16 GiB -> 1536MB, 32 GiB -> 2048MB.
        for (gib, expected_mib) in [
            (2u64, 256u64),
            (4, 512),
            (8, 1024),
            (16, 1536),
            (32, 2048),
        ] {
            let got = resolve_parquet_export_memory_limit_mib(profile(gib, 4), empty);
            assert_eq!(
                got, expected_mib,
                "tier {gib}GiB expected {expected_mib} MiB Parquet export limit, got {got}"
            );
        }

        // `NANO_OCSF_MEMORY_BUDGET_BYTES` scales the export limit downward within container RAM,
        // while NEVER allowing a larger env budget to exceed the container's physical/cgroup RAM.
        let mut env = HashMap::new();
        env.insert(
            "NANO_OCSF_MEMORY_BUDGET_BYTES",
            (4 * 1024 * 1024 * 1024u64).to_string(),
        );
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(16, 4), |k| env.get(k).cloned()),
            512
        );
        env.insert(
            "NANO_OCSF_MEMORY_BUDGET_BYTES",
            (8 * 1024 * 1024 * 1024u64).to_string(),
        );
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(2, 2), |k| env.get(k).cloned()),
            256
        );

        // Explicit `NANO_OCSF_PARQUET_EXPORT_MEMORY_MB` wins (plain integer MiB and human string).
        env.insert("NANO_OCSF_PARQUET_EXPORT_MEMORY_MB", "768".to_string());
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(2, 2), |k| env.get(k).cloned()),
            768
        );
        env.insert("NANO_OCSF_PARQUET_EXPORT_MEMORY_MB", "1536MB".to_string());
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(2, 2), |k| env.get(k).cloned()),
            1536
        );
        // Bounds clamped safely to [64, 16384] MiB.
        env.insert("NANO_OCSF_PARQUET_EXPORT_MEMORY_MB", "16".to_string());
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(2, 2), |k| env.get(k).cloned()),
            64
        );
        // P3 #13: Unitless float (e.g. "512.5") is interpreted as MiB, NOT bytes!
        env.insert("NANO_OCSF_PARQUET_EXPORT_MEMORY_MB", "512.5".to_string());
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(2, 2), |k| env.get(k).cloned()),
            513
        );
        // Zero falls through to container-scaled default (never clamps to 64 via byte fallback).
        env.insert("NANO_OCSF_PARQUET_EXPORT_MEMORY_MB", "0".to_string());
        assert_eq!(
            resolve_parquet_export_memory_limit_mib(profile(8, 4), |k| env.get(k).cloned()),
            1024
        );
    }

    #[test]
    fn astra_p2_10_sub_gib_and_transition_budget_invariants() {
        let empty = |_: &str| None;

        // Every sub-1 GiB budget (256 MiB .. 1023 MiB) AND every tier transition boundary
        // across 1..=60 vCPUs must NEVER overcommit the container or its 60% DuckDB budget!
        let sub_gib_mibs = [256u64, 384, 512, 513, 640, 768, 800, 896, 1023];
        for mem_mib in sub_gib_mibs {
            for cpus in [1usize, 2, 4, 8, 16, 60] {
                let prof = ContainerResourceProfile {
                    memory_bytes: mem_mib * MIB,
                    memory_from_cgroup: true,
                    effective_cpus: cpus,
                    cpus_from_cgroup: false,
                };
                assert_eq!(prof.memory_mib(), mem_mib);
                let cfg = resolve_auto_sized_config(prof, empty);
                let sixty_pct = mem_mib * 60 / 100;
                assert!(
                    cfg.worst_case_combined_duckdb_mib() <= sixty_pct,
                    "sub-GiB ({mem_mib} MiB, {cpus} vCPU): combined DuckDB {} MiB > 60% ({sixty_pct} MiB); cfg={cfg:?}",
                    cfg.worst_case_combined_duckdb_mib()
                );
                assert!(
                    cfg.worst_case_combined_federated_duckdb_mib() <= sixty_pct,
                    "sub-GiB ({mem_mib} MiB, {cpus} vCPU): split federated DuckDB {} MiB > 60% ({sixty_pct} MiB); cfg={cfg:?}",
                    cfg.worst_case_combined_federated_duckdb_mib()
                );
                assert_eq!(
                    cfg.worst_case_combined_federated_duckdb_mib(),
                    cfg.worst_case_combined_duckdb_mib(),
                    "sub-GiB ({mem_mib} MiB, {cpus} vCPU): split federated executors must charge against the exact same slot budget"
                );
                assert!(
                    cfg.worst_case_total_budgeted_mib() <= sixty_pct,
                    "sub-GiB ({mem_mib} MiB, {cpus} vCPU): total budgeted (DuckDB+result+caches) {} MiB > 60% ({sixty_pct} MiB); cfg={cfg:?}",
                    cfg.worst_case_total_budgeted_mib()
                );
                assert!(
                    cfg.worst_case_total_budgeted_mib() <= mem_mib,
                    "sub-GiB ({mem_mib} MiB, {cpus} vCPU): total budgeted {} MiB > container RAM",
                    cfg.worst_case_total_budgeted_mib()
                );
            }
        }

        // Transition boundaries across 1 GiB .. 256 GiB:
        let transitions = [
            1_024u64, 1_536, 1_537, 2_048, 2_560, 2_561, 4_096, 5_120, 5_121, 8_192, 10_240,
            10_241, 16_384, 32_768, 40_960, 40_961, 65_536, 81_920, 81_921, 131_072, 163_840,
            163_841, 262_144,
        ];
        for mem_mib in transitions {
            for cpus in [1usize, 2, 4, 8, 16, 60] {
                let prof = ContainerResourceProfile {
                    memory_bytes: mem_mib * MIB,
                    memory_from_cgroup: true,
                    effective_cpus: cpus,
                    cpus_from_cgroup: false,
                };
                let cfg = resolve_auto_sized_config(prof, empty);
                let sixty_pct = mem_mib * 60 / 100;
                assert!(
                    cfg.worst_case_combined_duckdb_mib() <= sixty_pct,
                    "({mem_mib} MiB, {cpus} vCPU): combined DuckDB {} MiB > 60% ({sixty_pct} MiB)",
                    cfg.worst_case_combined_duckdb_mib()
                );
                assert!(
                    cfg.worst_case_total_budgeted_mib() <= mem_mib,
                    "({mem_mib} MiB, {cpus} vCPU): total budgeted {} MiB > container RAM {mem_mib} MiB",
                    cfg.worst_case_total_budgeted_mib()
                );
            }
        }
    }

    #[test]
    fn astra_p2_08_unified_gear2_max_result_bytes_parser() {
        let default = 64 * MIB as usize;
        assert_eq!(parse_gear2_max_result_bytes_setting(None, default), Ok(default));
        assert_eq!(parse_gear2_max_result_bytes_setting(Some(""), default), Ok(default));
        assert_eq!(parse_gear2_max_result_bytes_setting(Some("auto"), default), Ok(default));
        assert_eq!(parse_gear2_max_result_bytes_setting(Some(" AUTO "), default), Ok(default));
        assert_eq!(parse_gear2_max_result_bytes_setting(Some("0"), default), Ok(0));
        assert_eq!(
            parse_gear2_max_result_bytes_setting(Some("96MB"), default),
            Ok(96 * MIB as usize)
        );
        assert_eq!(
            parse_gear2_max_result_bytes_setting(Some("128MiB"), default),
            Ok(128 * MIB as usize)
        );
        assert_eq!(
            parse_gear2_max_result_bytes_setting(Some("67108864"), default),
            Ok(67_108_864)
        );
        assert!(
            parse_gear2_max_result_bytes_setting(Some("not-a-size"), default).is_err(),
            "invalid explicit byte cap must return Err so callers can warn/report"
        );
    }

    #[test]
    fn r3_11_gear1_agg_heap_per_query_and_global_pool_sizing_and_overrides() {
        let empty = |_: &str| None;
        const MIB_U: usize = MIB as usize;
        const GIB_U: usize = GIB as usize;

        for (gib, exp_per_query, exp_global) in [
            (2u64, 64 * MIB_U, 512 * MIB_U),
            (4, 64 * MIB_U, GIB_U),
            (16, 256 * MIB_U, 4 * GIB_U),
            (32, 512 * MIB_U, 8 * GIB_U),
            (64, 512 * MIB_U, 8 * GIB_U),
            (128, 512 * MIB_U, 8 * GIB_U),
        ] {
            let cfg = resolve_auto_sized_config(profile(gib, 16), empty);
            assert_eq!(
                cfg.gear1_agg_max_heap_bytes, exp_per_query,
                "{gib} GiB per-query Gear-1 agg cap mismatch"
            );
            assert_eq!(
                cfg.gear1_agg_global_max_heap_bytes, exp_global,
                "{gib} GiB global Gear-1 agg pool cap mismatch"
            );
        }

        // Explicit env overrides (human strings, raw bytes, "auto", clamping).
        let b64 = nano_budget::RuntimeResourceBudget::for_testing(64 * GIB, 32);
        let mut env = HashMap::new();
        env.insert(GEAR1_AGG_MAX_HEAP_BYTES_ENV, "128MB".to_string());
        env.insert(GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV, "2GB".to_string());
        assert_eq!(
            resolve_gear1_agg_max_heap_bytes(&b64, |k| env.get(k).cloned()),
            128 * MIB_U
        );
        assert_eq!(
            resolve_gear1_agg_global_max_heap_bytes(&b64, |k| env.get(k).cloned()),
            2 * GIB_U
        );

        env.insert(GEAR1_AGG_MAX_HEAP_BYTES_ENV, "auto".to_string());
        env.insert(GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV, " AUTO ".to_string());
        assert_eq!(
            resolve_gear1_agg_max_heap_bytes(&b64, |k| env.get(k).cloned()),
            512 * MIB_U
        );
        assert_eq!(
            resolve_gear1_agg_global_max_heap_bytes(&b64, |k| env.get(k).cloned()),
            8 * GIB_U
        );

        // Floor and ceiling clamps on explicit overrides.
        env.insert(GEAR1_AGG_MAX_HEAP_BYTES_ENV, "1024".to_string());
        env.insert(GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV, "1024".to_string());
        assert_eq!(
            resolve_gear1_agg_max_heap_bytes(&b64, |k| env.get(k).cloned()),
            MIN_GEAR1_AGG_HEAP_BYTES
        );
        assert_eq!(
            resolve_gear1_agg_global_max_heap_bytes(&b64, |k| env.get(k).cloned()),
            MIN_GEAR1_AGG_HEAP_BYTES
        );
    }

    #[test]
    fn p3_7_gear1_agg_per_query_clamped_to_global_pool_on_misconfiguration() {
        const MIB_U: usize = MIB as usize;
        const GIB_U: usize = GIB as usize;

        // 1. Explicit per-query (2 GiB) > explicit global (512 MiB): per-query clamped to 512 MiB.
        let b64 = nano_budget::RuntimeResourceBudget::for_testing(64 * GIB, 32);
        let mut env = HashMap::new();
        env.insert(GEAR1_AGG_MAX_HEAP_BYTES_ENV, "2GB".to_string());
        env.insert(GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV, "512MB".to_string());
        let per = resolve_gear1_agg_max_heap_bytes(&b64, |k| env.get(k).cloned());
        let global = resolve_gear1_agg_global_max_heap_bytes(&b64, |k| env.get(k).cloned());
        assert_eq!(global, 512 * MIB_U);
        assert_eq!(per, 512 * MIB_U);
        assert!(per <= global);

        let cfg = resolve_auto_sized_config(profile(64, 32), |k| env.get(k).cloned());
        assert_eq!(cfg.gear1_agg_max_heap_bytes, 512 * MIB_U);
        assert_eq!(cfg.gear1_agg_global_max_heap_bytes, 512 * MIB_U);

        // 2. Explicit per-query (2 GiB) > auto global (1 GiB on 4 GiB container): clamped to 1 GiB.
        let b4 = nano_budget::RuntimeResourceBudget::for_testing(4 * GIB, 4);
        env.clear();
        env.insert(GEAR1_AGG_MAX_HEAP_BYTES_ENV, "2GB".to_string());
        assert_eq!(
            resolve_gear1_agg_global_max_heap_bytes(&b4, |k| env.get(k).cloned()),
            GIB_U
        );
        assert_eq!(
            resolve_gear1_agg_max_heap_bytes(&b4, |k| env.get(k).cloned()),
            GIB_U
        );

        // 3. Auto per-query (512 MiB on 32 GiB host) > explicit global (256 MiB): clamped to 256 MiB.
        let b32 = nano_budget::RuntimeResourceBudget::for_testing(32 * GIB, 16);
        env.clear();
        env.insert(GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV, "256MB".to_string());
        assert_eq!(
            resolve_gear1_agg_global_max_heap_bytes(&b32, |k| env.get(k).cloned()),
            256 * MIB_U
        );
        assert_eq!(
            resolve_gear1_agg_max_heap_bytes(&b32, |k| env.get(k).cloned()),
            256 * MIB_U
        );
    }

    #[test]
    fn rc4_raw_token_filter_cache_budget_explicitly_accounted() {
        let empty = |_: &str| None;
        const MIB_U: usize = MIB as usize;

        assert_eq!(auto_raw_token_filter_cache_bytes(512 * 1024), MIB_U);
        assert_eq!(auto_raw_token_filter_cache_bytes(96 * MIB_U), 48 * MIB_U);
        assert_eq!(auto_raw_token_filter_cache_bytes(192 * MIB_U), 96 * MIB_U);
        assert_eq!(auto_raw_token_filter_cache_bytes(256 * MIB_U), 128 * MIB_U);
        assert_eq!(auto_raw_token_filter_cache_bytes(512 * MIB_U), 128 * MIB_U);

        let p4 = resolve_auto_sized_config(profile(4, 4), empty);
        assert_eq!(p4.raw_token_filter_cache_bytes, 48 * MIB_U);
        let p8 = resolve_auto_sized_config(profile(8, 8), empty);
        assert_eq!(p8.raw_token_filter_cache_bytes, 96 * MIB_U);
        let p16 = resolve_auto_sized_config(profile(16, 16), empty);
        assert_eq!(p16.raw_token_filter_cache_bytes, 128 * MIB_U);
        let p64 = resolve_auto_sized_config(profile(64, 32), empty);
        assert_eq!(p64.raw_token_filter_cache_bytes, 128 * MIB_U);

        // Verify worst_case_total_budgeted_mib includes raw_token_filter_cache_bytes and behavior_ledger_budget.
        let expected_p4 = p4.worst_case_combined_duckdb_and_result_mib()
            + (p4.reader_cache_max_bytes as u64).div_ceil(MIB)
            + (p4.stripe_filter_cache_bytes as u64).div_ceil(MIB)
            + (p4.raw_token_filter_cache_bytes as u64).div_ceil(MIB)
            + (p4.behavior_ledger_budget.total_ram_bytes as u64).div_ceil(MIB);
        assert_eq!(p4.worst_case_total_budgeted_mib(), expected_p4);
    }

    #[test]
    fn behavior_ledger_budget_auto_sizing_and_clamped_overrides() {
        let empty = |_: &str| None;
        const MIB_U: usize = MIB as usize;

        let p4 = resolve_auto_sized_config(profile(4, 2), empty);
        assert_eq!(p4.behavior_ledger_budget.total_ram_bytes, 48 * MIB_U);
        assert_eq!(p4.behavior_ledger_budget.hot_profiles_bytes, 12 * MIB_U);
        assert_eq!(p4.behavior_ledger_budget.route_hll_capacity, 1_024);
        assert_eq!(p4.behavior_ledger_budget.reducer_bytes, 12 * MIB_U);
        assert_eq!(p4.behavior_ledger_budget.disk_cap_bytes, 256 * MIB);

        let p6 = resolve_auto_sized_config(profile(6, 4), empty);
        assert_eq!(p6.behavior_ledger_budget.total_ram_bytes, 96 * MIB_U);
        assert_eq!(p6.behavior_ledger_budget.hot_profiles_bytes, 24 * MIB_U);
        assert_eq!(p6.behavior_ledger_budget.route_hll_capacity, 4_096);
        assert_eq!(p6.behavior_ledger_budget.reducer_bytes, 24 * MIB_U);
        assert_eq!(p6.behavior_ledger_budget.disk_cap_bytes, 256 * MIB);

        let p32 = resolve_auto_sized_config(profile(32, 16), empty);
        assert_eq!(p32.behavior_ledger_budget.total_ram_bytes, 256 * MIB_U);
        assert_eq!(p32.behavior_ledger_budget.route_hll_capacity, 32_768);

        // Explicit env overrides clamp safely inside 25% of container RAM.
        let mut env = HashMap::new();
        env.insert(BEHAVIOR_LEDGER_MAX_RAM_BYTES_ENV, "2GB".to_string());
        env.insert(BEHAVIOR_LEDGER_MAX_DISK_BYTES_ENV, "512MB".to_string());
        env.insert(BEHAVIOR_LEDGER_ROUTE_HLL_CAP_ENV, "2048".to_string());
        let clamped_4g = resolve_auto_sized_config(profile(4, 2), |k| env.get(k).cloned());
        assert_eq!(clamped_4g.behavior_ledger_budget.total_ram_bytes, 1024 * MIB_U);
        assert_eq!(clamped_4g.behavior_ledger_budget.disk_cap_bytes, 512 * MIB);
        assert_eq!(clamped_4g.behavior_ledger_budget.route_hll_capacity, 2_048);
    }
}
