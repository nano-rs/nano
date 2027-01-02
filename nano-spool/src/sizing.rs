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
//!   `HeavyLongHaul`) jointly inside `<= 60%` of container RAM AND enforces a unified whole-process
//!   budget across DuckDB arenas + Gear-2 result buffers + reader/filter caches + Continuous
//!   Behavior Ledger + process-wide Gear-1 aggregation pool (`<= 72%` of container RAM for
//!   `>= 1 GiB` containers, leaving `>= 28%` headroom for binary RSS, allocator fragmentation,
//!   Tokio runtime, PG/Valkey pools, RAM range cache, and Tier-0 signal drain buffers; `<= 60%`
//!   for sub-1 GiB containers; NAN-6194).
//! - Any environment variable that is unset, empty, or set to `"auto"` (case-insensitive)
//!   resolves automatically; explicit operator overrides are always respected verbatim.

use std::path::PathBuf;
use std::sync::OnceLock;

const MIB: u64 = nano_budget::MIB;
const MIN_EFFECTIVE_MEMORY_MIB: u64 = nano_budget::MIN_EFFECTIVE_MEMORY_MIB;
/// Priority 0 DuckDB gate caps at `min(max_concurrent_duckdb, 4)` by default (`lanes.rs`).
const DEFAULT_PRIORITY0_DUCKDB_CAP: usize = 4;
/// Whole-process auto-sizing budget ceiling for `>= 1 GiB` containers (`72%` of container RAM,
/// leaving `>= 28%` headroom for binary RSS, allocator fragmentation, Tokio runtime, PG/Valkey
/// pools, RAM range cache, and Tier-0 signal drain buffers; NAN-6194).
const WHOLE_PROCESS_BUDGET_PCT: u64 = 72;
/// Tighter whole-process auto-sizing budget ceiling for sub-1 GiB (`256..1023 MiB`) containers
/// (`60%` of container RAM; P2-10).
const SUB_GIB_WHOLE_PROCESS_BUDGET_PCT: u64 = 60;
/// Joint DuckDB buffer-pool ceiling across Interactive + Priority-0 + HeavyLongHaul (`60%` RAM).
const JOINT_DUCKDB_BUDGET_PCT: u64 = 60;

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
    /// default `min(clamp(ram / 64, 64 MiB, 512 MiB), gear1_agg_global_max_heap_bytes)`).
    pub gear1_agg_max_heap_bytes: usize,
    /// Process-wide Gear-1 pure-Rust aggregation heap-byte pool cap across all concurrent queries
    /// (`NANO_GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES`, default `clamp(ram / 8, 32 MiB, 4 GiB)`, R3-11 / NAN-6194).
    pub gear1_agg_global_max_heap_bytes: usize,
    /// Cgroup-scaled memory, route-HLL, reducer, and disk budget for the Continuous Behavior Ledger
    /// (`NANO_BEHAVIOR_LEDGER_MAX_RAM_BYTES`, `NANO_BEHAVIOR_LEDGER_MAX_DISK_BYTES`).
    pub behavior_ledger_budget: nano_budget::BehaviorLedgerBudget,
    /// Cgroup-scaled byte & concurrency budget for Phase 1e / local `.bhd` (`OCSFBHD1`) micro-batch
    /// downloading, decoding, and folding (`NANO_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES`,
    /// `NANO_BEHAVIOR_DELTA_FOLD_DECODED_BYTES`; `NAN-6246`), accounted inside
    /// [`Self::worst_case_total_budgeted_mib()`].
    pub behavior_delta_fold_budget: nano_budget::BehaviorDeltaFoldBudget,
    /// Global byte ceiling for the live ingest `SourceShapeCatalog` (`NANO_SHAPE_CATALOG_MAX_BYTES`;
    /// `NAN-6207`), accounted inside [`Self::worst_case_total_budgeted_mib()`].
    pub shape_catalog_max_bytes: usize,
    /// Parser YAML of staged drafts waiting for review, all tenants together (`NAN-6309`),
    /// accounted inside [`Self::worst_case_total_budgeted_mib()`].
    pub staged_drafts_max_bytes: usize,
    /// Search-side mirrored in-memory hot-tail cap (`NANO_HOT_TAIL_SEARCH_MAX_BYTES`; `0` when
    /// `NANO_HOT_TAIL_ENABLED=false`), accounted inside [`Self::worst_case_total_budgeted_mib()`]
    /// (`NAN-6224`, Fable P2-2).
    pub hot_tail_search_max_bytes: usize,
    /// Ingest-side bounded in-memory hot-tail ring cap (`NANO_HOT_TAIL_MAX_BYTES`; `0` when
    /// `NANO_HOT_TAIL_ENABLED=false`), accounted jointly with `hot_tail_search_max_bytes` inside
    /// [`Self::worst_case_total_budgeted_mib()`] (`NAN-6247`).
    pub hot_tail_ingest_max_bytes: usize,
    /// Process-wide ceiling for thread-local reusable `ZSTD_CCtx` / `ZSTD_DCtx` contexts in
    /// `storage::zstd_pool` (`clamp(ram / 128, 4 MiB, 256 MiB)`), accounted inside
    /// [`Self::worst_case_total_budgeted_mib()`] (`NAN-6232`, Fable P2-1).
    pub zstd_pool_max_bytes: usize,
    /// Worst-case RAM ceiling for the cross-batch sharded IPinfo lookup cache (`~304 B/entry`),
    /// accounted inside [`Self::worst_case_total_budgeted_mib()`] (`NAN-6234`, Fable P1-1).
    pub ipinfo_cache_max_bytes: usize,
    /// Worst-case combined RAM ceiling across BOTH sharded prevalence lookup caches (hot RAM
    /// accelerator + `.prev` disk lookup cache, `~88 B/entry` each) plus the `BinaryFuse8` RAM
    /// negative pre-filter, accounted inside [`Self::worst_case_total_budgeted_mib()`] (`NAN-6234`).
    pub prevalence_lookup_cache_max_bytes: usize,
    /// Worst-case `SkeletonRefZstd` encoder scratch RAM ceiling derived from
    /// [`crate::storage::skeleton_ref::estimate_worst_case_encoder_scratch_bytes_for_chunk`]
    /// (`NAN-6528` / `NAN-6530`), accounted inside [`Self::worst_case_total_budgeted_mib()`].
    pub skeleton_ref_scratch_max_bytes: usize,
    /// Upper per-bucket row ceiling for adaptive live ingest flushing (`65_536` / `131_072` / `262_144`).
    pub ingest_max_adaptive_flush_rows: usize,
    /// Effective upper periodic flush interval ceiling (seconds) for adaptive live ingest flushing:
    /// `15s` when Hot Tail is disabled; cgroup-RAM-scaled `15..=60s` bounded by Hot Tail
    /// `grace_secs` when `NANO_HOT_TAIL_ENABLED=true` (`NAN-6247`).
    pub ingest_hot_tail_max_adaptive_flush_secs: u64,
    /// Cgroup-scaled Multi-VM compactor uncompressed raw-wire byte cap per merge batch
    /// (`32 MiB..=768 MiB`, `NAN-6247`).
    pub compactor_max_batch_raw_bytes: u64,
    /// Cgroup-scaled Multi-VM compactor compressed wire-byte cap per merge batch (`16 MiB..=192 MiB`).
    pub compactor_max_batch_wire_bytes: u64,
    /// Cgroup-scaled Multi-VM compactor row cap per merge batch (`131_072` / `262_144` / `524_288`).
    pub compactor_max_batch_rows: usize,
    /// Cgroup-scaled L1->L2 compaction segment threshold (`4` on `<= 8 GiB`, `8` on `> 8 GiB`).
    pub compactor_l2_compact_threshold: usize,
    /// Cgroup-scaled per-active-worker decoded wire-byte ceiling for Multi-VM compaction
    /// (`NAN-6247`).
    pub compactor_max_decoded_wire_bytes: u64,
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
    /// + Continuous Behavior Ledger RAM budget + process-wide Gear-1 aggregation heap pool
    /// (NAN-6194).
    pub fn worst_case_total_budgeted_mib(&self) -> u64 {
        let hot_tail_effective_bytes = self
            .hot_tail_search_max_bytes
            .max(self.hot_tail_ingest_max_bytes);
        let fixed_mib = fixed_subsystem_budget_mib(
            self.reader_cache_max_bytes,
            self.stripe_filter_cache_bytes,
            self.raw_token_filter_cache_bytes,
            self.behavior_ledger_budget.total_ram_bytes,
            self.behavior_delta_fold_budget.total_working_ram_bytes(),
            self.gear1_agg_global_max_heap_bytes,
            self.shape_catalog_max_bytes,
            self.staged_drafts_max_bytes,
            hot_tail_effective_bytes,
            self.zstd_pool_max_bytes,
            self.ipinfo_cache_max_bytes,
            self.prevalence_lookup_cache_max_bytes,
            self.skeleton_ref_scratch_max_bytes,
            sql_parser_budget_bytes(self.profile.memory_mib()),
        );
        self.worst_case_combined_duckdb_and_result_mib()
            .saturating_add(fixed_mib)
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

#[inline]
#[allow(clippy::too_many_arguments)]
fn fixed_subsystem_budget_mib(
    reader_cache_max_bytes: usize,
    stripe_filter_cache_bytes: usize,
    raw_token_filter_cache_bytes: usize,
    behavior_ledger_ram_bytes: usize,
    behavior_delta_fold_ram_bytes: usize,
    gear1_agg_global_max_heap_bytes: usize,
    shape_catalog_max_bytes: usize,
    staged_drafts_max_bytes: usize,
    hot_tail_search_max_bytes: usize,
    zstd_pool_max_bytes: usize,
    ipinfo_cache_max_bytes: usize,
    prevalence_lookup_cache_max_bytes: usize,
    skeleton_ref_scratch_max_bytes: usize,
    sql_parser_bytes: usize,
) -> u64 {
    (reader_cache_max_bytes as u64)
        .div_ceil(MIB)
        .saturating_add((stripe_filter_cache_bytes as u64).div_ceil(MIB))
        .saturating_add((raw_token_filter_cache_bytes as u64).div_ceil(MIB))
        .saturating_add((behavior_ledger_ram_bytes as u64).div_ceil(MIB))
        .saturating_add((behavior_delta_fold_ram_bytes as u64).div_ceil(MIB))
        .saturating_add((gear1_agg_global_max_heap_bytes as u64).div_ceil(MIB))
        .saturating_add((shape_catalog_max_bytes as u64).div_ceil(MIB))
        .saturating_add((staged_drafts_max_bytes as u64).div_ceil(MIB))
        .saturating_add((hot_tail_search_max_bytes as u64).div_ceil(MIB))
        .saturating_add((zstd_pool_max_bytes as u64).div_ceil(MIB))
        .saturating_add((ipinfo_cache_max_bytes as u64).div_ceil(MIB))
        .saturating_add((prevalence_lookup_cache_max_bytes as u64).div_ceil(MIB))
        .saturating_add((skeleton_ref_scratch_max_bytes as u64).div_ceil(MIB))
        .saturating_add((sql_parser_bytes as u64).div_ceil(MIB))
}

/// Cgroup-scaled worst-case `SkeletonRefZstd` encoder scratch memory estimate (bytes) derived from
/// [`crate::storage::skeleton_ref::estimate_worst_case_encoder_scratch_bytes_for_chunk`]
/// (`NAN-6528` / `NAN-6530`), matching the runtime chunk cap enforced by `writer.rs`.
pub fn auto_skeleton_ref_scratch_max_bytes(mem_mib: u64) -> usize {
    let (cfg, max_chunk_bytes, max_rows) =
        crate::storage::skeleton_ref::config_for_memory_mib(mem_mib, 9);
    crate::storage::skeleton_ref::estimate_worst_case_encoder_scratch_bytes_for_chunk(
        max_rows,
        &cfg,
        max_chunk_bytes,
    )
}

/// DuckDB `memory_limit` (MiB) of the connection that only parses caller SQL
/// ([`crate::query::sql_ast`]). 6 MiB is enough for a list of 2,000 values.
pub fn sql_parser_arena_mib(mem_mib: u64) -> u64 {
    match mem_mib {
        0..=511 => 4,
        512..=2048 => 6,
        _ => 8,
    }
}

/// Words, values and symbols the SQL parser accepts. It needs about 2.4 KiB for each, nearly all
/// of it outside the memory limit of its connection. A list of 1,500 values has 3,000.
pub fn sql_parser_max_tokens(mem_mib: u64) -> usize {
    match mem_mib {
        0..=511 => 3_300,
        512..=1_536 => 5_000,
        _ => 10_000,
    }
}

/// The most the one SQL parser holds: 24 MiB was measured as the growth of the whole process for
/// the worst query of 10,000 tokens (`SELECT a,a,a…`), whether it is refused or not.
fn sql_parser_budget_bytes(mem_mib: u64) -> usize {
    let mib = match sql_parser_max_tokens(mem_mib) {
        0..=3_300 => 8,
        3_301..=5_000 => 12,
        _ => 24,
    };
    mib * MIB as usize
}

#[inline]
fn auto_shape_catalog_max_bytes(mem_mib: u64) -> usize {
    let mib = if mem_mib < 1_024 {
        2
    } else if mem_mib <= 2_560 {
        8
    } else if mem_mib <= 5_120 {
        16
    } else {
        32
    };
    (mib as usize).saturating_mul(MIB as usize)
}

/// The least memory staged parser drafts get; the only part reserved before the DuckDB slots.
const MIN_STAGED_DRAFTS_BYTES: usize = MIB as usize;

/// `1/256` of memory, at most `128 MiB`, but only what the rest of the plan leaves free: drafts
/// never cost a DuckDB slot.
#[inline]
fn auto_staged_drafts_max_bytes(mem_mib: u64, free_mib: u64) -> usize {
    ((mem_mib / 256).min(128).min(free_mib) as usize)
        .saturating_mul(MIB as usize)
        .max(MIN_STAGED_DRAFTS_BYTES)
}

#[inline]
fn whole_process_budget_cap_mib(mem_mib: u64) -> u64 {
    let pct = if mem_mib < 1_024 {
        SUB_GIB_WHOLE_PROCESS_BUDGET_PCT
    } else {
        WHOLE_PROCESS_BUDGET_PCT
    };
    mem_mib.saturating_mul(pct) / 100
}

fn auto_duckdb_memory_limit_mib(mem_mib: u64) -> u64 {
    if mem_mib < 1_024 {
        // P2-10 + NAN-6194: Scale proportionally on sub-1 GiB containers (256..1023 MiB, 8% RAM
        // in 8 MiB steps) so DuckDB + result + caches + behavior ledger + Gear-1 global pool stay
        // strictly inside the 60% sub-GiB container budget.
        ((mem_mib.saturating_mul(8) / 100) / 8 * 8).clamp(16, 128)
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
        // P2-10 + L1-P1-5 + NAN-6194: Scale heavy slot proportionally on sub-1 GiB budgets
        // (11% of RAM, 8 MiB steps) so whole-process budgeted memory stays strictly <= 60% RAM.
        return ((mem_mib.saturating_mul(11) / 100) / 8 * 8).clamp(16, 128);
    }
    // Allocate 16% of container RAM TOTAL across all heavy slots (not per connection!),
    // snapped to clean 64 MiB steps and bounded 128 MB ..= 6 GB per connection so heavy slots
    // leave room for Interactive + P0 + Gear-2 results + caches + Gear-1 global pool inside 72%.
    let heavy_total_mib = (mem_mib.saturating_mul(16) / 100).max(128);
    let per_slot = (heavy_total_mib / (max_heavy.max(1) as u64)).clamp(128, 6_144);
    let snapped = (per_slot / 64) * 64;
    snapped.max(128)
}

/// Fit auto-sized `(max_heavy, per_conn_mib, bg_mib)` so that even the minimum concurrency
/// configuration (`1` Interactive + `1` Priority-0 + `max_heavy` HeavyLongHaul) plus Gear-2
/// result buffers and all non-DuckDB fixed auto-sized budgets (`reader_cache`, `stripe_filter`,
/// `raw_token_filter`, `behavior_ledger`, `gear1_agg_global`) strictly fits inside both
/// [`whole_process_budget_cap_mib`] and `60%` DuckDB-only RAM (NAN-6194).
fn fit_auto_duckdb_slots_to_budget(
    mem_mib: u64,
    cpus: usize,
    auto_fixed_mib: u64,
    auto_result_per_slot_mib: u64,
) -> (usize, u64, u64) {
    let whole_cap_mib = whole_process_budget_cap_mib(mem_mib);
    let duckdb_only_cap_mib = mem_mib.saturating_mul(JOINT_DUCKDB_BUDGET_PCT) / 100;
    let rem_dr_mib = whole_cap_mib.saturating_sub(auto_fixed_mib);

    let mut max_heavy = auto_max_heavy_duckdb(mem_mib, cpus);
    let mut per_conn_mib = auto_duckdb_memory_limit_mib(mem_mib);
    let mut bg_mib = auto_bg_duckdb_memory_limit_mib(mem_mib, max_heavy);

    let min_duck_cap = |mh: usize| -> u64 {
        let min_slots = 2u64.saturating_add(mh as u64);
        let min_results = min_slots.saturating_mul(auto_result_per_slot_mib);
        duckdb_only_cap_mib.min(rem_dr_mib.saturating_sub(min_results))
    };

    // At tier transition cliffs (e.g. 1,024 / 1,537 / 2,561 MiB), first shed excess auto heavy
    // slots, then proportionally trim auto slot memory in clean even steps (`>= 16 MiB` so split
    // federated executors always preserve `outer_mib + cold_mib == slot_mib`).
    while max_heavy > 1
        && 2u64
            .saturating_mul(per_conn_mib)
            .saturating_add((max_heavy as u64).saturating_mul(bg_mib))
            > min_duck_cap(max_heavy)
    {
        max_heavy -= 1;
        bg_mib = auto_bg_duckdb_memory_limit_mib(mem_mib, max_heavy);
    }

    let cap_mib = min_duck_cap(max_heavy);
    let min_floor = MIN_SPLIT_DUCKDB_EXECUTOR_MIB * 2;
    let cur = 2u64
        .saturating_mul(per_conn_mib)
        .saturating_add((max_heavy as u64).saturating_mul(bg_mib));
    if cur > cap_mib && cur > 0 {
        let step: u64 = if mem_mib < 1_024 { 8 } else { 16 };
        let scaled_per = (per_conn_mib.saturating_mul(cap_mib) / cur / step) * step;
        let mut new_per = scaled_per.clamp(min_floor, per_conn_mib.max(min_floor));
        let rem_for_bg = cap_mib.saturating_sub(2u64.saturating_mul(new_per));
        let scaled_bg = (rem_for_bg / (max_heavy as u64) / step) * step;
        let mut new_bg = scaled_bg.clamp(min_floor, bg_mib.max(min_floor));
        while 2u64
            .saturating_mul(new_per)
            .saturating_add((max_heavy as u64).saturating_mul(new_bg))
            > cap_mib
            && (new_bg > min_floor || new_per > min_floor)
        {
            if new_bg >= new_per && new_bg > min_floor {
                new_bg = new_bg.saturating_sub(step).max(min_floor);
            } else if new_per > min_floor {
                new_per = new_per.saturating_sub(step).max(min_floor);
            } else {
                break;
            }
        }
        per_conn_mib = new_per;
        bg_mib = new_bg;
    }

    (max_heavy, per_conn_mib, bg_mib)
}

/// Fit auto-sized background DuckDB slot memory when `NANO_OCSF_MAX_HEAVY_DUCKDB` is explicitly
/// pinned to a count different from `fitted_max_heavy`, capping `auto_bg_duckdb_memory_limit_mib`
/// into the remaining whole-process budget without collapsing `fitted_per_conn_mib` (NAN-6194).
fn fit_auto_bg_for_explicit_heavy(
    mem_mib: u64,
    max_heavy: usize,
    fitted_per_conn_mib: u64,
    auto_fixed_mib: u64,
    auto_result_per_slot_mib: u64,
) -> u64 {
    let raw_bg = auto_bg_duckdb_memory_limit_mib(mem_mib, max_heavy);
    let whole_cap_mib = whole_process_budget_cap_mib(mem_mib);
    let duckdb_only_cap_mib = mem_mib.saturating_mul(JOINT_DUCKDB_BUDGET_PCT) / 100;
    let rem_dr_mib = whole_cap_mib.saturating_sub(auto_fixed_mib);
    let min_slots = 2u64.saturating_add(max_heavy as u64);
    let min_results = min_slots.saturating_mul(auto_result_per_slot_mib);
    let min_duck_cap = duckdb_only_cap_mib.min(rem_dr_mib.saturating_sub(min_results));
    let rem_for_heavy = min_duck_cap.saturating_sub(2u64.saturating_mul(fitted_per_conn_mib));
    let min_floor = MIN_SPLIT_DUCKDB_EXECUTOR_MIB * 2;
    let step: u64 = if mem_mib < 1_024 { 8 } else { 16 };
    let capped_per_heavy = (rem_for_heavy / (max_heavy.max(1) as u64) / step) * step;
    raw_bg.min(capped_per_heavy).max(min_floor)
}

/// Choose the largest Interactive DuckDB concurrency `n` in `1..=cpu_cap` such that:
/// 1. The joint DuckDB buffer-pool ceiling across Interactive (`n`), Priority 0 (`min(n, 4)`),
///    AND HeavyLongHaul (`max_heavy * bg_mem_mib`) fits strictly inside `60%` of container RAM.
/// 2. The whole-process budgeted total — DuckDB arenas + Gear-2 result buffers across all active
///    slots + `fixed_overhead_mib` (`reader_cache`, `stripe_filter`, `raw_token_filter`,
///    `behavior_ledger`, `gear1_agg_global`) — fits strictly inside [`whole_process_budget_cap_mib`]
///    (`<= 72%` for `>= 1 GiB`, `<= 60%` for `< 1 GiB`; NAN-6194).
fn auto_max_concurrent_duckdb(
    mem_mib: u64,
    cpus: usize,
    per_conn_mem_mib: u64,
    max_heavy: usize,
    bg_mem_mib: u64,
    result_per_slot_mib: u64,
    fixed_overhead_mib: u64,
) -> usize {
    if mem_mib < 1_024 {
        // P2-10: Sub-1 GiB containers keep 1 interactive + 1 P0 + 1 heavy slot so whole-process
        // budgeted memory stays strictly <= 60% regardless of host CPU count.
        return 1;
    }
    let duckdb_budget_mib = mem_mib.saturating_mul(JOINT_DUCKDB_BUDGET_PCT) / 100;
    let whole_budget_mib = whole_process_budget_cap_mib(mem_mib);
    let heavy_duckdb_mib = (max_heavy as u64).saturating_mul(bg_mem_mib);
    let per_slot = per_conn_mem_mib.max(MIN_SPLIT_DUCKDB_EXECUTOR_MIB * 2);
    let cpu_cap = cpus.clamp(1, 16);

    let mut best = 1usize;
    for n in 1..=cpu_cap {
        let p0 = n.min(DEFAULT_PRIORITY0_DUCKDB_CAP);
        let int_p0_slots = (n + p0) as u64;
        let total_duckdb_mib = int_p0_slots
            .saturating_mul(per_slot)
            .saturating_add(heavy_duckdb_mib);
        let total_slots = int_p0_slots.saturating_add(max_heavy as u64);
        let total_budgeted_mib = total_duckdb_mib
            .saturating_add(total_slots.saturating_mul(result_per_slot_mib))
            .saturating_add(fixed_overhead_mib);
        if total_duckdb_mib <= duckdb_budget_mib && total_budgeted_mib <= whole_budget_mib {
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
/// (`NANO_GEAR1_AGG_MAX_HEAP_BYTES`, default `min(clamp(ram / 64, 64 MiB, 512 MiB), global)`).
pub const GEAR1_AGG_MAX_HEAP_BYTES_ENV: &str = "NANO_GEAR1_AGG_MAX_HEAP_BYTES";
/// Environment variable overriding the process-wide Gear-1 aggregation heap-byte pool cap across
/// all concurrent queries (`NANO_GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES`, default
/// `clamp(ram / 8, 32 MiB, 4 GiB)`, R3-11 / NAN-6194).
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
///   (`min(clamp(ram / 64, 64 MiB, 512 MiB), gear1_agg_global_heap_budget_bytes())`).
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
///   (`min(clamp(ram / 64, 64 MiB, 512 MiB), gear1_agg_global_heap_budget_bytes())`).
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
/// from `budget` and environment (R3-11 / NAN-6194):
/// - Explicit `NANO_GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES` (human size like `"4GB"` or raw bytes,
///   clamped `1 MiB..=64 GiB`), ignoring empty / `"auto"`.
/// - Otherwise [`nano_budget::RuntimeResourceBudget::gear1_agg_global_heap_budget_bytes`]
///   (`clamp(ram / 8, 32 MiB, 4 GiB)`).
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

/// Optional explicit compressed micro-batch byte cap override for Phase 1e / local `.bhd` folding
/// (`NANO_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES`, clamped safely inside container RAM; `NAN-6246`).
pub const BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES_ENV: &str =
    "NANO_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES";
/// Optional explicit decoded heap-byte cap override for Phase 1e / local `.bhd` folding
/// (`NANO_BEHAVIOR_DELTA_FOLD_DECODED_BYTES`, clamped safely inside container RAM; `NAN-6246`).
pub const BEHAVIOR_DELTA_FOLD_DECODED_BYTES_ENV: &str = "NANO_BEHAVIOR_DELTA_FOLD_DECODED_BYTES";

const MIN_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES: usize = 256 * 1024;
const MAX_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES: usize = 128 * 1024 * 1024;
const MIN_BEHAVIOR_DELTA_FOLD_DECODED_BYTES: usize = 1024 * 1024;
const MAX_BEHAVIOR_DELTA_FOLD_DECODED_BYTES: usize = 1024 * 1024 * 1024;

/// Resolve the [`nano_budget::BehaviorDeltaFoldBudget`] from `budget` and environment overrides,
/// clamping overrides safely inside container RAM bounds so explicit env vars can never OOM
/// (`< 1 GiB`: `<= 2× auto`; `>= 1 GiB`: `compressed <= clamp(ram / 64, 1 MiB, 128 MiB)`,
/// `decoded <= clamp(ram / 16, 16 MiB, 1 GiB)`).
pub fn resolve_behavior_delta_fold_budget<F>(
    budget: &nano_budget::RuntimeResourceBudget,
    lookup: F,
) -> nano_budget::BehaviorDeltaFoldBudget
where
    F: Fn(&str) -> Option<String>,
{
    let base = budget.behavior_delta_fold_budget();
    let (compressed_ceiling, decoded_ceiling) = if budget.effective_memory_bytes < nano_budget::GIB {
        (
            base.max_compressed_bytes
                .saturating_mul(2)
                .clamp(MIB as usize, MAX_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES),
            base.max_decoded_bytes
                .saturating_mul(2)
                .clamp(4 * MIB as usize, MAX_BEHAVIOR_DELTA_FOLD_DECODED_BYTES),
        )
    } else {
        (
            usize::try_from(budget.effective_memory_bytes / 64)
                .unwrap_or(MAX_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES)
                .clamp(MIB as usize, MAX_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES),
            usize::try_from(budget.effective_memory_bytes / 16)
                .unwrap_or(MAX_BEHAVIOR_DELTA_FOLD_DECODED_BYTES)
                .clamp(16 * MIB as usize, MAX_BEHAVIOR_DELTA_FOLD_DECODED_BYTES),
        )
    };
    let max_compressed_bytes = lookup_non_auto(&lookup, BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES_ENV)
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.clamp(MIN_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES, compressed_ceiling))
        .unwrap_or(base.max_compressed_bytes);
    let max_decoded_bytes = lookup_non_auto(&lookup, BEHAVIOR_DELTA_FOLD_DECODED_BYTES_ENV)
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.clamp(MIN_BEHAVIOR_DELTA_FOLD_DECODED_BYTES, decoded_ceiling))
        .unwrap_or(base.max_decoded_bytes);
    nano_budget::BehaviorDeltaFoldBudget {
        max_compressed_bytes,
        max_decoded_bytes,
        max_files_per_batch: base.max_files_per_batch,
        io_concurrency: base.io_concurrency,
    }
}

/// Resolve the current process's cgroup-scaled [`nano_budget::BehaviorDeltaFoldBudget`].
pub fn resolved_behavior_delta_fold_budget() -> nano_budget::BehaviorDeltaFoldBudget {
    resolve_behavior_delta_fold_budget(nano_budget::RuntimeResourceBudget::detect(), |k| {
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
/// BOTH the joint `<= 60%` multi-gate DuckDB memory budget AND the unified whole-process budget
/// (`<= 72%` of container RAM for `>= 1 GiB`, `<= 60%` for `< 1 GiB`, jointly accounting for
/// DuckDB arenas + Gear-2 result buffers + reader/filter caches + Continuous Behavior Ledger +
/// process-wide Gear-1 aggregation pool; NAN-6194). Explicit operator values are honored verbatim.
pub fn resolve_auto_sized_config<F>(
    profile: ContainerResourceProfile,
    lookup: F,
) -> AutoSizedOcsfConfig
where
    F: Fn(&str) -> Option<String>,
{
    let mem_mib = profile.memory_mib();
    let cpus = profile.effective_cpus.max(1);
    let budget = nano_budget::RuntimeResourceBudget::for_testing(profile.memory_bytes, cpus);

    // 1. Resolve non-DuckDB fixed subsystem budgets and per-slot Gear-2 result cap FIRST so
    //    DuckDB slot memory and concurrency are jointly budgeted against the whole process.
    let mut auto_reader_bytes = auto_reader_cache_max_bytes(mem_mib);
    // The SQL parser gets its few MiB from the largest cache, so it never costs a DuckDB slot.
    // Below 1 GiB the cache is too small to share, and there is only one slot of each kind.
    if mem_mib >= 1_024 {
        auto_reader_bytes = auto_reader_bytes.saturating_sub(sql_parser_budget_bytes(mem_mib));
    } else if mem_mib < 512 {
        // The smallest plan has no spare memory: 1 MiB for the least staged drafts.
        auto_reader_bytes = auto_reader_bytes.saturating_sub(MIN_STAGED_DRAFTS_BYTES);
    }
    let reader_cache_max_bytes = lookup_non_auto(&lookup, "NANO_OCSF_READER_CACHE_MAX_BYTES")
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.max(64 * 1024))
        .unwrap_or(auto_reader_bytes);

    let auto_stripe_bytes = auto_stripe_filter_cache_bytes(mem_mib);
    let stripe_filter_cache_bytes = lookup_non_auto(&lookup, "NANO_OCSF_STRIPE_FILTER_CACHE_BYTES")
        .and_then(|s| parse_human_memory_bytes(&s))
        .map(|b| b.max(64 * 1024))
        .unwrap_or(auto_stripe_bytes);

    let auto_raw_token_bytes = auto_raw_token_filter_cache_bytes(auto_stripe_bytes);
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

    let auto_gear1_global_bytes = budget.gear1_agg_global_heap_budget_bytes();
    let auto_behavior_ledger_bytes = budget.behavior_ledger_budget().total_ram_bytes;
    let auto_behavior_delta_fold_bytes = budget
        .behavior_delta_fold_budget()
        .total_working_ram_bytes();
    let auto_shape_catalog_bytes = auto_shape_catalog_max_bytes(mem_mib);
    let shape_catalog_max_bytes = lookup_non_auto(
        &lookup,
        crate::ingest::shape_catalog::ENV_SHAPE_CATALOG_MAX_BYTES,
    )
    .and_then(|s| parse_human_memory_bytes(&s))
    .map(|b| {
        b.clamp(
            crate::ingest::shape_catalog::MIN_SHAPE_CATALOG_MAX_BYTES,
            crate::ingest::shape_catalog::MAX_SHAPE_CATALOG_MAX_BYTES,
        )
    })
    .unwrap_or(auto_shape_catalog_bytes);
    let gear1_agg_max_heap_bytes = resolve_gear1_agg_max_heap_bytes(&budget, &lookup);
    let gear1_agg_global_max_heap_bytes = resolve_gear1_agg_global_max_heap_bytes(&budget, &lookup);
    let behavior_ledger_budget = resolve_behavior_ledger_budget(&budget, &lookup);
    let behavior_delta_fold_budget = resolve_behavior_delta_fold_budget(&budget, &lookup);
    // Fable P2-2: Account search-side mirrored hot-tail RAM inside the whole-process budget
    // whenever `NANO_HOT_TAIL_ENABLED=true` (zero RAM penalty when disabled, fail-closed default).
    let hot_tail_cfg = crate::storage::hot_tail::HotTailConfig::from_budget_and_lookup(&budget, &lookup);
    let auto_hot_tail_search_bytes = if hot_tail_cfg.enabled {
        budget
            .hot_tail_search_max_bytes()
            .max(budget.hot_tail_ingest_max_bytes())
    } else {
        0
    };
    let hot_tail_search_max_bytes = if hot_tail_cfg.enabled {
        hot_tail_cfg.search_max_bytes
    } else {
        0
    };
    let hot_tail_ingest_max_bytes = if hot_tail_cfg.enabled {
        hot_tail_cfg.max_ring_bytes
    } else {
        0
    };
    let hot_tail_effective_bytes = hot_tail_search_max_bytes.max(hot_tail_ingest_max_bytes);
    let ingest_hot_tail_max_adaptive_flush_secs = if hot_tail_cfg.enabled {
        crate::storage::adaptive_flush::resolve_hot_tail_max_flush_secs(
            budget.ingest_hot_tail_max_adaptive_flush_secs(),
            hot_tail_cfg.grace_secs,
        )
    } else {
        crate::storage::adaptive_flush::ADAPTIVE_HIGH_FLUSH_SECS
    };
    let compactor_max_batch_raw_bytes = budget.compactor_max_batch_raw_bytes();
    let compactor_active_mem = crate::storage::catalog::compaction_active_mem_permits(
        budget.distributed_compactor_workers(),
    );
    let compactor_max_decoded_wire_bytes =
        crate::storage::catalog::resolve_compaction_max_decoded_wire_bytes(
            compactor_max_batch_raw_bytes,
            compactor_active_mem,
            profile.memory_bytes,
        );
    let zstd_pool_max_bytes =
        crate::storage::zstd_pool::process_retained_budget_bytes_for_mem_mib(mem_mib);
    let ipinfo_cache_max_bytes = crate::ingest::enrich::ipinfo_cache_budget_bytes(
        &budget,
        lookup(crate::ingest::enrich::IPINFO_CACHE_MAX_ENTRIES_ENV).as_deref(),
    );
    let prevalence_lookup_cache_max_bytes = crate::types::prevalence_lookup_cache_budget_bytes(
        &budget,
        lookup(crate::types::PREVALENCE_LOOKUP_CACHE_MAX_ENTRIES_ENV).as_deref(),
    );
    let skeleton_ref_scratch_max_bytes = auto_skeleton_ref_scratch_max_bytes(mem_mib);

    // Pure auto fixed overhead (used to fit auto DuckDB slot defaults without letting an
    // unrelated explicit cache override collapse auto DuckDB slots to the 16 MiB floor).
    // Small container-RAM-clamped enrichment caches (<= 1% RAM each) use their clamped resolved
    // sizes so adversarial cache overrides stay strictly inside the 72% OOM cap on 2 GiB boxes,
    // while `behavior_delta_fold_budget` uses its auto baseline here (consistent with
    // `behavior_ledger_budget` and `gear1_agg_global`) and its resolved size in `resolved_fixed_mib`.
    let auto_fixed_mib = fixed_subsystem_budget_mib(
        auto_reader_bytes,
        auto_stripe_bytes,
        auto_raw_token_bytes,
        auto_behavior_ledger_bytes,
        auto_behavior_delta_fold_bytes,
        auto_gear1_global_bytes,
        auto_shape_catalog_bytes,
        MIN_STAGED_DRAFTS_BYTES,
        auto_hot_tail_search_bytes,
        zstd_pool_max_bytes,
        ipinfo_cache_max_bytes,
        prevalence_lookup_cache_max_bytes,
        skeleton_ref_scratch_max_bytes,
        sql_parser_budget_bytes(mem_mib),
    );
    let auto_result_per_slot_mib = (default_result_bytes as u64).div_ceil(MIB);

    // Actual resolved fixed overhead (used by auto_max_concurrent_duckdb so concurrency always
    // adapts cleanly to both auto and explicit subsystem budgets).
    // An operator's own cache size is kept as it is, so the SQL parser cannot get its memory from
    // there. It must not cost a DuckDB slot either: it uses the reserve above the budget.
    let slot_parser_bytes = if reader_cache_max_bytes == auto_reader_bytes {
        sql_parser_budget_bytes(mem_mib)
    } else {
        0
    };
    let resolved_fixed_mib = fixed_subsystem_budget_mib(
        reader_cache_max_bytes,
        stripe_filter_cache_bytes,
        raw_token_filter_cache_bytes,
        behavior_ledger_budget.total_ram_bytes,
        behavior_delta_fold_budget.total_working_ram_bytes(),
        gear1_agg_global_max_heap_bytes,
        shape_catalog_max_bytes,
        MIN_STAGED_DRAFTS_BYTES,
        hot_tail_effective_bytes,
        zstd_pool_max_bytes,
        ipinfo_cache_max_bytes,
        prevalence_lookup_cache_max_bytes,
        skeleton_ref_scratch_max_bytes,
        slot_parser_bytes,
    );
    // `gear2_max_result_bytes == 0` disables the result cap (unlimited, NOT zero memory);
    // keep budgeting `auto_result_per_slot_mib` per slot so disabling the cap never inflates
    // auto DuckDB concurrency above the safe whole-process ceiling.
    let resolved_result_per_slot_mib = if gear2_max_result_bytes == 0 {
        auto_result_per_slot_mib
    } else {
        (gear2_max_result_bytes as u64).div_ceil(MIB)
    };

    // 2. Fit auto DuckDB slot targets into the remaining whole-process budget, honoring every
    //    explicit operator override verbatim.
    let (fitted_max_heavy, fitted_per_conn_mib, fitted_bg_mib) =
        fit_auto_duckdb_slots_to_budget(mem_mib, cpus, auto_fixed_mib, auto_result_per_slot_mib);

    let explicit_max_heavy =
        lookup_positive_usize(&lookup, "NANO_OCSF_MAX_HEAVY_DUCKDB").map(|n| n.clamp(1, 32));
    let max_heavy_duckdb = explicit_max_heavy.unwrap_or(fitted_max_heavy);

    let (duckdb_memory_limit, duckdb_memory_limit_mib) =
        match lookup_non_auto(&lookup, "NANO_OCSF_DUCKDB_MEMORY_LIMIT") {
            Some(explicit) => {
                let parsed = parse_human_memory_mib(&explicit).unwrap_or(fitted_per_conn_mib);
                (explicit, parsed)
            }
            None => (
                format_duckdb_memory_limit(fitted_per_conn_mib),
                fitted_per_conn_mib,
            ),
        };

    let auto_bg_mib = match explicit_max_heavy {
        Some(mh) if mh != fitted_max_heavy => fit_auto_bg_for_explicit_heavy(
            mem_mib,
            mh,
            fitted_per_conn_mib,
            auto_fixed_mib,
            auto_result_per_slot_mib,
        ),
        _ => fitted_bg_mib,
    };
    let (bg_duckdb_memory_limit, bg_duckdb_memory_limit_mib) =
        match lookup_non_auto(&lookup, "NANO_OCSF_BG_DUCKDB_MEMORY_LIMIT") {
            Some(explicit) => {
                let parsed = parse_human_memory_mib(&explicit).unwrap_or(auto_bg_mib);
                (explicit, parsed)
            }
            None => (format_duckdb_memory_limit(auto_bg_mib), auto_bg_mib),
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
                resolved_result_per_slot_mib,
                resolved_fixed_mib,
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

    let mut config = AutoSizedOcsfConfig {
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
        behavior_delta_fold_budget,
        shape_catalog_max_bytes,
        staged_drafts_max_bytes: 0,
        hot_tail_search_max_bytes,
        hot_tail_ingest_max_bytes,
        zstd_pool_max_bytes,
        ipinfo_cache_max_bytes,
        prevalence_lookup_cache_max_bytes,
        skeleton_ref_scratch_max_bytes,
        ingest_max_adaptive_flush_rows: budget.ingest_max_adaptive_flush_rows(),
        ingest_hot_tail_max_adaptive_flush_secs,
        compactor_max_batch_raw_bytes,
        compactor_max_batch_wire_bytes: budget.compactor_max_batch_wire_bytes(),
        compactor_max_batch_rows: budget.compactor_max_batch_rows(),
        compactor_l2_compact_threshold: budget.compactor_l2_compact_threshold(),
        compactor_max_decoded_wire_bytes,
    };
    let free_mib = whole_process_budget_cap_mib(mem_mib).saturating_sub(config.worst_case_total_budgeted_mib());
    config.staged_drafts_max_bytes = auto_staged_drafts_max_bytes(mem_mib, free_mib);
    config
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

/// Global `SourceShapeCatalog` memory cap (`NANO_SHAPE_CATALOG_MAX_BYTES`; `NAN-6207`),
/// auto-scaled from container RAM (`2 MiB` sub-GiB, `8 MiB` `<= 2.5 GiB`, `16 MiB` `<= 5 GiB`,
/// `32 MiB` `>= 6 GiB`) unless explicitly overridden (clamped `1 MiB..=256 MiB`).
pub fn resolved_shape_catalog_max_bytes() -> usize {
    resolve_current_auto_sized_config().shape_catalog_max_bytes
}

/// Memory cap for staged parser drafts, scaled to container memory.
pub fn resolved_staged_drafts_max_bytes() -> usize {
    resolve_current_auto_sized_config().staged_drafts_max_bytes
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
        let effective_memory_mib = cfg.profile.memory_mib();
        let worst_case_total_budgeted_mib = cfg.worst_case_total_budgeted_mib();
        tracing::info!(
            effective_memory_mib,
            memory_from_cgroup = cfg.profile.memory_from_cgroup,
            effective_cpus = cfg.profile.effective_cpus,
            cpus_from_cgroup = cfg.profile.cpus_from_cgroup,
            duckdb_memory_limit = %cfg.duckdb_memory_limit,
            bg_duckdb_memory_limit = %cfg.bg_duckdb_memory_limit,
            max_concurrent_duckdb = cfg.max_concurrent_duckdb,
            max_heavy_duckdb = cfg.max_heavy_duckdb,
            worst_case_combined_duckdb_mib = cfg.worst_case_combined_duckdb_mib(),
            worst_case_combined_duckdb_and_result_mib = cfg.worst_case_combined_duckdb_and_result_mib(),
            worst_case_total_budgeted_mib,
            worst_case_total_budgeted_pct = worst_case_total_budgeted_mib
                .saturating_mul(100)
                / effective_memory_mib.max(1),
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
            behavior_delta_fold_compressed_bytes = cfg.behavior_delta_fold_budget.max_compressed_bytes,
            behavior_delta_fold_decoded_bytes = cfg.behavior_delta_fold_budget.max_decoded_bytes,
            behavior_delta_fold_io_concurrency = cfg.behavior_delta_fold_budget.io_concurrency,
            shape_catalog_max_bytes = cfg.shape_catalog_max_bytes,
            zstd_pool_max_bytes = cfg.zstd_pool_max_bytes,
            ipinfo_cache_max_bytes = cfg.ipinfo_cache_max_bytes,
            prevalence_lookup_cache_max_bytes = cfg.prevalence_lookup_cache_max_bytes,
            skeleton_ref_scratch_max_bytes = cfg.skeleton_ref_scratch_max_bytes,
            ingest_max_adaptive_flush_rows = cfg.ingest_max_adaptive_flush_rows,
            ingest_hot_tail_max_adaptive_flush_secs = cfg.ingest_hot_tail_max_adaptive_flush_secs,
            hot_tail_ingest_max_bytes = cfg.hot_tail_ingest_max_bytes,
            hot_tail_search_max_bytes = cfg.hot_tail_search_max_bytes,
            compactor_max_batch_raw_bytes = cfg.compactor_max_batch_raw_bytes,
            compactor_max_batch_wire_bytes = cfg.compactor_max_batch_wire_bytes,
            compactor_max_batch_rows = cfg.compactor_max_batch_rows,
            compactor_l2_compact_threshold = cfg.compactor_l2_compact_threshold,
            compactor_max_decoded_wire_bytes = cfg.compactor_max_decoded_wire_bytes,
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
                    cfg.worst_case_total_budgeted_mib() <= mem_mib * 72 / 100,
                    "({gib} GiB, {cpus} vCPU): total budgeted memory {} MiB > 72% whole-process cap ({} MiB); cfg={cfg:?}",
                    cfg.worst_case_total_budgeted_mib(),
                    mem_mib * 72 / 100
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
                let max_total = mem_mib * 72 / 100;
                let combined = cfg.worst_case_combined_duckdb_mib();
                assert!(
                    combined <= max_allowed,
                    "installer container ({mem_mib} MiB, {cpus} vCPU): combined DuckDB = {combined} MiB > 60% ({max_allowed} MiB); cfg={cfg:?}"
                );
                assert!(
                    cfg.worst_case_total_budgeted_mib() <= max_total,
                    "installer container ({mem_mib} MiB, {cpus} vCPU): total budgeted = {} MiB > 72% ({max_total} MiB); cfg={cfg:?}",
                    cfg.worst_case_total_budgeted_mib()
                );
            }
        }
    }

    #[test]
    fn hardware_tier_matrix_prevents_small_box_oom_and_unlocks_60_vcpu_boxes() {
        let empty = |_: &str| None;

        // 1 GiB / 1 vCPU tiny pod: 1*96 + 1*96 + 1*128 = 320 MiB DuckDB + 96 res + 313 fixed (incl. 4 MiB staged drafts + 19 MiB .bhd fold + 8 MiB shape catalog + 8 MiB zstd pool + 1 MiB ipinfo + 1 MiB prevalence) = 729 MiB (71.2% <= 72%)
        let p1 = resolve_auto_sized_config(profile(1, 1), empty);
        assert_eq!(p1.duckdb_memory_limit, "96MB");
        assert_eq!(p1.max_concurrent_duckdb, 1);
        assert_eq!(p1.max_heavy_duckdb, 1);
        assert_eq!(p1.bg_duckdb_memory_limit, "128MB");
        assert_eq!(p1.duckdb_threads, 1);
        assert_eq!(p1.io_pool_threads, 2);
        assert_eq!(p1.max_cached_segment_readers, 128);
        assert_eq!(p1.reader_cache_max_bytes, (48 - 12) * MIB as usize);
        assert_eq!(p1.stripe_filter_cache_bytes, 32 * MIB as usize);
        assert_eq!(p1.shape_catalog_max_bytes, 8 * MIB as usize);
        assert_eq!(p1.zstd_pool_max_bytes, 8 * MIB as usize);
        assert_eq!(p1.ipinfo_cache_max_bytes, 2_048 * 304);
        assert_eq!(p1.prevalence_lookup_cache_max_bytes, 2 * 2_048 * 88 + 150_000 * 5 / 4);
        assert_eq!(p1.behavior_delta_fold_budget.max_compressed_bytes, 2 * MIB as usize);
        assert_eq!(p1.behavior_delta_fold_budget.max_decoded_bytes, 16 * MIB as usize);
        assert_eq!(p1.skeleton_ref_scratch_max_bytes, auto_skeleton_ref_scratch_max_bytes(1_024));
        assert_eq!(p1.worst_case_total_budgeted_mib(), 732);

        // 2 GiB / 2 vCPU (`nano-api`): 1*256 + 1*256 + 1*320 = 832 MiB DuckDB + 96 res + 545 fixed (incl. 8 MiB staged drafts + 38 MiB .bhd fold + 8 MiB shape catalog + 16 MiB zstd pool + 2 MiB ipinfo + 1 MiB prevalence) = 1,473 MiB (71.9% <= 72%)
        let p2 = resolve_auto_sized_config(profile(2, 2), empty);
        assert_eq!(p2.duckdb_memory_limit, "256MB");
        assert_eq!(p2.max_concurrent_duckdb, 1);
        assert_eq!(p2.max_heavy_duckdb, 1);
        assert_eq!(p2.bg_duckdb_memory_limit, "320MB");
        assert_eq!(p2.duckdb_threads, 2);
        assert_eq!(p2.io_pool_threads, 2);
        assert_eq!(p2.max_cached_segment_readers, 256);
        assert_eq!(p2.reader_cache_max_bytes, (96 - 24) * MIB as usize);
        assert_eq!(p2.stripe_filter_cache_bytes, 48 * MIB as usize);
        assert_eq!(p2.shape_catalog_max_bytes, 8 * MIB as usize);
        assert_eq!(p2.zstd_pool_max_bytes, 16 * MIB as usize);
        assert_eq!(p2.ipinfo_cache_max_bytes, 4_096 * 304);
        assert_eq!(p2.prevalence_lookup_cache_max_bytes, 2 * 4_096 * 88 + 150_000 * 5 / 4);
        assert_eq!(p2.behavior_delta_fold_budget.max_compressed_bytes, 4 * MIB as usize);
        assert_eq!(p2.behavior_delta_fold_budget.max_decoded_bytes, 32 * MIB as usize);
        assert_eq!(p2.skeleton_ref_scratch_max_bytes, auto_skeleton_ref_scratch_max_bytes(2_048));
        assert_eq!(p2.worst_case_total_budgeted_mib(), 1_474);

        // 4 GiB / 4 vCPU (`nano-jobs`): 1*384 + 1*384 + 1*640 = 1,408 MiB DuckDB + 192 res + 1,045 fixed (incl. 16 MiB staged drafts + 76 MiB .bhd fold + 16 MiB shape catalog + 32 MiB zstd pool + 5 MiB ipinfo + 4 MiB prevalence) = 2,645 MiB (64.6% <= 72%)
        let p4 = resolve_auto_sized_config(profile(4, 4), empty);
        assert_eq!(p4.duckdb_memory_limit, "384MB");
        assert_eq!(p4.max_concurrent_duckdb, 1);
        assert_eq!(p4.max_heavy_duckdb, 1);
        assert_eq!(p4.bg_duckdb_memory_limit, "640MB");
        assert_eq!(p4.duckdb_threads, 2);
        assert_eq!(p4.query_cpu_threads, 4);
        assert_eq!(p4.io_pool_threads, 4);
        assert_eq!(p4.max_cached_segment_readers, 512);
        assert_eq!(p4.reader_cache_max_bytes, (192 - 24) * MIB as usize);
        assert_eq!(p4.stripe_filter_cache_bytes, 96 * MIB as usize);
        assert_eq!(p4.shape_catalog_max_bytes, 16 * MIB as usize);
        assert_eq!(p4.zstd_pool_max_bytes, 32 * MIB as usize);
        assert_eq!(p4.ipinfo_cache_max_bytes, 16_384 * 304);
        assert_eq!(p4.prevalence_lookup_cache_max_bytes, 2 * 16_384 * 88 + 262_144 * 5 / 4);
        assert_eq!(p4.behavior_delta_fold_budget.max_compressed_bytes, 8 * MIB as usize);
        assert_eq!(p4.behavior_delta_fold_budget.max_decoded_bytes, 64 * MIB as usize);
        assert_eq!(p4.skeleton_ref_scratch_max_bytes, auto_skeleton_ref_scratch_max_bytes(4_096));
        assert_eq!(p4.worst_case_total_budgeted_mib(), 2_648);

        // 4 GiB container on a 60-vCPU host without CPU limit: RAM caps concurrency & scan/IO threads!
        let p4_60 = resolve_auto_sized_config(profile(4, 60), empty);
        assert_eq!(p4_60.max_concurrent_duckdb, 1);
        assert_eq!(p4_60.max_heavy_duckdb, 1);
        assert_eq!(p4_60.duckdb_threads, 2);
        assert_eq!(p4_60.bg_duckdb_threads, 2);
        assert_eq!(p4_60.query_cpu_threads, 4);
        assert_eq!(p4_60.io_pool_threads, 4);

        // 8 GiB container on a 60-vCPU host: 1*512 + 1*512 + 1*1280 = 2,304 MiB DuckDB + 384 res + 2,103 fixed (incl. 32 MiB staged drafts + 152 MiB .bhd fold + 32 MiB shape catalog + 64 MiB zstd pool + 19 MiB ipinfo + 12 MiB prevalence) = 4,791 MiB (58.5% <= 72%)
        let p8_60 = resolve_auto_sized_config(profile(8, 60), empty);
        assert_eq!(p8_60.duckdb_memory_limit, "512MB");
        assert_eq!(p8_60.max_concurrent_duckdb, 1);
        assert_eq!(p8_60.max_heavy_duckdb, 1);
        assert_eq!(p8_60.bg_duckdb_memory_limit, "1280MB");
        assert_eq!(p8_60.query_cpu_threads, 12);
        assert_eq!(p8_60.io_pool_threads, 8);
        assert_eq!(p8_60.max_cached_segment_readers, 1_024);
        assert_eq!(p8_60.shape_catalog_max_bytes, 32 * MIB as usize);
        assert_eq!(p8_60.zstd_pool_max_bytes, 64 * MIB as usize);
        assert_eq!(p8_60.ipinfo_cache_max_bytes, 65_536 * 304);
        assert_eq!(p8_60.prevalence_lookup_cache_max_bytes, 2 * 65_536 * 88 + 524_288 * 5 / 4);
        assert_eq!(p8_60.behavior_delta_fold_budget.max_compressed_bytes, 16 * MIB as usize);
        assert_eq!(p8_60.behavior_delta_fold_budget.max_decoded_bytes, 128 * MIB as usize);
        assert_eq!(p8_60.skeleton_ref_scratch_max_bytes, auto_skeleton_ref_scratch_max_bytes(8_192));
        assert_eq!(p8_60.worst_case_total_budgeted_mib(), 4_794);

        // 32 GiB / 32 vCPU (`nano-search`): 4*1GB + 4*1GB + 2*2560MB = 13,312 MiB DuckDB + 2,560 res + 7,471 fixed (incl. 128 MiB staged drafts + 592 MiB .bhd fold + 32 MiB shape catalog + 256 MiB zstd pool + 38 MiB ipinfo + 25 MiB prevalence) = 23,343 MiB (71.2% <= 72%)
        let p32 = resolve_auto_sized_config(profile(32, 32), empty);
        assert_eq!(p32.duckdb_memory_limit, "1GB");
        assert_eq!(p32.max_concurrent_duckdb, 4);
        assert_eq!(p32.max_heavy_duckdb, 2);
        assert_eq!(p32.bg_duckdb_memory_limit, "2560MB");
        assert_eq!(p32.duckdb_threads, 6);
        assert_eq!(p32.query_cpu_threads, 32);
        assert_eq!(p32.io_pool_threads, 16);
        assert_eq!(p32.max_cached_segment_readers, 4_096);
        assert_eq!(p32.stripe_filter_cache_bytes, 384 * MIB as usize);
        assert_eq!(p32.shape_catalog_max_bytes, 32 * MIB as usize);
        assert_eq!(p32.zstd_pool_max_bytes, 256 * MIB as usize);
        assert_eq!(p32.ipinfo_cache_max_bytes, 131_072 * 304);
        assert_eq!(p32.prevalence_lookup_cache_max_bytes, 2 * 131_072 * 88 + 2_097_152 * 5 / 4);
        assert_eq!(p32.behavior_delta_fold_budget.max_compressed_bytes, 64 * MIB as usize);
        assert_eq!(p32.behavior_delta_fold_budget.max_decoded_bytes, 512 * MIB as usize);
        assert_eq!(p32.skeleton_ref_scratch_max_bytes, auto_skeleton_ref_scratch_max_bytes(32_768));
        assert_eq!(p32.worst_case_total_budgeted_mib(), 23_375);

        // 64 GiB / 60 vCPU: 3*3GB + 3*3GB + 4*2560MB = 28,672 MiB DuckDB + 5,120 res + 10,795 fixed (incl. 128 MiB staged drafts + 592 MiB .bhd fold + 32 MiB shape catalog + 256 MiB zstd pool + 38 MiB ipinfo + 27 MiB prevalence) = 44,587 MiB (68.0% <= 72%)
        let p64 = resolve_auto_sized_config(profile(64, 60), empty);
        assert_eq!(p64.duckdb_memory_limit, "3GB");
        assert_eq!(p64.max_concurrent_duckdb, 3);
        assert_eq!(p64.max_heavy_duckdb, 4);
        assert_eq!(p64.bg_duckdb_memory_limit, "2560MB");
        assert_eq!(p64.duckdb_threads, 8);
        assert_eq!(p64.bg_duckdb_threads, 8);
        assert_eq!(p64.duckdb_pool_max, 3);
        assert_eq!(p64.query_cpu_threads, 60);
        assert_eq!(p64.io_pool_threads, 32);
        assert_eq!(p64.max_cached_segment_readers, 32_768);
        assert_eq!(p64.reader_cache_max_bytes, (3_276 - 24) * MIB as usize);
        assert_eq!(p64.stripe_filter_cache_bytes, 1_966 * MIB as usize);
        assert_eq!(p64.gear2_max_result_bytes, 512 * MIB as usize);
        assert_eq!(p64.shape_catalog_max_bytes, 32 * MIB as usize);
        assert_eq!(p64.zstd_pool_max_bytes, 256 * MIB as usize);
        assert_eq!(p64.ipinfo_cache_max_bytes, 131_072 * 304);
        assert_eq!(p64.prevalence_lookup_cache_max_bytes, 2 * 131_072 * 88 + 4_194_304 * 5 / 4);
        assert_eq!(p64.behavior_delta_fold_budget.max_compressed_bytes, 64 * MIB as usize);
        assert_eq!(p64.behavior_delta_fold_budget.max_decoded_bytes, 512 * MIB as usize);
        assert_eq!(p64.skeleton_ref_scratch_max_bytes, auto_skeleton_ref_scratch_max_bytes(65_536));
        assert_eq!(p64.worst_case_total_budgeted_mib(), 44_636);

        // 256 GiB / 64 vCPU bare-metal: 6*8GB + 4*8GB + 8*5184MB = 123,392 MiB DuckDB + 36,864 res + 26,525 fixed (incl. 128 MiB staged drafts + 592 MiB .bhd fold + 32 MiB shape catalog + 256 MiB zstd pool + 38 MiB ipinfo + 28 MiB prevalence) = 186,781 MiB (71.3% <= 72%)
        let p256 = resolve_auto_sized_config(profile(256, 64), empty);
        assert_eq!(p256.duckdb_memory_limit, "8GB");
        assert_eq!(p256.max_concurrent_duckdb, 6);
        assert_eq!(p256.max_heavy_duckdb, 8);
        assert_eq!(p256.bg_duckdb_memory_limit, "5184MB");
        assert_eq!(p256.duckdb_threads, 8);
        assert_eq!(p256.bg_duckdb_threads, 8);
        assert_eq!(p256.duckdb_pool_max, 6);
        assert_eq!(p256.query_cpu_threads, 64);
        assert_eq!(p256.io_pool_threads, 32);
        assert_eq!(p256.max_cached_segment_readers, 32_768);
        assert_eq!(p256.reader_cache_max_bytes, (13_107 - 24) * MIB as usize);
        assert_eq!(p256.stripe_filter_cache_bytes, 7_864 * MIB as usize);
        assert_eq!(p256.gear2_max_result_bytes, 2_048 * MIB as usize);
        assert_eq!(p256.shape_catalog_max_bytes, 32 * MIB as usize);
        assert_eq!(p256.zstd_pool_max_bytes, 256 * MIB as usize);
        assert_eq!(p256.ipinfo_cache_max_bytes, 131_072 * 304);
        assert_eq!(p256.prevalence_lookup_cache_max_bytes, 2 * 131_072 * 88 + 5_000_000 * 5 / 4);
        assert_eq!(p256.behavior_delta_fold_budget.max_compressed_bytes, 64 * MIB as usize);
        assert_eq!(p256.behavior_delta_fold_budget.max_decoded_bytes, 512 * MIB as usize);
        assert_eq!(p256.skeleton_ref_scratch_max_bytes, auto_skeleton_ref_scratch_max_bytes(262_144));
        assert_eq!(p256.worst_case_total_budgeted_mib(), 186_830);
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
                    cfg.worst_case_total_budgeted_mib() <= mem_mib * 72 / 100,
                    "({mem_mib} MiB, {cpus} vCPU): total budgeted {} MiB > 72% whole-process cap ({} MiB)",
                    cfg.worst_case_total_budgeted_mib(),
                    mem_mib * 72 / 100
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
            (1u64, 64 * MIB_U, 128 * MIB_U),
            (2, 64 * MIB_U, 256 * MIB_U),
            (4, 64 * MIB_U, 512 * MIB_U),
            (8, 128 * MIB_U, GIB_U),
            (16, 256 * MIB_U, 2 * GIB_U),
            (32, 512 * MIB_U, 4 * GIB_U),
            (64, 512 * MIB_U, 4 * GIB_U),
            (128, 512 * MIB_U, 4 * GIB_U),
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
            4 * GIB_U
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

        // 2. Explicit per-query (2 GiB) > auto global (512 MiB on 4 GiB container): clamped to 512 MiB.
        let b4 = nano_budget::RuntimeResourceBudget::for_testing(4 * GIB, 4);
        env.clear();
        env.insert(GEAR1_AGG_MAX_HEAP_BYTES_ENV, "2GB".to_string());
        assert_eq!(
            resolve_gear1_agg_global_max_heap_bytes(&b4, |k| env.get(k).cloned()),
            512 * MIB_U
        );
        assert_eq!(
            resolve_gear1_agg_max_heap_bytes(&b4, |k| env.get(k).cloned()),
            512 * MIB_U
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

        // Verify worst_case_total_budgeted_mib includes raw_token_filter_cache_bytes,
        // behavior_ledger_budget, behavior_delta_fold_budget (NAN-6246),
        // gear1_agg_global_max_heap_bytes (NAN-6194), shape_catalog_max_bytes (NAN-6207),
        // zstd_pool_max_bytes (NAN-6232), AND ipinfo_cache_max_bytes +
        // prevalence_lookup_cache_max_bytes (NAN-6234).
        let expected_p4 = p4.worst_case_combined_duckdb_and_result_mib()
            + (p4.reader_cache_max_bytes as u64).div_ceil(MIB)
            + (p4.stripe_filter_cache_bytes as u64).div_ceil(MIB)
            + (p4.raw_token_filter_cache_bytes as u64).div_ceil(MIB)
            + (p4.behavior_ledger_budget.total_ram_bytes as u64).div_ceil(MIB)
            + (p4.behavior_delta_fold_budget.total_working_ram_bytes() as u64).div_ceil(MIB)
            + (p4.gear1_agg_global_max_heap_bytes as u64).div_ceil(MIB)
            + (p4.shape_catalog_max_bytes as u64).div_ceil(MIB)
            + (p4.staged_drafts_max_bytes as u64).div_ceil(MIB)
            + (p4.zstd_pool_max_bytes as u64).div_ceil(MIB)
            + (p4.ipinfo_cache_max_bytes as u64).div_ceil(MIB)
            + (p4.prevalence_lookup_cache_max_bytes as u64).div_ceil(MIB)
            + (p4.skeleton_ref_scratch_max_bytes as u64).div_ceil(MIB)
            + 24;
        assert_eq!(p4.worst_case_total_budgeted_mib(), expected_p4);
    }

    /// The SQL parser never costs a query slot, also when an operator has set the cache size.
    #[test]
    fn the_sql_parser_leaves_two_slots_on_16_gib_and_2_cpus() {
        for reader_cache in [None, Some("768MB"), Some("768MiB"), Some("805306368")] {
            let cfg = resolve_auto_sized_config(profile(16, 2), |key: &str| {
                (key == "NANO_OCSF_READER_CACHE_MAX_BYTES").then_some(reader_cache?.to_string())
            });
            assert_eq!(cfg.max_concurrent_duckdb, 2, "{reader_cache:?}");
        }
    }

    #[test]
    fn nan_6194_whole_process_auto_sizing_budget_never_exceeds_72_pct() {
        let empty = |_: &str| None;
        let mem_mibs = [
            256u64, 512, 1_024, 1_536, 2_048, 4_096, 6_144, 8_192, 16_384, 20_480, 32_768, 65_536,
            131_072, 262_144,
        ];
        let cpu_counts = [1usize, 2, 4, 8, 16, 32, 64];

        for mem_mib in mem_mibs {
            for cpus in cpu_counts {
                let prof = ContainerResourceProfile {
                    memory_bytes: mem_mib * MIB,
                    memory_from_cgroup: true,
                    effective_cpus: cpus,
                    cpus_from_cgroup: true,
                };
                let cfg = resolve_auto_sized_config(prof, empty);

                let expected_total = cfg.worst_case_combined_duckdb_and_result_mib()
                    + (cfg.reader_cache_max_bytes as u64).div_ceil(MIB)
                    + (cfg.stripe_filter_cache_bytes as u64).div_ceil(MIB)
                    + (cfg.raw_token_filter_cache_bytes as u64).div_ceil(MIB)
                    + (cfg.behavior_ledger_budget.total_ram_bytes as u64).div_ceil(MIB)
                    + (cfg.behavior_delta_fold_budget.total_working_ram_bytes() as u64).div_ceil(MIB)
                    + (cfg.gear1_agg_global_max_heap_bytes as u64).div_ceil(MIB)
                    + (cfg.shape_catalog_max_bytes as u64).div_ceil(MIB)
                    + (cfg.staged_drafts_max_bytes as u64).div_ceil(MIB)
                    + (cfg.zstd_pool_max_bytes as u64).div_ceil(MIB)
                    + (cfg.ipinfo_cache_max_bytes as u64).div_ceil(MIB)
                    + (cfg.prevalence_lookup_cache_max_bytes as u64).div_ceil(MIB)
                    + (cfg.skeleton_ref_scratch_max_bytes as u64).div_ceil(MIB)
                    + sql_parser_budget_bytes(mem_mib) as u64 / MIB;
                assert_eq!(
                    cfg.worst_case_total_budgeted_mib(),
                    expected_total,
                    "({mem_mib} MiB, {cpus} vCPU): worst_case_total_budgeted_mib must include all fixed pools including behavior_delta_fold_budget, gear1_agg_global_max_heap_bytes, shape_catalog_max_bytes, zstd_pool_max_bytes, ipinfo_cache_max_bytes, and prevalence_lookup_cache_max_bytes"
                );

                let max_total = mem_mib * 72 / 100;
                assert!(
                    cfg.worst_case_total_budgeted_mib() <= max_total,
                    "({mem_mib} MiB, {cpus} vCPU): whole-process budgeted {} MiB > 72% ({max_total} MiB); cfg={cfg:?}",
                    cfg.worst_case_total_budgeted_mib()
                );
                if mem_mib < 1_024 {
                    let sub_gib_cap = mem_mib * 60 / 100;
                    assert!(
                        cfg.worst_case_total_budgeted_mib() <= sub_gib_cap,
                        "sub-GiB ({mem_mib} MiB, {cpus} vCPU): whole-process budgeted {} MiB > 60% ({sub_gib_cap} MiB); cfg={cfg:?}",
                        cfg.worst_case_total_budgeted_mib()
                    );
                }

                let max_duckdb = mem_mib * 60 / 100;
                assert!(
                    cfg.worst_case_combined_duckdb_mib() <= max_duckdb,
                    "({mem_mib} MiB, {cpus} vCPU): combined DuckDB {} MiB > 60% ({max_duckdb} MiB); cfg={cfg:?}",
                    cfg.worst_case_combined_duckdb_mib()
                );
                assert_eq!(
                    cfg.worst_case_combined_federated_duckdb_mib(),
                    cfg.worst_case_combined_duckdb_mib(),
                    "({mem_mib} MiB, {cpus} vCPU): split federated DuckDB slots must match single-slot budget"
                );
                assert!(
                    cfg.gear1_agg_max_heap_bytes <= cfg.gear1_agg_global_max_heap_bytes,
                    "({mem_mib} MiB, {cpus} vCPU): per-query Gear-1 heap ({}) must never exceed global pool ({})",
                    cfg.gear1_agg_max_heap_bytes,
                    cfg.gear1_agg_global_max_heap_bytes
                );
            }
        }

        // Verify non-MiB-aligned cgroup byte boundaries (e.g. just below 1 GiB / 8 GiB)
        // also honor the exact whole-process cap without rounding overshoot.
        for raw_bytes in [
            256 * MIB + 1,
            512 * MIB + 524_288,
            1_024 * MIB - 1,
            4_096 * MIB - 1,
            8_192 * MIB - 1,
        ] {
            let prof = ContainerResourceProfile {
                memory_bytes: raw_bytes,
                memory_from_cgroup: true,
                effective_cpus: 16,
                cpus_from_cgroup: true,
            };
            let cfg = resolve_auto_sized_config(prof, empty);
            let mem_mib = prof.memory_mib();
            let cap = whole_process_budget_cap_mib(mem_mib);
            assert!(
                cfg.worst_case_total_budgeted_mib() <= cap,
                "raw_bytes={raw_bytes} (mem_mib={mem_mib}): total {} MiB > cap {cap} MiB; cfg={cfg:?}",
                cfg.worst_case_total_budgeted_mib()
            );
        }

        // Explicit operator env overrides are honored verbatim, and an explicit large Gear-1 or
        // cache override clamps auto concurrency down to 1 without collapsing auto DuckDB slot
        // memory to the 16 MiB floor.
        let mut env = HashMap::new();
        env.insert(GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES_ENV, "3GB".to_string());
        let cfg_ov = resolve_auto_sized_config(profile(8, 8), |k| env.get(k).cloned());
        assert_eq!(cfg_ov.gear1_agg_global_max_heap_bytes, 3 * GIB as usize);
        assert_eq!(cfg_ov.duckdb_memory_limit, "512MB");
        assert_eq!(cfg_ov.bg_duckdb_memory_limit, "1280MB");
        assert_eq!(cfg_ov.max_concurrent_duckdb, 1);

        // P2-1: `NANO_OCSF_GEAR2_MAX_RESULT_BYTES=0` disables the result byte cap verbatim
        // (unlimited), so auto DuckDB concurrency MUST NOT inflate above auto (`3` on 64 GiB/60c).
        let auto_64 = resolve_auto_sized_config(profile(64, 60), empty);
        assert_eq!(auto_64.max_concurrent_duckdb, 3);
        env.clear();
        env.insert("NANO_OCSF_GEAR2_MAX_RESULT_BYTES", "0".to_string());
        let unlim_64 = resolve_auto_sized_config(profile(64, 60), |k| env.get(k).cloned());
        assert_eq!(unlim_64.gear2_max_result_bytes, 0);
        assert_eq!(
            unlim_64.max_concurrent_duckdb, auto_64.max_concurrent_duckdb,
            "disabling result cap (`0`) must not inflate auto DuckDB concurrency"
        );

        // P2-2: Explicit `NANO_OCSF_MAX_HEAVY_DUCKDB=1` at a tight tier cliff (`2637 MiB / 4c`)
        // must reuse `fitted_bg_mib` and keep whole-process budgeted memory <= 72% (`1898 MiB`);
        // pinning a different count (`2`) must also cap auto `bg_mib` inside 72% without
        // collapsing `duckdb_memory_limit_mib`.
        let prof_2637 = ContainerResourceProfile {
            memory_bytes: 2_637 * MIB,
            memory_from_cgroup: true,
            effective_cpus: 4,
            cpus_from_cgroup: true,
        };
        let auto_2637 = resolve_auto_sized_config(prof_2637, empty);
        env.clear();
        env.insert("NANO_OCSF_MAX_HEAVY_DUCKDB", "1".to_string());
        let heavy1_2637 = resolve_auto_sized_config(prof_2637, |k| env.get(k).cloned());
        assert_eq!(heavy1_2637.max_heavy_duckdb, 1);
        assert_eq!(
            heavy1_2637.bg_duckdb_memory_limit_mib,
            auto_2637.bg_duckdb_memory_limit_mib
        );
        assert!(
            heavy1_2637.worst_case_total_budgeted_mib() <= 2_637 * 72 / 100,
            "2637 MiB with explicit MAX_HEAVY=1 exceeded 72%: {} > {}",
            heavy1_2637.worst_case_total_budgeted_mib(),
            2_637 * 72 / 100
        );

        env.insert("NANO_OCSF_MAX_HEAVY_DUCKDB", "2".to_string());
        let heavy2_2637 = resolve_auto_sized_config(prof_2637, |k| env.get(k).cloned());
        assert_eq!(heavy2_2637.max_heavy_duckdb, 2);
        assert_eq!(
            heavy2_2637.duckdb_memory_limit_mib,
            auto_2637.duckdb_memory_limit_mib,
            "explicit MAX_HEAVY must not collapse auto interactive slot memory"
        );
        assert!(
            heavy2_2637.worst_case_total_budgeted_mib() <= 2_637 * 72 / 100,
            "2637 MiB with explicit MAX_HEAVY=2 exceeded 72%: {} > {}",
            heavy2_2637.worst_case_total_budgeted_mib(),
            2_637 * 72 / 100
        );
    }

    #[test]
    fn fit_auto_duckdb_slots_sheds_heavy_slots_and_handles_min_floor_exhaustion() {
        let min_floor = MIN_SPLIT_DUCKDB_EXECUTOR_MIB * 2;

        // 1. Heavy-slot shedding branch: on 64 GiB / 16 vCPU (`auto_max_heavy_duckdb = 4`),
        //    tight fixed overhead forces shedding auto heavy slots down to 1 and fitting cleanly.
        let mem_64g = 65_536u64;
        let tight_fixed = 33_500u64; // whole_cap = 47_185 -> rem_dr = 13_685
        let res_per_slot = 512u64;
        let (mh, per, bg) = fit_auto_duckdb_slots_to_budget(mem_64g, 16, tight_fixed, res_per_slot);
        assert!(
            mh < auto_max_heavy_duckdb(mem_64g, 16),
            "expected heavy-slot shedding below 4, got mh={mh}"
        );
        let min_slots = 2 + mh as u64;
        let total = 2 * per + (mh as u64) * bg + min_slots * res_per_slot + tight_fixed;
        assert!(
            total <= whole_process_budget_cap_mib(mem_64g),
            "shed heavy configuration ({mh}, {per}, {bg}) exceeded whole-process cap: {total}"
        );
        assert!(per >= min_floor && bg >= min_floor);
        assert_eq!(per % 2, 0);
        assert_eq!(bg % 2, 0);

        // 2. `min_floor` exhaustion branch: when fixed overhead leaves less than `3 * min_floor`,
        //    the fitter terminates cleanly at `(1, min_floor, min_floor)` with zero underflow/panic.
        let (mh_ex, per_ex, bg_ex) = fit_auto_duckdb_slots_to_budget(2_048, 8, 1_460, 32);
        assert_eq!(mh_ex, 1);
        assert_eq!(per_ex, min_floor);
        assert_eq!(bg_ex, min_floor);

        // 3. Sub-GiB step-down exhaustion branch (`step = 8`).
        let (mh_sub, per_sub, bg_sub) = fit_auto_duckdb_slots_to_budget(512, 4, 300, 15);
        assert_eq!(mh_sub, 1);
        assert_eq!(per_sub, min_floor);
        assert_eq!(bg_sub, min_floor);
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

    #[test]
    fn nan_6211_auto_sized_config_exposes_monotonic_ingest_and_compactor_caps_inside_72_pct() {
        let empty = |_: &str| None;
        let tiers = [
            // (gib, cpus, exp_ingest_rows, exp_wire, exp_rows, exp_l2)
            (1u64, 2usize, 65_536usize, 16 * MIB, 131_072usize, 4usize),
            (4, 4, 65_536, 16 * MIB, 131_072, 4),
            (8, 8, 131_072, 32 * MIB, 262_144, 4),
            (16, 8, 131_072, 64 * MIB, 262_144, 8),
            (24, 10, 262_144, 96 * MIB, 524_288, 8),
            (32, 16, 262_144, 128 * MIB, 524_288, 8),
            (64, 32, 262_144, 192 * MIB, 524_288, 8),
            (256, 64, 262_144, 192 * MIB, 524_288, 8),
        ];
        for (gib, cpus, exp_ingest, exp_wire, exp_rows, exp_l2) in tiers {
            let cfg = resolve_auto_sized_config(profile(gib, cpus), empty);
            assert_eq!(cfg.ingest_max_adaptive_flush_rows, exp_ingest, "{gib} GiB");
            assert_eq!(cfg.compactor_max_batch_wire_bytes, exp_wire, "{gib} GiB");
            assert_eq!(cfg.compactor_max_batch_rows, exp_rows, "{gib} GiB");
            assert_eq!(cfg.compactor_l2_compact_threshold, exp_l2, "{gib} GiB");
            let max_total = cfg.profile.memory_mib() * 72 / 100;
            assert!(
                cfg.worst_case_total_budgeted_mib() <= max_total,
                "{gib} GiB whole-process budget {} MiB > 72% ({max_total} MiB)",
                cfg.worst_case_total_budgeted_mib()
            );
        }
    }

    #[test]
    fn nan_6207_shape_catalog_budget_auto_scales_and_honors_override() {
        let empty = |_: &str| None;
        let sub_gib = ContainerResourceProfile {
            memory_bytes: 512 * MIB,
            memory_from_cgroup: true,
            effective_cpus: 1,
            cpus_from_cgroup: true,
        };
        assert_eq!(
            resolve_auto_sized_config(sub_gib, empty).shape_catalog_max_bytes,
            2 * MIB as usize
        );
        assert_eq!(
            resolve_auto_sized_config(profile(2, 2), empty).shape_catalog_max_bytes,
            8 * MIB as usize
        );
        assert_eq!(
            resolve_auto_sized_config(profile(4, 4), empty).shape_catalog_max_bytes,
            16 * MIB as usize
        );
        assert_eq!(
            resolve_auto_sized_config(profile(8, 8), empty).shape_catalog_max_bytes,
            32 * MIB as usize
        );

        let mut env = HashMap::new();
        env.insert(
            crate::ingest::shape_catalog::ENV_SHAPE_CATALOG_MAX_BYTES,
            "64MiB".to_string(),
        );
        let overridden = resolve_auto_sized_config(profile(8, 8), |k| env.get(k).cloned());
        assert_eq!(overridden.shape_catalog_max_bytes, 64 * MIB as usize);

        env.insert(
            crate::ingest::shape_catalog::ENV_SHAPE_CATALOG_MAX_BYTES,
            "64KB".to_string(),
        );
        let floored = resolve_auto_sized_config(profile(8, 8), |k| env.get(k).cloned());
        assert_eq!(
            floored.shape_catalog_max_bytes,
            crate::ingest::shape_catalog::MIN_SHAPE_CATALOG_MAX_BYTES
        );
    }

    #[test]
    fn fable_p2_2_hot_tail_search_budget_accounted_in_whole_process_cap() {
        let empty = |_: &str| None;
        for (gib, cpus) in [
            (2u64, 2usize),
            (4, 4),
            (8, 8),
            (16, 8),
            (24, 12),
            (32, 16),
            (64, 32),
            (128, 32),
            (256, 64),
        ] {
            let p = profile(gib, cpus);
            let cfg_off = resolve_auto_sized_config(p, empty);
            assert_eq!(
                cfg_off.hot_tail_search_max_bytes, 0,
                "disabled hot tail must reserve 0 MiB on {gib} GiB"
            );
            assert_eq!(cfg_off.hot_tail_ingest_max_bytes, 0);
            assert_eq!(
                cfg_off.ingest_hot_tail_max_adaptive_flush_secs,
                crate::storage::adaptive_flush::ADAPTIVE_HIGH_FLUSH_SECS
            );

            let cfg_on = resolve_auto_sized_config(p, |k| {
                (k == crate::storage::hot_tail::HOT_TAIL_ENABLED_ENV).then(|| "true".to_string())
            });
            let b = nano_budget::RuntimeResourceBudget::for_testing(p.memory_bytes, cpus);
            assert_eq!(cfg_on.hot_tail_search_max_bytes, b.hot_tail_search_max_bytes());
            assert_eq!(cfg_on.hot_tail_ingest_max_bytes, b.hot_tail_ingest_max_bytes());
            assert_eq!(
                cfg_on.ingest_hot_tail_max_adaptive_flush_secs,
                b.ingest_hot_tail_max_adaptive_flush_secs()
            );
            assert!(cfg_on.hot_tail_search_max_bytes > 0);
            let max_total = cfg_on.profile.memory_mib() * 72 / 100;
            assert!(
                cfg_on.worst_case_total_budgeted_mib() <= max_total,
                "{gib} GiB with hot-tail enabled exceeded 72% cap: {} MiB > {max_total} MiB",
                cfg_on.worst_case_total_budgeted_mib()
            );
        }
    }

    #[test]
    fn nan_6247_sizing_exposes_hot_tail_flush_and_compactor_l1_caps_within_budget() {
        let ht_on = |k: &str| {
            (k == crate::storage::hot_tail::HOT_TAIL_ENABLED_ENV).then(|| "true".to_string())
        };
        let p2 = resolve_auto_sized_config(profile(2, 2), ht_on);
        let p4 = resolve_auto_sized_config(profile(4, 4), ht_on);
        let p8 = resolve_auto_sized_config(profile(8, 8), ht_on);
        let p28 = resolve_auto_sized_config(profile(28, 14), ht_on);
        let p32 = resolve_auto_sized_config(profile(32, 16), ht_on);

        assert_eq!(p2.ingest_hot_tail_max_adaptive_flush_secs, 15);
        assert_eq!(p4.ingest_hot_tail_max_adaptive_flush_secs, 20);
        assert_eq!(p8.ingest_hot_tail_max_adaptive_flush_secs, 25);
        assert_eq!(p28.ingest_hot_tail_max_adaptive_flush_secs, 30);
        assert_eq!(p32.ingest_hot_tail_max_adaptive_flush_secs, 30);

        // Compactor L1 batch caps stay lean on 4 GiB and open up smoothly on 28-32 GiB pods.
        assert_eq!(p4.compactor_max_batch_raw_bytes, 64 * MIB);
        assert_eq!(p28.compactor_max_batch_raw_bytes, 448 * MIB);
        assert!(p28.compactor_max_decoded_wire_bytes >= 600 * MIB);
        assert!(p32.compactor_max_decoded_wire_bytes >= 650 * MIB);

        // 128 GiB search pod gets 4 GiB auto Hot Tail mirror while staying <= 72% whole-process budget.
        let p128 = resolve_auto_sized_config(profile(128, 32), ht_on);
        assert_eq!(p128.hot_tail_search_max_bytes, 4 * 1024 * MIB as usize);
        assert!(p128.worst_case_total_budgeted_mib() <= 128 * 1024 * 72 / 100);

        // Explicit large ingest hot-tail ring override still stays accounted in worst_case_total_budgeted_mib().
        let mut custom = HashMap::new();
        custom.insert(crate::storage::hot_tail::HOT_TAIL_ENABLED_ENV, "true".to_string());
        custom.insert(crate::storage::hot_tail::HOT_TAIL_MAX_BYTES_ENV, "512MiB".to_string());
        custom.insert(crate::storage::hot_tail::HOT_TAIL_SEARCH_MAX_BYTES_ENV, "64MiB".to_string());
        let p16_custom = resolve_auto_sized_config(profile(16, 8), |k| custom.get(k).cloned());
        assert_eq!(p16_custom.hot_tail_ingest_max_bytes, 512 * MIB as usize);
        assert_eq!(p16_custom.hot_tail_search_max_bytes, 64 * MIB as usize);
        assert!(p16_custom.worst_case_total_budgeted_mib() <= 16 * 1024 * 72 / 100);
    }

    #[test]
    fn nan_6234_enrichment_cache_overrides_clamp_to_container_ram_budget() {
        let mut env = HashMap::new();
        env.insert(
            crate::ingest::enrich::IPINFO_CACHE_MAX_ENTRIES_ENV,
            "99999999".to_string(),
        );
        env.insert(
            crate::types::PREVALENCE_LOOKUP_CACHE_MAX_ENTRIES_ENV,
            "99999999".to_string(),
        );

        for (mem_mib, cpus) in [(256u64, 1usize), (512, 1), (1_024, 1), (2_048, 2), (8_192, 8)] {
            let prof = ContainerResourceProfile {
                memory_bytes: mem_mib * MIB,
                memory_from_cgroup: true,
                effective_cpus: cpus,
                cpus_from_cgroup: true,
            };
            let cfg = resolve_auto_sized_config(prof, |k| env.get(k).cloned());
            let one_pct = (prof.memory_bytes / 100) as usize;
            assert!(
                cfg.ipinfo_cache_max_bytes <= one_pct,
                "({mem_mib} MiB): ipinfo_cache_max_bytes {} exceeded 1% container RAM ({one_pct})",
                cfg.ipinfo_cache_max_bytes
            );
            let fuse_bytes =
                nano_budget::RuntimeResourceBudget::for_testing(prof.memory_bytes, cpus)
                    .prevalence_max_entities()
                    * 5
                    / 4;
            assert!(
                cfg.prevalence_lookup_cache_max_bytes <= one_pct + fuse_bytes,
                "({mem_mib} MiB): prevalence_lookup_cache_max_bytes {} exceeded 1% RAM + fuse ({})",
                cfg.prevalence_lookup_cache_max_bytes,
                one_pct + fuse_bytes
            );
            // Whole-process budget stays strictly OOM-safe even when BOTH cache overrides are set
            // adversarially to `99999999` (<= 65% on sub-GiB, <= 75% at 1 GiB floor, <= 72% on >= 2 GiB).
            let safe_override_cap = if mem_mib < 1_024 {
                mem_mib * 65 / 100
            } else if mem_mib < 2_048 {
                mem_mib * 75 / 100
            } else {
                mem_mib * 72 / 100
            };
            assert!(
                cfg.worst_case_total_budgeted_mib() <= safe_override_cap,
                "({mem_mib} MiB) with huge cache overrides exceeded OOM-safe cap: {} MiB > {safe_override_cap} MiB",
                cfg.worst_case_total_budgeted_mib()
            );
        }
    }

    #[test]
    fn nan_6246_behavior_delta_fold_budget_scales_and_clamps_overrides_in_whole_process_cap() {
        let empty = |_: &str| None;
        const MIB_U: usize = MIB as usize;

        // Verify combined NAN-6246 + NAN-6247 whole-process budget invariants across 256 MiB..256 GiB
        // with BOTH Hot Tail OFF and Hot Tail ON (`NANO_HOT_TAIL_ENABLED=true`).
        for hot_tail_on in [false, true] {
            let lookup = |k: &str| {
                if hot_tail_on && k == "NANO_HOT_TAIL_ENABLED" {
                    Some("true".to_string())
                } else {
                    None
                }
            };
            for (mem_mib, cpus, exp_comp, exp_dec, exp_io) in [
                (256u64, 1usize, MIB_U, 4 * MIB_U, 2usize),
                (512, 1, MIB_U, 8 * MIB_U, 2),
                (1_024, 2, 2 * MIB_U, 16 * MIB_U, 2),
                (2_048, 2, 4 * MIB_U, 32 * MIB_U, 4),
                (4_096, 4, 8 * MIB_U, 64 * MIB_U, 4),
                (8_192, 8, 16 * MIB_U, 128 * MIB_U, 8),
                (16_384, 8, 32 * MIB_U, 256 * MIB_U, 16),
                (24_576, 8, 48 * MIB_U, 384 * MIB_U, 16),
                (32_768, 16, 64 * MIB_U, 512 * MIB_U, 16),
                (65_536, 16, 64 * MIB_U, 512 * MIB_U, 16),
                (262_144, 60, 64 * MIB_U, 512 * MIB_U, 16),
            ] {
                if hot_tail_on && mem_mib < 2_048 {
                    // Hot Tail (`NANO_HOT_TAIL_ENABLED=true`) carries a 32 MiB minimum ring floor
                    // targeting >= 2 GiB search/ingest pods (matching `fable_p2_2`).
                    continue;
                }
                let prof = ContainerResourceProfile {
                    memory_bytes: mem_mib * MIB,
                    memory_from_cgroup: true,
                    effective_cpus: cpus,
                    cpus_from_cgroup: true,
                };
                let cfg = resolve_auto_sized_config(prof, lookup);
                assert_eq!(
                    cfg.behavior_delta_fold_budget.max_compressed_bytes, exp_comp,
                    "{mem_mib} MiB (hot_tail={hot_tail_on}) compressed cap"
                );
                assert_eq!(
                    cfg.behavior_delta_fold_budget.max_decoded_bytes, exp_dec,
                    "{mem_mib} MiB (hot_tail={hot_tail_on}) decoded cap"
                );
                assert_eq!(
                    cfg.behavior_delta_fold_budget.io_concurrency, exp_io,
                    "{mem_mib} MiB (hot_tail={hot_tail_on}) io_concurrency"
                );
                let max_total = if mem_mib < 1_024 {
                    mem_mib * 60 / 100
                } else {
                    mem_mib * 72 / 100
                };
                assert!(
                    cfg.worst_case_total_budgeted_mib() <= max_total,
                    "{mem_mib} MiB (hot_tail={hot_tail_on}) whole-process budget {} MiB > cap ({max_total} MiB)",
                    cfg.worst_case_total_budgeted_mib()
                );
            }
        }

        // Explicit oversized env overrides clamp cleanly inside container RAM bounds
        // (`>= 1 GiB`: `compressed <= ram / 64`, `decoded <= ram / 16`; `< 1 GiB`: `<= 2x auto`)
        // WITHOUT collapsing auto DuckDB slot sizing!
        let mut env = HashMap::new();
        env.insert(BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES_ENV, "10GB".to_string());
        env.insert(BEHAVIOR_DELTA_FOLD_DECODED_BYTES_ENV, "10GB".to_string());
        let base_2g = resolve_auto_sized_config(profile(2, 2), empty);
        let clamped_2g = resolve_auto_sized_config(profile(2, 2), |k| env.get(k).cloned());
        assert_eq!(
            clamped_2g.behavior_delta_fold_budget.max_compressed_bytes,
            32 * MIB_U
        );
        assert_eq!(
            clamped_2g.behavior_delta_fold_budget.max_decoded_bytes,
            128 * MIB_U
        );
        assert_eq!(
            clamped_2g.duckdb_memory_limit_mib,
            base_2g.duckdb_memory_limit_mib,
            "explicit behavior fold override must NOT collapse auto DuckDB slot sizing"
        );
        let prof_256m = ContainerResourceProfile {
            memory_bytes: 256 * MIB,
            memory_from_cgroup: true,
            effective_cpus: 1,
            cpus_from_cgroup: true,
        };
        let clamped_256m = resolve_auto_sized_config(prof_256m, |k| env.get(k).cloned());
        assert_eq!(
            clamped_256m.behavior_delta_fold_budget.max_compressed_bytes,
            2 * MIB_U
        );
        assert_eq!(
            clamped_256m.behavior_delta_fold_budget.max_decoded_bytes,
            8 * MIB_U
        );

        // Floor clamp protects tiny overrides against zero/sub-floor stalls.
        env.insert(BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES_ENV, "1024".to_string());
        env.insert(BEHAVIOR_DELTA_FOLD_DECODED_BYTES_ENV, "1024".to_string());
        let floored = resolve_auto_sized_config(profile(4, 4), |k| env.get(k).cloned());
        assert_eq!(
            floored.behavior_delta_fold_budget.max_compressed_bytes,
            MIN_BEHAVIOR_DELTA_FOLD_COMPRESSED_BYTES
        );
        assert_eq!(
            floored.behavior_delta_fold_budget.max_decoded_bytes,
            MIN_BEHAVIOR_DELTA_FOLD_DECODED_BYTES
        );
    }

    #[test]
    fn nan_6266_multivm_ingest_buffer_and_compactor_l1_throughput_stay_inside_72_pct_across_tiers() {
        let ht_on = |k: &str| {
            (k == crate::storage::hot_tail::HOT_TAIL_ENABLED_ENV).then(|| "true".to_string())
        };
        let mut prev_decoded = 0u64;
        for (gib, cpus) in [
            (2u64, 2usize),
            (4, 4),
            (8, 4),
            (16, 8),
            (24, 8),
            (28, 14),
            (32, 16),
            (64, 32),
            (128, 64),
        ] {
            let prof = profile(gib, cpus);
            let cfg = resolve_auto_sized_config(prof, ht_on);
            let max_total = prof.memory_mib() * 72 / 100;
            assert!(
                cfg.worst_case_total_budgeted_mib() <= max_total,
                "{gib} GiB whole-process budget {} MiB > 72% ({max_total} MiB)",
                cfg.worst_case_total_budgeted_mib()
            );
            assert!(
                cfg.compactor_max_decoded_wire_bytes >= prev_decoded,
                "{gib} GiB compactor_max_decoded_wire_bytes {} dipped below {prev_decoded}",
                cfg.compactor_max_decoded_wire_bytes
            );
            prev_decoded = cfg.compactor_max_decoded_wire_bytes;

            let budget = nano_budget::RuntimeResourceBudget::for_testing(prof.memory_bytes, cpus);
            let active = crate::storage::catalog::compaction_active_mem_permits(
                budget.distributed_compactor_workers(),
            );
            let ast_seg = crate::storage::catalog::resolve_compaction_max_ast_heap_bytes(
                active,
                prof.memory_bytes,
                crate::storage::catalog::SegmentFormat::Seg,
            );
            let max_seg_pct = if gib <= 16 { 35 } else { 42 };
            assert!(
                (active as u64).saturating_mul(ast_seg) <= prof.memory_bytes * max_seg_pct / 100,
                "{gib} GiB active={active} * ast_seg={ast_seg} > {max_seg_pct}% RAM"
            );
        }
    }
}
