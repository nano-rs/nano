// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unified runtime resource budget detector and dynamic auto-scaling formulas for `nano`.
//!
//! Works uniformly across Kubernetes / Helm pods (cgroup v2 & v1), Docker Compose containers
//! (both private and `--cgroupns=host`), systemd slices, and bare-metal Linux / macOS / BSD
//! hosts:
//!
//! ## Memory Budget Precedence
//! 1. Explicit override via `NANO_MEMORY_BUDGET_BYTES` (or legacy `NANO_OCSF_MEMORY_BUDGET_BYTES`
//!    if `NANO_MEMORY_BUDGET_BYTES` is unset / `"auto"` / empty). Accepts human strings (`"16GB"`,
//!    `"4096MB"`, `"1.5GiB"`) or exact byte integers (`>= 256 MiB`). Always clamped to the tightest
//!    finite cgroup limit and physical host RAM (`explicit.min(cgroup).min(host)`) so a stale
//!    override can never size in-process caps beyond the container OOM boundary. Source:
//!    [`BudgetSource::Env`] (or the tightening ceiling's source when clamped).
//! 2. Tightest finite hierarchical cgroup v2 (`memory.max`) / cgroup v1 (`memory.limit_in_bytes`)
//!    limit when strictly bounded below physical host RAM (or when host RAM is unavailable).
//!    Source: [`BudgetSource::CgroupV2`] or [`BudgetSource::CgroupV1`].
//! 3. Physical host RAM (`/proc/meminfo` on Linux, `sysctlbyname("hw.memsize")` on macOS,
//!    `sysctl -n hw.memsize` on BSD) scaled by `NANO_ROLE_MEMORY_SHARE_PCT` (`10..=100`, default
//!    `100`). Note: `NANO_ROLE_MEMORY_SHARE_PCT` is applied **only** when memory is **not**
//!    already explicitly overridden via env or strictly cgroup-capped below host RAM, so
//!    co-located bare-metal VMs split host RAM cleanly without double-shrinking dedicated
//!    Kubernetes pods. Source: [`BudgetSource::HostRam`].
//! 4. `4 GiB` conservative fallback (also scaled by `NANO_ROLE_MEMORY_SHARE_PCT` if set).
//!    Source: [`BudgetSource::Fallback`].
//!
//! ## CPU Budget Precedence
//! Tightest positive value across:
//! - explicit `NANO_CPU_BUDGET` (positive integer, ignoring `"auto"` / empty),
//! - hierarchical cgroup v2 (`cpu.max`, `cpuset.cpus.effective`) and cgroup v1
//!   (`cpu.cfs_quota_us` / `cpu.cfs_period_us`, `cpuset.cpus`),
//! - host `std::thread::available_parallelism()` (`>= 1`).

mod caps;
mod cgroup;
mod disk;
mod parse;

use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

pub use caps::{BehaviorDeltaFoldBudget, BehaviorLedgerBudget};
pub use cgroup::{
    cgroup_controller_candidate_paths, cgroup_memory_limit_candidate_paths,
    cgroup_memory_usage_candidate_paths, read_cgroup_cpu_limit, read_cgroup_memory_limit_bytes,
    read_cgroup_memory_limit_with_source, read_current_memory_usage_bytes,
    read_host_physical_memory_bytes,
    open_file_soft_limit,
};
pub use disk::{
    apply_duckdb_scratch_floor, dir_usage_bytes, disk_budget, disk_dev_id,
    partition_shared_volume_caps, partition_shared_volume_caps_with_existing,
    resolve_shared_disk_caps, DiskBudget, DiskConsumer, SharedVolumeDiskCaps,
    MIN_DUCKDB_SCRATCH_BYTES, SHARED_VOLUME_MAX_PCT,
};
pub use parse::{
    is_auto_or_empty, parse_cgroup_memory_limit, parse_cgroup_v1_cpu_quota,
    parse_cgroup_v2_cpu_max, parse_cpuset_cpu_count, parse_human_memory_bytes,
    parse_human_memory_bytes_u64, parse_human_memory_mib, parse_proc_meminfo_bytes,
    parse_proc_meminfo_total_bytes, parse_proc_status_vm_rss_bytes, GIB, KIB, MIB, TIB,
};

/// Conservative memory fallback (`4 GiB`) when neither cgroup limits nor host RAM are readable.
pub const FALLBACK_MEMORY_BYTES: u64 = 4 * GIB;
/// Floor for reported `memory_mib()` and explicit memory budget acceptance (`256 MiB`).
pub const MIN_EFFECTIVE_MEMORY_MIB: u64 = 256;
/// Floor in bytes (`256 MiB`).
pub const MIN_EFFECTIVE_MEMORY_BYTES: u64 = MIN_EFFECTIVE_MEMORY_MIB * MIB;
/// Minimum allowed `NANO_ROLE_MEMORY_SHARE_PCT` when scaling uncapped host RAM (`10%`).
pub const MIN_ROLE_MEMORY_SHARE_PCT: u8 = 10;

/// Primary environment variable for explicit process memory budget override.
pub const ENV_MEMORY_BUDGET_BYTES: &str = "NANO_MEMORY_BUDGET_BYTES";
/// Legacy environment variable honored as fallback when [`ENV_MEMORY_BUDGET_BYTES`] is unset/`auto`.
pub const ENV_LEGACY_OCSF_MEMORY_BUDGET_BYTES: &str = "NANO_OCSF_MEMORY_BUDGET_BYTES";
/// Optional host-RAM share percentage (`10..=100`, default `100`) for co-located uncapped roles.
pub const ENV_ROLE_MEMORY_SHARE_PCT: &str = "NANO_ROLE_MEMORY_SHARE_PCT";
/// Optional explicit CPU budget override (positive integer; ignores `"auto"`/empty).
pub const ENV_CPU_BUDGET: &str = "NANO_CPU_BUDGET";

/// Provenance of [`RuntimeResourceBudget::effective_memory_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetSource {
    /// Explicit `NANO_MEMORY_BUDGET_BYTES` (or legacy `NANO_OCSF_MEMORY_BUDGET_BYTES`).
    Env,
    /// Tightest finite Linux cgroup v2 `memory.max` bound.
    CgroupV2,
    /// Tightest finite Linux cgroup v1 `memory.limit_in_bytes` bound.
    CgroupV1,
    /// Physical host RAM (`/proc/meminfo` or macOS/BSD `sysctl`), optionally scaled by
    /// `NANO_ROLE_MEMORY_SHARE_PCT`.
    HostRam,
    /// Conservative `4 GiB` fallback when neither cgroup limits nor host RAM were readable.
    Fallback,
}

impl BudgetSource {
    /// Stable lowercase identifier for structured logs and telemetry.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Env => "env",
            Self::CgroupV2 => "cgroup_v2",
            Self::CgroupV1 => "cgroup_v1",
            Self::HostRam => "host_ram",
            Self::Fallback => "fallback",
        }
    }
}

impl fmt::Display for BudgetSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resolved effective memory and CPU envelope for the current process / container / host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeResourceBudget {
    /// Effective memory budget in bytes.
    pub effective_memory_bytes: u64,
    /// Effective CPU count (`>= 1`).
    pub effective_cpus: usize,
    /// Provenance of `effective_memory_bytes`.
    pub memory_source: BudgetSource,
    /// `true` when `effective_cpus` is strictly constrained below host parallelism by a cgroup
    /// CPU quota or cpuset affinity (and not superseded by a tighter `NANO_CPU_BUDGET`).
    pub cpus_from_cgroup: bool,
    /// Applied role memory share percentage (`1..=100`, default `100`).
    ///
    /// Equal to `100` when memory came from [`BudgetSource::Env`], [`BudgetSource::CgroupV2`], or
    /// [`BudgetSource::CgroupV1`]; reflects the clamped `NANO_ROLE_MEMORY_SHARE_PCT` (`10..=100`)
    /// when applied to [`BudgetSource::HostRam`] or [`BudgetSource::Fallback`].
    pub role_memory_share_pct: u8,
}

impl RuntimeResourceBudget {
    /// Return the process-wide cached [`RuntimeResourceBudget`].
    pub fn detect() -> &'static RuntimeResourceBudget {
        static DETECTED: OnceLock<RuntimeResourceBudget> = OnceLock::new();
        DETECTED.get_or_init(Self::detect_uncached)
    }

    /// Probe live environment, cgroups, and host hardware without reading or populating the
    /// process-wide `OnceLock` cache.
    pub fn detect_uncached() -> Self {
        let host_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .max(1);
        let cgroup_cpus = read_cgroup_cpu_limit();
        let cgroup_memory = read_cgroup_memory_limit_with_source();
        let host_memory = read_host_physical_memory_bytes();
        Self::detect_with(cgroup_memory, host_memory, cgroup_cpus, host_cpus, |k| {
            std::env::var(k).ok()
        })
    }

    /// Pure deterministic resolver for unit tests and simulations.
    ///
    /// - `cgroup_memory`: tightest finite cgroup limit `(bytes, BudgetSource::CgroupV2 | CgroupV1)`.
    /// - `host_memory`: physical host RAM in bytes.
    /// - `cgroup_cpus`: tightest finite cgroup CPU quota/cpuset count.
    /// - `host_cpus`: host logical CPU count (floored at `1`).
    /// - `lookup_env`: environment variable lookup function.
    pub fn detect_with<F>(
        cgroup_memory: Option<(u64, BudgetSource)>,
        host_memory: Option<u64>,
        cgroup_cpus: Option<usize>,
        host_cpus: usize,
        lookup_env: F,
    ) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let host_cpus = host_cpus.max(1);

        let explicit_cpus = lookup_env(ENV_CPU_BUDGET)
            .as_deref()
            .filter(|s| !is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&n| n > 0);

        let valid_cgroup_cpus = cgroup_cpus.filter(|&n| n > 0);
        let (effective_cpus, cpus_from_cgroup) = {
            let mut eff = host_cpus;
            let mut from_cg = false;
            if let Some(cg) = valid_cgroup_cpus {
                if cg < eff {
                    eff = cg;
                    from_cg = true;
                }
            }
            if let Some(exp) = explicit_cpus {
                if exp < eff {
                    eff = exp;
                    from_cg = false;
                }
            }
            (eff.max(1), from_cg)
        };

        let explicit_memory = parse_env_memory_override(&lookup_env, ENV_MEMORY_BUDGET_BYTES)
            .or_else(|| {
                parse_env_memory_override(&lookup_env, ENV_LEGACY_OCSF_MEMORY_BUDGET_BYTES)
            });

        let requested_share_pct = lookup_env(ENV_ROLE_MEMORY_SHARE_PCT)
            .as_deref()
            .filter(|s| !is_auto_or_empty(s))
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .map(|p| (p.min(100) as u8).clamp(MIN_ROLE_MEMORY_SHARE_PCT, 100))
            .unwrap_or(100);

        let (effective_memory_bytes, memory_source, role_memory_share_pct) =
            if let Some(explicit) = explicit_memory {
                // Never allow an explicit memory override to exceed a finite cgroup limit or
                // physical host RAM (prevents stale `.env` overrides from sizing caps past the
                // container OOM boundary).
                let mut clamped = explicit;
                let mut source = BudgetSource::Env;
                if let Some((cg, cg_src)) = cgroup_memory {
                    if cg < clamped {
                        clamped = cg;
                        source = normalize_cgroup_source(cg_src);
                    }
                }
                if let Some(host) = host_memory {
                    if host < clamped {
                        clamped = host;
                        if cgroup_memory.is_none_or(|(cg, _)| host < cg) {
                            source = BudgetSource::HostRam;
                        }
                    }
                }
                if clamped < explicit {
                    tracing::warn!(
                        requested_bytes = explicit,
                        clamped_bytes = clamped,
                        cgroup_bytes = cgroup_memory.map(|(b, _)| b),
                        host_bytes = host_memory,
                        effective_source = source.as_str(),
                        "explicit memory budget override exceeded container/host ceiling; clamping"
                    );
                }
                (clamped, source, 100)
            } else {
                match (cgroup_memory, host_memory) {
                    // Strictly cgroup-capped below host RAM (or host RAM unavailable):
                    // orchestrator already isolated this role's memory slice.
                    (Some((cg, src)), Some(host)) if cg < host => {
                        let source = normalize_cgroup_source(src);
                        (cg, source, 100)
                    }
                    (Some((cg, src)), None) => {
                        let source = normalize_cgroup_source(src);
                        (cg, source, 100)
                    }
                    // Uncapped on host (no finite cgroup limit, or cgroup limit >= host RAM):
                    // scale physical host RAM by NANO_ROLE_MEMORY_SHARE_PCT.
                    (_, Some(host)) => {
                        let scaled = apply_role_share(host, requested_share_pct);
                        (scaled, BudgetSource::HostRam, requested_share_pct)
                    }
                    // Fallback when neither cgroup limits nor host RAM are readable.
                    (None, None) => {
                        let scaled = apply_role_share(FALLBACK_MEMORY_BYTES, requested_share_pct);
                        (scaled, BudgetSource::Fallback, requested_share_pct)
                    }
                }
            };

        Self {
            effective_memory_bytes,
            effective_cpus,
            memory_source,
            cpus_from_cgroup,
            role_memory_share_pct,
        }
    }

    /// Construct a deterministic [`RuntimeResourceBudget`] for unit tests.
    pub const fn for_testing(effective_memory_bytes: u64, effective_cpus: usize) -> Self {
        let cpus = if effective_cpus == 0 {
            1
        } else {
            effective_cpus
        };
        Self {
            effective_memory_bytes,
            effective_cpus: cpus,
            memory_source: BudgetSource::CgroupV2,
            cpus_from_cgroup: true,
            role_memory_share_pct: 100,
        }
    }

    /// Effective memory budget in whole MiB (floored at [`MIN_EFFECTIVE_MEMORY_MIB`]).
    #[inline]
    pub fn memory_mib(&self) -> u64 {
        (self.effective_memory_bytes / MIB).max(MIN_EFFECTIVE_MEMORY_MIB)
    }

    /// `true` when memory came from an explicit env override or a finite cgroup bound.
    #[inline]
    pub fn memory_from_cgroup(&self) -> bool {
        matches!(
            self.memory_source,
            BudgetSource::Env | BudgetSource::CgroupV2 | BudgetSource::CgroupV1
        )
    }

    /// Convenience alias for [`disk_budget`].
    #[inline]
    pub fn disk_budget(path: &Path) -> Option<DiskBudget> {
        disk::disk_budget(path)
    }

    /// Emit the unified startup log (`runtime_resource_budget_resolved`) for `service`.
    pub fn log_resolved(&self, service: &str) {
        let bl = self.behavior_ledger_budget();
        tracing::info!(
            service,
            memory_source = ?self.memory_source,
            effective_memory_mib = self.memory_mib(),
            effective_cpus = self.effective_cpus,
            cpus_from_cgroup = self.cpus_from_cgroup,
            role_memory_share_pct = self.role_memory_share_pct,
            scale_tier_multiplier = self.scale_tier_multiplier(),
            entity_dir_builder_max_bytes = self.entity_dir_builder_max_bytes(),
            entity_dir_snapshot_max_bytes = self.entity_dir_snapshot_max_bytes(),
            entity_dir_max_entities = self.entity_dir_max_entities(),
            prevalence_max_entities = self.prevalence_max_entities(),
            prevalence_snapshot_wire_budget_bytes = self.prevalence_snapshot_wire_budget_bytes(),
            prevalence_builder_state_max_bytes = self.prevalence_builder_state_max_bytes(),
            behavior_ledger_ram_bytes = bl.total_ram_bytes,
            behavior_ledger_hot_profiles_bytes = bl.hot_profiles_bytes,
            behavior_ledger_route_hll_capacity = bl.route_hll_capacity,
            behavior_ledger_reducer_bytes = bl.reducer_bytes,
            behavior_ledger_disk_cap_bytes = bl.disk_cap_bytes,
            view_memory_global_bytes = self.view_memory_global_bytes(),
            view_memory_request_bytes = self.view_memory_request_bytes(),
            compactor_workers = self.compactor_workers(),
            distributed_compactor_workers = self.distributed_compactor_workers(),
            distributed_compactor_max_chunks_per_cycle = self.distributed_compactor_max_chunks_per_cycle(),
            compactor_max_batch_raw_bytes = self.compactor_max_batch_raw_bytes(),
            compactor_max_batch_wire_bytes = self.compactor_max_batch_wire_bytes(),
            compactor_max_batch_rows = self.compactor_max_batch_rows(),
            compactor_l2_compact_threshold = self.compactor_l2_compact_threshold(),
            ingest_flusher_buffer_bytes = self.ingest_flusher_buffer_bytes(),
            multivm_ingest_buffer_bytes = self.multivm_ingest_buffer_bytes(),
            ingest_max_adaptive_flush_rows = self.ingest_max_adaptive_flush_rows(),
            ingest_hot_tail_max_adaptive_flush_secs = self.ingest_hot_tail_max_adaptive_flush_secs(),
            ingest_max_inflight_bytes = self.ingest_max_inflight_bytes(),
            ingest_idempotency_max_keys = self.ingest_idempotency_max_keys(),
            ram_range_cache_bytes = self.ram_range_cache_bytes(),
            index_ram_budget_bytes = self.index_ram_budget_bytes(),
            remote_max_open_readers = self.remote_max_open_readers(),
            local_max_open_readers = self.local_max_open_readers(),
            gear1_max_groups = self.gear1_max_groups(),
            gear1_agg_heap_budget_bytes = self.gear1_agg_heap_budget_bytes(),
            gear1_agg_global_heap_budget_bytes = self.gear1_agg_global_heap_budget_bytes(),
            lookup_cache_max_bytes = self.lookup_cache_max_bytes(),
            search_worker_threads = self.search_worker_threads(),
            post_pipeline_scan_cap = self.post_pipeline_scan_cap(),
            preflight_max_interactive_rows = self.preflight_max_interactive_rows(),
            pg_pool_max_connections = self.pg_pool_max_connections(),
            "runtime_resource_budget_resolved"
        );
    }
}

fn normalize_cgroup_source(src: BudgetSource) -> BudgetSource {
    match src {
        BudgetSource::CgroupV1 => BudgetSource::CgroupV1,
        _ => BudgetSource::CgroupV2,
    }
}

fn parse_env_memory_override<F>(lookup_env: &F, key: &str) -> Option<u64>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = lookup_env(key)?;
    if is_auto_or_empty(&raw) {
        return None;
    }
    match parse_human_memory_bytes_u64(&raw) {
        Some(bytes) if bytes >= MIN_EFFECTIVE_MEMORY_BYTES => Some(bytes),
        Some(bytes) => {
            tracing::warn!(
                env_var = key,
                value = %raw.trim(),
                parsed_bytes = bytes,
                min_bytes = MIN_EFFECTIVE_MEMORY_BYTES,
                "ignoring memory budget override below 256 MiB safety floor"
            );
            None
        }
        None => {
            tracing::warn!(
                env_var = key,
                value = %raw.trim(),
                "ignoring malformed memory budget override"
            );
            None
        }
    }
}

fn apply_role_share(base_bytes: u64, pct: u8) -> u64 {
    if pct >= 100 {
        return base_bytes;
    }
    let scaled = ((base_bytes as u128).saturating_mul(pct as u128) / 100) as u64;
    let floor = MIN_EFFECTIVE_MEMORY_BYTES.min(base_bytes);
    scaled.max(floor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::PathBuf;

    use crate::cgroup::{
        read_cgroup_cpu_limit_with_reader, read_cgroup_memory_limit_with_reader,
        read_current_memory_usage_with_reader,
    };

    const MIB_U: usize = MIB as usize;
    const GIB_U: usize = GIB as usize;

    fn empty_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn profile_matrix_4g_16g_64g_256g_matches_blueprint_formulas() {
        // 4 GiB / 4 vCPU
        let b4 = RuntimeResourceBudget::for_testing(4 * GIB, 4);
        assert_eq!(b4.memory_mib(), 4_096);
        assert_eq!(b4.scale_tier_multiplier(), 1);
        assert_eq!(b4.entity_dir_builder_max_bytes(), (4 * GIB as u128 * 12 / 100) as usize);
        assert_eq!(b4.entity_dir_snapshot_max_bytes(), (4 * GIB as u128 * 20 / 100) as usize);
        assert_eq!(b4.entity_dir_max_entities(), 500_000);
        assert_eq!(b4.entity_dir_deltas_per_upload(), 512);
        assert_eq!(b4.prevalence_max_entities(), 262_144);
        assert_eq!(b4.prevalence_snapshot_wire_budget_bytes(), (4 * GIB as u128 * 8 / 100) as usize);
        assert_eq!(
            b4.prevalence_snapshot_decode_cap_bytes(),
            b4.prevalence_snapshot_wire_budget_bytes() * 3 / 2
        );
        assert_eq!(b4.prevalence_builder_state_max_bytes(), GIB_U);
        assert_eq!(b4.prevalence_deltas_per_upload(), 512);
        assert_eq!(b4.view_memory_global_bytes(), (4 * GIB as u128 * 35 / 100) as usize);
        assert_eq!(b4.view_memory_request_bytes(), b4.view_memory_global_bytes() / 3);
        assert_eq!(b4.compactor_workers(), 1);
        assert_eq!(b4.compactor_max_batch_raw_bytes(), 64 * MIB);
        assert_eq!(b4.compactor_max_batch_wire_bytes(), 16 * MIB);
        assert_eq!(b4.compactor_max_batch_rows(), 131_072);
        assert_eq!(b4.compactor_l2_compact_threshold(), 4);
        assert_eq!(b4.compactor_max_chunks_per_cycle(), 64);
        assert_eq!(b4.compactor_max_cold_per_cycle(), 128);
        assert_eq!(b4.compactor_max_tombstones_per_cycle(), 1_000);
        assert_eq!(b4.compactor_tombstone_gc_concurrency(), 16);
        assert_eq!(b4.ingest_flusher_buffer_bytes(), 512 * MIB_U);
        assert_eq!(b4.ingest_max_adaptive_flush_rows(), 65_536);
        assert_eq!(b4.ingest_max_inflight_bytes(), 256 * MIB_U);
        assert_eq!(b4.ingest_max_inflight_batches(), 32);
        assert_eq!(b4.ingest_idempotency_max_keys(), 65_536);
        assert_eq!(b4.ingest_max_vector_native_conns(), 512);
        assert_eq!(b4.ingest_flush_concurrency(), 4);
        assert_eq!(b4.ram_range_cache_bytes(), (4 * GIB as u128 * 6 / 100) as usize);
        assert_eq!(b4.index_ram_budget_bytes(), (4 * GIB as u128 * 2 / 100) as usize);
        assert_eq!(b4.remote_max_open_readers(), 1_024);
        assert_eq!(b4.local_max_open_readers(), 512);
        assert_eq!(b4.gear1_max_groups(), 131_072);
        assert_eq!(b4.gear1_agg_heap_budget_bytes(), 64 * MIB_U);
        assert_eq!(b4.gear1_agg_global_heap_budget_bytes(), 512 * MIB_U);
        assert_eq!(b4.lookup_cache_max_bytes(), (4 * GIB as u128 * 5 / 100) as usize);
        assert_eq!(b4.risk_aggregate_max_bytes(), (4 * GIB as u128 * 4 / 100) as usize);
        assert_eq!(b4.search_worker_threads(), 4);
        assert_eq!(b4.post_pipeline_scan_cap(), 50_000);
        assert_eq!(b4.preflight_max_interactive_rows(), 10_000_000);
        assert_eq!(b4.preflight_max_cold_files(), 32);
        assert_eq!(b4.detection_max_seen_segments(), 100_000);
        assert_eq!(b4.detection_dedup_cache_capacity(), 100_000);
        assert_eq!(b4.ioc_json_max_file_bytes(), (4 * GIB as u128 * 5 / 100) as usize);
        assert_eq!(b4.ioc_feed_max_indicators(), 500_000);
        assert_eq!(b4.mmdb_or_radix_max_file_bytes(), 512 * MIB_U);
        assert_eq!(b4.pg_pool_max_connections(), 4);

        // 16 GiB / 8 vCPU
        let b16 = RuntimeResourceBudget::for_testing(16 * GIB, 8);
        assert_eq!(b16.scale_tier_multiplier(), 2);
        assert_eq!(b16.entity_dir_builder_max_bytes(), (16 * GIB as u128 * 12 / 100) as usize);
        assert_eq!(b16.entity_dir_snapshot_max_bytes(), (16 * GIB as u128 * 20 / 100) as usize);
        assert_eq!(b16.entity_dir_max_entities(), 1_048_576);
        assert_eq!(b16.entity_dir_deltas_per_upload(), 2_048);
        assert_eq!(b16.prevalence_max_entities(), 1_048_576);
        assert_eq!(b16.prevalence_snapshot_wire_budget_bytes(), 512 * MIB_U);
        assert_eq!(b16.prevalence_snapshot_decode_cap_bytes(), 768 * MIB_U);
        assert_eq!(b16.prevalence_builder_state_max_bytes(), 4 * GIB_U);
        assert_eq!(b16.prevalence_deltas_per_upload(), 2_048);
        assert_eq!(b16.view_memory_global_bytes(), (16 * GIB as u128 * 35 / 100) as usize);
        assert_eq!(b16.view_memory_request_bytes(), b16.view_memory_global_bytes() / 3);
        assert_eq!(b16.compactor_workers(), 4);
        assert_eq!(b16.compactor_max_batch_raw_bytes(), 256 * MIB);
        assert_eq!(b16.compactor_max_batch_wire_bytes(), 64 * MIB);
        assert_eq!(b16.compactor_max_batch_rows(), 262_144);
        assert_eq!(b16.compactor_l2_compact_threshold(), 8);
        assert_eq!(b16.compactor_max_chunks_per_cycle(), 128);
        assert_eq!(b16.compactor_max_cold_per_cycle(), 256);
        assert_eq!(b16.compactor_max_tombstones_per_cycle(), 4_000);
        assert_eq!(b16.compactor_tombstone_gc_concurrency(), 32);
        assert_eq!(b16.ingest_flusher_buffer_bytes(), 2 * GIB_U);
        assert_eq!(b16.ingest_max_adaptive_flush_rows(), 131_072);
        assert_eq!(b16.ingest_max_inflight_bytes(), GIB_U);
        assert_eq!(b16.ingest_max_inflight_batches(), 32);
        assert_eq!(b16.ingest_idempotency_max_keys(), 262_144);
        assert_eq!(b16.ingest_max_vector_native_conns(), 512);
        assert_eq!(b16.ingest_flush_concurrency(), 8);
        assert_eq!(b16.ram_range_cache_bytes(), (16 * GIB as u128 * 6 / 100) as usize);
        assert_eq!(b16.index_ram_budget_bytes(), (16 * GIB as u128 * 2 / 100) as usize);
        assert_eq!(b16.remote_max_open_readers(), 4_096);
        assert_eq!(b16.local_max_open_readers(), 1_024);
        assert_eq!(b16.gear1_max_groups(), 524_288);
        assert_eq!(b16.gear1_agg_heap_budget_bytes(), 256 * MIB_U);
        assert_eq!(b16.gear1_agg_global_heap_budget_bytes(), 2 * GIB_U);
        assert_eq!(b16.lookup_cache_max_bytes(), (16 * GIB as u128 * 5 / 100) as usize);
        assert_eq!(b16.risk_aggregate_max_bytes(), (16 * GIB as u128 * 4 / 100) as usize);
        assert_eq!(b16.search_worker_threads(), 8);
        assert_eq!(b16.post_pipeline_scan_cap(), 100_000);
        assert_eq!(b16.preflight_max_interactive_rows(), 20_000_000);
        assert_eq!(b16.preflight_max_cold_files(), 64);
        assert_eq!(b16.detection_max_seen_segments(), 400_000);
        assert_eq!(b16.detection_dedup_cache_capacity(), 400_000);
        assert_eq!(b16.ioc_json_max_file_bytes(), (16 * GIB as u128 * 5 / 100) as usize);
        assert_eq!(b16.ioc_feed_max_indicators(), 2_000_000);
        assert_eq!(b16.mmdb_or_radix_max_file_bytes(), (16 * GIB as u128 * 10 / 100) as usize);
        assert_eq!(b16.pg_pool_max_connections(), 8);

        // 64 GiB / 32 vCPU
        let b64 = RuntimeResourceBudget::for_testing(64 * GIB, 32);
        assert_eq!(b64.scale_tier_multiplier(), 4);
        assert_eq!(b64.entity_dir_builder_max_bytes(), 2 * GIB_U);
        assert_eq!(b64.entity_dir_snapshot_max_bytes(), 4 * GIB_U);
        assert_eq!(b64.entity_dir_max_entities(), 4_194_304);
        assert_eq!(b64.entity_dir_deltas_per_upload(), 8_192);
        assert_eq!(b64.prevalence_max_entities(), 4_194_304);
        assert_eq!(b64.prevalence_snapshot_wire_budget_bytes(), 512 * MIB_U);
        assert_eq!(b64.prevalence_snapshot_decode_cap_bytes(), 768 * MIB_U);
        assert_eq!(b64.prevalence_builder_state_max_bytes(), 4 * GIB_U);
        assert_eq!(b64.prevalence_deltas_per_upload(), 8_192);
        assert_eq!(b64.view_memory_global_bytes(), (64 * GIB as u128 * 35 / 100) as usize);
        assert_eq!(b64.view_memory_request_bytes(), 4 * GIB_U);
        assert_eq!(b64.compactor_workers(), 16);
        assert_eq!(b64.compactor_max_batch_raw_bytes(), 768 * MIB);
        assert_eq!(b64.compactor_max_batch_wire_bytes(), 192 * MIB);
        assert_eq!(b64.compactor_max_batch_rows(), 524_288);
        assert_eq!(b64.compactor_l2_compact_threshold(), 8);
        assert_eq!(b64.compactor_max_chunks_per_cycle(), 512);
        assert_eq!(b64.compactor_max_cold_per_cycle(), 1_024);
        assert_eq!(b64.compactor_max_tombstones_per_cycle(), 16_000);
        assert_eq!(b64.compactor_tombstone_gc_concurrency(), 128);
        assert_eq!(b64.ingest_flusher_buffer_bytes(), 8 * GIB_U);
        assert_eq!(b64.ingest_max_adaptive_flush_rows(), 262_144);
        assert_eq!(b64.ingest_max_inflight_bytes(), 2 * GIB_U);
        assert_eq!(b64.ingest_max_inflight_batches(), 96);
        assert_eq!(b64.ingest_idempotency_max_keys(), 1_048_576);
        assert_eq!(b64.ingest_max_vector_native_conns(), 2_048);
        assert_eq!(b64.ingest_flush_concurrency(), 16);
        assert_eq!(b64.ram_range_cache_bytes(), (64 * GIB as u128 * 6 / 100) as usize);
        assert_eq!(b64.index_ram_budget_bytes(), (64 * GIB as u128 * 2 / 100) as usize);
        assert_eq!(b64.remote_max_open_readers(), 16_384);
        assert_eq!(b64.local_max_open_readers(), 4_096);
        assert_eq!(b64.gear1_max_groups(), 2_000_000);
        assert_eq!(b64.gear1_agg_heap_budget_bytes(), 512 * MIB_U);
        assert_eq!(b64.gear1_agg_global_heap_budget_bytes(), 4 * GIB_U);
        assert_eq!(b64.lookup_cache_max_bytes(), (64 * GIB as u128 * 5 / 100) as usize);
        assert_eq!(b64.risk_aggregate_max_bytes(), 2 * GIB_U);
        assert_eq!(b64.search_worker_threads(), 32);
        assert_eq!(b64.post_pipeline_scan_cap(), 200_000);
        assert_eq!(b64.preflight_max_interactive_rows(), 80_000_000);
        assert_eq!(b64.preflight_max_cold_files(), 256);
        assert_eq!(b64.detection_max_seen_segments(), 1_600_000);
        assert_eq!(b64.detection_dedup_cache_capacity(), 1_600_000);
        assert_eq!(b64.ioc_json_max_file_bytes(), GIB_U);
        assert_eq!(b64.ioc_feed_max_indicators(), 5_000_000);
        assert_eq!(b64.mmdb_or_radix_max_file_bytes(), 2 * GIB_U);
        assert_eq!(b64.pg_pool_max_connections(), 32);

        // 256 GiB / 64 vCPU bare-metal
        let b256 = RuntimeResourceBudget::for_testing(256 * GIB, 64);
        assert_eq!(b256.scale_tier_multiplier(), 8);
        assert_eq!(b256.entity_dir_builder_max_bytes(), 2 * GIB_U);
        assert_eq!(b256.entity_dir_snapshot_max_bytes(), 4 * GIB_U);
        assert_eq!(b256.entity_dir_max_entities(), 5_000_000);
        assert_eq!(b256.entity_dir_deltas_per_upload(), 8_192);
        assert_eq!(b256.prevalence_max_entities(), 5_000_000);
        assert_eq!(b256.prevalence_snapshot_wire_budget_bytes(), 512 * MIB_U);
        assert_eq!(b256.prevalence_snapshot_decode_cap_bytes(), 768 * MIB_U);
        assert_eq!(b256.prevalence_builder_state_max_bytes(), 4 * GIB_U);
        assert_eq!(b256.prevalence_deltas_per_upload(), 8_192);
        assert_eq!(b256.view_memory_global_bytes(), (256 * GIB as u128 * 35 / 100) as usize);
        assert_eq!(b256.view_memory_request_bytes(), 4 * GIB_U);
        assert_eq!(b256.compactor_workers(), 32);
        assert_eq!(b256.compactor_max_batch_raw_bytes(), 768 * MIB);
        assert_eq!(b256.compactor_max_batch_wire_bytes(), 192 * MIB);
        assert_eq!(b256.compactor_max_batch_rows(), 524_288);
        assert_eq!(b256.compactor_l2_compact_threshold(), 8);
        assert_eq!(b256.compactor_max_chunks_per_cycle(), 512);
        assert_eq!(b256.compactor_max_cold_per_cycle(), 1_024);
        assert_eq!(b256.compactor_max_tombstones_per_cycle(), 20_000);
        assert_eq!(b256.compactor_tombstone_gc_concurrency(), 128);
        assert_eq!(b256.ingest_flusher_buffer_bytes(), 16 * GIB_U);
        assert_eq!(b256.ingest_max_adaptive_flush_rows(), 262_144);
        assert_eq!(b256.ingest_max_inflight_bytes(), 2 * GIB_U);
        assert_eq!(b256.ingest_max_inflight_batches(), 96);
        assert_eq!(b256.ingest_idempotency_max_keys(), 2_097_152);
        assert_eq!(b256.ingest_max_vector_native_conns(), 4_096);
        assert_eq!(b256.ingest_flush_concurrency(), 16);
        assert_eq!(b256.ram_range_cache_bytes(), 8 * GIB_U);
        assert_eq!(b256.index_ram_budget_bytes(), 2 * GIB_U);
        assert_eq!(b256.remote_max_open_readers(), 16_384);
        assert_eq!(b256.local_max_open_readers(), 4_096);
        assert_eq!(b256.gear1_max_groups(), 2_000_000);
        assert_eq!(b256.gear1_agg_heap_budget_bytes(), 512 * MIB_U);
        assert_eq!(b256.gear1_agg_global_heap_budget_bytes(), 4 * GIB_U);
        assert_eq!(b256.lookup_cache_max_bytes(), 4 * GIB_U);
        assert_eq!(b256.risk_aggregate_max_bytes(), 2 * GIB_U);
        assert_eq!(b256.search_worker_threads(), 32);
        assert_eq!(b256.post_pipeline_scan_cap(), 400_000);
        assert_eq!(b256.preflight_max_interactive_rows(), 160_000_000);
        assert_eq!(b256.preflight_max_cold_files(), 512);
        assert_eq!(b256.detection_max_seen_segments(), 2_000_000);
        assert_eq!(b256.detection_dedup_cache_capacity(), 2_000_000);
        assert_eq!(b256.ioc_json_max_file_bytes(), GIB_U);
        assert_eq!(b256.ioc_feed_max_indicators(), 5_000_000);
        assert_eq!(b256.mmdb_or_radix_max_file_bytes(), 2 * GIB_U);
        assert_eq!(b256.pg_pool_max_connections(), 32);

        // Floor checks on a tiny 512 MiB / 1 vCPU container
        let b_tiny = RuntimeResourceBudget::for_testing(512 * MIB, 1);
        assert_eq!(b_tiny.entity_dir_builder_max_bytes(), 96 * MIB_U);
        assert_eq!(b_tiny.entity_dir_snapshot_max_bytes(), 128 * MIB_U);
        assert_eq!(b_tiny.entity_dir_max_entities(), 500_000);
        assert_eq!(b_tiny.prevalence_max_entities(), 150_000);
        assert_eq!(b_tiny.prevalence_snapshot_wire_budget_bytes(), 48 * MIB_U);
        assert_eq!(b_tiny.prevalence_snapshot_decode_cap_bytes(), 72 * MIB_U);
        assert_eq!(b_tiny.prevalence_builder_state_max_bytes(), 512 * MIB_U);
        assert_eq!(b_tiny.view_memory_global_bytes(), (512 * MIB as u128 * 35 / 100) as usize);
        assert_eq!(b_tiny.compactor_workers(), 1);
        assert_eq!(b_tiny.compactor_max_batch_raw_bytes(), 32 * MIB);
        assert_eq!(b_tiny.compactor_max_batch_wire_bytes(), 16 * MIB);
        assert_eq!(b_tiny.compactor_max_batch_rows(), 131_072);
        assert_eq!(b_tiny.compactor_l2_compact_threshold(), 4);
        assert_eq!(b_tiny.ingest_flusher_buffer_bytes(), 64 * MIB_U);
        assert_eq!(b_tiny.ingest_max_adaptive_flush_rows(), 65_536);
        assert_eq!(b_tiny.ingest_max_inflight_bytes(), 64 * MIB_U);
        assert_eq!(b_tiny.ingest_max_inflight_batches(), 32);
        assert_eq!(b_tiny.ingest_flush_concurrency(), 4);
        assert_eq!(b_tiny.ram_range_cache_bytes(), 32 * MIB_U);
        assert_eq!(b_tiny.index_ram_budget_bytes(), 16 * MIB_U);
        assert_eq!(b_tiny.remote_max_open_readers(), 1_024);
        assert_eq!(b_tiny.local_max_open_readers(), 512);
        assert_eq!(b_tiny.gear1_max_groups(), 65_536);
        assert_eq!(b_tiny.gear1_agg_heap_budget_bytes(), 64 * MIB_U);
        assert_eq!(b_tiny.gear1_agg_global_heap_budget_bytes(), 64 * MIB_U);
        assert_eq!(b_tiny.lookup_cache_max_bytes(), 32 * MIB_U);
        assert_eq!(b_tiny.risk_aggregate_max_bytes(), 64 * MIB_U);
        assert_eq!(b_tiny.search_worker_threads(), 2);
        assert_eq!(b_tiny.ioc_json_max_file_bytes(), 128 * MIB_U);
        assert_eq!(b_tiny.ioc_feed_max_indicators(), 250_000);
        assert_eq!(b_tiny.mmdb_or_radix_max_file_bytes(), 512 * MIB_U);
        assert_eq!(b_tiny.pg_pool_max_connections(), 4);
    }

    #[test]
    fn memory_and_cpu_precedence_with_overrides_and_role_share() {
        // 1. Explicit NANO_MEMORY_BUDGET_BYTES wins (human string and exact bytes).
        let mut env = HashMap::new();
        env.insert(ENV_MEMORY_BUDGET_BYTES, "16GB".to_string());
        env.insert(ENV_LEGACY_OCSF_MEMORY_BUDGET_BYTES, "8GB".to_string());
        env.insert(ENV_ROLE_MEMORY_SHARE_PCT, "50".to_string());
        let b = RuntimeResourceBudget::detect_with(
            Some((32 * GIB, BudgetSource::CgroupV2)),
            Some(64 * GIB),
            Some(8),
            16,
            |k| env.get(k).cloned(),
        );
        assert_eq!(b.effective_memory_bytes, 16 * GIB);
        assert_eq!(b.memory_source, BudgetSource::Env);
        assert_eq!(b.role_memory_share_pct, 100);
        assert_eq!(b.effective_cpus, 8);
        assert!(b.cpus_from_cgroup);

        // 2. "auto" on NANO_MEMORY_BUDGET_BYTES falls back to legacy NANO_OCSF_MEMORY_BUDGET_BYTES.
        env.insert(ENV_MEMORY_BUDGET_BYTES, " AUTO ".to_string());
        env.insert(ENV_LEGACY_OCSF_MEMORY_BUDGET_BYTES, (12 * GIB).to_string());
        let b_legacy = RuntimeResourceBudget::detect_with(
            Some((32 * GIB, BudgetSource::CgroupV2)),
            Some(64 * GIB),
            None,
            16,
            |k| env.get(k).cloned(),
        );
        assert_eq!(b_legacy.effective_memory_bytes, 12 * GIB);
        assert_eq!(b_legacy.memory_source, BudgetSource::Env);
        assert_eq!(b_legacy.role_memory_share_pct, 100);

        // 3. Strictly cgroup-capped container ignores NANO_ROLE_MEMORY_SHARE_PCT (no double-shrink).
        let mut share_env = HashMap::new();
        share_env.insert(ENV_ROLE_MEMORY_SHARE_PCT, "40".to_string());
        let b_cg_v2 = RuntimeResourceBudget::detect_with(
            Some((16 * GIB, BudgetSource::CgroupV2)),
            Some(64 * GIB),
            Some(4),
            16,
            |k| share_env.get(k).cloned(),
        );
        assert_eq!(b_cg_v2.effective_memory_bytes, 16 * GIB);
        assert_eq!(b_cg_v2.memory_source, BudgetSource::CgroupV2);
        assert_eq!(b_cg_v2.role_memory_share_pct, 100);
        assert!(b_cg_v2.memory_from_cgroup());

        let b_cg_v1 = RuntimeResourceBudget::detect_with(
            Some((8 * GIB, BudgetSource::CgroupV1)),
            Some(64 * GIB),
            None,
            16,
            |k| share_env.get(k).cloned(),
        );
        assert_eq!(b_cg_v1.effective_memory_bytes, 8 * GIB);
        assert_eq!(b_cg_v1.memory_source, BudgetSource::CgroupV1);
        assert_eq!(b_cg_v1.role_memory_share_pct, 100);

        // 4. Uncapped host RAM applies NANO_ROLE_MEMORY_SHARE_PCT (clamped 10..=100).
        let b_host_shared = RuntimeResourceBudget::detect_with(
            None,
            Some(64 * GIB),
            None,
            16,
            |k| share_env.get(k).cloned(),
        );
        assert_eq!(b_host_shared.effective_memory_bytes, (64 * GIB as u128 * 40 / 100) as u64);
        assert_eq!(b_host_shared.memory_source, BudgetSource::HostRam);
        assert_eq!(b_host_shared.role_memory_share_pct, 40);
        assert!(!b_host_shared.memory_from_cgroup());

        // Cgroup limit >= host RAM is NOT strictly capped -> falls through to HostRam * share.
        let b_cg_ge_host = RuntimeResourceBudget::detect_with(
            Some((64 * GIB, BudgetSource::CgroupV2)),
            Some(64 * GIB),
            Some(16),
            16,
            |k| share_env.get(k).cloned(),
        );
        assert_eq!(b_cg_ge_host.effective_memory_bytes, (64 * GIB as u128 * 40 / 100) as u64);
        assert_eq!(b_cg_ge_host.memory_source, BudgetSource::HostRam);
        assert_eq!(b_cg_ge_host.role_memory_share_pct, 40);
        assert!(!b_cg_ge_host.cpus_from_cgroup);

        // Clamp NANO_ROLE_MEMORY_SHARE_PCT to [10, 100].
        share_env.insert(ENV_ROLE_MEMORY_SHARE_PCT, "3".to_string());
        let b_min_share = RuntimeResourceBudget::detect_with(None, Some(64 * GIB), None, 8, |k| {
            share_env.get(k).cloned()
        });
        assert_eq!(b_min_share.role_memory_share_pct, 10);
        assert_eq!(b_min_share.effective_memory_bytes, (64 * GIB as u128 * 10 / 100) as u64);

        share_env.insert(ENV_ROLE_MEMORY_SHARE_PCT, "250".to_string());
        let b_max_share = RuntimeResourceBudget::detect_with(None, Some(64 * GIB), None, 8, |k| {
            share_env.get(k).cloned()
        });
        assert_eq!(b_max_share.role_memory_share_pct, 100);
        assert_eq!(b_max_share.effective_memory_bytes, 64 * GIB);

        // 5. Fallback to 4 GiB when neither cgroup nor host RAM is readable.
        let b_fallback = RuntimeResourceBudget::detect_with(None, None, None, 4, empty_env);
        assert_eq!(b_fallback.effective_memory_bytes, FALLBACK_MEMORY_BYTES);
        assert_eq!(b_fallback.memory_source, BudgetSource::Fallback);
        assert_eq!(b_fallback.role_memory_share_pct, 100);

        // 6. CPU precedence: tightest of NANO_CPU_BUDGET, cgroup CPUs, and host CPUs.
        let mut cpu_env = HashMap::new();
        cpu_env.insert(ENV_CPU_BUDGET, "auto".to_string());
        let b_cpu_auto = RuntimeResourceBudget::detect_with(None, Some(16 * GIB), Some(6), 16, |k| {
            cpu_env.get(k).cloned()
        });
        assert_eq!(b_cpu_auto.effective_cpus, 6);
        assert!(b_cpu_auto.cpus_from_cgroup);

        // Explicit CPU budget tighter than cgroup wins.
        cpu_env.insert(ENV_CPU_BUDGET, "4".to_string());
        let b_cpu_tighter = RuntimeResourceBudget::detect_with(
            None,
            Some(16 * GIB),
            Some(6),
            16,
            |k| cpu_env.get(k).cloned(),
        );
        assert_eq!(b_cpu_tighter.effective_cpus, 4);
        assert!(!b_cpu_tighter.cpus_from_cgroup);

        // Explicit CPU budget looser than cgroup still yields to tightest (cgroup).
        cpu_env.insert(ENV_CPU_BUDGET, "12".to_string());
        let b_cpu_looser = RuntimeResourceBudget::detect_with(
            None,
            Some(16 * GIB),
            Some(6),
            16,
            |k| cpu_env.get(k).cloned(),
        );
        assert_eq!(b_cpu_looser.effective_cpus, 6);
        assert!(b_cpu_looser.cpus_from_cgroup);

        // Explicit CPU budget looser than host CPUs yields to host CPUs.
        cpu_env.insert(ENV_CPU_BUDGET, "64".to_string());
        let b_cpu_host = RuntimeResourceBudget::detect_with(
            None,
            Some(16 * GIB),
            None,
            8,
            |k| cpu_env.get(k).cloned(),
        );
        assert_eq!(b_cpu_host.effective_cpus, 8);
        assert!(!b_cpu_host.cpus_from_cgroup);
    }

    #[test]
    fn hierarchical_cgroup_v2_and_v1_memory_usage_and_cpu_parsing() {
        // Memory limit parser
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit("MAX"), None);
        assert_eq!(parse_cgroup_memory_limit(""), None);
        assert_eq!(parse_cgroup_memory_limit("0"), None);
        assert_eq!(parse_cgroup_memory_limit("9223372036854771712"), None);
        assert_eq!(parse_cgroup_memory_limit("4294967296\n"), Some(4 * GIB));

        // /proc/meminfo & /proc/self/status parsers
        assert_eq!(
            parse_proc_meminfo_total_bytes("MemTotal:       33554432 kB\nMemFree: 1000 kB\n"),
            Some(32 * GIB)
        );
        assert_eq!(parse_proc_meminfo_total_bytes("MemFree: 1000 kB\n"), None);
        assert_eq!(
            parse_proc_meminfo_bytes(
                "MemTotal:       16777216 kB\nMemFree: 1000 kB\nMemAvailable: 8388608 kB\n"
            ),
            Some((16 * GIB, 8 * GIB))
        );
        assert_eq!(
            parse_proc_status_vm_rss_bytes("Name:\tnano\nVmRSS:\t   262144 kB\n"),
            Some(256 * MIB)
        );

        // Candidate path hierarchy walk (v2 systemd / K8s pod)
        let v2_proc = "0::/kubepods.slice/kubepods-burstable.slice/pod123.scope\n";
        let v2_paths = cgroup_memory_limit_candidate_paths(v2_proc);
        assert_eq!(
            v2_paths[0],
            PathBuf::from("/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/pod123.scope/memory.max")
        );
        assert_eq!(
            v2_paths[1],
            PathBuf::from("/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/memory.max")
        );
        assert_eq!(
            v2_paths[2],
            PathBuf::from("/sys/fs/cgroup/kubepods.slice/memory.max")
        );
        assert!(v2_paths.contains(&PathBuf::from("/sys/fs/cgroup/memory.max")));

        // Tightest hierarchical cgroup v2 limit: leaf = "max", ancestor slice = 16 GiB, grandparent = 32 GiB.
        let mut fs_v2: HashMap<PathBuf, String> = HashMap::new();
        fs_v2.insert(
            PathBuf::from("/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/pod123.scope/memory.max"),
            "max\n".to_string(),
        );
        fs_v2.insert(
            PathBuf::from("/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/memory.max"),
            format!("{}\n", 16 * GIB),
        );
        fs_v2.insert(
            PathBuf::from("/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/memory.current"),
            format!("{}\n", 6 * GIB),
        );
        fs_v2.insert(
            PathBuf::from("/sys/fs/cgroup/kubepods.slice/memory.max"),
            format!("{}\n", 32 * GIB),
        );
        let lim_v2 = read_cgroup_memory_limit_with_reader(v2_proc, |p| fs_v2.get(p).cloned())
            .expect("should resolve ancestor v2 limit");
        assert_eq!(lim_v2.0, 16 * GIB);
        assert_eq!(lim_v2.1, BudgetSource::CgroupV2);

        // Live usage reads sibling memory.current of the tightest capped slice.
        let usage_v2 = read_current_memory_usage_with_reader(v2_proc, None, |p| fs_v2.get(p).cloned());
        assert_eq!(usage_v2, Some(6 * GIB));

        // Cgroup v1 hierarchy walk & usage
        let v1_proc = "8:memory:/kubepods/burstable/pod123\n4:cpu,cpuacct:/kubepods/burstable/pod123\n";
        let v1_paths = cgroup_memory_limit_candidate_paths(v1_proc);
        assert_eq!(
            v1_paths[0],
            PathBuf::from("/sys/fs/cgroup/memory/kubepods/burstable/pod123/memory.limit_in_bytes")
        );
        assert!(v1_paths.contains(&PathBuf::from("/sys/fs/cgroup/memory/kubepods/memory.limit_in_bytes")));

        let mut fs_v1: HashMap<PathBuf, String> = HashMap::new();
        fs_v1.insert(
            PathBuf::from("/sys/fs/cgroup/memory/kubepods/burstable/pod123/memory.limit_in_bytes"),
            format!("{}\n", 8 * GIB),
        );
        fs_v1.insert(
            PathBuf::from("/sys/fs/cgroup/memory/kubepods/burstable/pod123/memory.usage_in_bytes"),
            format!("{}\n", 3 * GIB),
        );
        fs_v1.insert(
            PathBuf::from("/sys/fs/cgroup/cpu,cpuacct/kubepods/burstable/pod123/cpu.cfs_quota_us"),
            "400000\n".to_string(),
        );
        fs_v1.insert(
            PathBuf::from("/sys/fs/cgroup/cpu,cpuacct/kubepods/burstable/pod123/cpu.cfs_period_us"),
            "100000\n".to_string(),
        );
        let lim_v1 = read_cgroup_memory_limit_with_reader(v1_proc, |p| fs_v1.get(p).cloned())
            .expect("should resolve v1 limit");
        assert_eq!(lim_v1.0, 8 * GIB);
        assert_eq!(lim_v1.1, BudgetSource::CgroupV1);
        assert_eq!(
            read_current_memory_usage_with_reader(v1_proc, None, |p| fs_v1.get(p).cloned()),
            Some(3 * GIB)
        );
        assert_eq!(
            read_cgroup_cpu_limit_with_reader(v1_proc, |p| fs_v1.get(p).cloned()),
            Some(4)
        );

        // Fallback to /proc/self/status VmRSS when no cgroup usage files are readable.
        assert_eq!(
            read_current_memory_usage_with_reader(
                "",
                Some("Name:\tnano\nVmRSS:\t524288 kB\n"),
                |_| None
            ),
            Some(512 * MIB)
        );

        // CPU parsers (v2 cpu.max, v1 cfs quota, cpuset)
        assert_eq!(parse_cgroup_v2_cpu_max("200000 100000\n"), Some(2));
        assert_eq!(parse_cgroup_v2_cpu_max("50000 100000\n"), Some(1));
        assert_eq!(parse_cgroup_v2_cpu_max("150000 100000\n"), Some(2));
        assert_eq!(parse_cgroup_v2_cpu_max("max 100000\n"), None);
        assert_eq!(parse_cgroup_v1_cpu_quota("400000\n", "100000\n"), Some(4));
        assert_eq!(parse_cgroup_v1_cpu_quota("-1\n", "100000\n"), None);
        assert_eq!(parse_cpuset_cpu_count("0-3\n"), Some(4));
        assert_eq!(parse_cpuset_cpu_count("0,2,4-7"), Some(6));
        assert_eq!(parse_cpuset_cpu_count("5-2"), None);
    }

    #[test]
    fn parses_human_memory_and_auto_strings() {
        assert!(is_auto_or_empty(""));
        assert!(is_auto_or_empty("   "));
        assert!(is_auto_or_empty("auto"));
        assert!(is_auto_or_empty(" AUTO "));
        assert!(!is_auto_or_empty("16GB"));

        assert_eq!(parse_human_memory_bytes_u64("16GB"), Some(16 * GIB));
        assert_eq!(parse_human_memory_bytes_u64("4096MB"), Some(4 * GIB));
        assert_eq!(parse_human_memory_bytes_u64("1.5GiB"), Some(1536 * MIB));
        assert_eq!(parse_human_memory_bytes_u64("512Ki"), Some(512 * KIB));
        assert_eq!(parse_human_memory_bytes_u64("64Mi"), Some(64 * MIB));
        assert_eq!(parse_human_memory_bytes_u64("2Gi"), Some(2 * GIB));
        assert_eq!(parse_human_memory_bytes_u64("1Ti"), Some(TIB));
        assert_eq!(parse_human_memory_bytes_u64("67108864"), Some(67_108_864));
        assert_eq!(parse_human_memory_bytes_u64("auto"), None);
        assert_eq!(parse_human_memory_bytes_u64("0"), None);
        assert_eq!(parse_human_memory_bytes_u64("0GB"), None);
        assert_eq!(parse_human_memory_bytes_u64("-4GB"), None);
        assert_eq!(parse_human_memory_bytes_u64("32mebibytes"), None);
        assert_eq!(parse_human_memory_bytes_u64("bogus"), None);

        assert_eq!(parse_human_memory_bytes("128MiB"), Some(128 * MIB_U));
        assert_eq!(parse_human_memory_bytes("128Mi"), Some(128 * MIB_U));
        assert_eq!(parse_human_memory_mib("256MB"), Some(256));
        assert_eq!(parse_human_memory_mib("256Mi"), Some(256));
        assert_eq!(parse_human_memory_mib("1.5GB"), Some(1_536));
        assert_eq!(parse_human_memory_mib("auto"), None);
    }

    #[test]
    fn disk_budget_probes_temp_dir_and_walks_nonexistent_children() {
        let tmp = std::env::temp_dir();
        let budget = disk_budget(&tmp).expect("statvfs should succeed on temp_dir");
        assert!(budget.total_bytes > 0);
        assert!(budget.available_bytes <= budget.total_bytes);
        assert!(budget.used_pct() <= 100);

        // Non-existent nested child path walks up to existing ancestor cleanly.
        let missing_child = tmp
            .join("nano-budget-nonexistent-test-dir-9a7c")
            .join("nested")
            .join("wal");
        assert!(!missing_child.exists());
        let child_budget =
            RuntimeResourceBudget::disk_budget(&missing_child).expect("ancestor walk must succeed");
        assert_eq!(child_budget.total_bytes, budget.total_bytes);

        // Non-existent top-level path whose ancestor walk reaches `/` MUST return None instead of
        // leaking the host root filesystem size.
        assert_eq!(
            disk_budget(Path::new("/nano-budget-nonexistent-mount-9a7c/wal")),
            None
        );

        // Pure DiskBudget cap math across small (4 GiB), medium (100 GiB), constrained-available,
        // and large (4 TiB) volumes. Every cap is strictly bounded by `min(total * pct, available)`.
        let d_small = DiskBudget {
            total_bytes: 4 * GIB,
            available_bytes: 2 * GIB,
        };
        assert_eq!(d_small.wal_cap_bytes(), GIB);
        assert_eq!(d_small.nvme_cache_cap_bytes(), 2 * GIB);
        assert_eq!(d_small.prevalence_disk_cap_bytes(), 4 * GIB * 20 / 100);
        assert_eq!(d_small.duckdb_scratch_cap_bytes(), 2 * GIB);
        assert_eq!(disk_budget(Path::new("")), None);

        let d_tight_avail = DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 10 * GIB,
        };
        assert_eq!(d_tight_avail.wal_cap_bytes(), 10 * GIB);
        assert_eq!(d_tight_avail.nvme_cache_cap_bytes(), 10 * GIB);
        assert_eq!(d_tight_avail.prevalence_disk_cap_bytes(), 10 * GIB);
        assert_eq!(d_tight_avail.duckdb_scratch_cap_bytes(), 10 * GIB);

        let d_mid = DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 80 * GIB,
        };
        assert_eq!(d_mid.wal_cap_bytes(), 25 * GIB);
        assert_eq!(d_mid.nvme_cache_cap_bytes(), 75 * GIB);
        assert_eq!(d_mid.prevalence_disk_cap_bytes(), 20 * GIB);
        assert_eq!(d_mid.duckdb_scratch_cap_bytes(), 70 * GIB);

        let d_huge = DiskBudget {
            total_bytes: 4 * TIB,
            available_bytes: 3 * TIB,
        };
        assert_eq!(d_huge.wal_cap_bytes(), 64 * GIB);
        // NAN-6210: 16 TiB hard cap lets 4 TiB / AKS L32s_v3 / L64s_v3 NVMe disks use full 75%.
        assert_eq!(d_huge.nvme_cache_cap_bytes(), 3 * TIB);
        assert_eq!(d_huge.prevalence_disk_cap_bytes(), 256 * GIB);
        assert_eq!(d_huge.duckdb_scratch_cap_bytes(), 512 * GIB);

        // AKS L64s_v3 (~7.6 TiB local NVMe) gets full 75% instead of being capped at 2 TiB.
        let d_aks_l64 = DiskBudget {
            total_bytes: 7_600 * GIB,
            available_bytes: 7_000 * GIB,
        };
        assert_eq!(d_aks_l64.nvme_cache_cap_bytes(), (7_600 * GIB * 75) / 100);

        // Very large 32 TiB volume hits the 16 TiB hard ceiling cleanly.
        let d_massive = DiskBudget {
            total_bytes: 32 * TIB,
            available_bytes: 30 * TIB,
        };
        assert_eq!(d_massive.nvme_cache_cap_bytes(), 16 * TIB);
        assert!(d_mid.nvme_cache_cap_bytes() < d_huge.nvme_cache_cap_bytes());
        assert!(d_huge.nvme_cache_cap_bytes() < d_aks_l64.nvme_cache_cap_bytes());
        assert!(d_aks_l64.nvme_cache_cap_bytes() < d_massive.nvme_cache_cap_bytes());
    }

    #[test]
    fn shared_volume_disk_caps_stay_within_85_pct_and_group_by_st_dev() {
        // 100 GiB shared volume with 100 GiB available: all 4 consumers must sum <= 85 GiB.
        let d100 = DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 100 * GIB,
        };
        let shared = d100.shared_volume_caps();
        assert!(shared.wal_bytes <= d100.wal_cap_bytes());
        assert!(shared.nvme_cache_bytes <= d100.nvme_cache_cap_bytes());
        assert!(shared.prevalence_bytes <= d100.prevalence_disk_cap_bytes());
        assert!(shared.duckdb_scratch_bytes <= d100.duckdb_scratch_cap_bytes());
        assert!(
            shared.total_allocated_bytes() <= 85 * GIB,
            "shared sum {} exceeded 85% of 100 GiB",
            shared.total_allocated_bytes()
        );
        assert!(shared.total_allocated_bytes() >= 84 * GIB);

        // Tight available space (30 GiB free on a 100 GiB disk): sum <= 30 GiB.
        let d_tight = DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 30 * GIB,
        };
        let shared_tight = d_tight.shared_volume_caps();
        assert!(shared_tight.total_allocated_bytes() <= 30 * GIB);

        // Huge 10 TiB shared disk: solo ceilings (64 GiB + 7.5 TiB + 256 GiB + 512 GiB = 8.3125 TiB)
        // fit under 85% (8.5 TiB), so each consumer receives its full solo cap without shrinking.
        let d10t = DiskBudget {
            total_bytes: 10 * TIB,
            available_bytes: 10 * TIB,
        };
        let shared_huge = d10t.shared_volume_caps();
        assert_eq!(shared_huge.wal_bytes, 64 * GIB);
        assert_eq!(shared_huge.nvme_cache_bytes, (10 * TIB * 75) / 100);
        assert_eq!(shared_huge.prevalence_bytes, 256 * GIB);
        assert_eq!(shared_huge.duckdb_scratch_bytes, 512 * GIB);
        assert!(shared_huge.total_allocated_bytes() <= (10 * TIB * SHARED_VOLUME_MAX_PCT) / 100);

        // 30 TiB shared disk: NVMe cache hits the 16 TiB hard ceiling while sum stays <= 85%.
        let d30t = DiskBudget {
            total_bytes: 30 * TIB,
            available_bytes: 30 * TIB,
        };
        let shared_30t = d30t.shared_volume_caps();
        assert_eq!(shared_30t.nvme_cache_bytes, 16 * TIB);
        assert!(shared_30t.total_allocated_bytes() <= (30 * TIB * SHARED_VOLUME_MAX_PCT) / 100);

        // Real filesystem `st_dev` grouping: four sibling subdirs under temp_dir share one volume
        // and their resolved caps must sum <= min(85% * total, available).
        let base = std::env::temp_dir().join(format!(
            "nano-budget-shared-dev-{}",
            std::process::id()
        ));
        let wal = base.join("wal");
        let cache = base.join("cache");
        let prev = base.join("prev");
        let scratch = base.join("scratch");
        for d in [&wal, &cache, &prev, &scratch] {
            std::fs::create_dir_all(d).expect("create test dir");
        }
        let fs_budget = disk_budget(&base).expect("statvfs on test base");
        let resolved = resolve_shared_disk_caps(&[
            (DiskConsumer::Wal, wal.as_path()),
            (DiskConsumer::NvmeCache, cache.as_path()),
            (DiskConsumer::Prevalence, prev.as_path()),
            (DiskConsumer::DuckDbScratch, scratch.as_path()),
        ]);
        let sum: u64 = resolved.iter().map(|(_, cap)| cap.expect("resolved cap")).sum();
        let ceiling = (((fs_budget.total_bytes as u128) * (SHARED_VOLUME_MAX_PCT as u128) / 100)
            as u64)
            .min(fs_budget.available_bytes);
        assert!(
            sum <= ceiling,
            "co-located dirs on same st_dev summed to {sum}, exceeding ceiling {ceiling}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn explicit_memory_override_is_clamped_to_cgroup_and_host_ceilings() {
        // Explicit 32 GiB on a 5 GiB cgroup container MUST clamp to 5 GiB (P2-2).
        let mut env = HashMap::new();
        env.insert(ENV_MEMORY_BUDGET_BYTES, "32GB".to_string());
        let b_cg = RuntimeResourceBudget::detect_with(
            Some((5 * GIB, BudgetSource::CgroupV2)),
            Some(64 * GIB),
            Some(4),
            16,
            |k| env.get(k).cloned(),
        );
        assert_eq!(b_cg.effective_memory_bytes, 5 * GIB);
        assert_eq!(b_cg.memory_source, BudgetSource::CgroupV2);
        assert_eq!(b_cg.role_memory_share_pct, 100);

        // Legacy NANO_OCSF_MEMORY_BUDGET_BYTES=32GB on an uncapped 8 GiB host MUST clamp to 8 GiB.
        let mut legacy_env = HashMap::new();
        legacy_env.insert(ENV_LEGACY_OCSF_MEMORY_BUDGET_BYTES, "32GB".to_string());
        let b_host = RuntimeResourceBudget::detect_with(
            None,
            Some(8 * GIB),
            None,
            8,
            |k| legacy_env.get(k).cloned(),
        );
        assert_eq!(b_host.effective_memory_bytes, 8 * GIB);
        assert_eq!(b_host.memory_source, BudgetSource::HostRam);

        // Explicit 16 GiB with cgroup=64 GiB and host=12 GiB clamps to tightest (host=12 GiB).
        let mut env3 = HashMap::new();
        env3.insert(ENV_MEMORY_BUDGET_BYTES, "16GB".to_string());
        let b_both = RuntimeResourceBudget::detect_with(
            Some((64 * GIB, BudgetSource::CgroupV2)),
            Some(12 * GIB),
            None,
            8,
            |k| env3.get(k).cloned(),
        );
        assert_eq!(b_both.effective_memory_bytes, 12 * GIB);
        assert_eq!(b_both.memory_source, BudgetSource::HostRam);
    }

    #[test]
    fn p1_16_and_p1_17_ingest_batches_and_flusher_buffer_bounds() {
        // P1-16: ingest_max_inflight_batches = clamp(cpus * 4, 32, 96).
        assert_eq!(RuntimeResourceBudget::for_testing(4 * GIB, 2).ingest_max_inflight_batches(), 32);
        assert_eq!(RuntimeResourceBudget::for_testing(4 * GIB, 8).ingest_max_inflight_batches(), 32);
        assert_eq!(RuntimeResourceBudget::for_testing(16 * GIB, 12).ingest_max_inflight_batches(), 48);
        assert_eq!(RuntimeResourceBudget::for_testing(32 * GIB, 16).ingest_max_inflight_batches(), 64);
        assert_eq!(RuntimeResourceBudget::for_testing(64 * GIB, 24).ingest_max_inflight_batches(), 96);
        assert_eq!(RuntimeResourceBudget::for_testing(128 * GIB, 32).ingest_max_inflight_batches(), 96);

        // P1-17: 1–2 GiB containers stay well below 25% of RAM (128 MiB / 256 MiB, never 512 MiB).
        let b1 = RuntimeResourceBudget::for_testing(GIB, 2);
        assert_eq!(b1.ingest_flusher_buffer_bytes(), 128 * MIB_U);
        assert!(b1.ingest_flusher_buffer_bytes() <= (GIB_U / 4));

        let b2 = RuntimeResourceBudget::for_testing(2 * GIB, 2);
        assert_eq!(b2.ingest_flusher_buffer_bytes(), 256 * MIB_U);
        assert!(b2.ingest_flusher_buffer_bytes() <= (2 * GIB_U / 4));

        let b128 = RuntimeResourceBudget::for_testing(128 * GIB, 32);
        assert_eq!(b128.ingest_flusher_buffer_bytes(), 16 * GIB_U);
    }

    #[test]
    fn live_detect_and_log_resolved_smoke() {
        let budget = RuntimeResourceBudget::detect();
        assert!(budget.effective_memory_bytes >= MIN_EFFECTIVE_MEMORY_BYTES);
        assert!(budget.effective_cpus >= 1);
        assert!((1..=100).contains(&budget.role_memory_share_pct));
        budget.log_resolved("nano-budget-test");

        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            let host_ram = read_host_physical_memory_bytes();
            assert!(
                host_ram.is_some_and(|b| b >= MIN_EFFECTIVE_MEMORY_BYTES),
                "host physical RAM probe should succeed on macOS/Linux, got {host_ram:?}"
            );
        }
    }

    #[test]
    fn invalid_overrides_and_edge_cases_degrade_safely() {
        // Explicit memory override below 256 MiB or malformed is ignored and falls through.
        let mut env = HashMap::new();
        env.insert(ENV_MEMORY_BUDGET_BYTES, "64".to_string());
        env.insert(ENV_CPU_BUDGET, "0".to_string());
        env.insert(ENV_ROLE_MEMORY_SHARE_PCT, "not-a-number".to_string());
        let b = RuntimeResourceBudget::detect_with(
            Some((8 * GIB, BudgetSource::CgroupV2)),
            Some(32 * GIB),
            Some(4),
            16,
            |k| env.get(k).cloned(),
        );
        assert_eq!(b.effective_memory_bytes, 8 * GIB);
        assert_eq!(b.memory_source, BudgetSource::CgroupV2);
        assert_eq!(b.effective_cpus, 4);
        assert!(b.cpus_from_cgroup);
        assert_eq!(b.role_memory_share_pct, 100);

        // Malformed NANO_MEMORY_BUDGET_BYTES falls back to legacy NANO_OCSF_MEMORY_BUDGET_BYTES.
        env.insert(ENV_MEMORY_BUDGET_BYTES, "16XB".to_string());
        env.insert(ENV_LEGACY_OCSF_MEMORY_BUDGET_BYTES, "4096MB".to_string());
        let b2 = RuntimeResourceBudget::detect_with(None, Some(32 * GIB), None, 8, |k| {
            env.get(k).cloned()
        });
        assert_eq!(b2.effective_memory_bytes, 4 * GIB);
        assert_eq!(b2.memory_source, BudgetSource::Env);

        // Path traversal ("..") in /proc/self/cgroup is safely ignored (only root fallback remains).
        let traversal_paths = cgroup_memory_limit_candidate_paths("0::/../../etc\n");
        assert!(
            traversal_paths
                .iter()
                .all(|p| !p.to_string_lossy().contains("..")),
            "cgroup path walk must never emit `..` traversal paths: {traversal_paths:?}"
        );

        // Uncapped cgroup v2 leaf `memory.current` is still read when `memory.max == "max"`.
        let v2_proc = "0::/system.slice/nano-search.service\n";
        let mut fs_uncapped: HashMap<PathBuf, String> = HashMap::new();
        fs_uncapped.insert(
            PathBuf::from("/sys/fs/cgroup/system.slice/nano-search.service/memory.max"),
            "max\n".to_string(),
        );
        fs_uncapped.insert(
            PathBuf::from("/sys/fs/cgroup/system.slice/nano-search.service/memory.current"),
            format!("{}\n", 2 * GIB),
        );
        assert_eq!(
            read_cgroup_memory_limit_with_reader(v2_proc, |p| fs_uncapped.get(p).cloned()),
            None
        );
        assert_eq!(
            read_current_memory_usage_with_reader(v2_proc, None, |p| fs_uncapped.get(p).cloned()),
            Some(2 * GIB)
        );

        // cpuset tighter than cpu.max wins.
        let mut fs_cpu: HashMap<PathBuf, String> = HashMap::new();
        fs_cpu.insert(
            PathBuf::from("/sys/fs/cgroup/system.slice/nano-search.service/cpu.max"),
            "800000 100000\n".to_string(),
        );
        fs_cpu.insert(
            PathBuf::from("/sys/fs/cgroup/system.slice/nano-search.service/cpuset.cpus.effective"),
            "0-2\n".to_string(),
        );
        assert_eq!(
            read_cgroup_cpu_limit_with_reader(v2_proc, |p| fs_cpu.get(p).cloned()),
            Some(3)
        );

        // BudgetSource string formatting.
        assert_eq!(BudgetSource::Env.to_string(), "env");
        assert_eq!(BudgetSource::CgroupV2.to_string(), "cgroup_v2");
        assert_eq!(BudgetSource::CgroupV1.to_string(), "cgroup_v1");
        assert_eq!(BudgetSource::HostRam.to_string(), "host_ram");
        assert_eq!(BudgetSource::Fallback.to_string(), "fallback");
    }

    #[test]
    fn all_caps_are_monotonic_across_memory_and_cpu_tiers() {
        let tiers = [
            (256 * MIB, 1usize),
            (512 * MIB, 1),
            (GIB, 1),
            (2 * GIB, 2),
            (4 * GIB, 4),
            (8 * GIB, 4),
            (16 * GIB, 8),
            (32 * GIB, 16),
            (64 * GIB, 32),
            (128 * GIB, 64),
            (256 * GIB, 64),
        ];
        let mut prev = RuntimeResourceBudget::for_testing(tiers[0].0, tiers[0].1);
        assert!(prev.view_memory_request_bytes() <= prev.view_memory_global_bytes());
        assert!(prev.gear1_agg_heap_budget_bytes() <= prev.gear1_agg_global_heap_budget_bytes());
        for &(mem, cpus) in &tiers[1..] {
            let cur = RuntimeResourceBudget::for_testing(mem, cpus);
            assert!(cur.scale_tier_multiplier() >= prev.scale_tier_multiplier());
            assert!(cur.entity_dir_builder_max_bytes() >= prev.entity_dir_builder_max_bytes());
            assert!(cur.entity_dir_snapshot_max_bytes() >= prev.entity_dir_snapshot_max_bytes());
            assert!(cur.entity_dir_max_entities() >= prev.entity_dir_max_entities());
            assert!(cur.entity_dir_deltas_per_upload() >= prev.entity_dir_deltas_per_upload());
            assert!(cur.prevalence_max_entities() >= prev.prevalence_max_entities());
            assert!(
                cur.prevalence_snapshot_wire_budget_bytes()
                    >= prev.prevalence_snapshot_wire_budget_bytes()
            );
            assert!(
                cur.prevalence_snapshot_decode_cap_bytes()
                    >= prev.prevalence_snapshot_decode_cap_bytes()
            );
            assert!(
                cur.prevalence_builder_state_max_bytes() >= prev.prevalence_builder_state_max_bytes()
            );
            assert!(cur.prevalence_deltas_per_upload() >= prev.prevalence_deltas_per_upload());
            assert!(cur.view_memory_global_bytes() >= prev.view_memory_global_bytes());
            assert!(cur.view_memory_request_bytes() >= prev.view_memory_request_bytes());
            assert!(cur.view_memory_request_bytes() <= cur.view_memory_global_bytes());
            assert!(cur.compactor_workers() >= prev.compactor_workers());
            assert!(cur.compactor_max_batch_raw_bytes() >= prev.compactor_max_batch_raw_bytes());
            assert!(cur.compactor_max_batch_wire_bytes() >= prev.compactor_max_batch_wire_bytes());
            assert!(cur.compactor_max_batch_rows() >= prev.compactor_max_batch_rows());
            assert!(cur.compactor_l2_compact_threshold() >= prev.compactor_l2_compact_threshold());
            assert!(cur.compactor_max_chunks_per_cycle() >= prev.compactor_max_chunks_per_cycle());
            assert!(cur.compactor_max_cold_per_cycle() >= prev.compactor_max_cold_per_cycle());
            assert!(
                cur.compactor_max_tombstones_per_cycle() >= prev.compactor_max_tombstones_per_cycle()
            );
            assert!(
                cur.compactor_tombstone_gc_concurrency() >= prev.compactor_tombstone_gc_concurrency()
            );
            assert!(cur.ingest_flusher_buffer_bytes() >= prev.ingest_flusher_buffer_bytes());
            assert!(cur.multivm_ingest_buffer_bytes() >= prev.multivm_ingest_buffer_bytes());
            assert!(cur.ingest_max_adaptive_flush_rows() >= prev.ingest_max_adaptive_flush_rows());
            assert!(cur.ingest_max_inflight_bytes() >= prev.ingest_max_inflight_bytes());
            assert!(cur.ingest_max_inflight_batches() >= prev.ingest_max_inflight_batches());
            assert!(cur.ingest_idempotency_max_keys() >= prev.ingest_idempotency_max_keys());
            assert!(cur.ingest_max_vector_native_conns() >= prev.ingest_max_vector_native_conns());
            assert!(cur.ingest_flush_concurrency() >= prev.ingest_flush_concurrency());
            assert!(cur.ram_range_cache_bytes() >= prev.ram_range_cache_bytes());
            assert!(cur.index_ram_budget_bytes() >= prev.index_ram_budget_bytes());
            assert!(cur.remote_max_open_readers() >= prev.remote_max_open_readers());
            assert!(cur.local_max_open_readers() >= prev.local_max_open_readers());
            assert!(cur.gear1_max_groups() >= prev.gear1_max_groups());
            assert!(cur.gear1_agg_heap_budget_bytes() >= prev.gear1_agg_heap_budget_bytes());
            assert!(
                cur.gear1_agg_global_heap_budget_bytes()
                    >= prev.gear1_agg_global_heap_budget_bytes()
            );
            assert!(cur.gear1_agg_heap_budget_bytes() <= cur.gear1_agg_global_heap_budget_bytes());
            assert!(cur.lookup_cache_max_bytes() >= prev.lookup_cache_max_bytes());
            assert!(cur.risk_aggregate_max_bytes() >= prev.risk_aggregate_max_bytes());
            assert!(cur.search_worker_threads() >= prev.search_worker_threads());
            assert!(cur.post_pipeline_scan_cap() >= prev.post_pipeline_scan_cap());
            assert!(cur.preflight_max_interactive_rows() >= prev.preflight_max_interactive_rows());
            assert!(cur.preflight_max_cold_files() >= prev.preflight_max_cold_files());
            assert!(cur.detection_max_seen_segments() >= prev.detection_max_seen_segments());
            assert!(cur.detection_dedup_cache_capacity() >= prev.detection_dedup_cache_capacity());
            assert!(cur.ioc_json_max_file_bytes() >= prev.ioc_json_max_file_bytes());
            assert!(cur.ioc_feed_max_indicators() >= prev.ioc_feed_max_indicators());
            assert!(cur.mmdb_or_radix_max_file_bytes() >= prev.mmdb_or_radix_max_file_bytes());
            assert!(cur.pg_pool_max_connections() >= prev.pg_pool_max_connections());
            prev = cur;
        }
    }
}
