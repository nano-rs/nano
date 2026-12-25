// SPDX-License-Identifier: AGPL-3.0-or-later

//! Deterministic dynamic resource cap formulas derived from [`RuntimeResourceBudget`].
//!
//! All formulas scale smoothly from tiny 1–4 GiB containers up to 256+ GiB bare-metal hosts
//! (supporting up to 30 TB/day ingest and 600k–1M+ assets) with identical behavior on Kubernetes
//! pods and bare-metal/VM deployments.

use crate::parse::{GIB, MIB};
use crate::RuntimeResourceBudget;

const MIB_USIZE: usize = MIB as usize;
const GIB_USIZE: usize = GIB as usize;

/// Cgroup-scaled memory, route-HLL, reducer, and disk budget for the `nano/spool` Continuous
/// Behavior Ledger (`OCSFBHL1` SSTable + hot profiles + route admission / ID-cardinality HLLs).
///
/// Every in-memory table in the behavior ledger enforces strict shed-to-overflow caps derived
/// from this struct so high-cardinality floods (scanner storms, failed-login sprays, ephemeral
/// pods) can never grow unbounded or OOM hosted enclaves:
/// - `<= 4 GiB` (`standard-1` hosted): `48 MiB` RAM cap (`12 MiB` hot profiles, `1,024` route
///   HLLs, `12 MiB` reducer, `256 MiB` disk cap)
/// - `6–8 GiB` (`standard-2` 10 GB/day hosted): `96 MiB` RAM cap (`24 MiB` hot profiles,
///   `4,096` route HLLs, `24 MiB` reducer, `256 MiB` disk cap)
/// - `>= 32 GiB` (self-run high scale): `256 MiB` RAM cap (`64 MiB` hot profiles, `32,768` route
///   HLLs, `64 MiB` reducer, `4 GiB` disk cap)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BehaviorLedgerBudget {
    /// Total incremental working RAM cap for behavior ledger structures.
    pub total_ram_bytes: usize,
    /// Hot subject profiles (28-day log volume ring, rolling 28d novelty counters, lagged CUSUM,
    /// 5-min seasonal EWMA fast lane, and 64-entry privileged novelty set) byte cap.
    pub hot_profiles_bytes: usize,
    /// Maximum tracked web routes per host/pool (each carrying client + discarded-ID `CompactHll64`
    /// sketches); routes beyond this cap shed deterministically into a single overflow bucket.
    pub route_hll_capacity: usize,
    /// Window reducer & merge buffer byte cap before spilling sorted `.bhr` runs to disk.
    pub reducer_bytes: usize,
    /// Local disk cap for `.bhl` SSTables, spill runs, and checkpoints.
    pub disk_cap_bytes: u64,
    /// Maximum resident hot subjects derived from `hot_profiles_bytes` (shed-to-overflow cap).
    pub max_hot_subjects: usize,
    /// Maximum in-RAM edge entries in the reducer before spilling to sorted runs.
    pub max_edges_in_ram: usize,
    /// Maximum tracked `(principal, hour)` denied-operation cardinality sketches before overflow.
    pub max_denied_op_trackers: usize,
    /// Maximum tracked auth spray/stuffing sketches before overflow.
    pub max_spray_buckets: usize,
}

impl BehaviorLedgerBudget {
    /// Derive sub-table entry caps deterministically from byte budgets.
    #[inline]
    pub const fn from_tiers(
        total_ram_bytes: usize,
        hot_profiles_bytes: usize,
        route_hll_capacity: usize,
        reducer_bytes: usize,
        disk_cap_bytes: u64,
    ) -> Self {
        // ~512 B per hot subject profile (SubjectProfileState struct + key + string + BTreeMap overhead).
        let max_hot_subjects = hot_profiles_bytes / 512;
        // ~128 B per in-RAM edge entry (96 B SSTable entry + map/string overhead).
        let max_edges_in_ram = reducer_bytes / 128;
        // ~96 B per denied-op / spray tracker (48 B CompactHll64 + key/meta); split 1/32 RAM each
        // so the two pools jointly stay inside ~1/16 of `total_ram_bytes`.
        let per_pool_entries = (total_ram_bytes / 32) / 96;
        let max_denied_op_trackers = if per_pool_entries < 256 {
            256
        } else {
            per_pool_entries
        };
        let max_spray_buckets = max_denied_op_trackers;
        Self {
            total_ram_bytes,
            hot_profiles_bytes,
            route_hll_capacity,
            reducer_bytes,
            disk_cap_bytes,
            max_hot_subjects,
            max_edges_in_ram,
            max_denied_op_trackers,
            max_spray_buckets,
        }
    }
}

#[inline]
fn pct_usize(bytes: u64, pct: u64, min: usize, max: usize) -> usize {
    let val = ((bytes as u128).saturating_mul(pct as u128) / 100) as u64;
    usize::try_from(val).unwrap_or(usize::MAX).clamp(min, max)
}

#[inline]
fn per_gib_usize(bytes: u64, per_gib: u64, min: usize, max: usize) -> usize {
    let val = ((bytes as u128).saturating_mul(per_gib as u128) / (GIB as u128)) as u64;
    usize::try_from(val).unwrap_or(usize::MAX).clamp(min, max)
}

impl RuntimeResourceBudget {
    // -------------------------------------------------------------------------
    // Scale Tier
    // -------------------------------------------------------------------------

    /// Discrete RAM tier multiplier used for scan caps:
    /// - `< 8 GiB`      -> `1`
    /// - `8..32 GiB`    -> `2`
    /// - `32..128 GiB`  -> `4`
    /// - `>= 128 GiB`   -> `8`
    #[inline]
    pub fn scale_tier_multiplier(&self) -> usize {
        if self.effective_memory_bytes < 8 * GIB {
            1
        } else if self.effective_memory_bytes < 32 * GIB {
            2
        } else if self.effective_memory_bytes < 128 * GIB {
            4
        } else {
            8
        }
    }

    // -------------------------------------------------------------------------
    // Entity Directory
    // -------------------------------------------------------------------------

    /// Entity directory builder memory cap: `clamp(12% RAM, 96 MiB, 2 GiB)`.
    #[inline]
    pub fn entity_dir_builder_max_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            12,
            96 * MIB_USIZE,
            2 * GIB_USIZE,
        )
    }

    /// Entity directory serialized snapshot cap: `clamp(20% RAM, 128 MiB, 4 GiB)`.
    #[inline]
    pub fn entity_dir_snapshot_max_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            20,
            128 * MIB_USIZE,
            4 * GIB_USIZE,
        )
    }

    /// Entity directory default entity count cap: `clamp(ram_gib * 65_536, 500_000, 5_000_000)`.
    #[inline]
    pub fn entity_dir_max_entities(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 65_536, 500_000, 5_000_000)
    }

    /// Entity directory deltas folded per upload cycle: `clamp(ram_gib * 128, 512, 8_192)`.
    #[inline]
    pub fn entity_dir_deltas_per_upload(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 128, 512, 8_192)
    }

    // -------------------------------------------------------------------------
    // Prevalence
    // -------------------------------------------------------------------------

    /// Prevalence hot-RAM entity cap: `clamp(ram_gib * 65_536, 150_000, 5_000_000)`.
    #[inline]
    pub fn prevalence_max_entities(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 65_536, 150_000, 5_000_000)
    }

    /// Prevalence RAM snapshot wire budget: `clamp(8% RAM, 48 MiB, 512 MiB)`.
    #[inline]
    pub fn prevalence_snapshot_wire_budget_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            8,
            48 * MIB_USIZE,
            512 * MIB_USIZE,
        )
    }

    /// Prevalence RAM snapshot decode cap: `max(wire_budget * 3 / 2, 64 MiB)`.
    #[inline]
    pub fn prevalence_snapshot_decode_cap_bytes(&self) -> usize {
        (self.prevalence_snapshot_wire_budget_bytes().saturating_mul(3) / 2).max(64 * MIB_USIZE)
    }

    /// Prevalence builder state persistence cap: `clamp(25% RAM, 512 MiB, 4 GiB)`.
    #[inline]
    pub fn prevalence_builder_state_max_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            25,
            512 * MIB_USIZE,
            4 * GIB_USIZE,
        )
    }

    /// Prevalence deltas folded per upload cycle: `clamp(ram_gib * 128, 512, 8_192)`.
    #[inline]
    pub fn prevalence_deltas_per_upload(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 128, 512, 8_192)
    }

    // -------------------------------------------------------------------------
    // View Memory (`ViewMemoryConfig`)
    // -------------------------------------------------------------------------

    /// Global in-flight product-view memory budget: `max(35% RAM, 64 MiB)`.
    #[inline]
    pub fn view_memory_global_bytes(&self) -> usize {
        let val = ((self.effective_memory_bytes as u128).saturating_mul(35) / 100) as u64;
        usize::try_from(val)
            .unwrap_or(usize::MAX)
            .max(64 * MIB_USIZE)
    }

    /// Per-request product-view memory budget: `clamp(global / 3, 32 MiB, 4 GiB)`.
    #[inline]
    pub fn view_memory_request_bytes(&self) -> usize {
        let global = self.view_memory_global_bytes();
        (global / 3)
            .clamp(32 * MIB_USIZE, 4 * GIB_USIZE)
            .min(global)
    }

    // -------------------------------------------------------------------------
    // Compactor
    // -------------------------------------------------------------------------

    /// Auto-sized compaction worker concurrency: `clamp(min(cpus / 2, ram_gib / 4), 1, 32)`.
    #[inline]
    pub fn compactor_workers(&self) -> usize {
        let cpu_bound = self.effective_cpus / 2;
        let ram_bound = usize::try_from(self.effective_memory_bytes / (4 * GIB)).unwrap_or(usize::MAX);
        cpu_bound.min(ram_bound).clamp(1, 32)
    }

    /// Distributed compaction raw batch byte cap: `clamp(ram / 64, 32 MiB, 512 MiB)`.
    #[inline]
    pub fn compactor_max_batch_raw_bytes(&self) -> u64 {
        (self.effective_memory_bytes / 64).clamp(32 * MIB, 512 * MIB)
    }

    /// Maximum hot chunks compacted per cycle: `clamp(workers * 32, 64, 512)`.
    #[inline]
    pub fn compactor_max_chunks_per_cycle(&self) -> usize {
        self.compactor_workers()
            .saturating_mul(32)
            .clamp(64, 512)
    }

    /// Maximum cold files compacted per cycle: `clamp(workers * 64, 128, 1_024)`.
    #[inline]
    pub fn compactor_max_cold_per_cycle(&self) -> usize {
        self.compactor_workers()
            .saturating_mul(64)
            .clamp(128, 1_024)
    }

    /// Maximum tombstones swept per cycle: `clamp(workers * 1_000, 1_000, 20_000)`.
    #[inline]
    pub fn compactor_max_tombstones_per_cycle(&self) -> usize {
        self.compactor_workers()
            .saturating_mul(1_000)
            .clamp(1_000, 20_000)
    }

    /// Concurrent object-store tombstone delete tasks: `clamp(cpus * 4, 16, 128)`.
    #[inline]
    pub fn compactor_tombstone_gc_concurrency(&self) -> usize {
        self.effective_cpus.saturating_mul(4).clamp(16, 128)
    }

    // -------------------------------------------------------------------------
    // Ingest
    // -------------------------------------------------------------------------

    /// Ingest flusher in-memory buffer cap: `clamp(ram / 8, 64 MiB, 16 GiB)`.
    ///
    /// Keeps the flusher buffer to `<= 12.5%` of RAM on 512 MiB–128 GiB hosts (and `<= 25%` even
    /// at the 256 MiB floor) so that buffer + retry + in-flight flushes stay well inside the
    /// container OOM boundary on 1–2 GiB deployments.
    #[inline]
    pub fn ingest_flusher_buffer_bytes(&self) -> usize {
        usize::try_from(self.effective_memory_bytes / 8)
            .unwrap_or(usize::MAX)
            .clamp(64 * MIB_USIZE, 16 * GIB_USIZE)
    }

    /// Ingest front-door max in-flight payload bytes: `clamp(ram / 16, 64 MiB, 2 GiB)`.
    #[inline]
    pub fn ingest_max_inflight_bytes(&self) -> usize {
        usize::try_from(self.effective_memory_bytes / 16)
            .unwrap_or(usize::MAX)
            .clamp(64 * MIB_USIZE, 2 * GIB_USIZE)
    }

    /// Ingest front-door max concurrent in-flight batches: `clamp(cpus * 4, 32, 96)`.
    ///
    /// Preserves the rc.14 blocking-pool oversubscription fix (avoiding `cpus * 16` retry-churn
    /// goodput collapse) while keeping a `32` floor for WAL group-commit fsync wait on small pods
    /// and up to `96` permits on 24+ vCPU hosts.
    #[inline]
    pub fn ingest_max_inflight_batches(&self) -> usize {
        self.effective_cpus.saturating_mul(4).clamp(32, 96)
    }

    /// Ingest idempotency deduplication key capacity: `clamp(ram_gib * 16_384, 65_536, 2_097_152)`.
    #[inline]
    pub fn ingest_idempotency_max_keys(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 16_384, 65_536, 2_097_152)
    }

    /// Max concurrent Vector native v2 gRPC connections: `clamp(cpus * 64, 512, 8_192)`.
    #[inline]
    pub fn ingest_max_vector_native_conns(&self) -> usize {
        self.effective_cpus.saturating_mul(64).clamp(512, 8_192)
    }

    /// Concurrent Multi-VM object-store flush workers: `clamp(cpus, 4, 16)`.
    ///
    /// Keeps CPU-bound segment seals proportional to available vCPUs (capped at `16`) so
    /// 16+ vCPU ingest pods do not oversubscribe the blocking pool alongside in-flight
    /// ingest batches (R2-28).
    #[inline]
    pub fn ingest_flush_concurrency(&self) -> usize {
        self.effective_cpus.clamp(4, 16)
    }

    // -------------------------------------------------------------------------
    // Search / Storage / Gear-1 / Detections / Enrichments / PG Pool
    // -------------------------------------------------------------------------

    /// In-memory object-store range cache cap: `clamp(6% RAM, 32 MiB, 8 GiB)`.
    #[inline]
    pub fn ram_range_cache_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            6,
            32 * MIB_USIZE,
            8 * GIB_USIZE,
        )
    }

    /// Segment index / footer RAM budget: `clamp(2% RAM, 16 MiB, 2 GiB)`.
    #[inline]
    pub fn index_ram_budget_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            2,
            16 * MIB_USIZE,
            2 * GIB_USIZE,
        )
    }

    /// Multi-VM remote object-store `SegmentReader` LRU cache capacity (no OS FDs, parsed footer
    /// metadata ~30–100 KiB each): `clamp(ram_gib * 256, 1_024, 16_384)`.
    ///
    /// - `<= 4 GiB`  -> `1_024`
    /// - `16 GiB`    -> `4_096`
    /// - `32 GiB`    -> `8_192`
    /// - `>= 64 GiB` -> `16_384`
    #[inline]
    pub fn remote_max_open_readers(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 256, 1_024, 16_384)
    }

    /// Single-VM local NVMe `LiveOcsfStore` open-FD reader pool capacity (holds open OS file
    /// descriptors, bounded safely against `ulimit -n`): `clamp(ram_gib * 64, 512, 4_096)`.
    ///
    /// - `<= 8 GiB`  -> `512`
    /// - `16 GiB`    -> `1_024`
    /// - `32 GiB`    -> `2_048`
    /// - `>= 64 GiB` -> `4_096`
    #[inline]
    pub fn local_max_open_readers(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 64, 512, 4_096)
    }

    /// Gear-1 pure-Rust aggregation group cap: `clamp(ram_gib * 32_768, 65_536, 2_000_000)`.
    #[inline]
    pub fn gear1_max_groups(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 32_768, 65_536, 2_000_000)
    }

    /// Gear-1 pure-Rust per-query grouped aggregation heap-byte budget:
    /// `clamp(ram / 64, 64 MiB, 512 MiB)`.
    ///
    /// Scales smoothly from `64 MiB` on `<= 4 GiB` pods up to `256 MiB` on `16 GiB` and `512 MiB`
    /// on `>= 32 GiB` hosts so high-cardinality integer/IPv4 group-bys stay fast in Gear-1 while
    /// bounding single-query spikes alongside [`Self::gear1_agg_global_heap_budget_bytes`] (R3-11).
    #[inline]
    pub fn gear1_agg_heap_budget_bytes(&self) -> usize {
        usize::try_from(self.effective_memory_bytes / 64)
            .unwrap_or(usize::MAX)
            .clamp(64 * MIB_USIZE, 512 * MIB_USIZE)
    }

    /// Process-wide Gear-1 pure-Rust aggregation heap-byte pool cap across all concurrent queries:
    /// `clamp(ram / 4, 256 MiB, 8 GiB)` (R3-11).
    ///
    /// Prevents concurrent Gear-1 queries from stacking per-query budgets into an OOM spike on
    /// high-concurrency search pods; queries exceeding either the per-query cap or the shared
    /// global pool cleanly escalate to spillable Gear-2 DuckDB.
    #[inline]
    pub fn gear1_agg_global_heap_budget_bytes(&self) -> usize {
        usize::try_from(self.effective_memory_bytes / 4)
            .unwrap_or(usize::MAX)
            .clamp(256 * MIB_USIZE, 8 * GIB_USIZE)
    }

    /// Lookup table LRU cache cap: `clamp(5% RAM, 32 MiB, 4 GiB)`.
    #[inline]
    pub fn lookup_cache_max_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            5,
            32 * MIB_USIZE,
            4 * GIB_USIZE,
        )
    }

    /// Risk aggregation in-memory state cap: `clamp(4% RAM, 64 MiB, 2 GiB)`.
    #[inline]
    pub fn risk_aggregate_max_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            4,
            64 * MIB_USIZE,
            2 * GIB_USIZE,
        )
    }

    /// Search service async worker threads: `clamp(cpus, 2, 32)`.
    #[inline]
    pub fn search_worker_threads(&self) -> usize {
        self.effective_cpus.clamp(2, 32)
    }

    /// Post-pipeline scan row cap: `scale_tier_multiplier() * 50_000` (`50k / 100k / 200k / 400k`).
    #[inline]
    pub fn post_pipeline_scan_cap(&self) -> usize {
        self.scale_tier_multiplier().saturating_mul(50_000)
    }

    /// Preflight interactive query row ceiling: `clamp(cpus * 2_500_000, 10_000_000, 250_000_000)`.
    #[inline]
    pub fn preflight_max_interactive_rows(&self) -> u64 {
        (self.effective_cpus as u64)
            .saturating_mul(2_500_000)
            .clamp(10_000_000, 250_000_000)
    }

    /// Preflight interactive query cold-file ceiling: `clamp(cpus * 8, 32, 512)`.
    #[inline]
    pub fn preflight_max_cold_files(&self) -> usize {
        self.effective_cpus.saturating_mul(8).clamp(32, 512)
    }

    /// Detection engine seen-segments watermark capacity: `clamp(ram_gib * 25_000, 100_000, 2_000_000)`.
    #[inline]
    pub fn detection_max_seen_segments(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 25_000, 100_000, 2_000_000)
    }

    /// Detection engine alert deduplication cache capacity: `clamp(ram_gib * 25_000, 100_000, 2_000_000)`.
    #[inline]
    pub fn detection_dedup_cache_capacity(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 25_000, 100_000, 2_000_000)
    }

    /// Maximum IOC JSON feed file size: `clamp(5% RAM, 128 MiB, 1 GiB)`.
    #[inline]
    pub fn ioc_json_max_file_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            5,
            128 * MIB_USIZE,
            GIB_USIZE,
        )
    }

    /// Maximum loaded IOC indicators across feeds: `clamp(ram_gib * 125_000, 250_000, 5_000_000)`.
    #[inline]
    pub fn ioc_feed_max_indicators(&self) -> usize {
        per_gib_usize(self.effective_memory_bytes, 125_000, 250_000, 5_000_000)
    }

    /// Maximum MMDB or IP radix feed file size: `clamp(10% RAM, 512 MiB, 2 GiB)`.
    #[inline]
    pub fn mmdb_or_radix_max_file_bytes(&self) -> usize {
        pct_usize(
            self.effective_memory_bytes,
            10,
            512 * MIB_USIZE,
            2 * GIB_USIZE,
        )
    }

    /// PostgreSQL connection pool max connections per service: `clamp(cpus, 4, 32)`.
    #[inline]
    pub fn pg_pool_max_connections(&self) -> u32 {
        u32::try_from(self.effective_cpus)
            .unwrap_or(u32::MAX)
            .clamp(4, 32)
    }

    // -------------------------------------------------------------------------
    // Continuous Behavior Ledger (`OCSFBHL1`)
    // -------------------------------------------------------------------------

    /// Cgroup-scaled [`BehaviorLedgerBudget`] for `nano/spool` continuous baselining:
    /// - `<= 512 MiB` (tiny sub-GiB container): `8 MiB` RAM (`2 MiB` hot profiles, `256` route
    ///   HLLs, `2 MiB` reducer, `64 MiB` disk cap)
    /// - `< 1 GiB` (513..1023 MiB sub-GiB container): `16 MiB` RAM (`4 MiB` hot profiles, `512`
    ///   route HLLs, `4 MiB` reducer, `128 MiB` disk cap)
    /// - `<= 4 GiB` (`standard-1` hosted): `48 MiB` RAM (`12 MiB` hot profiles, `1,024` route
    ///   HLLs, `12 MiB` reducer, `256 MiB` disk cap)
    /// - `<= 12 GiB` (`standard-2` 6–8 GiB 10 GB/day hosted): `96 MiB` RAM (`24 MiB` hot
    ///   profiles, `4,096` route HLLs, `24 MiB` reducer, `256 MiB` disk cap)
    /// - `< 32 GiB` (mid-tier 16 GiB): `160 MiB` RAM (`40 MiB` hot profiles, `16,384` route HLLs,
    ///   `40 MiB` reducer, `1 GiB` disk cap)
    /// - `>= 32 GiB` (self-run high scale): `256 MiB` RAM (`64 MiB` hot profiles, `32,768` route
    ///   HLLs, `64 MiB` reducer, `4 GiB` disk cap)
    #[inline]
    pub fn behavior_ledger_budget(&self) -> BehaviorLedgerBudget {
        if self.effective_memory_bytes <= 512 * MIB {
            BehaviorLedgerBudget::from_tiers(
                8 * MIB_USIZE,
                2 * MIB_USIZE,
                256,
                2 * MIB_USIZE,
                64 * MIB,
            )
        } else if self.effective_memory_bytes < GIB {
            BehaviorLedgerBudget::from_tiers(
                16 * MIB_USIZE,
                4 * MIB_USIZE,
                512,
                4 * MIB_USIZE,
                128 * MIB,
            )
        } else if self.effective_memory_bytes <= 4 * GIB {
            BehaviorLedgerBudget::from_tiers(
                48 * MIB_USIZE,
                12 * MIB_USIZE,
                1_024,
                12 * MIB_USIZE,
                256 * MIB,
            )
        } else if self.effective_memory_bytes <= 12 * GIB {
            BehaviorLedgerBudget::from_tiers(
                96 * MIB_USIZE,
                24 * MIB_USIZE,
                4_096,
                24 * MIB_USIZE,
                256 * MIB,
            )
        } else if self.effective_memory_bytes < 32 * GIB {
            BehaviorLedgerBudget::from_tiers(
                160 * MIB_USIZE,
                40 * MIB_USIZE,
                16_384,
                40 * MIB_USIZE,
                GIB,
            )
        } else {
            BehaviorLedgerBudget::from_tiers(
                256 * MIB_USIZE,
                64 * MIB_USIZE,
                32_768,
                64 * MIB_USIZE,
                4 * GIB,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_open_readers_scales_with_ram_and_keeps_local_fds_bounded() {
        let cases = [
            // (ram_gib, expected_remote, expected_local)
            (2u64, 1_024usize, 512usize),
            (4, 1_024, 512),
            (8, 2_048, 512),
            (16, 4_096, 1_024),
            (32, 8_192, 2_048),
            (64, 16_384, 4_096),
            (128, 16_384, 4_096),
            (256, 16_384, 4_096),
        ];
        for (ram_gib, exp_remote, exp_local) in cases {
            let b = RuntimeResourceBudget::for_testing(ram_gib * GIB, 8);
            assert_eq!(
                b.remote_max_open_readers(),
                exp_remote,
                "{ram_gib} GiB remote_max_open_readers mismatch"
            );
            assert_eq!(
                b.local_max_open_readers(),
                exp_local,
                "{ram_gib} GiB local_max_open_readers mismatch"
            );
            assert!(
                b.local_max_open_readers() <= 4_096,
                "{ram_gib} GiB local_max_open_readers must never exceed 4,096 OS FDs by default"
            );
            assert!(
                b.remote_max_open_readers() >= b.local_max_open_readers(),
                "{ram_gib} GiB remote reader cap should be >= local FD-backed cap"
            );
        }

        // Sub-1 GiB floor check (512 MiB container)
        let b_tiny = RuntimeResourceBudget::for_testing(512 * MIB, 1);
        assert_eq!(b_tiny.remote_max_open_readers(), 1_024);
        assert_eq!(b_tiny.local_max_open_readers(), 512);
    }

    #[test]
    fn gear1_per_query_and_global_agg_heap_budgets_scale_safely() {
        let cases = [
            // (ram_bytes, expected_per_query, expected_global)
            (512 * MIB, 64 * MIB_USIZE, 256 * MIB_USIZE),
            (2 * GIB, 64 * MIB_USIZE, 512 * MIB_USIZE),
            (4 * GIB, 64 * MIB_USIZE, GIB_USIZE),
            (8 * GIB, 128 * MIB_USIZE, 2 * GIB_USIZE),
            (16 * GIB, 256 * MIB_USIZE, 4 * GIB_USIZE),
            (32 * GIB, 512 * MIB_USIZE, 8 * GIB_USIZE),
            (64 * GIB, 512 * MIB_USIZE, 8 * GIB_USIZE),
            (128 * GIB, 512 * MIB_USIZE, 8 * GIB_USIZE),
        ];
        for (ram_bytes, exp_per_query, exp_global) in cases {
            let b = RuntimeResourceBudget::for_testing(ram_bytes, 16);
            assert_eq!(
                b.gear1_agg_heap_budget_bytes(),
                exp_per_query,
                "ram={ram_bytes} per-query Gear-1 agg heap cap mismatch"
            );
            assert_eq!(
                b.gear1_agg_global_heap_budget_bytes(),
                exp_global,
                "ram={ram_bytes} global Gear-1 agg heap pool cap mismatch"
            );
            assert!(
                b.gear1_agg_heap_budget_bytes() <= b.gear1_agg_global_heap_budget_bytes(),
                "per-query cap must never exceed global pool cap"
            );
        }
    }

    #[test]
    fn behavior_ledger_budget_scales_across_hosted_and_self_run_tiers() {
        // <= 512 MiB (tiny sub-GiB container): 8 MiB RAM, 2 MiB hot profiles, 256 route HLLs, 2 MiB reducer, 64 MiB disk.
        for ram in [256 * MIB, 512 * MIB] {
            let b = RuntimeResourceBudget::for_testing(ram, 1).behavior_ledger_budget();
            assert_eq!(b.total_ram_bytes, 8 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.hot_profiles_bytes, 2 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.route_hll_capacity, 256, "ram={ram}");
            assert_eq!(b.reducer_bytes, 2 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.disk_cap_bytes, 64 * MIB, "ram={ram}");
            assert_eq!(b.max_hot_subjects, (2 * MIB_USIZE) / 512);
            assert_eq!(b.max_denied_op_trackers, (8 * MIB_USIZE / 32) / 96);
            assert_eq!(b.max_spray_buckets, b.max_denied_op_trackers);
            assert!(
                (b.max_denied_op_trackers + b.max_spray_buckets) * 96 <= b.total_ram_bytes / 16,
                "denied_ops + spray pools must jointly stay inside 1/16 RAM"
            );
            assert!(b.hot_profiles_bytes + b.reducer_bytes < b.total_ram_bytes);
        }

        // 513..1023 MiB sub-GiB tier: 16 MiB RAM, 4 MiB hot profiles, 512 route HLLs, 4 MiB reducer, 128 MiB disk.
        let b768 = RuntimeResourceBudget::for_testing(768 * MIB, 2).behavior_ledger_budget();
        assert_eq!(b768.total_ram_bytes, 16 * MIB_USIZE);
        assert_eq!(b768.hot_profiles_bytes, 4 * MIB_USIZE);
        assert_eq!(b768.route_hll_capacity, 512);
        assert_eq!(b768.reducer_bytes, 4 * MIB_USIZE);
        assert_eq!(b768.disk_cap_bytes, 128 * MIB);

        // 1..=4 GiB (standard-1 hosted): 48 MiB RAM, 12 MiB hot profiles, 1,024 route HLLs, 12 MiB reducer, 256 MiB disk.
        for ram in [GIB, 2 * GIB, 4 * GIB] {
            let b = RuntimeResourceBudget::for_testing(ram, 2).behavior_ledger_budget();
            assert_eq!(b.total_ram_bytes, 48 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.hot_profiles_bytes, 12 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.route_hll_capacity, 1_024, "ram={ram}");
            assert_eq!(b.reducer_bytes, 12 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.disk_cap_bytes, 256 * MIB, "ram={ram}");
            assert_eq!(b.max_hot_subjects, (12 * MIB_USIZE) / 512);
            assert_eq!(b.max_denied_op_trackers, (48 * MIB_USIZE / 32) / 96);
            assert_eq!(b.max_spray_buckets, b.max_denied_op_trackers);
            assert!(b.hot_profiles_bytes + b.reducer_bytes < b.total_ram_bytes);
        }

        // 6-8 GiB (standard-2 10 GB/day hosted): 96 MiB RAM, 24 MiB hot profiles, 4,096 route HLLs, 24 MiB reducer, 256 MiB disk.
        for ram in [6 * GIB, 8 * GIB] {
            let b = RuntimeResourceBudget::for_testing(ram, 4).behavior_ledger_budget();
            assert_eq!(b.total_ram_bytes, 96 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.hot_profiles_bytes, 24 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.route_hll_capacity, 4_096, "ram={ram}");
            assert_eq!(b.reducer_bytes, 24 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.disk_cap_bytes, 256 * MIB, "ram={ram}");
            assert!(b.hot_profiles_bytes + b.reducer_bytes < b.total_ram_bytes);
        }

        // 16 GiB intermediate tier.
        let b16 = RuntimeResourceBudget::for_testing(16 * GIB, 8).behavior_ledger_budget();
        assert_eq!(b16.total_ram_bytes, 160 * MIB_USIZE);
        assert_eq!(b16.route_hll_capacity, 16_384);

        // >= 32 GiB (self-run high scale): 256 MiB RAM, 32,768 route HLLs.
        for ram in [32 * GIB, 64 * GIB, 256 * GIB] {
            let b = RuntimeResourceBudget::for_testing(ram, 16).behavior_ledger_budget();
            assert_eq!(b.total_ram_bytes, 256 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.hot_profiles_bytes, 64 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.route_hll_capacity, 32_768, "ram={ram}");
            assert_eq!(b.reducer_bytes, 64 * MIB_USIZE, "ram={ram}");
            assert_eq!(b.disk_cap_bytes, 4 * GIB, "ram={ram}");
            assert!(b.hot_profiles_bytes + b.reducer_bytes < b.total_ram_bytes);
        }
    }
}
