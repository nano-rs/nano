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

/// Cgroup-scaled byte and concurrency budget for Phase 1e / local `.bhd` (`OCSFBHD1`) micro-batch
/// downloading, decoding, and folding (`NAN-6246`).
///
/// Prevents OOMKill when thousands of multi-MiB `.bhd` deltas accumulate in ObjectStore or local
/// disk by bounding BOTH:
/// - `max_compressed_bytes`: compressed `.bhd` bytes packed into one micro-batch (using `obj.size`),
/// - `max_decoded_bytes`: live decoded `SegmentBehaviorDelta` Rust heap bytes held concurrently,
/// while ALWAYS admitting at least 1 oversized `.bhd` individually so folding never deadlocks.
///
/// Explicitly wired into `nano-spool/src/sizing.rs::AutoSizedOcsfConfig::worst_case_total_budgeted_mib()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BehaviorDeltaFoldBudget {
    /// Maximum total compressed `.bhd` bytes packed into a single micro-batch (`1 MiB..=64 MiB`).
    pub max_compressed_bytes: usize,
    /// Maximum in-flight decoded `SegmentBehaviorDelta` heap bytes across one micro-batch
    /// (`clamp(ram / 64, 4 MiB, 512 MiB)` = `~1.56%` of container RAM).
    pub max_decoded_bytes: usize,
    /// Safety cap on `.bhd` file count per micro-batch (`256` on `< 16 GiB`, `512` on `>= 16 GiB`).
    pub max_files_per_batch: usize,
    /// Bounded parallel ObjectStore GET + Zstd/bincode/JSON decode workers (`2..=16`).
    pub io_concurrency: usize,
}

impl BehaviorDeltaFoldBudget {
    /// Bounded in-memory pending-deviations buffer cap (`clamp(max_decoded_bytes / 16, 256 KiB, 16 MiB)`)
    /// flushed to L1 `.seg` files during multi-batch `.bhd` backlog drains (`NAN-6246`).
    #[inline]
    pub const fn max_pending_deviations_bytes(&self) -> usize {
        let sixteenth = self.max_decoded_bytes / 16;
        let min_bytes = 256 * 1024;
        let max_bytes = 16 * MIB_USIZE;
        if sixteenth < min_bytes {
            min_bytes
        } else if sixteenth > max_bytes {
            max_bytes
        } else {
            sixteenth
        }
    }

    /// Bounded concurrent Zstd/bincode/JSON decode slots (`clamp(cpus, 2, 4).min(io_concurrency)`),
    /// decoupling network GET concurrency (`io_concurrency`, up to 16) from peak concurrent
    /// decompression + deserialization working RAM (`NAN-6246`).
    #[inline]
    pub fn decode_concurrency(&self, cpus: usize) -> usize {
        cpus.clamp(2, 4).min(self.io_concurrency.max(1))
    }

    /// Worst-case transient working RAM (`max_compressed_bytes + max_decoded_bytes +
    /// max_pending_deviations_bytes()`) charged against
    /// `AutoSizedOcsfConfig::worst_case_total_budgeted_mib()`.
    #[inline]
    pub const fn total_working_ram_bytes(&self) -> usize {
        self.max_compressed_bytes
            .saturating_add(self.max_decoded_bytes)
            .saturating_add(self.max_pending_deviations_bytes())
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

    /// Auto-sized colocated / Single-VM local compaction worker concurrency:
    /// `clamp(min(cpus / 2, ram_gib / 4), 1, 32)`.
    ///
    /// Keeps local NVMe compaction (which is CPU- and RSS-bound alongside colocated ingest,
    /// search, PostgreSQL, and Valkey on `--role all` nodes) conservative at `cpus / 2` so it
    /// never saturates host CPUs or risks OOMKill (`NAN-6223`). For Multi-VM cloud object-store
    /// compaction, use [`Self::distributed_compactor_workers`].
    #[inline]
    pub fn compactor_workers(&self) -> usize {
        let cpu_bound = self.effective_cpus / 2;
        let ram_bound = usize::try_from(self.effective_memory_bytes / (4 * GIB)).unwrap_or(usize::MAX);
        cpu_bound.min(ram_bound).clamp(1, 32)
    }

    /// Auto-sized Multi-VM distributed object-store compaction worker concurrency:
    /// `clamp(min(cpus, ram_gib / 4), 1, 32)`.
    ///
    /// Purely cgroup CPU/RAM-driven (cloud-provider-agnostic across AWS S3/EKS, GCP GCS/GKE,
    /// Azure Blob/AKS, Cloudflare R2, and RustFS). On Multi-VM object stores, each compaction
    /// worker spends ~70–80% of wall time waiting on network RTT (GET L1 + PUT L2 + PostgreSQL
    /// catalog swap). Allowing up to `effective_cpus` workers bounded strictly by the `4 GiB/worker`
    /// RAM safety clamp (matching `nano-spool`'s `COMPACTION_RAM_PER_WORKER_BYTES`) prevents
    /// I/O starvation on dedicated compactor pods (e.g. `6` workers on `7 vCPU / 24 GiB` instead
    /// of `3`, `8` on `8 vCPU / 32 GiB` instead of `4`) while keeping small pods (`<= 4 GiB`) at
    /// `1` worker and worst-case RSS well below container memory limits (`NAN-6223`).
    #[inline]
    pub fn distributed_compactor_workers(&self) -> usize {
        let cpu_bound = self.effective_cpus;
        let ram_bound = usize::try_from(self.effective_memory_bytes / (4 * GIB)).unwrap_or(usize::MAX);
        cpu_bound.min(ram_bound).clamp(1, 32)
    }

    /// Distributed compaction raw batch byte cap (`NAN-6247`):
    /// smooth, continuous `clamp(ram / 64, 32 MiB, 768 MiB)` snapped to whole MiB
    /// (`32 MiB` @ <= 2 GiB, `64 MiB` @ 4 GiB, `128 MiB` @ 8 GiB, `256 MiB` @ 16 GiB,
    /// `384 MiB` @ 24 GiB, `448 MiB` @ 28 GiB, `512 MiB` @ 32 GiB, `640 MiB` @ 40 GiB,
    /// `768 MiB` @ >= 48 GiB) — zero discontinuity at `16 GiB`, keeps small pods lean, and
    /// pairs with real `serde_json::Value` AST heap metering in `catalog.rs` (`<= 35%` RAM
    /// for `.seg`, `<= 25%` for `.parquet`).
    #[inline]
    pub fn compactor_max_batch_raw_bytes(&self) -> u64 {
        let mib = (self.effective_memory_bytes / MIB) / 64;
        mib.clamp(32, 768).saturating_mul(MIB)
    }

    /// Distributed compaction compressed wire-byte cap per merge batch (`NAN-6247`):
    /// `clamp(compactor_max_batch_raw_bytes() / 4, 16 MiB, 192 MiB)` snapped to whole MiB.
    ///
    /// Preserves the conservative `16 MiB` ceiling on small `<= 4 GiB` pods while scaling
    /// smoothly to `32 MiB` @ 8 GiB, `64 MiB` @ 16 GiB, `96 MiB` @ 24 GiB, `112 MiB` @ 28 GiB,
    /// `128 MiB` @ 32 GiB, `160 MiB` @ 40 GiB, and `192 MiB` @ `>= 48 GiB`.
    #[inline]
    pub fn compactor_max_batch_wire_bytes(&self) -> u64 {
        let mib = (self.compactor_max_batch_raw_bytes() / MIB) / 4;
        mib.clamp(16, 192).saturating_mul(MIB)
    }

    /// Distributed compaction row cap per merge batch:
    /// - `<= 5 GiB`  -> `131_072`
    /// - `<= 16 GiB` -> `262_144`
    /// - `> 16 GiB`  -> `524_288`
    #[inline]
    pub fn compactor_max_batch_rows(&self) -> usize {
        if self.effective_memory_bytes <= 5 * GIB {
            131_072
        } else if self.effective_memory_bytes <= 16 * GIB {
            262_144
        } else {
            524_288
        }
    }

    /// Number of L1 segments per `(tenant_id, class_uid, ocsf_version, utc_day)` group before
    /// triggering background L1->L2 compaction (`NANO_OCSF_L2_COMPACT_THRESHOLD=auto`):
    /// - `<= 8 GiB` -> `4`
    /// - `> 8 GiB`  -> `8`
    #[inline]
    pub fn compactor_l2_compact_threshold(&self) -> usize {
        if self.effective_memory_bytes <= 8 * GIB {
            4
        } else {
            8
        }
    }

    /// Maximum hot chunks compacted per colocated cycle: `clamp(compactor_workers * 32, 64, 512)`.
    #[inline]
    pub fn compactor_max_chunks_per_cycle(&self) -> usize {
        self.compactor_workers()
            .saturating_mul(32)
            .clamp(64, 512)
    }

    /// Maximum hot chunks compacted per Multi-VM distributed compactor cycle (`NAN-6247`):
    /// `clamp(distributed_compactor_workers * 32, 64, 512)`.
    ///
    /// Scales with [`Self::distributed_compactor_workers`] (rather than colocated `cpus / 2`) so
    /// dedicated Multi-VM compactors (`24–32 GiB` / `10–14 vCPU`) do not prematurely cap out
    /// mid-cycle and sleep while L1 backlog remains.
    #[inline]
    pub fn distributed_compactor_max_chunks_per_cycle(&self) -> usize {
        self.distributed_compactor_workers()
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

    /// Single-VM colocated ingest flusher wire-byte buffer cap: `clamp(ram / 8, 64 MiB, 16 GiB)`.
    ///
    /// Used by Single-VM `LiveIngestPipeline` (`live_store.rs`), which meters raw JSON/wire bytes
    /// (`~1×` JSON, not `~5–8×` `serde_json::Value` AST heap) alongside colocated search/DuckDB/
    /// compactor workloads. Keeps wire buffer to `<= 12.5%` of RAM on 512 MiB–128 GiB hosts (and
    /// `<= 25%` even at the 256 MiB floor) so buffer + retry + in-flight flushes stay well inside
    /// the container OOM boundary on 1–2 GiB deployments.
    ///
    /// For dedicated Multi-VM `--role ingest` pods (which meter real jemalloc AST heap bytes via
    /// `estimate_record_heap_bytes`), use [`Self::multivm_ingest_buffer_bytes`].
    #[inline]
    pub fn ingest_flusher_buffer_bytes(&self) -> usize {
        usize::try_from(self.effective_memory_bytes / 8)
            .unwrap_or(usize::MAX)
            .clamp(64 * MIB_USIZE, 16 * GIB_USIZE)
    }

    /// Dedicated Multi-VM `--role ingest` flusher heap-byte buffer cap (`NAN-6178` / `NAN-6266`):
    /// continuous `clamp(ram * 3 / 8, 128 MiB, 16 GiB)` (`128 MiB` @ 256 MiB, `192 MiB` @ 512 MiB,
    /// `384 MiB` @ 1 GiB, `768 MiB` @ 2 GiB, `1.5 GiB` @ 4 GiB, `3 GiB` @ 8 GiB, `6 GiB` @ 16 GiB,
    /// `9 GiB` @ 24 GiB, `10.5 GiB` @ 28 GiB, `12 GiB` @ 32 GiB, `16 GiB` @ `>= 43 GiB`).
    ///
    /// Metered directly in real jemalloc AST heap bytes (`estimate_record_heap_bytes`) so `37.5%`
    /// buffer + `12.5%` seal scratch + `6.25%` front-door in-flight + Hot Tail ring + Behavior
    /// Ledger stays strictly inside `<= 72%` RAM across every `>= 1 GiB` container tier while
    /// giving `28–128 GiB` ingest pods ample headroom to hold full 30s Hot-Tail L1 windows without
    /// tripping buffer pressure!
    #[inline]
    pub fn multivm_ingest_buffer_bytes(&self) -> usize {
        let share = usize::try_from((self.effective_memory_bytes / 8).saturating_mul(3))
            .unwrap_or(16 * GIB_USIZE);
        share.clamp(128 * MIB_USIZE, 16 * GIB_USIZE)
    }

    /// Upper per-bucket row ceiling for the live EWMA adaptive ingest flusher, bounded to the
    /// container's RAM / [`Self::ingest_flusher_buffer_bytes`] envelope:
    /// - `<= 4 GiB` (`ingest_flusher_buffer_bytes() <= 512 MiB`) -> `65_536`
    /// - `<= 16 GiB` (`ingest_flusher_buffer_bytes() <= 2 GiB`)  -> `131_072`
    /// - `> 16 GiB` (`ingest_flusher_buffer_bytes() > 2 GiB`)    -> `262_144`
    #[inline]
    pub fn ingest_max_adaptive_flush_rows(&self) -> usize {
        if self.effective_memory_bytes <= 4 * GIB {
            65_536
        } else if self.effective_memory_bytes <= 16 * GIB {
            131_072
        } else {
            262_144
        }
    }

    /// Maximum adaptive L1 flush interval (seconds) when Mirrored In-Memory Hot Tail (`NAN-6224`)
    /// is enabled and `flush_secs` is unpinned (`auto`), scaled conservatively from cgroup RAM
    /// headroom (`NAN-6247`, Fable P1-2):
    /// - `< 4 GiB`   -> `15s` (tiny Single-VM / Cloudflare Containers stay lean `5/10/15s`)
    /// - `4..8 GiB`  -> `20s` (`6/13/20s`)
    /// - `8..16 GiB` -> `25s` (`8/16/25s`)
    /// - `>= 16 GiB` -> `30s` (`10/20/30s`)
    ///
    /// Search freshness is already sub-second from RAM when Hot Tail is enabled, so widening the
    /// L1 object-store flush window to `10–30s` slashes L1 segment churn, object-store PUTs, and
    /// compactor load by **2–6×** while keeping cluster-wide uncommitted Hot Tail bytes safely
    /// below search mirror retention even at `30 TB/day` (with pressure guardrails snapping
    /// immediately back to `5s` under RAM/WAL/disk/ring-byte/ring-chunk pressure).
    #[inline]
    pub fn ingest_hot_tail_max_adaptive_flush_secs(&self) -> u64 {
        if self.effective_memory_bytes < 4 * GIB {
            15
        } else if self.effective_memory_bytes < 8 * GIB {
            20
        } else if self.effective_memory_bytes < 16 * GIB {
            25
        } else {
            30
        }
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

    /// Bounded in-memory hot-tail chunk ring cap for `nano-spool` ingest pods (`NAN-6224` / `NAN-6247`):
    /// - `< 2 GiB`     -> `32 MiB`
    /// - `2..8 GiB`    -> `64 MiB`
    /// - `8..16 GiB`   -> `128 MiB`
    /// - `16..24 GiB`  -> `256 MiB`
    /// - `>= 24 GiB`   -> `384 MiB`
    ///
    /// Keeps hot-tail RAM strictly bounded (`<= 3.5%` of cgroup RAM on `>= 2 GiB` containers,
    /// `<= 1.6%` on `>= 24 GiB` pods) while giving 24–28 GiB high-volume ingest pods ~80s of
    /// compressed hot-tail headroom for 40–60s Hot-Tail-aware L1 flush windows.
    #[inline]
    pub fn hot_tail_ingest_max_bytes(&self) -> usize {
        if self.effective_memory_bytes < 2 * GIB {
            32 * MIB_USIZE
        } else if self.effective_memory_bytes < 8 * GIB {
            64 * MIB_USIZE
        } else if self.effective_memory_bytes < 16 * GIB {
            128 * MIB_USIZE
        } else if self.effective_memory_bytes < 24 * GIB {
            256 * MIB_USIZE
        } else {
            384 * MIB_USIZE
        }
    }

    /// Bounded in-memory hot-tail mirror cap for `nanosiem-search` / `agentlane` pods (`NAN-6224` / `NAN-6247`):
    /// - `< 2 GiB`     -> `32 MiB`
    /// - `2..8 GiB`    -> `64 MiB`
    /// - `8..16 GiB`   -> `128 MiB`
    /// - `16..24 GiB`  -> `256 MiB`
    /// - `24..32 GiB`  -> `384 MiB`
    /// - `32..64 GiB`  -> `512 MiB`
    /// - `64..128 GiB` -> `1 GiB`
    /// - `>= 128 GiB`  -> `4 GiB` (`<= 3.125%` @ 128 GiB, `2.0%` @ 200 GiB — holds `> 55s` of
    ///   cluster-wide uncommitted Hot Tail chunks even at `30 TB/day` 5× compression!)
    ///
    /// Keeps aggregate mirrored chunks across all active ingest peers strictly within `<= 3.5%`
    /// of cgroup RAM on `>= 2 GiB` search pods while eliminating uncommitted mirror eviction storms
    /// on 20–30 TB/day clusters.
    #[inline]
    pub fn hot_tail_search_max_bytes(&self) -> usize {
        if self.effective_memory_bytes < 2 * GIB {
            32 * MIB_USIZE
        } else if self.effective_memory_bytes < 8 * GIB {
            64 * MIB_USIZE
        } else if self.effective_memory_bytes < 16 * GIB {
            128 * MIB_USIZE
        } else if self.effective_memory_bytes < 24 * GIB {
            256 * MIB_USIZE
        } else if self.effective_memory_bytes < 32 * GIB {
            384 * MIB_USIZE
        } else if self.effective_memory_bytes < 64 * GIB {
            512 * MIB_USIZE
        } else if self.effective_memory_bytes < 128 * GIB {
            1024 * MIB_USIZE
        } else {
            4096 * MIB_USIZE
        }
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
    /// `min(clamp(ram / 64, 64 MiB, 512 MiB), gear1_agg_global_heap_budget_bytes())`.
    ///
    /// Scales smoothly from `32 MiB` on `256 MiB` and `64 MiB` on `512 MiB..=4 GiB` pods up to
    /// `128 MiB` on `8 GiB`, `256 MiB` on `16 GiB`, and `512 MiB` on `>= 32 GiB` hosts so
    /// high-cardinality integer/IPv4 group-bys stay fast in Gear-1 while guaranteeing the
    /// per-query cap never exceeds [`Self::gear1_agg_global_heap_budget_bytes`] (R3-11, NAN-6194).
    #[inline]
    pub fn gear1_agg_heap_budget_bytes(&self) -> usize {
        usize::try_from(self.effective_memory_bytes / 64)
            .unwrap_or(usize::MAX)
            .clamp(64 * MIB_USIZE, 512 * MIB_USIZE)
            .min(self.gear1_agg_global_heap_budget_bytes())
    }

    /// Process-wide Gear-1 pure-Rust aggregation heap-byte pool cap across all concurrent queries:
    /// `clamp(ram / 8, 32 MiB, 4 GiB)` (`32 MiB` @ 256 MiB, `64 MiB` @ 512 MiB, `128 MiB` @ 1 GiB,
    /// `256 MiB` @ 2 GiB, `512 MiB` @ 4 GiB, `1 GiB` @ 8 GiB, `2 GiB` @ 16 GiB, `4 GiB` @ >= 32 GiB;
    /// R3-11, NAN-6194).
    ///
    /// Keeps the shared Gear-1 pool to `<= 12.5%` of container RAM across every container tier so
    /// Gear-1 + DuckDB + Gear-2 result buffers + segment/filter caches + behavior ledger fit jointly
    /// inside the whole-process memory budget without OOM-killing `nano-jobs` / `nano-api` /
    /// `nano-search`; queries exceeding either the per-query cap or the shared global pool cleanly
    /// escalate to spillable Gear-2 DuckDB.
    #[inline]
    pub fn gear1_agg_global_heap_budget_bytes(&self) -> usize {
        usize::try_from(self.effective_memory_bytes / 8)
            .unwrap_or(usize::MAX)
            .clamp(32 * MIB_USIZE, 4 * GIB_USIZE)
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

    /// Cgroup-scaled byte & concurrency budget for Phase 1e / local `.bhd` (`OCSFBHD1`) micro-batch
    /// folding (`NAN-6246`):
    /// - `256 MiB`: `1 MiB` compressed / `4 MiB` decoded (`2` workers, `256` files)
    /// - `512 MiB`: `1 MiB` compressed / `8 MiB` decoded (`2` workers, `256` files)
    /// - `1 GiB`:   `2 MiB` compressed / `16 MiB` decoded (`2` workers, `256` files)
    /// - `2 GiB`:   `4 MiB` compressed / `32 MiB` decoded (`4` workers, `256` files)
    /// - `4 GiB`:   `8 MiB` compressed / `64 MiB` decoded (`4` workers, `256` files)
    /// - `8 GiB`:   `16 MiB` compressed / `128 MiB` decoded (`8` workers, `256` files)
    /// - `16 GiB`:  `32 MiB` compressed / `256 MiB` decoded (`16` workers, `512` files)
    /// - `24 GiB`:  `48 MiB` compressed / `384 MiB` decoded (`16` workers, `512` files)
    /// - `>= 32 GiB`: `64 MiB` compressed / `512 MiB` decoded (`16` workers, `512` files)
    #[inline]
    pub fn behavior_delta_fold_budget(&self) -> BehaviorDeltaFoldBudget {
        let max_decoded_bytes = usize::try_from(self.effective_memory_bytes / 64)
            .unwrap_or(usize::MAX)
            .clamp(4 * MIB_USIZE, 512 * MIB_USIZE);
        let max_compressed_bytes = (max_decoded_bytes / 8).clamp(MIB_USIZE, 64 * MIB_USIZE);
        let max_files_per_batch = if self.effective_memory_bytes >= 16 * GIB {
            512
        } else {
            256
        };
        let io_concurrency = if self.effective_memory_bytes <= GIB {
            2
        } else if self.effective_memory_bytes <= 4 * GIB {
            4
        } else if self.effective_memory_bytes <= 8 * GIB {
            8
        } else {
            16
        };
        BehaviorDeltaFoldBudget {
            max_compressed_bytes,
            max_decoded_bytes,
            max_files_per_batch,
            io_concurrency,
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
            (256 * MIB, 32 * MIB_USIZE, 32 * MIB_USIZE),
            (512 * MIB, 64 * MIB_USIZE, 64 * MIB_USIZE),
            (GIB, 64 * MIB_USIZE, 128 * MIB_USIZE),
            (2 * GIB, 64 * MIB_USIZE, 256 * MIB_USIZE),
            (4 * GIB, 64 * MIB_USIZE, 512 * MIB_USIZE),
            (8 * GIB, 128 * MIB_USIZE, GIB_USIZE),
            (16 * GIB, 256 * MIB_USIZE, 2 * GIB_USIZE),
            (32 * GIB, 512 * MIB_USIZE, 4 * GIB_USIZE),
            (64 * GIB, 512 * MIB_USIZE, 4 * GIB_USIZE),
            (128 * GIB, 512 * MIB_USIZE, 4 * GIB_USIZE),
            (256 * GIB, 512 * MIB_USIZE, 4 * GIB_USIZE),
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
            assert!(
                (b.gear1_agg_global_heap_budget_bytes() as u64).saturating_mul(8) <= ram_bytes,
                "ram={ram_bytes} global Gear-1 pool must stay <= 12.5% of container RAM"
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

    #[test]
    fn nan_6211_ingest_adaptive_flush_and_compactor_batch_budgets_are_monotonic_and_ram_bounded() {
        let exact_cases = [
            // (ram_bytes, cpus, exp_ingest_rows, exp_wire, exp_rows, exp_l2_thresh)
            (512 * MIB, 1usize, 65_536usize, 16 * MIB, 131_072usize, 4usize),
            (GIB, 2, 65_536, 16 * MIB, 131_072, 4),
            (2 * GIB, 2, 65_536, 16 * MIB, 131_072, 4),
            (4 * GIB, 4, 65_536, 16 * MIB, 131_072, 4),
            (5 * GIB, 4, 131_072, 20 * MIB, 131_072, 4),
            (8 * GIB, 8, 131_072, 32 * MIB, 262_144, 4),
            (16 * GIB, 8, 131_072, 64 * MIB, 262_144, 8),
            (24 * GIB, 8, 262_144, 96 * MIB, 524_288, 8),
            (28 * GIB, 14, 262_144, 112 * MIB, 524_288, 8),
            (32 * GIB, 16, 262_144, 128 * MIB, 524_288, 8),
            (48 * GIB, 16, 262_144, 192 * MIB, 524_288, 8),
            (64 * GIB, 32, 262_144, 192 * MIB, 524_288, 8),
            (128 * GIB, 64, 262_144, 192 * MIB, 524_288, 8),
            (256 * GIB, 64, 262_144, 192 * MIB, 524_288, 8),
        ];

        let mut prev_ingest_rows = 0usize;
        let mut prev_wire = 0u64;
        let mut prev_rows = 0usize;
        let mut prev_l2 = 0usize;

        for (ram_bytes, cpus, exp_ingest, exp_wire, exp_rows, exp_l2) in exact_cases {
            let b = RuntimeResourceBudget::for_testing(ram_bytes, cpus);
            let ingest_rows = b.ingest_max_adaptive_flush_rows();
            let wire = b.compactor_max_batch_wire_bytes();
            let rows = b.compactor_max_batch_rows();
            let l2 = b.compactor_l2_compact_threshold();

            assert_eq!(ingest_rows, exp_ingest, "ram={ram_bytes} ingest_max_adaptive_flush_rows");
            assert_eq!(wire, exp_wire, "ram={ram_bytes} compactor_max_batch_wire_bytes");
            assert_eq!(rows, exp_rows, "ram={ram_bytes} compactor_max_batch_rows");
            assert_eq!(l2, exp_l2, "ram={ram_bytes} compactor_l2_compact_threshold");

            assert!(ingest_rows >= prev_ingest_rows, "ingest_max_adaptive_flush_rows must be monotonic");
            assert!(wire >= prev_wire, "compactor_max_batch_wire_bytes must be monotonic");
            assert!(rows >= prev_rows, "compactor_max_batch_rows must be monotonic");
            assert!(l2 >= prev_l2, "compactor_l2_compact_threshold must be monotonic");

            // Worst-case concurrent compactor working set across all auto-sized workers (assuming
            // ~3x AST expansion on raw wire bytes + compressed wire buffer) must stay strictly
            // inside the NAN-6194 <= 72% whole-process RAM ceiling on every >= 1 GiB container!
            if ram_bytes >= GIB {
                let workers = b.compactor_workers() as u64;
                let per_worker_est = b
                    .compactor_max_batch_raw_bytes()
                    .saturating_mul(3)
                    .saturating_add(wire);
                let compactor_worst_case = workers.saturating_mul(per_worker_est);
                let max_ram_72_pct = ram_bytes.saturating_mul(72) / 100;
                assert!(
                    compactor_worst_case <= max_ram_72_pct,
                    "ram={ram_bytes} cpus={cpus}: worst-case compactor working set {compactor_worst_case} B > 72% ({max_ram_72_pct} B)"
                );
                // Ingest flusher buffer + front-door inflight cap also stay well inside <= 72% RAM.
                let ingest_worst_case = (b.ingest_flusher_buffer_bytes() as u64)
                    .saturating_add(b.ingest_max_inflight_bytes() as u64);
                assert!(
                    ingest_worst_case <= max_ram_72_pct,
                    "ram={ram_bytes} cpus={cpus}: ingest buffer+inflight {ingest_worst_case} B > 72% ({max_ram_72_pct} B)"
                );
            }

            prev_ingest_rows = ingest_rows;
            prev_wire = wire;
            prev_rows = rows;
            prev_l2 = l2;
        }
    }

    #[test]
    fn nan_6223_compactor_workers_scales_for_cloud_object_store_io_within_ram_budget() {
        let cases = [
            // (ram_bytes, cpus, expected_local_single_vm, expected_distributed_multivm)
            (2 * GIB, 2usize, 1usize, 1usize),
            (3 * GIB, 2, 1, 1),
            (4 * GIB, 4, 1, 1),
            (8 * GIB, 4, 2, 2),
            (8 * GIB, 8, 2, 2),
            (16 * GIB, 4, 2, 4),
            (16 * GIB, 8, 4, 4),
            (24 * GIB, 7, 3, 6),
            (28 * GIB, 14, 7, 7),
            (32 * GIB, 8, 4, 8),
            (32 * GIB, 16, 8, 8),
            (64 * GIB, 16, 8, 16),
            (64 * GIB, 32, 16, 16),
            (128 * GIB, 32, 16, 32),
            (256 * GIB, 64, 32, 32),
        ];

        for (ram_bytes, cpus, expected_local, expected_dist) in cases {
            let b = RuntimeResourceBudget::for_testing(ram_bytes, cpus);
            let local_workers = b.compactor_workers();
            let dist_workers = b.distributed_compactor_workers();
            assert_eq!(
                local_workers, expected_local,
                "ram={}GiB cpus={cpus}: expected {expected_local} local compactor workers, got {local_workers}",
                ram_bytes / GIB
            );
            assert_eq!(
                dist_workers, expected_dist,
                "ram={}GiB cpus={cpus}: expected {expected_dist} distributed compactor workers, got {dist_workers}",
                ram_bytes / GIB
            );
            assert!(
                dist_workers >= local_workers,
                "distributed object-store workers must be >= colocated local workers"
            );
            // Every active worker must respect the 4 GiB/worker RAM floor (min 1) AND stay
            // well within the 72% worst-case working-set ceiling.
            let max_by_ram = usize::try_from(ram_bytes / (4 * GIB))
                .unwrap_or(usize::MAX)
                .clamp(1, 32);
            assert!(
                dist_workers <= max_by_ram,
                "ram={}GiB cpus={cpus}: dist_workers={dist_workers} exceeded RAM clamp {max_by_ram}",
                ram_bytes / GIB
            );
            assert!(
                dist_workers <= cpus.max(1),
                "ram={}GiB cpus={cpus}: dist_workers={dist_workers} exceeded effective_cpus={cpus}",
                ram_bytes / GIB
            );
            assert!(
                local_workers <= (cpus / 2).max(1),
                "ram={}GiB cpus={cpus}: local_workers={local_workers} exceeded cpus/2",
                ram_bytes / GIB
            );
            let per_worker_est = b
                .compactor_max_batch_raw_bytes()
                .saturating_mul(3)
                .saturating_add(b.compactor_max_batch_wire_bytes());
            let worst_case = (dist_workers as u64).saturating_mul(per_worker_est);
            let max_ram_72_pct = ram_bytes.saturating_mul(72) / 100;
            assert!(
                worst_case <= max_ram_72_pct,
                "ram={}GiB cpus={cpus}: worst-case compactor working set {worst_case} B > 72% ({max_ram_72_pct} B)",
                ram_bytes / GIB
            );
        }
    }

    #[test]
    fn nan_6224_hot_tail_ring_and_mirror_budgets_are_monotonic_and_ram_bounded() {
        let cases = [
            // (ram_bytes, expected_ingest_max, expected_search_max, expected_ht_flush_secs)
            (512 * MIB, 32 * MIB_USIZE, 32 * MIB_USIZE, 15u64),
            (GIB, 32 * MIB_USIZE, 32 * MIB_USIZE, 15),
            (2 * GIB, 64 * MIB_USIZE, 64 * MIB_USIZE, 15),
            (4 * GIB, 64 * MIB_USIZE, 64 * MIB_USIZE, 20),
            (8 * GIB, 128 * MIB_USIZE, 128 * MIB_USIZE, 25),
            (16 * GIB, 256 * MIB_USIZE, 256 * MIB_USIZE, 30),
            (24 * GIB, 384 * MIB_USIZE, 384 * MIB_USIZE, 30),
            (32 * GIB, 384 * MIB_USIZE, 512 * MIB_USIZE, 30),
            (64 * GIB, 384 * MIB_USIZE, 1024 * MIB_USIZE, 30),
            (128 * GIB, 384 * MIB_USIZE, 4096 * MIB_USIZE, 30),
            (256 * GIB, 384 * MIB_USIZE, 4096 * MIB_USIZE, 30),
        ];
        let mut prev_ingest = 0usize;
        let mut prev_search = 0usize;
        let mut prev_flush_secs = 0u64;
        for (ram_bytes, exp_ingest, exp_search, exp_flush_secs) in cases {
            let b = RuntimeResourceBudget::for_testing(ram_bytes, 4);
            let ing = b.hot_tail_ingest_max_bytes();
            let srch = b.hot_tail_search_max_bytes();
            let ht_secs = b.ingest_hot_tail_max_adaptive_flush_secs();
            assert_eq!(ing, exp_ingest, "ram={ram_bytes}");
            assert_eq!(srch, exp_search, "ram={ram_bytes}");
            assert_eq!(ht_secs, exp_flush_secs, "ram={ram_bytes}");
            assert!(ing >= prev_ingest);
            assert!(srch >= prev_search);
            assert!(srch >= ing, "search mirror cap must be >= ingest ring cap on Single-VM parity");
            assert!(ht_secs >= prev_flush_secs);
            if ram_bytes >= 2 * GIB {
                // Strictly <= 3.5% of container RAM on >= 2 GiB containers.
                assert!((ing as u64) * 100 <= ram_bytes * 4);
                assert!((srch as u64) * 100 <= ram_bytes * 4);
            }
            prev_ingest = ing;
            prev_search = srch;
            prev_flush_secs = ht_secs;
        }
    }

    #[test]
    fn nan_6247_distributed_compactor_chunks_per_cycle_scales_with_distributed_workers() {
        let b4 = RuntimeResourceBudget::for_testing(4 * GIB, 4);
        let b24 = RuntimeResourceBudget::for_testing(24 * GIB, 7);
        let b28 = RuntimeResourceBudget::for_testing(28 * GIB, 14);
        let b32 = RuntimeResourceBudget::for_testing(32 * GIB, 10);
        let b64 = RuntimeResourceBudget::for_testing(64 * GIB, 32);

        assert_eq!(b4.distributed_compactor_max_chunks_per_cycle(), 64);
        assert_eq!(b24.distributed_compactor_max_chunks_per_cycle(), 192);
        assert_eq!(b28.distributed_compactor_max_chunks_per_cycle(), 224);
        assert_eq!(b32.distributed_compactor_max_chunks_per_cycle(), 256);
        assert_eq!(b64.distributed_compactor_max_chunks_per_cycle(), 512);
        assert!(
            b24.distributed_compactor_max_chunks_per_cycle()
                > b24.compactor_max_chunks_per_cycle(),
            "24 GiB / 7 vCPU distributed compactor must scale chunk budget from distributed workers (6) not local cpus/2 (3)"
        );

        // P3-1: Verify compactor_max_batch_raw_bytes is smooth across the 16 GiB boundary (no cliff).
        let b16 = RuntimeResourceBudget::for_testing(16 * GIB, 8);
        let b17 = RuntimeResourceBudget::for_testing(17 * GIB, 8);
        assert_eq!(b16.compactor_max_batch_raw_bytes(), 256 * MIB);
        assert_eq!(b17.compactor_max_batch_raw_bytes(), 272 * MIB);
    }

    #[test]
    fn nan_6246_behavior_delta_fold_budget_scales_monotonically_with_cgroup_ram() {
        let cases = [
            // (ram_bytes, exp_compressed, exp_decoded, exp_files, exp_io)
            (256 * MIB, MIB_USIZE, 4 * MIB_USIZE, 256usize, 2usize),
            (512 * MIB, MIB_USIZE, 8 * MIB_USIZE, 256, 2),
            (GIB, 2 * MIB_USIZE, 16 * MIB_USIZE, 256, 2),
            (2 * GIB, 4 * MIB_USIZE, 32 * MIB_USIZE, 256, 4),
            (4 * GIB, 8 * MIB_USIZE, 64 * MIB_USIZE, 256, 4),
            (8 * GIB, 16 * MIB_USIZE, 128 * MIB_USIZE, 256, 8),
            (16 * GIB, 32 * MIB_USIZE, 256 * MIB_USIZE, 512, 16),
            (24 * GIB, 48 * MIB_USIZE, 384 * MIB_USIZE, 512, 16),
            (32 * GIB, 64 * MIB_USIZE, 512 * MIB_USIZE, 512, 16),
            (64 * GIB, 64 * MIB_USIZE, 512 * MIB_USIZE, 512, 16),
            (256 * GIB, 64 * MIB_USIZE, 512 * MIB_USIZE, 512, 16),
        ];
        let mut prev_total = 0usize;
        for (ram_bytes, exp_comp, exp_dec, exp_files, exp_io) in cases {
            let b = RuntimeResourceBudget::for_testing(ram_bytes, 8);
            let fold = b.behavior_delta_fold_budget();
            assert_eq!(fold.max_compressed_bytes, exp_comp, "ram={ram_bytes}");
            assert_eq!(fold.max_decoded_bytes, exp_dec, "ram={ram_bytes}");
            assert_eq!(fold.max_files_per_batch, exp_files, "ram={ram_bytes}");
            assert_eq!(fold.io_concurrency, exp_io, "ram={ram_bytes}");
            assert_eq!(
                fold.total_working_ram_bytes(),
                exp_comp + exp_dec + fold.max_pending_deviations_bytes(),
                "ram={ram_bytes}"
            );
            assert!(fold.decode_concurrency(1) >= 2.min(exp_io));
            assert!(fold.decode_concurrency(64) <= 4);
            assert!(fold.total_working_ram_bytes() >= prev_total);
            // Working RAM (compressed + decoded + pending deviations) stays <= 2.5% of RAM.
            assert!(
                (fold.total_working_ram_bytes() as u64) * 40 <= ram_bytes,
                "ram={ram_bytes}: fold working RAM {} exceeded 2.5% of container RAM",
                fold.total_working_ram_bytes()
            );
            prev_total = fold.total_working_ram_bytes();
        }
    }

    #[test]
    fn nan_6266_multivm_ingest_buffer_bytes_scales_monotonically_within_72_pct_budget() {
        let cases = [
            // (ram_bytes, expected_multivm_buffer_bytes)
            (256 * MIB, 128 * MIB_USIZE),
            (512 * MIB, 192 * MIB_USIZE),
            (GIB, 384 * MIB_USIZE),
            (2 * GIB, 768 * MIB_USIZE),
            (4 * GIB, 1_536 * MIB_USIZE),
            (8 * GIB, 3 * GIB_USIZE),
            (16 * GIB, 6 * GIB_USIZE),
            (24 * GIB, 9 * GIB_USIZE),
            (28 * GIB, 10_752 * MIB_USIZE),
            (32 * GIB, 12 * GIB_USIZE),
            (48 * GIB, 16 * GIB_USIZE),
            (64 * GIB, 16 * GIB_USIZE),
            (128 * GIB, 16 * GIB_USIZE),
            (256 * GIB, 16 * GIB_USIZE),
        ];
        let mut prev = 0usize;
        for (ram_bytes, expected) in cases {
            let b = RuntimeResourceBudget::for_testing(ram_bytes, 14);
            let mv_buf = b.multivm_ingest_buffer_bytes();
            assert_eq!(mv_buf, expected, "ram={ram_bytes}");
            assert!(mv_buf >= prev, "multivm_ingest_buffer_bytes must be monotonic");
            prev = mv_buf;

            // Dedicated Multi-VM ingest worst-case working RAM:
            // `multivm_ingest_buffer_bytes` + `seal_scratch (clamp(ram / 8, 128 MiB, 8 GiB))`
            // + `hot_tail_ingest_max_bytes` + `ingest_max_inflight_bytes`
            // + `behavior_ledger_budget.total_ram_bytes` stays strictly <= 72% RAM across every
            // >= 1 GiB tier!
            if ram_bytes >= GIB {
                let seal_scratch = (ram_bytes / 8).clamp(128 * MIB, 8 * GIB);
                let hot_tail = b.hot_tail_ingest_max_bytes() as u64;
                let inflight = b.ingest_max_inflight_bytes() as u64;
                let bhl_ram = b.behavior_ledger_budget().total_ram_bytes as u64;
                let total = (mv_buf as u64)
                    .saturating_add(seal_scratch)
                    .saturating_add(hot_tail)
                    .saturating_add(inflight)
                    .saturating_add(bhl_ram);
                let cap_72 = ram_bytes.saturating_mul(72) / 100;
                assert!(
                    total <= cap_72,
                    "ram={}GiB: multivm ingest buffer+scratch+hot_tail+inflight+bhl ({} MiB) > 72% ({} MiB)",
                    ram_bytes / GIB,
                    total / MIB,
                    cap_72 / MIB
                );
            }
        }
    }
}
