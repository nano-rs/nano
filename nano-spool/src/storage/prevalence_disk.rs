// SPDX-License-Identifier: AGPL-3.0-or-later

//! Disk-backed sorted-SSTable `.prev` index (`OCSFPVD1`) and external streaming k-way merge
//! compactor (`OCSFPSR1`) for 225M+ key prevalence at bounded RAM.
//!
//! Architecture overview:
//! - **Hot RAM tier**: `PrevalenceBuilder` keeps hot active entities in bounded RAM and evicts
//!   cold batches to [`PrevalenceSpillDir`] as sorted, Zstd-1 compressed `.psr` (`OCSFPSR1`) spill
//!   runs instead of discarding cardinality state.
//! - **External streaming k-way merge**: [`PrevalenceDiskCompactor::compact_to_disk_index`] merges
//!   `base.psr` + `run-*.psr` + in-RAM records in `O(K * 64 KiB)` streaming RAM (with automatic
//!   64-way multi-pass fan-in capping), applies rolling `window_days` bucket expiration, rewrites
//!   the lossless `base.psr`, and emits an immutable sorted 32-byte-record `.prev` (`OCSFPVD1`)
//!   SSTable with 4-KiB-aligned sparse fence pointers (`128` entries/page) and full-file streaming
//!   `xxh3_128` + SHA-256 integrity verification.
//! - **Zero-heap mmap reader**: [`PrevalenceDiskIndex`] maps the immutable `.prev` file read-only
//!   via `memmap2` after streaming checksum verification. Lookups binary-search in-RAM fence keys
//!   and probe at most one 4-KiB OS page (`<= 7` comparisons, 0 heap allocations).
//! - **Chunked multi-VM object-store sync**: [`upload_disk_index_chunked`] slices `.prev` into
//!   bounded `<= 32 MiB` Zstd-3 parts and atomically publishes a JSON [`PrevalenceDiskManifest`]
//!   via CAS `put_if_match`. Stateless ingest/search VMs pull updates in `O(64 KiB)` RAM via
//!   [`sync_disk_index_from_store`], respecting ETag short-circuits, NVMe byte caps, anti-zip-bomb
//!   guards, and GDPR empty-manifest clears.

use crate::storage::catalog::{sanitize_key_component, validate_sha256_hex};
use crate::storage::object_store::{ObjectMeta, ObjectStore};
use crate::storage::{hex_encode, StorageError};
use crate::types::{
    prevalence_disk_key_hash, PrevalenceDiskLookup, PrevalenceEntityKind, PrevalenceRecord,
    PrevalenceSpillDayBucket, PrevalenceSpillHostSketch, PrevalenceSpillRecord,
    PrevalenceSpillSink, MS_PER_DAY,
};
use anyhow::{anyhow, bail, Context, Result};
use memmap2::{Mmap, MmapOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use xxhash_rust::xxh3::Xxh3;

// =============================================================================
// 1. Constants & Config Helpers
// =============================================================================

/// Magic header bytes for immutable `.prev` disk prevalence SSTables.
pub const PREVALENCE_DISK_MAGIC: [u8; 8] = *b"OCSFPVD1";
/// Magic trailer bytes at the very end of a `.prev` disk prevalence SSTable.
pub const PREVALENCE_DISK_FOOTER_MAGIC: [u8; 8] = *b"PVD1END!";
/// Binary format version for `.prev` SSTables and `.prev.manifest` JSON descriptors.
pub const PREVALENCE_DISK_VERSION: u32 = 1;
/// Fixed header size in bytes (`128 B`).
pub const PREVALENCE_DISK_HEADER_LEN: usize = 128;
/// Fixed footer size in bytes (`16 B xxh3_128 + 8 B fence_count + 8 B magic = 32 B`).
pub const PREVALENCE_DISK_FOOTER_LEN: usize = 32;
/// Fixed sorted record size in bytes (`32 B` -> exact `128` entries per 4,096-byte OS page).
pub const PREVALENCE_DISK_ENTRY_BYTES: usize = 32;
/// Records per 4-KiB sparse fence-pointer page (`128 * 32 = 4,096 B`).
pub const PREVALENCE_DISK_PAGE_ENTRIES: usize = 128;

/// Magic header bytes inside Zstd-compressed `.psr` external spill run streams.
pub const PREVALENCE_SPILL_RUN_MAGIC: [u8; 8] = *b"OCSFPSR1";
/// Binary stream format version for `.psr` external spill runs.
pub const PREVALENCE_SPILL_RUN_VERSION: u32 = 1;

/// Default local filename for a materialized `.prev` disk index.
pub const PREVALENCE_DISK_FILE_NAME: &str = "prevalence.prev";
/// Suffix appended to derive the `.prev.manifest` object-store key from the snapshot key.
pub const PREVALENCE_DISK_MANIFEST_SUFFIX: &str = ".prev.manifest";

/// Environment toggle enabling disk-backed `.prev` prevalence indexing (default `true`).
pub const PREVALENCE_DISK_ENABLED_ENV: &str = "NANO_PREVALENCE_DISK_ENABLED";
/// Environment override bounding local NVMe disk budget for synced `.prev` files
/// (clamped `16 MiB..=128 GiB`, default `16 GiB`).
pub const PREVALENCE_DISK_MAX_BYTES_ENV: &str = "NANO_PREVALENCE_DISK_MAX_BYTES";
/// Environment override for Multi-VM `.prev` full disk compaction & upload cadence in seconds
/// (default `1800`s = 30 min; hot RAM `prevalence.snap` continues refreshing on its own cadence).
pub const PREVALENCE_DISK_COMPACT_SECS_ENV: &str = "NANO_PREVALENCE_DISK_COMPACT_SECS";
/// Environment override for minimum uncompacted `run-*.psr` count that triggers early `.prev`
/// disk compaction ahead of [`PREVALENCE_DISK_COMPACT_SECS_ENV`] (default `16`).
pub const PREVALENCE_DISK_COMPACT_MIN_RUNS_ENV: &str = "NANO_PREVALENCE_DISK_COMPACT_MIN_RUNS";

/// Default Multi-VM `.prev` disk compaction cadence (`1800`s = 30 min).
pub const DEFAULT_PREVALENCE_DISK_COMPACT_SECS: u64 = 1_800;
/// Default uncompacted spill run count threshold triggering early `.prev` compaction (`16`).
pub const DEFAULT_PREVALENCE_DISK_COMPACT_MIN_RUNS: usize = 16;
/// Minimum remote `.prev` entry count above which the collapse guard blocks a >50% drop at the
/// same `erasure_generation` (prevents accidentally publishing a wiped cold tier).
pub const PREVALENCE_COLLAPSE_GUARD_MIN_ENTRIES: u64 = 10_000;
/// Operator override permanently disabling the `.prev` collapse guard (e.g. during planned
/// retention reductions or migrations).
pub const PREVALENCE_DISABLE_COLLAPSE_GUARD_ENV: &str = "NANO_PREVALENCE_DISABLE_COLLAPSE_GUARD";
/// Operator override allowing ONE `.prev` shrink past the collapse guard (resets automatically
/// after one accepted shrink so future accidental collapses remain blocked).
pub const PREVALENCE_ALLOW_SHRINK_ONCE_ENV: &str = "NANO_PREVALENCE_ALLOW_SHRINK_ONCE";
/// JSON manifest format version for chunked streaming `base.psr.manifest.json` backups.
pub const PREVALENCE_SPILL_BASE_MANIFEST_VERSION: u32 = 1;
/// Default fixed uncompressed chunk size (`16 MiB`) for streaming `base.psr` backup uploads so
/// compactor RAM stays bounded (`<= 32 MiB`) regardless of multi-GB `base.psr` size.
pub const DEFAULT_SPILL_BASE_CHUNK_BYTES: usize = 16 * 1024 * 1024;
/// Streaming I/O buffer size (`256 KiB`) for chunked `base.psr` backup and restore.
const SPILL_BASE_STREAM_IO_BUF_BYTES: usize = 256 * 1024;
/// Legacy magic header bytes for monolithic `base.psr.zst` spill base backups.
pub const PREVALENCE_SPILL_BASE_BACKUP_MAGIC: [u8; 8] = *b"OCSFPSB1";
/// Legacy binary envelope version for monolithic `base.psr.zst` spill base backups.
pub const PREVALENCE_SPILL_BASE_BACKUP_VERSION: u32 = 1;

/// Target maximum compressed size per uploaded `.prev` part (`32 MiB`) for bounded-RAM S3/GCS I/O.
pub const DEFAULT_PREVALENCE_DISK_CHUNK_BYTES: usize = 32 * 1024 * 1024;
/// Default local NVMe safety cap (`16 GiB`) for materialized `.prev` files on ingest/search pods.
pub const DEFAULT_PREVALENCE_DISK_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Minimum allowed value for `NANO_PREVALENCE_DISK_MAX_BYTES` (`16 MiB`).
pub const MIN_PREVALENCE_DISK_MAX_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum allowed value for `NANO_PREVALENCE_DISK_MAX_BYTES` (`128 GiB`).
pub const MAX_PREVALENCE_DISK_MAX_BYTES: u64 = 128 * 1024 * 1024 * 1024;

/// Exact host-tracking limit matching `crate::ingest::enrich::PREVALENCE_EXACT_LIMIT`.
const PREVALENCE_EXACT_LIMIT: usize = 16;
const HOST_COUNT_EXACT_BIT: u32 = 0x8000_0000;
const HOST_COUNT_VALUE_MASK: u32 = 0x7FFF_FFFF;

const SPILL_RECORD_TAG_EOF: u8 = 0;
const SPILL_RECORD_TAG_ENTRY: u8 = 1;
const SPILL_SKETCH_TAG_HLL: u8 = 0xFF;
const SPILL_BASE_FILE_NAME: &str = "base.psr";
const MAX_SPILL_DAYS_PER_RECORD: usize = 4_096;
const MAX_KWAY_MERGE_FANIN: usize = 64;
const STREAM_IO_BUF_BYTES: usize = 64 * 1024;
const CHECKSUM_BUF_BYTES: usize = 1024 * 1024;
const MAX_DISK_MANIFEST_JSON_BYTES: usize = 16 * 1024 * 1024;
const MAX_DISK_MANIFEST_PARTS: usize = 8_192;

static GLOBAL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static PREVALENCE_SHRINK_ONCE_CONSUMED: AtomicBool = AtomicBool::new(false);

fn parse_bool_env_value(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "enabled" => Some(true),
        "0" | "false" | "no" | "off" | "disabled" => Some(false),
        _ => None,
    }
}

fn parse_max_bytes_env_value(raw: &str) -> Option<u64> {
    raw.trim()
        .parse::<u64>()
        .ok()
        .map(|n| n.clamp(MIN_PREVALENCE_DISK_MAX_BYTES, MAX_PREVALENCE_DISK_MAX_BYTES))
}

/// Resolve whether disk-backed `.prev` prevalence indexing is enabled
/// (`NANO_PREVALENCE_DISK_ENABLED`, defaults to `true`).
pub fn configured_prevalence_disk_enabled() -> bool {
    std::env::var(PREVALENCE_DISK_ENABLED_ENV)
        .ok()
        .and_then(|v| parse_bool_env_value(&v))
        .unwrap_or(true)
}

/// Resolve the local NVMe disk cap for synced `.prev` files (`NANO_PREVALENCE_DISK_MAX_BYTES`,
/// defaults to `16 GiB`, clamped to `16 MiB..=128 GiB`).
pub fn configured_prevalence_disk_max_bytes() -> u64 {
    std::env::var(PREVALENCE_DISK_MAX_BYTES_ENV)
        .ok()
        .and_then(|v| parse_max_bytes_env_value(&v))
        .unwrap_or(DEFAULT_PREVALENCE_DISK_MAX_BYTES)
}

/// Volume-aware local `.prev` disk cap for bare VMs, Docker Compose, and non-Helm deployments:
/// honors an explicit `NANO_PREVALENCE_DISK_MAX_BYTES` env override first; when unset, derives
/// `25%` of the backing filesystem's total capacity via `statvfs` (clamped to
/// `256 MiB..=32 GiB` so 2x atomic rename swaps stay safely under 50% disk while scaling up to
/// ~1B prevalence keys on large NVMe mounts), falling back to `DEFAULT_PREVALENCE_DISK_MAX_BYTES`.
pub fn configured_prevalence_disk_max_bytes_for_dir(dir: &Path) -> u64 {
    if let Some(explicit) = std::env::var(PREVALENCE_DISK_MAX_BYTES_ENV)
        .ok()
        .and_then(|v| parse_max_bytes_env_value(&v))
    {
        return explicit;
    }
    const AUTO_FLOOR: u64 = 256 * 1024 * 1024;
    const AUTO_CEILING: u64 = 32 * 1024 * 1024 * 1024;
    let probe = if dir.exists() {
        dir
    } else {
        dir.parent().filter(|p| p.exists()).unwrap_or(dir)
    };
    if let Some(stats) = crate::storage::live_store::query_fs_stats(probe) {
        if stats.total_bytes > 0 {
            return (stats.total_bytes / 4).clamp(AUTO_FLOOR, AUTO_CEILING);
        }
    }
    DEFAULT_PREVALENCE_DISK_MAX_BYTES
}

/// Derive the `.prev.manifest` object-store key from the sibling `.snap` object key.
///
/// Examples:
/// - `"prevalence/prevalence.snap"` -> `"prevalence/prevalence.prev.manifest"`
/// - `"tenant-a/prevalence/prevalence.snap"` -> `"tenant-a/prevalence/prevalence.prev.manifest"`
/// - `""` -> `"prevalence/prevalence.prev.manifest"`
pub fn prevalence_disk_manifest_object_key(snapshot_object_key: &str) -> String {
    let trimmed = snapshot_object_key.trim().trim_matches('/');
    if trimmed.is_empty() {
        return format!("prevalence/prevalence{PREVALENCE_DISK_MANIFEST_SUFFIX}");
    }
    if trimmed.ends_with(PREVALENCE_DISK_MANIFEST_SUFFIX) {
        return trimmed.to_string();
    }
    if let Some(stem) = trimmed.strip_suffix(".snap") {
        if !stem.is_empty() && !stem.ends_with('/') {
            return format!("{stem}{PREVALENCE_DISK_MANIFEST_SUFFIX}");
        }
    }
    format!("{trimmed}{PREVALENCE_DISK_MANIFEST_SUFFIX}")
}

/// Resolve Multi-VM `.prev` full disk compaction cadence in seconds
/// (`NANO_PREVALENCE_DISK_COMPACT_SECS`, defaults to `1800`s = 30 min).
pub fn configured_prevalence_disk_compact_secs() -> u64 {
    std::env::var(PREVALENCE_DISK_COMPACT_SECS_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_PREVALENCE_DISK_COMPACT_SECS)
}

/// Resolve minimum uncompacted `run-*.psr` count that triggers early `.prev` compaction
/// (`NANO_PREVALENCE_DISK_COMPACT_MIN_RUNS`, defaults to `16`, clamped `>= 1`).
pub fn configured_prevalence_disk_compact_min_runs() -> usize {
    std::env::var(PREVALENCE_DISK_COMPACT_MIN_RUNS_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .map(|n| n.max(1))
        .unwrap_or(DEFAULT_PREVALENCE_DISK_COMPACT_MIN_RUNS)
}

/// Derive the object-store key prefix holding compressed `.prev` chunks for `snapshot_object_key`
/// (`"<parent>/prev/"`, e.g. `"prevalence/prev/"`) so orphan sweeps & GC recognize active parts.
pub fn prevalence_disk_parts_prefix(snapshot_object_key: &str) -> String {
    let trimmed = snapshot_object_key.trim().trim_matches('/');
    if trimmed.is_empty() {
        return "prevalence/prev/".to_string();
    }
    match trimmed.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => format!("{parent}/prev/"),
        _ => "prevalence/prev/".to_string(),
    }
}

/// Derive the object-store key holding the JSON manifest for the streaming chunked backup of the
/// compacted lossless spill base (`"<parts_prefix>base.psr.manifest.json"`, e.g.
/// `"prevalence/prev/base.psr.manifest.json"`).
pub fn prevalence_disk_base_psr_manifest_object_key(snapshot_object_key: &str) -> String {
    format!(
        "{}base.psr.manifest.json",
        prevalence_disk_parts_prefix(snapshot_object_key)
    )
}

/// Derive the object-store prefix holding Zstd-compressed chunks of the streaming `base.psr`
/// backup (`"<parts_prefix>base-psr/"`, e.g. `"prevalence/prev/base-psr/"`).
pub fn prevalence_disk_base_psr_parts_prefix(snapshot_object_key: &str) -> String {
    format!(
        "{}base-psr/",
        prevalence_disk_parts_prefix(snapshot_object_key)
    )
}

/// Legacy monolithic `base.psr.zst` object-store key (retained for cleanup/erasure compatibility).
pub fn prevalence_disk_base_psr_object_key(snapshot_object_key: &str) -> String {
    format!(
        "{}base.psr.zst",
        prevalence_disk_parts_prefix(snapshot_object_key)
    )
}

#[inline]
pub(crate) fn normalize_etag(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
}

#[inline]
fn next_tmp_suffix() -> String {
    let seq = GLOBAL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}.{seq}", std::process::id())
}

// =============================================================================
// 2. Self-Contained CompactHll64 & Lossless Sketch Math
// =============================================================================

/// Compact 64-register 6-bit HyperLogLog sketch (`64 * 6 = 384 bits = 48 bytes`), matching
/// `crate::ingest::enrich::Hll64` bit-for-bit so spilled HLL sketches merge identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CompactHll64 {
    pub(crate) regs: [u8; 48],
}

impl Default for CompactHll64 {
    fn default() -> Self {
        Self { regs: [0u8; 48] }
    }
}

impl CompactHll64 {
    pub(crate) const REGISTER_COUNT: usize = 64;
    const ALPHA_64: f64 = 0.709;

    #[inline]
    pub(crate) fn from_regs(regs: [u8; 48]) -> Self {
        Self { regs }
    }

    #[inline]
    pub(crate) fn get_register(&self, idx: usize) -> u8 {
        debug_assert!(idx < Self::REGISTER_COUNT);
        let bit = idx * 6;
        let byte = bit >> 3;
        let shift = bit & 7;
        let lo = self.regs[byte] as u16;
        let hi = if shift > 2 {
            self.regs[byte + 1] as u16
        } else {
            0
        };
        (((lo | (hi << 8)) >> shift) & 0x3F) as u8
    }

    #[inline]
    pub(crate) fn set_register(&mut self, idx: usize, val: u8) {
        debug_assert!(idx < Self::REGISTER_COUNT);
        let v = (val & 0x3F) as u16;
        let bit = idx * 6;
        let byte = bit >> 3;
        let shift = bit & 7;
        let mask = !(0x3Fu16 << shift);
        let lo = self.regs[byte] as u16;
        let hi = if shift > 2 {
            self.regs[byte + 1] as u16
        } else {
            0
        };
        let combined = ((lo | (hi << 8)) & mask) | (v << shift);
        self.regs[byte] = (combined & 0xFF) as u8;
        if shift > 2 {
            self.regs[byte + 1] = ((combined >> 8) & 0xFF) as u8;
        }
    }

    #[inline]
    pub(crate) fn insert(&mut self, host_hash: u64) {
        let h = splitmix64(host_hash);
        let idx = (h >> 58) as usize;
        let rem = h & ((1u64 << 58) - 1);
        let rho = ((rem.leading_zeros() - 6) + 1).min(63) as u8;
        if rho > self.get_register(idx) {
            self.set_register(idx, rho);
        }
    }

    pub(crate) fn estimate(&self) -> u32 {
        let m = Self::REGISTER_COUNT as f64;
        let mut sum = 0.0f64;
        let mut zeros = 0u32;
        for i in 0..Self::REGISTER_COUNT {
            let r = self.get_register(i);
            if r == 0 {
                zeros += 1;
            }
            sum += f64::from_bits((1023u64 - r as u64) << 52);
        }
        let mut est = Self::ALPHA_64 * m * m / sum;
        if est <= 2.5 * m && zeros > 0 {
            est = m * (m / zeros as f64).ln();
        }
        est.round().max(1.0) as u32
    }

    pub(crate) fn merge(&mut self, other: &Self) {
        for i in 0..Self::REGISTER_COUNT {
            let a = self.get_register(i);
            let b = other.get_register(i);
            if b > a {
                self.set_register(i, b);
            }
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.regs.iter().all(|&b| b == 0)
    }
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Normalize a `PrevalenceSpillHostSketch` in place: deduplicates `Exact` host hashes and
/// promotes to `Hll` if `> PREVALENCE_EXACT_LIMIT` distinct hosts are present.
/// Returns `false` if the sketch is an empty `Exact(vec![])`.
fn normalize_spill_sketch(sketch: &mut PrevalenceSpillHostSketch) -> bool {
    match sketch {
        PrevalenceSpillHostSketch::Exact(hosts) => {
            if hosts.is_empty() {
                return false;
            }
            if hosts.len() > 1 {
                hosts.sort_unstable();
                hosts.dedup();
            }
            if hosts.len() > PREVALENCE_EXACT_LIMIT {
                let mut hll = CompactHll64::default();
                for &h in hosts.iter() {
                    hll.insert(h);
                }
                *sketch = PrevalenceSpillHostSketch::Hll {
                    regs: hll.regs,
                    restored_base: 0,
                };
            }
            true
        }
        PrevalenceSpillHostSketch::Hll { .. } => true,
    }
}

/// Losslessly merge `src` into `dst` (preserving exactness for `<= 16` distinct hosts and
/// promoting / taking per-register max in 48-byte `CompactHll64` above 16 hosts).
fn merge_spill_sketches(dst: &mut PrevalenceSpillHostSketch, src: &PrevalenceSpillHostSketch) {
    let _ = normalize_spill_sketch(dst);
    match (dst, src) {
        (this @ PrevalenceSpillHostSketch::Exact(_), PrevalenceSpillHostSketch::Exact(other)) => {
            let mut promoted: Option<CompactHll64> = None;
            if let PrevalenceSpillHostSketch::Exact(cur) = this {
                for &h in other {
                    if let Some(hll) = promoted.as_mut() {
                        hll.insert(h);
                        continue;
                    }
                    if cur.contains(&h) {
                        continue;
                    }
                    if cur.len() < PREVALENCE_EXACT_LIMIT {
                        cur.push(h);
                    } else {
                        let mut hll = CompactHll64::default();
                        for &existing in cur.iter() {
                            hll.insert(existing);
                        }
                        hll.insert(h);
                        promoted = Some(hll);
                    }
                }
            }
            if let Some(hll) = promoted {
                *this = PrevalenceSpillHostSketch::Hll {
                    regs: hll.regs,
                    restored_base: 0,
                };
            }
        }
        (
            this @ PrevalenceSpillHostSketch::Exact(_),
            PrevalenceSpillHostSketch::Hll {
                regs,
                restored_base,
            },
        ) => {
            let mut hll = CompactHll64::from_regs(*regs);
            if let PrevalenceSpillHostSketch::Exact(cur) = this {
                for &h in cur.iter() {
                    hll.insert(h);
                }
            }
            *this = PrevalenceSpillHostSketch::Hll {
                regs: hll.regs,
                restored_base: *restored_base,
            };
        }
        (
            PrevalenceSpillHostSketch::Hll { regs, .. },
            PrevalenceSpillHostSketch::Exact(other),
        ) => {
            let mut hll = CompactHll64::from_regs(*regs);
            for &h in other {
                hll.insert(h);
            }
            *regs = hll.regs;
        }
        (
            PrevalenceSpillHostSketch::Hll {
                regs: a_regs,
                restored_base: a_rb,
            },
            PrevalenceSpillHostSketch::Hll {
                regs: b_regs,
                restored_base: b_rb,
            },
        ) => {
            let mut hll = CompactHll64::from_regs(*a_regs);
            hll.merge(&CompactHll64::from_regs(*b_regs));
            *a_regs = hll.regs;
            *a_rb = (*a_rb).max(*b_rb);
        }
    }
}

fn sketch_count_and_exact(sketch: &PrevalenceSpillHostSketch) -> (u32, bool) {
    match sketch {
        PrevalenceSpillHostSketch::Exact(set) => {
            if set.len() <= PREVALENCE_EXACT_LIMIT {
                (set.len() as u32, true)
            } else {
                let mut hll = CompactHll64::default();
                for &h in set {
                    hll.insert(h);
                }
                (
                    hll.estimate().max((PREVALENCE_EXACT_LIMIT + 1) as u32),
                    false,
                )
            }
        }
        PrevalenceSpillHostSketch::Hll {
            regs,
            restored_base,
        } => {
            let hll = CompactHll64::from_regs(*regs);
            if *restored_base > 0 {
                let added = if hll.is_empty() { 0 } else { hll.estimate() };
                (restored_base.saturating_add(added), false)
            } else {
                (
                    hll.estimate().max((PREVALENCE_EXACT_LIMIT + 1) as u32),
                    false,
                )
            }
        }
    }
}

fn merge_day_bucket_in_place(dst: &mut PrevalenceSpillDayBucket, src: &PrevalenceSpillDayBucket) {
    dst.first_seen_secs = dst.first_seen_secs.min(src.first_seen_secs);
    dst.last_seen_secs = dst.last_seen_secs.max(src.last_seen_secs);
    dst.event_count = dst.event_count.saturating_add(src.event_count);
    merge_spill_sketches(&mut dst.hosts, &src.hosts);
}

/// Normalize a `PrevalenceSpillRecord`'s day buckets so days are strictly ascending and unique,
/// dropping any degenerate empty-host buckets.
fn normalize_spill_record(rec: &mut PrevalenceSpillRecord) {
    let mut raw = std::mem::take(&mut rec.days);
    raw.retain_mut(|b| normalize_spill_sketch(&mut b.hosts));
    if raw.len() <= 1 {
        rec.days = raw;
        return;
    }
    raw.sort_unstable_by_key(|b| b.day);
    let mut merged: Vec<PrevalenceSpillDayBucket> = Vec::with_capacity(raw.len());
    for bucket in raw {
        if let Some(last) = merged.last_mut() {
            if last.day == bucket.day {
                merge_day_bucket_in_place(last, &bucket);
                continue;
            }
        }
        merged.push(bucket);
    }
    rec.days = merged;
}

/// Merge `src` into `dst` (both must share the same `key_hash`). Assumes both records have
/// normalized ascending `days` (or normalizes cleanly when merged).
fn merge_spill_records(dst: &mut PrevalenceSpillRecord, mut src: PrevalenceSpillRecord) {
    debug_assert_eq!(dst.key_hash, src.key_hash);
    if src.days.is_empty() {
        return;
    }
    if dst.days.is_empty() {
        normalize_spill_record(&mut src);
        dst.days = src.days;
        return;
    }
    dst.days.append(&mut src.days);
    normalize_spill_record(dst);
}

/// Sort `records` ascending by `key_hash`, merge any duplicate `key_hash`es, normalize day
/// buckets, and drop records with zero surviving day buckets.
fn sort_and_coalesce_spill_records(
    mut records: Vec<PrevalenceSpillRecord>,
) -> Vec<PrevalenceSpillRecord> {
    if records.is_empty() {
        return records;
    }
    records.sort_unstable_by_key(|r| r.key_hash);
    let mut out: Vec<PrevalenceSpillRecord> = Vec::with_capacity(records.len());
    for mut rec in records {
        normalize_spill_record(&mut rec);
        if rec.days.is_empty() {
            continue;
        }
        if let Some(last) = out.last_mut() {
            if last.key_hash == rec.key_hash {
                merge_spill_records(last, rec);
                continue;
            }
        }
        out.push(rec);
    }
    out
}

/// Collapse a record's surviving day buckets into a single fixed-width 32-byte `.prev` entry.
fn collapse_record_to_disk_entry(rec: &PrevalenceSpillRecord) -> Option<PrevalenceDiskEntry> {
    let first = rec.days.first()?;
    let mut combined_hosts = first.hosts.clone();
    let mut first_seen_secs = first.first_seen_secs;
    let mut last_seen_secs = first.last_seen_secs;
    let mut event_count = first.event_count;
    for bucket in &rec.days[1..] {
        merge_spill_sketches(&mut combined_hosts, &bucket.hosts);
        first_seen_secs = first_seen_secs.min(bucket.first_seen_secs);
        last_seen_secs = last_seen_secs.max(bucket.last_seen_secs);
        event_count = event_count.saturating_add(bucket.event_count);
    }
    let (host_count, is_exact) = sketch_count_and_exact(&combined_hosts);
    Some(PrevalenceDiskEntry {
        key_hash: rec.key_hash,
        host_count: host_count.min(HOST_COUNT_VALUE_MASK),
        is_exact,
        first_seen_secs,
        last_seen_secs,
        event_count,
    })
}

// =============================================================================
// 3. Fixed-Width 32-Byte Record, Header, Footer & Immutable mmap Index
// =============================================================================

/// Decoded 128-byte binary header of an `OCSFPVD1` `.prev` SSTable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevalenceDiskHeader {
    pub version: u32,
    pub window_days: u16,
    pub flags: u16,
    pub built_at_ms: i64,
    pub entry_count: u64,
    pub erasure_generation: u64,
    pub kind_counts: [u64; PrevalenceEntityKind::COUNT],
    pub data_offset: u64,
    pub fence_offset: u64,
}

impl PrevalenceDiskHeader {
    pub fn fence_count(&self) -> u64 {
        self.entry_count
            .div_ceil(PREVALENCE_DISK_PAGE_ENTRIES as u64)
    }

    pub fn footer_offset(&self) -> Result<u64> {
        let fence_bytes = self
            .fence_count()
            .checked_mul(16)
            .ok_or_else(|| anyhow!("prevalence .prev fence table byte length overflow"))?;
        self.fence_offset
            .checked_add(fence_bytes)
            .ok_or_else(|| anyhow!("prevalence .prev footer offset overflow"))
    }

    pub fn expected_file_len(&self) -> Result<u64> {
        self.footer_offset()?
            .checked_add(PREVALENCE_DISK_FOOTER_LEN as u64)
            .ok_or_else(|| anyhow!("prevalence .prev expected file length overflow"))
    }

    pub fn encode(&self) -> [u8; PREVALENCE_DISK_HEADER_LEN] {
        let mut buf = [0u8; PREVALENCE_DISK_HEADER_LEN];
        buf[0..8].copy_from_slice(&PREVALENCE_DISK_MAGIC);
        buf[8..12].copy_from_slice(&self.version.to_le_bytes());
        buf[12..14].copy_from_slice(&self.window_days.to_le_bytes());
        buf[14..16].copy_from_slice(&self.flags.to_le_bytes());
        buf[16..24].copy_from_slice(&self.built_at_ms.to_le_bytes());
        buf[24..32].copy_from_slice(&self.entry_count.to_le_bytes());
        buf[32..40].copy_from_slice(&self.erasure_generation.to_le_bytes());
        for (i, count) in self.kind_counts.iter().enumerate() {
            let off = 40 + i * 8;
            buf[off..off + 8].copy_from_slice(&count.to_le_bytes());
        }
        buf[104..112].copy_from_slice(&self.data_offset.to_le_bytes());
        buf[112..120].copy_from_slice(&self.fence_offset.to_le_bytes());
        // [120..128] reserved = 0
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < PREVALENCE_DISK_HEADER_LEN {
            bail!(
                "prevalence .prev header too short: {} < {PREVALENCE_DISK_HEADER_LEN}",
                bytes.len()
            );
        }
        let magic: [u8; 8] = bytes[0..8].try_into().unwrap();
        if magic != PREVALENCE_DISK_MAGIC {
            return Err(StorageError::InvalidMagic {
                kind: "PrevalenceDiskIndex",
                expected: PREVALENCE_DISK_MAGIC,
                actual: magic,
            }
            .into());
        }
        let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        if version != PREVALENCE_DISK_VERSION {
            return Err(StorageError::UnsupportedVersion(version).into());
        }
        let window_days = u16::from_le_bytes(bytes[12..14].try_into().unwrap());
        let flags = u16::from_le_bytes(bytes[14..16].try_into().unwrap());
        if flags != 0 {
            bail!("unsupported prevalence .prev header flags {flags:#x}");
        }
        let built_at_ms = i64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let entry_count = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let erasure_generation = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
        let mut kind_counts = [0u64; PrevalenceEntityKind::COUNT];
        let mut kind_sum = 0u64;
        for (i, slot) in kind_counts.iter_mut().enumerate() {
            let off = 40 + i * 8;
            let count = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            *slot = count;
            kind_sum = kind_sum
                .checked_add(count)
                .ok_or_else(|| anyhow!("prevalence .prev kind_counts sum overflow"))?;
        }
        if kind_sum != entry_count {
            bail!(
                "corrupt prevalence .prev header: kind_counts sum {kind_sum} != entry_count {entry_count}"
            );
        }
        let data_offset = u64::from_le_bytes(bytes[104..112].try_into().unwrap());
        if data_offset != PREVALENCE_DISK_HEADER_LEN as u64 {
            bail!(
                "corrupt prevalence .prev header: unexpected data_offset {data_offset} (expected {PREVALENCE_DISK_HEADER_LEN})"
            );
        }
        let fence_offset = u64::from_le_bytes(bytes[112..120].try_into().unwrap());
        let data_bytes = entry_count
            .checked_mul(PREVALENCE_DISK_ENTRY_BYTES as u64)
            .ok_or_else(|| anyhow!("prevalence .prev entry table byte length overflow"))?;
        let expected_fence_offset = data_offset
            .checked_add(data_bytes)
            .ok_or_else(|| anyhow!("prevalence .prev fence_offset overflow"))?;
        if fence_offset != expected_fence_offset {
            bail!(
                "corrupt prevalence .prev header: fence_offset {fence_offset} != expected {expected_fence_offset}"
            );
        }
        let header = Self {
            version,
            window_days,
            flags,
            built_at_ms,
            entry_count,
            erasure_generation,
            kind_counts,
            data_offset,
            fence_offset,
        };
        let _ = header.expected_file_len()?;
        Ok(header)
    }
}

/// Fixed-width 32-byte record stored strictly sorted ascending by `key_hash: u128` in `.prev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrevalenceDiskEntry {
    pub key_hash: u128,
    pub host_count: u32,
    pub is_exact: bool,
    pub first_seen_secs: u32,
    pub last_seen_secs: u32,
    pub event_count: u32,
}

impl PrevalenceDiskEntry {
    #[inline]
    pub fn encode(&self) -> [u8; PREVALENCE_DISK_ENTRY_BYTES] {
        let mut buf = [0u8; PREVALENCE_DISK_ENTRY_BYTES];
        let clamped_hosts = self.host_count.min(HOST_COUNT_VALUE_MASK);
        let packed = if self.is_exact {
            clamped_hosts | HOST_COUNT_EXACT_BIT
        } else {
            clamped_hosts
        };
        buf[0..16].copy_from_slice(&self.key_hash.to_le_bytes());
        buf[16..20].copy_from_slice(&packed.to_le_bytes());
        buf[20..24].copy_from_slice(&self.first_seen_secs.to_le_bytes());
        buf[24..28].copy_from_slice(&self.last_seen_secs.to_le_bytes());
        buf[28..32].copy_from_slice(&self.event_count.to_le_bytes());
        buf
    }

    #[inline]
    pub fn decode(slice: &[u8]) -> Self {
        debug_assert!(slice.len() >= PREVALENCE_DISK_ENTRY_BYTES);
        let key_hash = u128::from_le_bytes(slice[0..16].try_into().unwrap());
        let packed = u32::from_le_bytes(slice[16..20].try_into().unwrap());
        let is_exact = (packed & HOST_COUNT_EXACT_BIT) != 0;
        let host_count = packed & HOST_COUNT_VALUE_MASK;
        let first_seen_secs = u32::from_le_bytes(slice[20..24].try_into().unwrap());
        let last_seen_secs = u32::from_le_bytes(slice[24..28].try_into().unwrap());
        let event_count = u32::from_le_bytes(slice[28..32].try_into().unwrap());
        Self {
            key_hash,
            host_count,
            is_exact,
            first_seen_secs,
            last_seen_secs,
            event_count,
        }
    }

    #[inline]
    pub fn to_record(&self) -> PrevalenceRecord {
        PrevalenceRecord {
            host_count: self.host_count,
            is_exact: self.is_exact,
            first_seen_ms: (self.first_seen_secs as i64).saturating_mul(1_000),
            last_seen_ms: (self.last_seen_secs as i64).saturating_mul(1_000),
            event_count: self.event_count as u64,
        }
    }
}

/// Immutable, checksum-verified, memory-mapped `.prev` disk index supporting 225M+ keys in
/// bounded pod RAM (`~28 MiB` sparse fence array for 225M keys; 1 OS page fault per cache miss,
/// ~20 ns cache hit via dynamically sized sharded Clock cache).
pub struct PrevalenceDiskIndex {
    mmap: Mmap,
    header: PrevalenceDiskHeader,
    fence_keys: Vec<u128>,
    max_key: u128,
    file_bytes: u64,
    file_sha256: String,
    lookup_cache: crate::types::PrevalenceHashCache,
}

impl std::fmt::Debug for PrevalenceDiskIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrevalenceDiskIndex")
            .field("entry_count", &self.header.entry_count)
            .field("window_days", &self.header.window_days)
            .field("erasure_generation", &self.header.erasure_generation)
            .field("fence_count", &self.fence_keys.len())
            .field("file_bytes", &self.file_bytes)
            .field("file_sha256", &self.file_sha256)
            .field("kind_counts", &self.header.kind_counts)
            .field("lookup_cache", &self.lookup_cache)
            .finish()
    }
}

impl PrevalenceDiskIndex {
    /// Open and validate an immutable `.prev` file fail-closed: validates header bounds, verifies
    /// the full-file streaming `xxh3_128` checksum and SHA-256 digest in 1 MiB chunks before
    /// `mmap`, and loads/validates the sparse page fence array.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_internal(path.as_ref(), None).map(|(idx, _)| idx)
    }

    /// Open and validate an immutable `.prev` file fail-closed, also returning the exact opened
    /// file descriptor's [`std::fs::Metadata`] so callers avoid stat-before-open TOCTOU races
    /// (`NAN-6496`).
    pub(crate) fn open_with_metadata(path: impl AsRef<Path>) -> Result<(Self, std::fs::Metadata)> {
        Self::open_internal(path.as_ref(), None)
    }

    /// Open and validate an immutable `.prev` file while additionally verifying that its full-file
    /// SHA-256 hex digest matches `expected_sha256` (fail-closed).
    pub fn open_with_expected_sha256(
        path: impl AsRef<Path>,
        expected_sha256: &str,
    ) -> Result<Self> {
        let norm_expected = validate_sha256_hex(expected_sha256)?;
        Self::open_internal(path.as_ref(), Some(&norm_expected)).map(|(idx, _)| idx)
    }

    fn open_internal(
        path: &Path,
        expected_sha256: Option<&str>,
    ) -> Result<(Self, std::fs::Metadata)> {
        let mut file = File::open(path)
            .with_context(|| format!("open prevalence disk index {}", path.display()))?;
        let file_meta = file
            .metadata()
            .with_context(|| format!("stat prevalence disk index {}", path.display()))?;
        let file_len = file_meta.len();
        let min_len = (PREVALENCE_DISK_HEADER_LEN + PREVALENCE_DISK_FOOTER_LEN) as u64;
        if file_len < min_len {
            bail!(
                "prevalence disk index {} too small: {file_len} < {min_len} bytes",
                path.display()
            );
        }
        let _ = usize::try_from(file_len).map_err(|_| {
            anyhow!(
                "prevalence disk index {} length {file_len} exceeds platform address space",
                path.display()
            )
        })?;

        // 1. Read and validate 128-byte header.
        let mut header_buf = [0u8; PREVALENCE_DISK_HEADER_LEN];
        file.read_exact(&mut header_buf)
            .with_context(|| format!("read header of {}", path.display()))?;
        let header = PrevalenceDiskHeader::decode(&header_buf)
            .with_context(|| format!("decode header of {}", path.display()))?;
        let expected_fence_count = header.fence_count();
        let footer_offset = header.footer_offset()?;
        let expected_file_len = header.expected_file_len()?;
        if file_len != expected_file_len {
            bail!(
                "corrupt prevalence disk index {}: file length {file_len} != expected {expected_file_len} (entries={}, fences={expected_fence_count})",
                path.display(),
                header.entry_count
            );
        }

        // 2. Stream full-file xxh3_128 ([0..footer_offset]) and SHA-256 ([0..file_len]) in
        //    bounded 1 MiB chunks BEFORE trusting mmap.
        file.seek(SeekFrom::Start(0))
            .with_context(|| format!("seek {} to start for verification", path.display()))?;
        let mut xxh3 = Xxh3::new();
        let mut sha256 = Sha256::new();
        let mut buf = vec![0u8; CHECKSUM_BUF_BYTES];
        let mut remaining_body = footer_offset;
        while remaining_body > 0 {
            let to_read = (remaining_body as usize).min(buf.len());
            file.read_exact(&mut buf[..to_read])
                .with_context(|| format!("stream-verify body of {}", path.display()))?;
            xxh3.update(&buf[..to_read]);
            sha256.update(&buf[..to_read]);
            remaining_body -= to_read as u64;
        }
        let mut footer_buf = [0u8; PREVALENCE_DISK_FOOTER_LEN];
        file.read_exact(&mut footer_buf)
            .with_context(|| format!("read footer of {}", path.display()))?;
        sha256.update(footer_buf);

        // 3. Validate footer magic, fence_count, xxh3_128 digest, and optional expected SHA-256.
        let footer_magic: [u8; 8] = footer_buf[24..32].try_into().unwrap();
        if footer_magic != PREVALENCE_DISK_FOOTER_MAGIC {
            return Err(StorageError::InvalidMagic {
                kind: "PrevalenceDiskIndex footer",
                expected: PREVALENCE_DISK_FOOTER_MAGIC,
                actual: footer_magic,
            }
            .into());
        }
        let footer_fence_count = u64::from_le_bytes(footer_buf[16..24].try_into().unwrap());
        if footer_fence_count != expected_fence_count {
            bail!(
                "corrupt prevalence disk index {}: footer fence_count {footer_fence_count} != expected {expected_fence_count}",
                path.display()
            );
        }
        let expected_xxh3 = u128::from_le_bytes(footer_buf[0..16].try_into().unwrap());
        let actual_xxh3 = xxh3.digest128();
        if actual_xxh3 != expected_xxh3 {
            return Err(StorageError::ChecksumMismatch {
                expected: format!("{expected_xxh3:032x}"),
                actual: format!("{actual_xxh3:032x}"),
            }
            .into());
        }

        let file_sha256 = hex_encode(&sha256.finalize());
        if let Some(exp) = expected_sha256 {
            if file_sha256 != exp {
                return Err(StorageError::ChecksumMismatch {
                    expected: exp.to_string(),
                    actual: file_sha256,
                }
                .into());
            }
        }

        // 4. Re-check length and map read-only.
        let current_len = file
            .metadata()
            .with_context(|| format!("re-stat {}", path.display()))?
            .len();
        if current_len != file_len {
            bail!(
                "prevalence disk index {} changed size during open ({file_len} -> {current_len})",
                path.display()
            );
        }

        // SAFETY: `.prev` files are strictly immutable snapshots published via temp-file +
        // `sync_all` + atomic `rename` to content-versioned paths (`prevalence.<sha8>.prev`) and
        // are NEVER mutated or truncated in place. Readers open them read-only, and replacement
        // unlinks old filenames while existing mappings remain valid on Unix inodes until drop.
        let mmap = unsafe { MmapOptions::new().map(&file) }
            .with_context(|| format!("mmap prevalence disk index {}", path.display()))?;
        if mmap.len() as u64 != file_len {
            bail!(
                "mmap length mismatch for {}: {} != {file_len}",
                path.display(),
                mmap.len()
            );
        }

        // 5. Sequentially load the sparse fence-pointer array at [fence_offset..footer_offset]
        //    and verify strict ascending order without touching random data pages.
        let fence_count_usize = usize::try_from(expected_fence_count)
            .map_err(|_| anyhow!("fence_count {expected_fence_count} exceeds usize"))?;
        let fence_start = header.fence_offset as usize;
        let fence_end = footer_offset as usize;
        let fence_slice = &mmap[fence_start..fence_end];
        let mut fence_keys = Vec::with_capacity(fence_count_usize);
        let mut prev_fence: Option<u128> = None;
        for chunk in fence_slice.chunks_exact(16) {
            let key = u128::from_le_bytes(chunk.try_into().unwrap());
            if let Some(prev) = prev_fence {
                if key <= prev {
                    bail!(
                        "corrupt prevalence disk index {}: fence keys are not strictly ascending ({prev:#x} -> {key:#x})",
                        path.display()
                    );
                }
            }
            prev_fence = Some(key);
            fence_keys.push(key);
        }
        if fence_keys.len() != fence_count_usize {
            bail!(
                "corrupt prevalence disk index {}: decoded {} fence keys != expected {fence_count_usize}",
                path.display(),
                fence_keys.len()
            );
        }
        let max_key = if header.entry_count > 0 {
            let data_start = header.data_offset as usize;
            let first_entry_key =
                u128::from_le_bytes(mmap[data_start..data_start + 16].try_into().unwrap());
            if first_entry_key != fence_keys[0] {
                bail!(
                    "corrupt prevalence disk index {}: first entry key {first_entry_key:#x} != fence_keys[0] {:#x}",
                    path.display(),
                    fence_keys[0]
                );
            }
            let last_idx = (header.entry_count as usize) - 1;
            let last_off = data_start + last_idx * PREVALENCE_DISK_ENTRY_BYTES;
            let last_entry_key =
                u128::from_le_bytes(mmap[last_off..last_off + 16].try_into().unwrap());
            let last_fence = *fence_keys.last().unwrap();
            if last_idx % PREVALENCE_DISK_PAGE_ENTRIES == 0 {
                if last_entry_key != last_fence {
                    bail!(
                        "corrupt prevalence disk index {}: single-entry tail page last key {last_entry_key:#x} != last fence key {last_fence:#x}",
                        path.display()
                    );
                }
            } else if last_entry_key <= last_fence {
                bail!(
                    "corrupt prevalence disk index {}: multi-entry tail page last key {last_entry_key:#x} <= last fence key {last_fence:#x}",
                    path.display()
                );
            }
            last_entry_key
        } else {
            0
        };

        Ok((
            Self {
                mmap,
                header,
                fence_keys,
                max_key,
                file_bytes: file_len,
                file_sha256,
                lookup_cache: crate::types::PrevalenceHashCache::new(),
            },
            file_meta,
        ))
    }

    /// Override the bounded lookup cache sizing (primarily for tight-cap scale-boundary tests).
    #[cfg(test)]
    pub(crate) fn with_lookup_cache_sizing(mut self, shards: usize, per_shard_cap: usize) -> Self {
        self.lookup_cache = crate::types::PrevalenceHashCache::with_sizing(shards, per_shard_cap);
        self
    }

    /// Return `(hits, misses, evictions)` for this `.prev` index's bounded lookup cache.
    pub fn lookup_cache_stats(&self) -> (u64, u64, u64) {
        self.lookup_cache.stats()
    }

    /// Current entry count stored in this `.prev` index's bounded lookup cache.
    pub fn lookup_cache_len(&self) -> usize {
        self.lookup_cache.len()
    }

    /// Hard entry capacity of this `.prev` index's bounded lookup cache.
    pub fn lookup_cache_capacity(&self) -> usize {
        self.lookup_cache.capacity()
    }

    pub fn header(&self) -> &PrevalenceDiskHeader {
        &self.header
    }

    pub fn window_days(&self) -> u16 {
        self.header.window_days
    }

    pub fn built_at_ms(&self) -> i64 {
        self.header.built_at_ms
    }

    pub fn fence_count(&self) -> usize {
        self.fence_keys.len()
    }

    /// Look up a pre-computed 128-bit `prevalence_disk_key_hash`, short-circuiting out-of-range
    /// keys in 1 ns, serving hot hits & negative misses from the dynamically-sized sharded Clock
    /// cache (~20 ns, 0 page faults), and falling back to sparse fence-pointer + single-page
    /// (`<= 128` records) binary search inside the read-only `mmap`.
    pub fn lookup_key_hash(&self, target: u128) -> Option<PrevalenceRecord> {
        if self.header.entry_count == 0
            || self.fence_keys.is_empty()
            || target < self.fence_keys[0]
            || target > self.max_key
        {
            return None;
        }
        if let Some(cached) = self.lookup_cache.get(target) {
            return cached;
        }
        let found = self.lookup_key_hash_mmap(target);
        self.lookup_cache.insert(target, found.clone());
        found
    }

    fn lookup_key_hash_mmap(&self, target: u128) -> Option<PrevalenceRecord> {
        let next_page = self.fence_keys.partition_point(|&k| k <= target);
        if next_page == 0 {
            return None;
        }
        let page_idx = next_page - 1;
        let page_start = page_idx * PREVALENCE_DISK_PAGE_ENTRIES;
        let total_entries = self.header.entry_count as usize;
        let page_end = (page_start + PREVALENCE_DISK_PAGE_ENTRIES).min(total_entries);
        if page_start >= page_end {
            return None;
        }
        let data_base = self.header.data_offset as usize;
        let mut lo = page_start;
        let mut hi = page_end;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            let off = data_base + mid * PREVALENCE_DISK_ENTRY_BYTES;
            let entry_slice = &self.mmap[off..off + PREVALENCE_DISK_ENTRY_BYTES];
            let mid_key = u128::from_le_bytes(entry_slice[0..16].try_into().unwrap());
            match mid_key.cmp(&target) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    return Some(PrevalenceDiskEntry::decode(entry_slice).to_record());
                }
            }
        }
        None
    }
}

impl PrevalenceDiskLookup for PrevalenceDiskIndex {
    fn lookup_for_tenant(
        &self,
        tenant_id: &str,
        kind: PrevalenceEntityKind,
        normalized_value: &str,
    ) -> Option<PrevalenceRecord> {
        if normalized_value.trim().is_empty() {
            return None;
        }
        let target = prevalence_disk_key_hash(tenant_id, kind, normalized_value);
        self.lookup_key_hash(target)
    }

    fn lookup_for_tenant_exact(
        &self,
        tenant_id: &str,
        kind: PrevalenceEntityKind,
        normalized_value: &str,
    ) -> Option<PrevalenceRecord> {
        if normalized_value.trim().is_empty() {
            return None;
        }
        let target = crate::types::prevalence_disk_key_hash_exact(tenant_id, kind, normalized_value);
        self.lookup_key_hash(target)
    }

    fn lookup_by_key_hash(&self, key_hash: u128) -> Option<Option<PrevalenceRecord>> {
        Some(self.lookup_key_hash(key_hash))
    }

    fn entry_count(&self) -> u64 {
        self.header.entry_count
    }

    fn kind_count(&self, kind: PrevalenceEntityKind) -> u64 {
        self.header.kind_counts[kind.wire_tag() as usize]
    }

    fn kind_counts(&self) -> [u64; PrevalenceEntityKind::COUNT] {
        self.header.kind_counts
    }

    fn file_bytes(&self) -> u64 {
        self.file_bytes
    }

    fn erasure_generation(&self) -> u64 {
        self.header.erasure_generation
    }

    fn file_sha256(&self) -> &str {
        &self.file_sha256
    }

    fn built_at_ms(&self) -> i64 {
        self.header.built_at_ms
    }
}

/// Best-effort parent-directory `fsync` after an atomic `fs::rename` so the updated directory
/// entry survives power loss on POSIX filesystems (P3 #18).
fn sync_parent_dir(path: &Path) {
    let Some(parent) = path.parent() else {
        return;
    };
    let dir_path = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    if let Err(err) = File::open(dir_path).and_then(|d| d.sync_all()) {
        tracing::warn!(
            dir = %dir_path.display(),
            error = %err,
            "parent directory fsync after atomic rename failed (best-effort)"
        );
    }
}

// =============================================================================
// 4. Streaming `.psr` Spill Runs (`PrevalenceSpillDir`) & K-Way Merge Compactor
// =============================================================================

/// Single-pass Zstd-1 streaming writer for `OCSFPSR1` `.psr` spill runs.
struct SpillRunWriter {
    tmp_path: PathBuf,
    final_path: PathBuf,
    encoder: Option<zstd::stream::write::Encoder<'static, BufWriter<File>>>,
    records_written: usize,
    last_key: Option<u128>,
}

impl SpillRunWriter {
    fn create(final_path: PathBuf) -> Result<Self> {
        if let Some(parent) = final_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("create parent dir for spill run {}", final_path.display())
                })?;
            }
        }
        let tmp_name = format!(
            "{}.tmp.{}",
            final_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("spill.psr"),
            next_tmp_suffix()
        );
        let tmp_path = final_path.with_file_name(tmp_name);
        let file = File::create(&tmp_path)
            .with_context(|| format!("create temp spill run {}", tmp_path.display()))?;
        let buf_writer = BufWriter::with_capacity(STREAM_IO_BUF_BYTES, file);
        let mut encoder = zstd::stream::write::Encoder::new(buf_writer, 1)
            .with_context(|| format!("init zstd encoder for {}", tmp_path.display()))?;

        if let Err(err) = (|| -> io::Result<()> {
            encoder.write_all(&PREVALENCE_SPILL_RUN_MAGIC)?;
            encoder.write_all(&PREVALENCE_SPILL_RUN_VERSION.to_le_bytes())?;
            Ok(())
        })() {
            drop(encoder);
            let _ = fs::remove_file(&tmp_path);
            return Err(err)
                .with_context(|| format!("write spill run header {}", tmp_path.display()));
        }

        Ok(Self {
            tmp_path,
            final_path,
            encoder: Some(encoder),
            records_written: 0,
            last_key: None,
        })
    }

    fn write_record(&mut self, rec: &PrevalenceSpillRecord) -> Result<()> {
        if rec.days.is_empty() {
            return Ok(());
        }
        if rec.days.len() > MAX_SPILL_DAYS_PER_RECORD {
            bail!(
                "spill record day count {} exceeds cap {MAX_SPILL_DAYS_PER_RECORD}",
                rec.days.len()
            );
        }
        if let Some(prev) = self.last_key {
            if rec.key_hash <= prev {
                bail!(
                    "spill run keys must be strictly ascending ({prev:#x} -> {:#x})",
                    rec.key_hash
                );
            }
        }
        let enc = self
            .encoder
            .as_mut()
            .ok_or_else(|| anyhow!("spill run writer already finished"))?;
        enc.write_all(&[SPILL_RECORD_TAG_ENTRY])?;
        enc.write_all(&rec.key_hash.to_le_bytes())?;
        enc.write_all(&[rec.kind.wire_tag()])?;
        enc.write_all(&(rec.days.len() as u16).to_le_bytes())?;
        for bucket in &rec.days {
            enc.write_all(&bucket.day.to_le_bytes())?;
            enc.write_all(&bucket.first_seen_secs.to_le_bytes())?;
            enc.write_all(&bucket.last_seen_secs.to_le_bytes())?;
            enc.write_all(&bucket.event_count.to_le_bytes())?;
            match &bucket.hosts {
                PrevalenceSpillHostSketch::Exact(hosts) => {
                    if hosts.is_empty() || hosts.len() > PREVALENCE_EXACT_LIMIT {
                        bail!(
                            "invalid unnormalized exact host count {} in spill record",
                            hosts.len()
                        );
                    }
                    enc.write_all(&[hosts.len() as u8])?;
                    for &h in hosts {
                        enc.write_all(&h.to_le_bytes())?;
                    }
                }
                PrevalenceSpillHostSketch::Hll {
                    regs,
                    restored_base,
                } => {
                    enc.write_all(&[SPILL_SKETCH_TAG_HLL])?;
                    enc.write_all(regs)?;
                    enc.write_all(&restored_base.to_le_bytes())?;
                }
            }
        }
        self.last_key = Some(rec.key_hash);
        self.records_written += 1;
        Ok(())
    }

    /// Finish the Zstd stream, flush, `sync_all`, and return the temp file path WITHOUT renaming
    /// yet (allows caller to coordinate atomic rename under a lock).
    fn finish_to_tmp(mut self) -> Result<(PathBuf, usize)> {
        let mut enc = self
            .encoder
            .take()
            .ok_or_else(|| anyhow!("spill run writer already finished"))?;
        enc.write_all(&[SPILL_RECORD_TAG_EOF])?;
        let mut buf_writer = enc
            .finish()
            .with_context(|| format!("finish zstd stream {}", self.tmp_path.display()))?;
        buf_writer.flush()?;
        let file = buf_writer
            .into_inner()
            .map_err(|e| e.into_error())
            .with_context(|| format!("flush spill run {}", self.tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("fsync spill run {}", self.tmp_path.display()))?;
        let tmp_path = std::mem::take(&mut self.tmp_path);
        Ok((tmp_path, self.records_written))
    }

    /// Finish the Zstd stream, `sync_all`, and atomically rename to `final_path`.
    fn finish_and_rename(mut self) -> Result<usize> {
        let final_path = std::mem::take(&mut self.final_path);
        let (tmp_path, count) = self.finish_to_tmp()?;
        if let Err(err) = fs::rename(&tmp_path, &final_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err).with_context(|| {
                format!(
                    "rename spill run {} -> {}",
                    tmp_path.display(),
                    final_path.display()
                )
            });
        }
        sync_parent_dir(&final_path);
        Ok(count)
    }
}

impl Drop for SpillRunWriter {
    fn drop(&mut self) {
        self.encoder.take();
        if !self.tmp_path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.tmp_path);
        }
    }
}

/// Bounded-RAM (`~260 KiB`) streaming reader for `OCSFPSR1` `.psr` spill runs.
struct SpillRunReader {
    path: PathBuf,
    reader: BufReader<zstd::stream::read::Decoder<'static, BufReader<File>>>,
    finished: bool,
    last_key: Option<u128>,
}

impl SpillRunReader {
    fn open(path: PathBuf) -> Result<Self> {
        let file = File::open(&path)
            .with_context(|| format!("open spill run {}", path.display()))?;
        let file_reader = BufReader::with_capacity(STREAM_IO_BUF_BYTES, file);
        let decoder = zstd::stream::read::Decoder::with_buffer(file_reader)
            .with_context(|| format!("init zstd decoder for spill run {}", path.display()))?;
        let mut reader = BufReader::with_capacity(STREAM_IO_BUF_BYTES, decoder);
        let mut hdr = [0u8; 12];
        reader
            .read_exact(&mut hdr)
            .with_context(|| format!("read header of spill run {}", path.display()))?;
        let magic: [u8; 8] = hdr[0..8].try_into().unwrap();
        if magic != PREVALENCE_SPILL_RUN_MAGIC {
            return Err(StorageError::InvalidMagic {
                kind: "PrevalenceSpillRun",
                expected: PREVALENCE_SPILL_RUN_MAGIC,
                actual: magic,
            }
            .into());
        }
        let version = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
        if version != PREVALENCE_SPILL_RUN_VERSION {
            return Err(StorageError::UnsupportedVersion(version).into());
        }
        Ok(Self {
            path,
            reader,
            finished: false,
            last_key: None,
        })
    }

    fn next_record(&mut self) -> Result<Option<PrevalenceSpillRecord>> {
        if self.finished {
            return Ok(None);
        }
        let mut tag = [0u8; 1];
        self.reader
            .read_exact(&mut tag)
            .with_context(|| format!("read record tag from {}", self.path.display()))?;
        match tag[0] {
            SPILL_RECORD_TAG_EOF => {
                self.finished = true;
                return Ok(None);
            }
            SPILL_RECORD_TAG_ENTRY => {}
            other => {
                bail!(
                    "corrupt spill run {}: unexpected record tag {other:#x}",
                    self.path.display()
                );
            }
        }
        let mut fixed = [0u8; 19];
        self.reader
            .read_exact(&mut fixed)
            .with_context(|| format!("read record header from {}", self.path.display()))?;
        let key_hash = u128::from_le_bytes(fixed[0..16].try_into().unwrap());
        if let Some(prev) = self.last_key {
            if key_hash <= prev {
                bail!(
                    "corrupt spill run {}: non-ascending key_hash ({prev:#x} -> {key_hash:#x})",
                    self.path.display()
                );
            }
        }
        let kind_tag = fixed[16];
        let kind = PrevalenceEntityKind::from_wire_tag(kind_tag).ok_or_else(|| {
            anyhow!(
                "corrupt spill run {}: invalid entity kind wire tag {kind_tag}",
                self.path.display()
            )
        })?;
        let day_count = u16::from_le_bytes(fixed[17..19].try_into().unwrap()) as usize;
        if day_count == 0 || day_count > MAX_SPILL_DAYS_PER_RECORD {
            bail!(
                "corrupt spill run {}: invalid day_count {day_count}",
                self.path.display()
            );
        }
        let mut days = Vec::with_capacity(day_count);
        for _ in 0..day_count {
            let mut bbuf = [0u8; 17];
            self.reader
                .read_exact(&mut bbuf)
                .with_context(|| format!("read day bucket from {}", self.path.display()))?;
            let day = i32::from_le_bytes(bbuf[0..4].try_into().unwrap());
            let first_seen_secs = u32::from_le_bytes(bbuf[4..8].try_into().unwrap());
            let last_seen_secs = u32::from_le_bytes(bbuf[8..12].try_into().unwrap());
            let event_count = u32::from_le_bytes(bbuf[12..16].try_into().unwrap());
            let sketch_tag = bbuf[16];
            let hosts = match sketch_tag {
                1..=16 => {
                    let n = sketch_tag as usize;
                    let mut raw = [0u8; 16 * 8];
                    self.reader
                        .read_exact(&mut raw[..n * 8])
                        .with_context(|| format!("read exact hosts from {}", self.path.display()))?;
                    let mut set = Vec::with_capacity(n);
                    for i in 0..n {
                        set.push(u64::from_le_bytes(
                            raw[i * 8..(i + 1) * 8].try_into().unwrap(),
                        ));
                    }
                    PrevalenceSpillHostSketch::Exact(set)
                }
                SPILL_SKETCH_TAG_HLL => {
                    let mut hbuf = [0u8; 52];
                    self.reader
                        .read_exact(&mut hbuf)
                        .with_context(|| format!("read HLL sketch from {}", self.path.display()))?;
                    let regs: [u8; 48] = hbuf[0..48].try_into().unwrap();
                    let restored_base = u32::from_le_bytes(hbuf[48..52].try_into().unwrap());
                    PrevalenceSpillHostSketch::Hll {
                        regs,
                        restored_base,
                    }
                }
                other => {
                    bail!(
                        "corrupt spill run {}: invalid sketch_tag {other:#x}",
                        self.path.display()
                    );
                }
            };
            days.push(PrevalenceSpillDayBucket {
                day,
                first_seen_secs,
                last_seen_secs,
                event_count,
                hosts,
            });
        }
        self.last_key = Some(key_hash);
        Ok(Some(PrevalenceSpillRecord {
            key_hash,
            kind,
            days,
        }))
    }
}

fn parse_run_seq_from_name(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("run-")?.strip_suffix(".psr")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok()
}

/// Local NVMe scratch directory holding sorted `OCSFPSR1` spill runs (`run-*.psr`) and the
/// compacted lossless rolling base (`base.psr`) for [`PrevalenceDiskCompactor`].
#[derive(Debug)]
pub struct PrevalenceSpillDir {
    dir: PathBuf,
    next_run_seq: AtomicU64,
    clear_epoch: AtomicU64,
    write_lock: Mutex<()>,
}

impl PrevalenceSpillDir {
    /// Create or open a spill directory on local NVMe, recovering the next monotonic run sequence
    /// from existing `run-*.psr` files and removing any leftover `.tmp` or `merge-*.psr` crash
    /// artifacts.
    pub fn new(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)
            .with_context(|| format!("create prevalence spill dir {}", dir.display()))?;

        let mut max_seq = 0u64;
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else {
                    continue;
                };
                if let Some(seq) = parse_run_seq_from_name(s) {
                    max_seq = max_seq.max(seq);
                } else if s.contains(".tmp.")
                    || s.ends_with(".tmp")
                    || (s.starts_with("merge-") && s.ends_with(".psr"))
                {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }

        Ok(Self {
            dir,
            next_run_seq: AtomicU64::new(max_seq.saturating_add(1)),
            clear_epoch: AtomicU64::new(0),
            write_lock: Mutex::new(()),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn base_path(&self) -> PathBuf {
        self.dir.join(SPILL_BASE_FILE_NAME)
    }

    /// Returns `true` if a compacted `base.psr` spill base currently exists on local disk.
    pub fn has_base(&self) -> bool {
        self.base_path().is_file()
    }

    pub fn clear_epoch(&self) -> u64 {
        self.clear_epoch.load(Ordering::Acquire)
    }

    /// Persist `records` (unsorted or sorted) as a new sorted, Zstd-compressed `.psr` spill run
    /// ONLY if `self.clear_epoch()` still equals `expected_epoch` under `write_lock` (P1 #8).
    ///
    /// If a concurrent GDPR `clear_all()` or leadership reset incremented `clear_epoch` while the
    /// batch was being sorted/prepared, returns `Ok(0)` and discards the stale batch fail-closed.
    pub fn write_spill_batch_if_epoch(
        &self,
        records: Vec<PrevalenceSpillRecord>,
        expected_epoch: u64,
    ) -> Result<usize> {
        let merged = sort_and_coalesce_spill_records(records);
        if merged.is_empty() {
            return Ok(0);
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.clear_epoch() != expected_epoch {
            tracing::debug!(
                expected_epoch,
                current_epoch = self.clear_epoch(),
                discarded_records = merged.len(),
                "discarding stale prevalence spill batch after concurrent clear_all()"
            );
            return Ok(0);
        }
        if !self.dir.exists() {
            fs::create_dir_all(&self.dir)
                .with_context(|| format!("recreate spill dir {}", self.dir.display()))?;
        }
        let seq = self.next_run_seq.fetch_add(1, Ordering::Relaxed);
        let run_path = self.dir.join(format!("run-{seq:016}.psr"));
        let mut writer = SpillRunWriter::create(run_path)?;
        for rec in &merged {
            writer.write_record(rec)?;
        }
        writer.finish_and_rename()
    }

    fn snapshot_existing_files(&self) -> Result<(Option<PathBuf>, Vec<PathBuf>, u64)> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = self.clear_epoch.load(Ordering::Acquire);
        let base_path = self.base_path();
        let base = if base_path.is_file() {
            Some(base_path)
        } else {
            None
        };
        let mut runs = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if let Some(s) = name.to_str() {
                    if parse_run_seq_from_name(s).is_some() && entry.path().is_file() {
                        runs.push(entry.path());
                    }
                }
            }
        }
        runs.sort();
        Ok((base, runs, epoch))
    }

    /// Count ONLY uncompacted `run-*.psr` spill runs waiting in the spill directory (excludes `base.psr`).
    pub fn uncompacted_run_count(&self) -> usize {
        let mut count = 0usize;
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                if let Some(s) = entry.file_name().to_str() {
                    if parse_run_seq_from_name(s).is_some() && entry.path().is_file() {
                        count += 1;
                    }
                }
            }
        }
        count
    }

    /// Count all `.psr` files currently waiting in the spill directory (`base.psr` + `run-*.psr`).
    pub fn pending_run_count(&self) -> usize {
        usize::from(self.base_path().is_file()) + self.uncompacted_run_count()
    }

    /// Returns `true` if `base.psr` or at least one `run-*.psr` spill run exists on disk.
    pub fn has_spilled_data(&self) -> bool {
        self.pending_run_count() > 0
    }

    /// Scan all `run-*.psr` files and quarantine any corrupt/unreadable run by renaming it to
    /// `<name>.corrupt` so a single corrupt spill run never permanently breaks cold-tier compaction.
    /// Returns the number of runs quarantined.
    pub fn quarantine_corrupt_runs(&self) -> usize {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut runs = Vec::new();
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                if let Some(s) = entry.file_name().to_str() {
                    if parse_run_seq_from_name(s).is_some() && entry.path().is_file() {
                        runs.push(entry.path());
                    }
                }
            }
        }
        runs.sort();
        let mut quarantined = 0usize;
        for run_path in runs {
            let valid = (|| -> Result<()> {
                let mut reader = SpillRunReader::open(run_path.clone())?;
                while reader.next_record()?.is_some() {}
                Ok(())
            })();
            if let Err(err) = valid {
                let Some(fname) = run_path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                let corrupt_path = run_path.with_file_name(format!("{fname}.corrupt"));
                match fs::rename(&run_path, &corrupt_path) {
                    Ok(()) => {
                        sync_parent_dir(&corrupt_path);
                        quarantined += 1;
                        tracing::error!(
                            run_path = %run_path.display(),
                            quarantined_path = %corrupt_path.display(),
                            error = %err,
                            "quarantined corrupt prevalence spill run so healthy cold-tier compaction can proceed"
                        );
                    }
                    Err(rename_err) => {
                        tracing::error!(
                            run_path = %run_path.display(),
                            error = %err,
                            rename_error = %rename_err,
                            "failed quarantining corrupt prevalence spill run"
                        );
                    }
                }
            }
        }
        quarantined
    }

    /// Atomically install a validated temp file as `base.psr` under `write_lock` iff
    /// `clear_epoch` still equals `expected_epoch` and `base.psr` is still absent.
    fn install_restored_base_from_tmp(
        &self,
        tmp_path: &Path,
        expected_epoch: u64,
    ) -> Result<bool> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.clear_epoch() != expected_epoch {
            return Ok(false);
        }
        let base_path = self.base_path();
        if base_path.is_file() {
            return Ok(false);
        }
        fs::rename(tmp_path, &base_path).with_context(|| {
            format!(
                "install restored base spill run {} -> {}",
                tmp_path.display(),
                base_path.display()
            )
        })?;
        sync_parent_dir(&base_path);
        Ok(true)
    }

    /// Delete `base.psr`, all `run-*.psr`, intermediate `merge-*.psr`, and any `.tmp` files
    /// (used for GDPR erasure invalidation and compactor leadership loss).
    pub fn clear_all(&self) -> Result<usize> {
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.clear_epoch.fetch_add(1, Ordering::AcqRel);
        let mut removed = 0usize;
        if !self.dir.exists() {
            return Ok(0);
        }
        for entry in fs::read_dir(&self.dir)
            .with_context(|| format!("read spill dir {}", self.dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let should_remove = name == SPILL_BASE_FILE_NAME
                || parse_run_seq_from_name(&name).is_some()
                || (name.starts_with("merge-") && name.ends_with(".psr"))
                || name.ends_with(".corrupt")
                || name.contains(".tmp.")
                || name.ends_with(".tmp");
            if should_remove && path.is_file() {
                fs::remove_file(&path)
                    .with_context(|| format!("remove spill artifact {}", path.display()))?;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

impl PrevalenceSpillSink for PrevalenceSpillDir {
    fn write_spill_batch(&self, records: Vec<PrevalenceSpillRecord>) -> Result<usize> {
        let epoch = self.clear_epoch();
        self.write_spill_batch_if_epoch(records, epoch)
    }
}

/// Summary metrics returned by [`PrevalenceDiskCompactor::compact_to_disk_index`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskCompactionSummary {
    pub entry_count: u64,
    pub kind_counts: [u64; PrevalenceEntityKind::COUNT],
    pub runs_merged: usize,
    pub expired_entries: u64,
    pub file_bytes: u64,
    pub file_sha256: String,
}

enum MergeSource {
    File(SpillRunReader),
    Memory(std::vec::IntoIter<PrevalenceSpillRecord>),
}

impl MergeSource {
    fn next_record(&mut self) -> Result<Option<PrevalenceSpillRecord>> {
        match self {
            Self::File(r) => r.next_record(),
            Self::Memory(it) => Ok(it.next()),
        }
    }
}

struct TempFilesGuard {
    paths: Vec<PathBuf>,
}

impl TempFilesGuard {
    fn new() -> Self {
        Self { paths: Vec::new() }
    }

    fn push(&mut self, path: PathBuf) {
        self.paths.push(path);
    }
}

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = fs::remove_file(p);
        }
    }
}

/// Apply rolling `window_days` expiration and newest-day cap to a merged record in place.
/// Returns `true` if at least one day bucket survived.
fn retain_non_expired_days(
    rec: &mut PrevalenceSpillRecord,
    cutoff_day: Option<i64>,
    max_days: usize,
) -> bool {
    if let Some(cutoff) = cutoff_day {
        rec.days.retain(|b| (b.day as i64) >= cutoff);
    }
    if rec.days.len() > max_days {
        let drop_oldest = rec.days.len() - max_days;
        rec.days.drain(0..drop_oldest);
    }
    !rec.days.is_empty()
}

/// Stream-merge `sources` (each strictly ascending by `key_hash`) via a `BinaryHeap` cursor,
/// invoking `on_merged_record` for every unique surviving `key_hash` in strictly ascending order.
fn stream_kway_merge<F>(
    mut sources: Vec<MergeSource>,
    cutoff_day: Option<i64>,
    max_days: usize,
    mut on_merged_record: F,
) -> Result<u64>
where
    F: FnMut(&PrevalenceSpillRecord) -> Result<()>,
{
    let n = sources.len();
    let mut heads: Vec<Option<PrevalenceSpillRecord>> = vec![None; n];
    let mut heap: BinaryHeap<Reverse<(u128, usize)>> = BinaryHeap::with_capacity(n);

    for (idx, src) in sources.iter_mut().enumerate() {
        if let Some(rec) = src.next_record()? {
            let key = rec.key_hash;
            heads[idx] = Some(rec);
            heap.push(Reverse((key, idx)));
        }
    }

    let mut expired_entries = 0u64;
    while let Some(Reverse((cur_key, first_idx))) = heap.pop() {
        let mut merged = heads[first_idx]
            .take()
            .expect("heap index always corresponds to populated head");
        if let Some(next) = sources[first_idx].next_record()? {
            let nk = next.key_hash;
            heads[first_idx] = Some(next);
            heap.push(Reverse((nk, first_idx)));
        }

        while heap.peek().is_some_and(|Reverse((k, _))| *k == cur_key) {
            let Reverse((_, idx)) = heap.pop().unwrap();
            let other = heads[idx]
                .take()
                .expect("heap index always corresponds to populated head");
            if let Some(next) = sources[idx].next_record()? {
                let nk = next.key_hash;
                heads[idx] = Some(next);
                heap.push(Reverse((nk, idx)));
            }
            merge_spill_records(&mut merged, other);
        }

        normalize_spill_record(&mut merged);
        if !retain_non_expired_days(&mut merged, cutoff_day, max_days) {
            expired_entries += 1;
            continue;
        }
        on_merged_record(&merged)?;
    }

    Ok(expired_entries)
}

/// External streaming k-way merge compactor turning `.psr` spill runs + hot in-RAM records into a
/// single immutable sorted `.prev` SSTable (`OCSFPVD1`) and refreshed lossless `base.psr`.
pub struct PrevalenceDiskCompactor;

#[inline]
fn prev_file_bytes_for_entries(entry_count: u64) -> Option<u64> {
    let data_bytes = entry_count.checked_mul(PREVALENCE_DISK_ENTRY_BYTES as u64)?;
    let fence_bytes = entry_count
        .div_ceil(PREVALENCE_DISK_PAGE_ENTRIES as u64)
        .checked_mul(16)?;
    (PREVALENCE_DISK_HEADER_LEN as u64)
        .checked_add(data_bytes)?
        .checked_add(fence_bytes)?
        .checked_add(PREVALENCE_DISK_FOOTER_LEN as u64)
}

impl PrevalenceDiskCompactor {
    /// Merge `spill_dir`'s `base.psr` + `run-*.psr` with `in_ram_records` in bounded streaming
    /// RAM, expire buckets older than `watermark_day - window_days`, rewrite `base.psr` from
    /// **file sources ONLY** (never writing `in_ram_records` into `base.psr`, preventing
    /// double-counting `event_count` across repeated compactions), delete ONLY the consumed
    /// `run-*.psr` files, and atomically publish `output_prev_path`.
    #[allow(clippy::too_many_arguments)]
    pub fn compact_to_disk_index(
        spill_dir: &PrevalenceSpillDir,
        in_ram_records: Vec<PrevalenceSpillRecord>,
        output_prev_path: &Path,
        window_days: u16,
        watermark_ms: i64,
        built_at_ms: i64,
        erasure_generation: u64,
    ) -> Result<DiskCompactionSummary> {
        Self::compact_to_disk_index_with_max_bytes(
            spill_dir,
            in_ram_records,
            output_prev_path,
            window_days,
            watermark_ms,
            built_at_ms,
            erasure_generation,
            None,
        )
    }

    /// Same as [`Self::compact_to_disk_index`] with an optional maximum byte budget
    /// (`max_disk_bytes`) capping the emitted `.prev` file size cleanly.
    #[allow(clippy::too_many_arguments)]
    pub fn compact_to_disk_index_with_max_bytes(
        spill_dir: &PrevalenceSpillDir,
        in_ram_records: Vec<PrevalenceSpillRecord>,
        output_prev_path: &Path,
        window_days: u16,
        watermark_ms: i64,
        built_at_ms: i64,
        erasure_generation: u64,
        max_disk_bytes: Option<u64>,
    ) -> Result<DiskCompactionSummary> {
        let (existing_base, consumed_runs, start_epoch) = spill_dir.snapshot_existing_files()?;
        let runs_merged = usize::from(existing_base.is_some()) + consumed_runs.len();

        let cutoff_day = if watermark_ms != i64::MIN {
            Some(watermark_ms.div_euclid(MS_PER_DAY).saturating_sub(i64::from(window_days)))
        } else {
            None
        };
        let max_days = (window_days as usize)
            .saturating_add(2)
            .clamp(1, MAX_SPILL_DAYS_PER_RECORD);

        // Collect all on-disk input paths (base.psr + run-*.psr).
        let mut active_files: Vec<PathBuf> = Vec::with_capacity(runs_merged);
        if let Some(base) = existing_base {
            active_files.push(base);
        }
        active_files.extend(consumed_runs.iter().cloned());

        // Guard ensuring intermediate merge-*.psr files are ALWAYS deleted on drop.
        let mut intermediate_guard = TempFilesGuard::new();
        let mut total_expired = 0u64;

        // Multi-pass fan-in reduction whenever > 64 spill runs have accumulated so open file
        // descriptors and decoder RAM stay strictly bounded.
        while active_files.len() > MAX_KWAY_MERGE_FANIN {
            let mut next_round: Vec<PathBuf> =
                Vec::with_capacity(active_files.len().div_ceil(MAX_KWAY_MERGE_FANIN));
            for chunk in active_files.chunks(MAX_KWAY_MERGE_FANIN) {
                if chunk.len() == 1 {
                    next_round.push(chunk[0].clone());
                    continue;
                }
                let merge_path = spill_dir
                    .dir()
                    .join(format!("merge-{}.psr", next_tmp_suffix()));
                let mut sources = Vec::with_capacity(chunk.len());
                for p in chunk {
                    sources.push(MergeSource::File(SpillRunReader::open(p.clone())?));
                }
                let mut writer = SpillRunWriter::create(merge_path.clone())?;
                let expired = stream_kway_merge(sources, cutoff_day, max_days, |rec| {
                    writer.write_record(rec)
                })?;
                total_expired = total_expired.saturating_add(expired);
                writer.finish_and_rename()?;
                intermediate_guard.push(merge_path.clone());
                next_round.push(merge_path);
            }
            active_files = next_round;
        }

        // Prepare temporary output `.prev` file (read+write so we can stream-checksum after header
        // patch without reopening).
        if let Some(parent) = output_prev_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("create parent dir for {}", output_prev_path.display())
                })?;
            }
        }
        let prev_tmp_name = format!(
            "{}.tmp.{}",
            output_prev_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(PREVALENCE_DISK_FILE_NAME),
            next_tmp_suffix()
        );
        let prev_tmp_path = output_prev_path.with_file_name(prev_tmp_name);
        let mut prev_tmp_guard = TempFilesGuard::new();
        prev_tmp_guard.push(prev_tmp_path.clone());

        let prev_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&prev_tmp_path)
            .with_context(|| format!("create temp .prev {}", prev_tmp_path.display()))?;
        let mut prev_writer = BufWriter::with_capacity(STREAM_IO_BUF_BYTES, prev_file);
        prev_writer.write_all(&[0u8; PREVALENCE_DISK_HEADER_LEN])?;

        // Prepare new lossless `base.psr.tmp` writer (written strictly from file sources ONLY —
        // NEVER from `in_ram_records` because `export_spill_records` does not drain RAM!).
        let base_final_path = spill_dir.base_path();
        let sorted_in_ram = sort_and_coalesce_spill_records(in_ram_records);

        let mut entry_count = 0u64;
        let mut capped_entries = 0u64;
        let mut kind_counts = [0u64; PrevalenceEntityKind::COUNT];
        let mut fence_keys: Vec<u128> = Vec::new();
        let mut base_tmp_guard = TempFilesGuard::new();

        let (base_tmp_path_opt, base_count): (Option<PathBuf>, usize) = if sorted_in_ram.is_empty()
        {
            // Fast single-pass path when no in-RAM records are overlaid: stream file sources once
            // into BOTH `new_base.psr` and `.prev`.
            if active_files.is_empty() {
                (None, 0)
            } else {
                let mut file_sources: Vec<MergeSource> = Vec::with_capacity(active_files.len());
                for p in &active_files {
                    file_sources.push(MergeSource::File(SpillRunReader::open(p.clone())?));
                }
                let mut base_writer = SpillRunWriter::create(base_final_path.clone())?;
                let expired = stream_kway_merge(file_sources, cutoff_day, max_days, |rec| {
                    let Some(entry) = collapse_record_to_disk_entry(rec) else {
                        return Ok(());
                    };
                    base_writer.write_record(rec)?;
                    if let Some(cap_bytes) = max_disk_bytes {
                        if prev_file_bytes_for_entries(entry_count + 1)
                            .is_none_or(|proj| proj > cap_bytes)
                        {
                            capped_entries = capped_entries.saturating_add(1);
                            return Ok(());
                        }
                    }
                    if entry_count % (PREVALENCE_DISK_PAGE_ENTRIES as u64) == 0 {
                        fence_keys.push(entry.key_hash);
                    }
                    prev_writer.write_all(&entry.encode())?;
                    kind_counts[rec.kind.wire_tag() as usize] += 1;
                    entry_count += 1;
                    Ok(())
                })?;
                total_expired = total_expired.saturating_add(expired);
                let (base_tmp_path, base_count) = base_writer.finish_to_tmp()?;
                base_tmp_guard.push(base_tmp_path.clone());
                (Some(base_tmp_path), base_count)
            }
        } else {
            // Two-stage streaming merge:
            // Stage 1: Compact FILE sources ONLY (`base.psr` + `run-*.psr`) into `new_base.psr.tmp`
            //          so `in_ram_records` are NEVER persisted into `base.psr` and cannot double-count
            //          `event_count` on subsequent compactions!
            let (base_tmp_path_opt, base_count) = if active_files.is_empty() {
                (None, 0)
            } else {
                let mut file_sources: Vec<MergeSource> = Vec::with_capacity(active_files.len());
                for p in &active_files {
                    file_sources.push(MergeSource::File(SpillRunReader::open(p.clone())?));
                }
                let mut base_writer = SpillRunWriter::create(base_final_path.clone())?;
                let file_expired = stream_kway_merge(file_sources, cutoff_day, max_days, |rec| {
                    base_writer.write_record(rec)
                })?;
                total_expired = total_expired.saturating_add(file_expired);
                let (base_tmp_path, base_count) = base_writer.finish_to_tmp()?;
                base_tmp_guard.push(base_tmp_path.clone());
                (Some(base_tmp_path), base_count)
            };

            // Stage 2: Streaming two-way merge of `new_base.psr.tmp` (if non-empty) +
            //          `sorted_in_ram` into `.prev`!
            let mut prev_sources: Vec<MergeSource> = Vec::with_capacity(2);
            if let Some(ref bpath) = base_tmp_path_opt {
                if base_count > 0 {
                    prev_sources.push(MergeSource::File(SpillRunReader::open(bpath.clone())?));
                }
            }
            prev_sources.push(MergeSource::Memory(sorted_in_ram.into_iter()));
            let final_expired = stream_kway_merge(prev_sources, cutoff_day, max_days, |rec| {
                let Some(entry) = collapse_record_to_disk_entry(rec) else {
                    return Ok(());
                };
                if let Some(cap_bytes) = max_disk_bytes {
                    if prev_file_bytes_for_entries(entry_count + 1)
                        .is_none_or(|proj| proj > cap_bytes)
                    {
                        capped_entries = capped_entries.saturating_add(1);
                        return Ok(());
                    }
                }
                if entry_count % (PREVALENCE_DISK_PAGE_ENTRIES as u64) == 0 {
                    fence_keys.push(entry.key_hash);
                }
                prev_writer.write_all(&entry.encode())?;
                kind_counts[rec.kind.wire_tag() as usize] += 1;
                entry_count += 1;
                Ok(())
            })?;
            total_expired = total_expired.saturating_add(final_expired);
            (base_tmp_path_opt, base_count)
        };

        if capped_entries > 0 {
            tracing::warn!(
                emitted_entries = entry_count,
                capped_entries,
                max_disk_bytes = max_disk_bytes.unwrap_or(0),
                "prevalence .prev compaction hit configured max_disk_bytes cap; truncated tail entries"
            );
        }

        // Write sparse fence-pointer table at `fence_offset`.
        for &fk in &fence_keys {
            prev_writer.write_all(&fk.to_le_bytes())?;
        }
        prev_writer.flush()?;
        let mut prev_file = prev_writer
            .into_inner()
            .map_err(|e| e.into_error())
            .with_context(|| format!("flush temp .prev {}", prev_tmp_path.display()))?;

        // Finalize header at offset 0.
        let data_offset = PREVALENCE_DISK_HEADER_LEN as u64;
        let data_bytes = entry_count
            .checked_mul(PREVALENCE_DISK_ENTRY_BYTES as u64)
            .ok_or_else(|| anyhow!("prevalence .prev data region overflow"))?;
        let fence_offset = data_offset
            .checked_add(data_bytes)
            .ok_or_else(|| anyhow!("prevalence .prev fence_offset overflow"))?;
        let header = PrevalenceDiskHeader {
            version: PREVALENCE_DISK_VERSION,
            window_days,
            flags: 0,
            built_at_ms,
            entry_count,
            erasure_generation,
            kind_counts,
            data_offset,
            fence_offset,
        };
        let footer_offset = header.footer_offset()?;
        let expected_file_len = header.expected_file_len()?;

        prev_file.seek(SeekFrom::Start(0))?;
        prev_file.write_all(&header.encode())?;

        // Stream-compute xxh3_128 over [0..footer_offset] and SHA-256 over [0..file_len].
        prev_file.seek(SeekFrom::Start(0))?;
        let mut xxh3 = Xxh3::new();
        let mut sha256 = Sha256::new();
        let mut cbuf = vec![0u8; CHECKSUM_BUF_BYTES];
        let mut remaining = footer_offset;
        while remaining > 0 {
            let to_read = (remaining as usize).min(cbuf.len());
            prev_file.read_exact(&mut cbuf[..to_read])?;
            xxh3.update(&cbuf[..to_read]);
            sha256.update(&cbuf[..to_read]);
            remaining -= to_read as u64;
        }

        let mut footer = [0u8; PREVALENCE_DISK_FOOTER_LEN];
        footer[0..16].copy_from_slice(&xxh3.digest128().to_le_bytes());
        footer[16..24].copy_from_slice(&(fence_keys.len() as u64).to_le_bytes());
        footer[24..32].copy_from_slice(&PREVALENCE_DISK_FOOTER_MAGIC);
        sha256.update(footer);

        prev_file.seek(SeekFrom::Start(footer_offset))?;
        prev_file.write_all(&footer)?;
        prev_file.sync_all()?;
        drop(prev_file);

        let file_sha256 = hex_encode(&sha256.finalize());

        // Atomically commit `base.psr`, prune ONLY the consumed `run-*.psr` files, and commit
        // `output_prev_path` ALL inside `spill_dir.write_lock` (P1 #8), aborting cleanly if a
        // concurrent GDPR `clear_all()` invalidated the spill directory mid-merge.
        {
            let _guard = spill_dir
                .write_lock
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if spill_dir.clear_epoch() != start_epoch {
                bail!(
                    "prevalence spill compaction aborted: spill directory was cleared concurrently (GDPR/leadership change)"
                );
            }
            if let Some(base_tmp_path) = base_tmp_path_opt {
                if base_count > 0 {
                    fs::rename(&base_tmp_path, &base_final_path).with_context(|| {
                        format!(
                            "commit compacted base spill run {} -> {}",
                            base_tmp_path.display(),
                            base_final_path.display()
                        )
                    })?;
                    base_tmp_guard.paths.clear();
                    sync_parent_dir(&base_final_path);
                } else {
                    let _ = fs::remove_file(&base_tmp_path);
                    base_tmp_guard.paths.clear();
                    let _ = fs::remove_file(&base_final_path);
                }
            }
            for run_path in &consumed_runs {
                let _ = fs::remove_file(run_path);
            }
            // Atomically commit `.prev` output file inside `write_lock` so a concurrent GDPR
            // `clear_all()` + `.prev` unlink cannot race with our rename.
            fs::rename(&prev_tmp_path, output_prev_path).with_context(|| {
                format!(
                    "commit prevalence disk index {} -> {}",
                    prev_tmp_path.display(),
                    output_prev_path.display()
                )
            })?;
            prev_tmp_guard.paths.clear();
            sync_parent_dir(output_prev_path);
        }

        Ok(DiskCompactionSummary {
            entry_count,
            kind_counts,
            runs_merged,
            expired_entries: total_expired,
            file_bytes: expected_file_len,
            file_sha256,
        })
    }
}

/// Collapse / Monotonic Publish Guard (P0-1): refuse to publish a `.prev` disk index that drops
/// below 50% of the previously published remote `.prev.manifest`'s entry count when the remote
/// index holds `> 10_000` entries and `erasure_generation` has NOT advanced (prevents wiping the
/// fleet cold tier after an accidental spill loss).
///
/// Operator overrides:
/// - `NANO_PREVALENCE_DISABLE_COLLAPSE_GUARD=true`: bypasses the guard permanently.
/// - `NANO_PREVALENCE_ALLOW_SHRINK_ONCE=true`: bypasses the guard for ONE accepted shrink, then
///   resets automatically so subsequent accidental collapses are still blocked.
pub fn check_prevalence_collapse_guard(
    remote_manifest: Option<&PrevalenceDiskManifest>,
    new_entry_count: u64,
    new_erasure_generation: u64,
) -> Result<()> {
    let disable_guard = std::env::var(PREVALENCE_DISABLE_COLLAPSE_GUARD_ENV)
        .ok()
        .and_then(|v| parse_bool_env_value(&v))
        .unwrap_or(false);
    let allow_shrink_once = std::env::var(PREVALENCE_ALLOW_SHRINK_ONCE_ENV)
        .ok()
        .and_then(|v| parse_bool_env_value(&v))
        .unwrap_or(false);
    check_prevalence_collapse_guard_with_override(
        remote_manifest,
        new_entry_count,
        new_erasure_generation,
        disable_guard,
        allow_shrink_once,
        &PREVALENCE_SHRINK_ONCE_CONSUMED,
    )
}

pub(crate) fn check_prevalence_collapse_guard_with_override(
    remote_manifest: Option<&PrevalenceDiskManifest>,
    new_entry_count: u64,
    new_erasure_generation: u64,
    disable_guard: bool,
    allow_shrink_once: bool,
    shrink_once_consumed: &AtomicBool,
) -> Result<()> {
    let Some(remote) = remote_manifest else {
        return Ok(());
    };
    if remote.erasure_generation == new_erasure_generation
        && remote.entry_count > PREVALENCE_COLLAPSE_GUARD_MIN_ENTRIES
        && new_entry_count < remote.entry_count / 2
    {
        if disable_guard {
            tracing::warn!(
                remote_entries = remote.entry_count,
                new_entries = new_entry_count,
                erasure_generation = new_erasure_generation,
                "prevalence collapse guard bypassed via {PREVALENCE_DISABLE_COLLAPSE_GUARD_ENV}=true"
            );
            return Ok(());
        }
        if allow_shrink_once
            && shrink_once_consumed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            tracing::warn!(
                remote_entries = remote.entry_count,
                new_entries = new_entry_count,
                erasure_generation = new_erasure_generation,
                "prevalence collapse guard bypassed ONCE via {PREVALENCE_ALLOW_SHRINK_ONCE_ENV}=true (override consumed)"
            );
            return Ok(());
        }
        tracing::error!(
            remote_entries = remote.entry_count,
            new_entries = new_entry_count,
            erasure_generation = new_erasure_generation,
            "REFUSING prevalence .prev publish: entry count dropped >50% at unchanged erasure_generation (collapse guard)"
        );
        bail!(
            "prevalence collapse guard blocked .prev publish: entry_count dropped from {} to {} (>50%) at unchanged erasure_generation {}",
            remote.entry_count,
            new_entry_count,
            new_erasure_generation
        );
    }
    Ok(())
}

/// One Zstd-1 compressed chunk of a streaming `base.psr` spill backup stored in object storage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrevalenceSpillBasePart {
    pub key: String,
    pub sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
}

/// Compact JSON manifest (`<prev_prefix>base.psr.manifest.json`) describing a streaming chunked
/// backup of `prevalence_spill/base.psr` (N1: bounded `<= 32 MiB` RAM regardless of `base.psr` size).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrevalenceSpillBaseManifest {
    pub version: u32,
    pub revision: String,
    pub erasure_generation: u64,
    pub total_bytes: u64,
    pub file_sha256: String,
    #[serde(default)]
    pub parts: Vec<PrevalenceSpillBasePart>,
}

/// Stream-upload the local compacted lossless `prevalence_spill/base.psr` in fixed 16 MiB chunks
/// to `<prev_prefix>base-psr/<rev>/part-0000.zst` (etc.) and publish the tiny JSON manifest
/// `<prev_prefix>base.psr.manifest.json` tagged with `erasure_generation` (`<= 32 MiB` RAM peak
/// regardless of multi-GB `base.psr` size).
pub fn upload_spill_base_to_store(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
    spill_dir: &PrevalenceSpillDir,
    erasure_generation: u64,
) -> Result<Option<(PrevalenceSpillBaseManifest, ObjectMeta)>> {
    let ts_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let revision = format!("g{erasure_generation}-{ts_ms}-{}", next_tmp_suffix());
    upload_spill_base_to_store_with_chunk_bytes(
        store,
        snapshot_object_key,
        spill_dir,
        erasure_generation,
        &revision,
        DEFAULT_SPILL_BASE_CHUNK_BYTES,
    )
}

/// Stream-upload `prevalence_spill/base.psr` using an explicit fixed uncompressed chunk size
/// (clamped `>= 4 KiB`), computing per-chunk & full-file SHA-256 incrementally without loading
/// the full `base.psr` file into RAM.
pub fn upload_spill_base_to_store_with_chunk_bytes(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
    spill_dir: &PrevalenceSpillDir,
    erasure_generation: u64,
    revision: &str,
    chunk_uncompressed_bytes: usize,
) -> Result<Option<(PrevalenceSpillBaseManifest, ObjectMeta)>> {
    let base_path = spill_dir.base_path();
    let mut file = match File::open(&base_path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| {
                format!("open local base.psr for streaming backup {}", base_path.display())
            });
        }
    };
    let file_len = file
        .metadata()
        .with_context(|| format!("stat local base.psr {}", base_path.display()))?
        .len();
    if file_len == 0 {
        return Ok(None);
    }

    let chunk_cap = chunk_uncompressed_bytes.max(4 * 1024);
    let read_buf_len = SPILL_BASE_STREAM_IO_BUF_BYTES.min(chunk_cap);
    let mut read_buf = vec![0u8; read_buf_len];

    let parts_prefix = prevalence_disk_base_psr_parts_prefix(snapshot_object_key);
    let safe_rev = sanitize_key_component(revision, "rev");
    let manifest_key = prevalence_disk_base_psr_manifest_object_key(snapshot_object_key);

    let mut file_sha256 = Sha256::new();
    let mut total_uncompressed = 0u64;
    let mut parts: Vec<PrevalenceSpillBasePart> = Vec::new();
    let mut uploaded_keys: Vec<String> = Vec::new();
    let cleanup_uploaded = |keys: &[String]| {
        for key in keys {
            let _ = store.delete(key);
        }
    };

    let stream_res: Result<()> = (|| {
        let mut part_idx = 0usize;
        let mut eof = false;
        while !eof {
            let mut part_uncompressed = 0usize;
            let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1)
                .context("init streaming zstd-1 encoder for base.psr chunk")?;
            while part_uncompressed < chunk_cap {
                let want = (chunk_cap - part_uncompressed).min(read_buf.len());
                let n = file
                    .read(&mut read_buf[..want])
                    .with_context(|| format!("read local base.psr {}", base_path.display()))?;
                if n == 0 {
                    eof = true;
                    break;
                }
                let slice = &read_buf[..n];
                file_sha256.update(slice);
                encoder.write_all(slice)?;
                part_uncompressed += n;
                total_uncompressed = total_uncompressed.saturating_add(n as u64);
            }
            if part_uncompressed == 0 {
                break;
            }
            if parts.len() >= MAX_DISK_MANIFEST_PARTS {
                bail!(
                    "base.psr backup exceeded maximum part count cap ({MAX_DISK_MANIFEST_PARTS})"
                );
            }
            let compressed = encoder
                .finish()
                .with_context(|| format!("finish zstd stream for base.psr part {part_idx}"))?;
            let part_sha = hex_encode(&Sha256::digest(&compressed));
            let part_key = format!("{parts_prefix}{safe_rev}/part-{part_idx:04}.zst");
            store.put(&part_key, &compressed).map_err(|err| {
                anyhow::Error::new(err)
                    .context(format!("upload base.psr backup part {part_key}"))
            })?;
            uploaded_keys.push(part_key.clone());
            parts.push(PrevalenceSpillBasePart {
                key: part_key,
                sha256: part_sha,
                compressed_bytes: compressed.len() as u64,
                uncompressed_bytes: part_uncompressed as u64,
            });
            part_idx += 1;
        }
        Ok(())
    })();

    if let Err(err) = stream_res {
        cleanup_uploaded(&uploaded_keys);
        return Err(err);
    }
    if parts.is_empty() || total_uncompressed == 0 {
        return Ok(None);
    }
    if total_uncompressed != file_len {
        cleanup_uploaded(&uploaded_keys);
        bail!(
            "local base.psr {} changed size during streaming backup ({total_uncompressed} != {file_len})",
            base_path.display()
        );
    }

    let manifest = PrevalenceSpillBaseManifest {
        version: PREVALENCE_SPILL_BASE_MANIFEST_VERSION,
        revision: safe_rev,
        erasure_generation,
        total_bytes: total_uncompressed,
        file_sha256: hex_encode(&file_sha256.finalize()),
        parts,
    };
    let manifest_json = match serde_json::to_vec(&manifest) {
        Ok(b) => b,
        Err(err) => {
            cleanup_uploaded(&uploaded_keys);
            return Err(err).context("serialize base.psr.manifest.json");
        }
    };
    match store.put(&manifest_key, &manifest_json) {
        Ok(meta) => Ok(Some((manifest, meta))),
        Err(err) => {
            cleanup_uploaded(&uploaded_keys);
            Err(anyhow::Error::new(err)
                .context(format!("upload spill base manifest {manifest_key}")))
        }
    }
}

/// Stream-restore `<prev_prefix>base.psr.manifest.json` + its `base-psr/` chunks from ObjectStore
/// directly into `prevalence_spill/base.psr` in bounded (`<= 1 MiB`) RAM whenever local `base.psr`
/// is missing AND the remote backup matches `expected_erasure_generation` (N1).
/// Returns `Ok(true)` iff `base.psr` was restored from ObjectStore.
pub fn restore_spill_base_from_store(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
    spill_dir: &PrevalenceSpillDir,
    expected_erasure_generation: u64,
) -> Result<bool> {
    if spill_dir.has_base() {
        return Ok(false);
    }
    let start_epoch = spill_dir.clear_epoch();
    let manifest_key = prevalence_disk_base_psr_manifest_object_key(snapshot_object_key);
    let manifest_bytes = match store.get_all(&manifest_key) {
        Ok(b) => b,
        Err(StorageError::NotFound { .. }) => return Ok(false),
        Err(StorageError::ObjectStore { ref detail, .. })
            if detail.contains("HTTP 403")
                || detail.contains("AccessDenied")
                || detail.contains("Forbidden") =>
        {
            return Ok(false);
        }
        Err(err) => {
            return Err(anyhow::Error::new(err)
                .context(format!("download spill base manifest {manifest_key}")));
        }
    };
    if manifest_bytes.len() > MAX_DISK_MANIFEST_JSON_BYTES {
        bail!(
            "spill base manifest {manifest_key} body {} exceeds safety cap {MAX_DISK_MANIFEST_JSON_BYTES}",
            manifest_bytes.len()
        );
    }
    let manifest: PrevalenceSpillBaseManifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("decode spill base manifest {manifest_key}"))?;
    if manifest.version != PREVALENCE_SPILL_BASE_MANIFEST_VERSION {
        return Err(StorageError::UnsupportedVersion(manifest.version).into());
    }
    if manifest.erasure_generation != expected_erasure_generation {
        tracing::warn!(
            key = %manifest_key,
            backup_erasure_generation = manifest.erasure_generation,
            expected_erasure_generation,
            "skipping remote base.psr.manifest.json restore: erasure_generation mismatch"
        );
        return Ok(false);
    }
    if manifest.parts.is_empty() || manifest.total_bytes == 0 {
        return Ok(false);
    }
    if manifest.parts.len() > MAX_DISK_MANIFEST_PARTS {
        bail!(
            "spill base manifest {manifest_key} part count {} exceeds safety cap {MAX_DISK_MANIFEST_PARTS}",
            manifest.parts.len()
        );
    }

    // Decouple `base.psr` restore bound from `NANO_PREVALENCE_DISK_MAX_BYTES` (`.prev` output cap):
    // `base.psr` stores full un-capped spill records prior to `.prev` capping, so bounding restore
    // by `.prev`'s cap would block cold-tier recovery on failover whenever an install reaches its
    // cap. Bound restore against available free disk on the spill filesystem instead (80% free,
    // sanity-capped at 64 GiB).
    const MAX_SPILL_BASE_RESTORE_HARD_CAP_BYTES: u64 = 64 * 1024 * 1024 * 1024;
    let max_restore_bytes = match crate::storage::live_store::query_fs_stats(spill_dir.dir()) {
        Some(fs) if fs.available_bytes > 0 => ((fs.available_bytes as u128 * 80) / 100)
            .min(MAX_SPILL_BASE_RESTORE_HARD_CAP_BYTES as u128)
            as u64,
        _ => MAX_SPILL_BASE_RESTORE_HARD_CAP_BYTES,
    };
    if manifest.total_bytes > max_restore_bytes {
        bail!(
            "spill base manifest {manifest_key} total_bytes {} exceeds free-disk restore bound {max_restore_bytes}",
            manifest.total_bytes
        );
    }
    let expected_file_sha = validate_sha256_hex(&manifest.file_sha256)
        .with_context(|| format!("validate file_sha256 in {manifest_key}"))?;
    let expected_parts_prefix = prevalence_disk_base_psr_parts_prefix(snapshot_object_key);
    let mut declared_uncompressed = 0u64;
    for (idx, part) in manifest.parts.iter().enumerate() {
        if !part.key.starts_with(&expected_parts_prefix) || part.key.contains("..") {
            bail!(
                "spill base manifest {manifest_key} part {idx} key {:?} escapes prefix {:?}",
                part.key,
                expected_parts_prefix
            );
        }
        if part.compressed_bytes == 0 || part.compressed_bytes > max_restore_bytes {
            bail!(
                "spill base manifest {manifest_key} part {idx} ({}) invalid compressed_bytes {} (cap {max_restore_bytes})",
                part.key,
                part.compressed_bytes
            );
        }
        if part.uncompressed_bytes == 0 {
            bail!(
                "spill base manifest {manifest_key} part {idx} ({}) has uncompressed_bytes == 0",
                part.key
            );
        }
        let _ = validate_sha256_hex(&part.sha256)
            .with_context(|| format!("validate sha256 for base.psr part {idx} ({})", part.key))?;
        declared_uncompressed = declared_uncompressed
            .checked_add(part.uncompressed_bytes)
            .ok_or_else(|| anyhow!("spill base manifest {manifest_key} uncompressed_bytes overflow"))?;
    }
    if declared_uncompressed != manifest.total_bytes {
        bail!(
            "corrupt spill base manifest {manifest_key}: sum of part uncompressed_bytes {declared_uncompressed} != total_bytes {}",
            manifest.total_bytes
        );
    }

    fs::create_dir_all(spill_dir.dir())
        .with_context(|| format!("ensure spill dir {}", spill_dir.dir().display()))?;
    let tmp_tag = next_tmp_suffix();
    let tmp_path = spill_dir
        .dir()
        .join(format!("{SPILL_BASE_FILE_NAME}.tmp.{tmp_tag}"));
    let mut tmp_guard = TempFilesGuard::new();
    tmp_guard.push(tmp_path.clone());

    let out_file = File::create(&tmp_path)
        .with_context(|| format!("create restored base tmp {}", tmp_path.display()))?;
    let mut out_writer = BufWriter::with_capacity(SPILL_BASE_STREAM_IO_BUF_BYTES, out_file);
    let mut full_sha256 = Sha256::new();
    let mut total_written = 0u64;
    let mut io_buf = vec![0u8; SPILL_BASE_STREAM_IO_BUF_BYTES];

    for (idx, part) in manifest.parts.iter().enumerate() {
        let tmp_part_path = spill_dir
            .dir()
            .join(format!("{SPILL_BASE_FILE_NAME}.part-{idx:04}.zst.tmp.{tmp_tag}"));
        let mut part_guard = TempFilesGuard::new();
        part_guard.push(tmp_part_path.clone());

        let (dl_bytes, dl_sha) = store
            .download_to_path(&part.key, &tmp_part_path)
            .map_err(|err| {
                anyhow::Error::new(err).context(format!("download base.psr part {}", part.key))
            })?;
        if dl_bytes != part.compressed_bytes {
            bail!(
                "base.psr part {} downloaded size {dl_bytes} != manifest compressed_bytes {}",
                part.key,
                part.compressed_bytes
            );
        }
        if !dl_sha.eq_ignore_ascii_case(&part.sha256) {
            return Err(StorageError::ChecksumMismatch {
                expected: part.sha256.clone(),
                actual: dl_sha,
            }
            .into());
        }

        let part_file = File::open(&tmp_part_path)
            .with_context(|| format!("open downloaded base.psr part {}", tmp_part_path.display()))?;
        let part_reader = BufReader::with_capacity(SPILL_BASE_STREAM_IO_BUF_BYTES, part_file);
        let decoder = zstd::stream::read::Decoder::with_buffer(part_reader)
            .with_context(|| format!("init zstd decoder for base.psr part {}", part.key))?;
        let mut limited = decoder.take(part.uncompressed_bytes.saturating_add(1));
        let mut part_written = 0u64;
        loop {
            let n = limited
                .read(&mut io_buf)
                .with_context(|| format!("decompress base.psr part {}", part.key))?;
            if n == 0 {
                break;
            }
            part_written = part_written.saturating_add(n as u64);
            if part_written > part.uncompressed_bytes {
                bail!(
                    "zip-bomb guard triggered on base.psr part {}: decompressed bytes exceeded declared {}",
                    part.key,
                    part.uncompressed_bytes
                );
            }
            total_written = total_written.saturating_add(n as u64);
            if total_written > manifest.total_bytes || total_written > max_restore_bytes {
                bail!(
                    "zip-bomb guard triggered on base.psr restore: total bytes {total_written} exceeds cap ({} / {max_restore_bytes})",
                    manifest.total_bytes
                );
            }
            out_writer.write_all(&io_buf[..n])?;
            full_sha256.update(&io_buf[..n]);
        }
        if part_written != part.uncompressed_bytes {
            bail!(
                "base.psr part {} decompressed length {part_written} != manifest uncompressed_bytes {}",
                part.key,
                part.uncompressed_bytes
            );
        }
        drop(limited);
        let _ = fs::remove_file(&tmp_part_path);
        part_guard.paths.clear();
    }

    if total_written != manifest.total_bytes {
        bail!(
            "base.psr total restored bytes {total_written} != manifest total_bytes {}",
            manifest.total_bytes
        );
    }

    let actual_file_sha = hex_encode(&full_sha256.finalize());
    if !actual_file_sha.eq_ignore_ascii_case(&expected_file_sha) {
        return Err(StorageError::ChecksumMismatch {
            expected: expected_file_sha,
            actual: actual_file_sha,
        }
        .into());
    }

    out_writer.flush()?;
    let out_file = out_writer
        .into_inner()
        .map_err(|e| e.into_error())
        .with_context(|| format!("flush restored base tmp {}", tmp_path.display()))?;
    out_file
        .sync_all()
        .with_context(|| format!("fsync restored base tmp {}", tmp_path.display()))?;
    drop(out_file);

    // Fail-closed: validate that the restored base.psr decodes cleanly as an OCSFPSR1 run!
    let _ = SpillRunReader::open(tmp_path.clone())
        .with_context(|| format!("validate restored base.psr from {manifest_key}"))?;

    let installed = spill_dir.install_restored_base_from_tmp(&tmp_path, start_epoch)?;
    if installed {
        tmp_guard.paths.clear();
        tracing::info!(
            key = %manifest_key,
            erasure_generation = expected_erasure_generation,
            parts = manifest.parts.len(),
            restored_bytes = total_written,
            "restored compacted prevalence_spill/base.psr via streaming chunked ObjectStore backup"
        );
    }
    Ok(installed)
}

// =============================================================================
// 5. Chunked Atomic Multi-VM ObjectStore Sync (`PrevalenceDiskManifest`)
// =============================================================================

/// One Zstd-3 compressed slice of an immutable `.prev` file stored in object storage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrevalenceDiskPart {
    pub key: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub sha256: String,
}

/// Atomic JSON manifest published via CAS `put_if_match` describing a multi-part `.prev` index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrevalenceDiskManifest {
    pub version: u32,
    pub revision: String,
    pub built_at_ms: i64,
    pub window_days: u16,
    #[serde(default)]
    pub erasure_generation: u64,
    pub entry_count: u64,
    #[serde(default)]
    pub kind_counts: [u64; PrevalenceEntityKind::COUNT],
    pub uncompressed_bytes: u64,
    pub file_sha256: String,
    #[serde(default)]
    pub parts: Vec<PrevalenceDiskPart>,
}

/// Outcome of polling/syncing the remote `.prev.manifest` onto local NVMe.
#[derive(Debug)]
pub enum DiskIndexSyncOutcome {
    /// No `.prev.manifest` exists in object storage yet.
    NotFound,
    /// Remote manifest ETag (or content SHA-256) is unchanged.
    Unchanged { etag: String },
    /// Remote manifest exceeds `max_local_bytes` or available filesystem headroom
    /// (`2 * uncompressed_bytes`); caller MUST drop any older-generation pre-GDPR disk index
    /// when `existing.erasure_generation() < erasure_generation` (P0 #6).
    Oversized {
        etag: String,
        erasure_generation: u64,
        uncompressed_bytes: u64,
    },
    /// Remote manifest is empty/scrubbed (e.g. GDPR erasure); caller must drop its disk index.
    Cleared {
        etag: String,
        erasure_generation: u64,
    },
    /// New `.prev` index downloaded (or verified from warm NVMe), checksummed, and mmap-opened.
    Updated {
        etag: String,
        manifest: PrevalenceDiskManifest,
        index: Arc<PrevalenceDiskIndex>,
        local_path: PathBuf,
    },
}

/// Encode an empty GDPR-scrubbed [`PrevalenceDiskManifest`] JSON payload (`parts = []`,
/// `entry_count = 0`) so all stateless readers drop their local mmap `.prev` index on next sync.
pub fn encode_empty_scrubbed_disk_manifest(
    erasure_generation: u64,
    built_at_ms: i64,
) -> Result<Vec<u8>> {
    let manifest = PrevalenceDiskManifest {
        version: PREVALENCE_DISK_VERSION,
        revision: format!("scrubbed-g{erasure_generation}"),
        built_at_ms,
        window_days: 0,
        erasure_generation,
        entry_count: 0,
        kind_counts: [0; PrevalenceEntityKind::COUNT],
        uncompressed_bytes: 0,
        file_sha256: String::new(),
        parts: Vec::new(),
    };
    serde_json::to_vec(&manifest).context("serialize empty scrubbed prevalence disk manifest")
}

/// Stream-compress `prev_path` into Zstd-3 chunks of `<= DEFAULT_PREVALENCE_DISK_CHUNK_BYTES`
/// (32 MiB), upload all parts under `<parts_prefix><safe_rev>/part-<idx:04>.zst`, and atomically
/// publish the JSON [`PrevalenceDiskManifest`] via CAS `put_if_match`.
///
/// On CAS conflict or any upload failure, best-effort deletes every newly uploaded part so no
/// orphan blobs leak.
#[allow(clippy::too_many_arguments)]
pub fn upload_disk_index_chunked(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
    prev_path: &Path,
    revision: &str,
    window_days: u16,
    built_at_ms: i64,
    erasure_generation: u64,
    expected_manifest_etag: Option<&str>,
) -> Result<(PrevalenceDiskManifest, ObjectMeta)> {
    upload_disk_index_chunked_with_cap(
        store,
        snapshot_object_key,
        prev_path,
        revision,
        window_days,
        built_at_ms,
        erasure_generation,
        expected_manifest_etag,
        DEFAULT_PREVALENCE_DISK_CHUNK_BYTES,
    )
}

#[allow(clippy::too_many_arguments)]
fn upload_disk_index_chunked_with_cap(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
    prev_path: &Path,
    revision: &str,
    window_days: u16,
    built_at_ms: i64,
    erasure_generation: u64,
    expected_manifest_etag: Option<&str>,
    max_compressed_chunk_bytes: usize,
) -> Result<(PrevalenceDiskManifest, ObjectMeta)> {
    let chunk_cap = max_compressed_chunk_bytes.max(4 * 1024);
    let mut file = File::open(prev_path)
        .with_context(|| format!("open .prev for chunked upload {}", prev_path.display()))?;
    let file_len = file
        .metadata()
        .with_context(|| format!("stat .prev for chunked upload {}", prev_path.display()))?
        .len();
    let min_len = (PREVALENCE_DISK_HEADER_LEN + PREVALENCE_DISK_FOOTER_LEN) as u64;
    if file_len < min_len {
        bail!(
            "refusing to upload truncated .prev {}: {file_len} < {min_len} bytes",
            prev_path.display()
        );
    }

    let mut hdr_buf = [0u8; PREVALENCE_DISK_HEADER_LEN];
    file.read_exact(&mut hdr_buf)
        .with_context(|| format!("read header of {}", prev_path.display()))?;
    let header = PrevalenceDiskHeader::decode(&hdr_buf)
        .with_context(|| format!("validate header before uploading {}", prev_path.display()))?;
    let expected_len = header.expected_file_len()?;
    if file_len != expected_len {
        bail!(
            "refusing to upload .prev {} with mismatched length {file_len} != expected {expected_len}",
            prev_path.display()
        );
    }
    file.seek(SeekFrom::Start(0))?;

    let parts_prefix = prevalence_disk_parts_prefix(snapshot_object_key);
    let safe_rev = sanitize_key_component(revision, "rev");
    let manifest_key = prevalence_disk_manifest_object_key(snapshot_object_key);

    // Reserve margin below `chunk_cap` for Zstd's buffered block so `finish()` stays <= chunk_cap.
    let safety_margin = (chunk_cap / 16).clamp(1024, 1024 * 1024);
    let raw_slice_cap = (chunk_cap as u64).saturating_mul(2);
    let read_chunk_size = STREAM_IO_BUF_BYTES.min(chunk_cap.max(4 * 1024));
    let mut read_buf = vec![0u8; read_chunk_size];

    let mut full_sha256 = Sha256::new();
    let mut total_uncompressed = 0u64;
    let mut parts: Vec<PrevalenceDiskPart> = Vec::new();
    let mut uploaded_keys: Vec<String> = Vec::new();

    let cleanup_uploaded = |keys: &[String]| {
        for key in keys {
            let _ = store.delete(key);
        }
    };

    let mut part_idx = 0usize;
    let mut part_raw_bytes = 0u64;

    let flush_part = |enc: zstd::stream::write::Encoder<'static, Vec<u8>>,
                      part_raw: u64,
                      idx: usize,
                      parts: &mut Vec<PrevalenceDiskPart>,
                      uploaded_keys: &mut Vec<String>|
     -> Result<()> {
        let compressed = enc
            .finish()
            .with_context(|| format!("finish zstd-3 stream for .prev part {idx}"))?;
        let part_sha = hex_encode(&Sha256::digest(&compressed));
        let part_key = format!("{parts_prefix}{safe_rev}/part-{idx:04}.zst");
        store
            .put(&part_key, &compressed)
            .map_err(|err| anyhow::Error::new(err).context(format!("upload .prev part {part_key}")))?;
        uploaded_keys.push(part_key.clone());
        parts.push(PrevalenceDiskPart {
            key: part_key,
            compressed_bytes: compressed.len() as u64,
            uncompressed_bytes: part_raw,
            sha256: part_sha,
        });
        Ok(())
    };

    let stream_result: Result<()> = (|| {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 3)
            .context("init zstd-3 encoder for .prev chunk upload")?;
        loop {
            let n = file
                .read(&mut read_buf)
                .with_context(|| format!("read .prev {}", prev_path.display()))?;
            if n == 0 {
                break;
            }
            let slice = &read_buf[..n];
            full_sha256.update(slice);
            encoder.write_all(slice)?;
            part_raw_bytes = part_raw_bytes.saturating_add(n as u64);
            total_uncompressed = total_uncompressed.saturating_add(n as u64);

            let comp_so_far = encoder.get_ref().len();
            if part_raw_bytes >= raw_slice_cap
                || comp_so_far.saturating_add(safety_margin) >= chunk_cap
            {
                let finished_enc = std::mem::replace(
                    &mut encoder,
                    zstd::stream::write::Encoder::new(Vec::new(), 3)
                        .context("init next zstd-3 encoder for .prev chunk upload")?,
                );
                flush_part(
                    finished_enc,
                    part_raw_bytes,
                    part_idx,
                    &mut parts,
                    &mut uploaded_keys,
                )?;
                part_idx += 1;
                part_raw_bytes = 0;
                if parts.len() > MAX_DISK_MANIFEST_PARTS {
                    bail!(
                        ".prev upload exceeded maximum part count cap ({MAX_DISK_MANIFEST_PARTS})"
                    );
                }
            }
        }
        if part_raw_bytes > 0 {
            flush_part(
                encoder,
                part_raw_bytes,
                part_idx,
                &mut parts,
                &mut uploaded_keys,
            )?;
        }
        Ok(())
    })();

    if let Err(err) = stream_result {
        cleanup_uploaded(&uploaded_keys);
        return Err(err);
    }

    if total_uncompressed != file_len {
        cleanup_uploaded(&uploaded_keys);
        bail!(
            ".prev file {} changed length during upload ({total_uncompressed} != {file_len})",
            prev_path.display()
        );
    }

    let file_sha256 = hex_encode(&full_sha256.finalize());
    let manifest = PrevalenceDiskManifest {
        version: PREVALENCE_DISK_VERSION,
        revision: revision.to_string(),
        built_at_ms,
        window_days,
        erasure_generation,
        entry_count: header.entry_count,
        kind_counts: header.kind_counts,
        uncompressed_bytes: total_uncompressed,
        file_sha256,
        parts,
    };
    let manifest_json = match serde_json::to_vec(&manifest) {
        Ok(j) => j,
        Err(err) => {
            cleanup_uploaded(&uploaded_keys);
            return Err(err).context("serialize prevalence disk manifest JSON");
        }
    };

    match store.put_if_match(&manifest_key, &manifest_json, expected_manifest_etag) {
        Ok(meta) => Ok((manifest, meta)),
        Err(err) => {
            // P1: On CAS conflict (e.g. retried PUT after server-side commit), re-GET the remote
            // manifest BEFORE deleting our uploaded parts; if `remote.revision == revision &&
            // remote.file_sha256 == manifest.file_sha256`, treat as idempotent success!
            if matches!(err, StorageError::CasConflict { .. }) {
                if let (Ok(remote_bytes), Ok(remote_meta)) =
                    (store.get_all(&manifest_key), store.head(&manifest_key))
                {
                    if let Ok(remote_manifest) =
                        serde_json::from_slice::<PrevalenceDiskManifest>(&remote_bytes)
                    {
                        if remote_manifest.revision == revision
                            && remote_manifest
                                .file_sha256
                                .eq_ignore_ascii_case(&manifest.file_sha256)
                        {
                            tracing::info!(
                                manifest_key = %manifest_key,
                                revision = %revision,
                                "prevalence .prev.manifest CAS conflict resolved as idempotent success"
                            );
                            return Ok((remote_manifest, remote_meta));
                        }
                    }
                }
            }
            cleanup_uploaded(&uploaded_keys);
            Err(anyhow::Error::new(err)
                .context(format!("publish prevalence disk manifest {manifest_key}")))
        }
    }
}

/// Best-effort cleanup of crash-abandoned temporary `.prev` sync files
/// (`prevalence.*.prev.tmp.*` and `prevalence.*.part-*.zst.tmp.*`) in `cache_dir` (P2 #14).
///
/// Invoke on startup or after a serialized sync completes (never concurrently with an in-flight
/// sync writing temp files in the same `cache_dir`).
pub fn cleanup_stale_prev_tmp_files(cache_dir: &Path) {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else {
            continue;
        };
        let is_stale_tmp = s.starts_with("prevalence.")
            && (s.contains(".prev.tmp.")
                || (s.contains(".part-") && s.contains(".zst.tmp.")));
        if is_stale_tmp && entry.path().is_file() {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn cleanup_local_prev_files(cache_dir: &Path, keep_file_name: Option<&std::ffi::OsStr>) {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if keep_file_name.is_some_and(|keep| keep == name.as_os_str()) {
            continue;
        }
        let Some(s) = name.to_str() else {
            continue;
        };
        let is_prev_file = s == PREVALENCE_DISK_FILE_NAME
            || (s.starts_with("prevalence.") && s.ends_with(".prev"));
        if is_prev_file && entry.path().is_file() {
            let _ = fs::remove_file(entry.path());
        }
    }
    cleanup_stale_prev_tmp_files(cache_dir);
}

/// Poll and sync the remote `.prev.manifest` onto `cache_dir` in `O(64 KiB)` streaming RAM.
///
/// Safety guarantees:
/// - `HEAD` ETag short-circuit skips manifest & part downloads when unchanged.
/// - Empty/scrubbed manifests (`parts.is_empty() || entry_count == 0`) clear local `.prev` files
///   and return [`DiskIndexSyncOutcome::Cleared`].
/// - Enforces `manifest.uncompressed_bytes <= max_local_bytes` (skips with warning if oversized).
/// - Validates part object keys stay confined under `prevalence_disk_parts_prefix(...)`.
/// - Streams each part to a temp file, verifies part SHA-256, enforces per-part and full-file
///   uncompressed byte limits (anti-zip-bomb), deletes each temp part immediately, verifies full
///   SHA-256 + `xxh3_128`, `fsync`s, atomically renames to `prevalence.<sha8>.prev`, and prunes
///   superseded local `.prev` files.
pub fn sync_disk_index_from_store(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
    cache_dir: &Path,
    last_manifest_etag: Option<&str>,
    last_file_sha256: Option<&str>,
    max_local_bytes: u64,
) -> Result<DiskIndexSyncOutcome> {
    let manifest_key = prevalence_disk_manifest_object_key(snapshot_object_key);
    let meta = match store.head(&manifest_key) {
        Ok(m) => m,
        Err(StorageError::NotFound { .. }) => return Ok(DiskIndexSyncOutcome::NotFound),
        Err(err) => {
            return Err(anyhow::Error::new(err)
                .context(format!("HEAD prevalence disk manifest {manifest_key}")));
        }
    };

    let remote_etag_norm = normalize_etag(&meta.etag);
    if !remote_etag_norm.is_empty()
        && last_manifest_etag.is_some_and(|prev| normalize_etag(prev) == remote_etag_norm)
    {
        return Ok(DiskIndexSyncOutcome::Unchanged { etag: meta.etag });
    }

    if meta.size > MAX_DISK_MANIFEST_JSON_BYTES as u64 {
        bail!(
            "prevalence disk manifest {manifest_key} size {} exceeds safety cap {MAX_DISK_MANIFEST_JSON_BYTES}",
            meta.size
        );
    }

    let manifest_bytes = match store.get_all(&manifest_key) {
        Ok(b) => b,
        Err(StorageError::NotFound { .. }) => return Ok(DiskIndexSyncOutcome::NotFound),
        Err(err) => {
            return Err(anyhow::Error::new(err)
                .context(format!("GET prevalence disk manifest {manifest_key}")));
        }
    };
    if manifest_bytes.len() > MAX_DISK_MANIFEST_JSON_BYTES {
        bail!(
            "prevalence disk manifest {manifest_key} body {} exceeds safety cap {MAX_DISK_MANIFEST_JSON_BYTES}",
            manifest_bytes.len()
        );
    }

    let manifest: PrevalenceDiskManifest = serde_json::from_slice(&manifest_bytes)
        .with_context(|| format!("decode prevalence disk manifest {manifest_key}"))?;
    if manifest.version != PREVALENCE_DISK_VERSION {
        return Err(StorageError::UnsupportedVersion(manifest.version).into());
    }

    // Empty / GDPR-scrubbed manifest clears local state immediately.
    if manifest.parts.is_empty() || manifest.entry_count == 0 {
        cleanup_local_prev_files(cache_dir, None);
        return Ok(DiskIndexSyncOutcome::Cleared {
            etag: meta.etag,
            erasure_generation: manifest.erasure_generation,
        });
    }

    if manifest.parts.len() > MAX_DISK_MANIFEST_PARTS {
        bail!(
            "prevalence disk manifest {manifest_key} part count {} exceeds safety cap {MAX_DISK_MANIFEST_PARTS}",
            manifest.parts.len()
        );
    }

    let manifest_sha = validate_sha256_hex(&manifest.file_sha256)
        .with_context(|| format!("validate file_sha256 in {manifest_key}"))?;
    let expected_prefix = prevalence_disk_parts_prefix(snapshot_object_key);
    let mut declared_parts_uncompressed = 0u64;
    let mut declared_parts_compressed = 0u64;
    for (idx, part) in manifest.parts.iter().enumerate() {
        if !part.key.starts_with(&expected_prefix) || part.key.contains("..") {
            bail!(
                "prevalence disk manifest {manifest_key} part {idx} key {:?} escapes prefix {:?}",
                part.key,
                expected_prefix
            );
        }
        if part.compressed_bytes == 0 {
            bail!(
                "prevalence disk manifest {manifest_key} part {idx} ({}) has compressed_bytes == 0",
                part.key
            );
        }
        declared_parts_compressed = declared_parts_compressed
            .checked_add(part.compressed_bytes)
            .ok_or_else(|| anyhow!("manifest {manifest_key} parts compressed_bytes overflow"))?;
        let _ = validate_sha256_hex(&part.sha256)
            .with_context(|| format!("validate sha256 for part {idx} ({})", part.key))?;
        declared_parts_uncompressed = declared_parts_uncompressed
            .checked_add(part.uncompressed_bytes)
            .ok_or_else(|| anyhow!("manifest {manifest_key} parts uncompressed_bytes overflow"))?;
    }
    if declared_parts_uncompressed != manifest.uncompressed_bytes {
        bail!(
            "corrupt prevalence disk manifest {manifest_key}: sum of part uncompressed_bytes {declared_parts_uncompressed} != manifest.uncompressed_bytes {}",
            manifest.uncompressed_bytes
        );
    }

    // Enforce local NVMe cap: return `Oversized` (carrying `erasure_generation`) so callers drop
    // any stale pre-GDPR local mmap instead of retaining it indefinitely (P0 #6).
    if manifest.uncompressed_bytes > max_local_bytes {
        tracing::warn!(
            manifest_key = %manifest_key,
            revision = %manifest.revision,
            erasure_generation = manifest.erasure_generation,
            uncompressed_bytes = manifest.uncompressed_bytes,
            max_local_bytes,
            "skipping prevalence .prev disk index sync: uncompressed size exceeds local NVMe cap"
        );
        return Ok(DiskIndexSyncOutcome::Oversized {
            etag: meta.etag,
            erasure_generation: manifest.erasure_generation,
            uncompressed_bytes: manifest.uncompressed_bytes,
        });
    }

    // Reject any part declaring compressed_bytes > max_local_bytes fail-closed BEFORE downloading
    // (P2 #14). Checked after `manifest.uncompressed_bytes > max_local_bytes` so honest oversized
    // manifests return `DiskIndexSyncOutcome::Oversized` while hostile manifests fail closed.
    for (idx, part) in manifest.parts.iter().enumerate() {
        if part.compressed_bytes > max_local_bytes {
            bail!(
                "prevalence disk manifest {manifest_key} part {idx} ({}) compressed_bytes {} exceeds max_local_bytes {max_local_bytes}",
                part.key,
                part.compressed_bytes
            );
        }
    }

    let sha8 = &manifest_sha[..8];
    let versioned_path = cache_dir.join(format!("prevalence.{sha8}.prev"));
    let legacy_path = cache_dir.join(PREVALENCE_DISK_FILE_NAME);

    // P2 #15: If caller already has this exact verified SHA-256 live in memory AND the local file
    // is still present with matching length, skip without re-hashing the multi-GiB file.
    let has_matching_local_len = |p: &Path| {
        p.metadata()
            .map(|m| m.is_file() && m.len() == manifest.uncompressed_bytes)
            .unwrap_or(false)
    };
    if last_file_sha256.is_some_and(|s| s.trim().eq_ignore_ascii_case(&manifest_sha))
        && (has_matching_local_len(&versioned_path) || has_matching_local_len(&legacy_path))
    {
        return Ok(DiskIndexSyncOutcome::Unchanged { etag: meta.etag });
    }

    // Warm NVMe restart fast-path: if `prevalence.<sha8>.prev` already exists locally and passes
    // full SHA-256 + xxh3_128 verification, reuse it with zero object-store part transfer.
    if versioned_path.is_file() {
        if let Ok(index) =
            PrevalenceDiskIndex::open_with_expected_sha256(&versioned_path, &manifest_sha)
        {
            if index.entry_count() == manifest.entry_count
                && index.erasure_generation() == manifest.erasure_generation
            {
                cleanup_local_prev_files(cache_dir, versioned_path.file_name());
                return Ok(DiskIndexSyncOutcome::Updated {
                    etag: meta.etag,
                    manifest,
                    index: Arc::new(index),
                    local_path: versioned_path,
                });
            }
        }
    }

    fs::create_dir_all(cache_dir)
        .with_context(|| format!("create prevalence disk cache dir {}", cache_dir.display()))?;

    // Require 2x `uncompressed_bytes` available filesystem headroom before starting download so
    // atomic temp-file swap cannot trip pod DiskPressure or starve a shared WAL volume (P0 #6 / P1 #12).
    let required_headroom = manifest.uncompressed_bytes.saturating_mul(2);
    if let Some(fs_stats) = crate::storage::live_store::query_fs_stats(cache_dir) {
        if fs_stats.available_bytes < required_headroom {
            tracing::warn!(
                manifest_key = %manifest_key,
                revision = %manifest.revision,
                erasure_generation = manifest.erasure_generation,
                uncompressed_bytes = manifest.uncompressed_bytes,
                required_headroom_bytes = required_headroom,
                available_bytes = fs_stats.available_bytes,
                cache_dir = %cache_dir.display(),
                "skipping prevalence .prev disk index sync: available filesystem space < 2x uncompressed_bytes"
            );
            return Ok(DiskIndexSyncOutcome::Oversized {
                etag: meta.etag,
                erasure_generation: manifest.erasure_generation,
                uncompressed_bytes: manifest.uncompressed_bytes,
            });
        }
    }

    let tmp_tag = next_tmp_suffix();
    let out_tmp_path = cache_dir.join(format!("prevalence.{sha8}.prev.tmp.{tmp_tag}"));
    let mut out_guard = TempFilesGuard::new();
    out_guard.push(out_tmp_path.clone());

    let out_file = File::create(&out_tmp_path)
        .with_context(|| format!("create temp .prev {}", out_tmp_path.display()))?;
    let mut out_writer = BufWriter::with_capacity(STREAM_IO_BUF_BYTES, out_file);
    let mut full_sha256 = Sha256::new();
    let mut total_written = 0u64;
    let mut io_buf = vec![0u8; STREAM_IO_BUF_BYTES];

    for (idx, part) in manifest.parts.iter().enumerate() {
        let tmp_part_path =
            cache_dir.join(format!("prevalence.{sha8}.part-{idx:04}.zst.tmp.{tmp_tag}"));
        let mut part_guard = TempFilesGuard::new();
        part_guard.push(tmp_part_path.clone());

        let (dl_bytes, dl_sha) = store
            .download_to_path(&part.key, &tmp_part_path)
            .map_err(|err| {
                anyhow::Error::new(err).context(format!("download .prev part {}", part.key))
            })?;
        if dl_bytes != part.compressed_bytes {
            bail!(
                ".prev part {} downloaded size {dl_bytes} != manifest compressed_bytes {}",
                part.key,
                part.compressed_bytes
            );
        }
        if !dl_sha.eq_ignore_ascii_case(&part.sha256) {
            return Err(StorageError::ChecksumMismatch {
                expected: part.sha256.clone(),
                actual: dl_sha,
            }
            .into());
        }

        let part_file = File::open(&tmp_part_path)
            .with_context(|| format!("open downloaded .prev part {}", tmp_part_path.display()))?;
        let part_reader = BufReader::with_capacity(STREAM_IO_BUF_BYTES, part_file);
        let decoder = zstd::stream::read::Decoder::with_buffer(part_reader)
            .with_context(|| format!("init zstd decoder for .prev part {}", part.key))?;
        // Read at most `part.uncompressed_bytes + 1` to fail closed on zip-bomb expansion.
        let mut limited = decoder.take(part.uncompressed_bytes.saturating_add(1));
        let mut part_written = 0u64;
        loop {
            let n = limited
                .read(&mut io_buf)
                .with_context(|| format!("decompress .prev part {}", part.key))?;
            if n == 0 {
                break;
            }
            part_written = part_written.saturating_add(n as u64);
            if part_written > part.uncompressed_bytes {
                bail!(
                    "zip-bomb guard triggered on .prev part {}: decompressed bytes exceeded declared {}",
                    part.key,
                    part.uncompressed_bytes
                );
            }
            total_written = total_written.saturating_add(n as u64);
            if total_written > manifest.uncompressed_bytes || total_written > max_local_bytes {
                bail!(
                    "zip-bomb guard triggered on .prev sync: total uncompressed {total_written} exceeds cap ({} / {max_local_bytes})",
                    manifest.uncompressed_bytes
                );
            }
            out_writer.write_all(&io_buf[..n])?;
            full_sha256.update(&io_buf[..n]);
        }
        if part_written != part.uncompressed_bytes {
            bail!(
                ".prev part {} decompressed length {part_written} != manifest uncompressed_bytes {}",
                part.key,
                part.uncompressed_bytes
            );
        }
        drop(limited);
        // Delete temp compressed part immediately after streaming into `.prev.tmp`.
        let _ = fs::remove_file(&tmp_part_path);
        part_guard.paths.clear();
    }

    if total_written != manifest.uncompressed_bytes {
        bail!(
            ".prev total decompressed bytes {total_written} != manifest uncompressed_bytes {}",
            manifest.uncompressed_bytes
        );
    }

    let actual_full_sha = hex_encode(&full_sha256.finalize());
    if actual_full_sha != manifest_sha {
        return Err(StorageError::ChecksumMismatch {
            expected: manifest_sha,
            actual: actual_full_sha,
        }
        .into());
    }

    out_writer.flush()?;
    let out_file = out_writer
        .into_inner()
        .map_err(|e| e.into_error())
        .with_context(|| format!("flush temp .prev {}", out_tmp_path.display()))?;
    out_file
        .sync_all()
        .with_context(|| format!("fsync temp .prev {}", out_tmp_path.display()))?;
    drop(out_file);

    fs::rename(&out_tmp_path, &versioned_path).with_context(|| {
        format!(
            "atomically commit synced .prev {} -> {}",
            out_tmp_path.display(),
            versioned_path.display()
        )
    })?;
    out_guard.paths.clear();
    sync_parent_dir(&versioned_path);

    let index = Arc::new(
        PrevalenceDiskIndex::open_with_expected_sha256(&versioned_path, &manifest_sha)
            .with_context(|| format!("open synced .prev {}", versioned_path.display()))?,
    );
    if index.entry_count() != manifest.entry_count {
        let _ = fs::remove_file(&versioned_path);
        bail!(
            "synced .prev entry_count {} != manifest entry_count {}",
            index.entry_count(),
            manifest.entry_count
        );
    }
    if index.erasure_generation() != manifest.erasure_generation {
        let _ = fs::remove_file(&versioned_path);
        bail!(
            "synced .prev erasure_generation {} != manifest erasure_generation {}",
            index.erasure_generation(),
            manifest.erasure_generation
        );
    }

    cleanup_local_prev_files(cache_dir, versioned_path.file_name());

    Ok(DiskIndexSyncOutcome::Updated {
        etag: meta.etag,
        manifest,
        index,
        local_path: versioned_path,
    })
}

/// Collect the active `base.psr.manifest.json` key and all of its referenced `base-psr/` chunk
/// keys when `active_manifest` is populated (`entry_count > 0 && !parts.is_empty()`).
///
/// Returns `Err` on unreadable/transient error reading an existing `base.psr.manifest.json` so
/// orphan sweeps fail closed and NEVER delete active `base-psr/` chunks.
pub(crate) fn collect_active_base_psr_keys(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
    active_manifest: Option<&PrevalenceDiskManifest>,
) -> Result<HashSet<String>> {
    let mut keys = HashSet::new();
    let Some(disk_manifest) = active_manifest.filter(|m| m.entry_count > 0 && !m.parts.is_empty())
    else {
        return Ok(keys);
    };
    let base_manifest_key = prevalence_disk_base_psr_manifest_object_key(snapshot_object_key);
    match store.get_all(&base_manifest_key) {
        Ok(bytes) => {
            let base_manifest: PrevalenceSpillBaseManifest = serde_json::from_slice(&bytes)
                .with_context(|| format!("decode active {base_manifest_key}"))?;
            if base_manifest.erasure_generation == disk_manifest.erasure_generation
                && !base_manifest.parts.is_empty()
            {
                keys.insert(base_manifest_key);
                for part in base_manifest.parts {
                    keys.insert(part.key);
                }
            }
            Ok(keys)
        }
        Err(StorageError::NotFound { .. }) => Ok(keys),
        Err(StorageError::ObjectStore { ref detail, .. })
            if detail.contains("HTTP 403")
                || detail.contains("AccessDenied")
                || detail.contains("Forbidden") =>
        {
            Ok(keys)
        }
        Err(err) => Err(anyhow::Error::new(err)
            .context(format!("read active base.psr manifest {base_manifest_key}"))),
    }
}

/// Delete superseded `.zst` part blobs (and stale `base.psr.manifest.json` when no active `.prev`
/// manifest exists) under `prevalence_disk_parts_prefix(snapshot_object_key)` that are NOT
/// referenced by `active_manifest` or the active `base.psr.manifest.json`.
/// Returns the number of deleted objects.
pub fn sweep_orphan_disk_index_parts(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
    active_manifest: Option<&PrevalenceDiskManifest>,
) -> usize {
    let prefix = prevalence_disk_parts_prefix(snapshot_object_key);
    let base_manifest_key = prevalence_disk_base_psr_manifest_object_key(snapshot_object_key);
    let base_parts_prefix = prevalence_disk_base_psr_parts_prefix(snapshot_object_key);
    let mut active_keys: HashSet<String> = active_manifest
        .map(|m| m.parts.iter().map(|p| p.key.clone()).collect())
        .unwrap_or_default();
    let preserve_all_base_psr_fail_closed =
        match collect_active_base_psr_keys(store, snapshot_object_key, active_manifest) {
            Ok(base_keys) => {
                active_keys.extend(base_keys);
                false
            }
            Err(err) => {
                tracing::warn!(
                    key = %base_manifest_key,
                    error = %err,
                    "orphan sweep preserving all base-psr/ objects: unreadable base.psr.manifest.json (fail closed)"
                );
                true
            }
        };
    let listed = match store.list_prefix(&prefix) {
        Ok(objs) => objs,
        Err(err) => {
            tracing::warn!(
                prefix = %prefix,
                error = %err,
                "failed to list prevalence disk parts prefix during orphan sweep"
            );
            return 0;
        }
    };
    let mut deleted = 0usize;
    for obj in listed {
        let is_managed = obj.key.ends_with(".zst") || obj.key == base_manifest_key;
        if !is_managed || active_keys.contains(&obj.key) {
            continue;
        }
        if preserve_all_base_psr_fail_closed
            && (obj.key == base_manifest_key || obj.key.starts_with(&base_parts_prefix))
        {
            continue;
        }
        match store.delete(&obj.key) {
            Ok(()) => deleted += 1,
            Err(err) => {
                tracing::debug!(
                    key = %obj.key,
                    error = %err,
                    "failed to delete orphan prevalence disk part"
                );
            }
        }
    }
    deleted
}

/// Delete ALL `.prev` chunk blobs, `base.psr.manifest.json`, `base-psr/` chunk blobs, and any
/// legacy `base.psr.zst` under `prevalence_disk_parts_prefix(snapshot_object_key)` during GDPR
/// Art. 17 erasure. Returns `(deleted_count, non_not_found_errors)`.
pub fn delete_prevalence_disk_index_for_erasure(
    store: &dyn ObjectStore,
    snapshot_object_key: &str,
) -> (usize, Vec<String>) {
    let parts_prefix = prevalence_disk_parts_prefix(snapshot_object_key);
    let base_manifest_key = prevalence_disk_base_psr_manifest_object_key(snapshot_object_key);
    let base_parts_prefix = prevalence_disk_base_psr_parts_prefix(snapshot_object_key);
    let legacy_base_key = prevalence_disk_base_psr_object_key(snapshot_object_key);
    let mut deleted = 0usize;
    let mut errors = Vec::new();
    let mut deleted_manifest = false;
    match store.list_prefix(&parts_prefix) {
        Ok(objs) => {
            for obj in objs {
                let should_delete = obj.key.ends_with(".zst")
                    || obj.key == base_manifest_key
                    || obj.key == legacy_base_key
                    || obj.key.starts_with(&base_parts_prefix);
                if !should_delete {
                    continue;
                }
                if obj.key == base_manifest_key {
                    deleted_manifest = true;
                }
                match store.delete(&obj.key) {
                    Ok(()) => deleted += 1,
                    Err(StorageError::NotFound { .. }) => {}
                    Err(err) => {
                        errors.push(format!(
                            "delete shared prevalence disk object {}: {err}",
                            obj.key
                        ));
                    }
                }
            }
        }
        Err(StorageError::NotFound { .. }) => {}
        Err(err) => {
            errors.push(format!(
                "list shared prevalence disk parts under {parts_prefix}: {err}"
            ));
        }
    }
    if !deleted_manifest {
        match store.delete(&base_manifest_key) {
            Ok(()) => deleted += 1,
            Err(StorageError::NotFound { .. }) => {}
            Err(err) => {
                errors.push(format!(
                    "delete shared prevalence base.psr manifest {base_manifest_key}: {err}"
                ));
            }
        }
    }
    (deleted, errors)
}

// =============================================================================
// 6. Comprehensive Unit & Scale Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::object_store::InMemoryObjectStore;
    use tempfile::TempDir;

    fn make_exact_record(
        tenant: &str,
        kind: PrevalenceEntityKind,
        value: &str,
        day: i32,
        hosts: &[u64],
        first_secs: u32,
        last_secs: u32,
        events: u32,
    ) -> PrevalenceSpillRecord {
        PrevalenceSpillRecord {
            key_hash: prevalence_disk_key_hash(tenant, kind, value),
            kind,
            days: vec![PrevalenceSpillDayBucket {
                day,
                first_seen_secs: first_secs,
                last_seen_secs: last_secs,
                event_count: events,
                hosts: PrevalenceSpillHostSketch::Exact(hosts.to_vec()),
            }],
        }
    }

    #[test]
    fn test_config_and_object_key_helpers() {
        assert_eq!(
            prevalence_disk_manifest_object_key("prevalence/prevalence.snap"),
            "prevalence/prevalence.prev.manifest"
        );
        assert_eq!(
            prevalence_disk_manifest_object_key("/tenant-a/prevalence/prevalence.snap/"),
            "tenant-a/prevalence/prevalence.prev.manifest"
        );
        assert_eq!(
            prevalence_disk_manifest_object_key("prevalence/prevalence.prev.manifest"),
            "prevalence/prevalence.prev.manifest"
        );
        assert_eq!(
            prevalence_disk_manifest_object_key("custom/state"),
            "custom/state.prev.manifest"
        );
        assert_eq!(
            prevalence_disk_manifest_object_key(""),
            "prevalence/prevalence.prev.manifest"
        );

        assert_eq!(
            prevalence_disk_parts_prefix("prevalence/prevalence.snap"),
            "prevalence/prev/"
        );
        assert_eq!(
            prevalence_disk_parts_prefix("org1/prevalence/prevalence.snap"),
            "org1/prevalence/prev/"
        );
        assert_eq!(prevalence_disk_parts_prefix(""), "prevalence/prev/");

        assert_eq!(parse_bool_env_value("true"), Some(true));
        assert_eq!(parse_bool_env_value("1"), Some(true));
        assert_eq!(parse_bool_env_value("FALSE"), Some(false));
        assert_eq!(parse_bool_env_value("0"), Some(false));
        assert_eq!(parse_bool_env_value("off"), Some(false));
        assert_eq!(parse_bool_env_value("bogus"), None);

        assert_eq!(
            parse_max_bytes_env_value("1024"),
            Some(MIN_PREVALENCE_DISK_MAX_BYTES)
        );
        assert_eq!(
            parse_max_bytes_env_value("999999999999999"),
            Some(MAX_PREVALENCE_DISK_MAX_BYTES)
        );
        assert_eq!(
            parse_max_bytes_env_value("1073741824"),
            Some(1024 * 1024 * 1024)
        );
    }

    #[test]
    fn test_round_trip_all_eight_kinds_and_tenant_isolation() {
        let tmp = TempDir::new().unwrap();
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill")).unwrap();
        let prev_path = tmp.path().join(PREVALENCE_DISK_FILE_NAME);

        let day = 20_100;
        let watermark_ms = (day as i64) * MS_PER_DAY + 3_600_000;
        let samples: [(PrevalenceEntityKind, &str, u32); 8] = [
            (
                PrevalenceEntityKind::FileHash,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                1,
            ),
            (PrevalenceEntityKind::Domain, "evil.example.com", 2),
            (PrevalenceEntityKind::DestIp, "198.51.100.10", 3),
            (PrevalenceEntityKind::RegisteredDomain, "example.com", 4),
            (PrevalenceEntityKind::SrcIp, "203.0.113.5", 5),
            (PrevalenceEntityKind::WebSrcIp, "192.0.2.44", 6),
            (PrevalenceEntityKind::ProcessName, "powershell.exe", 7),
            (
                PrevalenceEntityKind::ParentChildProcess,
                "winword.exe->powershell.exe",
                8,
            ),
        ];

        let mut records = Vec::new();
        for (i, &(kind, val, host_n)) in samples.iter().enumerate() {
            let hosts: Vec<u64> = (1..=host_n as u64).map(|h| h + (i as u64) * 100).collect();
            records.push(make_exact_record(
                "tenant_a",
                kind,
                val,
                day,
                &hosts,
                1_700_000_000 + i as u32 * 10,
                1_700_000_500 + i as u32 * 10,
                (i as u32 + 1) * 11,
            ));
        }

        let summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            records,
            &prev_path,
            30,
            watermark_ms,
            watermark_ms,
            42,
        )
        .unwrap();
        assert_eq!(summary.entry_count, 8);
        assert_eq!(summary.kind_counts, [1, 1, 1, 1, 1, 1, 1, 1]);
        assert_eq!(summary.expired_entries, 0);

        let idx = PrevalenceDiskIndex::open_with_expected_sha256(&prev_path, &summary.file_sha256)
            .unwrap();
        assert_eq!(idx.entry_count(), 8);
        assert_eq!(idx.erasure_generation(), 42);
        assert_eq!(idx.window_days(), 30);
        assert_eq!(idx.kind_counts(), [1; 8]);
        assert_eq!(idx.file_bytes(), summary.file_bytes);
        assert_eq!(idx.file_sha256(), summary.file_sha256);

        for (i, &(kind, val, host_n)) in samples.iter().enumerate() {
            let rec = idx
                .lookup_for_tenant("tenant_a", kind, &val.to_ascii_uppercase())
                .unwrap_or_else(|| panic!("expected hit for {kind:?} {val}"));
            assert_eq!(rec.host_count, host_n);
            assert!(rec.is_exact);
            assert_eq!(rec.first_seen_ms, (1_700_000_000 + i as i64 * 10) * 1_000);
            assert_eq!(rec.last_seen_ms, (1_700_000_500 + i as i64 * 10) * 1_000);
            assert_eq!(rec.event_count, (i as u64 + 1) * 11);

            // Fail-closed tenant isolation: tenant_b and default must NEVER see tenant_a entries.
            assert!(idx.lookup_for_tenant("tenant_b", kind, val).is_none());
            assert!(idx.lookup_for_tenant("default", kind, val).is_none());
        }
        // Cross-kind isolation: same value under a different kind must miss.
        assert!(idx
            .lookup_for_tenant("tenant_a", PrevalenceEntityKind::SrcIp, "198.51.100.10")
            .is_none());
        // Empty value returns None.
        assert!(idx
            .lookup_for_tenant("tenant_a", PrevalenceEntityKind::Domain, "   ")
            .is_none());
    }

    #[test]
    fn test_corrupt_files_rejected_fail_closed() {
        let tmp = TempDir::new().unwrap();
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill")).unwrap();
        let prev_path = tmp.path().join("valid.prev");

        let day = 20_100;
        let rec = make_exact_record(
            "default",
            PrevalenceEntityKind::Domain,
            "good.example.net",
            day,
            &[1, 2],
            1_700_000_000,
            1_700_000_100,
            5,
        );
        let summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            vec![rec],
            &prev_path,
            30,
            (day as i64) * MS_PER_DAY,
            (day as i64) * MS_PER_DAY,
            0,
        )
        .unwrap();
        let valid_bytes = fs::read(&prev_path).unwrap();

        // 1. Corrupt header magic.
        let p = tmp.path().join("bad_magic.prev");
        let mut b = valid_bytes.clone();
        b[0] ^= 0xFF;
        fs::write(&p, &b).unwrap();
        assert!(PrevalenceDiskIndex::open(&p).is_err());

        // 2. Unsupported header version.
        let p = tmp.path().join("bad_version.prev");
        let mut b = valid_bytes.clone();
        b[8..12].copy_from_slice(&99u32.to_le_bytes());
        fs::write(&p, &b).unwrap();
        assert!(PrevalenceDiskIndex::open(&p).is_err());

        // 3. Corrupt footer magic.
        let p = tmp.path().join("bad_footer_magic.prev");
        let mut b = valid_bytes.clone();
        let last = b.len() - 1;
        b[last] ^= 0x01;
        fs::write(&p, &b).unwrap();
        assert!(PrevalenceDiskIndex::open(&p).is_err());

        // 4. Truncated file.
        let p = tmp.path().join("truncated.prev");
        fs::write(&p, &valid_bytes[..valid_bytes.len() - 8]).unwrap();
        assert!(PrevalenceDiskIndex::open(&p).is_err());

        // 5. Single-bit flip in entry payload -> xxh3_128 checksum mismatch.
        let p = tmp.path().join("bitflip.prev");
        let mut b = valid_bytes.clone();
        b[PREVALENCE_DISK_HEADER_LEN + 20] ^= 0x04;
        fs::write(&p, &b).unwrap();
        assert!(PrevalenceDiskIndex::open(&p).is_err());

        // 6. Expected SHA-256 mismatch rejected fail-closed.
        let wrong_sha = "f".repeat(64);
        assert_ne!(wrong_sha, summary.file_sha256);
        assert!(PrevalenceDiskIndex::open_with_expected_sha256(&prev_path, &wrong_sha).is_err());

        // 7. Empty 0-entry .prev opens cleanly with 0 entries.
        let empty_path = tmp.path().join("empty.prev");
        let empty_spill = PrevalenceSpillDir::new(tmp.path().join("empty_spill")).unwrap();
        PrevalenceDiskCompactor::compact_to_disk_index(
            &empty_spill,
            Vec::new(),
            &empty_path,
            30,
            i64::MIN,
            1_700_000_000_000,
            0,
        )
        .unwrap();
        let empty_idx = PrevalenceDiskIndex::open(&empty_path).unwrap();
        assert_eq!(empty_idx.entry_count(), 0);
        assert!(empty_idx
            .lookup_for_tenant("default", PrevalenceEntityKind::Domain, "good.example.net")
            .is_none());
    }

    #[test]
    fn test_multi_run_spill_kway_merge_exact_hll_and_30d_expiry() {
        let tmp = TempDir::new().unwrap();
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill")).unwrap();
        let prev_path = tmp.path().join("merged.prev");

        let day_expired = 20_000;
        let day_old_live = 20_020;
        let day_now = 20_040;
        let watermark_ms = (day_now as i64) * MS_PER_DAY + 1_000;
        // window_days = 30 => cutoff_day = 20_040 - 30 = 20_010 (day 20_000 expires, 20_020 survives).

        // Run 1: exact_ent has hosts 1..=10 on day_old_live; promote_ent has hosts 1..=10;
        //        hll_ent has 60 hosts in HLL; expiring_ent only seen on day_expired.
        let mut hll_a = CompactHll64::default();
        for h in 1..=60u64 {
            hll_a.insert(h);
        }
        let run1 = vec![
            make_exact_record(
                "acme",
                PrevalenceEntityKind::Domain,
                "exact.acme.test",
                day_old_live,
                &(1..=10).collect::<Vec<_>>(),
                1_700_000_100,
                1_700_000_200,
                10,
            ),
            make_exact_record(
                "acme",
                PrevalenceEntityKind::DestIp,
                "198.51.100.77",
                day_old_live,
                &(1..=10).collect::<Vec<_>>(),
                1_700_000_100,
                1_700_000_200,
                10,
            ),
            PrevalenceSpillRecord {
                key_hash: prevalence_disk_key_hash("acme", PrevalenceEntityKind::WebSrcIp, "203.0.113.9"),
                kind: PrevalenceEntityKind::WebSrcIp,
                days: vec![PrevalenceSpillDayBucket {
                    day: day_old_live,
                    first_seen_secs: 1_700_000_050,
                    last_seen_secs: 1_700_000_150,
                    event_count: 60,
                    hosts: PrevalenceSpillHostSketch::Hll {
                        regs: hll_a.regs,
                        restored_base: 0,
                    },
                }],
            },
            make_exact_record(
                "acme",
                PrevalenceEntityKind::ProcessName,
                "stale_tool.exe",
                day_expired,
                &[999],
                1_690_000_000,
                1_690_000_010,
                3,
            ),
            // Partial expiry test: host 500 on expired day, host 501 on live day -> final count 1!
            PrevalenceSpillRecord {
                key_hash: prevalence_disk_key_hash(
                    "acme",
                    PrevalenceEntityKind::FileHash,
                    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                ),
                kind: PrevalenceEntityKind::FileHash,
                days: vec![
                    PrevalenceSpillDayBucket {
                        day: day_expired,
                        first_seen_secs: 1_690_000_000,
                        last_seen_secs: 1_690_000_100,
                        event_count: 4,
                        hosts: PrevalenceSpillHostSketch::Exact(vec![500, 502, 503]),
                    },
                    PrevalenceSpillDayBucket {
                        day: day_now,
                        first_seen_secs: 1_705_000_000,
                        last_seen_secs: 1_705_000_050,
                        event_count: 2,
                        hosts: PrevalenceSpillHostSketch::Exact(vec![501]),
                    },
                ],
            },
        ];
        assert_eq!(spill_dir.write_spill_batch(run1).unwrap(), 5);

        // Run 2: exact_ent gets overlapping hosts 8..=16 (union = 16 exact!);
        //        promote_ent gets hosts 11..=18 (union = 18 > 16 -> promotes to HLL!);
        //        hll_ent gets 60 MORE disjoint hosts (total ~120 hosts!).
        let mut hll_b = CompactHll64::default();
        for h in 61..=120u64 {
            hll_b.insert(h);
        }
        let run2 = vec![
            make_exact_record(
                "acme",
                PrevalenceEntityKind::Domain,
                "exact.acme.test",
                day_now,
                &(8..=16).collect::<Vec<_>>(),
                1_705_000_000,
                1_705_000_500,
                9,
            ),
            make_exact_record(
                "acme",
                PrevalenceEntityKind::DestIp,
                "198.51.100.77",
                day_now,
                &(11..=18).collect::<Vec<_>>(),
                1_705_000_000,
                1_705_000_900,
                8,
            ),
            PrevalenceSpillRecord {
                key_hash: prevalence_disk_key_hash("acme", PrevalenceEntityKind::WebSrcIp, "203.0.113.9"),
                kind: PrevalenceEntityKind::WebSrcIp,
                days: vec![PrevalenceSpillDayBucket {
                    day: day_now,
                    first_seen_secs: 1_705_000_000,
                    last_seen_secs: 1_705_000_400,
                    event_count: 60,
                    hosts: PrevalenceSpillHostSketch::Hll {
                        regs: hll_b.regs,
                        restored_base: 0,
                    },
                }],
            },
        ];
        assert_eq!(spill_dir.write_spill_batch(run2).unwrap(), 3);
        assert_eq!(spill_dir.pending_run_count(), 2);

        // In-RAM hot record adds one more entity not yet spilled.
        let in_ram = vec![make_exact_record(
            "acme",
            PrevalenceEntityKind::ParentChildProcess,
            "cmd.exe->whoami.exe",
            day_now,
            &[1, 2, 3],
            1_705_001_000,
            1_705_001_100,
            7,
        )];

        let summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            in_ram,
            &prev_path,
            30,
            watermark_ms,
            watermark_ms,
            7,
        )
        .unwrap();
        assert_eq!(summary.runs_merged, 2);
        assert_eq!(summary.expired_entries, 1);
        assert_eq!(summary.entry_count, 5);
        // Consumed `run-*.psr` were deleted, leaving only the compacted `base.psr`.
        assert_eq!(spill_dir.pending_run_count(), 1);
        assert!(spill_dir.has_spilled_data());

        let idx = PrevalenceDiskIndex::open(&prev_path).unwrap();

        // 1. Exact union of 1..=10 and 8..=16 == 16 exact hosts!
        let exact = idx
            .lookup_for_tenant("acme", PrevalenceEntityKind::Domain, "exact.acme.test")
            .unwrap();
        assert_eq!(exact.host_count, 16);
        assert!(exact.is_exact);
        assert_eq!(exact.first_seen_ms, 1_700_000_100_000);
        assert_eq!(exact.last_seen_ms, 1_705_000_500_000);
        assert_eq!(exact.event_count, 19);

        // 2. Promotion past 16: 1..=10 U 11..=18 -> is_exact = false, host_count >= 17.
        let promoted = idx
            .lookup_for_tenant("acme", PrevalenceEntityKind::DestIp, "198.51.100.77")
            .unwrap();
        assert!(!promoted.is_exact);
        assert!(promoted.host_count >= 17 && promoted.host_count <= 30);
        assert_eq!(promoted.event_count, 18);

        // 3. HLL64 merge of 60 + 60 disjoint hosts -> ~120 (within generous HLL64 64-reg tolerance).
        let hll_rec = idx
            .lookup_for_tenant("acme", PrevalenceEntityKind::WebSrcIp, "203.0.113.9")
            .unwrap();
        assert!(!hll_rec.is_exact);
        assert!(
            (80..=170).contains(&hll_rec.host_count),
            "unexpected HLL64 merged estimate: {}",
            hll_rec.host_count
        );
        assert_eq!(hll_rec.event_count, 120);

        // 4. Fully expired entity was dropped.
        assert!(idx
            .lookup_for_tenant("acme", PrevalenceEntityKind::ProcessName, "stale_tool.exe")
            .is_none());

        // 5. Partially expired entity retains ONLY the live day's single host and event count.
        let partial = idx
            .lookup_for_tenant(
                "acme",
                PrevalenceEntityKind::FileHash,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )
            .unwrap();
        assert_eq!(partial.host_count, 1);
        assert!(partial.is_exact);
        assert_eq!(partial.event_count, 2);
        assert_eq!(partial.first_seen_ms, 1_705_000_000_000);

        // 6. Hot in-RAM record is also present.
        let hot = idx
            .lookup_for_tenant(
                "acme",
                PrevalenceEntityKind::ParentChildProcess,
                "cmd.exe->whoami.exe",
            )
            .unwrap();
        assert_eq!(hot.host_count, 3);
        assert!(hot.is_exact);

        // 7. GDPR/leadership wipe clears base.psr cleanly.
        let removed = spill_dir.clear_all().unwrap();
        assert_eq!(removed, 1);
        assert!(!spill_dir.has_spilled_data());
    }

    #[test]
    fn test_multi_pass_compaction_over_64_runs() {
        let tmp = TempDir::new().unwrap();
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill70")).unwrap();
        let prev_path = tmp.path().join("merged70.prev");
        let day = 20_100;
        let wm = (day as i64) * MS_PER_DAY;

        // Write 70 distinct spill runs (> MAX_KWAY_MERGE_FANIN = 64) to exercise multi-pass merge.
        for r in 0..70u32 {
            let recs = vec![
                make_exact_record(
                    "default",
                    PrevalenceEntityKind::Domain,
                    &format!("host-{r:03}.example.org"),
                    day,
                    &[r as u64 + 1],
                    1_700_000_000 + r,
                    1_700_000_100 + r,
                    1,
                ),
                // Shared key appearing across all 70 runs with distinct host per run -> HLL > 16!
                make_exact_record(
                    "default",
                    PrevalenceEntityKind::Domain,
                    "shared.example.org",
                    day,
                    &[10_000 + r as u64],
                    1_700_000_000 + r,
                    1_700_000_100 + r,
                    2,
                ),
            ];
            spill_dir.write_spill_batch(recs).unwrap();
        }
        assert_eq!(spill_dir.pending_run_count(), 70);

        let summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            Vec::new(),
            &prev_path,
            30,
            wm,
            wm,
            1,
        )
        .unwrap();
        assert_eq!(summary.runs_merged, 70);
        assert_eq!(summary.entry_count, 71);
        assert_eq!(spill_dir.pending_run_count(), 1); // Only base.psr remains.

        let idx = PrevalenceDiskIndex::open(&prev_path).unwrap();
        for r in 0..70u32 {
            let hit = idx
                .lookup_for_tenant(
                    "default",
                    PrevalenceEntityKind::Domain,
                    &format!("host-{r:03}.example.org"),
                )
                .unwrap();
            assert_eq!(hit.host_count, 1);
            assert!(hit.is_exact);
        }
        let shared = idx
            .lookup_for_tenant("default", PrevalenceEntityKind::Domain, "shared.example.org")
            .unwrap();
        assert!(!shared.is_exact);
        assert_eq!(shared.event_count, 140);
        assert!((45..=110).contains(&shared.host_count));
    }

    #[test]
    fn test_chunked_object_store_sync_cas_gdpr_and_orphan_sweep() {
        let tmp = TempDir::new().unwrap();
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill")).unwrap();
        let prev_v1 = tmp.path().join("v1.prev");
        let prev_v2 = tmp.path().join("v2.prev");
        let reader_cache = tmp.path().join("reader_cache");
        let store = InMemoryObjectStore::new();
        let snap_key = "prevalence/prevalence.snap";

        // 0. Before first publish, reader sees NotFound.
        match sync_disk_index_from_store(
            &store,
            snap_key,
            &reader_cache,
            None,
            None,
            DEFAULT_PREVALENCE_DISK_MAX_BYTES,
        )
        .unwrap()
        {
            DiskIndexSyncOutcome::NotFound => {}
            other => panic!("expected NotFound, got {other:?}"),
        }

        // Build v1 with 4,000 keys (~128 KiB .prev) and upload with a 32 KiB part cap -> multi-part!
        let day = 20_100;
        let wm = (day as i64) * MS_PER_DAY;
        let recs_v1: Vec<PrevalenceSpillRecord> = (0..4_000u32)
            .map(|i| {
                make_exact_record(
                    "t1",
                    PrevalenceEntityKind::RegisteredDomain,
                    &format!("reg-{i:05}.example.com"),
                    day,
                    &[(i as u64 % 5) + 1],
                    1_700_000_000,
                    1_700_000_100,
                    i + 1,
                )
            })
            .collect();
        spill_dir.write_spill_batch(recs_v1).unwrap();
        let sum_v1 = PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            Vec::new(),
            &prev_v1,
            30,
            wm,
            wm,
            1,
        )
        .unwrap();

        let (man_v1, meta_v1) = upload_disk_index_chunked_with_cap(
            &store,
            snap_key,
            &prev_v1,
            "rev-1",
            30,
            wm,
            1,
            None,
            32 * 1024,
        )
        .unwrap();
        assert!(
            man_v1.parts.len() >= 2,
            "expected multi-part upload, got {} parts",
            man_v1.parts.len()
        );
        assert_eq!(man_v1.entry_count, 4_000);
        assert_eq!(man_v1.file_sha256, sum_v1.file_sha256);

        // 1. Reader syncs v1 cleanly.
        let (etag_v1, sha_v1) = match sync_disk_index_from_store(
            &store,
            snap_key,
            &reader_cache,
            None,
            None,
            DEFAULT_PREVALENCE_DISK_MAX_BYTES,
        )
        .unwrap()
        {
            DiskIndexSyncOutcome::Updated {
                etag,
                manifest,
                index,
                local_path,
            } => {
                assert_eq!(etag, meta_v1.etag);
                assert_eq!(manifest.revision, "rev-1");
                assert!(local_path.is_file());
                let hit = index
                    .lookup_for_tenant(
                        "t1",
                        PrevalenceEntityKind::RegisteredDomain,
                        "reg-01234.example.com",
                    )
                    .unwrap();
                assert_eq!(hit.event_count, 1235);
                (etag, manifest.file_sha256)
            }
            other => panic!("expected Updated, got {other:?}"),
        };

        // 2. Unchanged ETag short-circuits immediately.
        match sync_disk_index_from_store(
            &store,
            snap_key,
            &reader_cache,
            Some(&etag_v1),
            Some(&sha_v1),
            DEFAULT_PREVALENCE_DISK_MAX_BYTES,
        )
        .unwrap()
        {
            DiskIndexSyncOutcome::Unchanged { etag } => assert_eq!(etag, etag_v1),
            other => panic!("expected Unchanged on matching ETag, got {other:?}"),
        }

        // 2b. Matching last_file_sha256 skips re-download even if ETag is omitted.
        match sync_disk_index_from_store(
            &store,
            snap_key,
            &reader_cache,
            None,
            Some(&sha_v1),
            DEFAULT_PREVALENCE_DISK_MAX_BYTES,
        )
        .unwrap()
        {
            DiskIndexSyncOutcome::Unchanged { etag } => assert_eq!(etag, etag_v1),
            other => panic!("expected Unchanged on matching file SHA-256, got {other:?}"),
        }

        // 3. NVMe cap exceeded returns Oversized with erasure_generation & uncompressed_bytes (P0 #6).
        match sync_disk_index_from_store(&store, snap_key, &reader_cache, None, None, 1024).unwrap()
        {
            DiskIndexSyncOutcome::Oversized {
                etag,
                erasure_generation,
                uncompressed_bytes,
            } => {
                assert_eq!(etag, etag_v1);
                assert_eq!(erasure_generation, 1);
                assert_eq!(uncompressed_bytes, man_v1.uncompressed_bytes);
            }
            other => panic!("expected Oversized when exceeding max_local_bytes, got {other:?}"),
        }

        // 4. CAS conflict on stale expected_manifest_etag rolls back newly uploaded parts!
        let before_count = store.object_count();
        let cas_err = upload_disk_index_chunked_with_cap(
            &store,
            snap_key,
            &prev_v1,
            "rev-conflict",
            30,
            wm + 1_000,
            1,
            Some("stale-etag-that-does-not-match"),
            32 * 1024,
        )
        .unwrap_err();
        assert!(
            matches!(
                cas_err.downcast_ref::<StorageError>(),
                Some(StorageError::CasConflict { .. })
            ),
            "expected CasConflict root error, got {cas_err:?}"
        );
        assert_eq!(
            store.object_count(),
            before_count,
            "CAS conflict rollback must delete every uploaded part"
        );

        // 5. Publish v2 with valid CAS ETag, then sweep orphan v1 parts!
        let recs_v2 = vec![make_exact_record(
            "t1",
            PrevalenceEntityKind::Domain,
            "fresh-v2.example.com",
            day,
            &[1, 2],
            1_700_000_500,
            1_700_000_600,
            9,
        )];
        PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            recs_v2,
            &prev_v2,
            30,
            wm,
            wm + 5_000,
            1,
        )
        .unwrap();
        let (man_v2, meta_v2) = upload_disk_index_chunked(
            &store,
            snap_key,
            &prev_v2,
            "rev-2",
            30,
            wm + 5_000,
            1,
            Some(&meta_v1.etag),
        )
        .unwrap();
        let swept = sweep_orphan_disk_index_parts(&store, snap_key, Some(&man_v2));
        assert_eq!(swept, man_v1.parts.len());

        // Reader syncs v2 and sees BOTH carried-over v1 keys (from base.psr) AND new v2 key.
        let etag_v2 = match sync_disk_index_from_store(
            &store,
            snap_key,
            &reader_cache,
            Some(&etag_v1),
            Some(&sha_v1),
            DEFAULT_PREVALENCE_DISK_MAX_BYTES,
        )
        .unwrap()
        {
            DiskIndexSyncOutcome::Updated { etag, index, .. } => {
                assert_eq!(etag, meta_v2.etag);
                assert_eq!(index.entry_count(), 4_001);
                assert!(index
                    .lookup_for_tenant("t1", PrevalenceEntityKind::Domain, "fresh-v2.example.com")
                    .is_some());
                etag
            }
            other => panic!("expected Updated for v2, got {other:?}"),
        };

        // 6. GDPR empty scrubbed manifest clears local cache and returns Cleared!
        let scrubbed_json = encode_empty_scrubbed_disk_manifest(2, wm + 10_000).unwrap();
        let manifest_key = prevalence_disk_manifest_object_key(snap_key);
        let scrubbed_meta = store
            .put_if_match(&manifest_key, &scrubbed_json, Some(&etag_v2))
            .unwrap();
        match sync_disk_index_from_store(
            &store,
            snap_key,
            &reader_cache,
            Some(&etag_v2),
            None,
            DEFAULT_PREVALENCE_DISK_MAX_BYTES,
        )
        .unwrap()
        {
            DiskIndexSyncOutcome::Cleared {
                etag,
                erasure_generation,
            } => {
                assert_eq!(etag, scrubbed_meta.etag);
                assert_eq!(erasure_generation, 2);
            }
            other => panic!("expected Cleared after GDPR scrub, got {other:?}"),
        }
        // Orphan sweep with no active manifest removes all remaining parts.
        let swept_all = sweep_orphan_disk_index_parts(&store, snap_key, None);
        assert_eq!(swept_all, man_v2.parts.len());
    }

    #[test]
    fn test_spill_dir_restart_sequence_recovery_and_zip_bomb_guard() {
        let tmp = TempDir::new().unwrap();
        let spill_path = tmp.path().join("spill_restart");
        let day = 20_100;
        let wm = (day as i64) * MS_PER_DAY;

        // Session 1 spills run-1 and leaves a stale `.tmp` artifact.
        {
            let spill1 = PrevalenceSpillDir::new(&spill_path).unwrap();
            spill1
                .write_spill_batch(vec![make_exact_record(
                    "t1",
                    PrevalenceEntityKind::Domain,
                    "a.example.test",
                    day,
                    &[1],
                    1_700_000_000,
                    1_700_000_010,
                    1,
                )])
                .unwrap();
            fs::write(spill_path.join("run-0000000000000002.psr.tmp.999"), b"junk").unwrap();
        }

        // Session 2 reopens the same dir: stale `.tmp` is cleaned and new spill gets seq 2
        // without overwriting seq 1!
        let spill2 = PrevalenceSpillDir::new(&spill_path).unwrap();
        assert_eq!(spill2.pending_run_count(), 1);
        spill2
            .write_spill_batch(vec![make_exact_record(
                "t1",
                PrevalenceEntityKind::Domain,
                "b.example.test",
                day,
                &[2],
                1_700_000_020,
                1_700_000_030,
                2,
            )])
            .unwrap();
        assert_eq!(spill2.pending_run_count(), 2);

        let prev_path = tmp.path().join("recovered.prev");
        let summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &spill2,
            Vec::new(),
            &prev_path,
            30,
            wm,
            wm,
            0,
        )
        .unwrap();
        assert_eq!(summary.entry_count, 2);

        // Verify anti-zip-bomb guard rejects a forged manifest declaring smaller uncompressed_bytes
        // than the actual Zstd stream expands to.
        let store = InMemoryObjectStore::new();
        let snap_key = "prevalence/prevalence.snap";
        let (mut manifest, _) =
            upload_disk_index_chunked(&store, snap_key, &prev_path, "rev-zb", 30, wm, 0, None)
                .unwrap();
        manifest.parts[0].uncompressed_bytes = 32;
        manifest.uncompressed_bytes = 32;
        let forged_json = serde_json::to_vec(&manifest).unwrap();
        store
            .put(&prevalence_disk_manifest_object_key(snap_key), &forged_json)
            .unwrap();

        let zb_cache = tmp.path().join("zb_cache");
        let err = sync_disk_index_from_store(
            &store,
            snap_key,
            &zb_cache,
            None,
            None,
            DEFAULT_PREVALENCE_DISK_MAX_BYTES,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("zip-bomb"),
            "expected zip-bomb guard error, got: {err:#}"
        );
    }

    #[test]
    fn test_scale_250k_keys_5_runs_kway_merge_and_10k_random_lookups() {
        let tmp = TempDir::new().unwrap();
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill_250k")).unwrap();
        let prev_path = tmp.path().join("scale_250k.prev");

        let total_keys = 250_000usize;
        let num_runs = 5usize;
        let per_run = total_keys / num_runs;
        let day = 20_100;
        let wm = (day as i64) * MS_PER_DAY;

        // Spill 250,000 unique keys across 5 runs (50k/run), plus 500 overlapping keys in run 4
        // to confirm cross-run dedup & host union at scale.
        for run in 0..num_runs {
            let start = run * per_run;
            let end = start + per_run;
            let mut batch = Vec::with_capacity(per_run + if run == 4 { 500 } else { 0 });
            for i in start..end {
                let kind = PrevalenceEntityKind::ALL[i % PrevalenceEntityKind::COUNT];
                let val = format!("ent-{i:07}.scale.nano");
                let hosts = [((i as u64) % 13) + 1];
                batch.push(PrevalenceSpillRecord {
                    key_hash: prevalence_disk_key_hash("scale_tenant", kind, &val),
                    kind,
                    days: vec![PrevalenceSpillDayBucket {
                        day,
                        first_seen_secs: 1_700_000_000 + (i as u32 % 10_000),
                        last_seen_secs: 1_700_010_000 + (i as u32 % 10_000),
                        event_count: (i as u32 % 97) + 1,
                        hosts: PrevalenceSpillHostSketch::Exact(hosts.to_vec()),
                    }],
                });
            }
            if run == 4 {
                for i in 0..500usize {
                    let kind = PrevalenceEntityKind::ALL[i % PrevalenceEntityKind::COUNT];
                    let val = format!("ent-{i:07}.scale.nano");
                    batch.push(PrevalenceSpillRecord {
                        key_hash: prevalence_disk_key_hash("scale_tenant", kind, &val),
                        kind,
                        days: vec![PrevalenceSpillDayBucket {
                            day,
                            first_seen_secs: 1_700_000_000,
                            last_seen_secs: 1_700_020_000,
                            event_count: 10,
                            hosts: PrevalenceSpillHostSketch::Exact(vec![999_999]),
                        }],
                    });
                }
            }
            spill_dir.write_spill_batch(batch).unwrap();
        }
        assert_eq!(spill_dir.pending_run_count(), 5);

        let summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            Vec::new(),
            &prev_path,
            30,
            wm,
            wm,
            3,
        )
        .unwrap();
        assert_eq!(summary.entry_count, total_keys as u64);
        assert_eq!(summary.runs_merged, 5);
        assert_eq!(summary.expired_entries, 0);

        let idx = PrevalenceDiskIndex::open_with_expected_sha256(&prev_path, &summary.file_sha256)
            .unwrap();
        assert_eq!(idx.entry_count(), total_keys as u64);
        assert_eq!(
            idx.fence_count(),
            total_keys.div_ceil(PREVALENCE_DISK_PAGE_ENTRIES)
        );
        assert_eq!(idx.fence_count(), 1_954);

        // Verify 10,000 deterministic pseudo-random lookups (8,000 hits + 2,000 misses) across all
        // 1,954 4-KiB pages.
        let mut rng_state = 0xDEAD_BEEF_CAFE_BABEu64;
        for step in 0..10_000usize {
            rng_state = splitmix64(rng_state);
            if step < 8_000 {
                let i = (rng_state as usize) % total_keys;
                let kind = PrevalenceEntityKind::ALL[i % PrevalenceEntityKind::COUNT];
                let val = format!("ent-{i:07}.scale.nano");
                let rec = idx
                    .lookup_for_tenant("scale_tenant", kind, &val)
                    .unwrap_or_else(|| panic!("missing scale key {i}"));
                let expected_hosts = if i < 500 { 2 } else { 1 };
                let expected_events = ((i as u64) % 97) + 1 + if i < 500 { 10 } else { 0 };
                assert_eq!(rec.host_count, expected_hosts);
                assert!(rec.is_exact);
                assert_eq!(rec.event_count, expected_events);
            } else {
                let miss_id = total_keys + step;
                let kind = PrevalenceEntityKind::ALL[miss_id % PrevalenceEntityKind::COUNT];
                let val = format!("ent-{miss_id:07}.scale.nano");
                assert!(idx.lookup_for_tenant("scale_tenant", kind, &val).is_none());
            }
        }
    }

    #[test]
    fn p1_8_p2_14_epoch_guarded_spill_stale_tmp_cleanup_and_zero_compressed_part_rejected() {
        let tmp = TempDir::new().unwrap();
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill_epoch")).unwrap();
        let day = 20_100;
        let wm = (day as i64) * MS_PER_DAY;

        // 1. P1 #8: stale epoch batch discarded fail-closed after clear_all().
        let epoch0 = spill_dir.clear_epoch();
        spill_dir.clear_all().unwrap();
        assert_eq!(spill_dir.clear_epoch(), epoch0 + 1);
        let stale_rec = vec![make_exact_record(
            "t1",
            PrevalenceEntityKind::Domain,
            "erased-subject.example",
            day,
            &[1],
            1_700_000_000,
            1_700_000_010,
            1,
        )];
        let written = spill_dir
            .write_spill_batch_if_epoch(stale_rec, epoch0)
            .expect("stale epoch returns Ok(0)");
        assert_eq!(written, 0, "stale-epoch batch must be discarded after clear_all()");
        assert!(!spill_dir.has_spilled_data());

        // Matching epoch writes normally and built_at_ms() works via trait object.
        let epoch1 = spill_dir.clear_epoch();
        let live_rec = vec![make_exact_record(
            "t1",
            PrevalenceEntityKind::Domain,
            "live.example",
            day,
            &[2],
            1_700_000_000,
            1_700_000_010,
            1,
        )];
        assert_eq!(
            spill_dir.write_spill_batch_if_epoch(live_rec, epoch1).unwrap(),
            1
        );
        let prev_path = tmp.path().join("live.prev");
        let built_at = wm + 123_456;
        PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            Vec::new(),
            &prev_path,
            30,
            wm,
            built_at,
            5,
        )
        .unwrap();
        let idx = PrevalenceDiskIndex::open(&prev_path).unwrap();
        let dyn_idx: Arc<dyn PrevalenceDiskLookup> = Arc::new(idx);
        assert_eq!(dyn_idx.built_at_ms(), built_at);

        // 2. P2 #14: cleanup_stale_prev_tmp_files removes abandoned tmp files, keeps active .prev.
        let cache = tmp.path().join("cache_tmp");
        fs::create_dir_all(&cache).unwrap();
        let active_prev = cache.join("prevalence.deadbeef.prev");
        let stale_prev_tmp = cache.join("prevalence.deadbeef.prev.tmp.99-1");
        let stale_part_tmp = cache.join("prevalence.deadbeef.part-0000.zst.tmp.99-1");
        let unrelated = cache.join("prevalence.snap");
        fs::write(&active_prev, b"live").unwrap();
        fs::write(&stale_prev_tmp, b"junk1").unwrap();
        fs::write(&stale_part_tmp, b"junk2").unwrap();
        fs::write(&unrelated, b"snap").unwrap();

        cleanup_stale_prev_tmp_files(&cache);
        assert!(active_prev.is_file());
        assert!(unrelated.is_file());
        assert!(!stale_prev_tmp.exists());
        assert!(!stale_part_tmp.exists());

        // 3. P2 #14: crafted manifest with part.compressed_bytes == 0 rejected fail-closed.
        let store = InMemoryObjectStore::new();
        let snap_key = "prevalence/prevalence.snap";
        let (mut manifest, _) =
            upload_disk_index_chunked(&store, snap_key, &prev_path, "rev-z0", 30, built_at, 5, None)
                .unwrap();
        manifest.parts[0].compressed_bytes = 0;
        let bad_json = serde_json::to_vec(&manifest).unwrap();
        store
            .put(&prevalence_disk_manifest_object_key(snap_key), &bad_json)
            .unwrap();
        let err = sync_disk_index_from_store(
            &store,
            snap_key,
            &cache,
            None,
            None,
            DEFAULT_PREVALENCE_DISK_MAX_BYTES,
        )
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("compressed_bytes == 0"),
            "expected compressed_bytes == 0 rejection, got {err:#}"
        );
    }

    #[test]
    fn fable_p0_1_and_p1_no_double_count_base_psr_backup_collapse_guard_cas_and_quarantine() {
        let tmp = TempDir::new().unwrap();
        let day = 20_120i32;
        let wm = (day as i64) * MS_PER_DAY;
        let built_at = wm + 1_000;
        let t_secs = (built_at / 1_000) as u32;

        // 1. P1: Calling `compact_to_disk_index` twice with the same `in_ram_records` MUST NOT
        //    double-count `event_count`, and `base.psr` MUST NOT absorb `in_ram_records`!
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill_nodbl")).unwrap();
        spill_dir
            .write_spill_batch(vec![
                make_exact_record(
                    "t1",
                    PrevalenceEntityKind::Domain,
                    "cold-only.example.test",
                    day,
                    &[1, 2],
                    t_secs - 10,
                    t_secs - 5,
                    10,
                ),
                make_exact_record(
                    "t1",
                    PrevalenceEntityKind::Domain,
                    "shared.example.test",
                    day,
                    &[10, 11],
                    t_secs - 10,
                    t_secs - 5,
                    5,
                ),
            ])
            .unwrap();

        let in_ram = vec![
            make_exact_record(
                "t1",
                PrevalenceEntityKind::Domain,
                "ram-only.example.test",
                day,
                &[20, 21, 22],
                t_secs - 2,
                t_secs - 1,
                7,
            ),
            make_exact_record(
                "t1",
                PrevalenceEntityKind::Domain,
                "shared.example.test",
                day,
                &[12],
                t_secs - 2,
                t_secs - 1,
                7,
            ),
        ];

        let prev1 = tmp.path().join("pass1.prev");
        PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            in_ram.clone(),
            &prev1,
            30,
            wm,
            built_at,
            1,
        )
        .unwrap();
        let idx1 = PrevalenceDiskIndex::open(&prev1).unwrap();
        assert_eq!(
            idx1.lookup_for_tenant("t1", PrevalenceEntityKind::Domain, "ram-only.example.test")
                .unwrap()
                .event_count,
            7
        );
        assert_eq!(
            idx1.lookup_for_tenant("t1", PrevalenceEntityKind::Domain, "shared.example.test")
                .unwrap()
                .event_count,
            12
        );
        assert_eq!(
            idx1.lookup_for_tenant("t1", PrevalenceEntityKind::Domain, "cold-only.example.test")
                .unwrap()
                .event_count,
            10
        );

        // Second compaction with the EXACT same in_ram (simulating repeated publish without draining RAM):
        let prev2 = tmp.path().join("pass2.prev");
        PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            in_ram.clone(),
            &prev2,
            30,
            wm,
            built_at + 1_000,
            1,
        )
        .unwrap();
        let idx2 = PrevalenceDiskIndex::open(&prev2).unwrap();
        assert_eq!(
            idx2.lookup_for_tenant("t1", PrevalenceEntityKind::Domain, "ram-only.example.test")
                .unwrap()
                .event_count,
            7,
            "RAM-only event_count must NOT double across repeated compactions"
        );
        assert_eq!(
            idx2.lookup_for_tenant("t1", PrevalenceEntityKind::Domain, "shared.example.test")
                .unwrap()
                .event_count,
            12,
            "shared cold+RAM event_count must stay 5 + 7 = 12, NOT 19!"
        );
        assert_eq!(
            idx2.lookup_for_tenant("t1", PrevalenceEntityKind::Domain, "cold-only.example.test")
                .unwrap()
                .event_count,
            10
        );

        // Verify `base.psr` itself contains ONLY the 2 spilled cold keys (not `ram-only`).
        let mut base_reader = SpillRunReader::open(spill_dir.base_path()).unwrap();
        let mut base_count = 0usize;
        while base_reader.next_record().unwrap().is_some() {
            base_count += 1;
        }
        assert_eq!(base_count, 2, "base.psr must only contain file-source spilled keys");

        // 2. P0-1: Persist `base.psr.zst` to ObjectStore, wipe local scratch, restore & verify cold keys!
        let store = InMemoryObjectStore::new();
        let snap_key = "prod/prevalence/prevalence.snap";
        assert!(upload_spill_base_to_store(&store, snap_key, &spill_dir, 1)
            .unwrap()
            .is_some());
        let restored_spill = PrevalenceSpillDir::new(tmp.path().join("spill_failover")).unwrap();
        assert!(!restored_spill.has_base());
        // Generation mismatch refuses restore fail-closed:
        assert!(!restore_spill_base_from_store(&store, snap_key, &restored_spill, 2).unwrap());
        assert!(!restored_spill.has_base());
        // Matching generation restores `base.psr` cleanly:
        assert!(restore_spill_base_from_store(&store, snap_key, &restored_spill, 1).unwrap());
        assert!(restored_spill.has_base());
        let prev_restored = tmp.path().join("restored.prev");
        let summary_restored = PrevalenceDiskCompactor::compact_to_disk_index(
            &restored_spill,
            Vec::new(),
            &prev_restored,
            30,
            wm,
            built_at + 2_000,
            1,
        )
        .unwrap();
        assert_eq!(summary_restored.entry_count, 2);
        let idx_restored = PrevalenceDiskIndex::open(&prev_restored).unwrap();
        assert_eq!(
            idx_restored
                .lookup_for_tenant("t1", PrevalenceEntityKind::Domain, "cold-only.example.test")
                .unwrap()
                .event_count,
            10
        );

        // 3. P0-1: Collapse / monotonic publish guard
        let mk_manifest = |entries: u64, gen: u64| PrevalenceDiskManifest {
            version: PREVALENCE_DISK_VERSION,
            revision: "r-old".into(),
            built_at_ms: built_at,
            window_days: 30,
            erasure_generation: gen,
            entry_count: entries,
            kind_counts: [0; PrevalenceEntityKind::COUNT],
            uncompressed_bytes: entries * 40,
            file_sha256: "a".repeat(64),
            parts: vec![],
        };
        assert!(
            check_prevalence_collapse_guard(Some(&mk_manifest(15_000, 1)), 6_000, 1).is_err(),
            ">50% drop at same erasure_generation when remote > 10k must be refused"
        );
        assert!(
            check_prevalence_collapse_guard(Some(&mk_manifest(15_000, 1)), 8_000, 1).is_ok(),
            "<50% drop at same erasure_generation must be allowed"
        );
        assert!(
            check_prevalence_collapse_guard(Some(&mk_manifest(15_000, 1)), 100, 2).is_ok(),
            ">50% drop when erasure_generation advances (GDPR) must be allowed"
        );
        assert!(
            check_prevalence_collapse_guard(Some(&mk_manifest(5_000, 1)), 100, 1).is_ok(),
            "remote <= 10k entries is below collapse guard threshold"
        );

        // 4. P1: `.prev.manifest` idempotent CAS conflict succeeds without deleting uploaded parts!
        let (man1, meta1) =
            upload_disk_index_chunked(&store, snap_key, &prev1, "rev-idem", 30, built_at, 1, None)
                .unwrap();
        let (man_retry, meta_retry) = upload_disk_index_chunked(
            &store,
            snap_key,
            &prev1,
            "rev-idem",
            30,
            built_at,
            1,
            Some("stale-wrong-etag"),
        )
        .unwrap();
        assert_eq!(man_retry.file_sha256, man1.file_sha256);
        assert_eq!(meta_retry.etag, meta1.etag);
        assert!(
            store.head(&man1.parts[0].key).is_ok(),
            "idempotent CAS retry MUST NOT delete uploaded .prev parts"
        );

        // 5. P1: `compact_to_disk_index_with_max_bytes` honors tight disk budget cap.
        let cap_spill = PrevalenceSpillDir::new(tmp.path().join("spill_cap")).unwrap();
        let mut many_recs = Vec::new();
        for i in 0..200u32 {
            many_recs.push(make_exact_record(
                "t1",
                PrevalenceEntityKind::Domain,
                &format!("cap-{i:04}.example.test"),
                day,
                &[i as u64],
                t_secs - 1,
                t_secs,
                1,
            ));
        }
        cap_spill.write_spill_batch(many_recs).unwrap();
        let capped_prev = tmp.path().join("capped.prev");
        let max_bytes = 2_048u64;
        let capped_summary = PrevalenceDiskCompactor::compact_to_disk_index_with_max_bytes(
            &cap_spill,
            Vec::new(),
            &capped_prev,
            30,
            wm,
            built_at,
            1,
            Some(max_bytes),
        )
        .unwrap();
        assert!(
            capped_summary.file_bytes <= max_bytes,
            "capped .prev size {} must fit within max_disk_bytes {}",
            capped_summary.file_bytes,
            max_bytes
        );
        assert!(capped_summary.entry_count < 200);

        // 6. P1: `quarantine_corrupt_runs` renames corrupt `run-*.psr` to `.corrupt` and allows compaction.
        let q_spill = PrevalenceSpillDir::new(tmp.path().join("spill_quarantine")).unwrap();
        q_spill
            .write_spill_batch(vec![make_exact_record(
                "t1",
                PrevalenceEntityKind::Domain,
                "good.example.test",
                day,
                &[1],
                t_secs - 1,
                t_secs,
                3,
            )])
            .unwrap();
        let corrupt_run = q_spill.dir().join("run-0000000000000099.psr");
        fs::write(&corrupt_run, b"not-a-valid-psr-run").unwrap();
        assert_eq!(q_spill.quarantine_corrupt_runs(), 1);
        assert!(!corrupt_run.exists());
        assert!(q_spill.dir().join("run-0000000000000099.psr.corrupt").exists());
        let q_prev = tmp.path().join("after_quarantine.prev");
        let q_summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &q_spill,
            Vec::new(),
            &q_prev,
            30,
            wm,
            built_at,
            1,
        )
        .unwrap();
        assert_eq!(q_summary.entry_count, 1);
    }

    #[test]
    fn fable_r2_n1_streaming_chunked_base_psr_backup_restore_sweep_erasure_and_collapse_override() {
        let tmp = TempDir::new().unwrap();
        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill_large")).unwrap();
        let day = 20_300;
        let wm = (day as i64) * MS_PER_DAY + 3_600_000;
        let built_at = wm + 5_000;
        let t_secs = (wm / 1_000) as u32;

        // Build enough diverse spilled records (distinct hashes + distinct exact host sketches)
        // so the compressed `base.psr` exceeds 200 KiB -> >= 4 parts at 64 KiB chunk size!
        let mut records = Vec::with_capacity(6_000);
        for i in 0..6_000u64 {
            let hosts: Vec<u64> = (0..12u64)
                .map(|j| i.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(j.wrapping_mul(0x517C_C1B7_2722_0A95)))
                .collect();
            records.push(make_exact_record(
                "tenant_stream",
                PrevalenceEntityKind::Domain,
                &format!("cold-stream-{i:06}.example.test"),
                day,
                &hosts,
                t_secs.saturating_sub((i % 500) as u32),
                t_secs,
                (i as u32 % 97) + 1,
            ));
        }
        spill_dir.write_spill_batch(records).unwrap();
        let prev_path = tmp.path().join("large.prev");
        let summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            Vec::new(),
            &prev_path,
            30,
            wm,
            built_at,
            7,
        )
        .unwrap();
        assert_eq!(summary.entry_count, 6_000);
        let base_len = fs::metadata(spill_dir.base_path()).unwrap().len();
        assert!(
            base_len > 200 * 1024,
            "expected base.psr > 200 KiB to exercise >= 4 chunks at 64 KiB, got {base_len} bytes"
        );
        let orig_base_sha = hex_encode(&Sha256::digest(fs::read(spill_dir.base_path()).unwrap()));

        let store = InMemoryObjectStore::new();
        let snap_key = "prod/prevalence/prevalence.snap";

        // 1. Multi-part streaming chunked upload at 64 KiB chunk size -> >= 4 parts + manifest JSON!
        let (base_man_v1, _meta_v1) = upload_spill_base_to_store_with_chunk_bytes(
            &store,
            snap_key,
            &spill_dir,
            7,
            "rev-base-1",
            64 * 1024,
        )
        .unwrap()
        .expect("uploaded base.psr manifest");
        assert_eq!(base_man_v1.version, PREVALENCE_SPILL_BASE_MANIFEST_VERSION);
        assert_eq!(base_man_v1.erasure_generation, 7);
        assert_eq!(base_man_v1.total_bytes, base_len);
        assert_eq!(base_man_v1.file_sha256, orig_base_sha);
        assert!(
            base_man_v1.parts.len() >= 4,
            "expected >= 4 chunked base.psr parts, got {}",
            base_man_v1.parts.len()
        );
        let base_manifest_key = prevalence_disk_base_psr_manifest_object_key(snap_key);
        let base_parts_prefix = prevalence_disk_base_psr_parts_prefix(snap_key);
        assert!(store.head(&base_manifest_key).is_ok());
        for (idx, part) in base_man_v1.parts.iter().enumerate() {
            assert_eq!(
                part.key,
                format!("{base_parts_prefix}rev-base-1/part-{idx:04}.zst")
            );
            assert!(store.head(&part.key).is_ok());
        }

        // 2. Generation mismatch rejects restore fail-closed!
        let mismatch_spill = PrevalenceSpillDir::new(tmp.path().join("spill_mismatch")).unwrap();
        assert!(
            !restore_spill_base_from_store(&store, snap_key, &mismatch_spill, 8).unwrap(),
            "erasure_generation mismatch must skip restore cleanly"
        );
        assert!(!mismatch_spill.has_base());

        // 3. Streaming restore into fresh emptyDir reconstructs byte-identical `base.psr`!
        let restored_spill = PrevalenceSpillDir::new(tmp.path().join("spill_restored")).unwrap();
        assert!(restore_spill_base_from_store(&store, snap_key, &restored_spill, 7).unwrap());
        assert!(restored_spill.has_base());
        let restored_sha = hex_encode(&Sha256::digest(fs::read(restored_spill.base_path()).unwrap()));
        assert_eq!(restored_sha, orig_base_sha);
        let restored_prev = tmp.path().join("restored_large.prev");
        let restored_summary = PrevalenceDiskCompactor::compact_to_disk_index(
            &restored_spill,
            Vec::new(),
            &restored_prev,
            30,
            wm,
            built_at + 1_000,
            7,
        )
        .unwrap();
        assert_eq!(restored_summary.entry_count, 6_000);
        let idx = PrevalenceDiskIndex::open(&restored_prev).unwrap();
        assert!(idx
            .lookup_for_tenant("tenant_stream", PrevalenceEntityKind::Domain, "cold-stream-005999.example.test")
            .is_some());

        // 4. Corrupt part checksum fails closed on restore!
        let corrupt_part_key = base_man_v1.parts[1].key.clone();
        let saved_part_bytes = store.get_all(&corrupt_part_key).unwrap();
        let mut tampered = saved_part_bytes.clone();
        tampered[0] ^= 0xFF;
        store.put(&corrupt_part_key, &tampered).unwrap();
        let corrupt_spill = PrevalenceSpillDir::new(tmp.path().join("spill_corrupt")).unwrap();
        assert!(
            restore_spill_base_from_store(&store, snap_key, &corrupt_spill, 7).is_err(),
            "corrupted base.psr part must fail SHA-256 verification"
        );
        assert!(!corrupt_spill.has_base());
        store.put(&corrupt_part_key, &saved_part_bytes).unwrap();

        // 4b. R3-N1: `restore_spill_base_from_store` is decoupled from `.prev`'s
        //     `NANO_PREVALENCE_DISK_MAX_BYTES` cap (bounded by free disk instead), AND
        //     `clear_all()` removes quarantined `*.corrupt` spill runs during GDPR wipe!
        let tiny_cap_spill = PrevalenceSpillDir::new(tmp.path().join("spill_decoupled")).unwrap();
        let quarantined_file = tiny_cap_spill.dir().join("run-0000000000000001.psr.corrupt");
        fs::write(&quarantined_file, b"corrupt-subject-data").unwrap();
        assert!(tiny_cap_spill.clear_all().unwrap() >= 1);
        assert!(!quarantined_file.exists(), "clear_all() must delete quarantined .corrupt runs");
        assert!(
            restore_spill_base_from_store(&store, snap_key, &tiny_cap_spill, 7).unwrap(),
            "restore must succeed based on free disk even if base.psr exceeds a tight .prev cap"
        );

        // 5. Orphan sweep preserves active `base.psr.manifest.json` + v2 `base-psr/` parts
        //    while reclaiming superseded v1 `base-psr/` parts!
        let (disk_man, _) =
            upload_disk_index_chunked(&store, snap_key, &prev_path, "disk-rev-1", 30, built_at, 7, None)
                .unwrap();
        let (base_man_v2, _) = upload_spill_base_to_store_with_chunk_bytes(
            &store,
            snap_key,
            &spill_dir,
            7,
            "rev-base-2",
            64 * 1024,
        )
        .unwrap()
        .expect("uploaded base.psr v2 manifest");
        let swept = sweep_orphan_disk_index_parts(&store, snap_key, Some(&disk_man));
        assert_eq!(
            swept,
            base_man_v1.parts.len(),
            "orphan sweep must delete all superseded v1 base-psr parts and preserve active v2 parts"
        );
        assert!(store.head(&base_manifest_key).is_ok());
        for p in &base_man_v2.parts {
            assert!(store.head(&p.key).is_ok(), "active v2 part {} must survive sweep", p.key);
        }
        for p in &base_man_v1.parts {
            assert!(store.head(&p.key).is_err(), "superseded v1 part {} must be swept", p.key);
        }

        // 6. GDPR erasure (`delete_prevalence_disk_index_for_erasure`) deletes `.prev` parts,
        //    `base.psr.manifest.json`, AND all `base-psr/` parts cleanly!
        let (deleted_cnt, del_errs) = delete_prevalence_disk_index_for_erasure(&store, snap_key);
        assert!(del_errs.is_empty(), "unexpected GDPR delete errors: {del_errs:?}");
        assert!(deleted_cnt >= disk_man.parts.len() + base_man_v2.parts.len() + 1);
        assert!(store.head(&base_manifest_key).is_err());
        for p in &base_man_v2.parts {
            assert!(store.head(&p.key).is_err());
        }
        for p in &disk_man.parts {
            assert!(store.head(&p.key).is_err());
        }

        // 7. Collapse-guard operator overrides (`DISABLE_COLLAPSE_GUARD` & `ALLOW_SHRINK_ONCE`)!
        let big_remote = PrevalenceDiskManifest {
            version: PREVALENCE_DISK_VERSION,
            revision: "r-big".into(),
            built_at_ms: built_at,
            window_days: 30,
            erasure_generation: 7,
            entry_count: 20_000,
            kind_counts: [0; PrevalenceEntityKind::COUNT],
            uncompressed_bytes: 20_000 * 40,
            file_sha256: "b".repeat(64),
            parts: vec![],
        };
        let once_flag = AtomicBool::new(false);
        // Normal non-shrink MUST NOT consume the `allow_shrink_once` token:
        assert!(check_prevalence_collapse_guard_with_override(
            Some(&big_remote),
            15_000,
            7,
            false,
            true,
            &once_flag,
        )
        .is_ok());
        assert!(!once_flag.load(Ordering::Acquire));
        // First shrink IS accepted and consumes the once-token:
        assert!(check_prevalence_collapse_guard_with_override(
            Some(&big_remote),
            5_000,
            7,
            false,
            true,
            &once_flag,
        )
        .is_ok());
        assert!(once_flag.load(Ordering::Acquire));
        // Second shrink with `allow_shrink_once` is BLOCKED because the once-token was consumed:
        assert!(check_prevalence_collapse_guard_with_override(
            Some(&big_remote),
            5_000,
            7,
            false,
            true,
            &once_flag,
        )
        .is_err());
        // `disable_guard = true` bypasses permanently:
        assert!(check_prevalence_collapse_guard_with_override(
            Some(&big_remote),
            100,
            7,
            true,
            false,
            &once_flag,
        )
        .is_ok());
    }

    #[test]
    fn nan_6234_prev_disk_index_bounded_lookup_cache_hits_negative_and_tight_cap_eviction() {
        let tmp = TempDir::new().unwrap();
        let day = 20_200i32;
        let wm = (day as i64) * MS_PER_DAY;
        let built_at = wm + 5_000;
        let t_secs = (built_at / 1_000) as u32;

        let spill_dir = PrevalenceSpillDir::new(tmp.path().join("spill_cache")).unwrap();
        let records: Vec<PrevalenceSpillRecord> = (0..120usize)
            .map(|i| {
                make_exact_record(
                    "t-cache",
                    PrevalenceEntityKind::Domain,
                    &format!("disk-host-{i:03}.example.test"),
                    day,
                    &[1, 2, 3, (4 + (i % 10)) as u64],
                    t_secs - 100,
                    t_secs,
                    10 + i as u32,
                )
            })
            .collect();
        spill_dir.write_spill_batch(records).unwrap();

        let prev_path = tmp.path().join("cached.prev");
        PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            Vec::new(),
            &prev_path,
            30,
            wm,
            built_at,
            1,
        )
        .unwrap();

        // Tight cap: 2 shards x 4 slots = 8 entries max across 120 disk keys!
        let idx = PrevalenceDiskIndex::open(&prev_path)
            .unwrap()
            .with_lookup_cache_sizing(2, 4);
        assert_eq!(idx.lookup_cache_capacity(), 8);

        // 1. Out-of-range keys (`0` and `u128::MAX`) short-circuit without touching cache or mmap.
        assert!(idx.lookup_key_hash(0).is_none());
        assert!(idx.lookup_key_hash(u128::MAX).is_none());
        assert_eq!(idx.lookup_cache_stats(), (0, 0, 0));

        // 2. Positive cache hit: first lookup misses cache, second hits cache with exact record.
        let k0 = prevalence_disk_key_hash(
            "t-cache",
            PrevalenceEntityKind::Domain,
            "disk-host-000.example.test",
        );
        let r1 = idx.lookup_key_hash(k0).expect("k0 present");
        let r2 = idx.lookup_key_hash(k0).expect("k0 cached hit");
        assert_eq!(r1, r2);
        assert_eq!(r1.host_count, 4);
        let (hits, misses, _) = idx.lookup_cache_stats();
        assert_eq!(hits, 1);
        assert_eq!(misses, 1);

        // 3. In-range negative miss is ALSO cached so repeated missing keys avoid mmap binary search.
        let mut neg_key = idx.fence_keys[0].saturating_add(1);
        while neg_key < idx.max_key && idx.lookup_key_hash_mmap(neg_key).is_some() {
            neg_key = neg_key.saturating_add(1);
        }
        assert!(neg_key > idx.fence_keys[0] && neg_key < idx.max_key);
        assert!(idx.lookup_key_hash(neg_key).is_none());
        let (h_before, m_before, _) = idx.lookup_cache_stats();
        assert!(idx.lookup_key_hash(neg_key).is_none());
        let (h_after, m_after, _) = idx.lookup_cache_stats();
        assert_eq!(h_after, h_before + 1, "negative miss must hit lookup cache");
        assert_eq!(m_after, m_before);

        // 4. Stream all 120 keys through the 8-entry cache: must stay <= 8 entries and evict cleanly.
        for i in 0..120usize {
            let val = format!("disk-host-{i:03}.example.test");
            let rec = idx
                .lookup_for_tenant("t-cache", PrevalenceEntityKind::Domain, &val)
                .expect("every disk key must remain readable across evictions");
            assert_eq!(rec.host_count, 4);
            assert_eq!(rec.event_count, (10 + i) as u64);
        }
        assert!(
            idx.lookup_cache_len() <= 8,
            "lookup cache length {} exceeded tight cap 8",
            idx.lookup_cache_len()
        );
        let (_, _, evictions) = idx.lookup_cache_stats();
        assert!(
            evictions > 0,
            "streaming 120 keys over cap 8 must trigger Clock evictions"
        );

        // 5. Trait `lookup_by_key_hash` fast path matches `lookup_for_tenant`.
        let dyn_idx: &dyn PrevalenceDiskLookup = &idx;
        assert_eq!(dyn_idx.kind_count(PrevalenceEntityKind::Domain), 120);
        assert_eq!(dyn_idx.kind_count(PrevalenceEntityKind::FileHash), 0);
        assert_eq!(dyn_idx.lookup_by_key_hash(k0), Some(Some(r1)));
    }

    #[test]
    fn nan_6234_prev_disk_index_rejects_corrupt_tail_page_last_key() {
        let tmp = TempDir::new().unwrap();
        let day = 20_200i32;
        let wm = (day as i64) * MS_PER_DAY;
        let built_at = wm + 5_000;
        let t_secs = (built_at / 1_000) as u32;

        let build_prev = |name: &str, count: usize| {
            let spill_dir = PrevalenceSpillDir::new(tmp.path().join(format!("spill_{name}"))).unwrap();
            let records: Vec<PrevalenceSpillRecord> = (0..count)
                .map(|i| {
                    make_exact_record(
                        "t-tail",
                        PrevalenceEntityKind::Domain,
                        &format!("tail-{name}-{i:04}.example.test"),
                        day,
                        &[1, 2],
                        t_secs - 50,
                        t_secs,
                        5,
                    )
                })
                .collect();
            spill_dir.write_spill_batch(records).unwrap();
            let prev_path = tmp.path().join(format!("{name}.prev"));
            PrevalenceDiskCompactor::compact_to_disk_index(
                &spill_dir,
                Vec::new(),
                &prev_path,
                30,
                wm,
                built_at,
                1,
            )
            .unwrap();
            prev_path
        };

        let rewrite_last_entry_key = |path: &Path, new_last_key: u128| {
            let mut raw = fs::read(path).unwrap();
            let header = PrevalenceDiskHeader::decode(&raw[..PREVALENCE_DISK_HEADER_LEN]).unwrap();
            let footer_offset = header.footer_offset().unwrap() as usize;
            let last_idx = (header.entry_count as usize) - 1;
            let last_off =
                (header.data_offset as usize) + last_idx * PREVALENCE_DISK_ENTRY_BYTES;
            raw[last_off..last_off + 16].copy_from_slice(&new_last_key.to_le_bytes());
            // Recompute valid footer xxh3_128 over [0..footer_offset] so checksum verification
            // passes and ONLY the strict tail-page invariant rejects the tampered file.
            let mut xxh3 = Xxh3::new();
            xxh3.update(&raw[..footer_offset]);
            raw[footer_offset..footer_offset + 16]
                .copy_from_slice(&xxh3.digest128().to_le_bytes());
            fs::write(path, &raw).unwrap();
        };

        // Case A: Single-entry tail page (`129 = PREVALENCE_DISK_PAGE_ENTRIES + 1` entries).
        // Tampering `last_entry_key` to `last_fence + 1` (strictly greater than `last_fence`!)
        // MUST be rejected because a 1-entry tail page requires `last_entry_key == last_fence`.
        let one_entry_tail = build_prev("one_entry_tail", PREVALENCE_DISK_PAGE_ENTRIES + 1);
        let valid_a = PrevalenceDiskIndex::open(&one_entry_tail).unwrap();
        let last_fence_a = *valid_a.fence_keys.last().unwrap();
        assert_eq!(valid_a.max_key, last_fence_a);
        drop(valid_a);
        rewrite_last_entry_key(&one_entry_tail, last_fence_a.wrapping_add(1));
        let err_a = PrevalenceDiskIndex::open(&one_entry_tail)
            .expect_err("single-entry tail page with last_entry_key > last_fence must fail closed");
        assert!(
            format!("{err_a:#}").contains("single-entry tail page"),
            "unexpected error for single-entry tail corruption: {err_a:#}"
        );

        // Case B: Multi-entry tail page (`3` entries).
        // Tampering `last_entry_key` to equal `last_fence` (`==`) MUST be rejected because
        // deduplicated strictly ascending keys require `last_entry_key > last_fence`.
        let multi_entry_tail = build_prev("multi_entry_tail", 3);
        let valid_b = PrevalenceDiskIndex::open(&multi_entry_tail).unwrap();
        let last_fence_b = *valid_b.fence_keys.last().unwrap();
        assert!(valid_b.max_key > last_fence_b);
        drop(valid_b);
        rewrite_last_entry_key(&multi_entry_tail, last_fence_b);
        let err_b = PrevalenceDiskIndex::open(&multi_entry_tail)
            .expect_err("multi-entry tail page with last_entry_key == last_fence must fail closed");
        assert!(
            format!("{err_b:#}").contains("multi-entry tail page"),
            "unexpected error for multi-entry tail corruption: {err_b:#}"
        );
    }
}
