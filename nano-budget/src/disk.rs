// SPDX-License-Identifier: AGPL-3.0-or-later

//! Filesystem capacity detection (`statvfs`) and disk-budget cap formulas.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::parse::{GIB, TIB};

/// Maximum aggregate percentage of a shared filesystem (`st_dev`) allocated across co-located
/// disk consumers (`wal + cache + prevalence + scratch <= 85%` of total capacity, and never above
/// `available_bytes`).
pub const SHARED_VOLUME_MAX_PCT: u64 = 85;

/// Safe minimum floor (`2 GiB`) for auto-sized DuckDB scratch quotas (clamped only to `70%` of
/// `total_bytes`) so a transiently full filesystem at boot never freezes a 1-byte scratch quota
/// for the process lifetime (R2-20).
pub const MIN_DUCKDB_SCRATCH_BYTES: u64 = 2 * GIB;

/// Upper bound on directory entries walked when measuring a consumer's own existing on-disk usage
/// at startup so a pathological directory tree cannot stall boot.
const MAX_DIR_USAGE_ENTRIES: usize = 1_000_000;

/// Logical on-disk consumer participating in filesystem capacity budgeting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiskConsumer {
    /// Write-ahead log (`25%` solo share, capped at `64 GiB`).
    Wal,
    /// Hot NVMe segment/range cache (`75%` solo share, capped at `16 TiB`).
    NvmeCache,
    /// Prevalence on-disk store (`20%` solo share, capped at `256 GiB`).
    Prevalence,
    /// DuckDB temporary scratch spill directory (`70%` solo share, capped at `512 GiB`).
    DuckDbScratch,
}

impl DiskConsumer {
    /// Relative share weight used when multiple consumers share the same filesystem (`st_dev`).
    #[inline]
    pub const fn share_weight(self) -> u64 {
        match self {
            Self::Wal => 25,
            Self::NvmeCache => 75,
            Self::Prevalence => 20,
            Self::DuckDbScratch => 70,
        }
    }

    /// Dedicated-volume cap for this consumer on `budget`.
    #[inline]
    pub fn solo_cap_bytes(self, budget: DiskBudget) -> u64 {
        match self {
            Self::Wal => budget.wal_cap_bytes(),
            Self::NvmeCache => budget.nvme_cache_cap_bytes(),
            Self::Prevalence => budget.prevalence_disk_cap_bytes(),
            Self::DuckDbScratch => budget.duckdb_scratch_cap_bytes(),
        }
    }

    /// Dedicated-volume cap for this consumer on `budget`, crediting back `existing_usage_bytes`
    /// already occupied on disk by this consumer so a warm restart does not slash its own budget.
    #[inline]
    pub fn solo_cap_bytes_with_existing(self, budget: DiskBudget, existing_usage_bytes: u64) -> u64 {
        self.solo_cap_bytes(budget.with_existing_usage(existing_usage_bytes))
    }
}

/// Partitioned byte caps when WAL, NVMe cache, prevalence, and DuckDB scratch share one volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharedVolumeDiskCaps {
    pub wal_bytes: u64,
    pub nvme_cache_bytes: u64,
    pub prevalence_bytes: u64,
    pub duckdb_scratch_bytes: u64,
}

impl SharedVolumeDiskCaps {
    /// Sum of all four caps (guaranteed `<= min(total * 85%, available)`).
    #[inline]
    pub fn total_allocated_bytes(&self) -> u64 {
        self.wal_bytes
            .saturating_add(self.nvme_cache_bytes)
            .saturating_add(self.prevalence_bytes)
            .saturating_add(self.duckdb_scratch_bytes)
    }
}

/// Point-in-time filesystem capacity snapshot obtained from `statvfs` (Unix).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskBudget {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl DiskBudget {
    /// Used bytes (`total_bytes - available_bytes`).
    #[inline]
    pub fn used_bytes(&self) -> u64 {
        self.total_bytes.saturating_sub(self.available_bytes)
    }

    /// Integer used percentage `[0..=100]`.
    #[inline]
    pub fn used_pct(&self) -> u8 {
        if self.total_bytes == 0 {
            return 0;
        }
        let used = self.used_bytes() as u128;
        let total = self.total_bytes as u128;
        ((used * 100) / total).min(100) as u8
    }

    /// Return a `DiskBudget` whose `available_bytes` credits back `existing_usage_bytes` already
    /// occupied on this filesystem by the consumer(s) being sized (capped at `total_bytes`).
    ///
    /// Prevents restarting with a warm cache, WAL, or scratch directory from slashing its own
    /// budget against space that it already owns on disk (R2-20).
    #[inline]
    pub fn with_existing_usage(self, existing_usage_bytes: u64) -> Self {
        Self {
            total_bytes: self.total_bytes,
            available_bytes: self
                .available_bytes
                .saturating_add(existing_usage_bytes)
                .min(self.total_bytes),
        }
    }

    /// WAL byte cap: `min(25% of total filesystem capacity, available_bytes, 64 GiB)`.
    #[inline]
    pub fn wal_cap_bytes(&self) -> u64 {
        pct_bounded_u64(self.total_bytes, self.available_bytes, 25, 64 * GIB)
    }

    /// WAL byte cap crediting back `existing_usage_bytes` already stored in the WAL directory.
    #[inline]
    pub fn wal_cap_bytes_with_existing(&self, existing_usage_bytes: u64) -> u64 {
        self.with_existing_usage(existing_usage_bytes).wal_cap_bytes()
    }

    /// Hot NVMe segment cache cap: `min(75% of total filesystem capacity, available_bytes, 16 TiB)`.
    #[inline]
    pub fn nvme_cache_cap_bytes(&self) -> u64 {
        pct_bounded_u64(self.total_bytes, self.available_bytes, 75, 16 * TIB)
    }

    /// Hot NVMe segment cache cap crediting back `existing_usage_bytes` already cached on disk.
    #[inline]
    pub fn nvme_cache_cap_bytes_with_existing(&self, existing_usage_bytes: u64) -> u64 {
        self.with_existing_usage(existing_usage_bytes)
            .nvme_cache_cap_bytes()
    }

    /// Prevalence on-disk store cap: `min(20% of total filesystem capacity, available_bytes, 256 GiB)`.
    #[inline]
    pub fn prevalence_disk_cap_bytes(&self) -> u64 {
        pct_bounded_u64(self.total_bytes, self.available_bytes, 20, 256 * GIB)
    }

    /// Prevalence on-disk store cap crediting back `existing_usage_bytes` already on disk.
    #[inline]
    pub fn prevalence_disk_cap_bytes_with_existing(&self, existing_usage_bytes: u64) -> u64 {
        self.with_existing_usage(existing_usage_bytes)
            .prevalence_disk_cap_bytes()
    }

    /// DuckDB temporary scratch spill cap:
    /// `max(min(70% of total, available_bytes, 512 GiB), min(2 GiB, 70% of total))`.
    ///
    /// Preserves a safe `2 GiB` floor (clamped only to `70%` of `total_bytes`) so a transiently
    /// full disk at boot never freezes a 1-byte scratch quota for the process lifetime (R2-20).
    #[inline]
    pub fn duckdb_scratch_cap_bytes(&self) -> u64 {
        let raw = pct_bounded_u64(self.total_bytes, self.available_bytes, 70, 512 * GIB);
        apply_duckdb_scratch_floor(raw, self.total_bytes)
    }

    /// DuckDB temporary scratch spill cap crediting back `existing_usage_bytes` already occupied
    /// in the scratch directory.
    #[inline]
    pub fn duckdb_scratch_cap_bytes_with_existing(&self, existing_usage_bytes: u64) -> u64 {
        self.with_existing_usage(existing_usage_bytes)
            .duckdb_scratch_cap_bytes()
    }

    /// Partition a single shared filesystem cleanly across all four disk consumers so that
    /// `wal + cache + prevalence + scratch <= min(85% of total_bytes, available_bytes)` and no
    /// individual consumer exceeds its dedicated-volume cap.
    pub fn shared_volume_caps(&self) -> SharedVolumeDiskCaps {
        let caps = partition_shared_volume_caps(
            *self,
            &[
                DiskConsumer::Wal,
                DiskConsumer::NvmeCache,
                DiskConsumer::Prevalence,
                DiskConsumer::DuckDbScratch,
            ],
        );
        SharedVolumeDiskCaps {
            wal_bytes: caps[0].1,
            nvme_cache_bytes: caps[1].1,
            prevalence_bytes: caps[2].1,
            duckdb_scratch_bytes: caps[3].1,
        }
    }
}

#[inline]
fn pct_bounded_u64(total: u64, available: u64, pct: u64, max: u64) -> u64 {
    let pct_of_total = ((total as u128).saturating_mul(pct as u128) / 100) as u64;
    pct_of_total.min(available).min(max)
}

/// Enforce the safe minimum DuckDB scratch floor (`min(2 GiB, 70% of total_bytes)`) so a
/// transiently full filesystem at startup never freezes a 1-byte scratch quota (R2-20).
#[inline]
pub fn apply_duckdb_scratch_floor(cap_bytes: u64, total_bytes: u64) -> u64 {
    let pct_of_total = ((total_bytes as u128).saturating_mul(70) / 100) as u64;
    let floor = MIN_DUCKDB_SCRATCH_BYTES.min(pct_of_total);
    cap_bytes.max(floor)
}

/// Measure existing regular-file bytes stored beneath `path` without following symlinks.
///
/// Used at startup to credit a consumer's own warm on-disk files back into `available_bytes`
/// before clamping disk budgets (`min(total * pct, available + existing_usage)`) (R2-20).
/// Returns `0` if `path` does not exist or cannot be read.
pub fn dir_usage_bytes(path: &Path) -> u64 {
    let Ok(root_meta) = std::fs::symlink_metadata(path) else {
        return 0;
    };
    if root_meta.file_type().is_symlink() {
        return 0;
    }
    if root_meta.is_file() {
        return root_meta.len();
    }
    if !root_meta.is_dir() {
        return 0;
    }

    let mut total: u64 = 0;
    let mut visited: usize = 0;
    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_DIR_USAGE_ENTRIES {
                return total;
            }
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_file() {
                total = total.saturating_add(meta.len());
            } else if ft.is_dir() {
                stack.push(p);
            }
        }
    }
    total
}

/// Sum existing on-disk usage across `paths` residing on the same filesystem without
/// double-counting identical or nested directories (e.g. `scratch` and `scratch/duckdb_spill`).
fn sum_non_overlapping_dir_usage_bytes(paths: &[&Path]) -> u64 {
    let mut normalized: Vec<PathBuf> = paths
        .iter()
        .filter(|p| p.exists())
        .map(|p| std::fs::canonicalize(p).unwrap_or_else(|_| (*p).to_path_buf()))
        .collect();
    // Sort shortest (fewest components) first so parent directories precede their descendants.
    normalized.sort_by_key(|p| p.components().count());
    let mut roots: Vec<PathBuf> = Vec::with_capacity(normalized.len());
    for candidate in normalized {
        if roots.iter().any(|parent| candidate.starts_with(parent)) {
            continue;
        }
        roots.push(candidate);
    }
    roots
        .iter()
        .map(|p| dir_usage_bytes(p))
        .fold(0u64, u64::saturating_add)
}

/// Partition `budget` across `(consumer, existing_usage_bytes)` pairs sharing one filesystem,
/// crediting back the consumers' combined existing usage before taking
/// `min(85% * total, available + existing_usage)` (R2-20).
pub fn partition_shared_volume_caps_with_existing(
    budget: DiskBudget,
    consumers: &[(DiskConsumer, u64)],
) -> Vec<(DiskConsumer, u64)> {
    let existing_total = consumers
        .iter()
        .map(|&(_, bytes)| bytes)
        .fold(0u64, u64::saturating_add);
    let effective_budget = budget.with_existing_usage(existing_total);
    let kinds: Vec<DiskConsumer> = consumers.iter().map(|&(c, _)| c).collect();
    partition_shared_volume_caps(effective_budget, &kinds)
}

/// Partition `budget` across `consumers` sharing one filesystem so that:
/// - A single consumer receives its dedicated-volume [`DiskConsumer::solo_cap_bytes`].
/// - Multiple consumers share a combined ceiling of `min(85% of total_bytes, available_bytes)`,
///   allocated proportionally to [`DiskConsumer::share_weight`] with surplus water-filled from any
///   consumer that hits its solo cap, while guaranteeing `sum(caps) <= min(85% * total, available)`
///   and `cap_i <= solo_cap_i`.
pub fn partition_shared_volume_caps(
    budget: DiskBudget,
    consumers: &[DiskConsumer],
) -> Vec<(DiskConsumer, u64)> {
    if consumers.is_empty() {
        return Vec::new();
    }
    if consumers.len() == 1 {
        let c = consumers[0];
        return vec![(c, c.solo_cap_bytes(budget))];
    }

    let shared_pool = (((budget.total_bytes as u128).saturating_mul(SHARED_VOLUME_MAX_PCT as u128)
        / 100) as u64)
        .min(budget.available_bytes);
    let solo_caps: Vec<u64> = consumers
        .iter()
        .map(|c| c.solo_cap_bytes(budget))
        .collect();
    let solo_sum: u128 = solo_caps.iter().map(|&v| v as u128).sum();
    if solo_sum <= shared_pool as u128 {
        return consumers.iter().copied().zip(solo_caps).collect();
    }

    let mut alloc = vec![0u64; consumers.len()];
    let mut active = vec![true; consumers.len()];
    let mut remaining_pool = shared_pool;

    while remaining_pool > 0 {
        let active_weight: u128 = consumers
            .iter()
            .enumerate()
            .filter(|(i, _)| active[*i])
            .map(|(_, c)| c.share_weight() as u128)
            .sum();
        if active_weight == 0 {
            break;
        }

        let mut capped_any = false;
        for (i, c) in consumers.iter().enumerate() {
            if !active[i] {
                continue;
            }
            let headroom = solo_caps[i].saturating_sub(alloc[i]);
            let share = ((remaining_pool as u128).saturating_mul(c.share_weight() as u128)
                / active_weight) as u64;
            if share >= headroom {
                alloc[i] = solo_caps[i];
                remaining_pool = remaining_pool.saturating_sub(headroom);
                active[i] = false;
                capped_any = true;
            }
        }

        if !capped_any {
            for (i, c) in consumers.iter().enumerate() {
                if !active[i] {
                    continue;
                }
                let share = ((remaining_pool as u128).saturating_mul(c.share_weight() as u128)
                    / active_weight) as u64;
                alloc[i] = alloc[i].saturating_add(share).min(solo_caps[i]);
            }
            break;
        }
    }

    consumers.iter().copied().zip(alloc).collect()
}

/// Walk up to the nearest existing ancestor of `path`, refusing to fall all the way back to the
/// filesystem root `/` when `path` itself is not `/`.
///
/// Callers should create their target data/WAL/cache/scratch directory *before* calling
/// [`disk_budget`] whenever possible so an unmounted mount point is never confused with a parent
/// filesystem. Refusing the `/` fallback prevents a not-yet-mounted path such as
/// `/mnt/nano-nvme/cache` from silently leaking the host root filesystem size.
fn existing_ancestor(path: &Path) -> Option<&Path> {
    if path.as_os_str().is_empty() {
        return None;
    }
    if path.exists() {
        return Some(path);
    }
    let mut probe = path;
    while !probe.exists() {
        match probe.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => probe = parent,
            Some(_) => {
                let dot = Path::new(".");
                return dot.exists().then_some(dot);
            }
            None => return None,
        }
    }
    // Never fall back to filesystem root `/` for a non-root path whose mount/directory does not
    // exist yet, as that would report the host root volume size instead of the target mount.
    if probe.parent().is_none() {
        return None;
    }
    Some(probe)
}

/// Return the Unix filesystem device identifier (`stat.st_dev`) backing `path` (or its nearest
/// non-root existing ancestor). Returns `None` on unsupported platforms or when `path` cannot be
/// resolved safely.
pub fn disk_dev_id(path: &Path) -> Option<u64> {
    let probe = existing_ancestor(path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(probe).ok().map(|m| m.dev())
    }

    #[cfg(not(unix))]
    {
        let _ = probe;
        None
    }
}

/// Resolve disk caps for a set of `(consumer, directory)` pairs, grouping consumers that reside on
/// the same filesystem (`stat.st_dev`) so co-located directories split a single `<= 85%` volume
/// budget cleanly while dedicated mounts retain their full solo percentages.
///
/// Consumers whose directory cannot be probed safely return `None`.
pub fn resolve_shared_disk_caps<'a>(
    consumers: &[(DiskConsumer, &'a Path)],
) -> Vec<(DiskConsumer, Option<u64>)> {
    let mut out: Vec<(DiskConsumer, Option<u64>)> =
        consumers.iter().map(|&(c, _)| (c, None)).collect();

    // Group indices by `st_dev` (preserving deterministic order). If `st_dev` is unavailable on
    // non-Unix platforms, resolve each consumer independently.
    let mut by_dev: BTreeMap<u64, Vec<(usize, DiskConsumer, DiskBudget, &'a Path)>> =
        BTreeMap::new();
    for (idx, &(consumer, path)) in consumers.iter().enumerate() {
        let Some(budget) = disk_budget(path) else {
            continue;
        };
        if let Some(dev) = disk_dev_id(path) {
            by_dev
                .entry(dev)
                .or_default()
                .push((idx, consumer, budget, path));
        } else {
            let existing = dir_usage_bytes(path);
            out[idx].1 = Some(consumer.solo_cap_bytes_with_existing(budget, existing));
        }
    }

    for group in by_dev.values() {
        let min_total = group
            .iter()
            .map(|(_, _, b, _)| b.total_bytes)
            .min()
            .unwrap_or(0);
        let min_avail = group
            .iter()
            .map(|(_, _, b, _)| b.available_bytes)
            .min()
            .unwrap_or(0);
        let group_paths: Vec<&Path> = group.iter().map(|(_, _, _, p)| *p).collect();
        let existing_usage = sum_non_overlapping_dir_usage_bytes(&group_paths);
        let combined_budget = DiskBudget {
            total_bytes: min_total,
            available_bytes: min_avail.min(min_total),
        }
        .with_existing_usage(existing_usage);
        let group_consumers: Vec<DiskConsumer> = group.iter().map(|(_, c, _, _)| *c).collect();
        let partitioned = partition_shared_volume_caps(combined_budget, &group_consumers);
        for ((idx, _, _, _), (_, cap)) in group.iter().zip(partitioned) {
            out[*idx].1 = Some(cap);
        }
    }

    out
}

/// Probe filesystem capacity (`total_bytes`, `available_bytes`) for the mount backing `path`.
///
/// Callers should create `path` first whenever possible so a not-yet-mounted mount point cannot
/// resolve to its parent filesystem. If `path` does not exist yet, walks up to the nearest
/// existing non-root ancestor directory before calling `libc::statvfs` on Unix (refusing to fall
/// back to `/` for non-root paths). Returns `None` on unsupported platforms, empty paths,
/// non-existent top-level paths that would otherwise probe `/`, or syscall failure.
pub fn disk_budget(path: &Path) -> Option<DiskBudget> {
    let probe = existing_ancestor(path)?;

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
        let mut buf = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
        // SAFETY: `c_path` is a valid NUL-terminated path and `buf` points to writable
        // `libc::statvfs` storage matching the target platform ABI.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), buf.as_mut_ptr()) };
        if rc != 0 {
            return None;
        }
        // SAFETY: `libc::statvfs` returned 0, so `buf` is fully initialized.
        let st = unsafe { buf.assume_init() };
        // Field widths vary across Unix targets (`c_ulong` / `fsblkcnt_t` are `u32` on macOS and
        // 32-bit targets, `u64` on 64-bit Linux).
        #[allow(clippy::unnecessary_cast)]
        let unit = if st.f_frsize > 0 {
            st.f_frsize as u64
        } else {
            st.f_bsize as u64
        };
        #[allow(clippy::unnecessary_cast)]
        let total_bytes = (st.f_blocks as u64).saturating_mul(unit);
        #[allow(clippy::unnecessary_cast)]
        let available_bytes = (st.f_bavail as u64).saturating_mul(unit);
        if total_bytes == 0 {
            return None;
        }
        Some(DiskBudget {
            total_bytes,
            available_bytes: available_bytes.min(total_bytes),
        })
    }

    #[cfg(not(unix))]
    {
        let _ = probe;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r2_20_existing_usage_credited_back_prevents_warm_restart_budget_slash() {
        // 100 GiB disk with a 60 GiB warm cache on disk -> only 30 GiB reported free at boot.
        // Without crediting existing usage, nvme_cache_cap_bytes would slash to 30 GiB and evict
        // half the warm cache! With existing usage added back: min(75 GiB, 30 + 60 = 90 GiB) = 75 GiB.
        let warm_disk = DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 30 * GIB,
        };
        assert_eq!(warm_disk.nvme_cache_cap_bytes(), 30 * GIB);
        assert_eq!(warm_disk.nvme_cache_cap_bytes_with_existing(60 * GIB), 75 * GIB);
        assert_eq!(
            DiskConsumer::NvmeCache.solo_cap_bytes_with_existing(warm_disk, 60 * GIB),
            75 * GIB
        );

        // WAL on 100 GiB disk with 10 GiB free + 15 GiB existing WAL -> 25 GiB (full 25% cap).
        let warm_wal = DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 10 * GIB,
        };
        assert_eq!(warm_wal.wal_cap_bytes_with_existing(15 * GIB), 25 * GIB);

        // Existing usage cannot push effective available above total_bytes.
        let capped = warm_wal.with_existing_usage(500 * GIB);
        assert_eq!(capped.available_bytes, 100 * GIB);

        // Shared volume with warm cache (40 GiB) + warm scratch (5 GiB) and 20 GiB free on 100 GiB disk:
        // effective available = 20 + 45 = 65 GiB <= 85 GiB, so both split 65 GiB instead of 20 GiB!
        let shared_warm = DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 20 * GIB,
        };
        let caps = partition_shared_volume_caps_with_existing(
            shared_warm,
            &[
                (DiskConsumer::NvmeCache, 40 * GIB),
                (DiskConsumer::DuckDbScratch, 5 * GIB),
            ],
        );
        let sum: u64 = caps.iter().map(|(_, v)| *v).sum();
        assert!(sum <= 65 * GIB && sum >= 64 * GIB, "unexpected warm shared sum {sum}");
        assert!(caps[0].1 > 30 * GIB && caps[1].1 > 28 * GIB);
    }

    #[test]
    fn r2_20_scratch_cap_restores_safe_floor_on_nearly_full_disk() {
        // 100 GiB disk with only 1 byte free at boot MUST NOT freeze a 1-byte scratch quota!
        let nearly_full = DiskBudget {
            total_bytes: 100 * GIB,
            available_bytes: 1,
        };
        assert_eq!(nearly_full.duckdb_scratch_cap_bytes(), MIN_DUCKDB_SCRATCH_BYTES);
        assert_eq!(
            apply_duckdb_scratch_floor(1, 100 * GIB),
            MIN_DUCKDB_SCRATCH_BYTES
        );

        // On a tiny 1 GiB disk, the floor is clamped to 70% of total_bytes (never exceeds disk).
        let tiny_full = DiskBudget {
            total_bytes: GIB,
            available_bytes: 0,
        };
        assert_eq!(tiny_full.duckdb_scratch_cap_bytes(), (GIB * 70) / 100);
        assert_eq!(apply_duckdb_scratch_floor(0, GIB), (GIB * 70) / 100);
    }

    #[test]
    fn r2_20_non_overlapping_dir_usage_avoids_double_counting_nested_dirs() {
        let base = std::env::temp_dir().join(format!(
            "nano-budget-usage-overlap-{}",
            std::process::id()
        ));
        let nested = base.join("duckdb_spill");
        let sibling = base.join("sibling");
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        std::fs::write(nested.join("a.bin"), vec![1u8; 4096]).unwrap();
        std::fs::write(sibling.join("b.bin"), vec![2u8; 8192]).unwrap();

        assert_eq!(dir_usage_bytes(&nested), 4096);
        assert_eq!(dir_usage_bytes(&base), 4096 + 8192);
        // Passing parent + nested child together must count nested only once!
        assert_eq!(
            sum_non_overlapping_dir_usage_bytes(&[base.as_path(), nested.as_path()]),
            4096 + 8192
        );
        // Passing identical directory twice must count it only once!
        assert_eq!(
            sum_non_overlapping_dir_usage_bytes(&[nested.as_path(), nested.as_path()]),
            4096
        );
        // Passing two disjoint siblings sums both.
        assert_eq!(
            sum_non_overlapping_dir_usage_bytes(&[nested.as_path(), sibling.as_path()]),
            4096 + 8192
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
