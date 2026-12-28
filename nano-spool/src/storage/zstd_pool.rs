// SPDX-License-Identifier: AGPL-3.0-or-later

//! Thread-local reusable Zstd bulk compressor & decompressor pool (`NAN-6232`).
//!
//! On Linux, `nano-spool` uses prefixed jemalloc (`_rjem_*`) for Rust allocations while C
//! `zstd-sys` allocates `ZSTD_CCtx` / `ZSTD_DCtx` through glibc `malloc` under
//! `MALLOC_ARENA_MAX=2`. Calling `zstd::bulk::compress(...)` / `zstd::bulk::decompress(...)` per
//! WAL batch, `.bhd` delta, or column chunk allocates and frees a 160 KiB–4 MiB C context on
//! every call across 16–64 threads contending on 2 glibc arenas + `mmap`/`munmap` TLB shootdowns.
//!
//! Caching one `Compressor<'static>` and one `Decompressor<'static>` per OS thread reduces glibc
//! `ZSTD_createCCtx`/`ZSTD_createDCtx` to once per thread while keeping BOTH per-thread and
//! process-wide RSS strictly bounded via cgroup-aware retention caps (wired into
//! `sizing.rs::worst_case_total_budgeted_mib()`):
//! - Taking the context out of TLS (`slot.take()`) before calling into `libzstd` and only
//!   re-inserting on `Ok` guarantees that any error (`zstd 0.14.3` does not auto-reset open
//!   frames on `compress2` failure) or panic unwind drops the context cleanly and releases its
//!   reserved bytes in `Drop` with zero poisoned state.
//! - `LocalKey::try_with` + `RefCell::try_borrow_mut` prevent panics during TLS teardown or
//!   re-entrancy by falling back cleanly to a one-shot context.
//! - Dynamic per-thread (`768 KiB..=4 MiB`) and process-wide (`4 MiB..=256 MiB`) ceilings derived
//!   from `effective_container_memory_mib()` ensure tiny containers never pin oversized workspaces,
//!   while steady-state same-size reuse performs zero global atomic writes.

use std::cell::RefCell;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

const MIB: usize = 1024 * 1024;

/// Workspace threshold above which switching a thread down from any non-fast level (`0`, `>= 3`)
/// to a fast ephemeral level (`<= 2`, e.g. WAL/BHD level 1) immediately releases the larger
/// `ZSTD_CCtx` instead of waiting 128 calls for libzstd's `ZSTD_WORKSPACETOOLARGE_MAXDURATION`.
const FAST_LEVEL_SHRINK_THRESHOLD_BYTES: usize = MIB;

/// Process-wide live byte counter across all retained TLS `ZSTD_CCtx` & `ZSTD_DCtx` instances.
static PROCESS_RETAINED_BYTES: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn release_process_bytes(counter: &AtomicUsize, bytes: usize) {
    if bytes == 0 {
        return;
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(bytes);
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(observed) => cur = observed,
        }
    }
}

#[inline]
fn try_reserve_process_bytes(counter: &AtomicUsize, delta: usize, cap_bytes: usize) -> bool {
    if delta == 0 {
        return counter.load(Ordering::Acquire) <= cap_bytes;
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let Some(next) = cur.checked_add(delta) else {
            return false;
        };
        if next > cap_bytes {
            return false;
        }
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(observed) => cur = observed,
        }
    }
}

/// Reconcile a context's `retained_bytes` charge against `actual_bytes` and `process_cap_bytes`.
///
/// Returns `true` when the context fits inside `process_cap_bytes` and should be kept in TLS.
/// In steady-state reuse (`actual_bytes == *retained_bytes` and under cap), performs zero atomic
/// writes so hot-path compression never bounces a shared cache line across cores.
#[inline]
fn reconcile_process_retention(
    counter: &AtomicUsize,
    retained_bytes: &mut usize,
    actual_bytes: usize,
    process_cap_bytes: usize,
) -> bool {
    if actual_bytes == *retained_bytes {
        // Fast path: already accounted for. Only re-verify when actual_bytes > process_cap_bytes
        // (cannot happen in production with fixed cap; guards tight-cap unit tests cleanly).
        return actual_bytes <= process_cap_bytes
            && counter.load(Ordering::Relaxed) <= process_cap_bytes;
    }
    if actual_bytes > *retained_bytes {
        let delta = actual_bytes - *retained_bytes;
        if try_reserve_process_bytes(counter, delta, process_cap_bytes) {
            *retained_bytes = actual_bytes;
            true
        } else {
            false
        }
    } else {
        let delta = *retained_bytes - actual_bytes;
        release_process_bytes(counter, delta);
        *retained_bytes = actual_bytes;
        actual_bytes <= process_cap_bytes && counter.load(Ordering::Acquire) <= process_cap_bytes
    }
}

struct PooledCompressor {
    level: i32,
    compressor: zstd::bulk::Compressor<'static>,
    retained_bytes: usize,
    counter: &'static AtomicUsize,
}

impl Drop for PooledCompressor {
    fn drop(&mut self) {
        if self.retained_bytes > 0 {
            release_process_bytes(self.counter, self.retained_bytes);
            self.retained_bytes = 0;
        }
    }
}

struct PooledDecompressor {
    decompressor: zstd::bulk::Decompressor<'static>,
    retained_bytes: usize,
    counter: &'static AtomicUsize,
}

impl Drop for PooledDecompressor {
    fn drop(&mut self) {
        if self.retained_bytes > 0 {
            release_process_bytes(self.counter, self.retained_bytes);
            self.retained_bytes = 0;
        }
    }
}

thread_local! {
    static COMPRESSOR: RefCell<Option<PooledCompressor>> = const { RefCell::new(None) };
    static DECOMPRESSOR: RefCell<Option<PooledDecompressor>> = const { RefCell::new(None) };
}

#[inline]
fn is_fast_level(level: i32) -> bool {
    // In libzstd, `level == 0` is an alias for default level 3, not a fast level.
    level != 0 && level <= 2
}

/// Exact fixed byte footprint of a bulk `ZSTD_DCtx` (no dictionary, no streaming buffers; ~132 KiB
/// in libzstd 1.5.x), measured once from the linked `libzstd` binary without `unsafe`.
#[inline]
fn bulk_dctx_bytes() -> usize {
    static DCTX_BYTES: OnceLock<usize> = OnceLock::new();
    *DCTX_BYTES.get_or_init(|| {
        zstd::zstd_safe::DCtx::try_create()
            .map(|d| d.sizeof())
            .unwrap_or(160 * 1024)
            .max(128 * 1024)
    })
}

/// Dynamic per-thread `ZSTD_CCtx` retention ceiling (bytes) derived from effective container RAM.
///
/// - `< 1 GiB` (sub-1 GiB edge): `768 KiB` — retains hot level-1 contexts (~297–569 KiB).
/// - `<= 2 GiB` (Cloudflare Containers / 2 GiB): `1 MiB` — retains level-1 contexts while
///   immediately releasing multi-MiB level-3/6 spikes.
/// - `<= 4 GiB` (4 GiB Single-VM / gauntlet): `2 MiB` — retains level-1/3 and medium columns.
/// - `> 4 GiB` (AKS/EKS/GKE pods): `4 MiB` — retains level-1/3/6 segment column contexts (level 6
///   at 512 KiB is ~3.0 MiB) while still dropping extreme level 15–22 workspaces (32–64+ MiB).
#[inline]
pub(crate) fn max_retained_cctx_bytes_for_mem_mib(mem_mib: u64) -> usize {
    if mem_mib < 1_024 {
        768 * 1024
    } else if mem_mib <= 2_048 {
        MIB
    } else if mem_mib <= 4_096 {
        2 * MIB
    } else {
        4 * MIB
    }
}

/// Dynamic process-wide ceiling (bytes) for all retained TLS `ZSTD_CCtx` + `ZSTD_DCtx` contexts
/// combined (`~0.78%` of container RAM, clamped `4 MiB..=256 MiB`), accounted inside
/// `sizing.rs::AutoSizedOcsfConfig::worst_case_total_budgeted_mib()`.
///
/// Examples:
/// - `256–512 MiB` -> `4 MiB`
/// - `1 GiB`       -> `8 MiB`
/// - `2 GiB`       -> `16 MiB`
/// - `4 GiB`       -> `32 MiB`
/// - `8 GiB`       -> `64 MiB`
/// - `16 GiB`      -> `128 MiB`
/// - `>= 32 GiB`   -> `256 MiB`
#[inline]
pub(crate) fn process_retained_budget_bytes_for_mem_mib(mem_mib: u64) -> usize {
    let mib = (mem_mib / 128).clamp(4, 256);
    usize::try_from(mib).unwrap_or(256).saturating_mul(MIB)
}

#[inline]
fn max_retained_cctx_bytes() -> usize {
    max_retained_cctx_bytes_for_mem_mib(crate::sizing::effective_container_memory_mib())
}

#[inline]
fn process_retained_budget_bytes() -> usize {
    process_retained_budget_bytes_for_mem_mib(crate::sizing::effective_container_memory_mib())
}

/// Live process-wide bytes currently reserved by cached TLS Zstd compressor & decompressor contexts.
#[allow(dead_code)]
#[inline]
pub(crate) fn process_retained_bytes() -> usize {
    PROCESS_RETAINED_BYTES.load(Ordering::Acquire)
}

fn with_pooled_compressor_in<R, F>(
    level: i32,
    max_per_thread_bytes: usize,
    process_cap_bytes: usize,
    counter: &'static AtomicUsize,
    op: F,
) -> io::Result<R>
where
    F: FnOnce(&mut zstd::bulk::Compressor<'static>) -> io::Result<R>,
{
    let mut op = Some(op);
    match COMPRESSOR.try_with(|cell| {
        let Ok(mut slot) = cell.try_borrow_mut() else {
            let mut tmp = zstd::bulk::Compressor::new(level)?;
            return op.take().expect("op invoked once")(&mut tmp);
        };

        // Take ownership out of TLS before touching `libzstd`: any error or unwind automatically
        // drops `PooledCompressor` (releasing `retained_bytes` in `Drop`) and leaves TLS `None`.
        let mut pooled = match slot.take() {
            Some(mut existing) => {
                if !std::ptr::eq(existing.counter, counter) {
                    drop(existing);
                    PooledCompressor {
                        level,
                        compressor: zstd::bulk::Compressor::new(level)?,
                        retained_bytes: 0,
                        counter,
                    }
                } else {
                    let current_bytes = existing.compressor.context_mut().sizeof();
                    // Reclaim > 1 MiB workspaces when switching down from ANY non-fast level
                    // (`0`, `3`, `6`, ...) to a fast ephemeral level (`1`, `2`, negative fast).
                    let should_shrink = !is_fast_level(existing.level)
                        && is_fast_level(level)
                        && current_bytes
                            > FAST_LEVEL_SHRINK_THRESHOLD_BYTES.min(max_per_thread_bytes);
                    if should_shrink {
                        drop(existing);
                        PooledCompressor {
                            level,
                            compressor: zstd::bulk::Compressor::new(level)?,
                            retained_bytes: 0,
                            counter,
                        }
                    } else {
                        if existing.level != level {
                            existing.compressor.set_compression_level(level)?;
                            existing.level = level;
                        }
                        existing
                    }
                }
            }
            None => PooledCompressor {
                level,
                compressor: zstd::bulk::Compressor::new(level)?,
                retained_bytes: 0,
                counter,
            },
        };

        let val = op.take().expect("op invoked once")(&mut pooled.compressor)?;
        let actual_bytes = pooled.compressor.context_mut().sizeof();
        if actual_bytes <= max_per_thread_bytes
            && reconcile_process_retention(
                counter,
                &mut pooled.retained_bytes,
                actual_bytes,
                process_cap_bytes,
            )
        {
            *slot = Some(pooled);
        }
        // Otherwise `pooled` drops here and releases any prior `retained_bytes`.
        Ok(val)
    }) {
        Ok(res) => res,
        Err(_) => {
            // Thread-local storage is tearing down; fall back cleanly to a one-shot compressor.
            let mut tmp = zstd::bulk::Compressor::new(level)?;
            op.take().expect("op invoked once")(&mut tmp)
        }
    }
}

fn with_pooled_decompressor_in<R, F>(
    process_cap_bytes: usize,
    counter: &'static AtomicUsize,
    op: F,
) -> io::Result<R>
where
    F: FnOnce(&mut zstd::bulk::Decompressor<'static>) -> io::Result<R>,
{
    let mut op = Some(op);
    match DECOMPRESSOR.try_with(|cell| {
        let Ok(mut slot) = cell.try_borrow_mut() else {
            let mut tmp = zstd::bulk::Decompressor::new()?;
            return op.take().expect("op invoked once")(&mut tmp);
        };

        // Bulk `ZSTD_DCtx` (no dictionary, no streaming buffers) has a strictly fixed footprint
        // (~132 KiB). Taking it out before calling `libzstd` guarantees corrupt/truncated frames
        // or unwinds drop the context and release `retained_bytes` in `Drop`.
        let mut pooled = match slot.take() {
            Some(existing) if std::ptr::eq(existing.counter, counter) => existing,
            Some(existing) => {
                drop(existing);
                PooledDecompressor {
                    decompressor: zstd::bulk::Decompressor::new()?,
                    retained_bytes: 0,
                    counter,
                }
            }
            None => PooledDecompressor {
                decompressor: zstd::bulk::Decompressor::new()?,
                retained_bytes: 0,
                counter,
            },
        };

        let val = op.take().expect("op invoked once")(&mut pooled.decompressor)?;
        let actual_bytes = bulk_dctx_bytes();
        if reconcile_process_retention(
            counter,
            &mut pooled.retained_bytes,
            actual_bytes,
            process_cap_bytes,
        ) {
            *slot = Some(pooled);
        }
        Ok(val)
    }) {
        Ok(res) => res,
        Err(_) => {
            let mut tmp = zstd::bulk::Decompressor::new()?;
            op.take().expect("op invoked once")(&mut tmp)
        }
    }
}

/// Compress `data` into a newly allocated `Vec<u8>` at Zstd `level`, reusing the calling thread's
/// cached `ZSTD_CCtx` when within the dynamic per-thread and process-wide retention ceilings.
pub(crate) fn compress(data: &[u8], level: i32) -> io::Result<Vec<u8>> {
    with_pooled_compressor_in(
        level,
        max_retained_cctx_bytes(),
        process_retained_budget_bytes(),
        &PROCESS_RETAINED_BYTES,
        |c| c.compress(data),
    )
}

/// Compress `source` into `destination` at Zstd `level`, reusing the calling thread's cached
/// `ZSTD_CCtx`. Returns the number of compressed bytes written.
#[allow(dead_code)]
pub(crate) fn compress_to_buffer<C: zstd::zstd_safe::WriteBuf + ?Sized>(
    source: &[u8],
    destination: &mut C,
    level: i32,
) -> io::Result<usize> {
    with_pooled_compressor_in(
        level,
        max_retained_cctx_bytes(),
        process_retained_budget_bytes(),
        &PROCESS_RETAINED_BYTES,
        |c| c.compress_to_buffer(source, destination),
    )
}

/// Decompress `data` into a `Vec<u8>` bounded by `capacity`, reusing the calling thread's cached
/// `ZSTD_DCtx` (~132 KiB fixed bulk footprint) within the process-wide retention budget.
pub(crate) fn decompress(data: &[u8], capacity: usize) -> io::Result<Vec<u8>> {
    with_pooled_decompressor_in(
        process_retained_budget_bytes(),
        &PROCESS_RETAINED_BYTES,
        |d| d.decompress(data, capacity),
    )
}

/// Decompress `source` into `destination`, reusing the calling thread's cached `ZSTD_DCtx`.
/// Returns the number of decompressed bytes written.
#[allow(dead_code)]
pub(crate) fn decompress_to_buffer<C: zstd::zstd_safe::WriteBuf + ?Sized>(
    source: &[u8],
    destination: &mut C,
) -> io::Result<usize> {
    with_pooled_decompressor_in(
        process_retained_budget_bytes(),
        &PROCESS_RETAINED_BYTES,
        |d| d.decompress_to_buffer(source, destination),
    )
}

#[cfg(test)]
fn clear_thread_local_contexts() {
    let _ = COMPRESSOR.try_with(|cell| {
        if let Ok(mut slot) = cell.try_borrow_mut() {
            *slot = None;
        }
    });
    let _ = DECOMPRESSOR.try_with(|cell| {
        if let Ok(mut slot) = cell.try_borrow_mut() {
            *slot = None;
        }
    });
}

#[cfg(test)]
fn thread_local_compressor_info() -> Option<(i32, usize)> {
    COMPRESSOR
        .try_with(|cell| {
            cell.try_borrow_mut().ok().and_then(|mut slot| {
                slot.as_mut()
                    .map(|p| (p.level, p.compressor.context_mut().sizeof()))
            })
        })
        .ok()
        .flatten()
}

#[cfg(test)]
fn has_thread_local_decompressor() -> bool {
    DECOMPRESSOR
        .try_with(|cell| cell.try_borrow().map(|s| s.is_some()).unwrap_or(false))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn sample_ocsf_payload(target_bytes: usize) -> Vec<u8> {
        let line = br#"{"class_uid":4003,"activity_id":1,"status_id":1,"device":{"hostname":"edge-gw-01.corp.internal","ip":"10.42.8.19"},"query":{"hostname":"api.telemetry.example.com","type":"A"},"src_endpoint":{"ip":"10.42.8.19","port":51922},"dst_endpoint":{"ip":"10.42.0.53","port":53},"metadata":{"log_source":"coredns","version":"1.10.0"}}"#;
        let mut out = Vec::with_capacity(target_bytes + line.len());
        let mut idx = 0u32;
        while out.len() < target_bytes {
            out.extend_from_slice(line);
            out.extend_from_slice(&idx.to_le_bytes());
            idx = idx.wrapping_add(1);
        }
        out.truncate(target_bytes);
        out
    }

    #[test]
    fn round_trip_empty_small_medium_large_and_std_compat() {
        clear_thread_local_contexts();
        for size in [0usize, 1, 17, 1024, 64 * 1024, 512 * 1024] {
            let payload = sample_ocsf_payload(size);
            for level in [1, 3, 6] {
                let comp = compress(&payload, level).expect("pooled compress");

                // 1. Standard streaming decoder compatibility
                let dec_stream =
                    zstd::stream::decode_all(comp.as_slice()).expect("zstd stream decode_all");
                assert_eq!(dec_stream, payload, "stream decode mismatch size={size} level={level}");

                // 2. Standard one-shot bulk decompressor compatibility
                let dec_bulk = zstd::bulk::decompress(&comp, payload.len())
                    .expect("zstd bulk decompress");
                assert_eq!(dec_bulk, payload, "bulk decode mismatch size={size} level={level}");

                // 3. Pooled bulk decompressor compatibility
                let dec_pooled =
                    decompress(&comp, payload.len()).expect("pooled bulk decompress");
                assert_eq!(dec_pooled, payload, "pooled decode mismatch size={size} level={level}");

                // 4. `compress_to_buffer` + `decompress_to_buffer` parity
                let bound = zstd::zstd_safe::compress_bound(payload.len());
                let mut cbuf = Vec::with_capacity(bound);
                let written = compress_to_buffer(&payload, &mut cbuf, level)
                    .expect("pooled compress_to_buffer");
                assert_eq!(written, cbuf.len());
                let mut dbuf = Vec::with_capacity(payload.len());
                let dwritten = decompress_to_buffer(&cbuf, &mut dbuf)
                    .expect("pooled decompress_to_buffer");
                assert_eq!(dwritten, payload.len());
                assert_eq!(dbuf, payload);
            }
        }
        assert!(has_thread_local_decompressor());
    }

    #[test]
    fn switching_levels_on_same_thread_reuses_and_reclaims_heavy_workspace() {
        static TEST_BYTES: AtomicUsize = AtomicUsize::new(0);
        clear_thread_local_contexts();
        let big = sample_ocsf_payload(512 * 1024);
        let small = sample_ocsf_payload(64 * 1024);
        let generous = 64 * MIB;

        // 1. Start at level 1: compact CCtx (< 1 MiB) retained.
        let c1 = with_pooled_compressor_in(1, 4 * MIB, generous, &TEST_BYTES, |c| c.compress(&small))
            .unwrap();
        assert_eq!(decompress(&c1, small.len()).unwrap(), small);
        let (lvl1, bytes1) =
            thread_local_compressor_info().expect("level-1 CCtx should be cached");
        assert_eq!(lvl1, 1);
        assert!(
            bytes1 <= MIB,
            "level-1 64 KiB CCtx should stay <= 1 MiB, got {bytes1} bytes"
        );

        // 2. Switch up to level 6 on a large payload: retained under 4 MiB cap (> 1 MiB).
        let c6 = with_pooled_compressor_in(6, 4 * MIB, generous, &TEST_BYTES, |c| c.compress(&big))
            .unwrap();
        assert_eq!(decompress(&c6, big.len()).unwrap(), big);
        let (lvl6, bytes6) =
            thread_local_compressor_info().expect("level-6 CCtx should be cached under 4 MiB cap");
        assert_eq!(lvl6, 6);
        assert!(
            bytes6 > FAST_LEVEL_SHRINK_THRESHOLD_BYTES,
            "expected level-6 512 KiB CCtx to exceed 1 MiB shrink threshold, got {bytes6} bytes"
        );

        // 3. Switch back down `6 -> 1`: oversized level-6 workspace must be reclaimed immediately.
        let c1_after6 =
            with_pooled_compressor_in(1, 4 * MIB, generous, &TEST_BYTES, |c| c.compress(&small))
                .unwrap();
        assert_eq!(decompress(&c1_after6, small.len()).unwrap(), small);
        let (lvl1_after6, bytes1_after6) =
            thread_local_compressor_info().expect("shrunk level-1 CCtx should be cached");
        assert_eq!(lvl1_after6, 1);
        assert!(
            bytes1_after6 < bytes6 && bytes1_after6 <= MIB,
            "downgrade 6 -> 1 must reclaim oversized workspace: before={bytes6}, after={bytes1_after6}"
        );

        // 4. Fable P2-2: Switch up to level 3 on 512 KiB (~1,273 KiB > 1 MiB) and back down `3 -> 1`.
        let c3 = with_pooled_compressor_in(3, 4 * MIB, generous, &TEST_BYTES, |c| c.compress(&big))
            .unwrap();
        assert_eq!(decompress(&c3, big.len()).unwrap(), big);
        let (lvl3, bytes3) =
            thread_local_compressor_info().expect("level-3 512 KiB CCtx should be cached");
        assert_eq!(lvl3, 3);
        assert!(
            bytes3 > FAST_LEVEL_SHRINK_THRESHOLD_BYTES,
            "expected level-3 512 KiB CCtx to exceed 1 MiB shrink threshold, got {bytes3} bytes"
        );
        let c1_after3 =
            with_pooled_compressor_in(1, 4 * MIB, generous, &TEST_BYTES, |c| c.compress(&small))
                .unwrap();
        assert_eq!(decompress(&c1_after3, small.len()).unwrap(), small);
        let (lvl1_after3, bytes1_after3) =
            thread_local_compressor_info().expect("shrunk level-1 CCtx after 3 -> 1");
        assert_eq!(lvl1_after3, 1);
        assert!(
            bytes1_after3 < bytes3 && bytes1_after3 <= MIB,
            "downgrade 3 -> 1 must reclaim oversized level-3 workspace: before={bytes3}, after={bytes1_after3}"
        );

        // 5. Fable P2-2: Level 0 (libzstd default level 3) -> level 1 also reclaims > 1 MiB workspace.
        let c0 = with_pooled_compressor_in(0, 4 * MIB, generous, &TEST_BYTES, |c| c.compress(&big))
            .unwrap();
        assert_eq!(decompress(&c0, big.len()).unwrap(), big);
        let (lvl0, bytes0) =
            thread_local_compressor_info().expect("level-0 512 KiB CCtx should be cached");
        assert_eq!(lvl0, 0);
        assert!(bytes0 > FAST_LEVEL_SHRINK_THRESHOLD_BYTES);
        let c1_after0 =
            with_pooled_compressor_in(1, 4 * MIB, generous, &TEST_BYTES, |c| c.compress(&small))
                .unwrap();
        assert_eq!(decompress(&c1_after0, small.len()).unwrap(), small);
        let (lvl1_after0, bytes1_after0) =
            thread_local_compressor_info().expect("shrunk level-1 CCtx after 0 -> 1");
        assert_eq!(lvl1_after0, 1);
        assert!(
            bytes1_after0 < bytes0 && bytes1_after0 <= MIB,
            "downgrade 0 -> 1 must reclaim oversized workspace: before={bytes0}, after={bytes1_after0}"
        );

        clear_thread_local_contexts();
        assert_eq!(TEST_BYTES.load(Ordering::Acquire), 0);
    }

    #[test]
    fn tight_cap_scale_boundary_drops_oversized_cctx_and_enforces_process_cap() {
        static CAP_BYTES: AtomicUsize = AtomicUsize::new(0);
        clear_thread_local_contexts();
        let payload = sample_ocsf_payload(64 * 1024);
        let generous = 64 * MIB;

        // Measure exact CCtx size for this fixture at level 1 under an ample cap.
        let comp =
            with_pooled_compressor_in(1, 4 * MIB, generous, &CAP_BYTES, |c| c.compress(&payload))
                .unwrap();
        assert_eq!(decompress(&comp, payload.len()).unwrap(), payload);
        let (_, exact_bytes) =
            thread_local_compressor_info().expect("CCtx must be retained under ample cap");
        assert!(exact_bytes > 0);
        assert_eq!(CAP_BYTES.load(Ordering::Acquire), exact_bytes);

        // Exact per-thread boundary: `cap == exact_bytes` MUST retain the CCtx.
        clear_thread_local_contexts();
        assert_eq!(CAP_BYTES.load(Ordering::Acquire), 0);
        let comp_eq = with_pooled_compressor_in(1, exact_bytes, generous, &CAP_BYTES, |c| {
            c.compress(&payload)
        })
        .unwrap();
        assert_eq!(decompress(&comp_eq, payload.len()).unwrap(), payload);
        assert!(
            thread_local_compressor_info().is_some(),
            "CCtx of {exact_bytes} bytes must be retained when cap == {exact_bytes}"
        );
        assert_eq!(CAP_BYTES.load(Ordering::Acquire), exact_bytes);

        // Tight per-thread boundary: `cap == exact_bytes - 1` MUST succeed compressing but drop
        // the CCtx and release `CAP_BYTES` back to 0.
        let tight_cap = exact_bytes.saturating_sub(1);
        let comp_over = with_pooled_compressor_in(1, tight_cap, generous, &CAP_BYTES, |c| {
            c.compress(&payload)
        })
        .unwrap();
        assert_eq!(decompress(&comp_over, payload.len()).unwrap(), payload);
        assert!(
            thread_local_compressor_info().is_none(),
            "CCtx of {exact_bytes} bytes must be dropped when cap == {tight_cap}"
        );
        assert_eq!(CAP_BYTES.load(Ordering::Acquire), 0);

        // Tight process-wide boundary across 2 threads: cap fits 1 CCtx, NOT 2.
        let proc_cap = exact_bytes + (exact_bytes / 2);
        let p_arc = Arc::new(payload);
        let b_first_done = Arc::new(Barrier::new(2));
        let b_second_done = Arc::new(Barrier::new(2));
        let p1 = Arc::clone(&p_arc);
        let b1a = Arc::clone(&b_first_done);
        let b1b = Arc::clone(&b_second_done);
        let t1 = thread::spawn(move || {
            let out =
                with_pooled_compressor_in(1, 4 * MIB, proc_cap, &CAP_BYTES, |c| c.compress(&p1))
                    .unwrap();
            assert!(!out.is_empty());
            assert!(thread_local_compressor_info().is_some(), "thread 1 must retain its CCtx");
            assert_eq!(CAP_BYTES.load(Ordering::Acquire), exact_bytes);
            b1a.wait();
            b1b.wait();
        });
        let p2 = Arc::clone(&p_arc);
        let b2a = Arc::clone(&b_first_done);
        let b2b = Arc::clone(&b_second_done);
        let t2 = thread::spawn(move || {
            b2a.wait();
            let out =
                with_pooled_compressor_in(1, 4 * MIB, proc_cap, &CAP_BYTES, |c| c.compress(&p2))
                    .unwrap();
            assert!(!out.is_empty(), "compression must still succeed when process cap is full");
            assert!(
                thread_local_compressor_info().is_none(),
                "thread 2 must not retain CCtx once process cap ({proc_cap}) would be exceeded"
            );
            assert!(
                CAP_BYTES.load(Ordering::Acquire) <= proc_cap,
                "process retained bytes must stay <= {proc_cap}"
            );
            b2b.wait();
        });
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(
            CAP_BYTES.load(Ordering::Acquire),
            0,
            "all reserved bytes must be released when worker threads exit"
        );

        // Dynamic per-thread & process-wide retention ladder check (256 MiB..256 GiB).
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(256), 768 * 1024);
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(512), 768 * 1024);
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(1_024), MIB);
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(2_048), MIB);
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(4_096), 2 * MIB);
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(8_192), 4 * MIB);
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(16_384), 4 * MIB);
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(32_768), 4 * MIB);
        assert_eq!(max_retained_cctx_bytes_for_mem_mib(262_144), 4 * MIB);

        assert_eq!(process_retained_budget_bytes_for_mem_mib(256), 4 * MIB);
        assert_eq!(process_retained_budget_bytes_for_mem_mib(512), 4 * MIB);
        assert_eq!(process_retained_budget_bytes_for_mem_mib(1_024), 8 * MIB);
        assert_eq!(process_retained_budget_bytes_for_mem_mib(2_048), 16 * MIB);
        assert_eq!(process_retained_budget_bytes_for_mem_mib(4_096), 32 * MIB);
        assert_eq!(process_retained_budget_bytes_for_mem_mib(8_192), 64 * MIB);
        assert_eq!(process_retained_budget_bytes_for_mem_mib(16_384), 128 * MIB);
        assert_eq!(process_retained_budget_bytes_for_mem_mib(32_768), 256 * MIB);
        assert_eq!(process_retained_budget_bytes_for_mem_mib(262_144), 256 * MIB);
    }

    #[test]
    fn error_recovery_leaves_no_poisoned_compressor_or_decompressor() {
        clear_thread_local_contexts();
        let payload = sample_ocsf_payload(32 * 1024);

        // Warm compressor then force a `compress_to_buffer` error with a 1-byte destination.
        let _ = compress(&payload, 1).unwrap();
        assert!(thread_local_compressor_info().is_some());
        let mut tiny = [0u8; 1];
        let err = compress_to_buffer(&payload, &mut tiny[..], 1);
        assert!(err.is_err(), "1-byte destination buffer must fail");
        assert!(
            thread_local_compressor_info().is_none(),
            "failed compress must drop CCtx so no open frame remains in TLS"
        );

        // Subsequent compress on the exact same thread must succeed cleanly.
        let valid = compress(&payload, 1).expect("compress after error recovery must succeed");
        assert_eq!(decompress(&valid, payload.len()).unwrap(), payload);
        assert!(has_thread_local_decompressor());

        // Force decompressor errors (corrupt frame + undersized capacity).
        assert!(decompress(b"NOT_A_VALID_ZSTD_FRAME", 1024).is_err());
        assert!(
            !has_thread_local_decompressor(),
            "failed decompress must drop DCtx from TLS"
        );
        let _ = decompress(&valid, payload.len()).unwrap();
        assert!(has_thread_local_decompressor());
        assert!(decompress(&valid, 16).is_err());
        assert!(
            !has_thread_local_decompressor(),
            "undersized capacity error must drop DCtx from TLS"
        );

        // Subsequent decompress on the same thread must succeed cleanly.
        assert_eq!(
            decompress(&valid, payload.len()).expect("decompress after error recovery"),
            payload
        );
    }

    #[test]
    fn panic_recovery_and_reentrancy_and_forged_1gib_frame_and_thread_exit_accounting() {
        // 1. Panic unwind inside pooled compressor/decompressor leaves TLS clean and decrements
        //    the global retained-byte counter accurately.
        static PANIC_BYTES: AtomicUsize = AtomicUsize::new(0);
        clear_thread_local_contexts();
        let payload = sample_ocsf_payload(32 * 1024);
        let generous = 64 * MIB;

        let comp =
            with_pooled_compressor_in(1, 4 * MIB, generous, &PANIC_BYTES, |c| c.compress(&payload))
                .unwrap();
        let dec = with_pooled_decompressor_in(generous, &PANIC_BYTES, |d| {
            d.decompress(&comp, payload.len())
        })
        .unwrap();
        assert_eq!(dec, payload);
        let cctx_bytes = thread_local_compressor_info().unwrap().1;
        let dctx_bytes = bulk_dctx_bytes();
        assert_eq!(PANIC_BYTES.load(Ordering::Acquire), cctx_bytes + dctx_bytes);

        let c_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = with_pooled_compressor_in(1, 4 * MIB, generous, &PANIC_BYTES, |_| -> io::Result<()> {
                panic!("simulated compressor panic");
            });
        }));
        assert!(c_panic.is_err());
        assert!(thread_local_compressor_info().is_none());
        assert_eq!(
            PANIC_BYTES.load(Ordering::Acquire),
            dctx_bytes,
            "compressor panic unwind must release CCtx bytes via Drop"
        );

        let d_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = with_pooled_decompressor_in(generous, &PANIC_BYTES, |_| -> io::Result<()> {
                panic!("simulated decompressor panic");
            });
        }));
        assert!(d_panic.is_err());
        assert!(!has_thread_local_decompressor());
        assert_eq!(
            PANIC_BYTES.load(Ordering::Acquire),
            0,
            "decompressor panic unwind must release DCtx bytes via Drop"
        );

        // TLS must still be cleanly reusable after both panics.
        let comp2 = compress(&payload, 1).expect("compress after panic unwind");
        assert_eq!(
            decompress(&comp2, payload.len()).expect("decompress after panic unwind"),
            payload
        );

        // 2. Re-entrancy: recursive `compress`/`decompress` while TLS `RefCell` is mutably
        //    borrowed must hit the `try_borrow_mut` one-shot fallback without panicking.
        let small = sample_ocsf_payload(4 * 1024);
        let outer_comp = with_pooled_compressor_in(1, 4 * MIB, generous, &PANIC_BYTES, |c| {
            let inner = compress(&small, 1)?;
            assert_eq!(zstd::bulk::decompress(&inner, small.len())?, small);
            c.compress(&payload)
        })
        .expect("re-entrant compress must succeed via fallback");
        assert_eq!(decompress(&outer_comp, payload.len()).unwrap(), payload);

        let small_comp = compress(&small, 1).unwrap();
        let outer_dec = with_pooled_decompressor_in(generous, &PANIC_BYTES, |d| {
            let inner = decompress(&small_comp, small.len())?;
            assert_eq!(inner, small);
            d.decompress(&outer_comp, payload.len())
        })
        .expect("re-entrant decompress must succeed via fallback");
        assert_eq!(outer_dec, payload);

        clear_thread_local_contexts();
        assert_eq!(PANIC_BYTES.load(Ordering::Acquire), 0);

        // 3. Forged Zstd frame header declaring 1 GiB uncompressed content size must be rejected
        //    by `zstd_decompress_bounded(..., 64 KiB)` without allocating 1 GiB and leave TLS
        //    `DECOMPRESSOR` empty.
        let mut forged = Vec::with_capacity(12);
        forged.extend_from_slice(&0xFD2F_B528u32.to_le_bytes()); // RFC 8878 Zstd magic
        forged.push(0xA0); // FHD: FCS_Flag=2 (4-byte FCS), Single_Segment=1, DID=0
        forged.extend_from_slice(&(1024u32 * 1024 * 1024).to_le_bytes()); // declared 1 GiB!
        forged.extend_from_slice(&[0x01, 0x00, 0x00]); // minimal empty last raw block header
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&forged).ok().flatten(),
            Some(1024 * 1024 * 1024),
            "forged test fixture must declare 1 GiB frame content size"
        );

        // Warm TLS decompressor first, then feed forged frame -> must reject & drop TLS DCtx.
        let _ = decompress(&small_comp, small.len()).unwrap();
        assert!(has_thread_local_decompressor());
        let err = crate::storage::zstd_decompress_bounded(&forged, 64 * 1024)
            .expect_err("1 GiB forged frame must be rejected against 64 KiB cap");
        assert!(
            err.to_string().contains("too small") || err.to_string().contains("I/O"),
            "unexpected forged-frame error: {err}"
        );
        assert!(
            !has_thread_local_decompressor(),
            "rejected forged frame must leave TLS DECOMPRESSOR empty"
        );

        // 4. Spawned worker thread exit triggers TLS `Drop` and decrements global counter to 0.
        static EXIT_BYTES: AtomicUsize = AtomicUsize::new(0);
        let workers = 4usize;
        let ready = Arc::new(Barrier::new(workers + 1));
        let release = Arc::new(Barrier::new(workers + 1));
        let shared_payload = Arc::new(payload);
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let p = Arc::clone(&shared_payload);
            let r = Arc::clone(&ready);
            let g = Arc::clone(&release);
            handles.push(thread::spawn(move || {
                let c = with_pooled_compressor_in(1, 4 * MIB, generous, &EXIT_BYTES, |comp| {
                    comp.compress(&p)
                })
                .unwrap();
                let d = with_pooled_decompressor_in(generous, &EXIT_BYTES, |dec| {
                    dec.decompress(&c, p.len())
                })
                .unwrap();
                assert_eq!(d, *p);
                r.wait();
                g.wait();
            }));
        }
        ready.wait();
        let active_bytes = EXIT_BYTES.load(Ordering::Acquire);
        assert!(
            active_bytes >= workers * dctx_bytes,
            "expected >= {} active retained bytes across {workers} workers, got {active_bytes}",
            workers * dctx_bytes
        );
        release.wait();
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            EXIT_BYTES.load(Ordering::Acquire),
            0,
            "global retained bytes must return to 0 once all spawned worker threads exit"
        );
    }

    #[test]
    fn multithreaded_concurrent_compression_stress() {
        let payloads: Arc<Vec<Vec<u8>>> = Arc::new(vec![
            sample_ocsf_payload(512),
            sample_ocsf_payload(16 * 1024),
            sample_ocsf_payload(64 * 1024),
            sample_ocsf_payload(128 * 1024),
        ]);
        let levels = [1, 3, 6, 1];
        let mut handles = Vec::new();
        for tid in 0..16usize {
            let payloads = Arc::clone(&payloads);
            handles.push(thread::spawn(move || {
                for iter in 0..64usize {
                    let src = &payloads[(tid + iter) % payloads.len()];
                    let lvl = levels[(tid + iter) % levels.len()];
                    let comp = compress(src, lvl).expect("concurrent pooled compress");
                    let dec = decompress(&comp, src.len()).expect("concurrent pooled decompress");
                    assert_eq!(&dec, src);
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread panicked");
        }
    }

    fn sample_realistic_ocsf_batch(target_bytes: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(target_bytes + 512);
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state
        };
        let procs = [
            "sshd",
            "curl",
            "python3",
            "nginx",
            "kubelet",
            "containerd",
            "envoy",
            "systemd",
        ];
        let users = [
            "svc-ingest",
            "deploy",
            "alice",
            "bob",
            "charlie",
            "root",
            "www-data",
            "otel",
        ];
        let mut seq = 0u64;
        while out.len() < target_bytes {
            let r1 = next_u64();
            let r2 = next_u64();
            let r3 = next_u64();
            let proc_name = procs[(r1 as usize) % procs.len()];
            let user = users[((r1 >> 8) as usize) % users.len()];
            let row = format!(
                "{{\"class_uid\":1007,\"activity_id\":1,\"status_id\":{},\"time\":{},\"metadata\":{{\"uid\":\"{:016x}{:016x}\",\"log_source\":\"sysmon_linux\",\"version\":\"1.10.0\"}},\"device\":{{\"hostname\":\"aks-node-{:03}.eastus2.internal\",\"ip\":\"10.{}.{}.{}\"}},\"actor\":{{\"user\":{{\"name\":\"{}\",\"uid\":\"u-{}\"}}}},\"process\":{{\"pid\":{},\"name\":\"{}\",\"cmd_line\":\"/usr/bin/{} --request-id={:016x} --shard={} --endpoint=https://api-{}.corp.example.com/v2/events/{:08x}\"}}}}\n",
                (r1 & 1) + 1,
                1_766_850_000_000u64 + seq * 13,
                r2,
                r3,
                r1 % 250,
                (r2 >> 16) & 0xff,
                (r2 >> 8) & 0xff,
                (r2 & 0xfe) + 1,
                user,
                r3 % 4096,
                1000 + (r1 % 60_000),
                proc_name,
                proc_name,
                r2 ^ r3,
                r3 % 64,
                (r1 >> 16) % 32,
                (r3 >> 32) as u32,
            );
            out.extend_from_slice(row.as_bytes());
            seq += 1;
        }
        out.truncate(target_bytes);
        out
    }

    #[test]
    #[ignore = "perf microbenchmark; run with cargo test -p nano-spool --release --lib storage::zstd_pool::tests::bench_16_threads_bulk_vs_pooled -- --ignored --nocapture"]
    fn bench_16_threads_bulk_vs_pooled() {
        use std::time::Instant;

        let threads = 16usize;

        for (chunk_bytes, iters_per_thread) in
            [(8 * 1024usize, 4_000usize), (64 * 1024usize, 1_000usize)]
        {
            let payload = Arc::new(sample_realistic_ocsf_batch(chunk_bytes));
            let total_ops = (threads * iters_per_thread) as f64;
            let total_mib = (threads * iters_per_thread * payload.len()) as f64 / (1024.0 * 1024.0);

            let run_mt = |f: fn(&[u8]) -> Vec<u8>| -> (f64, usize) {
                let barrier = Arc::new(Barrier::new(threads));
                let mut handles = Vec::with_capacity(threads);
                let start = Instant::now();
                for _ in 0..threads {
                    let p = Arc::clone(&payload);
                    let b = Arc::clone(&barrier);
                    handles.push(thread::spawn(move || {
                        let _ = std::hint::black_box(f(&p));
                        let mut last_len = 0usize;
                        b.wait();
                        for _ in 0..iters_per_thread {
                            let out = f(&p);
                            last_len = out.len();
                            std::hint::black_box(out);
                        }
                        last_len
                    }));
                }
                let mut sample_len = 0usize;
                for h in handles {
                    sample_len = h.join().unwrap();
                }
                (start.elapsed().as_secs_f64(), sample_len)
            };

            let (t_bulk_l3, sz_l3) = run_mt(|p| zstd::bulk::compress(p, 3).unwrap());
            let (t_pool_l3, _) = run_mt(|p| compress(p, 3).unwrap());
            let (t_bulk_l1, sz_l1) = run_mt(|p| zstd::bulk::compress(p, 1).unwrap());
            let (t_pool_l1, _) = run_mt(|p| compress(p, 1).unwrap());
            let (t_bulk_l6, sz_l6) = run_mt(|p| zstd::bulk::compress(p, 6).unwrap());
            let (t_pool_l6, _) = run_mt(|p| compress(p, 6).unwrap());

            let compressed_l1 = Arc::new(compress(&payload, 1).unwrap());
            let run_mt_dec = |f: fn(&[u8], usize) -> Vec<u8>| -> f64 {
                let barrier = Arc::new(Barrier::new(threads));
                let expected = payload.len();
                let mut handles = Vec::with_capacity(threads);
                let start = Instant::now();
                for _ in 0..threads {
                    let c = Arc::clone(&compressed_l1);
                    let b = Arc::clone(&barrier);
                    handles.push(thread::spawn(move || {
                        let _ = std::hint::black_box(f(&c, expected));
                        b.wait();
                        for _ in 0..iters_per_thread {
                            let out = f(&c, expected);
                            std::hint::black_box(out);
                        }
                    }));
                }
                for h in handles {
                    h.join().unwrap();
                }
                start.elapsed().as_secs_f64()
            };

            let t_dec_bulk = run_mt_dec(|c, cap| zstd::bulk::decompress(c, cap).unwrap());
            let t_dec_pool = run_mt_dec(|c, cap| decompress(c, cap).unwrap());

            println!(
                "\n=== 16-thread Zstd Microbenchmark ({total_ops:.0} ops, {total_mib:.1} MiB raw @ {} KiB/op) ===",
                chunk_bytes / 1024
            );
            println!(
                "bulk compress L3   : {:.3}s ({:.1} MiB/s, ratio {:.2}x, out={}B)",
                t_bulk_l3,
                total_mib / t_bulk_l3,
                payload.len() as f64 / sz_l3 as f64,
                sz_l3
            );
            println!(
                "pool compress L3   : {:.3}s ({:.1} MiB/s) -> {:.2}x vs bulk L3",
                t_pool_l3,
                total_mib / t_pool_l3,
                t_bulk_l3 / t_pool_l3
            );
            println!(
                "bulk compress L1   : {:.3}s ({:.1} MiB/s, ratio {:.2}x, out={}B)",
                t_bulk_l1,
                total_mib / t_bulk_l1,
                payload.len() as f64 / sz_l1 as f64,
                sz_l1
            );
            println!(
                "pool compress L1   : {:.3}s ({:.1} MiB/s) -> {:.2}x vs bulk L1 | {:.2}x vs bulk L3 (WAL) | {:.2}x vs bulk L6 (BHD)",
                t_pool_l1,
                total_mib / t_pool_l1,
                t_bulk_l1 / t_pool_l1,
                t_bulk_l3 / t_pool_l1,
                t_bulk_l6 / t_pool_l1
            );
            println!(
                "bulk compress L6   : {:.3}s ({:.1} MiB/s, ratio {:.2}x, out={}B)",
                t_bulk_l6,
                total_mib / t_bulk_l6,
                payload.len() as f64 / sz_l6 as f64,
                sz_l6
            );
            println!(
                "pool compress L6   : {:.3}s ({:.1} MiB/s) -> {:.2}x vs bulk L6",
                t_pool_l6,
                total_mib / t_pool_l6,
                t_bulk_l6 / t_pool_l6
            );
            println!(
                "bulk decompress L1 : {:.3}s ({:.1} MiB/s)",
                t_dec_bulk,
                total_mib / t_dec_bulk
            );
            println!(
                "pool decompress L1 : {:.3}s ({:.1} MiB/s) -> {:.2}x vs bulk decompress",
                t_dec_pool,
                total_mib / t_dec_pool,
                t_dec_bulk / t_dec_pool
            );
        }

        // Measure CCtx footprint per level on 64 KiB and 512 KiB payloads.
        let p64 = sample_realistic_ocsf_batch(64 * 1024);
        let p512 = sample_realistic_ocsf_batch(512 * 1024);
        for (label, data) in [("64KiB", p64.as_slice()), ("512KiB", p512.as_slice())] {
            for lvl in [1, 3, 6] {
                clear_thread_local_contexts();
                let _ = with_pooled_compressor_in(
                    lvl,
                    16 * MIB,
                    64 * MIB,
                    &PROCESS_RETAINED_BYTES,
                    |c| c.compress(data),
                )
                .unwrap();
                let bytes = thread_local_compressor_info().map(|(_, b)| b).unwrap_or(0);
                println!("cctx_size[{label}, level={lvl}] = {} KiB ({bytes} B)", bytes / 1024);
            }
        }
    }
}
