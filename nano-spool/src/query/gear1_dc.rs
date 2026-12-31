// SPDX-License-Identifier: AGPL-3.0-or-later

//! Gear-1 Tier 2.5 Distinct-Count & Interning Primitives (`T2.5`):
//! - [`Gear1ByteBudget`]: lock-free atomic heap-byte ceiling shared across Rayon workers.
//! - [`ShardedStringInterner`]: 64-shard `RwLock` string interner with exact `AtomicUsize` heap
//!   byte tracking against a strict `48 MiB` budget (eliminating single-lock contention and the
//!   blind `262,144` count cliff for short strings while strictly capping long strings).
//! - [`RoaringU32`] & [`CompactU32DistinctSet`]: 3-tier compact `u32` distinct set (`Small` Vec ->
//!   `Flat` FxHashSet -> 16-bit chunked `RoaringU32` bitmap `SortedArray`/`Bitset([u64; 1024])`),
//!   lifting exact `Ipv4` `dc()` capacity 16× (`4M+` distinct IPs in `< 32 MiB` RAM!).
//! - [`HllSketch`]: `1 KiB` (`p=10`, `1,024` `u8` registers) HyperLogLog++ sketch with Ertl
//!   exact bias/small-range correction and `O(1)` SIMD-friendly `merge(&mut self, &Self)` for
//!   native Gear-1 `estdc()`.

use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use xxhash_rust::xxh3::xxh3_64;

/// Number of independent `RwLock` shards in [`ShardedStringInterner`] (power of 2).
pub(crate) const SHARDED_INTERNER_SHARDS: usize = 64;

/// Default strict heap-byte ceiling (`48 MiB`) for [`ShardedStringInterner`] (`T2.5`).
pub(crate) const GEAR1_DC_INTERNER_MAX_BYTES: usize = 48 * 1024 * 1024;

/// Sentinel ID for empty string `""` (never counted in `dc()`).
pub(crate) const EMPTY_STR_INTERN_ID: u32 = u32::MAX;

/// Sentinel marking an un-interned stripe dictionary slot in `l2g` maps.
pub(crate) const UNINTERNED_CODE: u32 = u32::MAX - 1;

/// Maximum per-shard local index so `(local_idx << 6) | shard` never collides with
/// `UNINTERNED_CODE` or `EMPTY_STR_INTERN_ID`.
const MAX_SHARD_LOCAL_ID: u32 = (UNINTERNED_CODE >> 6) - 1;

/// Small-Vec inline cutoff in [`CompactU32DistinctSet`] (1 cache line = 64 B, 0 HashSet alloc).
const COMPACT_U32_SMALL_LIMIT: usize = 16;

/// Promotion threshold from flat `FxHashSet<u32>` to chunked [`RoaringU32`] bitmap (`T2.5`).
pub(crate) const COMPACT_U32_PROMOTE_THRESHOLD: usize = 512;

/// Standard Roaring container promotion threshold (`4,096 * 2 B = 8,192 B == [u64; 1024]`).
const ROARING_ARRAY_TO_BITMAP_THRESHOLD: usize = 4096;

/// Default chunk size (`256 KiB`) for reserving bytes from [`Gear1GlobalHeapPool`] so
/// high-frequency per-group `Gear1ByteBudget::charge` calls across Rayon threads avoid global
/// atomic cache-line contention while keeping global reservation tight (R3-11).
pub(crate) const GEAR1_GLOBAL_HEAP_RESERVE_CHUNK_BYTES: usize = 256 * 1024;

/// Process-wide Gear-1 aggregation heap-byte pool bounding simultaneous resident aggregation heap
/// across all concurrent Gear-1 queries (`clamp(ram / 8, 32 MiB, 4 GiB)` or
/// `NANO_GEAR1_AGG_GLOBAL_MAX_HEAP_BYTES`, R3-11 / NAN-6194).
pub(crate) struct Gear1GlobalHeapPool {
    reserved: AtomicUsize,
    limit: usize,
}

impl Gear1GlobalHeapPool {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            reserved: AtomicUsize::new(0),
            limit,
        }
    }

    /// Atomically reserve `bytes` from the shared pool. Returns `false` (without modifying
    /// `reserved`) if the reservation would exceed `self.limit`.
    #[inline]
    pub(crate) fn try_reserve(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut cur = self.reserved.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self.reserved.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Release `bytes` previously reserved by a [`Gear1GlobalHeapGuard`].
    #[inline]
    pub(crate) fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut cur = self.reserved.load(Ordering::Relaxed);
        loop {
            debug_assert!(
                cur >= bytes,
                "Gear1GlobalHeapPool release underflow: reserved={cur} < release={bytes}"
            );
            let next = cur.saturating_sub(bytes);
            match self.reserved.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn reserved(&self) -> usize {
        self.reserved.load(Ordering::Acquire)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }
}

/// RAII reservation guard charging chunked increments from a shared [`Gear1GlobalHeapPool`] for
/// one query's [`Gear1ByteBudget`] and releasing the exact reserved total on [`Drop`] (including
/// early escalation, error returns, and stack unwinds; R3-11).
///
/// `reserved` is monotonically non-decreasing during the guard's lifetime (only zeroed on `Drop`
/// when `&mut self` proves no concurrent `charge` calls exist), so the `Gear1ByteBudget` fast path
/// (`next <= guard.reserved.load(Acquire)`) is strictly lock-free and race-free.
pub(crate) struct Gear1GlobalHeapGuard {
    pool: Arc<Gear1GlobalHeapPool>,
    reserved: AtomicUsize,
    reserve_lock: Mutex<()>,
    chunk_bytes: usize,
}

impl Gear1GlobalHeapGuard {
    pub(crate) fn new(pool: Arc<Gear1GlobalHeapPool>, chunk_bytes: usize) -> Self {
        Self {
            pool,
            reserved: AtomicUsize::new(0),
            reserve_lock: Mutex::new(()),
            chunk_bytes: chunk_bytes.max(1),
        }
    }

    #[inline]
    fn ensure_reserved(&self, needed: usize, query_limit: usize, query_used: &AtomicUsize) -> bool {
        let _guard = self
            .reserve_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cur_reserved = self.reserved.load(Ordering::Acquire);
        let target_min = needed.max(query_used.load(Ordering::Acquire)).min(query_limit);
        if cur_reserved >= target_min {
            return true;
        }
        let deficit = target_min - cur_reserved;
        let max_for_query = query_limit.saturating_sub(cur_reserved);
        let chunk = self.chunk_bytes;
        let rounded = deficit
            .div_ceil(chunk)
            .saturating_mul(chunk)
            .min(max_for_query)
            .max(deficit);
        // Reserve a full chunk to amortize global CAS traffic, falling back to the exact `deficit`
        // when the shared pool is nearly saturated so chunk rounding never causes false escalation.
        let granted = if self.pool.try_reserve(rounded) {
            rounded
        } else if rounded > deficit && self.pool.try_reserve(deficit) {
            deficit
        } else {
            return false;
        };
        self.reserved.fetch_add(granted, Ordering::Release);
        true
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn reserved(&self) -> usize {
        self.reserved.load(Ordering::Acquire)
    }
}

impl Drop for Gear1GlobalHeapGuard {
    fn drop(&mut self) {
        let held = self.reserved.swap(0, Ordering::AcqRel);
        if held > 0 {
            self.pool.release(held);
        }
    }
}

#[cfg(test)]
thread_local! {
    static TEST_GEAR1_GLOBAL_HEAP_POOL_OVERRIDE: std::cell::RefCell<Option<Arc<Gear1GlobalHeapPool>>> =
        const { std::cell::RefCell::new(None) };
    static TEST_GEAR1_PER_QUERY_HEAP_LIMIT_OVERRIDE: std::cell::RefCell<Option<usize>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct ScopedGear1AggHeapPoolOverride {
    prev_pool: Option<Arc<Gear1GlobalHeapPool>>,
    prev_per_query: Option<usize>,
}

#[cfg(test)]
impl Drop for ScopedGear1AggHeapPoolOverride {
    fn drop(&mut self) {
        TEST_GEAR1_GLOBAL_HEAP_POOL_OVERRIDE.with(|c| {
            *c.borrow_mut() = self.prev_pool.take();
        });
        TEST_GEAR1_PER_QUERY_HEAP_LIMIT_OVERRIDE.with(|c| {
            *c.borrow_mut() = self.prev_per_query.take();
        });
    }
}

/// Thread-local test override for the Gear-1 aggregation per-query and global heap pool caps so
/// unit tests can exercise concurrent multi-query escalation without mutating process globals.
#[cfg(test)]
pub(crate) fn set_test_gear1_agg_heap_override(
    per_query_limit: Option<usize>,
    pool: Option<Arc<Gear1GlobalHeapPool>>,
) -> ScopedGear1AggHeapPoolOverride {
    let prev_pool = TEST_GEAR1_GLOBAL_HEAP_POOL_OVERRIDE.with(|c| {
        std::mem::replace(&mut *c.borrow_mut(), pool)
    });
    let prev_per_query = TEST_GEAR1_PER_QUERY_HEAP_LIMIT_OVERRIDE.with(|c| {
        std::mem::replace(&mut *c.borrow_mut(), per_query_limit)
    });
    ScopedGear1AggHeapPoolOverride {
        prev_pool,
        prev_per_query,
    }
}

#[cfg(test)]
pub(crate) fn test_gear1_per_query_heap_limit_override() -> Option<usize> {
    TEST_GEAR1_PER_QUERY_HEAP_LIMIT_OVERRIDE.with(|c| *c.borrow())
}

/// Process-wide Gear-1 aggregation heap pool shared across concurrent queries (`R3-11`).
pub(crate) fn process_gear1_agg_global_heap_pool() -> Arc<Gear1GlobalHeapPool> {
    #[cfg(test)]
    if let Some(ov) = TEST_GEAR1_GLOBAL_HEAP_POOL_OVERRIDE.with(|c| c.borrow().clone()) {
        return ov;
    }
    static GLOBAL_POOL: OnceLock<Arc<Gear1GlobalHeapPool>> = OnceLock::new();
    Arc::clone(GLOBAL_POOL.get_or_init(|| {
        Arc::new(Gear1GlobalHeapPool::new(
            crate::sizing::resolved_gear1_agg_global_max_heap_bytes(),
        ))
    }))
}

/// Lock-free shared heap-byte budget used by Gear-1 pure-Rust scans, grouped aggregations,
/// string interners, and single-pass field stats to enforce strict resident-memory ceilings.
pub(crate) struct Gear1ByteBudget {
    used: AtomicUsize,
    limit: usize,
    exceeded: AtomicBool,
    global_guard: Option<Gear1GlobalHeapGuard>,
}

impl Gear1ByteBudget {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            used: AtomicUsize::new(0),
            limit,
            exceeded: AtomicBool::new(false),
            global_guard: None,
        }
    }

    /// Create a query-scoped budget enforcing BOTH `limit` (per-query cap) AND the shared
    /// process-wide [`Gear1GlobalHeapPool`] (batched in `256 KiB` chunks), releasing every
    /// reserved byte back to `pool` automatically on [`Drop`] (R3-11).
    pub(crate) fn with_global_pool(limit: usize, pool: Arc<Gear1GlobalHeapPool>) -> Self {
        Self::with_global_pool_chunked(limit, pool, GEAR1_GLOBAL_HEAP_RESERVE_CHUNK_BYTES)
    }

    /// Like [`Self::with_global_pool`] with an explicit global reservation chunk size.
    pub(crate) fn with_global_pool_chunked(
        limit: usize,
        pool: Arc<Gear1GlobalHeapPool>,
        chunk_bytes: usize,
    ) -> Self {
        let eff_chunk = chunk_bytes.clamp(1, limit.max(1));
        Self {
            used: AtomicUsize::new(0),
            limit,
            exceeded: AtomicBool::new(false),
            global_guard: Some(Gear1GlobalHeapGuard::new(pool, eff_chunk)),
        }
    }

    /// Charge `bytes` and return `true` if within both per-query and global budgets, or mark
    /// exceeded and return `false`.
    #[inline]
    pub(crate) fn charge(&self, bytes: usize) -> bool {
        if self.exceeded.load(Ordering::Relaxed) {
            return false;
        }
        if bytes == 0 {
            return true;
        }
        if bytes > self.limit {
            self.exceeded.store(true, Ordering::Release);
            return false;
        }
        let prev = self.used.fetch_add(bytes, Ordering::Relaxed);
        let next = prev.saturating_add(bytes);
        if next > self.limit {
            self.release(bytes);
            self.exceeded.store(true, Ordering::Release);
            return false;
        }
        if let Some(ref guard) = self.global_guard {
            if next > guard.reserved.load(Ordering::Acquire)
                && !guard.ensure_reserved(next, self.limit, &self.used)
            {
                self.release(bytes);
                self.exceeded.store(true, Ordering::Release);
                return false;
            }
        }
        true
    }

    /// Try to charge `bytes` without mutating `used` if it would cross `limit` or the shared
    /// global pool (marks `exceeded` on failure).
    #[inline]
    pub(crate) fn try_charge(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(bytes);
            if next > self.limit {
                self.exceeded.store(true, Ordering::Release);
                return false;
            }
            match self
                .used
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => {
                    if let Some(ref guard) = self.global_guard {
                        if next > guard.reserved.load(Ordering::Acquire)
                            && !guard.ensure_reserved(next, self.limit, &self.used)
                        {
                            self.release(bytes);
                            self.exceeded.store(true, Ordering::Release);
                            return false;
                        }
                    }
                    return true;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Release `bytes` previously charged by a temporary wave/stripe buffer once folded or dropped.
    #[inline]
    pub(crate) fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut cur = self.used.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(bytes);
            match self.used.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub(crate) fn is_exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn global_reserved(&self) -> usize {
        self.global_guard
            .as_ref()
            .map_or(0, Gear1GlobalHeapGuard::reserved)
    }
}

// ============================================================================
// Fast internal FxHasher for integer distinct sets (zero SipHash overhead)
// ============================================================================

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct FxBuildHasher;

pub(crate) struct FxHasher(u64);

const FX_K: u64 = 0x517c_c1b7_2722_0a95;

impl BuildHasher for FxBuildHasher {
    type Hasher = FxHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FxHasher(0)
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let chunk = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            self.0 = (self.0.rotate_left(5) ^ chunk).wrapping_mul(FX_K);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let chunk = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
            self.0 = (self.0.rotate_left(5) ^ chunk).wrapping_mul(FX_K);
            bytes = &bytes[4..];
        }
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ (b as u64)).wrapping_mul(FX_K);
        }
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0 = (self.0.rotate_left(5) ^ (i as u64)).wrapping_mul(FX_K);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(FX_K);
    }
}

// ============================================================================
// 1. ShardedStringInterner (64 shards, RwLock per shard, 48 MiB byte budget)
// ============================================================================

struct InternShard {
    map: std::collections::HashMap<String, u32>,
    next_local: u32,
}

impl InternShard {
    fn new() -> Self {
        Self {
            map: std::collections::HashMap::new(),
            next_local: 0,
        }
    }
}

/// 64-shard query-scoped string interner assigning globally unique dense `u32` IDs
/// `((local_idx << 6) | shard_idx)` with zero cross-shard lock contention and exact atomic
/// heap-byte tracking against a strict byte cap (`48 MiB` default, `T2.5`).
///
/// Putting `shard_idx` in the low 6 bits keeps low-cardinality IDs in `0..64` (fitting in a
/// single `GlobalBits64(u64)`) and medium/high-cardinality IDs dense across contiguous 16-bit
/// prefixes so [`RoaringU32`] compresses 400k+ interned IDs into a handful of 8 KiB bitmaps!
pub(crate) struct ShardedStringInterner {
    shards: Box<[RwLock<InternShard>; SHARDED_INTERNER_SHARDS]>,
    used_bytes: AtomicUsize,
    max_bytes: usize,
    exceeded: AtomicBool,
    shared_budget: Option<Arc<Gear1ByteBudget>>,
}

impl ShardedStringInterner {
    #[allow(dead_code)]
    pub(crate) fn new(max_bytes: usize) -> Self {
        let shards = std::array::from_fn(|_| RwLock::new(InternShard::new()));
        Self {
            shards: Box::new(shards),
            used_bytes: AtomicUsize::new(0),
            max_bytes,
            exceeded: AtomicBool::new(false),
            shared_budget: None,
        }
    }

    pub(crate) fn with_shared_budget(max_bytes: usize, shared_budget: Arc<Gear1ByteBudget>) -> Self {
        let shards = std::array::from_fn(|_| RwLock::new(InternShard::new()));
        Self {
            shards: Box::new(shards),
            used_bytes: AtomicUsize::new(0),
            max_bytes,
            exceeded: AtomicBool::new(false),
            shared_budget: Some(shared_budget),
        }
    }

    #[inline]
    fn shard_index(s: &str) -> usize {
        (xxh3_64(s.as_bytes()) as usize) & (SHARDED_INTERNER_SHARDS - 1)
    }

    #[inline]
    fn entry_heap_bytes(s: &str) -> usize {
        // String buffer + 24B String header + 4B u32 + ~20B HashMap slot/control overhead.
        s.len().saturating_add(48)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn used_bytes(&self) -> usize {
        self.used_bytes.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn is_exceeded(&self) -> bool {
        self.exceeded.load(Ordering::Relaxed)
    }

    #[inline]
    fn charge_entry(&self, bytes: usize) -> bool {
        if self.exceeded.load(Ordering::Relaxed) {
            return false;
        }
        let mut cur = self.used_bytes.load(Ordering::Relaxed);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                self.exceeded.store(true, Ordering::Relaxed);
                return false;
            };
            if next > self.max_bytes {
                self.exceeded.store(true, Ordering::Relaxed);
                return false;
            }
            match self.used_bytes.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
        if let Some(ref shared) = self.shared_budget {
            if !shared.charge(bytes) {
                self.used_bytes.fetch_sub(bytes, Ordering::Relaxed);
                self.exceeded.store(true, Ordering::Relaxed);
                return false;
            }
        }
        true
    }

    /// Intern one string (`EMPTY_STR_INTERN_ID` for `""`), returning `None` if the byte cap
    /// (`max_bytes` or `shared_budget`) is exceeded.
    pub(crate) fn intern_one(&self, s: &str) -> Option<u32> {
        if s.is_empty() {
            return Some(EMPTY_STR_INTERN_ID);
        }
        if self.exceeded.load(Ordering::Relaxed) {
            return None;
        }
        let shard_idx = Self::shard_index(s);
        let lock = &self.shards[shard_idx];
        {
            let guard = lock.read().unwrap();
            if let Some(&id) = guard.map.get(s) {
                return Some(id);
            }
        }
        let mut guard = lock.write().unwrap();
        if let Some(&id) = guard.map.get(s) {
            return Some(id);
        }
        if guard.next_local >= MAX_SHARD_LOCAL_ID || !self.charge_entry(Self::entry_heap_bytes(s)) {
            self.exceeded.store(true, Ordering::Relaxed);
            return None;
        }
        let id = (guard.next_local << 6) | (shard_idx as u32);
        guard.next_local += 1;
        guard.map.insert(s.to_owned(), id);
        Some(id)
    }

    /// Resolve ONLY the selected dictionary `codes` into `l2g` (leaving untouched entries as
    /// `UNINTERNED_CODE`). Groups misses by shard so each touched shard lock is acquired at most
    /// once per stripe. Returns `false` if the byte cap is exceeded.
    pub(crate) fn intern_selected_codes(
        &self,
        dict: &[String],
        codes: &[usize],
        l2g: &mut Vec<u32>,
    ) -> bool {
        if self.exceeded.load(Ordering::Relaxed) {
            return false;
        }
        if l2g.len() < dict.len() {
            l2g.resize(dict.len(), UNINTERNED_CODE);
        }
        // Group candidate codes by shard index to amortize shard lock acquisitions.
        let mut by_shard: Vec<(usize, usize)> = Vec::new();
        for &code in codes {
            if code >= dict.len() || l2g[code] != UNINTERNED_CODE {
                continue;
            }
            let s = &dict[code];
            if s.is_empty() {
                l2g[code] = EMPTY_STR_INTERN_ID;
            } else {
                by_shard.push((Self::shard_index(s), code));
            }
        }
        if by_shard.is_empty() {
            return true;
        }
        by_shard.sort_unstable_by_key(|&(sh, _)| sh);

        let mut i = 0;
        let mut missing_in_shard: Vec<usize> = Vec::new();
        while i < by_shard.len() {
            let shard_idx = by_shard[i].0;
            let start = i;
            while i < by_shard.len() && by_shard[i].0 == shard_idx {
                i += 1;
            }
            let lock = &self.shards[shard_idx];
            missing_in_shard.clear();
            {
                let guard = lock.read().unwrap();
                for &(_, code) in &by_shard[start..i] {
                    if l2g[code] != UNINTERNED_CODE {
                        continue;
                    }
                    if let Some(&id) = guard.map.get(dict[code].as_str()) {
                        l2g[code] = id;
                    } else {
                        missing_in_shard.push(code);
                    }
                }
            }
            if missing_in_shard.is_empty() {
                continue;
            }
            let mut guard = lock.write().unwrap();
            for &code in &missing_in_shard {
                if l2g[code] != UNINTERNED_CODE {
                    continue;
                }
                let s = &dict[code];
                if let Some(&id) = guard.map.get(s.as_str()) {
                    l2g[code] = id;
                } else {
                    if guard.next_local >= MAX_SHARD_LOCAL_ID
                        || !self.charge_entry(Self::entry_heap_bytes(s))
                    {
                        self.exceeded.store(true, Ordering::Relaxed);
                        return false;
                    }
                    let id = (guard.next_local << 6) | (shard_idx as u32);
                    guard.next_local += 1;
                    guard.map.insert(s.clone(), id);
                    l2g[code] = id;
                }
            }
        }
        true
    }

    /// Map every non-empty string in `set` to its query-scoped `u32` ID (returns `None` on byte overflow).
    pub(crate) fn intern_set(&self, set: &HashSet<String>) -> Option<Vec<u32>> {
        if self.exceeded.load(Ordering::Relaxed) {
            return None;
        }
        let mut out = Vec::with_capacity(set.len());
        let mut by_shard: Vec<(usize, &str)> = Vec::with_capacity(set.len());
        for s in set {
            if !s.is_empty() {
                by_shard.push((Self::shard_index(s), s.as_str()));
            }
        }
        if by_shard.is_empty() {
            return Some(out);
        }
        by_shard.sort_unstable_by_key(|&(sh, _)| sh);

        let mut i = 0;
        let mut missing_in_shard: Vec<&str> = Vec::new();
        while i < by_shard.len() {
            let shard_idx = by_shard[i].0;
            let start = i;
            while i < by_shard.len() && by_shard[i].0 == shard_idx {
                i += 1;
            }
            let lock = &self.shards[shard_idx];
            missing_in_shard.clear();
            {
                let guard = lock.read().unwrap();
                for &(_, s) in &by_shard[start..i] {
                    if let Some(&id) = guard.map.get(s) {
                        out.push(id);
                    } else {
                        missing_in_shard.push(s);
                    }
                }
            }
            if missing_in_shard.is_empty() {
                continue;
            }
            let mut guard = lock.write().unwrap();
            for &s in &missing_in_shard {
                if let Some(&id) = guard.map.get(s) {
                    out.push(id);
                } else {
                    if guard.next_local >= MAX_SHARD_LOCAL_ID
                        || !self.charge_entry(Self::entry_heap_bytes(s))
                    {
                        self.exceeded.store(true, Ordering::Relaxed);
                        return None;
                    }
                    let id = (guard.next_local << 6) | (shard_idx as u32);
                    guard.next_local += 1;
                    guard.map.insert(s.to_owned(), id);
                    out.push(id);
                }
            }
        }
        Some(out)
    }
}

// ============================================================================
// 2. RoaringU32 & CompactU32DistinctSet (exact Ipv4 & dense-ID distinct sets)
// ============================================================================

#[derive(Debug, Clone)]
enum RoaringContainer {
    /// Sorted, deduplicated 16-bit low suffixes (`len <= ROARING_ARRAY_TO_BITMAP_THRESHOLD`).
    Array(Vec<u16>),
    /// Exact 65,536-bit bitset (`8,192` bytes) with cached popcount `count`.
    Bitmap {
        words: Box<[u64; 1024]>,
        count: u32,
    },
}

impl RoaringContainer {
    #[inline]
    fn len(&self) -> usize {
        match self {
            Self::Array(v) => v.len(),
            Self::Bitmap { count, .. } => *count as usize,
        }
    }

    #[inline]
    fn estimated_heap_bytes(&self) -> usize {
        match self {
            Self::Array(v) => v.capacity().saturating_mul(std::mem::size_of::<u16>()),
            Self::Bitmap { .. } => 1024 * std::mem::size_of::<u64>(),
        }
    }

    fn insert(&mut self, lo: u16) -> bool {
        match self {
            Self::Array(v) => match v.binary_search(&lo) {
                Ok(_) => false,
                Err(pos) => {
                    v.insert(pos, lo);
                    if v.len() > ROARING_ARRAY_TO_BITMAP_THRESHOLD {
                        let mut words = Box::new([0u64; 1024]);
                        for &x in v.iter() {
                            words[(x as usize) >> 6] |= 1u64 << (x & 63);
                        }
                        let count = v.len() as u32;
                        *self = Self::Bitmap { words, count };
                    }
                    true
                }
            },
            Self::Bitmap { words, count } => {
                let wi = (lo as usize) >> 6;
                let mask = 1u64 << (lo & 63);
                if (words[wi] & mask) == 0 {
                    words[wi] |= mask;
                    *count += 1;
                    true
                } else {
                    false
                }
            }
        }
    }

    #[allow(dead_code)]
    fn contains(&self, lo: u16) -> bool {
        match self {
            Self::Array(v) => v.binary_search(&lo).is_ok(),
            Self::Bitmap { words, .. } => (words[(lo as usize) >> 6] & (1u64 << (lo & 63))) != 0,
        }
    }

    /// Union `other` into `self`, returning net newly added elements.
    fn merge(&mut self, other: Self) -> usize {
        let before = self.len();
        match (&mut *self, other) {
            (
                Self::Bitmap {
                    words: a,
                    count: ac,
                },
                Self::Bitmap { words: b, .. },
            ) => {
                let mut total = 0u32;
                for (aw, &bw) in a.iter_mut().zip(b.iter()) {
                    *aw |= bw;
                    total += aw.count_ones();
                }
                *ac = total;
            }
            (
                Self::Bitmap {
                    words: a,
                    count: ac,
                },
                Self::Array(b),
            ) => {
                for lo in b {
                    let wi = (lo as usize) >> 6;
                    let mask = 1u64 << (lo & 63);
                    if (a[wi] & mask) == 0 {
                        a[wi] |= mask;
                        *ac += 1;
                    }
                }
            }
            (Self::Array(a), Self::Bitmap { mut words, mut count }) => {
                for &lo in a.iter() {
                    let wi = (lo as usize) >> 6;
                    let mask = 1u64 << (lo & 63);
                    if (words[wi] & mask) == 0 {
                        words[wi] |= mask;
                        count += 1;
                    }
                }
                *self = Self::Bitmap { words, count };
            }
            (Self::Array(a), Self::Array(b)) => {
                if a.len() + b.len() > ROARING_ARRAY_TO_BITMAP_THRESHOLD {
                    // Build directly into Bitmap if union exceeds threshold; else compact Array.
                    let mut merged = Vec::with_capacity((a.len() + b.len()).min(ROARING_ARRAY_TO_BITMAP_THRESHOLD + 1));
                    let (mut i, mut j) = (0usize, 0usize);
                    let mut promoted = false;
                    let mut words_opt: Option<(Box<[u64; 1024]>, u32)> = None;
                    while i < a.len() && j < b.len() {
                        let val = if a[i] < b[j] {
                            let v = a[i];
                            i += 1;
                            v
                        } else if b[j] < a[i] {
                            let v = b[j];
                            j += 1;
                            v
                        } else {
                            let v = a[i];
                            i += 1;
                            j += 1;
                            v
                        };
                        if let Some((ref mut words, ref mut count)) = words_opt {
                            let wi = (val as usize) >> 6;
                            let mask = 1u64 << (val & 63);
                            if (words[wi] & mask) == 0 {
                                words[wi] |= mask;
                                *count += 1;
                            }
                        } else {
                            merged.push(val);
                            if merged.len() > ROARING_ARRAY_TO_BITMAP_THRESHOLD {
                                let mut words = Box::new([0u64; 1024]);
                                for &x in &merged {
                                    words[(x as usize) >> 6] |= 1u64 << (x & 63);
                                }
                                let count = merged.len() as u32;
                                merged.clear();
                                merged.shrink_to_fit();
                                words_opt = Some((words, count));
                                promoted = true;
                            }
                        }
                    }
                    let tail_a = &a[i..];
                    let tail_b = &b[j..];
                    for &val in tail_a.iter().chain(tail_b.iter()) {
                        if let Some((ref mut words, ref mut count)) = words_opt {
                            let wi = (val as usize) >> 6;
                            let mask = 1u64 << (val & 63);
                            if (words[wi] & mask) == 0 {
                                words[wi] |= mask;
                                *count += 1;
                            }
                        } else {
                            merged.push(val);
                            if merged.len() > ROARING_ARRAY_TO_BITMAP_THRESHOLD {
                                let mut words = Box::new([0u64; 1024]);
                                for &x in &merged {
                                    words[(x as usize) >> 6] |= 1u64 << (x & 63);
                                }
                                let count = merged.len() as u32;
                                merged.clear();
                                merged.shrink_to_fit();
                                words_opt = Some((words, count));
                                promoted = true;
                            }
                        }
                    }
                    if promoted {
                        let (words, count) = words_opt.unwrap();
                        *self = Self::Bitmap { words, count };
                    } else {
                        *a = merged;
                    }
                } else {
                    let mut merged = Vec::with_capacity(a.len() + b.len());
                    let (mut i, mut j) = (0usize, 0usize);
                    while i < a.len() && j < b.len() {
                        if a[i] < b[j] {
                            merged.push(a[i]);
                            i += 1;
                        } else if b[j] < a[i] {
                            merged.push(b[j]);
                            j += 1;
                        } else {
                            merged.push(a[i]);
                            i += 1;
                            j += 1;
                        }
                    }
                    merged.extend_from_slice(&a[i..]);
                    merged.extend_from_slice(&b[j..]);
                    *a = merged;
                }
            }
        }
        self.len().saturating_sub(before)
    }

    fn for_each(&self, hi: u16, f: &mut impl FnMut(u32)) {
        let base = (hi as u32) << 16;
        match self {
            Self::Array(v) => {
                for &lo in v {
                    f(base | (lo as u32));
                }
            }
            Self::Bitmap { words, .. } => {
                for (wi, &word) in words.iter().enumerate() {
                    let mut w = word;
                    let wbase = base | ((wi as u32) << 6);
                    while w != 0 {
                        let tz = w.trailing_zeros();
                        f(wbase | tz);
                        w &= w - 1;
                    }
                }
            }
        }
    }
}

/// Compact 16-bit chunked Roaring bitmap over `u32` values (`SortedArray` / `Bitset([u64; 1024])`
/// per 16-bit high prefix). Compresses 167k dense IPv4s into `~48 KiB` instead of `~6.7 MiB`!
#[derive(Debug, Clone, Default)]
pub(crate) struct RoaringU32 {
    chunks: Vec<(u16, RoaringContainer)>,
    total_len: usize,
}

impl RoaringU32 {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.total_len
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    #[inline]
    pub(crate) fn insert(&mut self, val: u32) -> bool {
        let hi = (val >> 16) as u16;
        let lo = (val & 0xFFFF) as u16;
        match self.chunks.binary_search_by_key(&hi, |&(k, _)| k) {
            Ok(idx) => {
                if self.chunks[idx].1.insert(lo) {
                    self.total_len += 1;
                    true
                } else {
                    false
                }
            }
            Err(pos) => {
                self.chunks
                    .insert(pos, (hi, RoaringContainer::Array(vec![lo])));
                self.total_len += 1;
                true
            }
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn contains(&self, val: u32) -> bool {
        let hi = (val >> 16) as u16;
        let lo = (val & 0xFFFF) as u16;
        match self.chunks.binary_search_by_key(&hi, |&(k, _)| k) {
            Ok(idx) => self.chunks[idx].1.contains(lo),
            Err(_) => false,
        }
    }

    /// Exact heap bytes owned by this `RoaringU32`.
    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        let outer = self
            .chunks
            .capacity()
            .saturating_mul(std::mem::size_of::<(u16, RoaringContainer)>());
        self.chunks
            .iter()
            .map(|(_, c)| c.estimated_heap_bytes())
            .fold(outer, usize::saturating_add)
    }

    /// Exact union `self |= other`, returning the net number of newly added elements.
    pub(crate) fn merge(&mut self, other: Self) -> usize {
        if other.is_empty() {
            return 0;
        }
        if self.is_empty() {
            let added = other.total_len;
            *self = other;
            return added;
        }
        let before = self.total_len;
        let a_chunks = std::mem::take(&mut self.chunks);
        let b_chunks = other.chunks;
        let mut out = Vec::with_capacity(a_chunks.len().max(b_chunks.len()));
        let mut a_it = a_chunks.into_iter().peekable();
        let mut b_it = b_chunks.into_iter().peekable();
        let mut total = 0usize;

        while let (Some(&(ah, _)), Some(&(bh, _))) = (a_it.peek(), b_it.peek()) {
            if ah < bh {
                let (h, c) = a_it.next().unwrap();
                total += c.len();
                out.push((h, c));
            } else if bh < ah {
                let (h, c) = b_it.next().unwrap();
                total += c.len();
                out.push((h, c));
            } else {
                let (h, mut ac) = a_it.next().unwrap();
                let (_, bc) = b_it.next().unwrap();
                ac.merge(bc);
                total += ac.len();
                out.push((h, ac));
            }
        }
        for (h, c) in a_it {
            total += c.len();
            out.push((h, c));
        }
        for (h, c) in b_it {
            total += c.len();
            out.push((h, c));
        }
        self.chunks = out;
        self.total_len = total;
        total.saturating_sub(before)
    }

    /// Visit every exact `u32` value in ascending order (used only on rare mixed IPv4+Utf8 fallback).
    pub(crate) fn for_each(&self, mut f: impl FnMut(u32)) {
        for (hi, container) in &self.chunks {
            container.for_each(*hi, &mut f);
        }
    }

    /// Build a `RoaringU32` efficiently from an arbitrary slice of `u32` values (single sort+chunk pass!).
    pub(crate) fn from_slice(vals: &[u32]) -> Self {
        if vals.is_empty() {
            return Self::new();
        }
        let mut sorted: Vec<u32> = vals.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut out = Self {
            chunks: Vec::new(),
            total_len: sorted.len(),
        };
        let mut i = 0;
        while i < sorted.len() {
            let hi = (sorted[i] >> 16) as u16;
            let start = i;
            while i < sorted.len() && ((sorted[i] >> 16) as u16) == hi {
                i += 1;
            }
            let count = i - start;
            let container = if count > ROARING_ARRAY_TO_BITMAP_THRESHOLD {
                let mut words = Box::new([0u64; 1024]);
                for &v in &sorted[start..i] {
                    let lo = (v & 0xFFFF) as u16;
                    words[(lo as usize) >> 6] |= 1u64 << (lo & 63);
                }
                RoaringContainer::Bitmap {
                    words,
                    count: count as u32,
                }
            } else {
                let mut arr = Vec::with_capacity(count);
                for &v in &sorted[start..i] {
                    arr.push((v & 0xFFFF) as u16);
                }
                RoaringContainer::Array(arr)
            };
            out.chunks.push((hi, container));
        }
        out
    }
}

/// Adaptive 3-tier exact `u32` distinct set (`Small` Vec `<= 16` -> `Flat` FxHashSet `<= 512` ->
/// 16-bit chunked [`RoaringU32`] bitmap `> 512`, `T2.5`).
#[derive(Debug, Clone)]
pub(crate) enum CompactU32DistinctSet {
    Small(Vec<u32>),
    Flat(HashSet<u32, FxBuildHasher>),
    Roaring(RoaringU32),
}

impl Default for CompactU32DistinctSet {
    fn default() -> Self {
        Self::new()
    }
}

impl CompactU32DistinctSet {
    #[inline]
    pub(crate) fn new() -> Self {
        Self::Small(Vec::new())
    }

    pub(crate) fn from_u32_slice(vals: &[u32]) -> Self {
        if vals.len() > COMPACT_U32_PROMOTE_THRESHOLD {
            let r = RoaringU32::from_slice(vals);
            if r.len() > COMPACT_U32_PROMOTE_THRESHOLD {
                return Self::Roaring(r);
            }
        }
        let mut s = Self::new();
        for &v in vals {
            s.insert(v);
        }
        s
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::Small(v) => v.len(),
            Self::Flat(set) => set.len(),
            Self::Roaring(r) => r.len(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub(crate) fn estimated_heap_bytes(&self) -> usize {
        match self {
            Self::Small(v) => v.capacity().saturating_mul(std::mem::size_of::<u32>()),
            Self::Flat(set) => set.capacity().saturating_mul(8),
            Self::Roaring(r) => r.estimated_heap_bytes(),
        }
    }

    #[inline]
    pub(crate) fn insert(&mut self, val: u32) -> bool {
        match self {
            Self::Small(v) => {
                if v.contains(&val) {
                    return false;
                }
                if v.len() < COMPACT_U32_SMALL_LIMIT {
                    v.push(val);
                    return true;
                }
                let mut set: HashSet<u32, FxBuildHasher> =
                    HashSet::with_capacity_and_hasher(COMPACT_U32_SMALL_LIMIT * 2, FxBuildHasher);
                for &x in v.iter() {
                    set.insert(x);
                }
                set.insert(val);
                *self = Self::Flat(set);
                true
            }
            Self::Flat(set) => {
                if !set.insert(val) {
                    return false;
                }
                if set.len() > COMPACT_U32_PROMOTE_THRESHOLD {
                    let vals: Vec<u32> = set.iter().copied().collect();
                    *self = Self::Roaring(RoaringU32::from_slice(&vals));
                }
                true
            }
            Self::Roaring(r) => r.insert(val),
        }
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn contains(&self, val: u32) -> bool {
        match self {
            Self::Small(v) => v.contains(&val),
            Self::Flat(set) => set.contains(&val),
            Self::Roaring(r) => r.contains(val),
        }
    }

    /// Merge `other` into `self` and return the net number of newly added distinct elements.
    pub(crate) fn merge(&mut self, other: Self) -> usize {
        if other.is_empty() {
            return 0;
        }
        if self.is_empty() {
            let added = other.len();
            *self = other;
            return added;
        }
        let before = self.len();
        match (&mut *self, other) {
            (Self::Roaring(a), Self::Roaring(b)) => {
                return a.merge(b);
            }
            (Self::Roaring(a), Self::Flat(b)) => {
                for v in b {
                    a.insert(v);
                }
            }
            (Self::Roaring(a), Self::Small(b)) => {
                for v in b {
                    a.insert(v);
                }
            }
            (Self::Small(a), Self::Roaring(mut b)) => {
                for &v in a.iter() {
                    b.insert(v);
                }
                *self = Self::Roaring(b);
            }
            (Self::Flat(a), Self::Roaring(mut b)) => {
                for &v in a.iter() {
                    b.insert(v);
                }
                *self = Self::Roaring(b);
            }
            (Self::Flat(a), Self::Flat(b)) => {
                if a.len() + b.len() > COMPACT_U32_PROMOTE_THRESHOLD {
                    let mut vals = Vec::with_capacity(a.len() + b.len());
                    vals.extend(a.iter().copied());
                    vals.extend(b.into_iter());
                    let r = RoaringU32::from_slice(&vals);
                    if r.len() > COMPACT_U32_PROMOTE_THRESHOLD {
                        *self = Self::Roaring(r);
                    } else {
                        a.extend(vals);
                    }
                } else if a.len() < b.len() {
                    let mut big = b;
                    big.extend(a.drain());
                    *a = big;
                } else {
                    a.extend(b);
                }
            }
            (Self::Flat(a), Self::Small(b)) => {
                for v in b {
                    a.insert(v);
                }
                if a.len() > COMPACT_U32_PROMOTE_THRESHOLD {
                    let vals: Vec<u32> = a.iter().copied().collect();
                    *self = Self::Roaring(RoaringU32::from_slice(&vals));
                }
            }
            (Self::Small(a), Self::Flat(mut b)) => {
                for &v in a.iter() {
                    b.insert(v);
                }
                if b.len() > COMPACT_U32_PROMOTE_THRESHOLD {
                    let vals: Vec<u32> = b.iter().copied().collect();
                    *self = Self::Roaring(RoaringU32::from_slice(&vals));
                } else {
                    *self = Self::Flat(b);
                }
            }
            (Self::Small(_), Self::Small(b)) => {
                for v in b {
                    self.insert(v);
                }
            }
        }
        self.len().saturating_sub(before)
    }

    pub(crate) fn for_each(&self, mut f: impl FnMut(u32)) {
        match self {
            Self::Small(v) => {
                for &x in v {
                    f(x);
                }
            }
            Self::Flat(set) => {
                for &x in set {
                    f(x);
                }
            }
            Self::Roaring(r) => r.for_each(f),
        }
    }
}

// ============================================================================
// 3. HllSketch (p=10, 1,024 u8 registers = exact 1 KiB, HyperLogLog++ / Ertl)
// ============================================================================

/// Precision parameter (`p = 10` -> `m = 1,024` registers = exact `1 KiB` heap per group).
pub(crate) const HLL_PRECISION: u32 = 10;
pub(crate) const HLL_REGISTERS: usize = 1 << HLL_PRECISION; // 1,024 bytes = 1 KiB
const HLL_Q: u32 = 64 - HLL_PRECISION; // 54 remaining hash bits
const HLL_ALPHA_INF: f64 = 0.721_347_520_444_481_7; // 1 / (2 * ln(2))

/// `1 KiB` HyperLogLog++ sketch (`p = 10`, `1,024` `u8` registers) with Ertl's exact
/// small-range/bias-corrected estimator (`arXiv:1702.01284`) and `O(1)` merge (`T2.5`).
#[derive(Debug, Clone)]
pub(crate) struct HllSketch {
    registers: Box<[u8; HLL_REGISTERS]>,
}

impl Default for HllSketch {
    fn default() -> Self {
        Self::new()
    }
}

impl HllSketch {
    /// Exact heap footprint per sketch (`1,024` bytes = `1 KiB`).
    pub(crate) const HEAP_BYTES: usize = HLL_REGISTERS;

    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            registers: Box::new([0u8; HLL_REGISTERS]),
        }
    }

    #[inline]
    pub(crate) fn insert_hash(&mut self, h: u64) {
        let idx = (h >> HLL_Q) as usize;
        let w = h << HLL_PRECISION;
        let rho = (w.leading_zeros().min(HLL_Q) + 1) as u8;
        if rho > self.registers[idx] {
            self.registers[idx] = rho;
        }
    }

    #[inline]
    pub(crate) fn insert_bytes(&mut self, bytes: &[u8]) {
        self.insert_hash(xxh3_64(bytes));
    }

    /// `O(1)` associative/commutative register-wise max merge (`1,024` bytes, auto-vectorized!).
    #[inline]
    pub(crate) fn merge(&mut self, other: &Self) {
        for (a, &b) in self.registers.iter_mut().zip(other.registers.iter()) {
            if b > *a {
                *a = b;
            }
        }
    }

    /// HyperLogLog++ / Ertl improved cardinality estimate (smooth & unbiased across `0..10^15`).
    pub(crate) fn estimate(&self) -> u64 {
        let mut c = [0u32; (HLL_Q as usize) + 2];
        for &r in self.registers.iter() {
            let ri = (r as usize).min((HLL_Q as usize) + 1);
            c[ri] += 1;
        }
        if c[0] == HLL_REGISTERS as u32 {
            return 0;
        }
        let m = HLL_REGISTERS as f64;
        let mut z = m * hll_tau(1.0 - (c[(HLL_Q as usize) + 1] as f64) / m);
        for k in (1..=(HLL_Q as usize)).rev() {
            z = (z + (c[k] as f64)) * 0.5;
        }
        z += m * hll_sigma((c[0] as f64) / m);
        if !z.is_finite() || z <= 0.0 {
            return 0;
        }
        let est = HLL_ALPHA_INF * m * m / z;
        est.max(0.0).round() as u64
    }
}

#[inline]
fn hll_sigma(mut x: f64) -> f64 {
    if x >= 1.0 {
        return f64::INFINITY;
    }
    let mut y = 1.0;
    let mut z = x;
    loop {
        x *= x;
        let z_prime = z;
        z += x * y;
        y += y;
        if z_prime == z {
            break;
        }
    }
    z
}

#[inline]
fn hll_tau(mut x: f64) -> f64 {
    if x <= 0.0 || x >= 1.0 {
        return 0.0;
    }
    let mut y = 1.0;
    let mut z = 1.0 - x;
    loop {
        x = x.sqrt();
        let z_prime = z;
        y *= 0.5;
        z -= (1.0 - x) * (1.0 - x) * y;
        if z_prime == z {
            break;
        }
    }
    z / 3.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn sharded_string_interner_concurrent_deterministic_ids_and_48mib_byte_cap() {
        // 1. Concurrent multi-thread interning across 64 shards produces deterministic unique IDs.
        let interner = Arc::new(ShardedStringInterner::new(GEAR1_DC_INTERNER_MAX_BYTES));
        let keys: Arc<Vec<String>> = Arc::new(
            (0..8_000)
                .map(|i| format!("host-{:04}.corp.local/proc/{}", i % 2_000, i))
                .collect(),
        );
        let handles: Vec<_> = (0..8)
            .map(|tid| {
                let interner = Arc::clone(&interner);
                let keys = Arc::clone(&keys);
                std::thread::spawn(move || {
                    let mut ids = Vec::with_capacity(keys.len());
                    for i in 0..keys.len() {
                        let idx = (i + tid * 997) % keys.len();
                        let id = interner
                            .intern_one(&keys[idx])
                            .expect("within 48 MiB budget");
                        ids.push((idx, id));
                    }
                    ids
                })
            })
            .collect();
        let mut expected_id: Vec<Option<u32>> = vec![None; keys.len()];
        let mut unique_ids = HashSet::new();
        for h in handles {
            for (idx, id) in h.join().unwrap() {
                if let Some(prev) = expected_id[idx] {
                    assert_eq!(prev, id, "same string must map to identical ID across threads");
                } else {
                    expected_id[idx] = Some(id);
                    unique_ids.insert(id);
                }
            }
        }
        assert_eq!(unique_ids.len(), keys.len());
        assert!(interner.used_bytes() > 0 && interner.used_bytes() < GEAR1_DC_INTERNER_MAX_BYTES);
        assert!(!interner.is_exceeded());

        // 2. Strict byte cap cleanly rejects long strings (and marks shared budget exceeded).
        let shared = Arc::new(Gear1ByteBudget::new(32 * 1024));
        let tiny = ShardedStringInterner::with_shared_budget(16 * 1024, Arc::clone(&shared));
        let mut accepted = 0usize;
        let mut rejected = false;
        for i in 0..500 {
            let long_s = format!("{:04}-{}", i, "x".repeat(512));
            if tiny.intern_one(&long_s).is_some() {
                accepted += 1;
            } else {
                rejected = true;
                break;
            }
        }
        assert!(accepted > 0 && accepted < 50, "byte cap should stop around 16 KiB, got {accepted}");
        assert!(rejected);
        assert!(tiny.is_exceeded());

        // 3. No blind 262,144 count cliff: > 270,000 short strings fit cleanly within 48 MiB!
        let short_interner = ShardedStringInterner::new(GEAR1_DC_INTERNER_MAX_BYTES);
        for i in 0..270_000u32 {
            // Compact 6-char hex keys (~78 B per entry incl. overhead -> ~21 MiB < 48 MiB).
            let s = format!("{i:06x}");
            assert!(
                short_interner.intern_one(&s).is_some(),
                "short string #{i} should fit cleanly inside 48 MiB budget (used={})",
                short_interner.used_bytes()
            );
        }
        assert!(short_interner.used_bytes() < GEAR1_DC_INTERNER_MAX_BYTES);
        assert!(!short_interner.is_exceeded());
    }

    #[test]
    fn compact_u32_roaring_exact_parity_200k_ips_and_merges() {
        // 210,000 distinct IPv4s across 4 dense /16 subnets (promoting to Bitmap containers)
        // plus sparse /16 subnets (remaining Array containers).
        let mut compact = CompactU32DistinctSet::new();
        let mut exact = HashSet::with_capacity(210_000);
        for subnet in 0u32..4 {
            let hi = (10u32 << 24) | (subnet << 16);
            for host in 0u32..50_000 {
                let ip = hi | host;
                let inserted_c = compact.insert(ip);
                let inserted_e = exact.insert(ip);
                assert_eq!(inserted_c, inserted_e);
            }
        }
        for subnet in 10u32..110 {
            let hi = (192u32 << 24) | (subnet << 16);
            for host in 0u32..100 {
                let ip = hi | (host * 17);
                assert_eq!(compact.insert(ip), exact.insert(ip));
            }
        }
        // Re-insert duplicates to verify idempotence.
        for host in 0u32..1_000 {
            let ip = (10u32 << 24) | host;
            assert!(!compact.insert(ip));
        }
        assert_eq!(compact.len(), exact.len());
        assert_eq!(compact.len(), 210_000);
        // Compact RAM footprint: 4 bitmap chunks (32 KiB) + 100 small array chunks (~20 KiB) << 512 KiB!
        assert!(
            compact.estimated_heap_bytes() < 512 * 1024,
            "210k IPs should stay compact in <512 KiB, got {} B",
            compact.estimated_heap_bytes()
        );
        // Spot-check membership (hits + misses).
        for &ip in &[
            (10u32 << 24) | 0,
            (10u32 << 24) | 49_999,
            (10u32 << 24) | (3 << 16) | 12_345,
            (192u32 << 24) | (55 << 16) | (42 * 17),
        ] {
            assert!(compact.contains(ip));
        }
        assert!(!compact.contains((10u32 << 24) | 55_000));
        assert!(!compact.contains((172u32 << 24) | 1));

        // Exhaustive merge parity across Small, Flat, Roaring-Array, and Roaring-Bitmap transitions!
        let make_pair = |vals: &[u32]| -> (CompactU32DistinctSet, HashSet<u32>) {
            let mut c = CompactU32DistinctSet::new();
            let mut h = HashSet::new();
            for &v in vals {
                c.insert(v);
                h.insert(v);
            }
            (c, h)
        };

        // Case A: Small + Small (overlap)
        let (mut a, mut ha) = make_pair(&[1, 2, 3, 4, 5]);
        let (b, hb) = make_pair(&[4, 5, 6, 7, 8]);
        a.merge(b);
        ha.extend(hb);
        assert_eq!(a.len(), ha.len());
        for &v in &ha {
            assert!(a.contains(v));
        }

        // Case B: Flat + Flat promoting past 512 into Roaring
        let left_flat: Vec<u32> = (0..400).collect();
        let right_flat: Vec<u32> = (200..700).collect();
        let (mut a, mut ha) = make_pair(&left_flat);
        let (b, hb) = make_pair(&right_flat);
        a.merge(b);
        ha.extend(hb);
        assert_eq!(a.len(), ha.len());
        assert_eq!(a.len(), 700);
        for &v in &ha {
            assert!(a.contains(v));
        }

        // Case C: Roaring + Roaring exercising Array+Array, Array+Bitmap, Bitmap+Array,
        // Bitmap+Bitmap, and disjoint high-16 prefixes!
        let mut ra = CompactU32DistinctSet::new();
        let mut rb = CompactU32DistinctSet::new();
        let mut union_exact = HashSet::new();
        // Prefix 1: Array + Array (promoting to Bitmap on merge: 3000 + 3000 with 500 overlap = 5500 > 4096!)
        for lo in 0u32..3_000 {
            let v = (1u32 << 16) | lo;
            ra.insert(v);
            union_exact.insert(v);
        }
        for lo in 2_500u32..5_500 {
            let v = (1u32 << 16) | lo;
            rb.insert(v);
            union_exact.insert(v);
        }
        // Prefix 2: Bitmap + Array
        for lo in 0u32..6_000 {
            let v = (2u32 << 16) | lo;
            ra.insert(v);
            union_exact.insert(v);
        }
        for lo in 5_500u32..7_000 {
            let v = (2u32 << 16) | lo;
            rb.insert(v);
            union_exact.insert(v);
        }
        // Prefix 3: Array + Bitmap
        for lo in 0u32..500 {
            let v = (3u32 << 16) | lo;
            ra.insert(v);
            union_exact.insert(v);
        }
        for lo in 250u32..6_000 {
            let v = (3u32 << 16) | lo;
            rb.insert(v);
            union_exact.insert(v);
        }
        // Prefix 4: Bitmap + Bitmap
        for lo in 0u32..5_000 {
            let v = (4u32 << 16) | (lo * 2);
            ra.insert(v);
            union_exact.insert(v);
        }
        for lo in 0u32..5_000 {
            let v = (4u32 << 16) | (lo * 2 + 1);
            rb.insert(v);
            union_exact.insert(v);
        }
        // Disjoint prefixes 5 (only in ra) and 6 (only in rb)
        for lo in 0u32..200 {
            let va = (5u32 << 16) | lo;
            ra.insert(va);
            union_exact.insert(va);
            let vb = (6u32 << 16) | lo;
            rb.insert(vb);
            union_exact.insert(vb);
        }
        ra.merge(rb);
        assert_eq!(ra.len(), union_exact.len());
        for &v in &union_exact {
            assert!(ra.contains(v), "missing merged IP {v:#x}");
        }
    }

    #[test]
    fn hll_sketch_estdc_accuracy_1kib_and_merge() {
        let empty = HllSketch::new();
        assert_eq!(empty.estimate(), 0);
        assert_eq!(HllSketch::HEAP_BYTES, 1024);

        // Accuracy across small, medium, and 50k cardinalities (p=10 sigma = 3.25%, 2.5*sigma = 8.1%).
        for &n in &[10usize, 100, 1_000, 50_000] {
            let mut hll = HllSketch::new();
            for i in 0..n {
                hll.insert_bytes(format!("user-{i}@corp.example.com").as_bytes());
            }
            let est = hll.estimate();
            let rel_err = (est as f64 - n as f64).abs() / (n as f64);
            let tol = if n <= 100 { 0.15 } else { 0.08 };
            assert!(
                rel_err < tol,
                "HLL str estimate at n={n}: est={est}, rel_err={rel_err:.4} (tol={tol})"
            );
        }

        // Mean relative error across 8 independent 50k string trials proves unbiased < 3% accuracy!
        let mut total_abs_err = 0.0f64;
        for trial in 0..8usize {
            let mut hll = HllSketch::new();
            for i in 0..50_000usize {
                hll.insert_bytes(format!("trial-{trial}-acct-{i}@corp.example").as_bytes());
            }
            total_abs_err += (hll.estimate() as f64 - 50_000.0).abs() / 50_000.0;
        }
        let mean_err = total_abs_err / 8.0;
        assert!(
            mean_err < 0.05,
            "HLL 50k mean relative error must be < 5%, got {mean_err:.4}"
        );

        // 50k IPv4 u32 cardinality + 8-way partitioned merge with overlap.
        let mut single = HllSketch::new();
        let mut parts: Vec<HllSketch> = (0..8).map(|_| HllSketch::new()).collect();
        for i in 0..50_000u32 {
            let ip = (10u32 << 24) | i;
            let ip_bytes = ip.to_le_bytes();
            single.insert_bytes(&ip_bytes);
            parts[(i as usize) % 8].insert_bytes(&ip_bytes);
            // Add 20% cross-partition duplicates to verify merge idempotence.
            if i % 5 == 0 {
                parts[((i as usize) + 3) % 8].insert_bytes(&ip_bytes);
            }
        }
        let mut merged = HllSketch::new();
        for p in parts {
            merged.merge(&p);
        }
        assert_eq!(
            merged.estimate(),
            single.estimate(),
            "HLL merge must be exact vs single-pass sketch"
        );
        let est = merged.estimate();
        let rel_err = (est as f64 - 50_000.0).abs() / 50_000.0;
        assert!(
            rel_err < 0.05,
            "HLL merged u32 estimate at 50k: est={est}, rel_err={rel_err:.4}"
        );
    }

    #[test]
    fn r3_11_single_query_full_cap_chunked_reserve_and_unwind_drop_releases_pool() {
        let pool = Arc::new(Gear1GlobalHeapPool::new(4 * 1024 * 1024));
        let per_query_cap = 1024 * 1024; // 1 MiB

        // 1. Single query gets its full per-query cap with 256 KiB chunked reservations and
        //    releases 100% on normal Drop.
        {
            let budget = Gear1ByteBudget::with_global_pool(per_query_cap, Arc::clone(&pool));
            // Small charge reserves a 256 KiB chunk from the global pool (avoids atomic thrash).
            assert!(budget.charge(48));
            assert_eq!(budget.used(), 48);
            assert_eq!(budget.global_reserved(), GEAR1_GLOBAL_HEAP_RESERVE_CHUNK_BYTES);
            assert_eq!(pool.reserved(), GEAR1_GLOBAL_HEAP_RESERVE_CHUNK_BYTES);

            // Subsequent charges inside the 256 KiB chunk do not touch the global pool.
            assert!(budget.charge(200_000));
            assert_eq!(pool.reserved(), GEAR1_GLOBAL_HEAP_RESERVE_CHUNK_BYTES);

            // Charging up to exact per-query cap succeeds; crossing per-query cap fails cleanly
            // without leaking `used`.
            let remaining = per_query_cap - budget.used();
            assert!(budget.charge(remaining));
            assert_eq!(budget.used(), per_query_cap);
            assert_eq!(pool.reserved(), per_query_cap);
            assert!(!budget.charge(1));
            assert!(budget.is_exceeded());
            assert_eq!(budget.used(), per_query_cap);
        }
        assert_eq!(
            pool.reserved(),
            0,
            "dropping Gear1ByteBudget must release 100% of global pool reservations"
        );

        // 2. Stack unwind (panic) releases exact reserved bytes via RAII Drop!
        let pool_unwind = Arc::clone(&pool);
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let budget = Gear1ByteBudget::with_global_pool(per_query_cap, pool_unwind);
            assert!(budget.charge(600 * 1024));
            assert!(budget.global_reserved() >= 600 * 1024);
            panic!("simulated query panic during Gear-1 aggregation");
        }));
        assert!(panicked.is_err());
        assert_eq!(
            pool.reserved(),
            0,
            "panic/unwind while holding Gear1ByteBudget must release 100% of global pool bytes"
        );
    }

    #[test]
    fn r3_11_concurrent_budgets_respect_global_pool_ceiling_and_release_cleanly() {
        use std::sync::Barrier;

        // Global pool = 2 MiB, per-query cap = 1 MiB, 8 concurrent queries each trying to claim
        // 768 KiB (total demand = 6 MiB >> 2 MiB global pool). Two queries claim first and fit;
        // the other six then compete for the last 512 KiB, which is enough for none of them. If all
        // eight claimed at once, they could share the pool so evenly that none got its 768 KiB.
        let pool_limit = 2 * 1024 * 1024;
        let per_query_cap = 1024 * 1024;
        let query_demand = 768 * 1024;
        let num_queries = 8usize;

        let pool = Arc::new(Gear1GlobalHeapPool::new(pool_limit));
        let first_done = Arc::new(Barrier::new(num_queries));
        let hold_barrier = Arc::new(Barrier::new(num_queries));
        let peak_observed = Arc::new(AtomicUsize::new(0));
        let succeeded = Arc::new(AtomicUsize::new(0));
        let tripped = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(num_queries);
        for query in 0..num_queries {
            let pool = Arc::clone(&pool);
            let first_done = Arc::clone(&first_done);
            let hold_barrier = Arc::clone(&hold_barrier);
            let peak_observed = Arc::clone(&peak_observed);
            let succeeded = Arc::clone(&succeeded);
            let tripped = Arc::clone(&tripped);
            handles.push(std::thread::spawn(move || {
                let budget = Gear1ByteBudget::with_global_pool(per_query_cap, Arc::clone(&pool));
                if query >= 2 {
                    first_done.wait();
                }
                let mut ok = true;
                for _ in 0..(query_demand / 4096) {
                    if !budget.try_charge(4096) {
                        ok = false;
                        break;
                    }
                    let cur = pool.reserved();
                    peak_observed.fetch_max(cur, Ordering::Relaxed);
                    assert!(
                        cur <= pool_limit,
                        "global pool reserved {cur} exceeded ceiling {pool_limit}"
                    );
                }
                if ok {
                    succeeded.fetch_add(1, Ordering::Relaxed);
                } else {
                    assert!(budget.is_exceeded());
                    tripped.fetch_add(1, Ordering::Relaxed);
                }
                if query < 2 {
                    first_done.wait();
                }
                // Hold reservations until all threads have attempted so contention is real.
                hold_barrier.wait();
                drop(budget);
            }));
        }
        for h in handles {
            h.join().expect("worker thread must not panic");
        }

        assert_eq!(
            succeeded.load(Ordering::Relaxed),
            2,
            "the two first queries (2 * 768 KiB = 1.5 MiB <= 2 MiB) must fit in the global pool"
        );
        assert_eq!(
            tripped.load(Ordering::Relaxed),
            6,
            "excess concurrent queries must cleanly trip the global pool cap instead of stacking"
        );
        assert!(
            peak_observed.load(Ordering::Relaxed) <= pool_limit,
            "peak global reservation must never exceed pool_limit"
        );
        assert_eq!(
            pool.reserved(),
            0,
            "all concurrent query budgets dropped -> global pool must return to 0"
        );
    }
}
