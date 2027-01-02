// SPDX-License-Identifier: AGPL-3.0-or-later

//! Stateless `OCSF-Seg v1` Reader with explicit `pread` / `Seek+Read` I/O ONLY (NO `mmap`!):
//! - `ByteRangeReader` trait with `LocalFileReader`, `SimulatedS3Reader` (injectable per-GET RTT
//!   + atomic `get_count` & `bytes_read` telemetry!), and `MemoryByteReader`.
//! - `SegmentReader::open_header(reader)` opens any segment in **1 single tail-GET**!
//! - `read_stripe_columns` & `read_array_struct_columns` coalesce exact-adjacent byte ranges into
//!   1 GET and issue disjoint column ranges in parallel (`std::thread::scope`) — transparently
//!   hydrating `msg_eq_raw` (`message` from `raw_data`) and `uid_eq_id` (`metadata.uid` from `_id`)
//!   while guaranteeing **0 bytes read** from unrequested columns (`raw_data` on `H4`)!
//! - `fetch_raw_event_by_id(id)` reconstructs 100% lossless original OCSF JSON directly from the
//!   existing columnar stripe in **1 single contiguous stripe `read_range`** — ZERO duplicate
//!   `raw_ocsf` storage (`0.00 B/ev`)!

use crate::storage::clp_read::{
    decode_clp_byte_view_append, decode_clp_selected_rows, decode_clp_strings,
};
use crate::storage::dremel::{
    insert_dotted, normalize_array_path, string_with_jtype_to_json, ArrayStructStripe, ColumnData,
    ColumnDtype, ColumnValues, PresenceBitmap, StripeBatch, COL_CLASS_UID, COL_EVENT_TIME_MS,
    COL_ID, COL_INGEST_TIME_MS, COL_JSON_META, COL_OCSF_VERSION, COL_SOURCE_TYPE,
    COL_SOURCE_TYPE_ID, JTYPE_STRING, PRIMITIVE_ELEM_LEAF, RESERVED_STRIPE_COLUMNS,
    UNMAPPED_TAIL_COLUMN, UNMAPPED_TAIL_SPILLED_ROOT_KEY,
};
use crate::storage::filter::{FuseFilter, StripeFilters};
use crate::storage::writer::{
    decode_bool_col, decode_dict_single_row, decode_dict_strings,
    decode_f64_col, decode_fixed16_col, decode_fsst_byte_view_append, decode_fsst_selected_rows,
    decode_fsst_single_row, decode_fsst_strings, decode_hex_single_row, decode_hex_strings,
    decode_i64_col, decode_i64_col_with_dedup, decode_ipv4_single_row, decode_ipv4_strings,
    decode_plain_single_row,
    decode_plain_strings, decode_u32_offsets, decode_u64_col, follow_level_offsets_range,
    read_presence, read_varint_u32, read_varint_u64, zigzag_decode, ByteViewColumn,
    ColumnChunkMeta, ColumnCodec, LegacySegmentFooterV1, SourceTypeRange, StripeDirectory,
    JSONB_ARRAY, JSONB_F64, JSONB_FALSE, JSONB_HEX_LOWER, JSONB_I64, JSONB_IPV4, JSONB_NULL,
    JSONB_OBJECT, JSONB_STR_INLINE, JSONB_STR_INTERNED, JSONB_TRUE, JSONB_U64, SEED_ID_FILTER,
    SEGMENT_TRAILER_LEN,
};
use crate::storage::{
    hex_encode, verify_xxh3_checksum, zstd_decode_stream_bounded, zstd_decompress_bounded,
    zstd_decompress_with_dict_bounded, Result, Sha256Hasher, StorageError,
    MAX_DECOMPRESSED_CHUNK_BYTES, SEGMENT_FORMAT_VERSION, SEGMENT_FORMAT_VERSION_V1,
    SEGMENT_FORMAT_VERSION_V3, SEGMENT_MAGIC, SEGMENT_MAX_SUPPORTED_FORMAT_VERSION,
};
use crate::types::{EnrichmentProvenanceEntry, OcsfVersion, SegmentMeta};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

/// Resolve the configured storage I/O thread pool size (`NANO_OCSF_IO_THREADS` /
/// `NANO_OCSF_IO_POOL_THREADS`, or cgroup-aware RAM+CPU auto-sizing via `crate::sizing`).
/// Keeps idle thread count and concurrent footer-open memory bounded inside small containers
/// (`2` on `<=2 GiB`, `4` on `4 GiB`, scaling up to `16` on large hosts) while allowing explicit
/// operator overrides up to `512`.
pub fn configured_io_pool_threads() -> usize {
    crate::sizing::resolved_io_pool_threads()
}

/// Dedicated bounded I/O thread pool for parallel range-GETs so blocking storage reads never
/// starve `rayon`'s CPU compute pool or spawn unbounded OS threads.
fn io_thread_pool() -> &'static rayon::ThreadPool {
    static IO_POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    IO_POOL.get_or_init(|| {
        let threads = configured_io_pool_threads();
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|i| format!("ocsf-seg-io-{i}"))
            .build()
            .expect("build bounded storage I/O pool")
    })
}

/// Execute a closure on the shared bounded storage I/O pool (`IO_POOL`, sized by
/// `NANO_OCSF_IO_THREADS`), avoiding `std::thread::scope` storms and keeping `QUERY_IO_POOL`
/// idle on regular queries (`FP-5A` / `FP-6` / `CP-9`).
pub fn io_pool_install<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    io_thread_pool().install(f)
}

/// Compute the bounded thread count for [`remote_open_thread_pool`]: `2x` the configured storage
/// I/O pool (`NANO_OCSF_IO_THREADS`), capped by cgroup RAM so misconfigured overrides on small
/// containers can never trigger multi-GiB concurrent footer-open OOM spikes (`<= 2.5 GiB -> 8`,
/// `<= 5 GiB -> 16`, `<= 10 GiB -> 32`, `<= 20 GiB -> 64`, `> 20 GiB -> 128`).
pub(crate) fn remote_open_pool_thread_count(io_pool_threads: usize, mem_mib: u64) -> usize {
    let ram_cap = if mem_mib <= 2_560 {
        8
    } else if mem_mib <= 5_120 {
        16
    } else if mem_mib <= 10_240 {
        32
    } else if mem_mib <= 20_480 {
        64
    } else {
        128
    };
    io_pool_threads.saturating_mul(2).clamp(2, ram_cap)
}

/// Dedicated bounded thread pool strictly for cold remote `.seg` opens so opening hundreds of
/// segments never stalls in-flight column span fetches on `IO_POOL` (Opus `M5`).
fn remote_open_thread_pool() -> &'static rayon::ThreadPool {
    static OPEN_POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    OPEN_POOL.get_or_init(|| {
        let threads = remote_open_pool_thread_count(
            configured_io_pool_threads(),
            crate::sizing::effective_container_memory_mib(),
        );
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .stack_size(512 * 1024)
            .thread_name(|i| format!("ocsf-seg-open-{i}"))
            .build()
            .expect("build bounded remote segment open pool")
    })
}

/// Compute the bounded thread count for [`fast_remote_open_thread_pool`]: a dedicated small-batch
/// fast lane (`<= 8` segment opens, e.g. wave-1 ramping opens) so interactive point/head queries
/// never queue behind 48-segment heavy sweeps on `OPEN_POOL`.
/// Scales safely with cgroup RAM: `<= 2.5 GiB -> 4`, `<= 5 GiB -> 8`, `> 5 GiB -> 16`.
pub(crate) fn fast_remote_open_pool_thread_count(mem_mib: u64) -> usize {
    if mem_mib <= 2_560 {
        4
    } else if mem_mib <= 5_120 {
        8
    } else {
        16
    }
}

/// Dedicated bounded thread pool for small (`<= 8`) wave-1 segment opens so interactive head /
/// point queries never queue behind 48-segment heavy sweeps saturating `OPEN_POOL`.
fn fast_remote_open_thread_pool() -> &'static rayon::ThreadPool {
    static FAST_OPEN_POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    FAST_OPEN_POOL.get_or_init(|| {
        let threads = fast_remote_open_pool_thread_count(
            crate::sizing::effective_container_memory_mib(),
        );
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .stack_size(512 * 1024)
            .thread_name(|i| format!("ocsf-fast-open-{i}"))
            .build()
            .expect("build bounded fast remote segment open pool")
    })
}

/// Compute the bounded thread count for [`column_prefetch_thread_pool`] on `> 5 GiB` containers:
/// `2x` `NANO_OCSF_IO_THREADS`, capped by cgroup RAM (`<= 10 GiB -> 32`, `<= 20 GiB -> 64`,
/// `> 20 GiB -> 128`) so cold multi-segment column range-GETs scale alongside `OPEN_POOL`.
pub(crate) fn column_prefetch_pool_thread_count(io_pool_threads: usize, mem_mib: u64) -> usize {
    let ram_cap = if mem_mib <= 10_240 {
        32
    } else if mem_mib <= 20_480 {
        64
    } else {
        128
    };
    io_pool_threads.saturating_mul(2).clamp(4, ram_cap)
}

/// Dedicated bounded thread pool for parallel cold column-range prefetch GETs (`rc.14`).
///
/// On `<= 5 GiB` containers this reuses `IO_POOL` directly (zero extra threads / RAM overhead).
/// On larger containers (`> 5 GiB`) it scales to `configured_io_pool_threads() * 2` (capped by
/// cgroup RAM up to `64` on 16 GiB pods and `128` on >20 GiB pods, matching `OPEN_POOL`) so
/// uncached multi-segment `stats count by` and Gear-2 column scans achieve full object-store
/// HTTP fan-out without inflating small-container footer-open concurrency.
fn column_prefetch_thread_pool() -> &'static rayon::ThreadPool {
    let mem_mib = crate::sizing::effective_container_memory_mib();
    if mem_mib <= 5_120 {
        return io_thread_pool();
    }
    static COL_PREFETCH_POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();
    COL_PREFETCH_POOL.get_or_init(|| {
        let threads = column_prefetch_pool_thread_count(configured_io_pool_threads(), mem_mib);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .stack_size(512 * 1024)
            .thread_name(|i| format!("ocsf-col-io-{i}"))
            .build()
            .expect("build bounded column range prefetch pool")
    })
}

/// Execute a closure on the bounded column-range prefetch pool (`COL_PREFETCH_POOL` on `> 5 GiB`
/// containers, `IO_POOL` on smaller containers).
pub fn column_prefetch_pool_install<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    column_prefetch_thread_pool().install(f)
}

// =============================================================================
// Process-Wide Byte-Bounded Sharded LRU Cache for Decoded `StripeFilters`
// =============================================================================

/// Result of a point UUIDv8 lookup with optional fail-closed [`crate::types::SegmentRowMask`]
/// enforcement.
#[derive(Debug)]
pub enum FetchRawEventByIdOutcome {
    /// Matching event found and visible under the row mask.
    Found(u16, Value),
    /// Matching event found in the segment, but hidden by the caller's [`crate::types::SegmentRowMask`].
    MaskedOut,
    /// Event ID not present in this segment.
    NotFound,
}

static NEXT_SEGMENT_READER_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

struct CachedStripeFilterEntry {
    filters: Arc<StripeFilters>,
    bytes: usize,
    seq: u64,
}

struct StripeFilterShardState {
    entries: HashMap<(u64, u32), CachedStripeFilterEntry>,
    lru_order: BTreeMap<u64, (u64, u32)>,
    by_reader: HashMap<u64, Vec<u32>>,
    current_bytes: usize,
    next_seq: u64,
}

impl StripeFilterShardState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
            by_reader: HashMap::new(),
            current_bytes: 0,
            next_seq: 1,
        }
    }

    fn remove_key(&mut self, key: (u64, u32)) -> Option<CachedStripeFilterEntry> {
        let old = self.entries.remove(&key)?;
        self.lru_order.remove(&old.seq);
        self.current_bytes = self.current_bytes.saturating_sub(old.bytes);
        if let Some(stripes) = self.by_reader.get_mut(&key.0) {
            if let Some(pos) = stripes.iter().position(|&s| s == key.1) {
                stripes.swap_remove(pos);
            }
            if stripes.is_empty() {
                self.by_reader.remove(&key.0);
            }
        }
        Some(old)
    }
}

struct StripeFilterShard {
    max_bytes: usize,
    current_bytes: AtomicUsize,
    lru: Mutex<StripeFilterShardState>,
    inflight: Mutex<HashMap<(u64, u32), Weak<Mutex<()>>>>,
}

impl StripeFilterShard {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1),
            current_bytes: AtomicUsize::new(0),
            lru: Mutex::new(StripeFilterShardState::new()),
            inflight: Mutex::new(HashMap::new()),
        }
    }

    #[inline]
    fn has_room_for(&self, min_bytes: usize) -> bool {
        let min_bytes = min_bytes.max(1);
        min_bytes <= self.max_bytes
            && self
                .current_bytes
                .load(Ordering::Relaxed)
                .saturating_add(min_bytes)
                <= self.max_bytes
    }

    fn contains(&self, key: (u64, u32)) -> bool {
        self.lru
            .lock()
            .map(|g| g.entries.contains_key(&key))
            .unwrap_or(false)
    }

    fn peek(&self, key: (u64, u32)) -> Option<Arc<StripeFilters>> {
        self.lru
            .lock()
            .ok()
            .and_then(|g| g.entries.get(&key).map(|e| Arc::clone(&e.filters)))
    }

    fn get_and_touch(&self, key: (u64, u32)) -> Option<Arc<StripeFilters>> {
        let mut g = self.lru.lock().ok()?;
        let old_seq = g.entries.get(&key)?.seq;
        let new_seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        g.lru_order.remove(&old_seq);
        let filters = {
            let entry = g.entries.get_mut(&key)?;
            entry.seq = new_seq;
            Arc::clone(&entry.filters)
        };
        g.lru_order.insert(new_seq, key);
        Some(filters)
    }

    fn acquire_inflight(&self, key: (u64, u32)) -> Arc<Mutex<()>> {
        let mut map = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(weak) = map.get(&key) {
            if let Some(arc) = weak.upgrade() {
                return arc;
            }
        }
        let arc = Arc::new(Mutex::new(()));
        map.insert(key, Arc::downgrade(&arc));
        if map.len() > 256 {
            map.retain(|_, w| w.strong_count() > 0);
        }
        arc
    }

    fn insert(
        &self,
        key: (u64, u32),
        filters: Arc<StripeFilters>,
        bytes: usize,
        global_bytes: &AtomicUsize,
        global_evictions: &AtomicU64,
    ) -> bool {
        if bytes > self.max_bytes {
            return false;
        }
        let mut evicted: Vec<Arc<StripeFilters>> = Vec::new();
        let inserted = if let Ok(mut g) = self.lru.lock() {
            if let Some(old) = g.remove_key(key) {
                global_bytes.fetch_sub(old.bytes, Ordering::Relaxed);
                evicted.push(old.filters);
            }
            while g.current_bytes.saturating_add(bytes) > self.max_bytes {
                let Some((&oldest_seq, &victim_key)) = g.lru_order.iter().next() else {
                    break;
                };
                g.lru_order.remove(&oldest_seq);
                if let Some(old) = g.entries.remove(&victim_key) {
                    g.current_bytes = g.current_bytes.saturating_sub(old.bytes);
                    global_bytes.fetch_sub(old.bytes, Ordering::Relaxed);
                    global_evictions.fetch_add(1, Ordering::Relaxed);
                    if let Some(stripes) = g.by_reader.get_mut(&victim_key.0) {
                        if let Some(pos) = stripes.iter().position(|&s| s == victim_key.1) {
                            stripes.swap_remove(pos);
                        }
                        if stripes.is_empty() {
                            g.by_reader.remove(&victim_key.0);
                        }
                    }
                    evicted.push(old.filters);
                }
            }
            let seq = g.next_seq;
            g.next_seq = g.next_seq.saturating_add(1);
            g.current_bytes = g.current_bytes.saturating_add(bytes);
            self.current_bytes.store(g.current_bytes, Ordering::Relaxed);
            global_bytes.fetch_add(bytes, Ordering::Relaxed);
            g.entries.insert(
                key,
                CachedStripeFilterEntry {
                    filters,
                    bytes,
                    seq,
                },
            );
            g.lru_order.insert(seq, key);
            g.by_reader.entry(key.0).or_default().push(key.1);
            true
        } else {
            false
        };
        drop(evicted);
        inserted
    }

    fn insert_if_absent_no_evict(
        &self,
        key: (u64, u32),
        filters: Arc<StripeFilters>,
        bytes: usize,
        global_bytes: &AtomicUsize,
    ) -> bool {
        if bytes > self.max_bytes {
            return false;
        }
        let mut rejected: Option<Arc<StripeFilters>> = None;
        let inserted = if let Ok(mut g) = self.lru.lock() {
            if g.entries.contains_key(&key)
                || g.current_bytes.saturating_add(bytes) > self.max_bytes
            {
                rejected = Some(filters);
                false
            } else {
                let seq = g.next_seq;
                g.next_seq = g.next_seq.saturating_add(1);
                g.current_bytes = g.current_bytes.saturating_add(bytes);
                self.current_bytes.store(g.current_bytes, Ordering::Relaxed);
                global_bytes.fetch_add(bytes, Ordering::Relaxed);
                g.entries.insert(
                    key,
                    CachedStripeFilterEntry {
                        filters,
                        bytes,
                        seq,
                    },
                );
                g.lru_order.insert(seq, key);
                g.by_reader.entry(key.0).or_default().push(key.1);
                true
            }
        } else {
            rejected = Some(filters);
            false
        };
        drop(rejected);
        inserted
    }

    fn evict_reader(&self, reader_id: u64, global_bytes: &AtomicUsize) {
        let mut evicted: Vec<Arc<StripeFilters>> = Vec::new();
        if let Ok(mut g) = self.lru.lock() {
            if let Some(stripes) = g.by_reader.remove(&reader_id) {
                for stripe_idx in stripes {
                    if let Some(old) = g.entries.remove(&(reader_id, stripe_idx)) {
                        g.lru_order.remove(&old.seq);
                        g.current_bytes = g.current_bytes.saturating_sub(old.bytes);
                        global_bytes.fetch_sub(old.bytes, Ordering::Relaxed);
                        evicted.push(old.filters);
                    }
                }
                self.current_bytes.store(g.current_bytes, Ordering::Relaxed);
            }
        }
        drop(evicted);
    }
}

/// Process-wide byte-bounded sharded LRU cache for decoded per-stripe dual `BinaryFuse8`
/// [`StripeFilters`], keyed by `(segment_reader_instance_id, stripe_idx)`.
///
/// Replaces per-`SegmentReader` unbounded `OnceLock<Arc<StripeFilters>>` vectors that previously
/// accumulated gigabytes during wide historical queries and pinned hundreds of MiB inside
/// `reader_cache` at rest.
pub struct StripeFilterCache {
    shards: Vec<StripeFilterShard>,
    max_bytes: usize,
    total_bytes: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl StripeFilterCache {
    /// Construct a new byte-bounded sharded LRU cache with hard cap `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        let max_bytes = max_bytes.max(1);
        let num_shards = if max_bytes >= 16 * 1024 * 1024 {
            16
        } else if max_bytes >= 4 * 1024 * 1024 {
            4
        } else {
            1
        };
        let base = max_bytes / num_shards;
        let rem = max_bytes % num_shards;
        let shards = (0..num_shards)
            .map(|i| StripeFilterShard::new(base + usize::from(i < rem)))
            .collect();
        Self {
            shards,
            max_bytes,
            total_bytes: AtomicUsize::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    #[inline]
    fn shard_for(&self, reader_id: u64, stripe_idx: u32) -> &StripeFilterShard {
        if self.shards.len() == 1 {
            return &self.shards[0];
        }
        let h = reader_id
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ u64::from(stripe_idx).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let mixed = (h ^ (h >> 30)).wrapping_mul(0x94D0_49BB_1331_11EB);
        &self.shards[(mixed as usize) % self.shards.len()]
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub fn current_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lru.lock().map(|g| g.entries.len()).unwrap_or(0))
            .sum()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn contains(&self, reader_id: u64, stripe_idx: u32) -> bool {
        self.shard_for(reader_id, stripe_idx)
            .contains((reader_id, stripe_idx))
    }

    #[inline]
    pub fn peek(&self, reader_id: u64, stripe_idx: u32) -> Option<Arc<StripeFilters>> {
        self.shard_for(reader_id, stripe_idx)
            .peek((reader_id, stripe_idx))
    }

    /// Look up `(reader_id, stripe_idx)` or invoke `load` on cache miss.
    ///
    /// When `cache_insert == false` (scan-resistant bypass for wide scans), existing cache hits
    /// are still served with zero I/O, while misses are loaded and returned directly without
    /// inserting into or evicting from the global LRU cache.
    pub fn get_or_load<F>(
        &self,
        reader_id: u64,
        stripe_idx: u32,
        cache_insert: bool,
        load: F,
    ) -> Result<(Arc<StripeFilters>, bool)>
    where
        F: FnOnce() -> Result<Arc<StripeFilters>>,
    {
        let quota = AtomicUsize::new(if cache_insert { usize::MAX } else { 0 });
        self.get_or_load_within(reader_id, stripe_idx, &quota, load)
    }

    /// [`Self::get_or_load`] for a caller that may add only `quota` more bytes. An insert takes
    /// from `quota` exactly what the cache counts for the entry, and a hit takes nothing. The first
    /// entry that does not fit is returned without being cached and ends the quota.
    pub fn get_or_load_within<F>(
        &self,
        reader_id: u64,
        stripe_idx: u32,
        quota: &AtomicUsize,
        load: F,
    ) -> Result<(Arc<StripeFilters>, bool)>
    where
        F: FnOnce() -> Result<Arc<StripeFilters>>,
    {
        let key = (reader_id, stripe_idx);
        let shard = self.shard_for(reader_id, stripe_idx);
        if let Some(hit) = shard.get_and_touch(key) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok((hit, false));
        }
        if quota.load(Ordering::Relaxed) == 0 {
            self.misses.fetch_add(1, Ordering::Relaxed);
            let loaded = load()?;
            return Ok((loaded, false));
        }

        let sf = shard.acquire_inflight(key);
        let _sf_guard = sf.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = shard.get_and_touch(key) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Ok((hit, false));
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let loaded = load()?;
        let bytes = loaded.estimated_heap_bytes().max(1);
        let fits = quota
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| left.checked_sub(bytes))
            .is_ok();
        if !fits {
            // The caller's share is used up. Skip the per-stripe lock from here on.
            quota.store(0, Ordering::Relaxed);
            return Ok((loaded, false));
        }
        let inserted = shard.insert(
            key,
            Arc::clone(&loaded),
            bytes,
            &self.total_bytes,
            &self.evictions,
        );
        Ok((loaded, inserted))
    }

    /// Lock-free approximate capacity pre-check for speculative tail piggybacking so single-stripe
    /// opens skip `StripeFilters::from_bytes` deserialization when the target shard is already
    /// full (mirroring `RawTokenFilterCache::has_room_for`, Fable P2-6).
    #[inline]
    pub(crate) fn has_room_for(&self, reader_id: u64, stripe_idx: u32, min_bytes: usize) -> bool {
        self.shard_for(reader_id, stripe_idx).has_room_for(min_bytes)
    }

    /// Speculative zero-eviction insert used when `SegmentReader::open_header_with_tail_window`
    /// piggybacks `stripes[0]`'s `StripeFilters` directly from the already-fetched tail buffer of
    /// a single-stripe segment (`seg_raw_filter_len == 0`, NAN-6525 P0.2). Never evicts existing
    /// entries so bursts of segment opens cannot thrash hot cached stripe filters (Fable P2-6).
    pub(crate) fn insert_if_absent_no_evict(
        &self,
        reader_id: u64,
        stripe_idx: u32,
        filters: Arc<StripeFilters>,
        bytes: usize,
    ) -> bool {
        let shard = self.shard_for(reader_id, stripe_idx);
        shard.insert_if_absent_no_evict(
            (reader_id, stripe_idx),
            filters,
            bytes.max(1),
            &self.total_bytes,
        )
    }

    /// Evict all cached stripe filters belonging to `reader_id` (invoked when a `SegmentReader`
    /// is dropped so dead entries never occupy cache budget).
    pub fn evict_reader(&self, reader_id: u64) {
        for shard in &self.shards {
            shard.evict_reader(reader_id, &self.total_bytes);
        }
    }
}

/// Process-wide byte-bounded sharded LRU cache for decoded `StripeFilters`, auto-sized from
/// cgroup RAM (`NANO_OCSF_STRIPE_FILTER_CACHE_BYTES`).
pub fn global_stripe_filter_cache() -> &'static StripeFilterCache {
    static CACHE: OnceLock<StripeFilterCache> = OnceLock::new();
    CACHE.get_or_init(|| StripeFilterCache::new(crate::sizing::resolved_stripe_filter_cache_bytes()))
}

struct CachedRawTokenFilterEntry {
    filter: Arc<FuseFilter>,
    bytes: usize,
    seq: u64,
}

/// Immutable content key for [`RawTokenFilterCache`] so cached segment-level `BinaryFuse16`
/// filters survive `SegmentReader` wave drops (e.g. `scan_resistant` cold scans) and are shared
/// across readers opening the exact same immutable `.seg` object without cross-tenant or
/// cross-version collisions (CRE P1-6 / Fable P3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RawTokenFilterCacheKey {
    pub tenant_id: String,
    pub segment_id: String,
    pub file_len: u64,
    pub offset: u64,
    pub len: u32,
    pub xxh3_64: Option<u64>,
    pub expected_sha256: Option<[u8; 32]>,
}

struct RawTokenFilterCacheState {
    entries: HashMap<RawTokenFilterCacheKey, CachedRawTokenFilterEntry>,
    lru_order: BTreeMap<u64, RawTokenFilterCacheKey>,
    current_bytes: usize,
    next_seq: u64,
}

impl RawTokenFilterCacheState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
            current_bytes: 0,
            next_seq: 1,
        }
    }
}

/// Process-wide byte-bounded LRU cache for decoded segment-level raw-token `BinaryFuse16`
/// filters, keyed by immutable `(tenant_id, segment_id, file_len, offset, len, xxh3_64, expected_sha256)`.
/// Replaces unbounded per-`SegmentReader` `OnceLock` retention while allowing warm/scan-resistant
/// queries to reuse cached filters across reader drops.
pub struct RawTokenFilterCache {
    max_bytes: usize,
    lru: Mutex<RawTokenFilterCacheState>,
    total_bytes: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl RawTokenFilterCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1),
            lru: Mutex::new(RawTokenFilterCacheState::new()),
            total_bytes: AtomicUsize::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub fn current_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn contains_key(&self, key: &RawTokenFilterCacheKey) -> bool {
        self.lru
            .lock()
            .ok()
            .is_some_and(|g| g.entries.contains_key(key))
    }

    /// Estimate total resident heap bytes for one [`RawTokenFilterCache`] entry, charging the
    /// decoded `FuseFilter` payload PLUS duplicated key storage (`entries` + `lru_order`) and
    /// `HashMap`/`BTreeMap` node overhead (CRE P2-11).
    #[inline]
    pub(crate) fn entry_est_bytes(key: &RawTokenFilterCacheKey, filter_bytes: usize) -> usize {
        let key_overhead = std::mem::size_of::<RawTokenFilterCacheKey>()
            .saturating_add(key.segment_id.len())
            .saturating_add(key.tenant_id.len())
            .saturating_add(32);
        filter_bytes
            .saturating_add(key_overhead.saturating_mul(2))
            .max(1)
    }

    /// Lock-free approximate capacity check used by speculative tail piggybacking so wide
    /// structured opens skip `FuseFilter::from_bytes` deserialization when the cache is already
    /// full instead of wasting CPU or evicting active hunt filters (Fable P2-6).
    #[inline]
    pub fn has_room_for(&self, est_bytes: usize) -> bool {
        est_bytes <= self.max_bytes
            && self.current_bytes().saturating_add(est_bytes) <= self.max_bytes
    }

    #[inline]
    pub fn peek(&self, key: &RawTokenFilterCacheKey) -> Option<Arc<FuseFilter>> {
        self.lru
            .lock()
            .ok()
            .and_then(|g| g.entries.get(key).map(|e| Arc::clone(&e.filter)))
    }

    fn get_and_touch(&self, key: &RawTokenFilterCacheKey) -> Option<Arc<FuseFilter>> {
        let mut g = self.lru.lock().ok()?;
        let old_seq = g.entries.get(key)?.seq;
        let new_seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        g.lru_order.remove(&old_seq);
        let filter = {
            let entry = g.entries.get_mut(key)?;
            entry.seq = new_seq;
            Arc::clone(&entry.filter)
        };
        g.lru_order.insert(new_seq, key.clone());
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(filter)
    }

    /// Speculative tail-piggyback insert (Fable P2-6): inserts ONLY if `key` is absent AND the
    /// entry fits within remaining free capacity without evicting any existing LRU entry or
    /// perturbing LRU recency of resident hunt filters.
    fn insert_if_absent_no_evict(
        &self,
        key: RawTokenFilterCacheKey,
        filter: Arc<FuseFilter>,
        filter_bytes: usize,
    ) -> bool {
        let bytes = Self::entry_est_bytes(&key, filter_bytes);
        if bytes > self.max_bytes {
            return false;
        }
        let mut dropped: Option<Arc<FuseFilter>> = None;
        let inserted = if let Ok(mut g) = self.lru.lock() {
            if g.entries.contains_key(&key)
                || g.current_bytes.saturating_add(bytes) > self.max_bytes
            {
                dropped = Some(filter);
                false
            } else {
                let seq = g.next_seq;
                g.next_seq = g.next_seq.saturating_add(1);
                g.current_bytes = g.current_bytes.saturating_add(bytes);
                self.total_bytes.fetch_add(bytes, Ordering::Relaxed);
                g.entries.insert(
                    key.clone(),
                    CachedRawTokenFilterEntry {
                        filter,
                        bytes,
                        seq,
                    },
                );
                g.lru_order.insert(seq, key);
                true
            }
        } else {
            false
        };
        drop(dropped);
        inserted
    }

    fn get_or_insert(
        &self,
        key: RawTokenFilterCacheKey,
        filter: Arc<FuseFilter>,
        filter_bytes: usize,
    ) -> (Arc<FuseFilter>, bool) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        let bytes = Self::entry_est_bytes(&key, filter_bytes);
        if bytes > self.max_bytes {
            return (filter, false);
        }
        let mut evicted: Vec<Arc<FuseFilter>> = Vec::new();
        let result = if let Ok(mut g) = self.lru.lock() {
            if let Some(old_seq) = g.entries.get(&key).map(|e| e.seq) {
                let new_seq = g.next_seq;
                g.next_seq = g.next_seq.saturating_add(1);
                g.lru_order.remove(&old_seq);
                let existing = {
                    let entry = g.entries.get_mut(&key).expect("entry present");
                    entry.seq = new_seq;
                    Arc::clone(&entry.filter)
                };
                g.lru_order.insert(new_seq, key);
                evicted.push(filter);
                (existing, true)
            } else {
                while g.current_bytes.saturating_add(bytes) > self.max_bytes {
                    let Some((_oldest_seq, victim_key)) = g.lru_order.pop_first() else {
                        break;
                    };
                    if let Some(old) = g.entries.remove(&victim_key) {
                        g.current_bytes = g.current_bytes.saturating_sub(old.bytes);
                        self.total_bytes.fetch_sub(old.bytes, Ordering::Relaxed);
                        self.evictions.fetch_add(1, Ordering::Relaxed);
                        evicted.push(old.filter);
                    }
                }
                let seq = g.next_seq;
                g.next_seq = g.next_seq.saturating_add(1);
                g.current_bytes = g.current_bytes.saturating_add(bytes);
                self.total_bytes.fetch_add(bytes, Ordering::Relaxed);
                g.entries.insert(
                    key.clone(),
                    CachedRawTokenFilterEntry {
                        filter: Arc::clone(&filter),
                        bytes,
                        seq,
                    },
                );
                g.lru_order.insert(seq, key);
                (filter, true)
            }
        } else {
            (filter, false)
        };
        drop(evicted);
        result
    }

    pub fn evict_key(&self, key: &RawTokenFilterCacheKey) {
        let mut evicted: Option<Arc<FuseFilter>> = None;
        if let Ok(mut g) = self.lru.lock() {
            if let Some(old) = g.entries.remove(key) {
                g.lru_order.remove(&old.seq);
                g.current_bytes = g.current_bytes.saturating_sub(old.bytes);
                self.total_bytes.fetch_sub(old.bytes, Ordering::Relaxed);
                evicted = Some(old.filter);
            }
        }
        drop(evicted);
    }
}

/// Compute the byte capacity for [`global_raw_token_filter_cache()`] scaled with
/// [`crate::sizing::resolved_stripe_filter_cache_bytes()`]: `(stripe_filter_cache_bytes / 2)`
/// clamped to `1 MiB..=128 MiB` (`48 MiB` on 4 GiB, `96 MiB` on 8 GiB, `128 MiB` on `>= 16 GiB`),
/// explicitly accounted inside [`crate::sizing::AutoSizedOcsfConfig::worst_case_total_budgeted_mib()`].
pub(crate) fn raw_token_filter_cache_cap_bytes(stripe_filter_cache_bytes: usize) -> usize {
    crate::sizing::auto_raw_token_filter_cache_bytes(stripe_filter_cache_bytes)
}

/// Process-wide byte-bounded LRU cache for segment-level raw-token `BinaryFuse16` filters
/// (RAM-scaled via [`crate::sizing::auto_raw_token_filter_cache_bytes`], capped at `128 MiB`).
pub fn global_raw_token_filter_cache() -> &'static RawTokenFilterCache {
    static CACHE: OnceLock<RawTokenFilterCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        let cap = raw_token_filter_cache_cap_bytes(
            crate::sizing::resolved_stripe_filter_cache_bytes(),
        );
        RawTokenFilterCache::new(cap)
    })
}

type ZstdDictCacheKey = (u64, u32, Option<String>);

struct CachedZstdDictEntry {
    dict: Arc<zstd::dict::DecoderDictionary<'static>>,
    bytes: usize,
    seq: u64,
}

struct ZstdDictCacheState {
    entries: HashMap<ZstdDictCacheKey, CachedZstdDictEntry>,
    lru_order: BTreeMap<u64, ZstdDictCacheKey>,
    by_reader: HashMap<u64, Vec<(u32, Option<String>)>>,
    current_bytes: usize,
    next_seq: u64,
}

impl ZstdDictCacheState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
            by_reader: HashMap::new(),
            current_bytes: 0,
            next_seq: 1,
        }
    }
}

/// Process-wide byte-bounded LRU cache for pre-parsed libzstd `ZSTD_DDict` decoder dictionaries,
/// keyed by `(reader_instance_id, stripe_idx, Option<col_key>)`. Bounds native C-heap `ZSTD_DDict`
/// allocations across all cached `SegmentReader` instances!
pub struct ZstdDictCache {
    max_bytes: usize,
    lru: Mutex<ZstdDictCacheState>,
    total_bytes: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl ZstdDictCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1),
            lru: Mutex::new(ZstdDictCacheState::new()),
            total_bytes: AtomicUsize::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    #[inline]
    pub fn current_bytes(&self) -> usize {
        self.total_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn peek(&self, key: &ZstdDictCacheKey) -> Option<Arc<zstd::dict::DecoderDictionary<'static>>> {
        self.lru
            .lock()
            .ok()
            .and_then(|g| g.entries.get(key).map(|e| Arc::clone(&e.dict)))
    }

    fn get_and_touch(
        &self,
        key: &ZstdDictCacheKey,
    ) -> Option<Arc<zstd::dict::DecoderDictionary<'static>>> {
        let mut g = self.lru.lock().ok()?;
        let old_seq = g.entries.get(key)?.seq;
        let new_seq = g.next_seq;
        g.next_seq = g.next_seq.saturating_add(1);
        g.lru_order.remove(&old_seq);
        let dict = {
            let entry = g.entries.get_mut(key)?;
            entry.seq = new_seq;
            Arc::clone(&entry.dict)
        };
        g.lru_order.insert(new_seq, key.clone());
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(dict)
    }

    fn get_or_insert(
        &self,
        key: ZstdDictCacheKey,
        dict: Arc<zstd::dict::DecoderDictionary<'static>>,
        bytes: usize,
    ) -> (Arc<zstd::dict::DecoderDictionary<'static>>, bool) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        if bytes > self.max_bytes {
            return (dict, false);
        }
        let mut evicted: Vec<Arc<zstd::dict::DecoderDictionary<'static>>> = Vec::new();
        let result = if let Ok(mut g) = self.lru.lock() {
            if let Some(old_seq) = g.entries.get(&key).map(|e| e.seq) {
                let new_seq = g.next_seq;
                g.next_seq = g.next_seq.saturating_add(1);
                g.lru_order.remove(&old_seq);
                let existing = {
                    let entry = g.entries.get_mut(&key).expect("entry present");
                    entry.seq = new_seq;
                    Arc::clone(&entry.dict)
                };
                g.lru_order.insert(new_seq, key);
                evicted.push(dict);
                (existing, true)
            } else {
                while g.current_bytes.saturating_add(bytes) > self.max_bytes {
                    let Some((_oldest_seq, victim_key)) = g.lru_order.pop_first() else {
                        break;
                    };
                    if let Some(old) = g.entries.remove(&victim_key) {
                        g.current_bytes = g.current_bytes.saturating_sub(old.bytes);
                        self.total_bytes.fetch_sub(old.bytes, Ordering::Relaxed);
                        self.evictions.fetch_add(1, Ordering::Relaxed);
                        if let Some(items) = g.by_reader.get_mut(&victim_key.0) {
                            if let Some(pos) = items
                                .iter()
                                .position(|(s, c)| *s == victim_key.1 && *c == victim_key.2)
                            {
                                items.swap_remove(pos);
                            }
                            if items.is_empty() {
                                g.by_reader.remove(&victim_key.0);
                            }
                        }
                        evicted.push(old.dict);
                    }
                }
                let seq = g.next_seq;
                g.next_seq = g.next_seq.saturating_add(1);
                g.current_bytes = g.current_bytes.saturating_add(bytes);
                self.total_bytes.fetch_add(bytes, Ordering::Relaxed);
                let reader_id = key.0;
                let sub_key = (key.1, key.2.clone());
                g.entries.insert(
                    key.clone(),
                    CachedZstdDictEntry {
                        dict: Arc::clone(&dict),
                        bytes,
                        seq,
                    },
                );
                g.lru_order.insert(seq, key);
                g.by_reader.entry(reader_id).or_default().push(sub_key);
                (dict, true)
            }
        } else {
            (dict, false)
        };
        drop(evicted);
        result
    }

    pub fn evict_reader(&self, reader_id: u64) {
        let mut evicted: Vec<Arc<zstd::dict::DecoderDictionary<'static>>> = Vec::new();
        if let Ok(mut g) = self.lru.lock() {
            if let Some(items) = g.by_reader.remove(&reader_id) {
                for (stripe_idx, col_key) in items {
                    if let Some(old) = g.entries.remove(&(reader_id, stripe_idx, col_key)) {
                        g.lru_order.remove(&old.seq);
                        g.current_bytes = g.current_bytes.saturating_sub(old.bytes);
                        self.total_bytes.fetch_sub(old.bytes, Ordering::Relaxed);
                        evicted.push(old.dict);
                    }
                }
            }
        }
        drop(evicted);
    }
}

/// Process-wide byte-bounded LRU cache for libzstd `ZSTD_DDict` decoder dictionaries (`24 MiB` on
/// `<= 5 GiB` containers, `64 MiB` above; env-overridable via `NANO_OCSF_ZSTD_DICT_CACHE_BYTES`).
pub fn global_zstd_dict_cache() -> &'static ZstdDictCache {
    static CACHE: OnceLock<ZstdDictCache> = OnceLock::new();
    CACHE.get_or_init(|| {
        let cap = std::env::var("NANO_OCSF_ZSTD_DICT_CACHE_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .map(|n| n.clamp(1024 * 1024, 512 * 1024 * 1024))
            .unwrap_or_else(|| {
                if crate::sizing::effective_container_memory_mib() <= 5_120 {
                    24 * 1024 * 1024
                } else {
                    64 * 1024 * 1024
                }
            });
        ZstdDictCache::new(cap)
    })
}

/// Run a parallel map over `items` on the dedicated bounded remote-segment-open pool (Opus `M5`).
pub fn remote_open_pool_par_map<T, R, F>(items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync + Send,
{
    if items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    use rayon::prelude::*;
    remote_open_thread_pool().install(|| items.par_iter().map(f).collect())
}

/// Run a parallel map over a small batch (`<= 8` segments) on the dedicated fast-lane remote
/// segment open pool (`FAST_OPEN_POOL`) so wave-1 interactive opens never queue behind 48-segment
/// sweeps on `OPEN_POOL`.
pub fn fast_remote_open_pool_par_map<T, R, F>(items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync + Send,
{
    if items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    use rayon::prelude::*;
    fast_remote_open_thread_pool().install(|| items.par_iter().map(f).collect())
}

/// Run a parallel map over `items` on the shared bounded storage I/O pool (`IO_POOL`), avoiding
/// per-query `std::thread::scope` OS thread storms (`FP-5A` / `CP-9`).
///
/// A worker of a pool made for object-store fan-out ([`mark_io_fanout_worker`]) keeps the work in
/// its own pool. Sending it to `IO_POOL` (16 threads at most) put a cap of 16 GETs in flight on
/// callers sized for up to 256, so 200 cold event fetches took 49 round trips instead of 5.
pub fn io_pool_par_map<T, R, F>(items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync + Send,
{
    if items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    use rayon::prelude::*;
    if IO_FANOUT_WORKER.get() {
        return items.par_iter().map(f).collect();
    }
    io_thread_pool().install(|| items.par_iter().map(f).collect())
}

thread_local! {
    static IO_FANOUT_WORKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Mark the current thread as a worker of a Rayon pool sized for object-store fan-out. Call it
/// from the pool's `start_handler`; never for a CPU pool.
pub(crate) fn mark_io_fanout_worker() {
    IO_FANOUT_WORKER.set(true);
}
use xxhash_rust::xxh3::xxh3_64_with_seed;

pub use crate::storage::writer::SegmentFooter;

/// Default tail read window (`256 KiB`) so even large 125k-row segments open in 1 single tail-GET.
const DEFAULT_TAIL_READ_BYTES: u64 = 256 * 1024;
/// Compact remote tail read window (`32 KiB`) for `SegmentReader::open_source`, so opening a
/// remote S3/R2/GCS `.seg` file issues 1 tiny tail range-GET covering both the compact `SEG3`
/// footer and `stripes[0]`'s filter blob on single-stripe segments (0 extra GETs; NAN-6525 P0.2).
const DEFAULT_REMOTE_TAIL_READ_BYTES: u64 = 32 * 1024;
/// Streaming chunk size for `verify_checksum()` (`256 KiB` -> O(1) bounded memory).
const CHECKSUM_STREAM_CHUNK_BYTES: usize = 256 * 1024;
/// Threshold below which `fetch_raw_event_by_id` reads the full stripe in 1 single contiguous GET
/// (`48 KiB`). Full `8,192`-row stripes (`500 KiB–1 MiB`) automatically use 256-row mini-blocks!
const SINGLE_GET_STRIPE_FASTPATH_BYTES: u32 = 48 * 1024;

/// Thread-safe atomic I/O telemetry + optional aggregate NIC bandwidth limiter shared across
/// concurrent `SimulatedS3Reader` handles.
#[derive(Debug)]
pub struct IoTelemetry {
    pub get_count: AtomicU64,
    pub bytes_read: AtomicU64,
    pub simulated_rtt_ms: AtomicU64,
    /// Optional aggregate NIC bandwidth limit in bytes/sec (`0` = unlimited).
    pub bandwidth_bytes_per_sec: AtomicU64,
    next_nic_free_ns: AtomicU64,
    epoch: Instant,
}

impl Default for IoTelemetry {
    fn default() -> Self {
        Self {
            get_count: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            simulated_rtt_ms: AtomicU64::new(0),
            bandwidth_bytes_per_sec: AtomicU64::new(0),
            next_nic_free_ns: AtomicU64::new(0),
            epoch: Instant::now(),
        }
    }
}

/// Immutable snapshot of I/O telemetry counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IoTelemetrySnapshot {
    pub get_count: u64,
    pub bytes_read: u64,
    pub simulated_rtt_ms: u64,
}

impl IoTelemetry {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Create a shared telemetry handle with an aggregate NIC bandwidth cap (e.g. `500 * 1024 * 1024`
    /// bytes/sec) serialized realistically across all concurrent `SimulatedS3Reader` threads!
    pub fn with_bandwidth_limit(bytes_per_sec: u64) -> Arc<Self> {
        let t = Self::new();
        t.set_bandwidth_limit(Some(bytes_per_sec));
        t
    }

    /// Configure or clear the shared NIC bandwidth limit (bytes/sec).
    pub fn set_bandwidth_limit(&self, bytes_per_sec: Option<u64>) {
        self.bandwidth_bytes_per_sec
            .store(bytes_per_sec.unwrap_or(0), Ordering::Relaxed);
    }

    /// Current aggregate NIC bandwidth limit in bytes/sec (`None` = unlimited).
    pub fn bandwidth_limit(&self) -> Option<u64> {
        let v = self.bandwidth_bytes_per_sec.load(Ordering::Relaxed);
        if v == 0 {
            None
        } else {
            Some(v)
        }
    }

    /// Pace an aggregate NIC transfer of `bytes` at `effective_bps` bytes/sec using a lock-free
    /// atomic pacing clock so concurrent threads genuinely share the NIC link!
    pub(crate) fn pace_transfer(&self, bytes: u64, override_bps: Option<u64>) {
        let shared_bps = self.bandwidth_bytes_per_sec.load(Ordering::Relaxed);
        let effective_bps = match (shared_bps, override_bps) {
            (0, None) | (0, Some(0)) => return,
            (0, Some(b)) => b,
            (s, None) | (s, Some(0)) => s,
            (s, Some(b)) => s.min(b),
        };
        if bytes == 0 {
            return;
        }
        let transfer_ns = ((bytes as u128 * 1_000_000_000u128) / effective_bps as u128).max(1) as u64;
        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let mut cur = self.next_nic_free_ns.load(Ordering::Acquire);
        let finish_ns = loop {
            let start = cur.max(now_ns);
            let next = start.saturating_add(transfer_ns);
            match self.next_nic_free_ns.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break next,
                Err(actual) => cur = actual,
            }
        };
        if finish_ns > now_ns {
            std::thread::sleep(Duration::from_nanos(finish_ns - now_ns));
        }
    }

    #[inline]
    pub fn record_read(&self, bytes: u64, rtt_ms: u64) {
        self.get_count.fetch_add(1, Ordering::Relaxed);
        self.bytes_read.fetch_add(bytes, Ordering::Relaxed);
        if rtt_ms > 0 {
            self.simulated_rtt_ms.fetch_add(rtt_ms, Ordering::Relaxed);
        }
    }

    #[inline]
    pub fn get_count(&self) -> u64 {
        self.get_count.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn simulated_rtt_ms(&self) -> u64 {
        self.simulated_rtt_ms.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> IoTelemetrySnapshot {
        IoTelemetrySnapshot {
            get_count: self.get_count(),
            bytes_read: self.bytes_read(),
            simulated_rtt_ms: self.simulated_rtt_ms(),
        }
    }

    pub fn reset(&self) {
        self.get_count.store(0, Ordering::Relaxed);
        self.bytes_read.store(0, Ordering::Relaxed);
        self.simulated_rtt_ms.store(0, Ordering::Relaxed);
        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.next_nic_free_ns.store(now_ns, Ordering::Release);
    }
}

/// Explicit range-read I/O abstraction (ZERO `mmap`! Safe for stateless S3/NVMe pods).
pub trait ByteRangeReader: Send + Sync {
    /// Total byte length of the underlying immutable object.
    fn len(&self) -> Result<u64>;

    /// Read exact byte range `[offset .. offset + len]` via `pread` or HTTP Range-GET.
    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>>;

    /// Serve `[offset .. offset + len]` directly from RAM if already resident (zero disk/network
    /// I/O), allowing `read_ranges_coalesced_parallel` to avoid cross-thread pool hops on warm hits.
    fn try_read_range_in_ram(&self, _offset: u64, _len: usize) -> Option<Vec<u8>> {
        None
    }

    /// Serve `[offset .. offset + len]` from local RAM or NVMe cache ONLY (zero remote GETs).
    fn try_read_range_cached(&self, offset: u64, len: usize) -> Result<Option<Vec<u8>>> {
        Ok(self.try_read_range_in_ram(offset, len))
    }

    /// Read `[offset .. offset + len]` without populating a coalesced super-span into cache
    /// (individual member chunks are cached separately via `cache_range_hint`).
    fn read_range_uncached(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.read_range(offset, len)
    }

    /// Best-effort cache population hint for an individual chunk sliced from a coalesced cold GET.
    fn cache_range_hint(&self, _offset: u64, _data: &[u8]) {}

    /// Optional telemetry handle for GET count & byte accounting.
    fn telemetry(&self) -> Option<&Arc<IoTelemetry>> {
        None
    }

    fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
}

/// Disk-backed `ByteRangeReader` using lock-free positional `pread(2)` (`FileExt::read_exact_at`).
pub struct LocalFileReader {
    path: PathBuf,
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: std::sync::Mutex<File>,
    file_len: u64,
    telemetry: Arc<IoTelemetry>,
}

impl LocalFileReader {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_telemetry(path, IoTelemetry::new())
    }

    pub fn open_with_telemetry(
        path: impl AsRef<Path>,
        telemetry: Arc<IoTelemetry>,
    ) -> Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let file = File::open(&path_buf)?;
        let file_len = file.metadata()?.len();
        Ok(Self {
            path: path_buf,
            #[cfg(unix)]
            file,
            #[cfg(not(unix))]
            file: std::sync::Mutex::new(file),
            file_len,
            telemetry,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get_count(&self) -> u64 {
        self.telemetry.get_count()
    }

    pub fn bytes_read(&self) -> u64 {
        self.telemetry.bytes_read()
    }

    pub fn reset_stats(&self) {
        self.telemetry.reset();
    }
}

impl ByteRangeReader for LocalFileReader {
    fn len(&self) -> Result<u64> {
        Ok(self.file_len)
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        if offset.saturating_add(len as u64) > self.file_len {
            return Err(StorageError::Corrupt {
                kind: "LocalFileReader",
                detail: format!(
                    "range {}..{} exceeds file len {}",
                    offset,
                    offset.saturating_add(len as u64),
                    self.file_len
                ),
            });
        }
        let mut buf = vec![0u8; len];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.file.read_exact_at(&mut buf, offset)?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = self.file.lock().unwrap();
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut buf)?;
        }
        self.telemetry.record_read(len as u64, 0);
        Ok(buf)
    }

    fn telemetry(&self) -> Option<&Arc<IoTelemetry>> {
        Some(&self.telemetry)
    }
}

/// In-memory `ByteRangeReader` for unit tests and zero-disk benchmarks.
pub struct MemoryByteReader {
    bytes: Arc<Vec<u8>>,
    telemetry: Arc<IoTelemetry>,
    track_coalesced_gets: bool,
}

impl MemoryByteReader {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self::from_arc(Arc::new(bytes))
    }

    /// Zero-copy constructor sharing an immutable in-memory `.seg` byte buffer
    /// (used by mirrored hot-tail chunks in `HotTailMirror`).
    pub fn from_arc(bytes: Arc<Vec<u8>>) -> Self {
        Self {
            bytes,
            telemetry: IoTelemetry::new(),
            track_coalesced_gets: false,
        }
    }

    pub fn with_telemetry(bytes: Vec<u8>, telemetry: Arc<IoTelemetry>) -> Self {
        Self {
            bytes: Arc::new(bytes),
            telemetry,
            track_coalesced_gets: true,
        }
    }

    pub fn get_count(&self) -> u64 {
        self.telemetry.get_count()
    }

    pub fn bytes_read(&self) -> u64 {
        self.telemetry.bytes_read()
    }

    pub fn reset_stats(&self) {
        self.telemetry.reset();
    }
}

impl ByteRangeReader for MemoryByteReader {
    fn len(&self) -> Result<u64> {
        Ok(self.bytes.len() as u64)
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let start = offset as usize;
        let end = start.checked_add(len).ok_or_else(|| StorageError::Corrupt {
            kind: "MemoryByteReader",
            detail: "range overflow".into(),
        })?;
        if end > self.bytes.len() {
            return Err(StorageError::Corrupt {
                kind: "MemoryByteReader",
                detail: format!("range {start}..{end} exceeds len {}", self.bytes.len()),
            });
        }
        self.telemetry.record_read(len as u64, 0);
        Ok(self.bytes[start..end].to_vec())
    }

    fn try_read_range_in_ram(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        if self.track_coalesced_gets {
            None
        } else {
            self.read_range(offset, len).ok()
        }
    }

    fn telemetry(&self) -> Option<&Arc<IoTelemetry>> {
        Some(&self.telemetry)
    }
}

/// Simulated S3 object-store `ByteRangeReader` with injectable per-GET RTT (e.g. `45 ms`),
/// optional aggregate NIC bandwidth cap (`bytes_per_sec`), and atomic `get_count`, `bytes_read`,
/// and `simulated_rtt_ms` telemetry!
pub struct SimulatedS3Reader {
    inner: Arc<dyn ByteRangeReader>,
    rtt: Duration,
    real_sleep: bool,
    bandwidth_bytes_per_sec: Option<u64>,
    telemetry: Arc<IoTelemetry>,
}

impl SimulatedS3Reader {
    pub fn wrap(inner: Arc<dyn ByteRangeReader>, rtt: Duration) -> Self {
        Self::wrap_with_telemetry(inner, rtt, IoTelemetry::new())
    }

    pub fn wrap_with_telemetry(
        inner: Arc<dyn ByteRangeReader>,
        rtt: Duration,
        telemetry: Arc<IoTelemetry>,
    ) -> Self {
        Self {
            inner,
            rtt,
            real_sleep: true,
            bandwidth_bytes_per_sec: None,
            telemetry,
        }
    }

    pub fn from_file(path: impl AsRef<Path>, rtt: Duration) -> Result<Self> {
        Self::from_file_with_telemetry(path, rtt, IoTelemetry::new())
    }

    pub fn from_file_with_telemetry(
        path: impl AsRef<Path>,
        rtt: Duration,
        telemetry: Arc<IoTelemetry>,
    ) -> Result<Self> {
        let inner = Arc::new(LocalFileReader::open(path)?);
        Ok(Self::wrap_with_telemetry(inner, rtt, telemetry))
    }

    pub fn from_bytes(bytes: Vec<u8>, rtt: Duration) -> Self {
        Self::wrap(Arc::new(MemoryByteReader::new(bytes)), rtt)
    }

    pub fn from_bytes_with_telemetry(
        bytes: Vec<u8>,
        rtt: Duration,
        telemetry: Arc<IoTelemetry>,
    ) -> Self {
        Self::wrap_with_telemetry(Arc::new(MemoryByteReader::new(bytes)), rtt, telemetry)
    }

    /// Enable or disable actual `std::thread::sleep(rtt)` on each range-GET (default `true`).
    pub fn with_real_sleep(mut self, enabled: bool) -> Self {
        self.real_sleep = enabled;
        self
    }

    /// Throttle simulated S3 transfer speed to `bytes_per_sec` (e.g. `500 * 1024 * 1024` for
    /// 500 MB/s NIC). Serializes realistically across concurrent readers sharing the same
    /// `IoTelemetry` handle!
    pub fn with_bandwidth_bytes_per_sec(mut self, bytes_per_sec: u64) -> Self {
        self.bandwidth_bytes_per_sec = Some(bytes_per_sec);
        self
    }

    pub fn rtt(&self) -> Duration {
        self.rtt
    }

    pub fn get_count(&self) -> u64 {
        self.telemetry.get_count()
    }

    pub fn bytes_read(&self) -> u64 {
        self.telemetry.bytes_read()
    }

    pub fn cumulative_rtt_ms(&self) -> u64 {
        self.telemetry.simulated_rtt_ms()
    }

    pub fn snapshot(&self) -> IoTelemetrySnapshot {
        self.telemetry.snapshot()
    }

    pub fn reset_stats(&self) {
        self.telemetry.reset();
    }
}

impl ByteRangeReader for SimulatedS3Reader {
    fn len(&self) -> Result<u64> {
        self.inner.len()
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        if self.real_sleep && !self.rtt.is_zero() {
            std::thread::sleep(self.rtt);
        }
        let buf = self.inner.read_range(offset, len)?;
        if self.real_sleep {
            self.telemetry
                .pace_transfer(buf.len() as u64, self.bandwidth_bytes_per_sec);
        }
        self.telemetry
            .record_read(buf.len() as u64, self.rtt.as_millis() as u64);
        Ok(buf)
    }

    fn telemetry(&self) -> Option<&Arc<IoTelemetry>> {
        Some(&self.telemetry)
    }
}

/// Thin adapter bridging `SegmentByteSource` onto `ByteRangeReader` so `SegmentReader`
/// reuses its coalesced parallel range-GET engine and PAX-256 mini-block reader unchanged.
struct ByteSourceAdapter(Arc<dyn crate::storage::object_store::SegmentByteSource>);

impl ByteRangeReader for ByteSourceAdapter {
    fn len(&self) -> Result<u64> {
        Ok(self.0.len())
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.0.read_range(offset, len)
    }

    fn try_read_range_in_ram(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        self.0.try_read_range_in_ram(offset, len)
    }

    fn try_read_range_cached(&self, offset: u64, len: usize) -> Result<Option<Vec<u8>>> {
        self.0.try_read_range_cached(offset, len)
    }

    fn read_range_uncached(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.0.read_range_uncached(offset, len)
    }

    fn cache_range_hint(&self, offset: u64, data: &[u8]) {
        self.0.cache_range_hint(offset, data);
    }
}

/// Stateless reader for one immutable `OCSF-Seg v1` segment file.
///
/// Memoizes immutable decoded metadata on first access so repeat scans over the same `.seg`
/// file pay zero redundant filter deserialization or Zstd dictionary parsing:
/// - Per-stripe dual `BinaryFuse8` [`StripeFilters`] with per-stripe singleflight (`FP-5D`)
/// - Segment-level raw-token `BinaryFuse16` (`OnceLock<Arc<FuseFilter>>`)
/// - Pre-parsed per-stripe shared Zstd `DecoderDictionary<'static>`
/// - Pre-parsed per-column inline Zstd `DecoderDictionary<'static>`
/// - Precomputed immutable column/array-leaf dtype summaries (`CP-8`)
/// Bitmask flags for segment-wide column dtype summaries (`CP-8`, Opus `H1`), preserving the
/// exact union of numeric/boolean/string types across stripes (e.g. Int64 + Float64 -> Float64!).
pub const DTYPE_BIT_STRING: u8 = 1 << 0;
pub const DTYPE_BIT_INT64: u8 = 1 << 1;
pub const DTYPE_BIT_UINT64: u8 = 1 << 2;
pub const DTYPE_BIT_FLOAT64: u8 = 1 << 3;
pub const DTYPE_BIT_BOOL: u8 = 1 << 4;
pub const DTYPE_BIT_FIXED16: u8 = 1 << 5;

#[inline]
pub const fn column_dtype_bit(dtype: ColumnDtype) -> u8 {
    match dtype {
        ColumnDtype::String => DTYPE_BIT_STRING,
        ColumnDtype::Int64 => DTYPE_BIT_INT64,
        ColumnDtype::UInt64 => DTYPE_BIT_UINT64,
        ColumnDtype::Float64 => DTYPE_BIT_FLOAT64,
        ColumnDtype::Bool => DTYPE_BIT_BOOL,
        ColumnDtype::Fixed16 => DTYPE_BIT_FIXED16,
    }
}

pub struct SegmentReader {
    reader_instance_id: u64,
    reader: Arc<dyn ByteRangeReader>,
    file_len: u64,
    footer: SegmentFooter,
    id_filter: Option<FuseFilter>,
    stripe_id_filters: Vec<Option<FuseFilter>>,
    mb_id_filters: Vec<Vec<Option<FuseFilter>>>,
    expected_sha256: [u8; 32],
    has_cached_stripe_filters: AtomicBool,
    raw_token_filter_key: Option<RawTokenFilterCacheKey>,
    raw_token_filter_tail_corrupt: bool,
    has_cached_zstd_dicts: AtomicBool,
    estimated_heap_bytes: usize,
    may_have_spilled_root_columns: bool,
    col_dtype_masks: HashMap<String, u8>,
    array_leaf_dtype_masks: HashMap<String, HashMap<String, u8>>,
}

impl Drop for SegmentReader {
    fn drop(&mut self) {
        if *self.has_cached_stripe_filters.get_mut() {
            global_stripe_filter_cache().evict_reader(self.reader_instance_id);
        }
        if *self.has_cached_zstd_dicts.get_mut() {
            global_zstd_dict_cache().evict_reader(self.reader_instance_id);
        }
    }
}

fn probe_footer_newer_format(footer_raw: &[u8]) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct FooterVersionProbe {
        format_version: u32,
        #[serde(default)]
        min_reader_revision: u32,
    }
    if let Ok(probe) = serde_json::from_slice::<FooterVersionProbe>(footer_raw) {
        if probe.format_version > SEGMENT_MAX_SUPPORTED_FORMAT_VERSION {
            return Err(StorageError::NewerFormat {
                kind: "segment",
                found: probe.format_version,
                min_reader: probe.format_version,
                supported: SEGMENT_MAX_SUPPORTED_FORMAT_VERSION,
            });
        }
        if probe.min_reader_revision > crate::storage::SEGMENT_READER_REVISION {
            return Err(StorageError::NewerFormat {
                kind: "segment footer revision",
                found: probe.min_reader_revision,
                min_reader: probe.min_reader_revision,
                supported: crate::storage::SEGMENT_READER_REVISION,
            });
        }
    }
    Ok(())
}

fn estimate_column_chunk_meta_heap_bytes(meta: &ColumnChunkMeta) -> usize {
    meta.mini_chunks
        .capacity()
        .saturating_mul(std::mem::size_of::<crate::storage::writer::MiniChunkMeta>())
        .saturating_add(meta.fsst_sym_table.capacity())
        .saturating_add(meta.col_zstd_dict.capacity())
}

fn estimate_segment_reader_heap_bytes(
    footer: &SegmentFooter,
    id_filter: &Option<FuseFilter>,
    stripe_id_filters: &[Option<FuseFilter>],
    mb_id_filters: &[Vec<Option<FuseFilter>>],
    col_dtype_masks: &HashMap<String, u8>,
    array_leaf_dtype_masks: &HashMap<String, HashMap<String, u8>>,
) -> usize {
    let mut bytes = std::mem::size_of::<SegmentReader>();
    if let Some(f) = id_filter {
        bytes = bytes.saturating_add(f.estimated_heap_bytes());
    }
    bytes = bytes.saturating_add(
        stripe_id_filters
            .len()
            .saturating_mul(std::mem::size_of::<Option<FuseFilter>>()),
    );
    for f in stripe_id_filters.iter().flatten() {
        bytes = bytes.saturating_add(f.estimated_heap_bytes());
    }
    for per_mb in mb_id_filters {
        bytes = bytes.saturating_add(
            per_mb
                .capacity()
                .saturating_mul(std::mem::size_of::<Option<FuseFilter>>()),
        );
        for f in per_mb.iter().flatten() {
            bytes = bytes.saturating_add(f.estimated_heap_bytes());
        }
    }

    // Footer string lists, metadata, and stripe/column/mini-block directories.
    bytes = bytes
        .saturating_add(footer.meta.segment_id.capacity())
        .saturating_add(footer.meta.path.capacity())
        .saturating_add(footer.meta.tenant_id.capacity())
        .saturating_add(footer.meta.source_type_ids.capacity().saturating_mul(2))
        .saturating_add(
            footer
                .meta
                .enrichment_provenance
                .capacity()
                .saturating_mul(std::mem::size_of::<EnrichmentProvenanceEntry>()),
        )
        .saturating_add(
            footer
                .meta
                .source_type_counts
                .len()
                .saturating_mul(std::mem::size_of::<(u16, u64)>() + 24),
        )
        .saturating_add(footer.id_filter_bytes.capacity())
        .saturating_add(footer.stripe_checksums_xxh3.capacity().saturating_mul(8));
    for ep in &footer.meta.enrichment_provenance {
        bytes = bytes
            .saturating_add(ep.feed_id.capacity())
            .saturating_add(ep.snapshot_sha256.capacity())
            .saturating_add(ep.revision.capacity());
    }
    for name in footer.meta.source_type_names.values() {
        bytes = bytes.saturating_add(std::mem::size_of::<(u16, String)>() + 24 + name.capacity());
    }
    for k in footer.meta.section_bytes.keys() {
        bytes = bytes.saturating_add(std::mem::size_of::<(String, u64)>() + 24 + k.capacity());
    }
    for rev in footer.parser_revisions.values() {
        bytes = bytes.saturating_add(std::mem::size_of::<(u16, String)>() + 24 + rev.capacity());
    }
    for s in &footer.all_scalar_columns {
        bytes = bytes.saturating_add(std::mem::size_of::<String>() + s.capacity());
    }
    for s in &footer.all_array_paths {
        bytes = bytes.saturating_add(std::mem::size_of::<String>() + s.capacity());
    }
    for s in &footer.shredded_unmapped_paths {
        bytes = bytes.saturating_add(std::mem::size_of::<String>() + s.capacity());
    }
    for r in &footer.source_type_ranges {
        bytes = bytes
            .saturating_add(std::mem::size_of::<SourceTypeRange>())
            .saturating_add(r.source_type.capacity());
    }
    for s in &footer.stripes {
        bytes = bytes
            .saturating_add(std::mem::size_of::<StripeDirectory>())
            .saturating_add(s.source_type_ids.capacity().saturating_mul(2))
            .saturating_add(
                s.id_ranges
                    .capacity()
                    .saturating_mul(std::mem::size_of::<(u16, u32, u32, [u8; 16], [u8; 16])>()),
            )
            .saturating_add(s.id_filter_bytes.capacity())
            .saturating_add(
                s.super_blocks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<crate::storage::writer::SuperBlockDir>()),
            );
        for mb in &s.mini_blocks {
            bytes = bytes
                .saturating_add(std::mem::size_of::<crate::storage::writer::MiniBlockDir>())
                .saturating_add(
                    mb.id_ranges
                        .capacity()
                        .saturating_mul(std::mem::size_of::<(u16, u32, u32, [u8; 16], [u8; 16])>()),
                )
                .saturating_add(mb.id_filter_bytes.capacity());
        }
        for (k, meta) in &s.columns {
            bytes = bytes
                .saturating_add(std::mem::size_of::<String>() + k.capacity())
                .saturating_add(std::mem::size_of::<ColumnChunkMeta>() + 48)
                .saturating_add(estimate_column_chunk_meta_heap_bytes(meta));
        }
        for (k, arr) in &s.arrays {
            bytes = bytes
                .saturating_add(std::mem::size_of::<String>() + k.capacity())
                .saturating_add(arr.array_path.capacity())
                .saturating_add(
                    arr.level_offset_chunks
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ColumnChunkMeta>()),
                );
            for (ck, cm) in &arr.columns {
                bytes = bytes
                    .saturating_add(std::mem::size_of::<String>() + ck.capacity())
                    .saturating_add(std::mem::size_of::<ColumnChunkMeta>() + 48)
                    .saturating_add(estimate_column_chunk_meta_heap_bytes(cm));
            }
        }
    }
    for k in col_dtype_masks.keys() {
        bytes = bytes.saturating_add(std::mem::size_of::<String>() + k.capacity() + 16);
    }
    for (k, m) in array_leaf_dtype_masks {
        bytes = bytes.saturating_add(std::mem::size_of::<String>() + k.capacity() + 32);
        for ck in m.keys() {
            bytes = bytes.saturating_add(std::mem::size_of::<String>() + ck.capacity() + 16);
        }
    }
    bytes
}

/// Largest stripe the reader accepts. Writers cut stripes far below this; a footer that says
/// more is corrupt (R2: `stripes[0].row_count = 2147483647` aborted the process).
const MAX_STRIPE_ROWS_ON_READ: u32 = 1 << 24;

/// Cheap structural checks on a parsed footer, for older segments that carry no footer
/// checksum and crafted v3 envelopes: stripes are contiguous, indexed sequentially, bounded,
/// and match `meta.row_count` / `meta.stripe_count`.
fn validate_footer_row_layout(footer: &SegmentFooter) -> Result<()> {
    let corrupt = |detail: String| StorageError::Corrupt {
        kind: "OCSF-Seg footer",
        detail,
    };
    let mut next_row: u64 = 0;
    for (i, s) in footer.stripes.iter().enumerate() {
        if s.stripe_idx as usize != i {
            return Err(corrupt(format!(
                "stripe {i} has mismatched stripe_idx {}",
                s.stripe_idx
            )));
        }
        if s.row_count == 0 || s.row_count > MAX_STRIPE_ROWS_ON_READ {
            return Err(corrupt(format!("stripe {i} row_count {} out of range", s.row_count)));
        }
        if u64::from(s.row_start) != next_row {
            return Err(corrupt(format!(
                "stripe {i} row_start {} does not follow previous stripes ({next_row})",
                s.row_start
            )));
        }
        if s.min_event_time_ms > s.max_event_time_ms {
            return Err(corrupt(format!(
                "stripe {i} has inverted event_time bounds ({} > {})",
                s.min_event_time_ms, s.max_event_time_ms
            )));
        }
        if footer.meta.min_event_time_ms > s.min_event_time_ms
            || footer.meta.max_event_time_ms < s.max_event_time_ms
        {
            return Err(corrupt(format!(
                "segment meta event_time bounds [{}, {}] do not enclose stripe {i} [{}, {}]",
                footer.meta.min_event_time_ms,
                footer.meta.max_event_time_ms,
                s.min_event_time_ms,
                s.max_event_time_ms
            )));
        }
        for (mi, mb) in s.mini_blocks.iter().enumerate() {
            let mb_end = mb.row_start.checked_add(mb.row_count).ok_or_else(|| {
                corrupt(format!(
                    "stripe {i} mini_block {mi} row_start+row_count overflow"
                ))
            })?;
            if mb_end > s.row_count {
                return Err(corrupt(format!(
                    "stripe {i} mini_block {mi} row range [{}..{mb_end}] exceeds stripe row_count {}",
                    mb.row_start, s.row_count
                )));
            }
            for &(stid, rel_start, rel_end, _, _) in &mb.id_ranges {
                if rel_start > rel_end || rel_end > mb.row_count {
                    return Err(corrupt(format!(
                        "stripe {i} mini_block {mi} id_range [{rel_start}..{rel_end}] exceeds row_count {}",
                        mb.row_count
                    )));
                }
                if !s.source_type_ids.is_empty() && !s.source_type_ids.contains(&stid) {
                    return Err(corrupt(format!(
                        "stripe {i} mini_block {mi} id_range source_type_id {stid} not in stripe source_type_ids"
                    )));
                }
            }
        }
        for (si, sb) in s.super_blocks.iter().enumerate() {
            let sb_end = sb.row_start.checked_add(sb.row_count).ok_or_else(|| {
                corrupt(format!(
                    "stripe {i} super_block {si} row_start+row_count overflow"
                ))
            })?;
            if sb_end > s.row_count {
                return Err(corrupt(format!(
                    "stripe {i} super_block {si} row range [{}..{sb_end}] exceeds stripe row_count {}",
                    sb.row_start, s.row_count
                )));
            }
        }
        for &(stid, rel_start, rel_end, _, _) in &s.id_ranges {
            if rel_start > rel_end || rel_end > s.row_count {
                return Err(corrupt(format!(
                    "stripe {i} id_range [{rel_start}..{rel_end}] exceeds stripe row_count {}",
                    s.row_count
                )));
            }
            if !s.source_type_ids.is_empty() && !s.source_type_ids.contains(&stid) {
                return Err(corrupt(format!(
                    "stripe {i} id_range source_type_id {stid} not in stripe source_type_ids"
                )));
            }
        }
        let validate_col_meta = |col_name: &str, col: &ColumnChunkMeta| -> Result<()> {
            if col.mini_chunks.is_empty() {
                if col.len == 0 && (col.uncompressed_len > 0 || col.xxh3_64.is_some()) {
                    return Err(corrupt(format!(
                        "stripe {i} column {col_name} has len=0 with uncompressed_len={} / xxh3={:?}",
                        col.uncompressed_len, col.xxh3_64
                    )));
                }
            } else {
                for (ci, mc) in col.mini_chunks.iter().enumerate() {
                    if mc.len == 0 && (mc.uncompressed_len > 0 || mc.xxh3_64.is_some()) {
                        return Err(corrupt(format!(
                            "stripe {i} column {col_name} mini_chunk {ci} has len=0 with uncompressed_len={} / xxh3={:?}",
                            mc.uncompressed_len, mc.xxh3_64
                        )));
                    }
                }
            }
            Ok(())
        };
        for (col_name, col) in &s.columns {
            validate_col_meta(col_name, col)?;
        }
        for (arr_name, arr_dir) in &s.arrays {
            for (leaf_name, col) in &arr_dir.columns {
                validate_col_meta(&format!("{arr_name}.{leaf_name}"), col)?;
            }
        }
        next_row = next_row
            .checked_add(u64::from(s.row_count))
            .ok_or_else(|| corrupt(format!("stripe {i} row_count sum overflow")))?;
    }
    let require_stripe_layout = footer.format_version >= SEGMENT_FORMAT_VERSION_V3
        || footer.raw_ocsf_chunks.is_empty();
    if require_stripe_layout && footer.stripes.is_empty() {
        return Err(corrupt(format!(
            "segment footer has 0 stripes (meta.row_count={}, meta.stripe_count={})",
            footer.meta.row_count, footer.meta.stripe_count
        )));
    }
    if !footer.stripes.is_empty() {
        if footer.meta.stripe_count as usize != footer.stripes.len() {
            return Err(corrupt(format!(
                "meta.stripe_count {} does not match stripes.len() {}",
                footer.meta.stripe_count,
                footer.stripes.len()
            )));
        }
        if next_row != footer.meta.row_count {
            return Err(corrupt(format!(
                "stripes hold {next_row} rows but meta.row_count is {}",
                footer.meta.row_count
            )));
        }
    } else {
        // Legacy v1/v2 raw-only footer (0 stripes, non-empty raw_ocsf_chunks): bound meta.row_count
        // against the sum of raw_ocsf_chunks row counts.
        if footer.meta.stripe_count != 0 {
            return Err(corrupt(format!(
                "0-stripe raw-only footer declares meta.stripe_count {}",
                footer.meta.stripe_count
            )));
        }
        let mut raw_rows: u64 = 0;
        for (i, rc) in footer.raw_ocsf_chunks.iter().enumerate() {
            if rc.row_count == 0 || rc.row_count > MAX_STRIPE_ROWS_ON_READ {
                return Err(corrupt(format!(
                    "raw_ocsf_chunk {i} row_count {} out of range",
                    rc.row_count
                )));
            }
            raw_rows = raw_rows
                .checked_add(u64::from(rc.row_count))
                .ok_or_else(|| corrupt(format!("raw_ocsf_chunk {i} row_count sum overflow")))?;
        }
        if raw_rows != footer.meta.row_count {
            return Err(corrupt(format!(
                "raw_ocsf_chunks hold {raw_rows} rows but meta.row_count is {}",
                footer.meta.row_count
            )));
        }
    }
    Ok(())
}

impl SegmentReader {
    /// Open a segment by reading its tail trailer + Zstd footer in **1 single range-GET**
    /// (for footers <= 256 KiB).
    pub fn open_header(reader: Arc<dyn ByteRangeReader>) -> Result<Self> {
        Self::open_header_with_tail_window(reader, DEFAULT_TAIL_READ_BYTES)
    }

    /// Open a remote or local segment via a `SegmentByteSource` using an adaptive tail probe
    /// (`(file_len / 50).clamp(32 KiB, 128 KiB)`) so compacted L2 segments open in **1 single RTT**
    /// while keeping tail transfer `<= 2%` of object size (`CP-9`).
    pub fn open_source(
        source: Arc<dyn crate::storage::object_store::SegmentByteSource>,
    ) -> Result<Self> {
        let adaptive_tail = (source.len() / 50)
            .clamp(DEFAULT_REMOTE_TAIL_READ_BYTES, 128 * 1024);
        Self::open_source_with_tail_window(source, adaptive_tail)
    }

    /// Open a `SegmentByteSource` with an explicit tail probe window (used by `catalog.rs`
    /// `TailSliceSource` so the probe matches the exact already-fetched tail bytes and never
    /// requests offsets before `TailSliceSource.base_offset`).
    pub(crate) fn open_source_with_tail_window(
        source: Arc<dyn crate::storage::object_store::SegmentByteSource>,
        tail_window_bytes: u64,
    ) -> Result<Self> {
        Self::open_header_with_tail_window(Arc::new(ByteSourceAdapter(source)), tail_window_bytes)
    }

    fn open_header_with_tail_window(
        reader: Arc<dyn ByteRangeReader>,
        tail_window_bytes: u64,
    ) -> Result<Self> {
        let file_len = reader.len()?;
        let min_len = 12 + SEGMENT_TRAILER_LEN as u64;
        if file_len < min_len {
            return Err(StorageError::Corrupt {
                kind: "OCSF-Seg",
                detail: format!("file too small: {file_len} bytes"),
            });
        }

        let probe_window = tail_window_bytes.max(SEGMENT_TRAILER_LEN as u64);
        let tail_len = file_len.min(probe_window) as usize;
        let tail_start = file_len - tail_len as u64;
        let tail = reader.read_range(tail_start, tail_len)?;
        if tail.len() != tail_len {
            return Err(StorageError::Corrupt {
                kind: "OCSF-Seg trailer",
                detail: format!(
                    "short tail read: expected {tail_len} bytes, got {}",
                    tail.len()
                ),
            });
        }

        // Parse 52-byte trailer at EOF.
        let tr = &tail[tail_len - SEGMENT_TRAILER_LEN..];
        let magic: [u8; 8] = tr[44..52].try_into().unwrap();
        if magic != SEGMENT_MAGIC {
            return Err(StorageError::InvalidMagic {
                kind: "OCSF-Seg trailer",
                expected: SEGMENT_MAGIC,
                actual: magic,
            });
        }
        let footer_offset = u64::from_le_bytes(tr[0..8].try_into().unwrap());
        let footer_len = u32::from_le_bytes(tr[8..12].try_into().unwrap()) as usize;
        let expected_sha256: [u8; 32] = tr[12..44].try_into().unwrap();

        let footer_end = footer_offset.checked_add(footer_len as u64).ok_or_else(|| {
            StorageError::Corrupt {
                kind: "OCSF-Seg footer",
                detail: format!("footer range overflow for file_len {file_len}"),
            }
        })?;
        if footer_offset < 12
            || footer_len > MAX_DECOMPRESSED_CHUNK_BYTES
            || footer_end != file_len - SEGMENT_TRAILER_LEN as u64
        {
            return Err(StorageError::Corrupt {
                kind: "OCSF-Seg footer",
                detail: format!(
                    "footer range {footer_offset}..{footer_end} invalid for file_len {file_len}"
                ),
            });
        }

        let footer_compressed: Vec<u8> = if footer_offset >= tail_start {
            let rel = (footer_offset - tail_start) as usize;
            tail[rel..rel + footer_len].to_vec()
        } else {
            // Fetch ONLY the missing prefix `[footer_offset .. tail_start]` and reuse the
            // already-downloaded tail bytes so 0 footer bytes are ever transferred twice.
            let missing_len = (tail_start - footer_offset) as usize;
            let overlap_len = tail_len - SEGMENT_TRAILER_LEN;
            let prefix = reader.read_range(footer_offset, missing_len)?;
            if prefix.len() != missing_len {
                return Err(StorageError::Corrupt {
                    kind: "OCSF-Seg footer",
                    detail: format!(
                        "short footer prefix read: expected {missing_len} bytes, got {}",
                        prefix.len()
                    ),
                });
            }
            let mut buf = Vec::with_capacity(footer_len);
            buf.extend_from_slice(&prefix);
            buf.extend_from_slice(&tail[..overlap_len]);
            buf
        };

        // Self-describing version dispatch with ZERO extra GETs:
        // - v3 (`SEGMENT_FORMAT_VERSION_V3 == 3`): `SEG3` zero-`unsafe` compact binary envelope
        //   (60-byte header + out-of-line binary blob arena + compressed binary footer body).
        // - v2 (`SEGMENT_FORMAT_VERSION == 2`): Zstd-compressed JSON starting with `{`
        //   (`#[serde(default)]` + unknown fields ignored cleanly for N-1 rolling-upgrade safety).
        // - v1 (`SEGMENT_FORMAT_VERSION_V1 == 1`): legacy positional `bincode` starting with LE `1u32`.
        let (mut footer, id_filter, stripe_id_filters, mb_id_filters) =
            if footer_compressed.starts_with(&crate::storage::seg_v3::SEG3_FOOTER_MAGIC) {
                let decoded = crate::storage::seg_v3::decode_v3_for_reader(&footer_compressed)?;
                drop(footer_compressed);
                validate_footer_row_layout(&decoded.footer)?;
                (
                    decoded.footer,
                    decoded.id_filter,
                    decoded.stripe_id_filters,
                    decoded.mb_id_filters,
                )
            } else {
                let footer_raw = zstd_decode_stream_bounded(
                    footer_compressed.as_slice(),
                    MAX_DECOMPRESSED_CHUNK_BYTES,
                )?;
                drop(footer_compressed);
                let mut footer: SegmentFooter = if footer_raw.first() == Some(&b'{') {
                    let signed = match crate::storage::writer::verify_footer_checksum(&footer_raw) {
                        Ok(signed) => signed,
                        Err(detail) => {
                            // Round 3 #11 (R2 E3-2): probe version on checksum error so a file from a
                            // newer writer is still refused with `NewerFormat` instead of a checksum error.
                            probe_footer_newer_format(&footer_raw)?;
                            return Err(StorageError::Corrupt {
                                kind: "OCSF-Seg footer",
                                detail,
                            });
                        }
                    };
                    let parsed: SegmentFooter = match serde_json::from_slice(&footer_raw) {
                        Ok(p) => p,
                        Err(err) => {
                            // Round 3 #11 (R2 E3-2): probe version on deserialize failure so a future
                            // incompatible schema still produces a clear `NewerFormat` upgrade error.
                            probe_footer_newer_format(&footer_raw)?;
                            return Err(err.into());
                        }
                    };
                    if parsed.format_version > SEGMENT_MAX_SUPPORTED_FORMAT_VERSION {
                        return Err(StorageError::NewerFormat {
                            kind: "segment",
                            found: parsed.format_version,
                            min_reader: parsed.format_version,
                            supported: SEGMENT_MAX_SUPPORTED_FORMAT_VERSION,
                        });
                    }
                    if parsed.min_reader_revision > crate::storage::SEGMENT_READER_REVISION {
                        return Err(StorageError::NewerFormat {
                            kind: "segment footer revision",
                            found: parsed.min_reader_revision,
                            min_reader: parsed.min_reader_revision,
                            supported: crate::storage::SEGMENT_READER_REVISION,
                        });
                    }
                    // A checksum field that is not the trailing signed field means the footer was edited.
                    if parsed.footer_xxh3.is_some() && !signed {
                        return Err(StorageError::Corrupt {
                            kind: "OCSF-Seg footer",
                            detail: "footer_xxh3 is present but is not the trailing signed field"
                                .into(),
                        });
                    }
                    if parsed.format_version != SEGMENT_FORMAT_VERSION {
                        return Err(StorageError::UnsupportedVersion(parsed.format_version));
                    }
                    parsed
                } else {
                    let legacy: LegacySegmentFooterV1 = bincode::deserialize(&footer_raw)?;
                    let parsed: SegmentFooter = legacy.into();
                    if parsed.format_version != SEGMENT_FORMAT_VERSION_V1 {
                        return Err(StorageError::UnsupportedVersion(parsed.format_version));
                    }
                    parsed
                };
                drop(footer_raw);

                validate_footer_row_layout(&footer)?;

                // Free raw serialized `id_filter_bytes` immediately after parsing into `FuseFilter`s so
                // `SegmentReader` never retains 2x duplicated ID-filter buffers in RAM.
                let raw_seg_id_filter = std::mem::take(&mut footer.id_filter_bytes);
                let id_filter = if raw_seg_id_filter.is_empty() {
                    None
                } else {
                    Some(FuseFilter::from_bytes(&raw_seg_id_filter)?)
                };
                drop(raw_seg_id_filter);

                let mut stripe_id_filters = Vec::with_capacity(footer.stripes.len());
                let mut mb_id_filters = Vec::with_capacity(footer.stripes.len());
                for s in &mut footer.stripes {
                    let raw_stripe_id_filter = std::mem::take(&mut s.id_filter_bytes);
                    if raw_stripe_id_filter.is_empty() {
                        stripe_id_filters.push(None);
                    } else {
                        stripe_id_filters.push(Some(FuseFilter::from_bytes(&raw_stripe_id_filter)?));
                    }
                    drop(raw_stripe_id_filter);
                    let mut per_mb = Vec::with_capacity(s.mini_blocks.len());
                    for mb in &mut s.mini_blocks {
                        let raw_mb_id_filter = std::mem::take(&mut mb.id_filter_bytes);
                        if raw_mb_id_filter.is_empty() {
                            per_mb.push(None);
                        } else {
                            per_mb.push(Some(FuseFilter::from_bytes(&raw_mb_id_filter)?));
                        }
                    }
                    mb_id_filters.push(per_mb);
                }

                (footer, id_filter, stripe_id_filters, mb_id_filters)
            };

        // Collapse pre-fix legacy segments whose `enrichment_provenance` accumulated tens of
        // thousands of rolling `prevalence@live-rN` revisions across compactions so opening them
        // immediately releases excess Vec capacity instead of retaining multi-MiB metadata in
        // `SegmentReader` and `LiveSegment.meta`.
        if footer.meta.enrichment_provenance.len() > 1 {
            footer.meta.enrichment_provenance = crate::storage::compact_enrichment_provenance(
                std::mem::take(&mut footer.meta.enrichment_provenance),
            );
        }

        // Piggyback `seg_raw_filter` directly from the already-fetched `tail` buffer into
        // `global_raw_token_filter_cache()` with 0 extra object-store RPCs whenever the entire
        // `seg_raw_filter` slice falls within `[tail_start .. tail_start + tail.len()]` AND the
        // cache has free room (zero-eviction speculative piggyback — Fable P2-6).
        //
        // CRE P1-6 / Fable P3: Key includes `(tenant_id, segment_id, file_len, offset, len,
        // xxh3_64, expected_sha256)`. Legacy segments carrying NEITHER `seg_raw_filter_xxh3_64`
        // NOR a non-zero trailer SHA-256 skip the shared cross-reader cache completely so an
        // unverified legacy filter can never be served across readers or tenants.
        let trailer_sha256 = (expected_sha256 != [0u8; 32]).then_some(expected_sha256);
        let raw_token_filter_key = (footer.seg_raw_filter_len > 0
            && (footer.seg_raw_filter_xxh3_64.is_some() || trailer_sha256.is_some()))
        .then(|| RawTokenFilterCacheKey {
            tenant_id: footer.meta.tenant_id.clone(),
            segment_id: footer.meta.segment_id.clone(),
            file_len,
            offset: footer.seg_raw_filter_offset,
            len: footer.seg_raw_filter_len,
            xxh3_64: footer.seg_raw_filter_xxh3_64,
            expected_sha256: trailer_sha256,
        });
        let mut raw_token_filter_tail_corrupt = false;
        if let Some(ref key) = raw_token_filter_key {
            let rf_off = footer.seg_raw_filter_offset;
            let rf_len = footer.seg_raw_filter_len as usize;
            if rf_len <= MAX_DECOMPRESSED_CHUNK_BYTES && rf_off >= tail_start {
                if let Some(rf_end) = rf_off.checked_add(rf_len as u64) {
                    let tail_end = tail_start.saturating_add(tail.len() as u64);
                    if rf_end <= tail_end {
                        let rel = (rf_off - tail_start) as usize;
                        let slice = &tail[rel..rel + rf_len];
                        if verify_xxh3_checksum(
                            "SegmentRawFilter",
                            footer.seg_raw_filter_xxh3_64,
                            slice,
                        )
                        .is_err()
                        {
                            raw_token_filter_tail_corrupt = true;
                        } else {
                            let cache = global_raw_token_filter_cache();
                            let est_raw_bytes =
                                RawTokenFilterCache::entry_est_bytes(key, rf_len);
                            if !cache.contains_key(key) && cache.has_room_for(est_raw_bytes) {
                                match FuseFilter::from_bytes(slice) {
                                    Ok(parsed) => {
                                        let parsed = Arc::new(parsed);
                                        let filter_bytes = parsed.estimated_heap_bytes();
                                        cache.insert_if_absent_no_evict(
                                            key.clone(),
                                            parsed,
                                            filter_bytes,
                                        );
                                    }
                                    Err(_) => {
                                        raw_token_filter_tail_corrupt = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        let reader_instance_id = NEXT_SEGMENT_READER_INSTANCE_ID.fetch_add(1, Ordering::Relaxed);
        let mut has_cached_stripe_filters = false;
        if footer.seg_raw_filter_len == 0 && footer.stripes.len() == 1 {
            // NAN-6525 P0.2: Single-stripe segments elide `seg_raw_filter` and place
            // `stripes[0]`'s dual `BinaryFuse8` filter blob immediately before `footer_offset`.
            // Piggyback it directly from the already-fetched `tail` buffer into
            // `global_stripe_filter_cache()` (zero-eviction) so single-stripe S3/R2 opens incur
            // 0 extra GET requests on filter pruning! If checksum or decode fails, skip caching
            // so `read_stripe_filters(0)` propagates the exact `StorageError` cleanly.
            let s0 = &footer.stripes[0];
            let sf_off = s0.filter_offset;
            let sf_len = s0.filter_len as usize;
            if sf_len > 0 && sf_len <= MAX_DECOMPRESSED_CHUNK_BYTES && sf_off >= tail_start {
                if let Some(sf_end) = sf_off.checked_add(sf_len as u64) {
                    let tail_end = tail_start.saturating_add(tail.len() as u64);
                    if sf_end <= tail_end {
                        let rel = (sf_off - tail_start) as usize;
                        let slice = &tail[rel..rel + sf_len];
                        if verify_xxh3_checksum("StripeFilters", s0.filter_xxh3_64, slice).is_ok()
                        {
                            let cache = global_stripe_filter_cache();
                            if cache.has_room_for(reader_instance_id, s0.stripe_idx, sf_len) {
                                if let Ok(parsed) = StripeFilters::from_bytes(slice) {
                                    let parsed = Arc::new(parsed);
                                    let filter_bytes = parsed.estimated_heap_bytes().max(1);
                                    if cache.insert_if_absent_no_evict(
                                        reader_instance_id,
                                        s0.stripe_idx,
                                        parsed,
                                        filter_bytes,
                                    ) {
                                        has_cached_stripe_filters = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        drop(tail);

        let mut col_dtype_masks: HashMap<String, u8> =
            HashMap::with_capacity(footer.all_scalar_columns.len());
        let mut array_leaf_dtype_masks: HashMap<String, HashMap<String, u8>> =
            HashMap::with_capacity(footer.all_array_paths.len());
        for s in &footer.stripes {
            for (col_path, meta) in &s.columns {
                let bit = column_dtype_bit(meta.dtype);
                if let Some(mask) = col_dtype_masks.get_mut(col_path) {
                    *mask |= bit;
                } else {
                    col_dtype_masks.insert(col_path.clone(), bit);
                }
            }
            for (arr_path, arr_dir) in &s.arrays {
                let leaf_map = if let Some(existing) = array_leaf_dtype_masks.get_mut(arr_path) {
                    existing
                } else {
                    array_leaf_dtype_masks
                        .entry(arr_path.clone())
                        .or_insert_with(|| HashMap::with_capacity(arr_dir.columns.len()))
                };
                for (child_name, child_meta) in &arr_dir.columns {
                    let bit = column_dtype_bit(child_meta.dtype);
                    if let Some(mask) = leaf_map.get_mut(child_name) {
                        *mask |= bit;
                    } else {
                        leaf_map.insert(child_name.clone(), bit);
                    }
                }
            }
        }

        let estimated_heap_bytes = estimate_segment_reader_heap_bytes(
            &footer,
            &id_filter,
            &stripe_id_filters,
            &mb_id_filters,
            &col_dtype_masks,
            &array_leaf_dtype_masks,
        );
        let may_have_spilled_root_columns = footer.may_have_spilled_root_columns();

        Ok(Self {
            reader_instance_id,
            reader,
            file_len,
            footer,
            id_filter,
            stripe_id_filters,
            mb_id_filters,
            expected_sha256,
            has_cached_stripe_filters: AtomicBool::new(has_cached_stripe_filters),
            raw_token_filter_key,
            raw_token_filter_tail_corrupt,
            has_cached_zstd_dicts: AtomicBool::new(false),
            estimated_heap_bytes,
            may_have_spilled_root_columns,
            col_dtype_masks,
            array_leaf_dtype_masks,
        })
    }

    /// Convenience helper to open a local segment file on disk.
    pub fn open_local(path: impl AsRef<Path>) -> Result<Self> {
        let reader = Arc::new(LocalFileReader::open(path)?);
        Self::open_header(reader)
    }

    #[inline]
    pub fn meta(&self) -> &SegmentMeta {
        &self.footer.meta
    }

    /// Read raw `.seg` bytes `[offset .. offset + len]` from the underlying [`ByteRangeReader`].
    pub fn read_raw_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.reader.read_range(offset, len)
    }

    #[inline]
    pub fn footer(&self) -> &SegmentFooter {
        &self.footer
    }

    /// Trigram index schema version stored in the footer (`0` = legacy 13-path index, `2` = all
    /// string leaves + extended hunt paths + `Keyword` trigrams).
    #[inline]
    pub fn trigram_index_version(&self) -> u8 {
        self.footer.trigram_index_version
    }

    #[inline]
    pub fn ocsf_version(&self) -> OcsfVersion {
        self.footer.ocsf_version
    }

    #[inline]
    pub fn class_uid(&self) -> u32 {
        self.footer.class_uid
    }

    #[inline]
    pub fn stripe_count(&self) -> u32 {
        self.footer.stripes.len() as u32
    }

    #[inline]
    pub fn stripe_dir(&self, stripe_idx: u32) -> Option<&StripeDirectory> {
        self.footer.stripes.get(stripe_idx as usize)
    }

    #[inline]
    pub fn source_type_ranges(&self) -> &[SourceTypeRange] {
        &self.footer.source_type_ranges
    }

    #[inline]
    pub fn source_type_counts(&self) -> &BTreeMap<u16, u64> {
        &self.footer.meta.source_type_counts
    }

    #[inline]
    pub fn parser_revisions(&self) -> &BTreeMap<u16, String> {
        &self.footer.parser_revisions
    }

    #[inline]
    pub fn source_type_names(&self) -> &BTreeMap<u16, String> {
        &self.footer.meta.source_type_names
    }

    #[inline]
    pub fn enrichment_provenance(&self) -> &[EnrichmentProvenanceEntry] {
        &self.footer.meta.enrichment_provenance
    }

    #[inline]
    pub fn shredded_unmapped_paths(&self) -> &[String] {
        &self.footer.shredded_unmapped_paths
    }

    #[inline]
    pub fn scalar_columns(&self) -> &[String] {
        &self.footer.all_scalar_columns
    }

    #[inline]
    pub fn array_paths(&self) -> &[String] {
        &self.footer.all_array_paths
    }

    /// Returns `true` when segment-wide promoted non-`unmapped` scalar columns + array paths reach
    /// the conservative `MAX_PROMOTED_NON_UNMAPPED_COLS - 32` (`480`) spill detection floor,
    /// meaning any stripe carrying `unmapped_tail` may hold `#513+` non-`unmapped` root fields
    /// inside `unmapped_tail["__spilled_root__"]` even when that individual stripe has `< 480`
    /// local columns (Fable P1-1 / CRE P0-3).
    #[inline]
    pub fn may_have_spilled_root_columns(&self) -> bool {
        self.may_have_spilled_root_columns
    }

    #[inline]
    pub fn has_column(&self, stripe_idx: u32, col_path: &str) -> bool {
        self.footer
            .stripes
            .get(stripe_idx as usize)
            .map(|s| s.columns.contains_key(col_path))
            .unwrap_or(false)
    }

    #[inline]
    pub fn reader(&self) -> &Arc<dyn ByteRangeReader> {
        &self.reader
    }

    #[inline]
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// SHA-256 content digest embedded in the immutable segment trailer.
    #[inline]
    pub fn expected_sha256(&self) -> [u8; 32] {
        self.expected_sha256
    }

    #[inline]
    fn array_col_dict_key(arr_path: &str, child_name: &str) -> String {
        format!("{arr_path}\u{1f}{child_name}")
    }

    /// Precomputed segment-wide physical column dtype bitmask summary (`CP-8`, Opus `H1`, O(1)).
    #[inline]
    pub fn col_dtype_masks(&self) -> &HashMap<String, u8> {
        &self.col_dtype_masks
    }

    /// Precomputed segment-wide array-leaf dtype bitmask summary (`CP-8`, Opus `H1`, O(1)).
    #[inline]
    pub fn array_leaf_dtype_masks(&self) -> &HashMap<String, HashMap<String, u8>> {
        &self.array_leaf_dtype_masks
    }

    /// Unique per-instance identity used to key this reader in the process-wide `StripeFilterCache`.
    #[inline]
    pub fn reader_instance_id(&self) -> u64 {
        self.reader_instance_id
    }

    /// Estimated heap bytes retained by this `SegmentReader` (footer directory, parsed ID filters,
    /// FSST symbol tables, column Zstd dicts, and resident segment raw-token filter if cached).
    #[inline]
    pub fn estimated_heap_bytes(&self) -> usize {
        let raw_tok = self
            .cached_segment_raw_token_filter()
            .map_or(0, |f| f.estimated_heap_bytes());
        self.estimated_heap_bytes.saturating_add(raw_tok)
    }

    /// Returns `true` if this segment carries a parsed segment-level UUIDv8 `FuseFilter`.
    #[inline]
    pub fn has_id_filter(&self) -> bool {
        self.id_filter.is_some()
    }

    /// Returns `true` if `stripe_idx` carries a parsed per-stripe UUIDv8 `FuseFilter`.
    #[inline]
    pub fn has_stripe_id_filter(&self, stripe_idx: usize) -> bool {
        self.stripe_id_filters
            .get(stripe_idx)
            .is_some_and(Option::is_some)
    }

    /// Return the memoized [`StripeFilters`] for `stripe_idx` if currently resident in the
    /// process-wide byte-bounded LRU cache, without I/O.
    #[inline]
    pub fn cached_stripe_filters(&self, stripe_idx: u32) -> Option<Arc<StripeFilters>> {
        if !self.has_cached_stripe_filters.load(Ordering::Acquire) {
            return None;
        }
        global_stripe_filter_cache().peek(self.reader_instance_id, stripe_idx)
    }

    /// Return the memoized segment-level raw-token [`FuseFilter`] if currently resident in the
    /// process-wide byte-bounded LRU cache, without I/O.
    #[inline]
    pub fn cached_segment_raw_token_filter(&self) -> Option<Arc<FuseFilter>> {
        if self.raw_token_filter_tail_corrupt {
            return None;
        }
        self.raw_token_filter_key
            .as_ref()
            .and_then(|k| global_raw_token_filter_cache().peek(k))
    }

    /// Returns `true` if this segment's raw-token `BinaryFuse16` is already resident in the
    /// process-wide LRU cache (zero I/O needed).
    #[inline]
    pub fn is_segment_raw_token_filter_cached(&self) -> bool {
        if self.raw_token_filter_tail_corrupt {
            return false;
        }
        self.raw_token_filter_key
            .as_ref()
            .is_some_and(|k| global_raw_token_filter_cache().contains_key(k))
    }

    /// Return the memoized pre-parsed stripe Zstd [`zstd::dict::DecoderDictionary`] if currently
    /// resident in the process-wide byte-bounded LRU cache.
    #[inline]
    pub fn cached_stripe_zstd_dict(
        &self,
        stripe_idx: u32,
    ) -> Option<Arc<zstd::dict::DecoderDictionary<'static>>> {
        if !self.has_cached_zstd_dicts.load(Ordering::Acquire) {
            return None;
        }
        global_zstd_dict_cache().peek(&(self.reader_instance_id, stripe_idx, None))
    }

    /// Return the memoized pre-parsed column Zstd [`zstd::dict::DecoderDictionary`] if currently
    /// resident in the process-wide byte-bounded LRU cache.
    #[inline]
    pub fn cached_col_zstd_dict(
        &self,
        stripe_idx: u32,
        col_path: &str,
    ) -> Option<Arc<zstd::dict::DecoderDictionary<'static>>> {
        if !self.has_cached_zstd_dicts.load(Ordering::Acquire) {
            return None;
        }
        global_zstd_dict_cache().peek(&(
            self.reader_instance_id,
            stripe_idx,
            Some(col_path.to_string()),
        ))
    }

    fn cache_stripe_zstd_dict(
        &self,
        stripe_idx: usize,
        compressed_dict: &[u8],
        expected_uncomp_len: usize,
    ) -> Result<Arc<zstd::dict::DecoderDictionary<'static>>> {
        let key = (self.reader_instance_id, stripe_idx as u32, None);
        if self.has_cached_zstd_dicts.load(Ordering::Acquire) {
            if let Some(existing) = global_zstd_dict_cache().get_and_touch(&key) {
                return Ok(existing);
            }
        }
        let dict_raw = zstd_decompress_bounded(compressed_dict, expected_uncomp_len)?;
        let est_bytes = dict_raw.len().saturating_mul(2).saturating_add(65_536);
        let built = Arc::new(zstd::dict::DecoderDictionary::try_copy(&dict_raw)?);
        let (stored, inserted) = global_zstd_dict_cache().get_or_insert(key, built, est_bytes);
        if inserted {
            self.has_cached_zstd_dicts.store(true, Ordering::Release);
        }
        Ok(stored)
    }

    fn get_or_build_col_zstd_dict(
        &self,
        stripe_idx: usize,
        dict_key: &str,
        col_zstd_dict: &[u8],
    ) -> Result<Arc<zstd::dict::DecoderDictionary<'static>>> {
        let key = (
            self.reader_instance_id,
            stripe_idx as u32,
            Some(dict_key.to_string()),
        );
        if self.has_cached_zstd_dicts.load(Ordering::Acquire) {
            if let Some(existing) = global_zstd_dict_cache().get_and_touch(&key) {
                return Ok(existing);
            }
        }
        let dict_raw = zstd_decode_stream_bounded(col_zstd_dict, MAX_DECOMPRESSED_CHUNK_BYTES)?;
        let est_bytes = dict_raw.len().saturating_mul(2).saturating_add(65_536);
        let built = Arc::new(zstd::dict::DecoderDictionary::try_copy(&dict_raw)?);
        let (stored, inserted) = global_zstd_dict_cache().get_or_insert(key, built, est_bytes);
        if inserted {
            self.has_cached_zstd_dicts.store(true, Ordering::Release);
        }
        Ok(stored)
    }

    /// Verify the full segment's preamble magic and SHA-256 checksum against the trailer
    /// using streaming `256 KiB` chunks (O(1) bounded memory — never allocates the whole file!).
    pub fn verify_checksum(&self) -> Result<()> {
        let content_len = self.file_len - 40;
        if content_len < 12 {
            return Err(StorageError::Corrupt {
                kind: "OCSF-Seg",
                detail: "truncated preamble".into(),
            });
        }
        let mut hasher = Sha256Hasher::new();
        let mut pos = 0u64;
        while pos < content_len {
            let take = ((content_len - pos) as usize).min(CHECKSUM_STREAM_CHUNK_BYTES);
            let chunk = self.reader.read_range(pos, take)?;
            if pos == 0 {
                let head_magic: [u8; 8] = chunk[0..8].try_into().unwrap();
                if head_magic != SEGMENT_MAGIC {
                    return Err(StorageError::InvalidMagic {
                        kind: "OCSF-Seg header",
                        expected: SEGMENT_MAGIC,
                        actual: head_magic,
                    });
                }
            }
            hasher.update(&chunk);
            pos += take as u64;
        }
        let actual = hasher.finalize();
        if actual != self.expected_sha256 {
            return Err(StorageError::ChecksumMismatch {
                expected: hex_encode(&self.expected_sha256),
                actual: hex_encode(&actual),
            });
        }
        Ok(())
    }

    /// Resolve the expected `xxh3_64` payload checksum for `stripe_idx`, preferring
    /// `StripeDirectory::xxh3_64` and falling back to non-zero `SegmentFooter::stripe_checksums_xxh3`.
    #[inline]
    pub fn expected_stripe_xxh3(&self, stripe_idx: u32) -> Option<u64> {
        let idx = stripe_idx as usize;
        self.footer
            .stripes
            .get(idx)
            .and_then(|s| s.xxh3_64)
            .or_else(|| {
                self.footer
                    .stripe_checksums_xxh3
                    .get(idx)
                    .copied()
                    .filter(|&v| v != 0)
            })
    }

    /// Read the full serialized payload range `[data_offset .. data_offset + data_len]` for
    /// `stripe_idx` and verify its `xxh3_64` checksum when present in the segment footer.
    pub fn verify_stripe_checksum(&self, stripe_idx: u32) -> Result<()> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        if let Some(expected) = self.expected_stripe_xxh3(stripe_idx) {
            let stripe_bytes = self
                .reader
                .read_range(s_dir.data_offset, s_dir.data_len as usize)?;
            verify_xxh3_checksum("StripePayload", Some(expected), &stripe_bytes)?;
        }
        Ok(())
    }
}

/// Default maximum byte gap between requested column chunks across stripes of one `.seg` file
/// that may be coalesced into a single remote Range-GET (`256 KiB`, overridable via
/// `NANO_OCSF_RANGE_COALESCE_GAP_BYTES`; set to `0` to disable cross-gap coalescing).
///
/// Compact multi-stripe segments (~250 KiB/stripe) coalesce a single column (e.g. `src_endpoint.ip`)
/// across all stripes into 1–2 Range-GETs instead of 10+ individual GCS round-trips, while wide
/// segments with large `raw_data` blobs (>256 KiB apart) stay disjoint and still execute in
/// parallel on `IO_POOL`.
pub const DEFAULT_RANGE_COALESCE_GAP_BYTES: u64 = 256 * 1024;
/// Default cross-stripe coalescing gap threshold for multi-stripe wave column prefetching on
/// containers with `> 5 GiB` RAM (`512 KiB`), allowing compact L1/L2 stripes (~300–500 KiB apart)
/// to coalesce into fewer remote Range-GETs while keeping wasted bytes bounded per saved RTT.
pub const DEFAULT_WAVE_COLUMN_COALESCE_GAP_BYTES: u64 = 512 * 1024;
/// Environment override for [`DEFAULT_RANGE_COALESCE_GAP_BYTES`].
pub const RANGE_COALESCE_GAP_BYTES_ENV: &str = "NANO_OCSF_RANGE_COALESCE_GAP_BYTES";
/// Default upper bound on any single coalesced remote Range-GET span (`4 MiB` on larger hosts,
/// `2 MiB` on `<= 5 GiB` containers) so transient span buffers stay bounded and are dropped
/// immediately after slicing out individual `(offset, len)` member chunks.
pub const DEFAULT_RANGE_COALESCE_MAX_SPAN_BYTES: usize = 4 * 1024 * 1024;

fn parse_env_range_coalesce_gap_bytes() -> Option<u64> {
    std::env::var(RANGE_COALESCE_GAP_BYTES_ENV)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|v| v.min(4 * 1024 * 1024))
}

/// Resolve the configured cross-stripe range-coalescing gap threshold in bytes.
pub fn configured_range_coalesce_gap_bytes() -> u64 {
    parse_env_range_coalesce_gap_bytes().unwrap_or(DEFAULT_RANGE_COALESCE_GAP_BYTES)
}

/// Resolve the cgroup-aware cross-stripe gap coalescing threshold for multi-stripe wave column
/// prefetching (`NANO_OCSF_RANGE_COALESCE_GAP_BYTES` override, else `256 KiB` on `<= 5 GiB`
/// containers and `512 KiB` on larger containers).
pub fn configured_wave_column_coalesce_gap_bytes() -> u64 {
    if let Some(explicit) = parse_env_range_coalesce_gap_bytes() {
        return explicit;
    }
    if crate::sizing::effective_container_memory_mib() <= 5_120 {
        DEFAULT_RANGE_COALESCE_GAP_BYTES
    } else {
        DEFAULT_WAVE_COLUMN_COALESCE_GAP_BYTES
    }
}

/// Resolve the cgroup-RAM-safe maximum coalesced span length in bytes.
pub fn configured_range_coalesce_max_span_bytes() -> usize {
    if crate::sizing::effective_container_memory_mib() <= 5_120 {
        2 * 1024 * 1024
    } else {
        DEFAULT_RANGE_COALESCE_MAX_SPAN_BYTES
    }
}

/// Wave-scoped map of compressed `(offset, len) -> bytes` column chunks prefetched across
/// multiple stripes of a single segment via bounded gap coalescing.
///
/// Coalesced super-span buffers are sliced into individual member chunks and dropped immediately
/// inside `IO_POOL` (while populating cache hints per member chunk via `cache_range_hint`), so
/// this structure holds ONLY the exact compressed column chunks needed by the active wave.
#[derive(Debug, Default)]
pub struct PrefetchedStripeRanges {
    chunks: HashMap<(u64, usize), Vec<u8>>,
    total_bytes: usize,
}

impl PrefetchedStripeRanges {
    /// Look up a previously prefetched compressed byte range.
    #[inline]
    pub fn get(&self, offset: u64, len: usize) -> Option<&[u8]> {
        self.chunks.get(&(offset, len)).map(Vec::as_slice)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// True when every compressed byte range required to decode `meta` (either the single column
    /// block or all of its 256-row mini-chunks) is already present in this prefetch map.
    #[inline]
    pub fn covers_column_meta(&self, meta: &ColumnChunkMeta) -> bool {
        if meta.mini_chunks.is_empty() {
            meta.len == 0 || self.chunks.contains_key(&(meta.offset, meta.len as usize))
        } else {
            meta.mini_chunks
                .iter()
                .all(|mc| mc.len == 0 || self.chunks.contains_key(&(mc.offset, mc.len as usize)))
        }
    }

    fn insert(&mut self, offset: u64, data: Vec<u8>) {
        let len = data.len();
        if self.chunks.insert((offset, len), data).is_none() {
            self.total_bytes = self.total_bytes.saturating_add(len);
        }
    }
}

/// Which rows of a text column have a value, and the text of all of them.
pub type TextColumn = (PresenceBitmap, ByteViewColumn);

/// One decompressed chunk of a text column, see [`SegmentReader::visit_stripe_text`].
pub(crate) enum TextChunk<'a> {
    Empty { rows: usize },
    Fsst { raw: &'a [u8], sym_table: &'a [u8] },
    Clp { raw: &'a [u8] },
}

/// Per-stripe list of physical column names to prefetch for [`SegmentReader::prefetch_multi_segment_stripe_column_ranges`].
pub type StripeColumnPrefetchReq = (u32, Vec<String>);

/// Per-segment request entry for [`SegmentReader::prefetch_multi_segment_stripe_column_ranges`].
pub type SegmentColumnPrefetchReq<'a> = (usize, &'a SegmentReader, &'a [StripeColumnPrefetchReq]);

/// Read ONLY the requested scalar column byte ranges for `stripe_idx`.
/// Exact-adjacent ranges coalesce into 1 GET (0 extra bytes read); disjoint ranges fetch in
/// parallel via `std::thread::scope`. Transparently hydrates `msg_eq_raw` (`message` from
/// `raw_data`) and `uid_eq_id` (`metadata.uid` from `_id`) ONLY when those columns are requested!
impl SegmentReader {
    /// Collect all compressed byte ranges (`(offset, len)`) that [`Self::read_stripe_columns`]
    /// would read for `(stripe_idx, col_paths)`, including any required `zstd_dict` or hidden
    /// `msg_eq_raw` / `uid_eq_id` companion chunks.
    pub fn collect_stripe_column_byte_ranges(
        &self,
        stripe_idx: u32,
        col_paths: &[&str],
    ) -> Result<Vec<(u64, usize)>> {
        self.collect_stripe_column_byte_ranges_inner(stripe_idx, col_paths, true)
    }

    /// Collect compressed byte ranges for ONLY the listed physical columns (and any required
    /// `zstd_dict`) WITHOUT expanding `SkeletonRefZstd.ref_columns` or `has_msg_eq_raw -> raw_data`.
    #[cfg(test)]
    pub(crate) fn collect_stripe_physical_column_byte_ranges(
        &self,
        stripe_idx: u32,
        col_paths: &[&str],
    ) -> Result<Vec<(u64, usize)>> {
        self.collect_stripe_column_byte_ranges_inner(stripe_idx, col_paths, false)
    }

    fn collect_stripe_column_byte_ranges_inner(
        &self,
        stripe_idx: u32,
        col_paths: &[&str],
        expand_closure: bool,
    ) -> Result<Vec<(u64, usize)>> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let mut unique_paths: Vec<&str> = Vec::with_capacity(col_paths.len());
        for &path in col_paths {
            if !unique_paths.contains(&path) {
                unique_paths.push(path);
            }
        }
        let fetch_list: Vec<(&str, &ColumnChunkMeta)> = if expand_closure {
            collect_stripe_column_closure(s_dir, &unique_paths)?
        } else {
            unique_paths
                .iter()
                .filter_map(|&p| s_dir.columns.get_key_value(p).map(|(k, m)| (k.as_str(), m)))
                .collect()
        };
        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(fetch_list.len() * 2 + 1);
        let mut need_stripe_dict = false;
        for (_, meta) in fetch_list {
            if meta.mini_chunks.is_empty() {
                if meta.len > 0 {
                    ranges.push((meta.offset, meta.len as usize));
                }
            } else {
                for mc in &meta.mini_chunks {
                    if mc.len > 0 {
                        if mc.uses_stripe_dict && meta.col_zstd_dict.is_empty() {
                            need_stripe_dict = true;
                        }
                        ranges.push((mc.offset, mc.len as usize));
                    }
                }
            }
        }
        if need_stripe_dict
            && s_dir.zstd_dict_len > 0
            && self.cached_stripe_zstd_dict(stripe_idx).is_none()
        {
            ranges.push((s_dir.zstd_dict_offset, s_dir.zstd_dict_len as usize));
        }
        Ok(ranges)
    }

    /// Prefetch compressed scalar column chunks across multiple stripes of this segment using
    /// bounded cross-stripe gap coalescing on `IO_POOL`.
    pub fn prefetch_stripe_column_ranges(
        &self,
        stripe_reqs: &[(u32, Vec<String>)],
        max_gap_bytes: u64,
        max_span_bytes: usize,
    ) -> Result<PrefetchedStripeRanges> {
        let mut map = Self::prefetch_multi_segment_stripe_column_ranges_inner(
            &[(0usize, self, stripe_reqs)],
            max_gap_bytes,
            max_span_bytes,
            usize::MAX,
            None,
            true,
            true,
        )?;
        Ok(map.remove(&0).unwrap_or_default())
    }

    /// Prefetch ONLY the physical compressed byte ranges of the listed columns (WITHOUT expanding
    /// `SkeletonRefZstd.ref_columns` or `has_msg_eq_raw -> raw_data`) so Tier-3 keyword scans and
    /// `UuidZstd` pushdown never pull unused `ref_columns` from GCS/S3.
    pub(crate) fn prefetch_stripe_physical_column_ranges(
        &self,
        stripe_reqs: &[(u32, Vec<String>)],
        max_gap_bytes: u64,
        max_span_bytes: usize,
    ) -> Result<PrefetchedStripeRanges> {
        self.prefetch_stripe_physical_column_ranges_bounded(
            stripe_reqs,
            max_gap_bytes,
            max_span_bytes,
            usize::MAX,
            None,
        )
    }

    /// Bounded, cancellation-aware variant of [`Self::prefetch_stripe_physical_column_ranges`]
    /// (Fable R1 P2-2).
    pub(crate) fn prefetch_stripe_physical_column_ranges_bounded(
        &self,
        stripe_reqs: &[(u32, Vec<String>)],
        max_gap_bytes: u64,
        max_span_bytes: usize,
        max_total_chunk_bytes: usize,
        is_cancelled: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<PrefetchedStripeRanges> {
        let mut map = Self::prefetch_multi_segment_stripe_column_ranges_inner(
            &[(0usize, self, stripe_reqs)],
            max_gap_bytes,
            max_span_bytes,
            max_total_chunk_bytes,
            is_cancelled,
            true,
            false,
        )?;
        Ok(map.remove(&0).unwrap_or_default())
    }

    /// Bounded, cancellation-aware gap-coalesced prefetch over an explicit slice of cold
    /// `(offset, len)` byte ranges of this segment (Fable R1 P2-1/P2-2).
    fn prefetch_raw_ranges_bounded(
        &self,
        ranges: &[(u64, usize)],
        max_gap_bytes: u64,
        max_span_bytes: usize,
        max_total_chunk_bytes: usize,
        is_cancelled: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<PrefetchedStripeRanges> {
        let cancelled = || is_cancelled.is_some_and(|f| f());
        if ranges.is_empty() || max_total_chunk_bytes == 0 || cancelled() {
            return Ok(PrefetchedStripeRanges::default());
        }
        let mut seen: HashSet<(u64, usize)> = HashSet::with_capacity(ranges.len());
        let mut planned_bytes = 0usize;
        let mut ram_miss_items: Vec<(u64, usize)> = Vec::new();
        for &(off, len) in ranges {
            if len == 0 || !seen.insert((off, len)) {
                continue;
            }
            if self.reader.try_read_range_in_ram(off, len).is_some() {
                continue;
            }
            if planned_bytes.saturating_add(len) > max_total_chunk_bytes {
                continue;
            }
            planned_bytes = planned_bytes.saturating_add(len);
            ram_miss_items.push((off, len));
        }
        if ram_miss_items.is_empty() || cancelled() {
            return Ok(PrefetchedStripeRanges::default());
        }

        let mut out = PrefetchedStripeRanges::default();
        let mut cold_ranges: Vec<(u64, usize)> = Vec::new();
        let nvme_results: Vec<Option<(u64, usize, Result<Option<Vec<u8>>>)>> =
            if ram_miss_items.len() == 1 {
                let (off, len) = ram_miss_items[0];
                vec![Some((off, len, self.reader.try_read_range_cached(off, len)))]
            } else {
                use rayon::prelude::*;
                io_pool_install(|| {
                    ram_miss_items
                        .into_par_iter()
                        .map(|(off, len)| {
                            if cancelled() {
                                return None;
                            }
                            Some((off, len, self.reader.try_read_range_cached(off, len)))
                        })
                        .collect()
                })
            };
        if cancelled() {
            return Ok(out);
        }
        for (off, len, res) in nvme_results.into_iter().flatten() {
            match res? {
                Some(cached) => out.insert(off, cached),
                None => cold_ranges.push((off, len)),
            }
        }
        if cold_ranges.is_empty() || cancelled() {
            return Ok(out);
        }

        struct CoalescedSpan {
            start: u64,
            end: u64,
            members: Vec<(u64, usize)>,
        }
        cold_ranges.sort_unstable_by_key(|&(off, len)| (off, len));
        let eff_max_span = max_span_bytes.min(max_total_chunk_bytes).max(1) as u64;
        let mut spans: Vec<CoalescedSpan> = Vec::new();
        let mut total_span_bytes = 0usize;
        for (off, len) in cold_ranges {
            let end = off.checked_add(len as u64).ok_or_else(|| StorageError::Corrupt {
                kind: "SegmentRange",
                detail: format!("byte range overflow: offset={off} len={len}"),
            })?;
            if let Some(last) = spans.last_mut() {
                let candidate_end = last.end.max(end);
                let within_gap = off <= last.end.saturating_add(max_gap_bytes);
                let within_span = candidate_end.saturating_sub(last.start) <= eff_max_span;
                let added_span = candidate_end.saturating_sub(last.end) as usize;
                if within_gap
                    && within_span
                    && total_span_bytes.saturating_add(added_span) <= max_total_chunk_bytes
                {
                    last.end = candidate_end;
                    last.members.push((off, len));
                    total_span_bytes = total_span_bytes.saturating_add(added_span);
                    continue;
                }
            }
            if total_span_bytes.saturating_add(len) > max_total_chunk_bytes {
                continue;
            }
            total_span_bytes = total_span_bytes.saturating_add(len);
            spans.push(CoalescedSpan {
                start: off,
                end,
                members: vec![(off, len)],
            });
        }
        if spans.is_empty() || cancelled() {
            return Ok(out);
        }

        let fetch_one = |sp: CoalescedSpan| -> Result<Option<Vec<((u64, usize), Vec<u8>)>>> {
            if cancelled() {
                return Ok(None);
            }
            let span_len = usize::try_from(sp.end.saturating_sub(sp.start)).map_err(|_| {
                StorageError::Corrupt {
                    kind: "PrefetchSpan",
                    detail: format!("span length overflow [{}, {})", sp.start, sp.end),
                }
            })?;
            let buf = self.reader.read_range_uncached(sp.start, span_len)?;
            if buf.len() < span_len {
                return Err(StorageError::Corrupt {
                    kind: "PrefetchSpan",
                    detail: format!(
                        "short read on coalesced span [{}, +{}): got {} bytes",
                        sp.start,
                        span_len,
                        buf.len()
                    ),
                });
            }
            let mut sliced = Vec::with_capacity(sp.members.len());
            for (off, len) in sp.members {
                let rel = usize::try_from(off.saturating_sub(sp.start)).map_err(|_| {
                    StorageError::Corrupt {
                        kind: "PrefetchSpan",
                        detail: format!("relative offset overflow {off} - {}", sp.start),
                    }
                })?;
                let end = rel.checked_add(len).ok_or_else(|| StorageError::Corrupt {
                    kind: "PrefetchSpan",
                    detail: format!("slice end overflow rel={rel} len={len}"),
                })?;
                let chunk = buf[rel..end].to_vec();
                self.reader.cache_range_hint(off, &chunk);
                sliced.push(((off, len), chunk));
            }
            Ok(Some(sliced))
        };

        let results: Vec<Result<Option<Vec<((u64, usize), Vec<u8>)>>>> = if spans.len() == 1 {
            vec![fetch_one(spans.into_iter().next().unwrap())]
        } else {
            use rayon::prelude::*;
            io_pool_install(|| spans.into_par_iter().map(fetch_one).collect())
        };
        for res in results {
            if let Some(items) = res? {
                for ((off, _), chunk) in items {
                    out.insert(off, chunk);
                }
            }
        }
        Ok(out)
    }

    /// Prefetch compressed scalar column chunks across multiple segments and stripes in ONE flat
    /// `IO_POOL` pass, coalescing cold byte ranges within each segment whenever the inter-chunk
    /// gap is `<= max_gap_bytes` and total span is `<= max_span_bytes`.
    pub fn prefetch_multi_segment_stripe_column_ranges(
        requests: &[SegmentColumnPrefetchReq<'_>],
        max_gap_bytes: u64,
        max_span_bytes: usize,
        max_total_chunk_bytes: usize,
    ) -> Result<HashMap<usize, PrefetchedStripeRanges>> {
        Self::prefetch_multi_segment_stripe_column_ranges_inner(
            requests,
            max_gap_bytes,
            max_span_bytes,
            max_total_chunk_bytes,
            None,
            true,
            true,
        )
    }

    /// Best-effort, cancellation-aware variant of
    /// [`Self::prefetch_multi_segment_stripe_column_ranges`] used by Gear-1 wave prefetching:
    /// - Aborts immediately without starting new I/O when `is_cancelled()` becomes `true`.
    /// - Preserves all healthy prefetched spans even if an individual span fails with an I/O or
    ///   short-read error (logging the failure at `warn` so the authoritative stripe scan still
    ///   reports real errors for visited stripes without discarding healthy spans).
    pub fn prefetch_multi_segment_stripe_column_ranges_best_effort(
        requests: &[SegmentColumnPrefetchReq<'_>],
        max_gap_bytes: u64,
        max_span_bytes: usize,
        max_total_chunk_bytes: usize,
        is_cancelled: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> HashMap<usize, PrefetchedStripeRanges> {
        Self::prefetch_multi_segment_stripe_column_ranges_inner(
            requests,
            max_gap_bytes,
            max_span_bytes,
            max_total_chunk_bytes,
            is_cancelled,
            false,
            true,
        )
        .unwrap_or_default()
    }

    fn prefetch_multi_segment_stripe_column_ranges_inner(
        requests: &[SegmentColumnPrefetchReq<'_>],
        max_gap_bytes: u64,
        max_span_bytes: usize,
        max_total_chunk_bytes: usize,
        is_cancelled: Option<&(dyn Fn() -> bool + Sync)>,
        fail_fast: bool,
        expand_closure: bool,
    ) -> Result<HashMap<usize, PrefetchedStripeRanges>> {
        type SegColdRanges = (Arc<dyn ByteRangeReader>, Vec<(u64, usize)>);
        struct NvmeProbeOutcome {
            seg_key: usize,
            reader: Arc<dyn ByteRangeReader>,
            off: u64,
            len: usize,
            res: Result<Option<Vec<u8>>>,
        }
        let cancelled = || is_cancelled.is_some_and(|f| f());
        if requests.is_empty() || max_total_chunk_bytes == 0 || cancelled() {
            return Ok(HashMap::new());
        }

        // 1. Collect deduplicated RAM-miss ranges per segment under `max_total_chunk_bytes`.
        let mut planned_bytes = 0usize;
        let mut ram_miss_items: Vec<(usize, Arc<dyn ByteRangeReader>, u64, usize)> = Vec::new();
        for &(seg_key, seg, stripe_reqs) in requests {
            if cancelled() {
                return Ok(HashMap::new());
            }
            let mut seen: HashSet<(u64, usize)> = HashSet::new();
            for (stripe_idx, cols) in stripe_reqs {
                let col_refs: Vec<&str> = cols.iter().map(String::as_str).collect();
                let ranges = match seg.collect_stripe_column_byte_ranges_inner(
                    *stripe_idx,
                    &col_refs,
                    expand_closure,
                ) {
                    Ok(r) => r,
                    Err(e) if !fail_fast => {
                        tracing::warn!(
                            seg_key,
                            stripe_idx = *stripe_idx,
                            error = %e,
                            "column range prefetch planning failed for stripe; skipping stripe"
                        );
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                for (off, len) in ranges {
                    if len == 0 || !seen.insert((off, len)) {
                        continue;
                    }
                    if seg.reader.try_read_range_in_ram(off, len).is_some() {
                        continue;
                    }
                    if planned_bytes.saturating_add(len) > max_total_chunk_bytes {
                        continue;
                    }
                    planned_bytes = planned_bytes.saturating_add(len);
                    ram_miss_items.push((seg_key, Arc::clone(&seg.reader), off, len));
                }
            }
        }
        if ram_miss_items.is_empty() || cancelled() {
            return Ok(HashMap::new());
        }

        // 2. Probe local NVMe cache in parallel on `IO_POOL` so warm-NVMe stripes issue 0 remote GETs.
        let mut out: HashMap<usize, PrefetchedStripeRanges> = HashMap::new();
        let mut cold_by_seg: HashMap<usize, SegColdRanges> = HashMap::new();
        let nvme_results: Vec<Option<NvmeProbeOutcome>> = if ram_miss_items.len() == 1 {
            if cancelled() {
                return Ok(out);
            }
            let (seg_key, reader, off, len) = ram_miss_items.into_iter().next().unwrap();
            let res = reader.try_read_range_cached(off, len);
            vec![Some(NvmeProbeOutcome {
                seg_key,
                reader,
                off,
                len,
                res,
            })]
        } else {
            use rayon::prelude::*;
            io_pool_install(|| {
                ram_miss_items
                    .into_par_iter()
                    .map(|(seg_key, reader, off, len)| {
                        if cancelled() {
                            return None;
                        }
                        let res = reader.try_read_range_cached(off, len);
                        Some(NvmeProbeOutcome {
                            seg_key,
                            reader,
                            off,
                            len,
                            res,
                        })
                    })
                    .collect()
            })
        };
        if cancelled() {
            return Ok(out);
        }
        for item in nvme_results.into_iter().flatten() {
            match item.res {
                Ok(Some(cached)) => {
                    out.entry(item.seg_key)
                        .or_default()
                        .insert(item.off, cached);
                }
                Ok(None) => {
                    cold_by_seg
                        .entry(item.seg_key)
                        .or_insert_with(|| (item.reader, Vec::new()))
                        .1
                        .push((item.off, item.len));
                }
                Err(e) if !fail_fast => {
                    tracing::warn!(
                        seg_key = item.seg_key,
                        offset = item.off,
                        len = item.len,
                        error = %e,
                        "column range NVMe cache probe failed; falling back to direct stripe read"
                    );
                }
                Err(e) => return Err(e),
            }
        }
        if cold_by_seg.is_empty() || cancelled() {
            return Ok(out);
        }

        // 3. Coalesce cold byte ranges within each segment under `(max_gap_bytes, max_span_bytes)`,
        //    strictly bounding total coalesced span bytes (including gaps!) to
        //    `max_total_chunk_bytes` so gap-merged reads never exceed the wave RAM budget
        //    (Fable R1 P2-3).
        struct WaveCoalescedSpan {
            seg_key: usize,
            reader: Arc<dyn ByteRangeReader>,
            start: u64,
            end: u64,
            members: Vec<(u64, usize)>,
        }
        let eff_max_span = max_span_bytes.min(max_total_chunk_bytes).max(1) as u64;
        let mut all_spans: Vec<WaveCoalescedSpan> = Vec::new();
        let mut total_coalesced_span_bytes = 0usize;
        for (seg_key, (rdr, mut cold_ranges)) in cold_by_seg {
            cold_ranges.sort_unstable_by_key(|&(off, len)| (off, len));
            let seg_span_start = all_spans.len();
            for (off, len) in cold_ranges {
                let end = off.checked_add(len as u64).ok_or_else(|| StorageError::Corrupt {
                    kind: "SegmentRange",
                    detail: format!("byte range overflow: offset={off} len={len}"),
                })?;
                if let Some(last) = all_spans[seg_span_start..].last_mut() {
                    let candidate_end = last.end.max(end);
                    let within_gap = off <= last.end.saturating_add(max_gap_bytes);
                    let within_span = candidate_end.saturating_sub(last.start) <= eff_max_span;
                    let added_span = usize::try_from(candidate_end.saturating_sub(last.end))
                        .unwrap_or(usize::MAX);
                    if within_gap
                        && within_span
                        && total_coalesced_span_bytes.saturating_add(added_span)
                            <= max_total_chunk_bytes
                    {
                        last.end = candidate_end;
                        last.members.push((off, len));
                        total_coalesced_span_bytes =
                            total_coalesced_span_bytes.saturating_add(added_span);
                        continue;
                    }
                }
                if total_coalesced_span_bytes.saturating_add(len) > max_total_chunk_bytes {
                    continue;
                }
                total_coalesced_span_bytes = total_coalesced_span_bytes.saturating_add(len);
                all_spans.push(WaveCoalescedSpan {
                    seg_key,
                    reader: Arc::clone(&rdr),
                    start: off,
                    end,
                    members: vec![(off, len)],
                });
            }
        }

        // 4. Fetch all coalesced cold spans in ONE flat `IO_POOL` pass, slicing individual member
        //    chunks with checked bounds and dropping each super-span buffer immediately!
        type SpanFetchResult = Result<Option<(usize, Vec<((u64, usize), Vec<u8>)>)>>;
        let fetch_one = |sp: WaveCoalescedSpan| -> SpanFetchResult {
            if cancelled() {
                return Ok(None);
            }
            let span_len = usize::try_from(sp.end.saturating_sub(sp.start)).map_err(|_| {
                StorageError::Corrupt {
                    kind: "PrefetchSpan",
                    detail: format!("span length overflow [{}, {})", sp.start, sp.end),
                }
            })?;
            // Cold misses already probed RAM & NVMe disk cache in steps 1-2: fetch via
            // singleflight `read_range_uncached` and populate cache via `cache_range_hint` (instant
            // RAM insert + bounded background NVMe write-behind) for BOTH single- and multi-member
            // spans so low-IOPS cloud disks never stall the query critical path!
            let buf = sp.reader.read_range_uncached(sp.start, span_len)?;
            if buf.len() < span_len {
                return Err(StorageError::Corrupt {
                    kind: "PrefetchSpan",
                    detail: format!(
                        "short read on coalesced span [{}, +{}): got {} bytes",
                        sp.start,
                        span_len,
                        buf.len()
                    ),
                });
            }
            let mut sliced = Vec::with_capacity(sp.members.len());
            for (off, len) in sp.members {
                let rel = usize::try_from(off.saturating_sub(sp.start)).map_err(|_| {
                    StorageError::Corrupt {
                        kind: "PrefetchSpan",
                        detail: format!(
                            "relative offset overflow for ({off}, {len}) in span start {}",
                            sp.start
                        ),
                    }
                })?;
                let end = rel.checked_add(len).ok_or_else(|| StorageError::Corrupt {
                    kind: "PrefetchSpan",
                    detail: format!("slice end overflow for ({off}, {len})"),
                })?;
                let slice = buf.get(rel..end).ok_or_else(|| StorageError::Corrupt {
                    kind: "PrefetchSpan",
                    detail: format!(
                        "member slice [{rel}..{end}) out of bounds for span buffer len {}",
                        buf.len()
                    ),
                })?;
                sp.reader.cache_range_hint(off, slice);
                sliced.push(((off, len), slice.to_vec()));
            }
            drop(buf);
            Ok(Some((sp.seg_key, sliced)))
        };

        let fetched: Vec<SpanFetchResult> = if all_spans.len() == 1 {
            vec![fetch_one(all_spans.into_iter().next().unwrap())]
        } else {
            use rayon::prelude::*;
            column_prefetch_pool_install(|| all_spans.into_par_iter().map(fetch_one).collect())
        };

        for res in fetched {
            match res {
                Ok(Some((seg_key, items))) => {
                    let entry = out.entry(seg_key).or_default();
                    for ((off, _), data) in items {
                        entry.insert(off, data);
                    }
                }
                Ok(None) => {}
                Err(e) if !fail_fast => {
                    tracing::warn!(
                        error = %e,
                        "coalesced column range prefetch span failed; keeping healthy spans and falling back to direct stripe read"
                    );
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }
}

impl SegmentReader {
    /// Read ONLY the requested scalar column byte ranges for `stripe_idx`.
    /// Exact-adjacent ranges coalesce into 1 GET (0 extra bytes read); disjoint ranges fetch in
    /// parallel via `std::thread::scope`. Transparently hydrates `msg_eq_raw` (`message` from
    /// `raw_data`) and `uid_eq_id` (`metadata.uid` from `_id`) ONLY when those columns are requested!
    pub fn read_stripe_columns(
        &self,
        stripe_idx: u32,
        col_paths: &[&str],
    ) -> Result<StripeBatch> {
        self.read_stripe_columns_with_prefetch(stripe_idx, col_paths, None)
    }

    /// Like [`Self::read_stripe_columns`], serving matching `(offset, len)` compressed chunks
    /// directly from a wave-scoped [`PrefetchedStripeRanges`] map before falling back to RAM /
    /// NVMe / remote range reads.
    pub fn read_stripe_columns_with_prefetch(
        &self,
        stripe_idx: u32,
        col_paths: &[&str],
        prefetch: Option<&PrefetchedStripeRanges>,
    ) -> Result<StripeBatch> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;

        let row_count = s_dir.row_count as usize;
        let mut unique_paths: Vec<&str> = Vec::with_capacity(col_paths.len());
        let mut requested_set: HashSet<&str> = HashSet::with_capacity(col_paths.len());
        for &path in col_paths {
            if requested_set.insert(path) {
                unique_paths.push(path);
            }
        }

        let mut columns = BTreeMap::new();
        for &path in &unique_paths {
            if !s_dir.columns.contains_key(path) {
                columns.insert(path.to_string(), ColumnData::empty_strings(row_count));
            }
        }

        // Expand transitive dependency closure in strict topological post-order so every
        // referenced source/key/COL_REF column is fetched, decoded, and hydrated BEFORE its
        // dependent (`has_uid_eq_id`, `has_time_eq_event_time`, `CloneElision`, `FdElision`,
        // `SkeletonRefZstd`, `has_msg_eq_raw`)!
        let fetch_list = collect_stripe_column_closure(s_dir, &unique_paths)?;

        // Build range list: single-chunk columns contribute 1 range; mini-blocked columns contribute
        // their non-empty mini-chunk ranges (contiguous Zone-0 hunt FSST mini-chunks auto-coalesce
        // into 1 single GET with gap == 0!). Fetch shared stripe Zstd dict ONLY if a requested
        // column needs it (H4 `process.cmd_line` uses its own `col_zstd_dict` -> 0 B extra read!).
        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(fetch_list.len() * 2 + 1);
        let mut col_range_spans: Vec<(usize, usize)> = Vec::with_capacity(fetch_list.len());
        let mut need_stripe_dict = false;
        for &(_, meta) in &fetch_list {
            let r_start = ranges.len();
            if meta.mini_chunks.is_empty() {
                ranges.push((meta.offset, meta.len as usize));
            } else {
                for mc in &meta.mini_chunks {
                    if mc.len > 0 {
                        if mc.uses_stripe_dict && meta.col_zstd_dict.is_empty() {
                            need_stripe_dict = true;
                        }
                        ranges.push((mc.offset, mc.len as usize));
                    }
                }
            }
            col_range_spans.push((r_start, ranges.len() - r_start));
        }
        let cached_stripe_dict = if need_stripe_dict && s_dir.zstd_dict_len > 0 {
            self.cached_stripe_zstd_dict(stripe_idx)
        } else {
            None
        };
        let stripe_dict_range_idx =
            if need_stripe_dict && s_dir.zstd_dict_len > 0 && cached_stripe_dict.is_none() {
                let idx = ranges.len();
                ranges.push((s_dir.zstd_dict_offset, s_dir.zstd_dict_len as usize));
                Some(idx)
            } else {
                None
            };

        let raw_buffers = self.read_ranges_coalesced_parallel_with_prefetch(&ranges, prefetch)?;

        let stripe_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if let Some(cached) = cached_stripe_dict {
                Some(cached)
            } else if let Some(d_idx) = stripe_dict_range_idx {
                Some(self.cache_stripe_zstd_dict(
                    stripe_idx as usize,
                    &raw_buffers[d_idx],
                    s_dir.zstd_dict_uncomp_len as usize,
                )?)
            } else {
                None
            };
        let mut stripe_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &stripe_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };

        let mut decoded_map: BTreeMap<String, ColumnData> = BTreeMap::new();

        for ((path, meta), (r_start, r_cnt)) in fetch_list.into_iter().zip(col_range_spans.into_iter())
        {
            if meta.has_time_eq_event_time && path != "time" {
                return Err(StorageError::Corrupt {
                    kind: "TimeEqEventTime",
                    detail: format!(
                        "column '{path}' has has_time_eq_event_time set (only valid on 'time')"
                    ),
                });
            }

            let (mut col, maybe_dedup) = if meta.codec == ColumnCodec::CloneElision {
                if !meta.mini_chunks.is_empty() || meta.is_polymorphic {
                    return Err(StorageError::Corrupt {
                        kind: "CloneElision",
                        detail: format!(
                            "CloneElision column '{path}' must be single-chunk and non-polymorphic"
                        ),
                    });
                }
                verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, &raw_buffers[r_start])?;
                let c = decode_clone_elision_column(
                    path,
                    meta,
                    &raw_buffers[r_start],
                    &decoded_map,
                    row_count,
                )?;
                (c, None)
            } else if meta.codec == ColumnCodec::FdElision {
                if !meta.mini_chunks.is_empty() || meta.is_polymorphic {
                    return Err(StorageError::Corrupt {
                        kind: "FdElision",
                        detail: format!(
                            "FdElision column '{path}' must be single-chunk and non-polymorphic"
                        ),
                    });
                }
                verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, &raw_buffers[r_start])?;
                let c = decode_fd_elision_column(
                    path,
                    meta,
                    &raw_buffers[r_start],
                    &decoded_map,
                    row_count,
                )?;
                (c, None)
            } else if meta.mini_chunks.is_empty() {
                verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, &raw_buffers[r_start])?;
                if meta.codec == ColumnCodec::SkeletonRefZstd {
                    if meta.is_polymorphic || meta.dtype != ColumnDtype::String {
                        return Err(StorageError::Corrupt {
                            kind: "SkeletonRefZstd",
                            detail: format!(
                                "SkeletonRefZstd invalid for column '{path}' dtype={:?} poly={}",
                                meta.dtype, meta.is_polymorphic
                            ),
                        });
                    }
                    let c = decode_skeleton_ref_chunk_all(
                        &raw_buffers[r_start],
                        row_count,
                        0,
                        &decoded_map,
                    )?;
                    (c, None)
                } else {
                    decode_column_chunk_with_time_elision(
                        meta.codec,
                        meta.dtype,
                        meta.uncompressed_len,
                        row_count,
                        meta.is_polymorphic,
                        meta.has_time_eq_event_time,
                        &meta.fsst_sym_table,
                        None,
                        &raw_buffers[r_start],
                    )?
                }
            } else {
                let col_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
                    if !meta.col_zstd_dict.is_empty() {
                        Some(self.get_or_build_col_zstd_dict(
                            stripe_idx as usize,
                            path,
                            &meta.col_zstd_dict,
                        )?)
                    } else {
                        None
                    };
                let mut col_decompressor: Option<zstd::bulk::Decompressor<'_>> =
                    match &col_dict_arc {
                        Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                            dict.as_ref(),
                        )?),
                        None => None,
                    };
                let mut parts: Vec<ColumnData> = Vec::with_capacity(meta.mini_chunks.len());
                let mut dedup_parts: Vec<PresenceBitmap> = Vec::new();
                let mut any_dedup = false;
                let mut buf_cursor = r_start;
                let mut acc_rows: usize = 0;
                for mc in &meta.mini_chunks {
                    if mc.len == 0 {
                        let mc_rows = mc.row_count as usize;
                        if mc_rows > row_count
                            || mc_rows > crate::storage::writer::MAX_COLUMN_DECODE_ROWS
                        {
                            return Err(StorageError::Corrupt {
                                kind: "StripeMiniChunk",
                                detail: format!(
                                    "empty mini_chunk row_count {} exceeds stripe row_count {row_count}",
                                    mc.row_count
                                ),
                            });
                        }
                        acc_rows = acc_rows.checked_add(mc_rows).ok_or_else(|| StorageError::Corrupt {
                            kind: "StripeMiniChunk",
                            detail: format!(
                                "cumulative mini_chunk rows overflowed stripe row_count {row_count}"
                            ),
                        })?;
                        if acc_rows > row_count {
                            return Err(StorageError::Corrupt {
                                kind: "StripeMiniChunk",
                                detail: format!(
                                    "cumulative mini_chunk rows {acc_rows} exceeds stripe row_count {row_count}"
                                ),
                            });
                        }
                        parts.push(empty_col_for_dtype(meta.dtype, mc_rows));
                        dedup_parts.push(PresenceBitmap::new_all_false(mc_rows));
                    } else {
                        verify_xxh3_checksum(
                            "StripeMiniChunk",
                            mc.xxh3_64,
                            &raw_buffers[buf_cursor],
                        )?;
                        let mc_rows = mc.row_count as usize;
                        let (c, d) = if mc.codec == ColumnCodec::SkeletonRefZstd {
                            if meta.is_polymorphic || meta.dtype != ColumnDtype::String {
                                return Err(StorageError::Corrupt {
                                    kind: "SkeletonRefZstd",
                                    detail: format!(
                                        "SkeletonRefZstd mini-chunk invalid for '{path}' dtype={:?} poly={}",
                                        meta.dtype, meta.is_polymorphic
                                    ),
                                });
                            }
                            (
                                decode_skeleton_ref_chunk_all(
                                    &raw_buffers[buf_cursor],
                                    mc_rows,
                                    acc_rows,
                                    &decoded_map,
                                )?,
                                None,
                            )
                        } else if mc.uses_stripe_dict && col_decompressor.is_some() {
                            decode_column_chunk_with_time_elision(
                                mc.codec,
                                meta.dtype,
                                mc.uncompressed_len,
                                mc_rows,
                                meta.is_polymorphic,
                                meta.has_time_eq_event_time,
                                &meta.fsst_sym_table,
                                col_decompressor.as_mut(),
                                &raw_buffers[buf_cursor],
                            )?
                        } else {
                            let dec = if mc.uses_stripe_dict {
                                stripe_decompressor.as_mut()
                            } else {
                                None
                            };
                            decode_column_chunk_with_time_elision(
                                mc.codec,
                                meta.dtype,
                                mc.uncompressed_len,
                                mc_rows,
                                meta.is_polymorphic,
                                meta.has_time_eq_event_time,
                                &meta.fsst_sym_table,
                                dec,
                                &raw_buffers[buf_cursor],
                            )?
                        };
                        buf_cursor += 1;
                        let part_len = c.len();
                        acc_rows = acc_rows.checked_add(part_len).ok_or_else(|| StorageError::Corrupt {
                            kind: "StripeMiniChunk",
                            detail: format!(
                                "cumulative mini_chunk rows overflowed stripe row_count {row_count}"
                            ),
                        })?;
                        if acc_rows > row_count {
                            return Err(StorageError::Corrupt {
                                kind: "StripeMiniChunk",
                                detail: format!(
                                    "cumulative mini_chunk rows {acc_rows} exceeds stripe row_count {row_count}"
                                ),
                            });
                        }
                        if let Some(bm) = d {
                            any_dedup = true;
                            dedup_parts.push(bm);
                        } else {
                            dedup_parts.push(PresenceBitmap::new_all_false(part_len));
                        }
                        parts.push(c);
                    }
                }
                if acc_rows != row_count {
                    return Err(StorageError::Corrupt {
                        kind: "StripeMiniChunk",
                        detail: format!(
                            "cumulative mini_chunk rows {acc_rows} does not match stripe row_count {row_count}"
                        ),
                    });
                }
                debug_assert_eq!(buf_cursor, r_start + r_cnt);
                let stitched = ColumnData::concat(parts, meta.dtype);
                let stitched_dedup = if any_dedup {
                    let refs: Vec<&PresenceBitmap> = dedup_parts.iter().collect();
                    Some(PresenceBitmap::concat(&refs))
                } else {
                    None
                };
                (stitched, stitched_dedup)
            };

            // Hydrate 1-bit elision flags immediately in topological order so any downstream
            // `CloneElision` / `SkeletonRefZstd` column sees the exact hydrated values!
            if let Some(eq_bm) = maybe_dedup {
                if eq_bm.any_true() {
                    if path == "message" && meta.has_msg_eq_raw {
                        hydrate_msg_eq_raw_col(&mut col, &eq_bm, decoded_map.get("raw_data"), row_count, None)?;
                    } else if path == "metadata.uid" && meta.has_uid_eq_id {
                        hydrate_uid_eq_id_col(&mut col, &eq_bm, decoded_map.get(COL_ID), row_count, None)?;
                    } else if path == "time" && meta.has_time_eq_event_time {
                        hydrate_time_eq_event_time_col(
                            &mut col,
                            &eq_bm,
                            decoded_map.get(COL_EVENT_TIME_MS),
                            row_count,
                            None,
                        )?;
                    }
                }
            }

            decoded_map.insert(path.to_string(), col);
        }

        for (k, v) in decoded_map {
            if requested_set.contains(k.as_str()) {
                columns.insert(k, v);
            }
        }

        Ok(StripeBatch {
            stripe_idx,
            row_start: s_dir.row_start,
            row_count,
            columns,
        })
    }

    /// Read ONLY the requested scalar columns for a subset of stripe-local row indices
    /// (`selected_rows`, `0..s_dir.row_count`) (`T2.2`).
    ///
    /// Returns a stripe-aligned [`StripeBatch`] (`row_count == s_dir.row_count`) whose values,
    /// presence bits, `json_types`, and `msg_eq_raw`/`uid_eq_id` hydrations match
    /// [`Self::read_stripe_columns`] 1:1 at every valid row in `selected_rows`, while:
    /// - Reading & Zstd-decompressing **ONLY** the `256`-row (or `2,048`-row) `mini_chunks`
    ///   touched by `selected_rows` (untouched mini-chunks cost **0 bytes I/O & 0 CPU**!).
    /// - Selectively FSST-decoding **ONLY** the requested rows inside touched non-polymorphic
    ///   `FsstZstd` chunks when `< 50%` of chunk rows are selected.
    /// - Enforcing full CF4 cumulative mini-chunk row-count, bounds, and `xxh3_64` checksum checks.
    pub fn read_stripe_columns_for_rows(
        &self,
        stripe_idx: u32,
        col_paths: &[&str],
        selected_rows: &[u32],
    ) -> Result<StripeBatch> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;

        let row_count = s_dir.row_count as usize;
        let mut columns = BTreeMap::new();

        let mut rows: Vec<u32> = selected_rows
            .iter()
            .copied()
            .filter(|&r| (r as usize) < row_count)
            .collect();
        rows.sort_unstable();
        rows.dedup();

        let mut unique_paths: Vec<&str> = Vec::with_capacity(col_paths.len());
        let mut requested_set: HashSet<&str> = HashSet::with_capacity(col_paths.len());
        for &path in col_paths {
            if requested_set.insert(path) {
                unique_paths.push(path);
            }
        }

        // Fast 0-I/O exit when no valid rows were selected.
        if rows.is_empty() {
            for &path in &unique_paths {
                let col = match s_dir.columns.get(path) {
                    Some(meta) => empty_col_for_dtype(meta.dtype, row_count),
                    None => ColumnData::empty_strings(row_count),
                };
                columns.insert(path.to_string(), col);
            }
            return Ok(StripeBatch {
                stripe_idx,
                row_start: s_dir.row_start,
                row_count,
                columns,
            });
        }

        for &path in &unique_paths {
            if !s_dir.columns.contains_key(path) {
                columns.insert(path.to_string(), ColumnData::empty_strings(row_count));
            }
        }
        let fetch_list = collect_stripe_column_closure(s_dir, &unique_paths)?;

        // Plan selective byte ranges: validate ALL mini-chunk row bounds upfront (CF4 guard),
        // then push I/O ranges ONLY for mini-chunks overlapped by `rows`.
        struct MiniChunkPlan {
            mc_rows: usize,
            /// Index into `raw_buffers` if this mini-chunk was fetched (`None` if untouched or empty).
            buf_idx: Option<usize>,
            /// Stripe-local row offset of this mini-chunk (`mc_start`).
            mc_start: usize,
            /// Slice `(p0, p1)` into `rows` covered by this mini-chunk.
            sel_span: (usize, usize),
        }
        enum ColFetchPlan {
            SingleChunk { buf_idx: usize },
            MiniChunks(Vec<MiniChunkPlan>),
        }

        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(fetch_list.len() * 2 + 1);
        let mut col_plans: Vec<ColFetchPlan> = Vec::with_capacity(fetch_list.len());
        let mut need_stripe_dict = false;

        for &(_, meta) in &fetch_list {
            if meta.mini_chunks.is_empty() {
                let buf_idx = ranges.len();
                ranges.push((meta.offset, meta.len as usize));
                col_plans.push(ColFetchPlan::SingleChunk { buf_idx });
            } else {
                let mut mc_plans = Vec::with_capacity(meta.mini_chunks.len());
                let mut acc_rows: usize = 0;
                for mc in &meta.mini_chunks {
                    let mc_rows = mc.row_count as usize;
                    if mc_rows > row_count
                        || mc_rows > crate::storage::writer::MAX_COLUMN_DECODE_ROWS
                    {
                        return Err(StorageError::Corrupt {
                            kind: "StripeMiniChunk",
                            detail: format!(
                                "mini_chunk row_count {} exceeds stripe row_count {row_count}",
                                mc.row_count
                            ),
                        });
                    }
                    let mc_start = acc_rows;
                    acc_rows = acc_rows.checked_add(mc_rows).ok_or_else(|| StorageError::Corrupt {
                        kind: "StripeMiniChunk",
                        detail: format!(
                            "cumulative mini_chunk rows overflowed stripe row_count {row_count}"
                        ),
                    })?;
                    if acc_rows > row_count {
                        return Err(StorageError::Corrupt {
                            kind: "StripeMiniChunk",
                            detail: format!(
                                "cumulative mini_chunk rows {acc_rows} exceeds stripe row_count {row_count}"
                            ),
                        });
                    }
                    let p0 = rows.partition_point(|&r| (r as usize) < mc_start);
                    let p1 = rows.partition_point(|&r| (r as usize) < acc_rows);
                    let touched = p0 < p1;
                    let buf_idx = if touched && mc.len > 0 {
                        if mc.uses_stripe_dict && meta.col_zstd_dict.is_empty() {
                            need_stripe_dict = true;
                        }
                        let idx = ranges.len();
                        ranges.push((mc.offset, mc.len as usize));
                        Some(idx)
                    } else {
                        None
                    };
                    mc_plans.push(MiniChunkPlan {
                        mc_rows,
                        buf_idx,
                        mc_start,
                        sel_span: (p0, p1),
                    });
                }
                if acc_rows != row_count {
                    return Err(StorageError::Corrupt {
                        kind: "StripeMiniChunk",
                        detail: format!(
                            "cumulative mini_chunk rows {acc_rows} does not match stripe row_count {row_count}"
                        ),
                    });
                }
                col_plans.push(ColFetchPlan::MiniChunks(mc_plans));
            }
        }

        let cached_stripe_dict = if need_stripe_dict && s_dir.zstd_dict_len > 0 {
            self.cached_stripe_zstd_dict(stripe_idx)
        } else {
            None
        };
        let stripe_dict_range_idx =
            if need_stripe_dict && s_dir.zstd_dict_len > 0 && cached_stripe_dict.is_none() {
                let idx = ranges.len();
                ranges.push((s_dir.zstd_dict_offset, s_dir.zstd_dict_len as usize));
                Some(idx)
            } else {
                None
            };

        let raw_buffers = self.read_ranges_coalesced_parallel(&ranges)?;

        let stripe_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if let Some(cached) = cached_stripe_dict {
                Some(cached)
            } else if let Some(d_idx) = stripe_dict_range_idx {
                Some(self.cache_stripe_zstd_dict(
                    stripe_idx as usize,
                    &raw_buffers[d_idx],
                    s_dir.zstd_dict_uncomp_len as usize,
                )?)
            } else {
                None
            };
        let mut stripe_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &stripe_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };

        let mut decoded_map: BTreeMap<String, ColumnData> = BTreeMap::new();
        let mut local_rows_scratch: Vec<u32> = Vec::new();

        for ((path, meta), plan) in fetch_list.into_iter().zip(col_plans.into_iter()) {
            if meta.has_time_eq_event_time && path != "time" {
                return Err(StorageError::Corrupt {
                    kind: "TimeEqEventTime",
                    detail: format!(
                        "column '{path}' has has_time_eq_event_time set (only valid on 'time')"
                    ),
                });
            }

            let (mut col, maybe_dedup) = if meta.codec == ColumnCodec::CloneElision {
                let ColFetchPlan::SingleChunk { buf_idx } = plan else {
                    return Err(StorageError::Corrupt {
                        kind: "CloneElision",
                        detail: format!("CloneElision column '{path}' must be single-chunk"),
                    });
                };
                if meta.is_polymorphic {
                    return Err(StorageError::Corrupt {
                        kind: "CloneElision",
                        detail: format!("CloneElision column '{path}' cannot be polymorphic"),
                    });
                }
                verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, &raw_buffers[buf_idx])?;
                let c = if rows.len() < row_count {
                    decode_clone_elision_column_for_rows(
                        path,
                        meta,
                        &raw_buffers[buf_idx],
                        &decoded_map,
                        row_count,
                        &rows,
                    )?
                } else {
                    decode_clone_elision_column(
                        path,
                        meta,
                        &raw_buffers[buf_idx],
                        &decoded_map,
                        row_count,
                    )?
                };
                (c, None)
            } else if meta.codec == ColumnCodec::FdElision {
                let ColFetchPlan::SingleChunk { buf_idx } = plan else {
                    return Err(StorageError::Corrupt {
                        kind: "FdElision",
                        detail: format!("FdElision column '{path}' must be single-chunk"),
                    });
                };
                if meta.is_polymorphic {
                    return Err(StorageError::Corrupt {
                        kind: "FdElision",
                        detail: format!("FdElision column '{path}' cannot be polymorphic"),
                    });
                }
                verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, &raw_buffers[buf_idx])?;
                let c = if rows.len() < row_count {
                    decode_fd_elision_column_for_rows(
                        path,
                        meta,
                        &raw_buffers[buf_idx],
                        &decoded_map,
                        row_count,
                        &rows,
                    )?
                } else {
                    decode_fd_elision_column(
                        path,
                        meta,
                        &raw_buffers[buf_idx],
                        &decoded_map,
                        row_count,
                    )?
                };
                (c, None)
            } else {
                let col_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
                    if !meta.col_zstd_dict.is_empty() {
                        Some(self.get_or_build_col_zstd_dict(
                            stripe_idx as usize,
                            path,
                            &meta.col_zstd_dict,
                        )?)
                    } else {
                        None
                    };
                let mut col_decompressor: Option<zstd::bulk::Decompressor<'_>> =
                    match &col_dict_arc {
                        Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                            dict.as_ref(),
                        )?),
                        None => None,
                    };

                match plan {
                    ColFetchPlan::SingleChunk { buf_idx } => {
                        verify_xxh3_checksum(
                            "StripeColumnChunk",
                            meta.xxh3_64,
                            &raw_buffers[buf_idx],
                        )?;
                        if meta.codec == ColumnCodec::SkeletonRefZstd {
                            if meta.is_polymorphic || meta.dtype != ColumnDtype::String {
                                return Err(StorageError::Corrupt {
                                    kind: "SkeletonRefZstd",
                                    detail: format!(
                                        "SkeletonRefZstd invalid for '{path}' dtype={:?} poly={}",
                                        meta.dtype, meta.is_polymorphic
                                    ),
                                });
                            }
                            let c = if rows.len() < row_count {
                                decode_skeleton_ref_chunk_for_rows(
                                    &raw_buffers[buf_idx],
                                    row_count,
                                    0,
                                    &rows,
                                    &decoded_map,
                                )?
                            } else {
                                decode_skeleton_ref_chunk_all(
                                    &raw_buffers[buf_idx],
                                    row_count,
                                    0,
                                    &decoded_map,
                                )?
                            };
                            (c, None)
                        } else if decodes_selected_rows(meta.codec)
                            && !meta.is_polymorphic
                            && rows.len().saturating_mul(2) < row_count
                        {
                            let raw = zstd_decompress_bounded(
                                &raw_buffers[buf_idx],
                                meta.uncompressed_len as usize,
                            )?;
                            let (c, dedup) = decode_selected_rows(
                                meta.codec,
                                &raw,
                                &meta.fsst_sym_table,
                                &rows,
                            )?;
                            if c.len() != row_count {
                                return Err(StorageError::Corrupt {
                                    kind: "StripeColumnChunk",
                                    detail: format!(
                                        "selected-row column row_count {} does not match stripe row_count {row_count}",
                                        c.len()
                                    ),
                                });
                            }
                            (c, dedup)
                        } else {
                            decode_column_chunk_with_time_elision(
                                meta.codec,
                                meta.dtype,
                                meta.uncompressed_len,
                                row_count,
                                meta.is_polymorphic,
                                meta.has_time_eq_event_time,
                                &meta.fsst_sym_table,
                                None,
                                &raw_buffers[buf_idx],
                            )?
                        }
                    }
                    ColFetchPlan::MiniChunks(mc_plans) => {
                        let mut parts: Vec<ColumnData> = Vec::with_capacity(mc_plans.len());
                        let mut dedup_parts: Vec<PresenceBitmap> = Vec::new();
                        let mut any_dedup = false;

                        for (mc, mcp) in meta.mini_chunks.iter().zip(mc_plans.into_iter()) {
                            let Some(buf_idx) = mcp.buf_idx else {
                                // Untouched OR zero-length mini-chunk: 0 I/O, 0 Zstd, 0 FSST!
                                parts.push(empty_col_for_dtype(meta.dtype, mcp.mc_rows));
                                dedup_parts.push(PresenceBitmap::new_all_false(mcp.mc_rows));
                                continue;
                            };
                            verify_xxh3_checksum(
                                "StripeMiniChunk",
                                mc.xxh3_64,
                                &raw_buffers[buf_idx],
                            )?;
                            let (p0, p1) = mcp.sel_span;
                            let sel_cnt = p1 - p0;
                            let (c, d) = if mc.codec == ColumnCodec::SkeletonRefZstd {
                                if meta.is_polymorphic || meta.dtype != ColumnDtype::String {
                                    return Err(StorageError::Corrupt {
                                        kind: "SkeletonRefZstd",
                                        detail: format!(
                                            "SkeletonRefZstd mini-chunk invalid for '{path}' dtype={:?} poly={}",
                                            meta.dtype, meta.is_polymorphic
                                        ),
                                    });
                                }
                                let sc = if sel_cnt < mcp.mc_rows {
                                    local_rows_scratch.clear();
                                    local_rows_scratch.extend(
                                        rows[p0..p1].iter().map(|&r| r - mcp.mc_start as u32),
                                    );
                                    decode_skeleton_ref_chunk_for_rows(
                                        &raw_buffers[buf_idx],
                                        mcp.mc_rows,
                                        mcp.mc_start,
                                        &local_rows_scratch,
                                        &decoded_map,
                                    )?
                                } else {
                                    decode_skeleton_ref_chunk_all(
                                        &raw_buffers[buf_idx],
                                        mcp.mc_rows,
                                        mcp.mc_start,
                                        &decoded_map,
                                    )?
                                };
                                (sc, None)
                            } else if decodes_selected_rows(mc.codec)
                                && !meta.is_polymorphic
                                && sel_cnt.saturating_mul(2) < mcp.mc_rows
                            {
                                let raw = if mc.uses_stripe_dict && col_decompressor.is_some() {
                                    zstd_decompress_with_dict_bounded(
                                        col_decompressor.as_mut().unwrap(),
                                        &raw_buffers[buf_idx],
                                        mc.uncompressed_len as usize,
                                    )?
                                } else if mc.uses_stripe_dict && stripe_decompressor.is_some() {
                                    zstd_decompress_with_dict_bounded(
                                        stripe_decompressor.as_mut().unwrap(),
                                        &raw_buffers[buf_idx],
                                        mc.uncompressed_len as usize,
                                    )?
                                } else {
                                    zstd_decompress_bounded(
                                        &raw_buffers[buf_idx],
                                        mc.uncompressed_len as usize,
                                    )?
                                };
                                local_rows_scratch.clear();
                                local_rows_scratch.extend(
                                    rows[p0..p1].iter().map(|&r| r - mcp.mc_start as u32),
                                );
                                decode_selected_rows(
                                    mc.codec,
                                    &raw,
                                    &meta.fsst_sym_table,
                                    &local_rows_scratch,
                                )?
                            } else if mc.uses_stripe_dict && col_decompressor.is_some() {
                                decode_column_chunk_with_time_elision(
                                    mc.codec,
                                    meta.dtype,
                                    mc.uncompressed_len,
                                    mcp.mc_rows,
                                    meta.is_polymorphic,
                                    meta.has_time_eq_event_time,
                                    &meta.fsst_sym_table,
                                    col_decompressor.as_mut(),
                                    &raw_buffers[buf_idx],
                                )?
                            } else {
                                let dec = if mc.uses_stripe_dict {
                                    stripe_decompressor.as_mut()
                                } else {
                                    None
                                };
                                decode_column_chunk_with_time_elision(
                                    mc.codec,
                                    meta.dtype,
                                    mc.uncompressed_len,
                                    mcp.mc_rows,
                                    meta.is_polymorphic,
                                    meta.has_time_eq_event_time,
                                    &meta.fsst_sym_table,
                                    dec,
                                    &raw_buffers[buf_idx],
                                )?
                            };
                            if c.len() != mcp.mc_rows {
                                return Err(StorageError::Corrupt {
                                    kind: "StripeMiniChunk",
                                    detail: format!(
                                        "decoded mini_chunk rows {} does not match metadata row_count {}",
                                        c.len(),
                                        mcp.mc_rows
                                    ),
                                });
                            }
                            if let Some(bm) = d {
                                any_dedup = true;
                                dedup_parts.push(bm);
                            } else {
                                dedup_parts.push(PresenceBitmap::new_all_false(mcp.mc_rows));
                            }
                            parts.push(c);
                        }
                        let stitched = ColumnData::concat(parts, meta.dtype);
                        let stitched_dedup = if any_dedup {
                            let refs: Vec<&PresenceBitmap> = dedup_parts.iter().collect();
                            Some(PresenceBitmap::concat(&refs))
                        } else {
                            None
                        };
                        (stitched, stitched_dedup)
                    }
                }
            };

            if let Some(eq_bm) = maybe_dedup {
                if eq_bm.any_true() {
                    if path == "message" && meta.has_msg_eq_raw {
                        hydrate_msg_eq_raw_col(
                            &mut col,
                            &eq_bm,
                            decoded_map.get("raw_data"),
                            row_count,
                            Some(&rows),
                        )?;
                    } else if path == "metadata.uid" && meta.has_uid_eq_id {
                        hydrate_uid_eq_id_col(
                            &mut col,
                            &eq_bm,
                            decoded_map.get(COL_ID),
                            row_count,
                            Some(&rows),
                        )?;
                    } else if path == "time" && meta.has_time_eq_event_time {
                        hydrate_time_eq_event_time_col(
                            &mut col,
                            &eq_bm,
                            decoded_map.get(COL_EVENT_TIME_MS),
                            row_count,
                            Some(&rows),
                        )?;
                    }
                }
            }

            decoded_map.insert(path.to_string(), col);
        }

        for (k, v) in decoded_map {
            if requested_set.contains(k.as_str()) {
                columns.insert(k, v);
            }
        }

        Ok(StripeBatch {
            stripe_idx,
            row_start: s_dir.row_start,
            row_count,
            columns,
        })
    }

    /// Gear-1 binary equality pushdown over a `UuidZstd` column (`NAN-6529` / `NAN-6530`):
    /// evaluates exact or ASCII case-insensitive equality directly over packed binary UUID lanes /
    /// `Dict16` dictionary without formatting every row back to ASCII.
    ///
    /// Returns `Ok(None)` when `col_path` is not a pure non-polymorphic `UuidZstd` column or
    /// when `eval_uuid_eq_mask` defers to full decode (guarantees 0% FN!).
    pub(crate) fn eval_uuid_column_eq_mask_with_prefetch(
        &self,
        stripe_idx: u32,
        col_path: &str,
        target: &str,
        case_insensitive: bool,
        prefetch: Option<&PrefetchedStripeRanges>,
        is_cancelled: Option<&(dyn Fn() -> bool + Sync)>,
    ) -> Result<Option<Vec<bool>>> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let Some(meta) = s_dir.columns.get(col_path) else {
            return Ok(None);
        };
        if meta.is_polymorphic
            || meta.dtype != ColumnDtype::String
            || meta.has_msg_eq_raw
            || meta.has_uid_eq_id
            || meta.has_time_eq_event_time
        {
            return Ok(None);
        }
        let row_count = s_dir.row_count as usize;
        if meta.mini_chunks.is_empty() {
            if meta.codec != ColumnCodec::UuidZstd {
                return Ok(None);
            }
            let owned_raw;
            let raw: &[u8] = if let Some(hit) =
                prefetch.and_then(|p| p.get(meta.offset, meta.len as usize))
            {
                hit
            } else {
                owned_raw = self.reader.read_range(meta.offset, meta.len as usize)?;
                &owned_raw
            };
            verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, raw)?;
            return crate::storage::uuid_codec::eval_uuid_eq_mask(
                raw,
                row_count,
                target,
                case_insensitive,
            );
        }
        if !meta
            .mini_chunks
            .iter()
            .all(|mc| mc.len == 0 || mc.codec == ColumnCodec::UuidZstd)
        {
            return Ok(None);
        }
        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(meta.mini_chunks.len());
        let mut acc_rows: usize = 0;
        for mc in &meta.mini_chunks {
            let mc_rows = mc.row_count as usize;
            acc_rows = acc_rows.checked_add(mc_rows).ok_or_else(|| StorageError::Corrupt {
                kind: "UuidZstd",
                detail: "mini_chunk row count overflow".into(),
            })?;
            if mc.len > 0 {
                ranges.push((mc.offset, mc.len as usize));
            }
        }
        if acc_rows != row_count {
            return Err(StorageError::Corrupt {
                kind: "UuidZstd",
                detail: format!("mini_chunk rows {acc_rows} != stripe row_count {row_count}"),
            });
        }
        // Gap-coalesce any unprefetched scattered Zone-2/3 `UuidZstd` mini-chunks into minimal
        // bounded, cancellation-aware GCS/S3 Range-GETs (handles both `prefetch.is_none()` AND
        // partial best-effort wave prefetches without re-fetching hits — Fable R1 P2-1 & P2-2!).
        let mut bufs = vec![Vec::new(); ranges.len()];
        let mut miss_indices: Vec<usize> = Vec::new();
        let mut miss_ranges: Vec<(u64, usize)> = Vec::new();
        for (idx, &(off, len)) in ranges.iter().enumerate() {
            if let Some(hit) = prefetch.and_then(|p| p.get(off, len)) {
                bufs[idx] = hit.to_vec();
            } else {
                miss_indices.push(idx);
                miss_ranges.push((off, len));
            }
        }
        if !miss_ranges.is_empty() {
            let local_prefetch = if miss_ranges.len() >= 2 {
                let mem_mib = crate::sizing::effective_container_memory_mib();
                let local_cap: usize = if mem_mib <= 2_560 {
                    2 * 1024 * 1024
                } else if mem_mib <= 5_120 {
                    4 * 1024 * 1024
                } else if mem_mib <= 10_240 {
                    16 * 1024 * 1024
                } else {
                    32 * 1024 * 1024
                };
                let local_span = configured_range_coalesce_max_span_bytes().min(local_cap);
                Some(self.prefetch_raw_ranges_bounded(
                    &miss_ranges,
                    configured_range_coalesce_gap_bytes(),
                    local_span,
                    local_cap,
                    is_cancelled,
                )?)
            } else {
                None
            };
            let miss_bufs = self.read_ranges_coalesced_parallel_with_prefetch(
                &miss_ranges,
                local_prefetch.as_ref(),
            )?;
            for (dst_idx, buf) in miss_indices.into_iter().zip(miss_bufs) {
                bufs[dst_idx] = buf;
            }
        }
        let mut out = Vec::with_capacity(row_count);
        let mut cur = 0usize;
        for mc in &meta.mini_chunks {
            let mc_rows = mc.row_count as usize;
            if mc.len == 0 {
                out.resize(out.len() + mc_rows, false);
                continue;
            }
            let buf = &bufs[cur];
            cur += 1;
            verify_xxh3_checksum("StripeMiniChunk", mc.xxh3_64, buf)?;
            let Some(part) = crate::storage::uuid_codec::eval_uuid_eq_mask(
                buf,
                mc_rows,
                target,
                case_insensitive,
            )? else {
                return Ok(None);
            };
            out.extend_from_slice(&part);
        }
        Ok(Some(out))
    }

    /// Gear-1 integer-key equality pushdown over an `FdElision` column (`NAN-6529` / `NAN-6530`):
    /// inspects the tiny `FDE1` lookup table first; when `has_exceptions == false`, prunes in 0 I/O
    /// against `key_col`'s zone map / `small_int_mask` (or empty matching key set), otherwise
    /// evaluates via `clone_fd::eval_fd_eq_mask` with 100% zero-FN parity!
    #[cfg(test)]
    pub(crate) fn eval_fd_column_eq_mask(
        &self,
        stripe_idx: u32,
        col_path: &str,
        target: &str,
        case_insensitive: bool,
    ) -> Result<Option<Vec<bool>>> {
        self.eval_fd_column_eq_mask_with_prefetch(
            stripe_idx,
            col_path,
            target,
            case_insensitive,
            None,
        )
    }

    pub(crate) fn eval_fd_column_eq_mask_with_prefetch(
        &self,
        stripe_idx: u32,
        col_path: &str,
        target: &str,
        case_insensitive: bool,
        prefetch: Option<&PrefetchedStripeRanges>,
    ) -> Result<Option<Vec<bool>>> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let Some(meta) = s_dir.columns.get(col_path) else {
            return Ok(None);
        };
        if meta.codec != ColumnCodec::FdElision
            || meta.is_polymorphic
            || !meta.mini_chunks.is_empty()
            || meta.dtype != ColumnDtype::String
        {
            return Ok(None);
        }
        if meta.ref_columns.len() != 1 {
            return Err(StorageError::Corrupt {
                kind: "FdElision",
                detail: format!(
                    "FdElision column '{col_path}' expected 1 ref_column, found {}",
                    meta.ref_columns.len()
                ),
            });
        }
        let key_col = meta.ref_columns[0].as_str();
        let Some(key_meta) = s_dir.columns.get(key_col) else {
            return Err(StorageError::Corrupt {
                kind: "FdElision",
                detail: format!("FdElision column '{col_path}' references missing key column '{key_col}'"),
            });
        };
        // P2-2: Guard zone-map shortcut upfront against crafted non-Int64, polymorphic, or
        // depth-2 key columns before trusting `!has_exceptions` zone maps.
        if key_meta.dtype != ColumnDtype::Int64
            || key_meta.is_polymorphic
            || matches!(
                key_meta.codec,
                ColumnCodec::CloneElision | ColumnCodec::FdElision | ColumnCodec::SkeletonRefZstd
            )
        {
            return Err(StorageError::Corrupt {
                kind: "FdElision",
                detail: format!(
                    "FdElision column '{col_path}' key column '{key_col}' must be non-polymorphic physical Int64 (got dtype={:?}, poly={}, codec={:?})",
                    key_meta.dtype, key_meta.is_polymorphic, key_meta.codec
                ),
            });
        }
        let row_count = s_dir.row_count as usize;
        let owned_fd;
        let fd_bytes: &[u8] = if let Some(hit) =
            prefetch.and_then(|p| p.get(meta.offset, meta.len as usize))
        {
            hit
        } else {
            owned_fd = self.reader.read_range(meta.offset, meta.len as usize)?;
            &owned_fd
        };
        verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, fd_bytes)?;
        let (fd_table, has_exceptions) =
            crate::storage::clone_fd::decode_fd_table(fd_bytes, row_count)?;

        if !has_exceptions {
            let matching_keys =
                crate::storage::clone_fd::eval_fd_eq_keys_ci(&fd_table, target, case_insensitive);
            if matching_keys.is_empty() {
                return Ok(Some(vec![false; row_count]));
            }
            // Sound 0-I/O zone-map & small_int_mask check on `key_col`!
            let key_may_exist = matching_keys.iter().any(|&k| {
                if let Some(mask) = key_meta.small_int_mask {
                    if !(0..64).contains(&k) || (mask & (1u64 << (k as u32))) == 0 {
                        return false;
                    }
                }
                if let (Some(lo), Some(hi)) = (key_meta.min_u64, key_meta.max_u64) {
                    let ord = crate::storage::writer::encode_i64_ordered(k);
                    if ord < lo || ord > hi {
                        return false;
                    }
                }
                true
            });
            if !key_may_exist {
                return Ok(Some(vec![false; row_count]));
            }
        }

        let key_batch = self.read_stripe_columns_with_prefetch(stripe_idx, &[key_col], prefetch)?;
        let Some(key_data) = key_batch.columns.get(key_col) else {
            return Err(StorageError::Corrupt {
                kind: "FdElision",
                detail: format!("failed to load FdElision key column '{key_col}'"),
            });
        };
        let keys_opt = column_to_opt_i64s(key_data, row_count, key_col)?;
        let mask = crate::storage::clone_fd::eval_fd_eq_mask(
            fd_bytes,
            &keys_opt,
            target,
            case_insensitive,
        )?;
        Ok(Some(mask))
    }

    /// Read a text column (`FsstZstd` and `ClpZstd` chunks, not polymorphic) directly into ONE
    /// contiguous 2-allocation [`ByteViewColumn`] (`offsets` + `data`) (`T2.2`), avoiding `8,192`
    /// per-row `String` heap allocations on full-stripe hunt scans. `message` rows stored as
    /// "equal to `raw_data`" are filled in.
    ///
    /// Returns `Ok(None)` when [`Self::is_text_column`] is false for `col_path` (callers then fall
    /// back cleanly to [`Self::read_stripe_columns`]).
    pub fn read_stripe_byte_view(
        &self,
        stripe_idx: u32,
        col_path: &str,
    ) -> Result<Option<TextColumn>> {
        let mut views = self.read_stripe_byte_views(stripe_idx, &[col_path])?;
        Ok(views.remove(col_path))
    }

    /// [`Self::read_stripe_byte_view`] for several columns, fetched together so that remote
    /// storage costs one round trip. Columns that are not text columns are left out.
    pub fn read_stripe_byte_views(
        &self,
        stripe_idx: u32,
        col_paths: &[&str],
    ) -> Result<HashMap<String, TextColumn>> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let text_cols: BTreeSet<&str> = col_paths
            .iter()
            .copied()
            .filter(|c| Self::is_text_column(s_dir, c))
            .collect();
        let mut to_fetch = text_cols.clone();
        if text_cols.iter().any(|c| s_dir.columns[*c].has_msg_eq_raw) {
            to_fetch.insert("raw_data");
        }
        let fetched = if to_fetch.len() > 1 {
            let names = to_fetch.iter().map(|c| c.to_string()).collect();
            Some(self.prefetch_stripe_column_ranges(
                &[(stripe_idx, names)],
                DEFAULT_RANGE_COALESCE_GAP_BYTES,
                DEFAULT_RANGE_COALESCE_MAX_SPAN_BYTES,
            )?)
        } else {
            None
        };
        text_cols
            .into_iter()
            .map(|c| Ok((c.to_string(), self.read_text_column(s_dir, c, fetched.as_ref())?)))
            .collect()
    }

    fn read_text_column(
        &self,
        s_dir: &StripeDirectory,
        col_path: &str,
        fetched: Option<&PrefetchedStripeRanges>,
    ) -> Result<TextColumn> {
        let stripe_idx = s_dir.stripe_idx;
        let row_count = s_dir.row_count as usize;
        let mut bv = ByteViewColumn::with_capacity(row_count, 0);
        let mut pres_parts: Vec<PresenceBitmap> = Vec::new();
        let mut dedup_parts: Vec<PresenceBitmap> = Vec::new();
        self.visit_stripe_text(stripe_idx, col_path, fetched, |_, chunk| {
            let (pres, dup) = match chunk {
                TextChunk::Empty { rows } => {
                    bv.push_empties(rows);
                    (PresenceBitmap::new_all_false(rows), None)
                }
                TextChunk::Fsst { raw, sym_table } => {
                    (decode_fsst_byte_view_append(raw, sym_table, &mut bv)?, None)
                }
                TextChunk::Clp { raw } => decode_clp_byte_view_append(raw, &mut bv)?,
            };
            let rows = pres.len;
            dedup_parts.push(dup.unwrap_or_else(|| PresenceBitmap::new_all_false(rows)));
            pres_parts.push(pres);
            Ok(rows)
        })?;
        let presence = PresenceBitmap::concat(&pres_parts.iter().collect::<Vec<_>>());
        let dedup = PresenceBitmap::concat(&dedup_parts.iter().collect::<Vec<_>>());
        if dedup.any_true() {
            // Only `message` may refer to `raw_data`, and then `is_text_column` has already
            // required `raw_data` to be readable the same way.
            if col_path != "message" || !s_dir.columns[col_path].has_msg_eq_raw {
                return Err(StorageError::Corrupt {
                    kind: "ClpZstd",
                    detail: format!("unexpected rows deduplicated against raw_data in {col_path}"),
                });
            }
            let (_, raw_bv) = self.read_text_column(s_dir, "raw_data", fetched)?;
            let own = bv;
            bv = ByteViewColumn::with_capacity(row_count, own.data.len());
            for r in 0..own.len() {
                let src = if dedup.get(r) { &raw_bv } else { &own };
                bv.data.extend_from_slice(src.get(r).as_bytes());
                let end = u32::try_from(bv.data.len()).map_err(|_| StorageError::Corrupt {
                    kind: "StripeColumnChunk",
                    detail: "decoded text exceeds 4 GiB".into(),
                })?;
                bv.offsets.push(end);
            }
        }
        Ok((presence, bv))
    }

    /// Whether [`Self::read_stripe_byte_view`] and [`Self::visit_stripe_text`] can read the column.
    ///
    /// Never true for the encoder's own columns ([`RESERVED_STRIPE_COLUMNS`]), whatever their
    /// codec. `unmapped_tail` and `_json_meta` hold JSON, so their stored text has key names and
    /// escapes that are not event text, and the query engine looks up all of these columns only
    /// among the decoded ones.
    pub(crate) fn is_text_column(s_dir: &StripeDirectory, col_path: &str) -> bool {
        Self::is_text_column_unhydrated(s_dir, col_path)
            && (!s_dir
                .columns
                .get(col_path)
                .is_some_and(|m| m.has_msg_eq_raw)
                || (col_path == "message" && Self::is_text_column(s_dir, "raw_data")))
    }

    /// Like [`Self::is_text_column`], without requiring `raw_data` to also be an `FsstZstd` /
    /// `ClpZstd` column when `col_path == "message"` has `has_msg_eq_raw` (safe ONLY when the
    /// caller has already searched `raw_data` with the exact same keyword matcher!).
    pub(crate) fn is_text_column_unhydrated(s_dir: &StripeDirectory, col_path: &str) -> bool {
        let is_text_codec =
            |c: ColumnCodec| matches!(c, ColumnCodec::FsstZstd | ColumnCodec::ClpZstd);
        let Some(meta) = s_dir.columns.get(col_path) else {
            return false;
        };
        !RESERVED_STRIPE_COLUMNS.contains(&col_path)
            && !meta.is_polymorphic
            && !meta.has_uid_eq_id
            && !meta.has_time_eq_event_time
            && if meta.mini_chunks.is_empty() {
                is_text_codec(meta.codec)
            } else {
                meta.mini_chunks
                    .iter()
                    .all(|mc| mc.len == 0 || is_text_codec(mc.codec))
            }
    }

    /// Returns `true` when `col_path` is a non-polymorphic String column encoded (wholly or on
    /// any non-empty mini-chunk) with [`ColumnCodec::SkeletonRefZstd`].
    pub(crate) fn is_skeleton_ref_column(s_dir: &StripeDirectory, col_path: &str) -> bool {
        let Some(meta) = s_dir.columns.get(col_path) else {
            return false;
        };
        !RESERVED_STRIPE_COLUMNS.contains(&col_path)
            && !meta.is_polymorphic
            && meta.dtype == ColumnDtype::String
            && !meta.has_msg_eq_raw
            && !meta.has_uid_eq_id
            && !meta.has_time_eq_event_time
            && if meta.mini_chunks.is_empty() {
                meta.codec == ColumnCodec::SkeletonRefZstd
            } else {
                meta.mini_chunks
                    .iter()
                    .any(|mc| mc.len > 0 && mc.codec == ColumnCodec::SkeletonRefZstd)
            }
    }

    /// Hand each decompressed chunk of a text column to `visit`, with the stripe-local index of
    /// its first row. `visit` returns how many rows the chunk held, which is checked against the
    /// footer. The caller must have checked [`Self::is_text_column`].
    pub(crate) fn visit_stripe_text(
        &self,
        stripe_idx: u32,
        col_path: &str,
        prefetch: Option<&PrefetchedStripeRanges>,
        mut visit: impl FnMut(usize, TextChunk<'_>) -> Result<usize>,
    ) -> Result<()> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let row_count = s_dir.row_count as usize;
        let Some(meta) = s_dir.columns.get(col_path) else {
            return Ok(());
        };
        fn chunk<'c>(codec: ColumnCodec, raw: &'c [u8], sym_table: &'c [u8]) -> TextChunk<'c> {
            if codec == ColumnCodec::ClpZstd {
                TextChunk::Clp { raw }
            } else {
                TextChunk::Fsst { raw, sym_table }
            }
        }
        let check_rows = |kind: &'static str, got: usize, want: usize| {
            if got == want {
                return Ok(());
            }
            Err(StorageError::Corrupt {
                kind,
                detail: format!("text chunk rows {got} does not match metadata row_count {want}"),
            })
        };
        if meta.mini_chunks.is_empty() {
            let range = [(meta.offset, meta.len as usize)];
            let compressed = self.read_ranges_coalesced_parallel_with_prefetch(&range, prefetch)?;
            verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, &compressed[0])?;
            let raw = zstd_decompress_bounded(&compressed[0], meta.uncompressed_len as usize)?;
            let rows = visit(0, chunk(meta.codec, &raw, &meta.fsst_sym_table))?;
            return check_rows("StripeColumnChunk", rows, row_count);
        }

        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(meta.mini_chunks.len() + 1);
        let mut need_stripe_dict = false;
        let mut acc_rows: usize = 0;
        for mc in &meta.mini_chunks {
            let mc_rows = mc.row_count as usize;
            if mc_rows > row_count || mc_rows > crate::storage::writer::MAX_COLUMN_DECODE_ROWS {
                return Err(StorageError::Corrupt {
                    kind: "StripeMiniChunk",
                    detail: format!(
                        "mini_chunk row_count {} exceeds stripe row_count {row_count}",
                        mc.row_count
                    ),
                });
            }
            acc_rows = acc_rows.checked_add(mc_rows).ok_or_else(|| StorageError::Corrupt {
                kind: "StripeMiniChunk",
                detail: format!(
                    "cumulative mini_chunk rows overflowed stripe row_count {row_count}"
                ),
            })?;
            if acc_rows > row_count {
                return Err(StorageError::Corrupt {
                    kind: "StripeMiniChunk",
                    detail: format!(
                        "cumulative mini_chunk rows {acc_rows} exceeds stripe row_count {row_count}"
                    ),
                });
            }
            if mc.len > 0 {
                if mc.uses_stripe_dict && meta.col_zstd_dict.is_empty() {
                    need_stripe_dict = true;
                }
                ranges.push((mc.offset, mc.len as usize));
            }
        }
        if acc_rows != row_count {
            return Err(StorageError::Corrupt {
                kind: "StripeMiniChunk",
                detail: format!(
                    "cumulative mini_chunk rows {acc_rows} does not match stripe row_count {row_count}"
                ),
            });
        }

        let cached_stripe_dict = if need_stripe_dict && s_dir.zstd_dict_len > 0 {
            self.cached_stripe_zstd_dict(stripe_idx)
        } else {
            None
        };
        let stripe_dict_range_idx =
            if need_stripe_dict && s_dir.zstd_dict_len > 0 && cached_stripe_dict.is_none() {
                let idx = ranges.len();
                ranges.push((s_dir.zstd_dict_offset, s_dir.zstd_dict_len as usize));
                Some(idx)
            } else {
                None
            };

        let raw_buffers = self.read_ranges_coalesced_parallel_with_prefetch(&ranges, prefetch)?;

        let stripe_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if let Some(cached) = cached_stripe_dict {
                Some(cached)
            } else if let Some(d_idx) = stripe_dict_range_idx {
                Some(self.cache_stripe_zstd_dict(
                    stripe_idx as usize,
                    &raw_buffers[d_idx],
                    s_dir.zstd_dict_uncomp_len as usize,
                )?)
            } else {
                None
            };
        let col_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if !meta.col_zstd_dict.is_empty() {
                Some(self.get_or_build_col_zstd_dict(
                    stripe_idx as usize,
                    col_path,
                    &meta.col_zstd_dict,
                )?)
            } else {
                None
            };
        let mut stripe_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &stripe_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };
        let mut col_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &col_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };

        let mut buf_cursor = 0usize;
        let mut first_row = 0usize;
        for mc in &meta.mini_chunks {
            let mc_rows = mc.row_count as usize;
            let rows = if mc.len == 0 {
                visit(first_row, TextChunk::Empty { rows: mc_rows })?
            } else {
                verify_xxh3_checksum("StripeMiniChunk", mc.xxh3_64, &raw_buffers[buf_cursor])?;
                let decompressor = if !mc.uses_stripe_dict {
                    None
                } else if col_decompressor.is_some() {
                    col_decompressor.as_mut()
                } else {
                    stripe_decompressor.as_mut()
                };
                let raw = match decompressor {
                    Some(dec) => zstd_decompress_with_dict_bounded(
                        dec,
                        &raw_buffers[buf_cursor],
                        mc.uncompressed_len as usize,
                    )?,
                    None => zstd_decompress_bounded(
                        &raw_buffers[buf_cursor],
                        mc.uncompressed_len as usize,
                    )?,
                };
                buf_cursor += 1;
                visit(first_row, chunk(mc.codec, &raw, &meta.fsst_sym_table))?
            };
            check_rows("StripeMiniChunk", rows, mc_rows)?;
            first_row += mc_rows;
        }
        Ok(())
    }

    /// Decode ONLY `"message"`'s own physical chunk(s) when `has_msg_eq_raw == true` and
    /// `"raw_data"` has ALREADY been searched with the exact same keyword matcher!
    ///
    /// Clears `presence` bits for rows where `eq_bm[r] == true` (since `message[r] == raw_data[r]`
    /// was already tested), completely avoiding `collect_stripe_column_closure` pulling
    /// `raw_data` + all `SkeletonRefZstd` `ref_columns` on syslog/auditd/CEF stripes!
    pub(crate) fn read_unhydrated_message_for_keyword(
        &self,
        stripe_idx: u32,
        prefetch: Option<&PrefetchedStripeRanges>,
    ) -> Result<Option<ColumnData>> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let Some(meta) = s_dir.columns.get("message") else {
            return Ok(None);
        };
        if !meta.has_msg_eq_raw
            || meta.is_polymorphic
            || meta.dtype != ColumnDtype::String
            || matches!(
                meta.codec,
                ColumnCodec::CloneElision | ColumnCodec::FdElision | ColumnCodec::SkeletonRefZstd
            )
        {
            return Ok(None);
        }
        if meta.mini_chunks.iter().any(|mc| {
            mc.len > 0
                && matches!(
                    mc.codec,
                    ColumnCodec::CloneElision
                        | ColumnCodec::FdElision
                        | ColumnCodec::SkeletonRefZstd
                )
        }) {
            return Ok(None);
        }

        let row_count = s_dir.row_count as usize;
        let clear_dedup = |col: &mut ColumnData, maybe_dedup: Option<PresenceBitmap>| {
            if let Some(eq_bm) = maybe_dedup {
                if eq_bm.any_true() {
                    let lim = col.presence.len.min(eq_bm.len);
                    for r in 0..lim {
                        if eq_bm.get(r) {
                            col.presence.set(r, false);
                        }
                    }
                }
            }
        };

        if meta.mini_chunks.is_empty() {
            let bufs = self.read_ranges_coalesced_parallel_with_prefetch(
                &[(meta.offset, meta.len as usize)],
                prefetch,
            )?;
            verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, &bufs[0])?;
            let (mut col, maybe_dedup) = decode_column_chunk_with_time_elision(
                meta.codec,
                meta.dtype,
                meta.uncompressed_len,
                row_count,
                false,
                false,
                &meta.fsst_sym_table,
                None,
                &bufs[0],
            )?;
            clear_dedup(&mut col, maybe_dedup);
            return Ok(Some(col));
        }

        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(meta.mini_chunks.len() + 1);
        let mut need_stripe_dict = false;
        let mut acc_rows: usize = 0;
        for mc in &meta.mini_chunks {
            let mc_rows = mc.row_count as usize;
            if mc_rows > row_count || mc_rows > crate::storage::writer::MAX_COLUMN_DECODE_ROWS {
                return Err(StorageError::Corrupt {
                    kind: "StripeMiniChunk",
                    detail: format!(
                        "mini_chunk row_count {} exceeds stripe row_count {row_count}",
                        mc.row_count
                    ),
                });
            }
            acc_rows = acc_rows.checked_add(mc_rows).ok_or_else(|| StorageError::Corrupt {
                kind: "StripeMiniChunk",
                detail: format!(
                    "cumulative mini_chunk rows overflowed stripe row_count {row_count}"
                ),
            })?;
            if acc_rows > row_count {
                return Err(StorageError::Corrupt {
                    kind: "StripeMiniChunk",
                    detail: format!(
                        "cumulative mini_chunk rows {acc_rows} exceeds stripe row_count {row_count}"
                    ),
                });
            }
            if mc.len > 0 {
                if mc.uses_stripe_dict && meta.col_zstd_dict.is_empty() {
                    need_stripe_dict = true;
                }
                ranges.push((mc.offset, mc.len as usize));
            }
        }
        if acc_rows != row_count {
            return Err(StorageError::Corrupt {
                kind: "StripeMiniChunk",
                detail: format!(
                    "cumulative mini_chunk rows {acc_rows} does not match stripe row_count {row_count}"
                ),
            });
        }

        let cached_stripe_dict = if need_stripe_dict && s_dir.zstd_dict_len > 0 {
            self.cached_stripe_zstd_dict(stripe_idx)
        } else {
            None
        };
        let stripe_dict_range_idx =
            if need_stripe_dict && s_dir.zstd_dict_len > 0 && cached_stripe_dict.is_none() {
                let idx = ranges.len();
                ranges.push((s_dir.zstd_dict_offset, s_dir.zstd_dict_len as usize));
                Some(idx)
            } else {
                None
            };
        let raw_buffers = self.read_ranges_coalesced_parallel_with_prefetch(&ranges, prefetch)?;
        let stripe_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if let Some(cached) = cached_stripe_dict {
                Some(cached)
            } else if let Some(d_idx) = stripe_dict_range_idx {
                Some(self.cache_stripe_zstd_dict(
                    stripe_idx as usize,
                    &raw_buffers[d_idx],
                    s_dir.zstd_dict_uncomp_len as usize,
                )?)
            } else {
                None
            };
        let col_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if !meta.col_zstd_dict.is_empty() {
                Some(self.get_or_build_col_zstd_dict(
                    stripe_idx as usize,
                    "message",
                    &meta.col_zstd_dict,
                )?)
            } else {
                None
            };
        let mut stripe_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &stripe_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };
        let mut col_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &col_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };

        let mut parts: Vec<ColumnData> = Vec::with_capacity(meta.mini_chunks.len());
        let mut buf_cursor = 0usize;
        for mc in &meta.mini_chunks {
            let mc_rows = mc.row_count as usize;
            if mc.len == 0 {
                parts.push(empty_col_for_dtype(meta.dtype, mc_rows));
                continue;
            }
            verify_xxh3_checksum("StripeMiniChunk", mc.xxh3_64, &raw_buffers[buf_cursor])?;
            let dec = if !mc.uses_stripe_dict {
                None
            } else if col_decompressor.is_some() {
                col_decompressor.as_mut()
            } else {
                stripe_decompressor.as_mut()
            };
            let (mut col, maybe_dedup) = decode_column_chunk_with_time_elision(
                mc.codec,
                meta.dtype,
                mc.uncompressed_len,
                mc_rows,
                false,
                false,
                &meta.fsst_sym_table,
                dec,
                &raw_buffers[buf_cursor],
            )?;
            buf_cursor += 1;
            clear_dedup(&mut col, maybe_dedup);
            parts.push(col);
        }
        Ok(Some(ColumnData::concat(parts, meta.dtype)))
    }

    /// Lazy-`ColRef`, zero-alloc streaming keyword scanner over a [`ColumnCodec::SkeletonRefZstd`]
    /// column (both single-chunk and multi-mini-chunk Zone-0b, including mixed fallback plain
    /// mini-chunks) (`NAN-6535`).
    ///
    /// 1. Fetches ONLY `col_path`'s physical bytes (NEVER eagerly pulling `ref_columns`!).
    /// 2. Skips any mini-chunk containing zero `unmatched` rows without decompressing it.
    /// 3. Runs [`PreparedSkeletonRef::scan_keyword_rows_without_col_refs`] on each chunk:
    ///    - Fast Path 1 matches template literals / `Constant` / `Dict` / `PlainStrings` / etc.
    ///      with 0 `ColRef` fetches and 0 full-row reconstructions!
    ///    - Fast Path 2 skips guaranteed non-matching templates/chunks with 0 `ColRef` fetches
    ///      and 0 reconstructions!
    /// 4. Step C lazily fetches ONLY the minimal `needed_col_ref_ids` (cached per-stripe in
    ///    `lazy_ref_cols`) and reconstructs ONLY `fallback_local_rows` into ONE reused
    ///    `SkeletonRowDecodeScratch` buffer (`0` per-row `String` allocations!).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn scan_skeleton_ref_column_for_keyword(
        &self,
        stripe_idx: u32,
        col_path: &str,
        prefetch: Option<&PrefetchedStripeRanges>,
        unmatched_sorted: &[u32],
        matched: &mut [bool],
        needles_lower_ascii: Option<&[&str]>,
        ascii_ac: Option<&aho_corasick::AhoCorasick>,
        col_ref_state_fn: impl Fn(&str) -> crate::storage::skeleton_ref::ColRefKeywordState,
        match_str: &dyn Fn(&str) -> bool,
    ) -> Result<()> {
        if unmatched_sorted.is_empty() {
            return Ok(());
        }
        debug_assert!(
            unmatched_sorted.is_sorted(),
            "scan_skeleton_ref_column_for_keyword requires ascending unmatched_sorted"
        );
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let Some(meta) = s_dir.columns.get(col_path) else {
            return Ok(());
        };
        if meta.is_polymorphic || meta.dtype != ColumnDtype::String {
            return Err(StorageError::Corrupt {
                kind: "SkeletonRefZstd",
                detail: format!(
                    "SkeletonRefZstd invalid for '{col_path}' dtype={:?} poly={}",
                    meta.dtype, meta.is_polymorphic
                ),
            });
        }
        let row_count = s_dir.row_count as usize;

        let mut lazy_ref_cols: BTreeMap<String, ColumnData> = BTreeMap::new();
        let mut row_scratch = crate::storage::skeleton_ref::SkeletonRowDecodeScratch::new();
        let mut local_rows_buf: Vec<u32> = Vec::new();
        let mut col_ref_states_buf: Vec<crate::storage::skeleton_ref::ColRefKeywordState> =
            Vec::new();
        let mut needed_paths_buf: Vec<String> = Vec::new();

        let mut scan_one_skr_chunk = |bytes: &[u8],
                                      first_row: usize,
                                      chunk_rows: usize,
                                      chunk_unmatched: &[u32],
                                      matched_out: &mut [bool]|
         -> Result<()> {
            if chunk_unmatched.is_empty() {
                return Ok(());
            }
            let prepared = crate::storage::skeleton_ref::PreparedSkeletonRef::open(bytes)?;
            if prepared.row_count() != chunk_rows {
                return Err(StorageError::Corrupt {
                    kind: "SkeletonRefZstd",
                    detail: format!(
                        "SkeletonRefZstd chunk row_count {} != expected {chunk_rows}",
                        prepared.row_count()
                    ),
                });
            }
            local_rows_buf.clear();
            local_rows_buf.extend(chunk_unmatched.iter().map(|&r| r - first_row as u32));
            col_ref_states_buf.clear();
            col_ref_states_buf.extend(
                prepared
                    .referenced_columns()
                    .iter()
                    .map(|p| col_ref_state_fn(p.as_str())),
            );
            let prescan = prepared.scan_keyword_rows_without_col_refs(
                &local_rows_buf,
                needles_lower_ascii,
                ascii_ac,
                &col_ref_states_buf,
                match_str,
            )?;
            for local_r in prescan.matched_local_rows {
                matched_out[first_row + local_r as usize] = true;
            }
            if prescan.fallback_local_rows.is_empty() {
                return Ok(());
            }
            if prescan.needed_col_ref_ids.is_empty() {
                let empty_map = prepared
                    .resolve_col_map_for(&crate::storage::skeleton_ref::EmptyColRefLookup);
                for &local_r in &prescan.fallback_local_rows {
                    if let Some(s) = prepared.decode_row_into(
                        local_r as usize,
                        &empty_map,
                        &crate::storage::skeleton_ref::EmptyColRefLookup,
                        &mut row_scratch,
                    )? {
                        if match_str(s) {
                            matched_out[first_row + local_r as usize] = true;
                        }
                    }
                    row_scratch.trim_if_oversized(1024 * 1024);
                }
                return Ok(());
            }
            needed_paths_buf.clear();
            for &id in &prescan.needed_col_ref_ids {
                needed_paths_buf.push(prepared.referenced_columns()[id].clone());
            }
            let missing_refs: Vec<&str> = needed_paths_buf
                .iter()
                .map(String::as_str)
                .filter(|p| !lazy_ref_cols.contains_key(*p))
                .collect();
            if !missing_refs.is_empty() {
                #[cfg(test)]
                TEST_SKELETON_KW_COLREF_LOADS.fetch_add(
                    missing_refs.len(),
                    std::sync::atomic::Ordering::Relaxed,
                );
                let loaded =
                    self.read_stripe_columns_with_prefetch(stripe_idx, &missing_refs, prefetch)?;
                for (k, v) in loaded.columns {
                    lazy_ref_cols.insert(k, v);
                }
            }
            let lookup = LoadedStripeColRefLookup::build(
                &needed_paths_buf,
                &lazy_ref_cols,
                first_row,
                chunk_rows,
                Some(&prescan.fallback_local_rows),
            )?;
            let col_map = prepared.resolve_col_map_for(&lookup);
            for &local_r in &prescan.fallback_local_rows {
                if let Some(s) =
                    prepared.decode_row_into(local_r as usize, &col_map, &lookup, &mut row_scratch)?
                {
                    if match_str(s) {
                        matched_out[first_row + local_r as usize] = true;
                    }
                }
                row_scratch.trim_if_oversized(1024 * 1024);
            }
            Ok(())
        };

        if meta.mini_chunks.is_empty() {
            let bufs = self.read_ranges_coalesced_parallel_with_prefetch(
                &[(meta.offset, meta.len as usize)],
                prefetch,
            )?;
            verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, &bufs[0])?;
            let hi = unmatched_sorted.partition_point(|&r| (r as usize) < row_count);
            return scan_one_skr_chunk(&bufs[0], 0, row_count, &unmatched_sorted[..hi], matched);
        }

        // Multi-mini-chunk layout (Zone-0b contiguous greedy chunks): validate footer row counts
        // upfront and collect byte ranges ONLY for chunks overlapping `unmatched_sorted`.
        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(meta.mini_chunks.len() + 1);
        let mut chunk_plans: Vec<(usize, usize, usize, usize, Option<usize>)> =
            Vec::with_capacity(meta.mini_chunks.len());
        let mut need_stripe_dict = false;
        let mut acc_rows: usize = 0;
        for mc in &meta.mini_chunks {
            let mc_rows = mc.row_count as usize;
            if mc_rows > row_count || mc_rows > crate::storage::writer::MAX_COLUMN_DECODE_ROWS {
                return Err(StorageError::Corrupt {
                    kind: "StripeMiniChunk",
                    detail: format!(
                        "mini_chunk row_count {} exceeds stripe row_count {row_count}",
                        mc.row_count
                    ),
                });
            }
            let first_row = acc_rows;
            acc_rows = acc_rows.checked_add(mc_rows).ok_or_else(|| StorageError::Corrupt {
                kind: "StripeMiniChunk",
                detail: format!(
                    "cumulative mini_chunk rows overflowed stripe row_count {row_count}"
                ),
            })?;
            if acc_rows > row_count {
                return Err(StorageError::Corrupt {
                    kind: "StripeMiniChunk",
                    detail: format!(
                        "cumulative mini_chunk rows {acc_rows} exceeds stripe row_count {row_count}"
                    ),
                });
            }
            let lo = unmatched_sorted.partition_point(|&r| (r as usize) < first_row);
            let hi = unmatched_sorted.partition_point(|&r| (r as usize) < acc_rows);
            let buf_idx = if mc.len > 0 && lo < hi {
                if mc.uses_stripe_dict && meta.col_zstd_dict.is_empty() {
                    need_stripe_dict = true;
                }
                let idx = ranges.len();
                ranges.push((mc.offset, mc.len as usize));
                Some(idx)
            } else {
                None
            };
            chunk_plans.push((first_row, mc_rows, lo, hi, buf_idx));
        }
        if acc_rows != row_count {
            return Err(StorageError::Corrupt {
                kind: "StripeMiniChunk",
                detail: format!(
                    "cumulative mini_chunk rows {acc_rows} does not match stripe row_count {row_count}"
                ),
            });
        }
        if ranges.is_empty() {
            return Ok(());
        }

        let cached_stripe_dict = if need_stripe_dict && s_dir.zstd_dict_len > 0 {
            self.cached_stripe_zstd_dict(stripe_idx)
        } else {
            None
        };
        let stripe_dict_range_idx =
            if need_stripe_dict && s_dir.zstd_dict_len > 0 && cached_stripe_dict.is_none() {
                let idx = ranges.len();
                ranges.push((s_dir.zstd_dict_offset, s_dir.zstd_dict_len as usize));
                Some(idx)
            } else {
                None
            };
        let raw_buffers = self.read_ranges_coalesced_parallel_with_prefetch(&ranges, prefetch)?;
        let stripe_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if let Some(cached) = cached_stripe_dict {
                Some(cached)
            } else if let Some(d_idx) = stripe_dict_range_idx {
                Some(self.cache_stripe_zstd_dict(
                    stripe_idx as usize,
                    &raw_buffers[d_idx],
                    s_dir.zstd_dict_uncomp_len as usize,
                )?)
            } else {
                None
            };
        let col_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if !meta.col_zstd_dict.is_empty() {
                Some(self.get_or_build_col_zstd_dict(
                    stripe_idx as usize,
                    col_path,
                    &meta.col_zstd_dict,
                )?)
            } else {
                None
            };
        let mut stripe_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &stripe_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };
        let mut col_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &col_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };

        for (mc, (first_row, mc_rows, lo, hi, buf_idx)) in
            meta.mini_chunks.iter().zip(chunk_plans.into_iter())
        {
            let Some(b_idx) = buf_idx else {
                continue;
            };
            verify_xxh3_checksum("StripeMiniChunk", mc.xxh3_64, &raw_buffers[b_idx])?;
            let chunk_unmatched = &unmatched_sorted[lo..hi];
            if mc.codec == ColumnCodec::SkeletonRefZstd {
                scan_one_skr_chunk(
                    &raw_buffers[b_idx],
                    first_row,
                    mc_rows,
                    chunk_unmatched,
                    matched,
                )?;
            } else {
                // Mixed fallback mini-chunk (e.g. `ZstdStrings`, `ClpZstd`, `FsstZstd`,
                // `DictZstdStrings` when `SkeletonRefZstd` lost the plain-Zstd race on this chunk).
                let dec = if !mc.uses_stripe_dict {
                    None
                } else if col_decompressor.is_some() {
                    col_decompressor.as_mut()
                } else {
                    stripe_decompressor.as_mut()
                };
                let (col, _) = decode_column_chunk_with_time_elision(
                    mc.codec,
                    meta.dtype,
                    mc.uncompressed_len,
                    mc_rows,
                    false,
                    false,
                    &meta.fsst_sym_table,
                    dec,
                    &raw_buffers[b_idx],
                )?;
                // Fable R1 P1-1: handle ALL possible decoded `ColumnValues` variants on mixed
                // fallback mini-chunks (including `Ipv4Zstd` -> `ColumnValues::Ipv4`, where
                // `col.as_str(at)` returns `None`!).
                match &col.values {
                    ColumnValues::String(vals) => {
                        for &r in chunk_unmatched {
                            let at = r as usize - first_row;
                            if col.is_present(at)
                                && vals.get(at).is_some_and(|s| match_str(s.as_str()))
                            {
                                matched[r as usize] = true;
                            }
                        }
                    }
                    ColumnValues::DictStrings { dict, codes } => {
                        let dict_hits: Vec<bool> =
                            dict.iter().map(|s| match_str(s.as_str())).collect();
                        if dict_hits.iter().any(|&h| h) {
                            for &r in chunk_unmatched {
                                let at = r as usize - first_row;
                                if col.is_present(at)
                                    && codes
                                        .get(at)
                                        .and_then(|&c| dict_hits.get(c as usize))
                                        .copied()
                                        .unwrap_or(false)
                                {
                                    matched[r as usize] = true;
                                }
                            }
                        }
                    }
                    ColumnValues::Ipv4(ips) => {
                        let mut ip_buf = [0u8; 15];
                        for &r in chunk_unmatched {
                            let at = r as usize - first_row;
                            if col.is_present(at)
                                && ips.get(at).is_some_and(|&ip| {
                                    match_str(crate::storage::dremel::format_ipv4_buf(
                                        ip,
                                        &mut ip_buf,
                                    ))
                                })
                            {
                                matched[r as usize] = true;
                            }
                        }
                    }
                    _ => {
                        for &r in chunk_unmatched {
                            let at = r as usize - first_row;
                            if col.is_present(at) && match_str(&col.value_as_string(at)) {
                                matched[r as usize] = true;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Read ALL offset levels and ALL child leaf columns of a nested array-of-structs.
    pub fn read_array_struct_stripe(
        &self,
        stripe_idx: u32,
        array_path: &str,
    ) -> Result<ArrayStructStripe> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let norm = stored_array_path(s_dir, array_path);
        let Some(arr_dir) = s_dir.arrays.get(norm) else {
            return Ok(ArrayStructStripe::empty(norm, s_dir.row_count as usize));
        };
        let child_keys: Vec<&str> = arr_dir.columns.keys().map(|s| s.as_str()).collect();
        self.read_array_struct_columns(stripe_idx, norm, &child_keys)
    }

    /// Read offset levels and ONLY the requested child leaf columns of a nested array-of-structs.
    ///
    /// An array that v2.7.6 mixed up with another one is returned empty, see [`mixed_by_v2_7_6`].
    pub fn read_array_struct_columns(
        &self,
        stripe_idx: u32,
        array_path: &str,
        child_cols: &[&str],
    ) -> Result<ArrayStructStripe> {
        let res = self.read_array_struct_columns_strict(stripe_idx, array_path, child_cols);
        let Err(StorageError::Corrupt { kind, detail }) = &res else {
            return res;
        };
        let Some(s_dir) = self.footer.stripes.get(stripe_idx as usize) else {
            return res;
        };
        let norm = stored_array_path(s_dir, array_path);
        if !matches!(*kind, "ArrayOffsets" | "ArrayElementCount") || !mixed_by_v2_7_6(s_dir, norm) {
            return res;
        }
        tracing::warn!(
            segment = %self.meta().segment_id,
            stripe = stripe_idx,
            field = norm,
            reason = %detail,
            "field cannot be read: v2.7.6 or older stored two fields under this name; the events and their raw text are complete"
        );
        Ok(ArrayStructStripe::empty(norm, s_dir.row_count as usize))
    }

    fn read_array_struct_columns_strict(
        &self,
        stripe_idx: u32,
        array_path: &str,
        child_cols: &[&str],
    ) -> Result<ArrayStructStripe> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let norm = stored_array_path(s_dir, array_path);
        let row_count = s_dir.row_count as usize;
        let Some(arr_dir) = s_dir.arrays.get(norm) else {
            return Ok(ArrayStructStripe::empty(norm, row_count));
        };

        let n_off = array_path_parts(s_dir, norm)?.len();
        let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(n_off + child_cols.len());
        for off_meta in &arr_dir.level_offset_chunks {
            ranges.push((off_meta.offset, off_meta.len as usize));
        }

        let mut present_children: Vec<(&str, &ColumnChunkMeta, usize, usize)> = Vec::new();
        let mut missing_children: Vec<&str> = Vec::new();
        let mut need_stripe_dict = false;
        for &child in child_cols {
            if present_children.iter().any(|(c, _, _, _)| *c == child)
                || missing_children.contains(&child)
            {
                continue;
            }
            if let Some(chunk_meta) = arr_dir.columns.get(child) {
                let r_start = ranges.len();
                if chunk_meta.mini_chunks.is_empty() {
                    ranges.push((chunk_meta.offset, chunk_meta.len as usize));
                } else {
                    for mc in &chunk_meta.mini_chunks {
                        if mc.len > 0 {
                            if mc.uses_stripe_dict && chunk_meta.col_zstd_dict.is_empty() {
                                need_stripe_dict = true;
                            }
                            ranges.push((mc.offset, mc.len as usize));
                        }
                    }
                }
                present_children.push((child, chunk_meta, r_start, ranges.len() - r_start));
            } else {
                missing_children.push(child);
            }
        }
        let cached_stripe_dict = if need_stripe_dict && s_dir.zstd_dict_len > 0 {
            self.cached_stripe_zstd_dict(stripe_idx)
        } else {
            None
        };
        let stripe_dict_range_idx =
            if need_stripe_dict && s_dir.zstd_dict_len > 0 && cached_stripe_dict.is_none() {
                let idx = ranges.len();
                ranges.push((s_dir.zstd_dict_offset, s_dir.zstd_dict_len as usize));
                Some(idx)
            } else {
                None
            };

        let buffers = self.read_ranges_coalesced_parallel(&ranges)?;

        let stripe_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
            if let Some(cached) = cached_stripe_dict {
                Some(cached)
            } else if let Some(d_idx) = stripe_dict_range_idx {
                Some(self.cache_stripe_zstd_dict(
                    stripe_idx as usize,
                    &buffers[d_idx],
                    s_dir.zstd_dict_uncomp_len as usize,
                )?)
            } else {
                None
            };
        let mut stripe_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &stripe_dict_arc {
            Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                dict.as_ref(),
            )?),
            None => None,
        };

        let mut level_offsets = Vec::with_capacity(n_off);
        for (off_meta, compressed) in arr_dir
            .level_offset_chunks
            .iter()
            .zip(buffers[..n_off].iter())
        {
            verify_xxh3_checksum("StripeArrayOffsetChunk", off_meta.xxh3_64, compressed)?;
            let raw = zstd_decompress_bounded(compressed, off_meta.uncompressed_len as usize)?;
            level_offsets.push(decode_u32_offsets(&raw)?);
        }

        let total_elems = validate_array_level_offsets(norm, row_count, &level_offsets)?;

        let mut columns = BTreeMap::new();
        for (child, chunk_meta, r_start, r_cnt) in present_children {
            let col_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
                if !chunk_meta.col_zstd_dict.is_empty() {
                    let dict_key = Self::array_col_dict_key(norm, child);
                    Some(self.get_or_build_col_zstd_dict(
                        stripe_idx as usize,
                        &dict_key,
                        &chunk_meta.col_zstd_dict,
                    )?)
                } else {
                    None
                };
            let mut col_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &col_dict_arc {
                Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                    dict.as_ref(),
                )?),
                None => None,
            };

            let col = if chunk_meta.mini_chunks.is_empty() {
                verify_xxh3_checksum("StripeArrayLeafChunk", chunk_meta.xxh3_64, &buffers[r_start])?;
                decode_column_chunk(
                    chunk_meta.codec,
                    chunk_meta.dtype,
                    chunk_meta.uncompressed_len,
                    total_elems,
                    chunk_meta.is_polymorphic,
                    &chunk_meta.fsst_sym_table,
                    None,
                    &buffers[r_start],
                )?
                .0
            } else {
                let mut parts = Vec::with_capacity(chunk_meta.mini_chunks.len());
                let mut cur = r_start;
                let mut acc_rows: usize = 0;
                for mc in &chunk_meta.mini_chunks {
                    if mc.len == 0 {
                        let mc_rows = mc.row_count as usize;
                        if mc_rows > total_elems
                            || mc_rows > crate::storage::writer::MAX_COLUMN_DECODE_ROWS
                        {
                            return Err(StorageError::Corrupt {
                                kind: "ArrayElementCount",
                                detail: format!(
                                    "empty array mini_chunk row_count {} exceeds total_elems {total_elems}",
                                    mc.row_count
                                ),
                            });
                        }
                        acc_rows = acc_rows.checked_add(mc_rows).ok_or_else(|| StorageError::Corrupt {
                            kind: "ArrayElementCount",
                            detail: format!(
                                "cumulative array mini_chunk rows overflowed total_elems {total_elems}"
                            ),
                        })?;
                        if acc_rows > total_elems {
                            return Err(StorageError::Corrupt {
                                kind: "ArrayElementCount",
                                detail: format!(
                                    "cumulative array mini_chunk rows {acc_rows} exceeds total_elems {total_elems}"
                                ),
                            });
                        }
                        if mc_rows > 0 {
                            parts.push(empty_col_for_dtype(chunk_meta.dtype, mc_rows));
                        }
                    } else {
                        verify_xxh3_checksum("StripeArrayLeafMiniChunk", mc.xxh3_64, &buffers[cur])?;
                        let (c, _) = if mc.uses_stripe_dict && col_decompressor.is_some() {
                            decode_column_chunk(
                                mc.codec,
                                chunk_meta.dtype,
                                mc.uncompressed_len,
                                mc.row_count as usize,
                                chunk_meta.is_polymorphic,
                                &chunk_meta.fsst_sym_table,
                                col_decompressor.as_mut(),
                                &buffers[cur],
                            )?
                        } else {
                            let dec = if mc.uses_stripe_dict {
                                stripe_decompressor.as_mut()
                            } else {
                                None
                            };
                            decode_column_chunk(
                                mc.codec,
                                chunk_meta.dtype,
                                mc.uncompressed_len,
                                mc.row_count as usize,
                                chunk_meta.is_polymorphic,
                                &chunk_meta.fsst_sym_table,
                                dec,
                                &buffers[cur],
                            )?
                        };
                        cur += 1;
                        let part_len = c.len();
                        acc_rows = acc_rows.checked_add(part_len).ok_or_else(|| StorageError::Corrupt {
                            kind: "ArrayElementCount",
                            detail: format!(
                                "cumulative array mini_chunk rows overflowed total_elems {total_elems}"
                            ),
                        })?;
                        if acc_rows > total_elems {
                            return Err(StorageError::Corrupt {
                                kind: "ArrayElementCount",
                                detail: format!(
                                    "cumulative array mini_chunk rows {acc_rows} exceeds total_elems {total_elems}"
                                ),
                            });
                        }
                        parts.push(c);
                    }
                }
                if acc_rows != total_elems {
                    return Err(StorageError::Corrupt {
                        kind: "ArrayElementCount",
                        detail: format!(
                            "cumulative array mini_chunk rows {acc_rows} does not match total_elems {total_elems}"
                        ),
                    });
                }
                debug_assert_eq!(cur, r_start + r_cnt);
                ColumnData::concat(parts, chunk_meta.dtype)
            };
            columns.insert(child.to_string(), col);
        }
        for child in missing_children {
            columns.insert(child.to_string(), ColumnData::empty_strings(total_elems));
        }

        Ok(ArrayStructStripe {
            array_path: norm.to_string(),
            row_count,
            level_offsets,
            columns,
        })
    }

    /// Returns `true` if the `BinaryFuse8` filter blob for `stripe_idx` is currently resident in
    /// the process-wide byte-bounded `StripeFilterCache` (0 I/O to read).
    #[inline]
    pub fn is_stripe_filters_cached(&self, stripe_idx: u32) -> bool {
        if !self.has_cached_stripe_filters.load(Ordering::Acquire) {
            return false;
        }
        global_stripe_filter_cache().contains(self.reader_instance_id, stripe_idx)
    }

    /// Read and deserialize the dual `BinaryFuse8` filters for `stripe_idx`, populating the
    /// process-wide byte-bounded LRU cache with per-stripe singleflight (`FP-5D`).
    pub fn read_stripe_filters(&self, stripe_idx: u32) -> Result<Arc<StripeFilters>> {
        self.read_stripe_filters_with_policy(stripe_idx, true)
    }

    /// Scan-resistant variant of [`Self::read_stripe_filters`]: serves an existing global cache
    /// hit with 0 I/O, and on miss reads & returns the filters WITHOUT inserting into or evicting
    /// from the global LRU cache (so wide historical scans drop filters immediately after check).
    pub fn read_stripe_filters_uncached(&self, stripe_idx: u32) -> Result<Arc<StripeFilters>> {
        self.read_stripe_filters_with_policy(stripe_idx, false)
    }

    /// Read and deserialize `StripeFilters` for `stripe_idx` through the process-wide byte-bounded
    /// LRU cache, controlling whether a cold miss is inserted (`cache_insert = true`) or dropped
    /// immediately after the caller finishes (`cache_insert = false`).
    pub fn read_stripe_filters_with_policy(
        &self,
        stripe_idx: u32,
        cache_insert: bool,
    ) -> Result<Arc<StripeFilters>> {
        self.read_stripe_filters_in_cache(stripe_idx, global_stripe_filter_cache(), cache_insert)
    }

    /// Read `StripeFilters` through the process-wide cache, caching a miss only while it fits in
    /// `quota` (see [`StripeFilterCache::get_or_load_within`]).
    pub fn read_stripe_filters_within(
        &self,
        stripe_idx: u32,
        quota: &AtomicUsize,
    ) -> Result<Arc<StripeFilters>> {
        self.read_stripe_filters_with_quota(stripe_idx, global_stripe_filter_cache(), quota)
    }

    /// Read and deserialize `StripeFilters` for `stripe_idx` through an explicit
    /// [`StripeFilterCache`] instance (used by deterministic cache-cap tests and the global path).
    pub fn read_stripe_filters_in_cache(
        &self,
        stripe_idx: u32,
        cache: &StripeFilterCache,
        cache_insert: bool,
    ) -> Result<Arc<StripeFilters>> {
        let quota = AtomicUsize::new(if cache_insert { usize::MAX } else { 0 });
        self.read_stripe_filters_with_quota(stripe_idx, cache, &quota)
    }

    fn read_stripe_filters_with_quota(
        &self,
        stripe_idx: u32,
        cache: &StripeFilterCache,
        quota: &AtomicUsize,
    ) -> Result<Arc<StripeFilters>> {
        let idx = stripe_idx as usize;
        let s_dir = self
            .footer
            .stripes
            .get(idx)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let (filters, inserted) = cache.get_or_load_within(
            self.reader_instance_id,
            stripe_idx,
            quota,
            || {
                let bytes = self
                    .reader
                    .read_range(s_dir.filter_offset, s_dir.filter_len as usize)?;
                verify_xxh3_checksum("StripeFilters", s_dir.filter_xxh3_64, &bytes)?;
                Ok(Arc::new(StripeFilters::from_bytes(&bytes)?))
            },
        )?;
        if inserted && std::ptr::eq(cache, global_stripe_filter_cache()) {
            self.has_cached_stripe_filters
                .store(true, Ordering::Release);
        }
        Ok(filters)
    }

    /// Read raw serialized filter bytes for `stripe_idx` (used by `PackfileBuilder`).
    pub(crate) fn read_stripe_filters_raw(&self, stripe_idx: u32) -> Result<Vec<u8>> {
        let s_dir = self
            .footer
            .stripes
            .get(stripe_idx as usize)
            .ok_or_else(|| StorageError::StripeOutOfBounds(stripe_idx, self.stripe_count()))?;
        let bytes = self
            .reader
            .read_range(s_dir.filter_offset, s_dir.filter_len as usize)?;
        verify_xxh3_checksum("StripeFilters", s_dir.filter_xxh3_64, &bytes)?;
        Ok(bytes)
    }

    /// Read raw serialized segment-level `BinaryFuse16` raw-token summary bytes (used by `OCSFPK02`
    /// and [`Self::segment_raw_filter_may_match`]).
    pub(crate) fn read_segment_raw_token_filter_raw(&self) -> Result<Option<Vec<u8>>> {
        if self.footer.seg_raw_filter_len == 0 {
            return Ok(None);
        }
        if self.footer.seg_raw_filter_len as usize > MAX_DECOMPRESSED_CHUNK_BYTES {
            return Err(StorageError::Corrupt {
                kind: "SegmentRawFilter",
                detail: format!(
                    "seg_raw_filter_len {} exceeds safety cap {MAX_DECOMPRESSED_CHUNK_BYTES}",
                    self.footer.seg_raw_filter_len
                ),
            });
        }
        let bytes = self.reader.read_range(
            self.footer.seg_raw_filter_offset,
            self.footer.seg_raw_filter_len as usize,
        )?;
        verify_xxh3_checksum(
            "SegmentRawFilter",
            self.footer.seg_raw_filter_xxh3_64,
            &bytes,
        )?;
        Ok(Some(bytes))
    }

    /// Read and deserialize the segment-level `BinaryFuse16` (`<0.0015%` FP) raw-token summary.
    ///
    /// Cached in the process-wide byte-bounded [`global_raw_token_filter_cache()`] (and reflected
    /// in [`Self::estimated_heap_bytes`] while resident) so repeat lookups pay zero I/O while
    /// aggregate memory stays strictly bounded across hundreds of cached readers.
    pub fn read_segment_raw_token_filter(&self) -> Result<Option<Arc<FuseFilter>>> {
        if self.footer.seg_raw_filter_len == 0 {
            return Ok(None);
        }
        if let Some(ref key) = self.raw_token_filter_key {
            if !self.raw_token_filter_tail_corrupt {
                if let Some(cached) = global_raw_token_filter_cache().get_and_touch(key) {
                    return Ok(Some(cached));
                }
            }
        }
        match self.read_segment_raw_token_filter_raw()? {
            Some(bytes) => {
                let parsed = Arc::new(FuseFilter::from_bytes(&bytes)?);
                if let Some(ref key) = self.raw_token_filter_key {
                    let filter_bytes = parsed.estimated_heap_bytes();
                    let (stored, _inserted) = global_raw_token_filter_cache().get_or_insert(
                        key.clone(),
                        parsed,
                        filter_bytes,
                    );
                    Ok(Some(stored))
                } else {
                    // Legacy segment without either `seg_raw_filter_xxh3_64` or trailer SHA-256:
                    // decode for this reader without inserting into the shared cross-reader cache.
                    Ok(Some(parsed))
                }
            }
            None => Ok(None),
        }
    }

    /// Fast segment-level `BinaryFuse16` raw-token pruning check (`T1.4`, 0% false negatives).
    ///
    /// - Returns `true` in **0 I/O** on legacy segments (`seg_raw_filter_len == 0`) or when
    ///   `filter` has no raw-token / exact-value pruning opportunity.
    /// - Lazily loads and caches the segment-level `BinaryFuse16` via [`Self::read_segment_raw_token_filter`]
    ///   (reflected in [`Self::estimated_heap_bytes`]).
    /// - Gracefully returns `true` on any I/O or decode error so pruning can never drop matching rows.
    pub fn segment_raw_filter_may_match(
        &self,
        filter: &crate::query::filter_eval::CompiledFilter,
    ) -> bool {
        if self.footer.seg_raw_filter_len == 0 {
            return true;
        }
        if !filter.pruning.can_prune_with_raw_tokens_only() {
            return true;
        }
        match self.read_segment_raw_token_filter() {
            Ok(Some(seg_filter)) => filter.may_match_stripe_full(
                |tok| seg_filter.may_contain_token(tok),
                |val| seg_filter.may_contain_value(val),
                |_tri| true,
            ),
            Ok(None) => true,
            Err(err) => {
                tracing::warn!(
                    segment_id = %self.footer.meta.segment_id,
                    error = %err,
                    "failed to load segment raw-token BinaryFuse16; falling back to scanning stripes"
                );
                true
            }
        }
    }

    /// Zero-I/O check whether `id` may live inside this segment (checks segment `id_filter`,
    /// per-stripe `BinaryFuse16` `stripe_id_filters`, and stripe `id_ranges`, with conservative
    /// empty-range & non-monotonic fallback matching [`Self::may_contain_id_in_stripe`] and
    /// [`Self::fetch_raw_event_by_id`]).
    pub fn may_contain_id(&self, id: &[u8; 16]) -> bool {
        let h = xxh3_64_with_seed(id, SEED_ID_FILTER);
        if let Some(seg_filter) = &self.id_filter {
            if !seg_filter.contains_hash(h) {
                return false;
            }
        }
        let mut any_in_range = false;
        for (s_idx, s_dir) in self.footer.stripes.iter().enumerate() {
            if s_dir.id_ranges.is_empty() {
                if let Some(Some(sf)) = self.stripe_id_filters.get(s_idx) {
                    if !sf.contains_hash(h) {
                        continue;
                    }
                }
                return true;
            }
            let in_range = s_dir
                .id_ranges
                .iter()
                .any(|(_, _, _, min_id, max_id)| id >= min_id && id <= max_id);
            if !in_range {
                continue;
            }
            any_in_range = true;
            if let Some(Some(sf)) = self.stripe_id_filters.get(s_idx) {
                if !sf.contains_hash(h) {
                    continue;
                }
            }
            return true;
        }
        // Mirror `may_contain_id_in_stripe` / `fetch_raw_event_by_id` fallback for legacy segments
        // whose reparsed IDs were non-monotonic (where `id_ranges` stored first/last instead of
        // true min/max). `self.id_filter` and `self.stripe_id_filters[s_idx]` are mutually
        // exclusive on writer-produced segments (`writer.rs:4547-4589`), so handle BOTH cleanly!
        for s_idx in 0..self.footer.stripes.len() {
            match self.stripe_id_filters.get(s_idx).and_then(Option::as_ref) {
                Some(sf) => {
                    if sf.contains_hash(h) {
                        return true;
                    }
                }
                None => {
                    if !any_in_range && self.id_filter.is_some() {
                        // `self.id_filter` already confirmed `contains_hash(h)` above!
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Zero-I/O check whether `id` may live inside stripe `stripe_idx` (checks segment `id_filter`,
    /// per-stripe `BinaryFuse16` `stripe_id_filters`, and stripe `id_ranges`, with conservative
    /// empty-range & non-monotonic fallback matching [`Self::may_contain_id`]).
    pub fn may_contain_id_in_stripe(&self, stripe_idx: u32, id: &[u8; 16]) -> bool {
        let s_idx = stripe_idx as usize;
        let Some(s_dir) = self.footer.stripes.get(s_idx) else {
            return false;
        };
        let h = xxh3_64_with_seed(id, SEED_ID_FILTER);
        if let Some(seg_filter) = &self.id_filter {
            if !seg_filter.contains_hash(h) {
                return false;
            }
        }
        let stripe_sf = self.stripe_id_filters.get(s_idx).and_then(Option::as_ref);
        if let Some(sf) = stripe_sf {
            if !sf.contains_hash(h) {
                return false;
            }
        }
        if s_dir.id_ranges.is_empty() {
            return true;
        }
        let in_range = s_dir
            .id_ranges
            .iter()
            .any(|(_, _, _, min_id, max_id)| id >= min_id && id <= max_id);
        if in_range {
            return true;
        }
        // Mirror `may_contain_id` / `fetch_raw_event_by_id` fallback for legacy non-monotonic
        // reparsed segments where `id_ranges` stored first/last instead of true min/max:
        // - If this stripe has a per-stripe `BinaryFuse16` that matched `h`, check whether ANY
        //   stripe matched both range and filter (if none did, this stripe is a valid fallback!).
        // - If this stripe has no per-stripe filter and `self.id_filter` matched `h`, fall back
        //   when no stripe matched `id_ranges`.
        let any_candidate_in_range = self.footer.stripes.iter().enumerate().any(|(idx, sd)| {
            let range_ok = sd.id_ranges.is_empty()
                || sd
                    .id_ranges
                    .iter()
                    .any(|(_, _, _, min_id, max_id)| id >= min_id && id <= max_id);
            if !range_ok {
                return false;
            }
            match self.stripe_id_filters.get(idx).and_then(Option::as_ref) {
                Some(sf) => sf.contains_hash(h),
                None => true,
            }
        });
        if !any_candidate_in_range && (stripe_sf.is_some() || self.id_filter.is_some()) {
            return true;
        }
        false
    }

    /// Reconstruct the complete 100% lossless original OCSF event JSON + `source_type_id` for a
    /// bare `UUIDv8` directly from the columnar stripe (`0.00 B/ev` duplicate `raw_ocsf`!):
    /// - Small stripes (`<= 48 KiB` or 1 mini-block): **1 single contiguous `read_range`**!
    /// - Full `8,192`-row stripes: locates the exact **256-row mini-block** in 0 I/O and fetches
    ///   ONLY `[Zone-1 compact] + [Zone-2 mini-block] + [Zone-0 hunt mini-chunk]` (`~20–40 KiB`,
    ///   20× less S3 transfer and 32× less decode CPU than reading all 8,192 rows!).
    /// Returns `Ok(None)` in **0 range-GETs** if absent.
    /// Compute the exact set of non-internal scalar column names and array paths that have at
    /// least one present / non-empty value on a row visible under `mask`.
    ///
    /// Fast path skips all `AllHidden` stripes (0 I/O), adds all non-all-null scalar columns on
    /// `AllVisible` stripes (0 I/O), and skips reading any column with `null_count == 0` (always
    /// present) or `null_count == row_count` (always null) on partial `Bitset` stripes.
    pub fn compute_visible_columns_for_row_mask(
        &self,
        mask: &crate::types::SegmentRowMask,
    ) -> std::collections::HashSet<String> {
        let mut visible = std::collections::HashSet::new();
        if mask.visible_rows == 0 {
            return visible;
        }
        for s_dir in &self.footer.stripes {
            let sm = mask.stripe(s_dir.stripe_idx);
            if matches!(sm, crate::types::StripeRowMask::AllHidden) || s_dir.row_count == 0 {
                continue;
            }
            match sm {
                crate::types::StripeRowMask::AllHidden => continue,
                crate::types::StripeRowMask::AllVisible => {
                    for (col_name, col_meta) in &s_dir.columns {
                        let elided = col_meta.has_msg_eq_raw
                            || col_meta.has_uid_eq_id
                            || col_meta.has_time_eq_event_time;
                        if col_name.starts_with('_')
                            || (col_meta.null_count == Some(s_dir.row_count) && !elided)
                        {
                            continue;
                        }
                        visible.insert(col_name.clone());
                    }
                    for arr_path in s_dir.arrays.keys() {
                        if arr_path.starts_with('_') || visible.contains(arr_path) {
                            continue;
                        }
                        if let Ok(arr) = self.read_array_struct_stripe(s_dir.stripe_idx, arr_path) {
                            if !arr.level_offsets.is_empty() {
                                let (lo, hi) =
                                    crate::storage::writer::follow_level_offsets_range(
                                        &arr.level_offsets,
                                        0,
                                        s_dir.row_count as usize,
                                    );
                                if lo < hi {
                                    visible.insert(arr_path.clone());
                                }
                            }
                        }
                    }
                }
                crate::types::StripeRowMask::Bitset { .. } => {
                    let Some(vis_rows) = sm.visible_row_indices(s_dir.row_count) else {
                        continue;
                    };
                    if vis_rows.is_empty() {
                        continue;
                    }
                    let mut probe_cols: Vec<&str> = Vec::new();
                    for (col_name, col_meta) in &s_dir.columns {
                        let elided = col_meta.has_msg_eq_raw
                            || col_meta.has_uid_eq_id
                            || col_meta.has_time_eq_event_time;
                        if col_name.starts_with('_')
                            || visible.contains(col_name)
                            || (col_meta.null_count == Some(s_dir.row_count) && !elided)
                        {
                            continue;
                        }
                        // `message` / `metadata.uid` cells equal to `raw_data` / `_id` are stored as
                        // absent with a flag, so presence alone would hide these columns.
                        if col_meta.null_count == Some(0) || elided {
                            visible.insert(col_name.clone());
                            continue;
                        }
                        probe_cols.push(col_name.as_str());
                    }
                    if !probe_cols.is_empty() {
                        let batch_res = if vis_rows.len().saturating_mul(2)
                            < s_dir.row_count as usize
                        {
                            self.read_stripe_columns_for_rows(
                                s_dir.stripe_idx,
                                &probe_cols,
                                &vis_rows,
                            )
                        } else {
                            self.read_stripe_columns(s_dir.stripe_idx, &probe_cols)
                        };
                        if let Ok(batch) = batch_res {
                            for (col_name, col_data) in &batch.columns {
                                if vis_rows
                                    .iter()
                                    .any(|&r| col_data.presence.get(r as usize))
                                {
                                    visible.insert(col_name.clone());
                                }
                            }
                        }
                    }
                    for arr_path in s_dir.arrays.keys() {
                        if arr_path.starts_with('_') || visible.contains(arr_path) {
                            continue;
                        }
                        if let Ok(arr) = self.read_array_struct_stripe(s_dir.stripe_idx, arr_path) {
                            if !arr.level_offsets.is_empty()
                                && vis_rows.iter().any(|&r| {
                                    let ru = r as usize;
                                    let (lo, hi) =
                                        crate::storage::writer::follow_level_offsets_range(
                                            &arr.level_offsets,
                                            ru,
                                            ru + 1,
                                        );
                                    lo < hi
                                })
                            {
                                visible.insert(arr_path.clone());
                            }
                        }
                    }
                }
            }
        }
        visible
    }

    pub fn fetch_raw_event_by_id(&self, id: &[u8; 16]) -> Result<Option<(u16, Value)>> {
        match self.fetch_raw_event_by_id_with_row_mask(id, None)? {
            FetchRawEventByIdOutcome::Found(stid, val) => Ok(Some((stid, val))),
            FetchRawEventByIdOutcome::MaskedOut | FetchRawEventByIdOutcome::NotFound => Ok(None),
        }
    }

    /// Like [`Self::fetch_raw_event_by_id`] with fail-closed [`crate::types::SegmentRowMask`]
    /// enforcement so hidden rows return [`FetchRawEventByIdOutcome::MaskedOut`] without
    /// reconstructing the hidden row payload.
    pub fn fetch_raw_event_by_id_with_row_mask(
        &self,
        id: &[u8; 16],
        row_mask: Option<&crate::types::SegmentRowMask>,
    ) -> Result<FetchRawEventByIdOutcome> {
        let h = xxh3_64_with_seed(id, SEED_ID_FILTER);
        if let Some(seg_filter) = &self.id_filter {
            if !seg_filter.contains_hash(h) {
                return Ok(FetchRawEventByIdOutcome::NotFound);
            }
        }

        // Locate candidate stripe(s) in 0 I/O via sorted `id_ranges` + per-stripe `BinaryFuse16`.
        // Fallback: for pre-existing segments written with non-monotonic reparsed IDs (where
        // `id_ranges` had first/last instead of true min/max), if `self.id_filter` matched and
        // `id_ranges` matched 0 stripes, probe stripes matching `stripe_id_filters`.
        let mut candidate_stripes: Vec<usize> = Vec::new();
        for (s_idx, s_dir) in self.footer.stripes.iter().enumerate() {
            let in_range = s_dir
                .id_ranges
                .iter()
                .any(|(_, _, _, min_id, max_id)| id >= min_id && id <= max_id);
            if !in_range {
                continue;
            }
            if let Some(Some(sf)) = self.stripe_id_filters.get(s_idx) {
                if !sf.contains_hash(h) {
                    continue;
                }
            }
            candidate_stripes.push(s_idx);
        }

        if candidate_stripes.is_empty() {
            for s_idx in 0..self.footer.stripes.len() {
                if let Some(Some(sf)) = self.stripe_id_filters.get(s_idx) {
                    if !sf.contains_hash(h) {
                        continue;
                    }
                }
                candidate_stripes.push(s_idx);
            }
        }

        if candidate_stripes.is_empty() {
            return Ok(FetchRawEventByIdOutcome::NotFound);
        }

        for s_idx in candidate_stripes {
            let s_dir = &self.footer.stripes[s_idx];

            // Fast Path A: single-mini-block or small stripe (`<= 48 KiB`) -> 1 single contiguous GET!
            if s_dir.mini_blocks.len() <= 1 || s_dir.data_len <= SINGLE_GET_STRIPE_FASTPATH_BYTES {
                let stripe_buf = self
                    .reader
                    .read_range(s_dir.data_offset, s_dir.data_len as usize)?;
                verify_xxh3_checksum(
                    "StripePayload",
                    self.expected_stripe_xxh3(s_idx as u32),
                    &stripe_buf,
                )?;
                let loaded = LoadedRanges {
                    spans: vec![(s_dir.data_offset, stripe_buf)],
                };
                if let Some((stid, row_idx, mb_idx)) =
                    self.find_id_in_loaded_stripe(s_idx, s_dir, &loaded, id, h)?
                {
                    if row_mask.is_some_and(|m| !m.is_row_visible(s_idx as u32, row_idx as u32)) {
                        return Ok(FetchRawEventByIdOutcome::MaskedOut);
                    }
                    let sb_idx = find_super_block_for_row(s_dir, row_idx);
                    let val = reconstruct_row_from_loaded(
                        self, s_idx, s_dir, &loaded, row_idx, mb_idx, sb_idx, id,
                    )?;
                    return Ok(FetchRawEventByIdOutcome::Found(stid, val));
                }
                continue;
            }

            // Fast Path B: Full 8,192-row stripe -> target ONLY the matching 256-row mini-block(s)
            // (+ matching 2,048-row super-block when Zone 3 is non-empty)!
            let mut candidate_mbs: Vec<usize> = Vec::new();
            for (mb_idx, mb) in s_dir.mini_blocks.iter().enumerate() {
                let in_mb = mb
                    .id_ranges
                    .iter()
                    .any(|(_, _, _, min_id, max_id)| id >= min_id && id <= max_id);
                if !in_mb {
                    continue;
                }
                if let Some(Some(mf)) = self
                    .mb_id_filters
                    .get(s_idx)
                    .and_then(|v| v.get(mb_idx))
                {
                    if !mf.contains_hash(h) {
                        continue;
                    }
                }
                candidate_mbs.push(mb_idx);
            }
            if candidate_mbs.is_empty() {
                for mb_idx in 0..s_dir.mini_blocks.len() {
                    if let Some(Some(mf)) = self
                        .mb_id_filters
                        .get(s_idx)
                        .and_then(|v| v.get(mb_idx))
                    {
                        if !mf.contains_hash(h) {
                            continue;
                        }
                    }
                    candidate_mbs.push(mb_idx);
                }
            }

            for mb_idx in candidate_mbs {
                let mb = &s_dir.mini_blocks[mb_idx];
                let sb_idx = find_super_block_for_row(s_dir, mb.row_start as usize);
                let mut ranges: Vec<(u64, usize)> = Vec::with_capacity(5);
                if s_dir.compact_len > 0 {
                    ranges.push((s_dir.compact_offset, s_dir.compact_len as usize));
                }
                if mb.data_len > 0 {
                    ranges.push((mb.data_offset, mb.data_len as usize));
                }
                if let Some(si) = sb_idx {
                    let sb = &s_dir.super_blocks[si];
                    if sb.data_len > 0 {
                        ranges.push((sb.data_offset, sb.data_len as usize));
                    }
                }
                // Include ONLY the overlapping chunk(s) for any Zone-0 contiguous column
                // (`mc.offset < compact_offset`: hunt FSST columns + greedy `SkeletonRefZstd`
                // `raw_data`/`message` chunks, `P1-A`), plus any single-chunk column placed
                // outside `compact_offset..compact_end`!
                let mb_row_start = mb.row_start as usize;
                let mb_row_end = mb.row_start.saturating_add(mb.row_count) as usize;
                let compact_end = s_dir.compact_offset.saturating_add(s_dir.compact_len as u64);
                for meta in s_dir.columns.values() {
                    if meta.mini_chunks.is_empty() {
                        if meta.len > 0
                            && (meta.offset < s_dir.compact_offset || meta.offset >= compact_end)
                        {
                            ranges.push((meta.offset, meta.len as usize));
                        }
                        continue;
                    }
                    push_overlapping_zone0_mini_chunk_ranges(
                        meta,
                        s_dir.compact_offset,
                        mb_row_start,
                        mb_row_end,
                        &mut ranges,
                    )?;
                }

                let bufs = self.read_ranges_coalesced_parallel(&ranges)?;
                let loaded = LoadedRanges {
                    spans: ranges
                        .into_iter()
                        .zip(bufs.into_iter())
                        .map(|((off, _), b)| (off, b))
                        .collect(),
                };

                // Binary search ONLY the 256-row `_id` mini-chunk of `mb_idx`!
                let Some(id_meta) = s_dir.columns.get(COL_ID) else {
                    continue;
                };
                let Some(id_mc) = id_meta.mini_chunks.get(mb_idx) else {
                    continue;
                };
                let id_slice = loaded.slice_for(id_mc.offset, id_mc.len as usize)?;
                verify_xxh3_checksum("StripeMiniChunk", id_mc.xxh3_64, id_slice)?;
                let (id_col, _) = decode_column_chunk(
                    id_mc.codec,
                    id_meta.dtype,
                    id_mc.uncompressed_len,
                    id_mc.row_count as usize,
                    id_meta.is_polymorphic,
                    &id_meta.fsst_sym_table,
                    None,
                    id_slice,
                )?;
                let ColumnValues::Fixed16(ids) = &id_col.values else {
                    continue;
                };

                let found_hit = find_id_in_ranges(ids, &mb.id_ranges, id)
                    .map(|(stid, rel_idx)| (stid, mb.row_start as usize + rel_idx));

                let Some((source_type_id, row_idx)) = found_hit else {
                    continue;
                };

                if row_mask.is_some_and(|m| !m.is_row_visible(s_idx as u32, row_idx as u32)) {
                    return Ok(FetchRawEventByIdOutcome::MaskedOut);
                }

                let val = reconstruct_row_from_loaded(
                    self,
                    s_idx,
                    s_dir,
                    &loaded,
                    row_idx,
                    Some(mb_idx),
                    sb_idx,
                    id,
                )?;
                return Ok(FetchRawEventByIdOutcome::Found(source_type_id, val));
            }
        }

        Ok(FetchRawEventByIdOutcome::NotFound)
    }

    fn find_id_in_loaded_stripe(
        &self,
        s_idx: usize,
        s_dir: &StripeDirectory,
        loaded: &LoadedRanges,
        id: &[u8; 16],
        h: u64,
    ) -> Result<Option<(u16, usize, Option<usize>)>> {
        let Some(id_meta) = s_dir.columns.get(COL_ID) else {
            return Ok(None);
        };
        if id_meta.mini_chunks.is_empty() {
            let id_slice = loaded.slice_for(id_meta.offset, id_meta.len as usize)?;
            verify_xxh3_checksum("StripeColumnChunk", id_meta.xxh3_64, id_slice)?;
            let (id_col, _) = decode_column_chunk(
                id_meta.codec,
                id_meta.dtype,
                id_meta.uncompressed_len,
                s_dir.row_count as usize,
                id_meta.is_polymorphic,
                &id_meta.fsst_sym_table,
                None,
                id_slice,
            )?;
            let ColumnValues::Fixed16(ids) = &id_col.values else {
                return Ok(None);
            };
            if let Some((stid, row_idx)) = find_id_in_ranges(ids, &s_dir.id_ranges, id) {
                return Ok(Some((stid, row_idx, None)));
            }
            Ok(None)
        } else {
            let mut mb_order: Vec<usize> = Vec::new();
            for (mb_idx, mb) in s_dir.mini_blocks.iter().enumerate() {
                let in_mb = mb
                    .id_ranges
                    .iter()
                    .any(|(_, _, _, min_id, max_id)| id >= min_id && id <= max_id);
                if !in_mb {
                    continue;
                }
                if let Some(Some(mf)) = self
                    .mb_id_filters
                    .get(s_idx)
                    .and_then(|v| v.get(mb_idx))
                {
                    if !mf.contains_hash(h) {
                        continue;
                    }
                }
                mb_order.push(mb_idx);
            }
            if mb_order.is_empty() {
                for mb_idx in 0..s_dir.mini_blocks.len() {
                    if let Some(Some(mf)) = self
                        .mb_id_filters
                        .get(s_idx)
                        .and_then(|v| v.get(mb_idx))
                    {
                        if !mf.contains_hash(h) {
                            continue;
                        }
                    }
                    mb_order.push(mb_idx);
                }
            }
            for mb_idx in mb_order {
                let mb = &s_dir.mini_blocks[mb_idx];
                let Some(id_mc) = id_meta.mini_chunks.get(mb_idx) else {
                    continue;
                };
                let id_slice = loaded.slice_for(id_mc.offset, id_mc.len as usize)?;
                verify_xxh3_checksum("StripeMiniChunk", id_mc.xxh3_64, id_slice)?;
                let (id_col, _) = decode_column_chunk(
                    id_mc.codec,
                    id_meta.dtype,
                    id_mc.uncompressed_len,
                    id_mc.row_count as usize,
                    id_meta.is_polymorphic,
                    &id_meta.fsst_sym_table,
                    None,
                    id_slice,
                )?;
                let ColumnValues::Fixed16(ids) = &id_col.values else {
                    continue;
                };
                if let Some((stid, rel_idx)) = find_id_in_ranges(ids, &mb.id_ranges, id) {
                    return Ok(Some((stid, mb.row_start as usize + rel_idx, Some(mb_idx))));
                }
            }
            Ok(None)
        }
    }

    /// Fetch multiple byte ranges cleanly (`CP-1` + `FP-5B`):
    /// 1. Probes local RAM/NVMe cache PER INDIVIDUAL CHUNK `(offset, len)` FIRST so subsets/supersets
    ///    of adjacent columns across different queries always hit warm caches with 0 thread hops!
    /// 2. Coalesces ONLY cold misses (`gap == 0`) into minimal remote Range-GETs, executes disjoint
    ///    cold spans in parallel on bounded `IO_POOL`, and populates cache per individual member
    ///    chunk rather than under arbitrary merged multi-column super-spans.
    fn read_ranges_coalesced_parallel(&self, ranges: &[(u64, usize)]) -> Result<Vec<Vec<u8>>> {
        self.read_ranges_coalesced_parallel_with_prefetch(ranges, None)
    }

    fn read_ranges_coalesced_parallel_with_prefetch(
        &self,
        ranges: &[(u64, usize)],
        prefetch: Option<&PrefetchedStripeRanges>,
    ) -> Result<Vec<Vec<u8>>> {
        if ranges.is_empty() {
            return Ok(Vec::new());
        }
        if ranges.len() == 1 {
            let (off, len) = ranges[0];
            if let Some(hit) = prefetch.and_then(|p| p.get(off, len)) {
                return Ok(vec![hit.to_vec()]);
            }
            return Ok(vec![self.reader.read_range(off, len)?]);
        }

        let mut out = vec![Vec::new(); ranges.len()];
        // 1. Probe wave-scoped prefetch buffer & fast RAM tier ONLY on the calling thread
        //    (`<100 ns`, zero disk I/O — Opus M6).
        let mut ram_misses: Vec<usize> = Vec::new();
        for (idx, &(off, len)) in ranges.iter().enumerate() {
            if let Some(hit) = prefetch.and_then(|p| p.get(off, len)) {
                out[idx] = hit.to_vec();
            } else if let Some(cached) = self.reader.try_read_range_in_ram(off, len) {
                out[idx] = cached;
            } else {
                ram_misses.push(idx);
            }
        }
        if ram_misses.is_empty() {
            return Ok(out);
        }

        // 2. Probe NVMe disk cache IN PARALLEL on `IO_POOL` for RAM misses (Opus M6) so
        //    warm-NVMe / cold-RAM scans never serialize disk reads on the calling thread!
        let mut cold_order: Vec<usize> = Vec::new();
        if ram_misses.len() == 1 {
            let idx = ram_misses[0];
            if let Some(cached) = self
                .reader
                .try_read_range_cached(ranges[idx].0, ranges[idx].1)?
            {
                out[idx] = cached;
            } else {
                cold_order.push(idx);
            }
        } else {
            let nvme_results = io_pool_par_map(&ram_misses, |&idx| {
                let (off, len) = ranges[idx];
                (idx, self.reader.try_read_range_cached(off, len))
            });
            for (idx, res) in nvme_results {
                match res? {
                    Some(cached) => out[idx] = cached,
                    None => cold_order.push(idx),
                }
            }
        }
        if cold_order.is_empty() {
            return Ok(out);
        }
        if cold_order.len() == 1 {
            let idx = cold_order[0];
            let (off, len) = ranges[idx];
            let buf = self.reader.read_range_uncached(off, len)?;
            self.reader.cache_range_hint(off, &buf);
            out[idx] = buf;
            return Ok(out);
        }

        cold_order.sort_unstable_by_key(|&i| (ranges[i].0, ranges[i].1));

        struct CoalescedSpan {
            start: u64,
            end: u64,
            members: Vec<(usize, u64, usize)>,
        }

        let mut spans: Vec<CoalescedSpan> = Vec::new();
        for orig_idx in cold_order {
            let (off, len) = ranges[orig_idx];
            let end = off.checked_add(len as u64).ok_or_else(|| StorageError::Corrupt {
                kind: "SegmentRange",
                detail: format!("byte range overflow: offset={off} len={len}"),
            })?;
            if let Some(last) = spans.last_mut() {
                if off <= last.end {
                    last.end = last.end.max(end);
                    last.members.push((orig_idx, off, len));
                    continue;
                }
            }
            spans.push(CoalescedSpan {
                start: off,
                end,
                members: vec![(orig_idx, off, len)],
            });
        }

        // Cold misses already probed RAM & NVMe disk cache above: fetch via singleflight
        // `read_range_uncached` and populate cache via `cache_range_hint` (instant RAM insert +
        // bounded background NVMe write-behind) so disk writes never stall the query hot path!
        //
        // CRITICAL: Execute disjoint cold spans via cooperative Rayon work-stealing
        // (`io_pool_par_map` -> `IO_POOL.install`), NEVER `pool.spawn(...)` + blocking
        // `std::sync::mpsc::Receiver`! Callers such as `find_first_in_live_segments` already run
        // on `IO_POOL` (`ocsf-seg-io-*`) workers; blocking an `IO_POOL` worker on an `mpsc`
        // channel waiting for tasks queued onto the same `IO_POOL` permanently self-deadlocks the
        // entire pool whenever all workers enter concurrently.
        let fetch_span = |sp: &CoalescedSpan| -> Result<Vec<u8>> {
            let len = (sp.end - sp.start) as usize;
            self.reader.read_range_uncached(sp.start, len)
        };

        let span_bufs: Vec<Result<Vec<u8>>> = io_pool_par_map(&spans, fetch_span);

        for (sp, buf_res) in spans.into_iter().zip(span_bufs.into_iter()) {
            let buf = buf_res?;
            for (orig_idx, off, len) in sp.members {
                let rel = (off - sp.start) as usize;
                let slice = &buf[rel..rel + len];
                // Populate cache under each individual chunk's `(off, len)` (`CP-1`)!
                self.reader.cache_range_hint(off, slice);
                out[orig_idx] = slice.to_vec();
            }
        }
        Ok(out)
    }
}

/// Set of fetched byte spans supporting O(K) zero-copy slicing for row reconstruction.
struct LoadedRanges {
    spans: Vec<(u64, Vec<u8>)>,
}

impl LoadedRanges {
    fn slice_for(&self, offset: u64, len: usize) -> Result<&[u8]> {
        let req_end = offset.saturating_add(len as u64);
        for (base, buf) in &self.spans {
            let base_end = base.saturating_add(buf.len() as u64);
            if offset >= *base && req_end <= base_end {
                let rel = (offset - *base) as usize;
                return Ok(&buf[rel..rel + len]);
            }
        }
        Err(StorageError::Corrupt {
            kind: "StripeBuffer",
            detail: format!("chunk range {offset}..{req_end} not in fetched spans"),
        })
    }
}

fn empty_col_for_dtype(dtype: ColumnDtype, len: usize) -> ColumnData {
    match dtype {
        ColumnDtype::String => ColumnData::empty_strings(len),
        ColumnDtype::Int64 => ColumnData {
            presence: PresenceBitmap::new_all_false(len),
            values: ColumnValues::Int64(vec![0; len]),
            json_types: None,
        },
        ColumnDtype::UInt64 => ColumnData {
            presence: PresenceBitmap::new_all_false(len),
            values: ColumnValues::UInt64(vec![0; len]),
            json_types: None,
        },
        ColumnDtype::Float64 => ColumnData {
            presence: PresenceBitmap::new_all_false(len),
            values: ColumnValues::Float64(vec![0.0; len]),
            json_types: None,
        },
        ColumnDtype::Bool => ColumnData {
            presence: PresenceBitmap::new_all_false(len),
            values: ColumnValues::Bool(vec![false; len]),
            json_types: None,
        },
        ColumnDtype::Fixed16 => ColumnData {
            presence: PresenceBitmap::new_all_false(len),
            values: ColumnValues::Fixed16(vec![[0u8; 16]; len]),
            json_types: None,
        },
    }
}

fn find_super_block_for_row(s_dir: &StripeDirectory, row_idx: usize) -> Option<usize> {
    let r = row_idx as u32;
    s_dir
        .super_blocks
        .iter()
        .position(|sb| r >= sb.row_start && r < sb.row_start + sb.row_count)
}

/// Reconstruct 100% lossless `serde_json::Value` for `row_idx` purely from fetched mini-block /
/// super-block / compact byte spans `loaded` (ZERO extra I/O!), reusing memoized per-stripe and
/// per-column Zstd [`zstd::dict::DecoderDictionary`] handles on `reader`.
#[allow(clippy::too_many_arguments)]
/// Locate `id` inside a decoded `Fixed16` ID slice partitioned by `(source_type_id, start, end, min_id, max_id)`.
///
/// Uses O(log N) `binary_search` on the fast path when IDs are sorted monotonically with
/// `event_time_ms`, and falls back to an exact linear scan over each run when rows were sorted
/// by reparsed `event_time_ms` whose order differs from the preserved original quarantine UUIDv8s.
fn find_id_in_ranges(
    ids: &[[u8; 16]],
    ranges: &[(u16, u32, u32, [u8; 16], [u8; 16])],
    id: &[u8; 16],
) -> Option<(u16, usize)> {
    for &(stid, r_start, r_end, min_id, max_id) in ranges {
        if *id < min_id || *id > max_id {
            continue;
        }
        let s = r_start as usize;
        let e = (r_end as usize).min(ids.len());
        if s >= e {
            continue;
        }
        if let Ok(rel_pos) = ids[s..e].binary_search(id) {
            return Some((stid, s + rel_pos));
        }
    }
    for &(stid, r_start, r_end, _, _) in ranges {
        let s = r_start as usize;
        let e = (r_end as usize).min(ids.len());
        if s >= e {
            continue;
        }
        if let Some(rel_pos) = ids[s..e].iter().position(|x| x == id) {
            return Some((stid, s + rel_pos));
        }
    }
    None
}

/// Locate the `(chunk_idx, chunk_row_start, &MiniChunkMeta)` owning `row_idx` using exact
/// cumulative `mc.row_count` (sound across fixed Zone-2 mini-chunks, fixed Zone-3 super-chunks,
/// and variable-sized contiguous greedy Zone-0 `SkeletonRefZstd` chunks — `P1-A`).
#[inline]
fn find_mini_chunk_for_row(
    mini_chunks: &[crate::storage::writer::MiniChunkMeta],
    row_idx: usize,
) -> Result<(usize, usize, &crate::storage::writer::MiniChunkMeta)> {
    let mut acc = 0usize;
    for (idx, mc) in mini_chunks.iter().enumerate() {
        let next = acc
            .checked_add(mc.row_count as usize)
            .ok_or_else(|| StorageError::Corrupt {
                kind: "MiniBlock",
                detail: "cumulative mini_chunk row_count overflow".into(),
            })?;
        if row_idx < next {
            return Ok((idx, acc, mc));
        }
        acc = next;
    }
    Err(StorageError::Corrupt {
        kind: "MiniBlock",
        detail: format!("row_idx {row_idx} out of bounds for mini_chunks total rows {acc}"),
    })
}

/// Push compressed byte ranges for all `mini_chunks` of `meta` overlapping `[row_start..row_end)`
/// that reside in Zone 0 (`mc.offset < compact_offset`, `P1-A`).
#[inline]
fn push_overlapping_zone0_mini_chunk_ranges(
    meta: &ColumnChunkMeta,
    compact_offset: u64,
    row_start: usize,
    row_end: usize,
    ranges: &mut Vec<(u64, usize)>,
) -> Result<()> {
    let mut acc = 0usize;
    for mc in &meta.mini_chunks {
        let next = acc
            .checked_add(mc.row_count as usize)
            .ok_or_else(|| StorageError::Corrupt {
                kind: "MiniBlock",
                detail: "cumulative mini_chunk row_count overflow".into(),
            })?;
        if next > row_start && acc < row_end && mc.len > 0 && mc.offset < compact_offset {
            ranges.push((mc.offset, mc.len as usize));
        }
        acc = next;
        if acc >= row_end {
            break;
        }
    }
    Ok(())
}

fn reconstruct_row_from_loaded(
    reader: &SegmentReader,
    s_idx: usize,
    s_dir: &StripeDirectory,
    loaded: &LoadedRanges,
    row_idx: usize,
    mb_idx: Option<usize>,
    sb_idx: Option<usize>,
    id: &[u8; 16],
) -> Result<Value> {
    let mb_row_start = mb_idx
        .and_then(|i| s_dir.mini_blocks.get(i))
        .map(|mb| mb.row_start as usize)
        .unwrap_or(0);
    let mb_row_end = mb_idx
        .and_then(|i| s_dir.mini_blocks.get(i))
        .map(|mb| mb.row_start.saturating_add(mb.row_count) as usize)
        .unwrap_or(s_dir.row_count as usize);
    let sb_row_start = sb_idx
        .and_then(|i| s_dir.super_blocks.get(i))
        .map(|sb| sb.row_start as usize)
        .unwrap_or(0);
    let sb_row_end = sb_idx
        .and_then(|i| s_dir.super_blocks.get(i))
        .map(|sb| sb.row_start.saturating_add(sb.row_count) as usize)
        .unwrap_or(s_dir.row_count as usize);

    // Reuse memoized per-stripe Zstd DecoderDictionary if already built, otherwise parse ONCE from
    // Zone-1 `loaded` and cache it on `reader` (0 extra GETs!).
    let stripe_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
        if s_dir.zstd_dict_len > 0 {
            if let Some(cached) = reader.cached_stripe_zstd_dict(s_idx as u32) {
                Some(cached)
            } else {
                let dict_comp =
                    loaded.slice_for(s_dir.zstd_dict_offset, s_dir.zstd_dict_len as usize)?;
                Some(reader.cache_stripe_zstd_dict(
                    s_idx,
                    dict_comp,
                    s_dir.zstd_dict_uncomp_len as usize,
                )?)
            }
        } else {
            None
        };
    let mut stripe_decompressor: Option<zstd::bulk::Decompressor<'_>> = match &stripe_dict_arc {
        Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
            dict.as_ref(),
        )?),
        None => None,
    };

    let mut decode_col_cell =
        |col_path: &str, meta: &ColumnChunkMeta| -> Result<(Option<Value>, bool)> {
            if meta.mini_chunks.is_empty() {
                let chunk_slice = loaded.slice_for(meta.offset, meta.len as usize)?;
                verify_xxh3_checksum("StripeColumnChunk", meta.xxh3_64, chunk_slice)?;
                decode_single_row_value(
                    meta.codec,
                    meta.dtype,
                    meta.uncompressed_len,
                    s_dir.row_count as usize,
                    meta.is_polymorphic,
                    meta.has_time_eq_event_time,
                    &meta.fsst_sym_table,
                    None,
                    chunk_slice,
                    row_idx,
                )
            } else {
                let (_, base_row_start, mc) =
                    find_mini_chunk_for_row(&meta.mini_chunks, row_idx)?;
                if mc.len == 0 {
                    return Ok((None, false));
                }
                let mc_slice = loaded.slice_for(mc.offset, mc.len as usize)?;
                verify_xxh3_checksum("StripeMiniChunk", mc.xxh3_64, mc_slice)?;
                let rel_row = row_idx - base_row_start;
                let col_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
                    if mc.uses_stripe_dict && !meta.col_zstd_dict.is_empty() {
                        Some(reader.get_or_build_col_zstd_dict(
                            s_idx,
                            col_path,
                            &meta.col_zstd_dict,
                        )?)
                    } else {
                        None
                    };
                let mut col_dec: Option<zstd::bulk::Decompressor<'_>> = match &col_dict_arc {
                    Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                        dict.as_ref(),
                    )?),
                    None => None,
                };
                if mc.uses_stripe_dict && col_dec.is_some() {
                    decode_single_row_value(
                        mc.codec,
                        meta.dtype,
                        mc.uncompressed_len,
                        mc.row_count as usize,
                        meta.is_polymorphic,
                        meta.has_time_eq_event_time,
                        &meta.fsst_sym_table,
                        col_dec.as_mut(),
                        mc_slice,
                        rel_row,
                    )
                } else {
                    let dec = if mc.uses_stripe_dict {
                        stripe_decompressor.as_mut()
                    } else {
                        None
                    };
                    decode_single_row_value(
                        mc.codec,
                        meta.dtype,
                        mc.uncompressed_len,
                        mc.row_count as usize,
                        meta.is_polymorphic,
                        meta.has_time_eq_event_time,
                        &meta.fsst_sym_table,
                        dec,
                        mc_slice,
                        rel_row,
                    )
                }
            }
        };

    let mut root_map = Map::new();

    // 1. Seed any explicit `null`, empty `{}`, empty `[]`, or dotted-key markers from `_json_meta`.
    if let Some(meta_chunk) = s_dir.columns.get(COL_JSON_META) {
        if let (Some(Value::String(s)), _) = decode_col_cell(COL_JSON_META, meta_chunk)? {
            if !s.is_empty() {
                if let Value::Object(m) = crate::storage::json_depth::from_stored_str::<Value>(&s)? {
                    deep_merge_objects(&mut root_map, m);
                }
            }
        }
    }

    // 2. Decode all scalar payload columns for `row_idx` in strict 4-pass dependency order:
    //    - Pass 1: physical columns (+ `has_uid_eq_id` from `id`, `has_time_eq_event_time` from `_event_time_ms`)
    //    - Pass 2: `CloneElision` & `FdElision` (reconstructed from Pass-1 source/key values)
    //    - Pass 3: `SkeletonRefZstd` (`raw_data`, non-`msg_eq_raw` `message` from Pass-1/2 values)
    //    - Pass 4: `message` with `has_msg_eq_raw` (hydrated from `raw_data`)
    let mut msg_needs_raw = false;
    let mut raw_data_str: Option<String> = None;
    let mut decoded_row_vals: HashMap<&str, Option<Value>> =
        HashMap::with_capacity(s_dir.columns.len());
    let mut pass2_elisions: Vec<(&str, &ColumnChunkMeta)> = Vec::new();
    let mut pass3_skeletons: Vec<(&str, &ColumnChunkMeta)> = Vec::new();

    let is_chunk_skeleton_ref = |meta: &ColumnChunkMeta| -> Result<bool> {
        if meta.mini_chunks.is_empty() {
            Ok(meta.codec == ColumnCodec::SkeletonRefZstd)
        } else {
            let (_, _, mc) = find_mini_chunk_for_row(&meta.mini_chunks, row_idx)?;
            Ok(mc.len > 0 && mc.codec == ColumnCodec::SkeletonRefZstd)
        }
    };

    for (col_path, chunk_meta) in &s_dir.columns {
        if matches!(
            col_path.as_str(),
            COL_ID
                | COL_EVENT_TIME_MS
                | COL_INGEST_TIME_MS
                | COL_CLASS_UID
                | COL_SOURCE_TYPE_ID
                | COL_SOURCE_TYPE
                | COL_OCSF_VERSION
                | COL_JSON_META
                | UNMAPPED_TAIL_COLUMN
        ) {
            continue;
        }

        if chunk_meta.has_time_eq_event_time && col_path != "time" {
            return Err(StorageError::Corrupt {
                kind: "TimeEqEventTime",
                detail: format!(
                    "column '{col_path}' has has_time_eq_event_time set (only valid on 'time')"
                ),
            });
        }
        if matches!(
            chunk_meta.codec,
            ColumnCodec::CloneElision | ColumnCodec::FdElision
        ) {
            pass2_elisions.push((col_path.as_str(), chunk_meta));
            continue;
        }
        if is_chunk_skeleton_ref(chunk_meta)? {
            pass3_skeletons.push((col_path.as_str(), chunk_meta));
            continue;
        }

        let (opt_val, dedup_bit) = decode_col_cell(col_path, chunk_meta)?;

        if col_path == "metadata.uid" && chunk_meta.has_uid_eq_id && dedup_bit {
            let mut buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
            let s = uuid::Uuid::from_bytes(*id)
                .hyphenated()
                .encode_lower(&mut buf)
                .to_string();
            let v = Value::String(s);
            decoded_row_vals.insert(col_path.as_str(), Some(v.clone()));
            insert_dotted(&mut root_map, col_path, v);
            continue;
        }
        if col_path == "time" && chunk_meta.has_time_eq_event_time && dedup_bit {
            let Some(ev_meta) = s_dir.columns.get(COL_EVENT_TIME_MS) else {
                return Err(StorageError::Corrupt {
                    kind: "TimeEqEventTime",
                    detail: "time column has has_time_eq_event_time but _event_time_ms is missing"
                        .into(),
                });
            };
            let (Some(ev_val), _) = decode_col_cell(COL_EVENT_TIME_MS, ev_meta)? else {
                return Err(StorageError::Corrupt {
                    kind: "TimeEqEventTime",
                    detail: format!("_event_time_ms value missing for elided time row {row_idx}"),
                });
            };
            decoded_row_vals.insert(col_path.as_str(), Some(ev_val.clone()));
            insert_dotted(&mut root_map, col_path, ev_val);
            continue;
        }
        if col_path == "message" && chunk_meta.has_msg_eq_raw && dedup_bit {
            msg_needs_raw = true;
            continue;
        }
        decoded_row_vals.insert(col_path.as_str(), opt_val.clone());
        if let Some(val) = opt_val {
            if col_path == "raw_data" {
                if let Value::String(ref s) = val {
                    raw_data_str = Some(s.clone());
                }
            }
            insert_dotted(&mut root_map, col_path, val);
        }
    }

    // Pass 2: `CloneElision` & `FdElision` single-row reconstruction.
    let stripe_rows = s_dir.row_count as usize;
    for (col_path, chunk_meta) in pass2_elisions {
        if !chunk_meta.mini_chunks.is_empty() || chunk_meta.is_polymorphic {
            return Err(StorageError::Corrupt {
                kind: "CloneFdElision",
                detail: format!(
                    "elided column '{col_path}' must be single-chunk and non-polymorphic"
                ),
            });
        }
        if chunk_meta.ref_columns.len() != 1 {
            return Err(StorageError::Corrupt {
                kind: "CloneFdElision",
                detail: format!(
                    "elided column '{col_path}' expected 1 ref_column, found {}",
                    chunk_meta.ref_columns.len()
                ),
            });
        }
        let ref_col = chunk_meta.ref_columns[0].as_str();
        let Some(ref_meta) = s_dir.columns.get(ref_col) else {
            return Err(StorageError::Corrupt {
                kind: "CloneFdElision",
                detail: format!(
                    "elided column '{col_path}' references missing source column '{ref_col}'"
                ),
            });
        };
        // P2-3: Enforce depth-1 invariant identically to `collect_stripe_column_closure` so a
        // crafted alphabetically-ordered depth-2 chain fails closed instead of hydrating.
        if matches!(
            ref_meta.codec,
            ColumnCodec::CloneElision | ColumnCodec::FdElision | ColumnCodec::SkeletonRefZstd
        ) {
            return Err(StorageError::Corrupt {
                kind: "CloneFdElision",
                detail: format!(
                    "elided column '{col_path}' violates depth-1 invariant: source '{ref_col}' uses {:?}",
                    ref_meta.codec
                ),
            });
        }
        let src_val = if let Some(v) = decoded_row_vals.get(ref_col) {
            v.clone()
        } else {
            // System column like `_event_time_ms` or `class_uid` not decoded in Pass 1 loop.
            let (v, _) = decode_col_cell(ref_col, ref_meta)?;
            decoded_row_vals.insert(ref_col, v.clone());
            v
        };
        let chunk_slice = loaded.slice_for(chunk_meta.offset, chunk_meta.len as usize)?;
        verify_xxh3_checksum("StripeColumnChunk", chunk_meta.xxh3_64, chunk_slice)?;

        let reconstructed: Option<Value> = match chunk_meta.codec {
            ColumnCodec::CloneElision => match chunk_meta.dtype {
                ColumnDtype::String => {
                    let src_str: Option<&str> = match src_val.as_ref() {
                        Some(Value::String(s)) => Some(s.as_str()),
                        None => None,
                        Some(_) => {
                            return Err(StorageError::Corrupt {
                                kind: "CloneElision",
                                detail: format!(
                                    "string CloneElision '{col_path}' source '{ref_col}' is not a String"
                                ),
                            });
                        }
                    };
                    let mut decoded = crate::storage::clone_fd::decode_str_clone_bytes_for_rows(
                        chunk_slice,
                        stripe_rows,
                        &[row_idx as u32],
                        |_| Ok(src_str.map(std::borrow::Cow::Borrowed)),
                    )?;
                    decoded.pop().and_then(|(_, v)| v).map(Value::String)
                }
                ColumnDtype::Int64 => {
                    let src_i64: Option<i64> = match src_val.as_ref() {
                        Some(v) => Some(v.as_i64().ok_or_else(|| StorageError::Corrupt {
                            kind: "CloneElision",
                            detail: format!(
                                "i64 CloneElision '{col_path}' source '{ref_col}' is not an Int64"
                            ),
                        })?),
                        None => None,
                    };
                    let mut decoded = crate::storage::clone_fd::decode_i64_clone_bytes_for_rows(
                        chunk_slice,
                        stripe_rows,
                        &[row_idx as u32],
                        |_| Ok(src_i64),
                    )?;
                    decoded.pop().and_then(|(_, v)| v).map(Value::from)
                }
                other => {
                    return Err(StorageError::Corrupt {
                        kind: "CloneElision",
                        detail: format!("unsupported CloneElision dtype {other:?} on '{col_path}'"),
                    });
                }
            },
            ColumnCodec::FdElision => {
                if chunk_meta.dtype != ColumnDtype::String {
                    return Err(StorageError::Corrupt {
                        kind: "FdElision",
                        detail: format!(
                            "FdElision column '{col_path}' expected String dtype, got {:?}",
                            chunk_meta.dtype
                        ),
                    });
                }
                let key_i64: Option<i64> = match src_val.as_ref() {
                    Some(v) => Some(v.as_i64().ok_or_else(|| StorageError::Corrupt {
                        kind: "FdElision",
                        detail: format!(
                            "FdElision '{col_path}' key column '{ref_col}' is not an Int64"
                        ),
                    })?),
                    None => None,
                };
                let mut decoded = crate::storage::clone_fd::decode_fd_column_for_rows(
                    chunk_slice,
                    stripe_rows,
                    &[row_idx as u32],
                    |_| Ok(key_i64),
                )?;
                decoded.pop().and_then(|(_, v)| v).map(Value::String)
            }
            _ => unreachable!(),
        };

        decoded_row_vals.insert(col_path, reconstructed.clone());
        if let Some(val) = reconstructed {
            insert_dotted(&mut root_map, col_path, val);
        }
    }

    // Pass 3: `SkeletonRefZstd` single-row reconstruction (`PreparedSkeletonRef::decode_row`).
    for (col_path, chunk_meta) in pass3_skeletons {
        if chunk_meta.is_polymorphic || chunk_meta.dtype != ColumnDtype::String {
            return Err(StorageError::Corrupt {
                kind: "SkeletonRefZstd",
                detail: format!(
                    "SkeletonRefZstd invalid for '{col_path}' dtype={:?} poly={}",
                    chunk_meta.dtype, chunk_meta.is_polymorphic
                ),
            });
        }
        let (chunk_slice, expected_rows, rel_row) = if chunk_meta.mini_chunks.is_empty() {
            let s = loaded.slice_for(chunk_meta.offset, chunk_meta.len as usize)?;
            verify_xxh3_checksum("StripeColumnChunk", chunk_meta.xxh3_64, s)?;
            (s, stripe_rows, row_idx)
        } else {
            let (_, base_row_start, mc) =
                find_mini_chunk_for_row(&chunk_meta.mini_chunks, row_idx)?;
            let s = loaded.slice_for(mc.offset, mc.len as usize)?;
            verify_xxh3_checksum("StripeMiniChunk", mc.xxh3_64, s)?;
            (s, mc.row_count as usize, row_idx - base_row_start)
        };
        let prepared =
            crate::storage::skeleton_ref::PreparedSkeletonRef::open(chunk_slice)?;
        if prepared.row_count() != expected_rows {
            return Err(StorageError::Corrupt {
                kind: "SkeletonRefZstd",
                detail: format!(
                    "SkeletonRefZstd column '{col_path}' row_count {} != expected {expected_rows}",
                    prepared.row_count()
                ),
            });
        }
        let mut ref_strings: Vec<Option<String>> =
            Vec::with_capacity(prepared.col_ref_table().paths.len());
        for ref_path in &prepared.col_ref_table().paths {
            let Some(ref_meta) = s_dir.columns.get(ref_path.as_str()) else {
                return Err(StorageError::Corrupt {
                    kind: "SkeletonRefZstd",
                    detail: format!(
                        "SkeletonRefZstd column '{col_path}' references missing column '{ref_path}'"
                    ),
                });
            };
            let v_opt = if let Some(existing) = decoded_row_vals.get(ref_path.as_str()) {
                existing.clone()
            } else {
                let (v, _) = decode_col_cell(ref_path, ref_meta)?;
                v
            };
            ref_strings.push(v_opt.and_then(|v| match v {
                Value::String(s) => Some(s),
                other => Some(other.to_string()),
            }));
        }
        let single_lookup = SingleRowColRefLookup {
            paths: &prepared.col_ref_table().paths,
            values: &ref_strings,
            target_row: rel_row,
        };
        if let Some(s) = prepared.decode_row(rel_row, &single_lookup)? {
            if col_path == "raw_data" {
                raw_data_str = Some(s.clone());
            }
            insert_dotted(&mut root_map, col_path, Value::String(s));
        }
    }

    if msg_needs_raw {
        if let Some(raw_s) = raw_data_str {
            root_map.insert("message".to_string(), Value::String(raw_s));
        }
    }

    // 3. Merge `unmapped_tail` JSON object (unpacking any `__spilled_root__` overflow keys back
    //    into `root_map` losslessly, and merging remaining keys into `root_map["unmapped"]`).
    if let Some(tail_meta) = s_dir.columns.get(UNMAPPED_TAIL_COLUMN) {
        if let (Some(Value::String(tail_json)), _) =
            decode_col_cell(UNMAPPED_TAIL_COLUMN, tail_meta)?
        {
            if !tail_json.is_empty() {
                if let Value::Object(mut tmap) = crate::storage::json_depth::from_stored_str::<Value>(&tail_json)? {
                    if let Some(Value::Object(spilled)) =
                        tmap.remove(UNMAPPED_TAIL_SPILLED_ROOT_KEY)
                    {
                        deep_merge_objects(&mut root_map, spilled);
                    }
                    if !tmap.is_empty() {
                        let entry = root_map
                            .entry("unmapped".to_string())
                            .or_insert_with(|| Value::Object(Map::new()));
                        if !entry.is_object() {
                            *entry = Value::Object(Map::new());
                        }
                        deep_merge_objects(entry.as_object_mut().unwrap(), tmap);
                    }
                }
            }
        }
    }

    // Release closure borrow on `stripe_decompressor` before array decoding.
    drop(decode_col_cell);

    // 4. Reconstruct all nested arrays in topological depth order (decoding ONLY mini-block leaf slices!).
    let mut array_order: Vec<&String> = s_dir.arrays.keys().collect();
    array_order.sort_by_key(|k| (s_dir.arrays[*k].level_offset_chunks.len(), k.as_str()));

    for arr_path in array_order {
        let arr_dir = &s_dir.arrays[arr_path];
        let Some(parts) = readable_array_parts(s_dir, arr_path)? else {
            continue;
        };
        let mut level_offsets: Vec<Vec<u32>> = Vec::with_capacity(arr_dir.level_offset_chunks.len());
        for off_meta in &arr_dir.level_offset_chunks {
            let off_slice = loaded.slice_for(off_meta.offset, off_meta.len as usize)?;
            verify_xxh3_checksum("StripeArrayOffsetChunk", off_meta.xxh3_64, off_slice)?;
            let raw = zstd_decompress_bounded(off_slice, off_meta.uncompressed_len as usize)?;
            level_offsets.push(decode_u32_offsets(&raw)?);
        }
        if let Err(e) = validate_array_level_offsets(arr_path, s_dir.row_count as usize, &level_offsets) {
            if mixed_by_v2_7_6(s_dir, arr_path) {
                continue;
            }
            return Err(e);
        }

        let (leaf_start, leaf_end) = follow_level_offsets_range(&level_offsets, row_idx, row_idx + 1);
        if leaf_start == leaf_end {
            continue;
        }
        let (mb_elem_start, _mb_elem_end) =
            follow_level_offsets_range(&level_offsets, mb_row_start, mb_row_end);
        let (sb_elem_start, _sb_elem_end) =
            follow_level_offsets_range(&level_offsets, sb_row_start, sb_row_end);

        // Decode ONLY the leaf columns (and ONLY the mini-block / super-block slice for Zone-2/3 leaves!).
        // Map stores `(col, elem_base_offset)` where `elem_base_offset` is `0` for Zone-1 compact
        // leaves, `mb_elem_start` for Zone-2 mini-blocked leaves, and `sb_elem_start` for Zone-3 super-blocks.
        let total_arr_elems = level_offsets
            .last()
            .and_then(|v| v.last())
            .copied()
            .unwrap_or(0) as usize;
        let mut decoded_leaves: BTreeMap<&str, (ColumnData, usize)> = BTreeMap::new();
        for (child_name, child_meta) in &arr_dir.columns {
            if child_meta.mini_chunks.is_empty() {
                let child_slice = loaded.slice_for(child_meta.offset, child_meta.len as usize)?;
                verify_xxh3_checksum("StripeArrayLeafChunk", child_meta.xxh3_64, child_slice)?;
                let (col, _) = decode_column_chunk(
                    child_meta.codec,
                    child_meta.dtype,
                    child_meta.uncompressed_len,
                    total_arr_elems,
                    child_meta.is_polymorphic,
                    &child_meta.fsst_sym_table,
                    None,
                    child_slice,
                )?;
                decoded_leaves.insert(child_name.as_str(), (col, 0));
            } else {
                let (idx, elem_base) = if child_meta.is_super_chunked {
                    let si = sb_idx.ok_or_else(|| StorageError::Corrupt {
                        kind: "SuperBlock",
                        detail: "missing super_block index for array leaf".into(),
                    })?;
                    (si, sb_elem_start)
                } else {
                    let mi = mb_idx.ok_or_else(|| StorageError::Corrupt {
                        kind: "MiniBlock",
                        detail: "missing mini_block index for array leaf".into(),
                    })?;
                    (mi, mb_elem_start)
                };
                let mc = child_meta.mini_chunks.get(idx).ok_or_else(|| StorageError::Corrupt {
                    kind: "MiniBlock",
                    detail: "array leaf mini_chunk index out of bounds".into(),
                })?;
                if mc.len > 0 {
                    let mc_slice = loaded.slice_for(mc.offset, mc.len as usize)?;
                    verify_xxh3_checksum("StripeArrayLeafMiniChunk", mc.xxh3_64, mc_slice)?;
                    let col_dict_arc: Option<Arc<zstd::dict::DecoderDictionary<'static>>> =
                        if mc.uses_stripe_dict && !child_meta.col_zstd_dict.is_empty() {
                            let dict_key =
                                SegmentReader::array_col_dict_key(arr_path, child_name);
                            Some(reader.get_or_build_col_zstd_dict(
                                s_idx,
                                &dict_key,
                                &child_meta.col_zstd_dict,
                            )?)
                        } else {
                            None
                        };
                    let mut col_dec: Option<zstd::bulk::Decompressor<'_>> = match &col_dict_arc {
                        Some(dict) => Some(zstd::bulk::Decompressor::with_prepared_dictionary(
                            dict.as_ref(),
                        )?),
                        None => None,
                    };
                    let (col, _) = if mc.uses_stripe_dict && col_dec.is_some() {
                        decode_column_chunk(
                            mc.codec,
                            child_meta.dtype,
                            mc.uncompressed_len,
                            mc.row_count as usize,
                            child_meta.is_polymorphic,
                            &child_meta.fsst_sym_table,
                            col_dec.as_mut(),
                            mc_slice,
                        )?
                    } else {
                        let dec = if mc.uses_stripe_dict {
                            stripe_decompressor.as_mut()
                        } else {
                            None
                        };
                        decode_column_chunk(
                            mc.codec,
                            child_meta.dtype,
                            mc.uncompressed_len,
                            mc.row_count as usize,
                            child_meta.is_polymorphic,
                            &child_meta.fsst_sym_table,
                            dec,
                            mc_slice,
                        )?
                    };
                    decoded_leaves.insert(child_name.as_str(), (col, elem_base));
                }
            }
        }

        let build_elements = |range: std::ops::Range<usize>| -> Result<Vec<Value>> {
            let mut items = Vec::with_capacity(range.len().min(65_536));
            let meta_entry = decoded_leaves.get(COL_JSON_META);
            let prim_entry = decoded_leaves.get(PRIMITIVE_ELEM_LEAF);
            for e in range {
                if let Some((mc, base)) = meta_entry {
                    let rel = e.checked_sub(*base).ok_or_else(|| StorageError::Corrupt {
                        kind: "ArrayOffsets",
                        detail: format!("element index {e} < base {}", *base),
                    })?;
                    if let Some(m) = mc.as_str(rel) {
                        if m == "__null__" {
                            items.push(Value::Null);
                            continue;
                        }
                        if let Some(raw_json) = m.strip_prefix("__json__") {
                            if let Ok(v) = crate::storage::json_depth::from_stored_str::<Value>(raw_json) {
                                items.push(v);
                                continue;
                            }
                        }
                    }
                }
                if let Some((pc, base)) = prim_entry {
                    let rel = e.checked_sub(*base).ok_or_else(|| StorageError::Corrupt {
                        kind: "ArrayOffsets",
                        detail: format!("element index {e} < base {}", *base),
                    })?;
                    if pc.is_present(rel) {
                        if let Some(v) = pc.to_json_value(rel) {
                            items.push(v);
                            continue;
                        }
                    }
                }
                let mut obj = if let Some((mc, base)) = meta_entry {
                    let rel = e.checked_sub(*base).ok_or_else(|| StorageError::Corrupt {
                        kind: "ArrayOffsets",
                        detail: format!("element index {e} < base {}", *base),
                    })?;
                    mc.as_str(rel)
                        .filter(|s| !s.is_empty() && *s != "__null__" && !s.starts_with("__json__"))
                        .and_then(|s| crate::storage::json_depth::from_stored_str::<Value>(s).ok())
                        .and_then(|v| match v {
                            Value::Object(m) => Some(m),
                            _ => None,
                        })
                        .unwrap_or_default()
                } else {
                    Map::new()
                };
                for (&child_name, (col, base)) in &decoded_leaves {
                    if child_name == COL_JSON_META || child_name == PRIMITIVE_ELEM_LEAF {
                        continue;
                    }
                    let rel = e.checked_sub(*base).ok_or_else(|| StorageError::Corrupt {
                        kind: "ArrayOffsets",
                        detail: format!("element index {e} < base {}", *base),
                    })?;
                    if let Some(v) = col.to_json_value(rel) {
                        insert_dotted(&mut obj, child_name, v);
                    }
                }
                items.push(Value::Object(obj));
            }
            Ok(items)
        };

        if parts.len() == 1 {
            if leaf_end < leaf_start {
                return Err(StorageError::Corrupt {
                    kind: "ArrayOffsets",
                    detail: format!("non-monotonic array leaf range {leaf_start}..{leaf_end}"),
                });
            }
            let items = build_elements(leaf_start..leaf_end)?;
            insert_dotted(&mut root_map, parts[0], Value::Array(items));
        } else {
            attach_nested_array(
                &mut root_map,
                &parts,
                &level_offsets,
                0,
                row_idx,
                &build_elements,
            )?;
        }
    }

    Ok(Value::Object(root_map))
}

/// The name under which the stripe has `array_path`. v2.7.6 stored an array under a key that itself
/// ends in `[]` by that literal name, so the exact name comes before the normalized one (f033).
fn stored_array_path<'a>(s_dir: &StripeDirectory, array_path: &'a str) -> &'a str {
    if s_dir.arrays.contains_key(array_path) {
        array_path
    } else {
        normalize_array_path(array_path)
    }
}

/// The `[]` levels of a stored array path, checked against the offset lists the stripe has for it.
fn array_path_parts<'a>(s_dir: &StripeDirectory, path: &'a str) -> Result<Vec<&'a str>> {
    let levels_of = |p: &str| s_dir.arrays.get(p).map(|a| a.level_offset_chunks.len());
    let levels = levels_of(path).unwrap_or(0);
    let max = crate::storage::dremel::MAX_ARRAY_NESTING_DEPTH;
    if levels > max {
        return Err(StorageError::Corrupt {
            kind: "ArrayOffsets",
            detail: format!("array path '{path}' nesting depth {levels} exceeds maximum {max}"),
        });
    }
    crate::storage::dremel::split_array_path(path, levels, &levels_of).ok_or_else(|| {
        StorageError::Corrupt {
            kind: "ArrayOffsets",
            detail: format!("array '{path}' has {levels} offset levels, which does not match its path"),
        }
    })
}

/// Whether offsets of `path` that do not fit together come from the v2.7.6 encoder and not from a
/// damaged file.
///
/// `{"a": [{"b": [1]}]}` and `{"a[]": {"b": [2]}}` were both stored as `a[].b`, and nothing tells
/// afterwards which value belonged to which event (f033). v2.7.6 then refused the whole segment.
/// The chunks have checksums that match, so only this field is given up. Callers ask this only
/// after a check of the offsets has failed.
fn mixed_by_v2_7_6(s_dir: &StripeDirectory, path: &str) -> bool {
    path.contains("[].")
        && s_dir.arrays.get(path).is_some_and(|a| {
            let chunks = &a.level_offset_chunks;
            !chunks.is_empty()
                && chunks.len() <= crate::storage::dremel::MAX_ARRAY_NESTING_DEPTH
                && chunks.iter().all(|c| c.xxh3_64.is_some())
        })
}

/// [`array_path_parts`], or `None` for an array that [`mixed_by_v2_7_6`] made unreadable.
pub(crate) fn readable_array_parts<'a>(
    s_dir: &StripeDirectory,
    path: &'a str,
) -> Result<Option<Vec<&'a str>>> {
    match array_path_parts(s_dir, path) {
        Err(_) if mixed_by_v2_7_6(s_dir, path) => Ok(None),
        res => res.map(Some),
    }
}

/// Validate Dremel `level_offsets` structural invariants for an array path in a stripe of
/// `row_count` rows:
/// - Nesting depth `<= MAX_ARRAY_NESTING_DEPTH`
/// - `level_offsets.len()` is possible for the path (see [`array_path_parts`])
/// - `level_offsets[0].len() == row_count + 1`
/// - `level_offsets[k].len() == (*level_offsets[k - 1].last().unwrap() as usize) + 1`
/// - Each level starts at `0`, is monotonically non-decreasing, and ends `<= MAX_COLUMN_DECODE_ROWS`.
fn validate_array_level_offsets(
    arr_path: &str,
    row_count: usize,
    level_offsets: &[Vec<u32>],
) -> Result<usize> {
    let parts_len = arr_path.split("[].").count();
    if level_offsets.len() > crate::storage::dremel::MAX_ARRAY_NESTING_DEPTH {
        return Err(StorageError::Corrupt {
            kind: "ArrayOffsets",
            detail: format!(
                "array path '{arr_path}' nesting depth {} exceeds maximum {}",
                level_offsets.len(),
                crate::storage::dremel::MAX_ARRAY_NESTING_DEPTH
            ),
        });
    }
    if level_offsets.is_empty() || level_offsets.len() > parts_len {
        return Err(StorageError::Corrupt {
            kind: "ArrayOffsets",
            detail: format!(
                "array '{arr_path}' level_offsets count {} != path depth {parts_len}",
                level_offsets.len()
            ),
        });
    }
    let mut expected_len = row_count.checked_add(1).ok_or_else(|| StorageError::Corrupt {
        kind: "ArrayOffsets",
        detail: format!("array '{arr_path}' row_count {row_count} overflow"),
    })?;
    let mut total_elems = 0usize;
    for (lvl_idx, lvl) in level_offsets.iter().enumerate() {
        if lvl.len() != expected_len {
            return Err(StorageError::Corrupt {
                kind: "ArrayOffsets",
                detail: format!(
                    "array '{arr_path}' level_offsets[{lvl_idx}] len {} != expected {expected_len}",
                    lvl.len()
                ),
            });
        }
        if lvl.first() != Some(&0) {
            return Err(StorageError::Corrupt {
                kind: "ArrayOffsets",
                detail: format!(
                    "array '{arr_path}' level_offsets[{lvl_idx}] must start at 0"
                ),
            });
        }
        for pair in lvl.windows(2) {
            if pair[1] < pair[0] {
                return Err(StorageError::Corrupt {
                    kind: "ArrayOffsets",
                    detail: format!(
                        "array '{arr_path}' level_offsets[{lvl_idx}] is non-monotonic ({} > {})",
                        pair[0], pair[1]
                    ),
                });
            }
        }
        let last = *lvl.last().unwrap() as usize;
        if last > crate::storage::writer::MAX_COLUMN_DECODE_ROWS {
            return Err(StorageError::Corrupt {
                kind: "ArrayOffsets",
                detail: format!(
                    "array '{arr_path}' level_offsets[{lvl_idx}] end {last} exceeds maximum {}",
                    crate::storage::writer::MAX_COLUMN_DECODE_ROWS
                ),
            });
        }
        total_elems = last;
        expected_len = last.checked_add(1).ok_or_else(|| StorageError::Corrupt {
            kind: "ArrayOffsets",
            detail: format!("array '{arr_path}' level_offsets[{lvl_idx}] length overflow"),
        })?;
    }
    Ok(total_elems)
}

fn attach_nested_array<F>(
    cur_obj: &mut Map<String, Value>,
    parts: &[&str],
    level_offsets: &[Vec<u32>],
    level: usize,
    parent_idx: usize,
    build_elements: &F,
) -> Result<()>
where
    F: Fn(std::ops::Range<usize>) -> Result<Vec<Value>>,
{
    if level >= crate::storage::dremel::MAX_ARRAY_NESTING_DEPTH
        || parts.len() > crate::storage::dremel::MAX_ARRAY_NESTING_DEPTH
        || level_offsets.len() != parts.len()
    {
        return Err(StorageError::Corrupt {
            kind: "ArrayOffsets",
            detail: format!(
                "nested array depth {level}/{} exceeds maximum {} or mismatches offsets {}",
                parts.len(),
                crate::storage::dremel::MAX_ARRAY_NESTING_DEPTH,
                level_offsets.len()
            ),
        });
    }
    let lvl = level_offsets.get(level).ok_or_else(|| StorageError::Corrupt {
        kind: "ArrayOffsets",
        detail: format!("missing level_offsets[{level}]"),
    })?;
    let start = *lvl.get(parent_idx).ok_or_else(|| StorageError::Corrupt {
        kind: "ArrayOffsets",
        detail: format!("parent_idx {parent_idx} out of bounds at level {level}"),
    })? as usize;
    let end = *lvl.get(parent_idx + 1).ok_or_else(|| StorageError::Corrupt {
        kind: "ArrayOffsets",
        detail: format!("parent_idx+1 {} out of bounds at level {level}", parent_idx + 1),
    })? as usize;
    if end < start {
        return Err(StorageError::Corrupt {
            kind: "ArrayOffsets",
            detail: format!("non-monotonic level_offsets[{level}] {start}..{end}"),
        });
    }
    if end - start > crate::storage::writer::MAX_COLUMN_DECODE_ROWS {
        return Err(StorageError::Corrupt {
            kind: "ArrayOffsets",
            detail: format!(
                "level_offsets[{level}] slice len {} exceeds maximum {}",
                end - start,
                crate::storage::writer::MAX_COLUMN_DECODE_ROWS
            ),
        });
    }
    if start == end {
        return Ok(());
    }

    if level + 1 == parts.len() {
        let items = build_elements(start..end)?;
        insert_dotted(cur_obj, parts[level], Value::Array(items));
        return Ok(());
    }

    // Ensure parent array exists at `parts[level]` with at least `end - start` object elements.
    let arr_val = get_or_create_dotted_array(cur_obj, parts[level], end - start);
    if let Value::Array(items) = arr_val {
        for (rel_idx, elem_idx) in (start..end).enumerate() {
            if let Some(Value::Object(elem_map)) = items.get_mut(rel_idx) {
                attach_nested_array(
                    elem_map,
                    parts,
                    level_offsets,
                    level + 1,
                    elem_idx,
                    build_elements,
                )?;
            }
        }
    }
    Ok(())
}

fn get_or_create_dotted_array<'a>(
    root: &'a mut Map<String, Value>,
    dotted: &str,
    min_len: usize,
) -> &'a mut Value {
    let segs: Vec<&str> = dotted.split('.').collect();
    let mut cur = root;
    for &seg in &segs[..segs.len() - 1] {
        let next = cur
            .entry(seg.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if !next.is_object() {
            *next = Value::Object(Map::new());
        }
        cur = next.as_object_mut().unwrap();
    }
    let leaf = cur
        .entry(segs[segs.len() - 1].to_string())
        .or_insert_with(|| Value::Array(vec![Value::Object(Map::new()); min_len]));
    if let Value::Array(arr) = leaf {
        while arr.len() < min_len {
            arr.push(Value::Object(Map::new()));
        }
    }
    leaf
}

fn deep_merge_objects(dst: &mut Map<String, Value>, src: Map<String, Value>) {
    for (k, v) in src {
        match (dst.get_mut(&k), v) {
            (Some(Value::Object(d_sub)), Value::Object(s_sub)) => {
                deep_merge_objects(d_sub, s_sub);
            }
            (_, val) => {
                dst.insert(k, val);
            }
        }
    }
}

/// Unwrap optional polymorphic `[u32 inner_len][inner_bytes][json_types]` envelope.
fn split_polymorphic_envelope<'a>(raw: &'a [u8], is_polymorphic: bool) -> Result<(&'a [u8], Option<&'a [u8]>)> {
    if !is_polymorphic {
        return Ok((raw, None));
    }
    if raw.len() < 4 {
        return Err(StorageError::Corrupt {
            kind: "PolymorphicCol",
            detail: "truncated inner_len header".into(),
        });
    }
    let inner_len = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    if 4 + inner_len > raw.len() {
        return Err(StorageError::Corrupt {
            kind: "PolymorphicCol",
            detail: "inner_len exceeds chunk size".into(),
        });
    }
    Ok((&raw[4..4 + inner_len], Some(&raw[4 + inner_len..])))
}

/// Fast single-row cell extractor from one compressed column chunk: returns `(Option<Value>, dedup_bit)`.
#[allow(clippy::too_many_arguments)]
fn decode_single_row_value(
    codec: ColumnCodec,
    dtype: ColumnDtype,
    uncompressed_len: u32,
    expected_rows: usize,
    is_polymorphic: bool,
    has_time_eq_event_time: bool,
    fsst_sym_table: &[u8],
    decompressor: Option<&mut zstd::bulk::Decompressor<'_>>,
    compressed: &[u8],
    row_idx: usize,
) -> Result<(Option<Value>, bool)> {
    if has_time_eq_event_time
        && (codec != ColumnCodec::ZstdBinary || dtype != ColumnDtype::Int64 || is_polymorphic)
    {
        return Err(StorageError::Corrupt {
            kind: "TimeEqEventTime",
            detail: format!(
                "has_time_eq_event_time invalid for codec={codec:?} dtype={dtype:?} poly={is_polymorphic}"
            ),
        });
    }
    if codec.is_self_framed() {
        if is_polymorphic {
            return Err(StorageError::Corrupt {
                kind: "SelfFramedCodec",
                detail: format!("codec {codec:?} cannot be polymorphic"),
            });
        }
        return match codec {
            ColumnCodec::Fixed16DeltaZstd => {
                if dtype != ColumnDtype::Fixed16 {
                    return Err(StorageError::Corrupt {
                        kind: "Fixed16DeltaZstd",
                        detail: format!("expected Fixed16 dtype, got {dtype:?}"),
                    });
                }
                let ids = crate::storage::id_codec::decode_fixed16_ids(compressed, expected_rows)?;
                let val = ids
                    .get(row_idx)
                    .map(|b| Value::String(uuid::Uuid::from_bytes(*b).hyphenated().to_string()));
                Ok((val, false))
            }
            ColumnCodec::UuidZstd => {
                if dtype != ColumnDtype::String {
                    return Err(StorageError::Corrupt {
                        kind: "UuidZstd",
                        detail: format!("expected String dtype, got {dtype:?}"),
                    });
                }
                let mut vals =
                    crate::storage::uuid_codec::decode_uuid_column(compressed, expected_rows)?;
                let val = vals
                    .get_mut(row_idx)
                    .and_then(Option::take)
                    .map(Value::String);
                Ok((val, false))
            }
            ColumnCodec::SkeletonRefZstd | ColumnCodec::CloneElision | ColumnCodec::FdElision => {
                Err(StorageError::Corrupt {
                    kind: "DependentCodec",
                    detail: format!(
                        "codec {codec:?} requires dependency hydration context for single-row decode"
                    ),
                })
            }
            _ => unreachable!(),
        };
    }
    let raw = match decompressor {
        Some(dec) => zstd_decompress_with_dict_bounded(dec, compressed, uncompressed_len as usize)?,
        None => zstd_decompress_bounded(compressed, uncompressed_len as usize)?,
    };
    let (inner, maybe_jt) = split_polymorphic_envelope(&raw, is_polymorphic)?;
    let (opt_val, dedup) = match codec {
        ColumnCodec::FsstZstd => (
            decode_fsst_single_row(inner, row_idx, fsst_sym_table)?.map(Value::String),
            false,
        ),
        ColumnCodec::Ipv4Zstd => (decode_ipv4_single_row(inner, row_idx)?.map(Value::String), false),
        ColumnCodec::DictZstdStrings => (decode_dict_single_row(inner, row_idx)?.map(Value::String), false),
        ColumnCodec::HexZstd => (decode_hex_single_row(inner, row_idx)?.map(Value::String), false),
        ColumnCodec::ZstdStrings => {
            let (opt_s, dedup) = decode_plain_single_row(inner, row_idx)?;
            (opt_s.map(Value::String), dedup)
        }
        ColumnCodec::UnmappedTailZstd => {
            let col = decode_unmapped_tail_split(inner)?;
            (col.to_json_value(row_idx), false)
        }
        ColumnCodec::ClpZstd => {
            let (col, dedup_bm) = decode_clp_selected_rows(inner, &[row_idx as u32])?;
            let dedup = dedup_bm.map(|bm| bm.get(row_idx)).unwrap_or(false);
            (col.to_json_value(row_idx), dedup)
        }
        ColumnCodec::ZstdBinary => {
            if has_time_eq_event_time {
                let (col, dedup_bm) = decode_i64_col_with_dedup(inner, true)?;
                let dedup = dedup_bm.as_ref().is_some_and(|bm| bm.get(row_idx));
                (col.to_json_value(row_idx), dedup)
            } else {
                let col = match dtype {
                    ColumnDtype::Int64 => decode_i64_col(inner)?,
                    ColumnDtype::UInt64 => decode_u64_col(inner)?,
                    ColumnDtype::Float64 => decode_f64_col(inner)?,
                    ColumnDtype::Bool => decode_bool_col(inner)?,
                    ColumnDtype::Fixed16 => decode_fixed16_col(inner)?,
                    ColumnDtype::String => decode_plain_strings(inner)?.0,
                };
                (col.to_json_value(row_idx), false)
            }
        }
        ColumnCodec::Fixed16DeltaZstd
        | ColumnCodec::SkeletonRefZstd
        | ColumnCodec::UuidZstd
        | ColumnCodec::CloneElision
        | ColumnCodec::FdElision => unreachable!("handled above as self-framed"),
    };

    if let (Some(jt), Some(Value::String(s))) = (maybe_jt, &opt_val) {
        let tag = jt.get(row_idx).copied().unwrap_or(JTYPE_STRING);
        return Ok((string_with_jtype_to_json(s, tag), dedup));
    }
    Ok((opt_val, dedup))
}

/// Codecs that can build a few rows of a chunk without building all of them.
fn decodes_selected_rows(codec: ColumnCodec) -> bool {
    matches!(codec, ColumnCodec::FsstZstd | ColumnCodec::ClpZstd)
}

fn decode_selected_rows(
    codec: ColumnCodec,
    raw: &[u8],
    fsst_sym_table: &[u8],
    rows: &[u32],
) -> Result<(ColumnData, Option<PresenceBitmap>)> {
    if codec == ColumnCodec::ClpZstd {
        decode_clp_selected_rows(raw, rows)
    } else {
        Ok((decode_fsst_selected_rows(raw, fsst_sym_table, rows)?, None))
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_column_chunk(
    codec: ColumnCodec,
    dtype: ColumnDtype,
    uncompressed_len: u32,
    expected_rows: usize,
    is_polymorphic: bool,
    fsst_sym_table: &[u8],
    decompressor: Option<&mut zstd::bulk::Decompressor<'_>>,
    compressed: &[u8],
) -> Result<(ColumnData, Option<PresenceBitmap>)> {
    decode_column_chunk_with_time_elision(
        codec,
        dtype,
        uncompressed_len,
        expected_rows,
        is_polymorphic,
        false,
        fsst_sym_table,
        decompressor,
        compressed,
    )
}

#[allow(clippy::too_many_arguments)]
fn decode_column_chunk_with_time_elision(
    codec: ColumnCodec,
    dtype: ColumnDtype,
    uncompressed_len: u32,
    expected_rows: usize,
    is_polymorphic: bool,
    has_time_eq_event_time: bool,
    fsst_sym_table: &[u8],
    decompressor: Option<&mut zstd::bulk::Decompressor<'_>>,
    compressed: &[u8],
) -> Result<(ColumnData, Option<PresenceBitmap>)> {
    if has_time_eq_event_time
        && (codec != ColumnCodec::ZstdBinary || dtype != ColumnDtype::Int64 || is_polymorphic)
    {
        return Err(StorageError::Corrupt {
            kind: "TimeEqEventTime",
            detail: format!(
                "has_time_eq_event_time invalid for codec={codec:?} dtype={dtype:?} poly={is_polymorphic}"
            ),
        });
    }
    if codec.is_self_framed() {
        if is_polymorphic {
            return Err(StorageError::Corrupt {
                kind: "SelfFramedCodec",
                detail: format!("codec {codec:?} cannot be polymorphic"),
            });
        }
        return match codec {
            ColumnCodec::Fixed16DeltaZstd => {
                if dtype != ColumnDtype::Fixed16 {
                    return Err(StorageError::Corrupt {
                        kind: "Fixed16DeltaZstd",
                        detail: format!("expected Fixed16 dtype, got {dtype:?}"),
                    });
                }
                let ids = crate::storage::id_codec::decode_fixed16_ids(compressed, expected_rows)?;
                let n = ids.len();
                Ok((
                    ColumnData {
                        presence: PresenceBitmap::new_all_true(n),
                        values: ColumnValues::Fixed16(ids),
                        json_types: None,
                    },
                    None,
                ))
            }
            ColumnCodec::UuidZstd => {
                if dtype != ColumnDtype::String {
                    return Err(StorageError::Corrupt {
                        kind: "UuidZstd",
                        detail: format!("expected String dtype, got {dtype:?}"),
                    });
                }
                let opt_strs =
                    crate::storage::uuid_codec::decode_uuid_column(compressed, expected_rows)?;
                Ok((opt_strings_to_column_data(opt_strs), None))
            }
            ColumnCodec::SkeletonRefZstd | ColumnCodec::CloneElision | ColumnCodec::FdElision => {
                Err(StorageError::Corrupt {
                    kind: "DependentCodec",
                    detail: format!(
                        "codec {codec:?} cannot be decoded without stripe dependency context"
                    ),
                })
            }
            _ => unreachable!(),
        };
    }
    let raw = match decompressor {
        Some(dec) => zstd_decompress_with_dict_bounded(dec, compressed, uncompressed_len as usize)?,
        None => zstd_decompress_bounded(compressed, uncompressed_len as usize)?,
    };
    let (inner, maybe_jt) = split_polymorphic_envelope(&raw, is_polymorphic)?;
    let (mut col, dedup) = match codec {
        ColumnCodec::FsstZstd => (decode_fsst_strings(inner, fsst_sym_table)?, None),
        ColumnCodec::Ipv4Zstd => (decode_ipv4_strings(inner)?, None),
        ColumnCodec::DictZstdStrings => (decode_dict_strings(inner)?, None),
        ColumnCodec::HexZstd => (decode_hex_strings(inner)?, None),
        ColumnCodec::UnmappedTailZstd => (decode_unmapped_tail_split(inner)?, None),
        ColumnCodec::ClpZstd => decode_clp_strings(inner)?,
        ColumnCodec::ZstdStrings => decode_plain_strings(inner)?,
        ColumnCodec::ZstdBinary => {
            if has_time_eq_event_time {
                decode_i64_col_with_dedup(inner, true)?
            } else {
                let col = match dtype {
                    ColumnDtype::Int64 => decode_i64_col(inner)?,
                    ColumnDtype::UInt64 => decode_u64_col(inner)?,
                    ColumnDtype::Float64 => decode_f64_col(inner)?,
                    ColumnDtype::Bool => decode_bool_col(inner)?,
                    ColumnDtype::Fixed16 => decode_fixed16_col(inner)?,
                    ColumnDtype::String => decode_plain_strings(inner)?.0,
                };
                (col, None)
            }
        }
        ColumnCodec::Fixed16DeltaZstd
        | ColumnCodec::SkeletonRefZstd
        | ColumnCodec::UuidZstd
        | ColumnCodec::CloneElision
        | ColumnCodec::FdElision => unreachable!("handled above as self-framed"),
    };
    if let Some(jt) = maybe_jt {
        col.json_types = Some(jt.to_vec());
    }
    Ok((col, dedup))
}

/// Expand `unique_paths` into a strict topological post-order list of `(col_path, meta)` pairs
/// covering all transitive same-stripe dependencies (`has_msg_eq_raw -> raw_data`,
/// `has_uid_eq_id -> _id`, `has_time_eq_event_time -> _event_time_ms`,
/// `CloneElision`/`FdElision` -> `ref_columns[0]`, `SkeletonRefZstd` -> `ref_columns`).
///
/// Fails closed with `StorageError::Corrupt` on cycles, missing required dependency columns,
/// or depth-1 violations on `CloneElision` / `FdElision`.
fn collect_stripe_column_closure<'a>(
    s_dir: &'a StripeDirectory,
    unique_paths: &[&str],
) -> Result<Vec<(&'a str, &'a ColumnChunkMeta)>> {
    // 0 = unvisited, 1 = visiting (active stack), 2 = done
    let mut state: HashMap<&'a str, u8> = HashMap::with_capacity(unique_paths.len() * 2);
    let mut order: Vec<(&'a str, &'a ColumnChunkMeta)> = Vec::with_capacity(unique_paths.len() + 4);

    fn visit<'a>(
        s_dir: &'a StripeDirectory,
        col_key: &'a str,
        state: &mut HashMap<&'a str, u8>,
        order: &mut Vec<(&'a str, &'a ColumnChunkMeta)>,
    ) -> Result<()> {
        match state.get(col_key).copied() {
            Some(2) => return Ok(()),
            Some(1) => {
                return Err(StorageError::Corrupt {
                    kind: "ColumnDependency",
                    detail: format!("cyclic same-stripe column dependency involving '{col_key}'"),
                });
            }
            _ => {}
        }
        let Some((stored_key, meta)) = s_dir.columns.get_key_value(col_key) else {
            return Ok(());
        };
        let key_ref = stored_key.as_str();
        state.insert(key_ref, 1);

        // 1-bit elision dependencies
        if key_ref == "message" && meta.has_msg_eq_raw {
            if let Some((rk, _)) = s_dir.columns.get_key_value("raw_data") {
                visit(s_dir, rk.as_str(), state, order)?;
            }
        }
        if key_ref == "metadata.uid" && meta.has_uid_eq_id {
            let Some((ik, _)) = s_dir.columns.get_key_value(COL_ID) else {
                return Err(StorageError::Corrupt {
                    kind: "UidEqId",
                    detail: "metadata.uid has has_uid_eq_id but _id column is missing".into(),
                });
            };
            visit(s_dir, ik.as_str(), state, order)?;
        }
        if key_ref == "time" && meta.has_time_eq_event_time {
            let Some((ek, _)) = s_dir.columns.get_key_value(COL_EVENT_TIME_MS) else {
                return Err(StorageError::Corrupt {
                    kind: "TimeEqEventTime",
                    detail: "time has has_time_eq_event_time but _event_time_ms column is missing"
                        .into(),
                });
            };
            visit(s_dir, ek.as_str(), state, order)?;
        }

        // `CloneElision` & `FdElision`: strict 1-hop source/key dependency
        if matches!(meta.codec, ColumnCodec::CloneElision | ColumnCodec::FdElision) {
            if meta.ref_columns.len() != 1 {
                return Err(StorageError::Corrupt {
                    kind: "CloneFdElision",
                    detail: format!(
                        "column '{key_ref}' ({:?}) expected 1 ref_column, found {}",
                        meta.codec,
                        meta.ref_columns.len()
                    ),
                });
            }
            let src = meta.ref_columns[0].as_str();
            let Some((sk, src_meta)) = s_dir.columns.get_key_value(src) else {
                return Err(StorageError::Corrupt {
                    kind: "CloneFdElision",
                    detail: format!(
                        "column '{key_ref}' ({:?}) references missing source column '{src}'",
                        meta.codec
                    ),
                });
            };
            if matches!(
                src_meta.codec,
                ColumnCodec::CloneElision | ColumnCodec::FdElision | ColumnCodec::SkeletonRefZstd
            ) {
                return Err(StorageError::Corrupt {
                    kind: "CloneFdElision",
                    detail: format!(
                        "column '{key_ref}' violates depth-1 invariant: source '{src}' uses {:?}",
                        src_meta.codec
                    ),
                });
            }
            visit(s_dir, sk.as_str(), state, order)?;
        }

        // `SkeletonRefZstd`: pull all `ref_columns` (both whole-stripe & super-chunked!)
        let has_skel = meta.codec == ColumnCodec::SkeletonRefZstd
            || meta
                .mini_chunks
                .iter()
                .any(|mc| mc.len > 0 && mc.codec == ColumnCodec::SkeletonRefZstd);
        if has_skel {
            for r in &meta.ref_columns {
                let Some((rk, _)) = s_dir.columns.get_key_value(r.as_str()) else {
                    return Err(StorageError::Corrupt {
                        kind: "SkeletonRefZstd",
                        detail: format!(
                            "SkeletonRefZstd column '{key_ref}' references missing column '{r}'"
                        ),
                    });
                };
                visit(s_dir, rk.as_str(), state, order)?;
            }
        }

        state.insert(key_ref, 2);
        order.push((key_ref, meta));
        Ok(())
    }

    for &path in unique_paths {
        if let Some((stored_key, _)) = s_dir.columns.get_key_value(path) {
            visit(s_dir, stored_key.as_str(), &mut state, &mut order)?;
        }
    }
    Ok(order)
}

fn opt_strings_to_column_data(opt_strs: Vec<Option<String>>) -> ColumnData {
    let n = opt_strs.len();
    let mut presence = PresenceBitmap::new_all_false(n);
    let mut vals = Vec::with_capacity(n);
    for (i, opt) in opt_strs.into_iter().enumerate() {
        match opt {
            Some(s) => {
                presence.set(i, true);
                vals.push(s);
            }
            None => vals.push(String::new()),
        }
    }
    ColumnData {
        presence,
        values: ColumnValues::String(vals),
        json_types: None,
    }
}

fn opt_i64s_to_column_data(opt_vals: Vec<Option<i64>>) -> ColumnData {
    let n = opt_vals.len();
    let mut presence = PresenceBitmap::new_all_false(n);
    let mut vals = Vec::with_capacity(n);
    for (i, opt) in opt_vals.into_iter().enumerate() {
        match opt {
            Some(v) => {
                presence.set(i, true);
                vals.push(v);
            }
            None => vals.push(0),
        }
    }
    ColumnData {
        presence,
        values: ColumnValues::Int64(vals),
        json_types: None,
    }
}

fn column_to_opt_i64s(col: &ColumnData, row_count: usize, col_name: &str) -> Result<Vec<Option<i64>>> {
    let ColumnValues::Int64(vals) = &col.values else {
        return Err(StorageError::Corrupt {
            kind: "ColumnType",
            detail: format!("dependency column '{col_name}' expected Int64, got {:?}", col.dtype()),
        });
    };
    if vals.len() != row_count || col.presence.len != row_count {
        return Err(StorageError::Corrupt {
            kind: "ColumnLength",
            detail: format!(
                "dependency column '{col_name}' len ({}/{}) != row_count {row_count}",
                vals.len(),
                col.presence.len
            ),
        });
    }
    Ok((0..row_count)
        .map(|i| col.presence.get(i).then_some(vals[i]))
        .collect())
}

fn column_to_opt_cows<'a>(
    col: &'a ColumnData,
    row_count: usize,
    col_name: &str,
) -> Result<Vec<Option<std::borrow::Cow<'a, str>>>> {
    if col.presence.len != row_count || col.len() != row_count {
        return Err(StorageError::Corrupt {
            kind: "ColumnLength",
            detail: format!(
                "dependency column '{col_name}' len ({}/{}) != row_count {row_count}",
                col.len(),
                col.presence.len
            ),
        });
    }
    match &col.values {
        ColumnValues::String(v) => Ok((0..row_count)
            .map(|i| col.presence.get(i).then(|| std::borrow::Cow::Borrowed(v[i].as_str())))
            .collect()),
        ColumnValues::DictStrings { dict, codes } => {
            let mut out = Vec::with_capacity(row_count);
            for i in 0..row_count {
                if !col.presence.get(i) {
                    out.push(None);
                    continue;
                }
                let code = codes[i] as usize;
                let s = dict.get(code).ok_or_else(|| StorageError::Corrupt {
                    kind: "DictZstdStrings",
                    detail: format!("dict code {code} out of bounds in dependency column '{col_name}'"),
                })?;
                out.push(Some(std::borrow::Cow::Borrowed(s.as_str())));
            }
            Ok(out)
        }
        ColumnValues::Ipv4(v) => Ok((0..row_count)
            .map(|i| {
                col.presence
                    .get(i)
                    .then(|| std::borrow::Cow::Owned(std::net::Ipv4Addr::from(v[i]).to_string()))
            })
            .collect()),
        _ => Err(StorageError::Corrupt {
            kind: "ColumnType",
            detail: format!(
                "dependency column '{col_name}' expected String/Ipv4/Dict, got {:?}",
                col.dtype()
            ),
        }),
    }
}

fn decode_clone_elision_column(
    col_path: &str,
    meta: &ColumnChunkMeta,
    bytes: &[u8],
    decoded_map: &BTreeMap<String, ColumnData>,
    row_count: usize,
) -> Result<ColumnData> {
    if meta.ref_columns.len() != 1 {
        return Err(StorageError::Corrupt {
            kind: "CloneElision",
            detail: format!(
                "CloneElision column '{col_path}' expected 1 ref_column, found {}",
                meta.ref_columns.len()
            ),
        });
    }
    let src_name = meta.ref_columns[0].as_str();
    let Some(src_col) = decoded_map.get(src_name) else {
        return Err(StorageError::Corrupt {
            kind: "CloneElision",
            detail: format!(
                "CloneElision column '{col_path}' missing hydrated source column '{src_name}'"
            ),
        });
    };
    match meta.dtype {
        ColumnDtype::String => {
            let cows = column_to_opt_cows(src_col, row_count, src_name)?;
            let refs: Vec<Option<&str>> = cows.iter().map(|c| c.as_deref()).collect();
            let decoded = crate::storage::clone_fd::decode_str_clone_bytes(bytes, &refs)?;
            Ok(opt_strings_to_column_data(decoded))
        }
        ColumnDtype::Int64 => {
            let src_i64 = column_to_opt_i64s(src_col, row_count, src_name)?;
            let decoded = crate::storage::clone_fd::decode_i64_clone_bytes(bytes, &src_i64)?;
            Ok(opt_i64s_to_column_data(decoded))
        }
        other => Err(StorageError::Corrupt {
            kind: "CloneElision",
            detail: format!("unsupported CloneElision dtype {other:?} on '{col_path}'"),
        }),
    }
}

fn column_str_at<'a>(
    col: &'a ColumnData,
    row_idx: usize,
    col_name: &str,
) -> Result<Option<std::borrow::Cow<'a, str>>> {
    if !col.presence.get(row_idx) {
        return Ok(None);
    }
    match &col.values {
        ColumnValues::String(v) => Ok(Some(std::borrow::Cow::Borrowed(v[row_idx].as_str()))),
        ColumnValues::DictStrings { dict, codes } => {
            let code = codes[row_idx] as usize;
            let s = dict.get(code).ok_or_else(|| StorageError::Corrupt {
                kind: "DictZstdStrings",
                detail: format!("dict code {code} out of bounds in dependency column '{col_name}'"),
            })?;
            Ok(Some(std::borrow::Cow::Borrowed(s.as_str())))
        }
        ColumnValues::Ipv4(v) => Ok(Some(std::borrow::Cow::Owned(
            std::net::Ipv4Addr::from(v[row_idx]).to_string(),
        ))),
        _ => Err(StorageError::Corrupt {
            kind: "ColumnType",
            detail: format!(
                "dependency column '{col_name}' expected String/Ipv4/Dict, got {:?}",
                col.dtype()
            ),
        }),
    }
}

fn column_i64_at(col: &ColumnData, row_idx: usize, col_name: &str) -> Result<Option<i64>> {
    if !col.presence.get(row_idx) {
        return Ok(None);
    }
    match &col.values {
        ColumnValues::Int64(v) => Ok(Some(v[row_idx])),
        ColumnValues::UInt64(v) => i64::try_from(v[row_idx])
            .map(Some)
            .map_err(|_| StorageError::Corrupt {
                kind: "ColumnType",
                detail: format!("dependency column '{col_name}' u64 overflows i64"),
            }),
        _ => Err(StorageError::Corrupt {
            kind: "ColumnType",
            detail: format!(
                "dependency column '{col_name}' expected Int64/UInt64, got {:?}",
                col.dtype()
            ),
        }),
    }
}

fn decode_clone_elision_column_for_rows(
    col_path: &str,
    meta: &ColumnChunkMeta,
    bytes: &[u8],
    decoded_map: &BTreeMap<String, ColumnData>,
    row_count: usize,
    selected_rows: &[u32],
) -> Result<ColumnData> {
    if meta.ref_columns.len() != 1 {
        return Err(StorageError::Corrupt {
            kind: "CloneElision",
            detail: format!(
                "CloneElision column '{col_path}' expected 1 ref_column, found {}",
                meta.ref_columns.len()
            ),
        });
    }
    let src_name = meta.ref_columns[0].as_str();
    let Some(src_col) = decoded_map.get(src_name) else {
        return Err(StorageError::Corrupt {
            kind: "CloneElision",
            detail: format!(
                "CloneElision column '{col_path}' missing hydrated source column '{src_name}'"
            ),
        });
    };
    if src_col.presence.len != row_count || src_col.len() != row_count {
        return Err(StorageError::Corrupt {
            kind: "ColumnLength",
            detail: format!(
                "dependency column '{src_name}' len ({}/{}) != row_count {row_count}",
                src_col.len(),
                src_col.presence.len
            ),
        });
    }
    match meta.dtype {
        ColumnDtype::String => {
            let pairs = crate::storage::clone_fd::decode_str_clone_bytes_for_rows(
                bytes,
                row_count,
                selected_rows,
                |ri| column_str_at(src_col, ri, src_name),
            )?;
            let mut presence = PresenceBitmap::new_all_false(row_count);
            let mut vals = vec![String::new(); row_count];
            for (r, v_opt) in pairs {
                if let Some(s) = v_opt {
                    let ri = r as usize;
                    presence.set(ri, true);
                    vals[ri] = s;
                }
            }
            Ok(ColumnData {
                presence,
                values: ColumnValues::String(vals),
                json_types: None,
            })
        }
        ColumnDtype::Int64 => {
            let pairs = crate::storage::clone_fd::decode_i64_clone_bytes_for_rows(
                bytes,
                row_count,
                selected_rows,
                |ri| column_i64_at(src_col, ri, src_name),
            )?;
            let mut presence = PresenceBitmap::new_all_false(row_count);
            let mut vals = vec![0i64; row_count];
            for (r, v_opt) in pairs {
                if let Some(v) = v_opt {
                    let ri = r as usize;
                    presence.set(ri, true);
                    vals[ri] = v;
                }
            }
            Ok(ColumnData {
                presence,
                values: ColumnValues::Int64(vals),
                json_types: None,
            })
        }
        other => Err(StorageError::Corrupt {
            kind: "CloneElision",
            detail: format!("unsupported CloneElision dtype {other:?} on '{col_path}'"),
        }),
    }
}

fn decode_fd_elision_column_for_rows(
    col_path: &str,
    meta: &ColumnChunkMeta,
    bytes: &[u8],
    decoded_map: &BTreeMap<String, ColumnData>,
    row_count: usize,
    selected_rows: &[u32],
) -> Result<ColumnData> {
    if meta.dtype != ColumnDtype::String {
        return Err(StorageError::Corrupt {
            kind: "FdElision",
            detail: format!(
                "FdElision column '{col_path}' expected String dtype, got {:?}",
                meta.dtype
            ),
        });
    }
    if meta.ref_columns.len() != 1 {
        return Err(StorageError::Corrupt {
            kind: "FdElision",
            detail: format!(
                "FdElision column '{col_path}' expected 1 ref_column, found {}",
                meta.ref_columns.len()
            ),
        });
    }
    let key_name = meta.ref_columns[0].as_str();
    let Some(key_col) = decoded_map.get(key_name) else {
        return Err(StorageError::Corrupt {
            kind: "FdElision",
            detail: format!(
                "FdElision column '{col_path}' missing hydrated key column '{key_name}'"
            ),
        });
    };
    if key_col.presence.len != row_count || key_col.len() != row_count {
        return Err(StorageError::Corrupt {
            kind: "ColumnLength",
            detail: format!(
                "dependency column '{key_name}' len ({}/{}) != row_count {row_count}",
                key_col.len(),
                key_col.presence.len
            ),
        });
    }
    let pairs = crate::storage::clone_fd::decode_fd_column_for_rows(
        bytes,
        row_count,
        selected_rows,
        |ri| column_i64_at(key_col, ri, key_name),
    )?;
    let mut presence = PresenceBitmap::new_all_false(row_count);
    let mut vals = vec![String::new(); row_count];
    for (r, v_opt) in pairs {
        if let Some(s) = v_opt {
            let ri = r as usize;
            presence.set(ri, true);
            vals[ri] = s;
        }
    }
    Ok(ColumnData {
        presence,
        values: ColumnValues::String(vals),
        json_types: None,
    })
}

fn decode_fd_elision_column(
    col_path: &str,
    meta: &ColumnChunkMeta,
    bytes: &[u8],
    decoded_map: &BTreeMap<String, ColumnData>,
    row_count: usize,
) -> Result<ColumnData> {
    if meta.dtype != ColumnDtype::String {
        return Err(StorageError::Corrupt {
            kind: "FdElision",
            detail: format!("FdElision column '{col_path}' expected String dtype, got {:?}", meta.dtype),
        });
    }
    if meta.ref_columns.len() != 1 {
        return Err(StorageError::Corrupt {
            kind: "FdElision",
            detail: format!(
                "FdElision column '{col_path}' expected 1 ref_column, found {}",
                meta.ref_columns.len()
            ),
        });
    }
    let key_name = meta.ref_columns[0].as_str();
    let Some(key_col) = decoded_map.get(key_name) else {
        return Err(StorageError::Corrupt {
            kind: "FdElision",
            detail: format!("FdElision column '{col_path}' missing hydrated key column '{key_name}'"),
        });
    };
    let keys = column_to_opt_i64s(key_col, row_count, key_name)?;
    let decoded = crate::storage::clone_fd::decode_fd_column(bytes, &keys)?;
    Ok(opt_strings_to_column_data(decoded))
}

#[cfg(test)]
pub(crate) static TEST_SKELETON_REF_SPARSE_FORMATTED_CELLS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static TEST_SKELETON_KW_COLREF_LOADS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

enum LoadedRefCol<'a> {
    Strings(&'a PresenceBitmap, &'a [String]),
    Dict(&'a PresenceBitmap, &'a [String], &'a [u16]),
    Owned(Vec<Option<String>>),
    SparseOwned(HashMap<usize, String>),
}

struct LoadedStripeColRefLookup<'a> {
    paths: &'a [String],
    cols: Vec<LoadedRefCol<'a>>,
    row_offset: usize,
    chunk_rows: usize,
}

impl<'a> LoadedStripeColRefLookup<'a> {
    fn build(
        paths: &'a [String],
        decoded_map: &'a BTreeMap<String, ColumnData>,
        row_offset: usize,
        chunk_rows: usize,
        local_rows: Option<&[u32]>,
    ) -> Result<Self> {
        let end = row_offset
            .checked_add(chunk_rows)
            .ok_or_else(|| StorageError::Corrupt {
                kind: "SkeletonRefZstd",
                detail: "chunk row_offset + chunk_rows overflow".into(),
            })?;
        let mut cols = Vec::with_capacity(paths.len());
        for path in paths {
            let Some(col) = decoded_map.get(path.as_str()) else {
                return Err(StorageError::Corrupt {
                    kind: "SkeletonRefZstd",
                    detail: format!("SkeletonRefZstd missing referenced column '{path}'"),
                });
            };
            if col.presence.len < end || col.len() < end {
                return Err(StorageError::Corrupt {
                    kind: "SkeletonRefZstd",
                    detail: format!(
                        "SkeletonRefZstd referenced column '{path}' len {} < needed {end}",
                        col.len()
                    ),
                });
            }
            match &col.values {
                ColumnValues::String(v) => cols.push(LoadedRefCol::Strings(&col.presence, v)),
                ColumnValues::DictStrings { dict, codes } => {
                    cols.push(LoadedRefCol::Dict(&col.presence, dict, codes))
                }
                ColumnValues::Ipv4(v) => {
                    let mut ip_buf = [0u8; 15];
                    if let Some(sel) = local_rows {
                        // P2-A: Sparse selective decode — format strictly O(|local_rows|) Ipv4 cells!
                        let mut sparse = HashMap::with_capacity(sel.len());
                        for &r in sel {
                            let ri = r as usize;
                            if ri < chunk_rows && !sparse.contains_key(&ri) {
                                let abs = row_offset + ri;
                                if col.presence.get(abs) {
                                    #[cfg(test)]
                                    TEST_SKELETON_REF_SPARSE_FORMATTED_CELLS
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    sparse.insert(
                                        ri,
                                        crate::storage::dremel::format_ipv4_buf(
                                            v[abs],
                                            &mut ip_buf,
                                        )
                                        .to_owned(),
                                    );
                                }
                            }
                        }
                        cols.push(LoadedRefCol::SparseOwned(sparse));
                    } else {
                        let mut owned = Vec::with_capacity(chunk_rows);
                        for i in row_offset..end {
                            owned.push(col.presence.get(i).then(|| {
                                crate::storage::dremel::format_ipv4_buf(v[i], &mut ip_buf)
                                    .to_owned()
                            }));
                        }
                        cols.push(LoadedRefCol::Owned(owned));
                    }
                }
                _ => {
                    if let Some(sel) = local_rows {
                        // P2-A: Sparse selective decode — format strictly O(|local_rows|) cells!
                        let mut sparse = HashMap::with_capacity(sel.len());
                        for &r in sel {
                            let ri = r as usize;
                            if ri < chunk_rows && !sparse.contains_key(&ri) {
                                let abs = row_offset + ri;
                                if let Some(v) = col.to_json_value(abs) {
                                    #[cfg(test)]
                                    TEST_SKELETON_REF_SPARSE_FORMATTED_CELLS
                                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                    let s = match v {
                                        Value::String(s) => s,
                                        other => other.to_string(),
                                    };
                                    sparse.insert(ri, s);
                                }
                            }
                        }
                        cols.push(LoadedRefCol::SparseOwned(sparse));
                    } else {
                        let mut owned = Vec::with_capacity(chunk_rows);
                        for i in row_offset..end {
                            owned.push(col.to_json_value(i).map(|v| match v {
                                Value::String(s) => s,
                                other => other.to_string(),
                            }));
                        }
                        cols.push(LoadedRefCol::Owned(owned));
                    }
                }
            }
        }
        Ok(Self {
            paths,
            cols,
            row_offset,
            chunk_rows,
        })
    }
}

impl crate::storage::skeleton_ref::ColRefLookup for LoadedStripeColRefLookup<'_> {
    #[inline]
    fn column_count(&self) -> usize {
        self.cols.len()
    }

    #[inline]
    fn column_path(&self, col_idx: usize) -> Option<&str> {
        self.paths.get(col_idx).map(String::as_str)
    }

    #[inline]
    fn get_col_value(&self, col_idx: usize, row_idx: usize) -> Option<&str> {
        if row_idx >= self.chunk_rows {
            return None;
        }
        match self.cols.get(col_idx)? {
            LoadedRefCol::Strings(pres, vals) => {
                let abs = self.row_offset + row_idx;
                pres.get(abs).then(|| vals[abs].as_str())
            }
            LoadedRefCol::Dict(pres, dict, codes) => {
                let abs = self.row_offset + row_idx;
                if pres.get(abs) {
                    dict.get(codes[abs] as usize).map(String::as_str)
                } else {
                    None
                }
            }
            LoadedRefCol::Owned(vals) => vals.get(row_idx).and_then(|v| v.as_deref()),
            LoadedRefCol::SparseOwned(map) => map.get(&row_idx).map(String::as_str),
        }
    }
}

struct SingleRowColRefLookup<'a> {
    paths: &'a [String],
    values: &'a [Option<String>],
    target_row: usize,
}

impl crate::storage::skeleton_ref::ColRefLookup for SingleRowColRefLookup<'_> {
    #[inline]
    fn column_count(&self) -> usize {
        self.values.len()
    }

    #[inline]
    fn column_path(&self, col_idx: usize) -> Option<&str> {
        self.paths.get(col_idx).map(String::as_str)
    }

    #[inline]
    fn get_col_value(&self, col_idx: usize, row_idx: usize) -> Option<&str> {
        if row_idx != self.target_row {
            return None;
        }
        self.values.get(col_idx).and_then(|v| v.as_deref())
    }
}

fn decode_skeleton_ref_chunk_all(
    bytes: &[u8],
    chunk_rows: usize,
    row_offset: usize,
    decoded_map: &BTreeMap<String, ColumnData>,
) -> Result<ColumnData> {
    let prepared = crate::storage::skeleton_ref::PreparedSkeletonRef::open(bytes)?;
    if prepared.row_count() != chunk_rows {
        return Err(StorageError::Corrupt {
            kind: "SkeletonRefZstd",
            detail: format!(
                "SkeletonRefZstd chunk row_count {} != expected {chunk_rows}",
                prepared.row_count()
            ),
        });
    }
    let lookup = LoadedStripeColRefLookup::build(
        &prepared.col_ref_table().paths,
        decoded_map,
        row_offset,
        chunk_rows,
        None,
    )?;
    let decoded = prepared.decode_all(&lookup)?;
    Ok(opt_strings_to_column_data(decoded))
}

fn decode_skeleton_ref_chunk_for_rows(
    bytes: &[u8],
    chunk_rows: usize,
    row_offset: usize,
    local_rows: &[u32],
    decoded_map: &BTreeMap<String, ColumnData>,
) -> Result<ColumnData> {
    let prepared = crate::storage::skeleton_ref::PreparedSkeletonRef::open(bytes)?;
    if prepared.row_count() != chunk_rows {
        return Err(StorageError::Corrupt {
            kind: "SkeletonRefZstd",
            detail: format!(
                "SkeletonRefZstd chunk row_count {} != expected {chunk_rows}",
                prepared.row_count()
            ),
        });
    }
    let lookup = LoadedStripeColRefLookup::build(
        &prepared.col_ref_table().paths,
        decoded_map,
        row_offset,
        chunk_rows,
        Some(local_rows),
    )?;
    let mut presence = PresenceBitmap::new_all_false(chunk_rows);
    let mut vals = vec![String::new(); chunk_rows];
    for (ri, s) in prepared.decode_selected_rows(&lookup, local_rows)? {
        presence.set(ri, true);
        vals[ri] = s;
    }
    Ok(ColumnData {
        presence,
        values: ColumnValues::String(vals),
        json_types: None,
    })
}

fn hydrate_msg_eq_raw_col(
    msg_col: &mut ColumnData,
    eq_bm: &PresenceBitmap,
    raw_col_ref: Option<&ColumnData>,
    row_count: usize,
    selected_rows: Option<&[u32]>,
) -> Result<()> {
    let Some(raw_col) = raw_col_ref else {
        return Ok(());
    };
    if let Some(msg_vals) = msg_col.materialize_plain_strings_mut() {
        let limit = row_count.min(msg_vals.len()).min(raw_col.len());
        match selected_rows {
            Some(rows) => {
                for &r in rows {
                    let i = r as usize;
                    if i < limit && eq_bm.get(i) {
                        if let Some(s) = raw_col.as_str(i) {
                            msg_vals[i] = s.to_string();
                        }
                    }
                }
            }
            None => {
                for i in 0..limit {
                    if eq_bm.get(i) {
                        if let Some(s) = raw_col.as_str(i) {
                            msg_vals[i] = s.to_string();
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn hydrate_uid_eq_id_col(
    uid_col: &mut ColumnData,
    eq_bm: &PresenceBitmap,
    id_col_ref: Option<&ColumnData>,
    row_count: usize,
    selected_rows: Option<&[u32]>,
) -> Result<()> {
    let Some(ColumnData {
        presence: id_pres,
        values: ColumnValues::Fixed16(ids),
        ..
    }) = id_col_ref
    else {
        return Err(StorageError::Corrupt {
            kind: "UidEqId",
            detail: "metadata.uid column has has_uid_eq_id but _id Fixed16 column is missing".into(),
        });
    };
    let Some(uid_vals) = uid_col.materialize_plain_strings_mut() else {
        return Err(StorageError::Corrupt {
            kind: "UidEqId",
            detail: "metadata.uid column with has_uid_eq_id is not a String column".into(),
        });
    };
    let mut buf = [0u8; uuid::fmt::Hyphenated::LENGTH];
    let limit = row_count.min(uid_vals.len()).min(eq_bm.len);
    match selected_rows {
        Some(rows) => {
            for &r in rows {
                let i = r as usize;
                if i < limit && eq_bm.get(i) {
                    if i >= ids.len() || !id_pres.get(i) {
                        return Err(StorageError::Corrupt {
                            kind: "UidEqId",
                            detail: format!("_id missing at elided metadata.uid row {i}"),
                        });
                    }
                    let s = uuid::Uuid::from_bytes(ids[i])
                        .hyphenated()
                        .encode_lower(&mut buf);
                    uid_vals[i] = s.to_string();
                }
            }
        }
        None => {
            for i in 0..limit {
                if eq_bm.get(i) {
                    if i >= ids.len() || !id_pres.get(i) {
                        return Err(StorageError::Corrupt {
                            kind: "UidEqId",
                            detail: format!("_id missing at elided metadata.uid row {i}"),
                        });
                    }
                    let s = uuid::Uuid::from_bytes(ids[i])
                        .hyphenated()
                        .encode_lower(&mut buf);
                    uid_vals[i] = s.to_string();
                }
            }
        }
    }
    Ok(())
}

fn hydrate_time_eq_event_time_col(
    time_col: &mut ColumnData,
    eq_bm: &PresenceBitmap,
    ev_col_ref: Option<&ColumnData>,
    row_count: usize,
    selected_rows: Option<&[u32]>,
) -> Result<()> {
    let Some(ColumnData {
        presence: ev_pres,
        values: ColumnValues::Int64(ev_vals),
        ..
    }) = ev_col_ref
    else {
        return Err(StorageError::Corrupt {
            kind: "TimeEqEventTime",
            detail: "time column has has_time_eq_event_time but _event_time_ms Int64 column is missing".into(),
        });
    };
    let ColumnValues::Int64(time_vals) = &mut time_col.values else {
        return Err(StorageError::Corrupt {
            kind: "TimeEqEventTime",
            detail: "time column with has_time_eq_event_time is not Int64".into(),
        });
    };
    let limit = row_count.min(time_vals.len()).min(eq_bm.len);
    match selected_rows {
        Some(rows) => {
            for &r in rows {
                let i = r as usize;
                if i < limit && eq_bm.get(i) {
                    if i >= ev_vals.len() || !ev_pres.get(i) {
                        return Err(StorageError::Corrupt {
                            kind: "TimeEqEventTime",
                            detail: format!("_event_time_ms missing at elided time row {i}"),
                        });
                    }
                    time_vals[i] = ev_vals[i];
                }
            }
        }
        None => {
            for i in 0..limit {
                if eq_bm.get(i) {
                    if i >= ev_vals.len() || !ev_pres.get(i) {
                        return Err(StorageError::Corrupt {
                            kind: "TimeEqEventTime",
                            detail: format!("_event_time_ms missing at elided time row {i}"),
                        });
                    }
                    time_vals[i] = ev_vals[i];
                }
            }
        }
    }
    Ok(())
}

fn decode_unmapped_tail_split(raw: &[u8]) -> Result<ColumnData> {
    let mut pos = 0usize;
    let presence = read_presence(raw, &mut pos)?;
    let n = presence.len;
    if n > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "UnmappedTailZstd",
            detail: format!("row count {n} exceeds remaining bytes"),
        });
    }
    let mut counts = Vec::with_capacity(n);
    let mut total_kvs = 0usize;
    for _ in 0..n {
        let c = read_varint_u32(raw, &mut pos)? as usize;
        counts.push(c);
        total_kvs = total_kvs.checked_add(c).ok_or_else(|| StorageError::Corrupt {
            kind: "UnmappedTailZstd",
            detail: "total kv count overflow".into(),
        })?;
    }
    if total_kvs > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "UnmappedTailZstd",
            detail: format!("total_kvs {total_kvs} exceeds remaining bytes"),
        });
    }
    let mut k_lens = Vec::with_capacity(total_kvs);
    let mut total_k = 0usize;
    for _ in 0..total_kvs {
        let l = read_varint_u32(raw, &mut pos)? as usize;
        k_lens.push(l);
        total_k = total_k.checked_add(l).ok_or_else(|| StorageError::Corrupt {
            kind: "UnmappedTailZstd",
            detail: "total key length overflow".into(),
        })?;
    }
    if pos.checked_add(total_k).is_none_or(|end| end > raw.len()) {
        return Err(StorageError::Corrupt {
            kind: "UnmappedTailZstd",
            detail: "truncated key stream".into(),
        });
    }
    let k_stream = &raw[pos..pos + total_k];
    pos += total_k;

    if total_kvs > raw.len().saturating_sub(pos) {
        return Err(StorageError::Corrupt {
            kind: "UnmappedTailZstd",
            detail: format!("total_kvs {total_kvs} exceeds remaining value length bytes"),
        });
    }
    let mut v_lens = Vec::with_capacity(total_kvs);
    let mut total_v = 0usize;
    for _ in 0..total_kvs {
        let l = read_varint_u32(raw, &mut pos)? as usize;
        v_lens.push(l);
        total_v = total_v.checked_add(l).ok_or_else(|| StorageError::Corrupt {
            kind: "UnmappedTailZstd",
            detail: "total val length overflow".into(),
        })?;
    }
    if pos.checked_add(total_v).is_none_or(|end| end > raw.len()) {
        return Err(StorageError::Corrupt {
            kind: "UnmappedTailZstd",
            detail: "truncated val stream".into(),
        });
    }
    let v_stream = &raw[pos..pos + total_v];

    let mut vals = Vec::with_capacity(n);
    let mut kv_idx = 0usize;
    let mut k_off = 0usize;
    let mut v_off = 0usize;
    for (i, c) in counts.into_iter().enumerate() {
        if !presence.get(i) || c == 0 {
            vals.push(String::new());
            continue;
        }
        let mut map = Map::with_capacity(c.min(1024));
        for _ in 0..c {
            let kl = *k_lens.get(kv_idx).ok_or_else(|| StorageError::Corrupt {
                kind: "UnmappedTailZstd",
                detail: "kv_idx out of bounds (keys)".into(),
            })?;
            let vl = *v_lens.get(kv_idx).ok_or_else(|| StorageError::Corrupt {
                kind: "UnmappedTailZstd",
                detail: "kv_idx out of bounds (vals)".into(),
            })?;
            kv_idx += 1;
            let k_end = k_off.checked_add(kl).ok_or_else(|| StorageError::Corrupt {
                kind: "UnmappedTailZstd",
                detail: "key offset overflow".into(),
            })?;
            if k_end > k_stream.len() {
                return Err(StorageError::Corrupt {
                    kind: "UnmappedTailZstd",
                    detail: "key slice out of bounds".into(),
                });
            }
            let k = std::str::from_utf8(&k_stream[k_off..k_end])
                .map_err(|e| StorageError::Corrupt {
                    kind: "UnmappedTailZstd",
                    detail: format!("invalid UTF-8 key: {e}"),
                })?
                .to_string();
            k_off = k_end;
            let v_end = v_off.checked_add(vl).ok_or_else(|| StorageError::Corrupt {
                kind: "UnmappedTailZstd",
                detail: "val offset overflow".into(),
            })?;
            if v_end > v_stream.len() {
                return Err(StorageError::Corrupt {
                    kind: "UnmappedTailZstd",
                    detail: "val slice out of bounds".into(),
                });
            }
            let mut vp = 0usize;
            let v = decode_jsonb_value(&v_stream[v_off..v_end], &mut vp, &[], 0)?;
            v_off = v_end;
            map.insert(k, v);
        }
        vals.push(serde_json::to_string(&Value::Object(map))?);
    }

    Ok(ColumnData {
        presence,
        values: ColumnValues::String(vals),
        json_types: None,
    })
}

const MAX_JSONB_DEPTH: usize = 128;

fn decode_jsonb_value(
    buf: &[u8],
    pos: &mut usize,
    str_table: &[String],
    depth: usize,
) -> Result<Value> {
    if depth >= MAX_JSONB_DEPTH {
        return Err(StorageError::Corrupt {
            kind: "jsonb",
            detail: format!("nesting depth exceeds maximum {MAX_JSONB_DEPTH}"),
        });
    }
    if *pos >= buf.len() {
        return Err(StorageError::Corrupt {
            kind: "jsonb",
            detail: "unexpected EOF".into(),
        });
    }
    let tag = buf[*pos];
    *pos += 1;
    match tag {
        JSONB_NULL => Ok(Value::Null),
        JSONB_FALSE => Ok(Value::Bool(false)),
        JSONB_TRUE => Ok(Value::Bool(true)),
        JSONB_I64 => {
            let v = zigzag_decode(read_varint_u64(buf, pos)?);
            Ok(Value::from(v))
        }
        JSONB_U64 => {
            let v = read_varint_u64(buf, pos)?;
            Ok(Value::from(v))
        }
        JSONB_F64 => {
            if pos.checked_add(8).is_none_or(|end| end > buf.len()) {
                return Err(StorageError::Corrupt {
                    kind: "jsonb",
                    detail: "truncated f64".into(),
                });
            }
            let f = f64::from_le_bytes(buf[*pos..*pos + 8].try_into().unwrap());
            *pos += 8;
            Ok(serde_json::Number::from_f64(f)
                .map(Value::Number)
                .unwrap_or(Value::Null))
        }
        JSONB_STR_INTERNED => {
            let idx = read_varint_u32(buf, pos)? as usize;
            let s = str_table.get(idx).ok_or_else(|| StorageError::Corrupt {
                kind: "jsonb",
                detail: format!("interned str idx {idx} out of range {}", str_table.len()),
            })?;
            Ok(Value::String(s.clone()))
        }
        JSONB_STR_INLINE => {
            let len = read_varint_u32(buf, pos)? as usize;
            if pos.checked_add(len).is_none_or(|end| end > buf.len()) {
                return Err(StorageError::Corrupt {
                    kind: "jsonb",
                    detail: "truncated inline string".into(),
                });
            }
            let s = std::str::from_utf8(&buf[*pos..*pos + len])
                .map_err(|e| StorageError::Corrupt {
                    kind: "jsonb",
                    detail: format!("invalid UTF-8: {e}"),
                })?
                .to_string();
            *pos += len;
            Ok(Value::String(s))
        }
        JSONB_IPV4 => {
            if pos.checked_add(4).is_none_or(|end| end > buf.len()) {
                return Err(StorageError::Corrupt {
                    kind: "jsonb",
                    detail: "truncated IPv4".into(),
                });
            }
            let addr = std::net::Ipv4Addr::new(
                buf[*pos],
                buf[*pos + 1],
                buf[*pos + 2],
                buf[*pos + 3],
            );
            *pos += 4;
            Ok(Value::String(addr.to_string()))
        }
        JSONB_HEX_LOWER => {
            let nbytes = read_varint_u32(buf, pos)? as usize;
            if pos.checked_add(nbytes).is_none_or(|end| end > buf.len()) {
                return Err(StorageError::Corrupt {
                    kind: "jsonb",
                    detail: "truncated hex bytes".into(),
                });
            }
            let s = hex_encode(&buf[*pos..*pos + nbytes]);
            *pos += nbytes;
            Ok(Value::String(s))
        }
        JSONB_ARRAY => {
            let len = read_varint_u32(buf, pos)? as usize;
            if len > buf.len().saturating_sub(*pos) {
                return Err(StorageError::Corrupt {
                    kind: "jsonb",
                    detail: format!("array len {len} exceeds remaining bytes"),
                });
            }
            let mut items = Vec::with_capacity(len.min(4096));
            for _ in 0..len {
                items.push(decode_jsonb_value(buf, pos, str_table, depth + 1)?);
            }
            Ok(Value::Array(items))
        }
        JSONB_OBJECT => {
            let len = read_varint_u32(buf, pos)? as usize;
            if len > buf.len().saturating_sub(*pos) / 2 {
                return Err(StorageError::Corrupt {
                    kind: "jsonb",
                    detail: format!("object len {len} exceeds remaining bytes"),
                });
            }
            let mut map = serde_json::Map::with_capacity(len.min(4096));
            for _ in 0..len {
                let hdr = read_varint_u32(buf, pos)?;
                let key = if (hdr & 1) != 0 {
                    let idx = (hdr >> 1) as usize;
                    str_table
                        .get(idx)
                        .ok_or_else(|| StorageError::Corrupt {
                            kind: "jsonb",
                            detail: format!("interned key idx {idx} out of range"),
                        })?
                        .clone()
                } else {
                    let klen = (hdr >> 1) as usize;
                    if pos.checked_add(klen).is_none_or(|end| end > buf.len()) {
                        return Err(StorageError::Corrupt {
                            kind: "jsonb",
                            detail: "truncated inline key".into(),
                        });
                    }
                    let s = std::str::from_utf8(&buf[*pos..*pos + klen])
                        .map_err(|e| StorageError::Corrupt {
                            kind: "jsonb",
                            detail: format!("invalid UTF-8 key: {e}"),
                        })?
                        .to_string();
                    *pos += klen;
                    s
                };
                let val = decode_jsonb_value(buf, pos, str_table, depth + 1)?;
                map.insert(key, val);
            }
            Ok(Value::Object(map))
        }
        other => Err(StorageError::Corrupt {
            kind: "jsonb",
            detail: format!("unknown tag {other}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::writer::{
        ArrayDirectory, MiniBlockDir, MiniChunkMeta, SegmentWriter, WriterConfig,
    };
    use crate::types::{mint_uuidv8, OcsfRecord};
    use serde_json::json;
    use std::io::Write;

    fn encode_plain_strings_raw(values: &[&str]) -> Vec<u8> {
        let n = values.len();
        let mut out = Vec::new();
        // PresenceBitmap all-true header: LE u32 len + mode=1.
        out.extend_from_slice(&(n as u32).to_le_bytes());
        out.push(1);
        // Optional dedup bitmap header byte (0 = none).
        out.push(0);
        // String byte lengths (varint per row) followed by raw UTF-8 bytes.
        for s in values {
            push_varint_u32(&mut out, s.len() as u32);
        }
        for s in values {
            out.extend_from_slice(s.as_bytes());
        }
        out
    }

    fn encode_u32_offsets_raw(offsets: &[u32]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(offsets.len() as u32).to_le_bytes());
        let mut prev = 0u32;
        for &v in offsets {
            push_varint_u32(&mut out, v.wrapping_sub(prev));
            prev = v;
        }
        out
    }

    fn encode_fixed16_raw(ids: &[[u8; 16]]) -> Vec<u8> {
        let n = ids.len();
        let mut out = Vec::new();
        // PresenceBitmap all-true header: LE u32 len + mode=1.
        out.extend_from_slice(&(n as u32).to_le_bytes());
        out.push(1);
        let mut prev: i64 = 0;
        for id in ids {
            let ts = u64::from_be_bytes([0, 0, id[0], id[1], id[2], id[3], id[4], id[5]]) as i64;
            let d = ts.wrapping_sub(prev);
            prev = ts;
            let zz = ((d << 1) ^ (d >> 63)) as u64;
            push_varint_u64(&mut out, zz);
        }
        for lane in 6..16 {
            for id in ids {
                out.push(id[lane]);
            }
        }
        out
    }

    fn push_varint_u32(out: &mut Vec<u8>, mut v: u32) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7F) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn push_varint_u64(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7F) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    fn make_test_record(idx: usize, base_ts: i64) -> OcsfRecord {
        let payload = json!({
            "class_uid": 1007,
            "device": { "hostname": format!("host-{:03}.corp.local", idx % 16) },
            "process": {
                "name": "powershell.exe",
                "cmd_line": format!("powershell.exe -NoP -Enc token_{idx:05}_needle")
            },
            "message": format!("Process execution alert event={idx:05} alphamarker{idx}")
        });
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id: mint_uuidv8(base_ts + idx as i64 * 10, 1007, 1, idx as u64 + 1),
            event_time_ms: base_ts + idx as i64 * 10,
            ingest_time_ms: base_ts + idx as i64 * 10 + 1,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 1,
            source_type: "sysmon".to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    #[test]
    fn test_segment_reader_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<SegmentReader>();
    }

    #[test]
    fn test_memoized_stripe_filters_zero_reread_and_concurrent_parity() {
        let base_ts = 1_760_000_000_000i64;
        let records: Vec<OcsfRecord> = (0..180).map(|i| make_test_record(i, base_ts)).collect();
        let (bytes, _meta) = SegmentWriter::write_to_vec(
            records,
            WriterConfig {
                segment_id: "seg-memo-filters".into(),
                stripe_rows: 64,
                ..Default::default()
            },
        )
        .unwrap();

        let telemetry = IoTelemetry::new();
        let mem = Arc::new(MemoryByteReader::with_telemetry(bytes, Arc::clone(&telemetry)));
        let reader = Arc::new(SegmentReader::open_header(mem).unwrap());
        assert!(reader.stripe_count() >= 3);
        assert!(reader.cached_stripe_filters(0).is_none());

        // First call reads exact filter bytes from the underlying ByteRangeReader.
        telemetry.reset();
        let expected_len = reader.stripe_dir(0).unwrap().filter_len as u64;
        let f0_first = reader.read_stripe_filters(0).unwrap();
        assert_eq!(telemetry.get_count(), 1);
        assert_eq!(telemetry.bytes_read(), expected_len);
        assert!(f0_first.may_contain_token("alphamarker0"));
        assert!(f0_first.may_contain_trigrams("token_00000_needle"));

        // Second call hits the memoized OnceLock: ZERO GETs, ZERO bytes read, exact Arc reuse!
        telemetry.reset();
        let f0_second = reader.read_stripe_filters(0).unwrap();
        assert_eq!(telemetry.get_count(), 0);
        assert_eq!(telemetry.bytes_read(), 0);
        assert!(Arc::ptr_eq(&f0_first, &f0_second));
        assert!(f0_second.may_contain_token("alphamarker0"));
        assert!(f0_second.may_contain_trigrams("token_00000_needle"));

        // Concurrent readers on stripe 1 all receive identical Arc<StripeFilters> with 0 re-reads afterward.
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let r = Arc::clone(&reader);
                std::thread::spawn(move || r.read_stripe_filters(1).unwrap())
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for f in &results[1..] {
            assert!(Arc::ptr_eq(&results[0], f));
            assert!(f.may_contain_token("alphamarker64"));
        }
        telemetry.reset();
        let f1_cached = reader.read_stripe_filters(1).unwrap();
        assert_eq!(telemetry.get_count(), 0);
        assert_eq!(telemetry.bytes_read(), 0);
        assert!(Arc::ptr_eq(&results[0], &f1_cached));
    }

    #[test]
    fn test_memoized_zstd_decoder_dicts_and_raw_token_filter_zero_reread() {
        // Train a real Zstd dictionary from repetitive security log samples.
        let sample_strings: Vec<String> = (0..128)
            .map(|i| {
                format!(
                    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand payload_{i:04}_corp_domain_local"
                )
            })
            .collect();
        let sample_slices: Vec<&[u8]> = sample_strings.iter().map(|s| s.as_bytes()).collect();
        let raw_dict = zstd::dict::from_samples(&sample_slices, 8 * 1024).unwrap();
        let stripe_dict_comp = zstd::bulk::compress(&raw_dict, 3).unwrap();
        let col_dict_stream_comp = {
            let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
            enc.write_all(&raw_dict).unwrap();
            enc.finish().unwrap()
        };

        let mut dict_compressor = zstd::bulk::Compressor::with_dictionary(3, &raw_dict).unwrap();

        // Build column payloads for 4 rows:
        // - `_id` (plain ZstdBinary Fixed16)
        // - `message` (uses stripe shared zstd_dict)
        // - `process.cmd_line` (uses inline `col_zstd_dict`)
        // - `enrichments[].value` (array leaf using stripe shared zstd_dict)
        let base_ts = 1_760_000_000_000i64;
        let ids: Vec<[u8; 16]> = (0..4)
            .map(|i| mint_uuidv8(base_ts + i as i64, 1007, 1, i as u64 + 100))
            .collect();
        let msg_vals: Vec<&str> = sample_strings[0..4].iter().map(|s| s.as_str()).collect();
        let cmd_vals: Vec<&str> = sample_strings[10..14].iter().map(|s| s.as_str()).collect();
        let arr_vals: Vec<&str> = sample_strings[20..24].iter().map(|s| s.as_str()).collect();

        let id_raw = encode_fixed16_raw(&ids);
        let id_comp = zstd::bulk::compress(&id_raw, 3).unwrap();

        let msg_raw = encode_plain_strings_raw(&msg_vals);
        let msg_comp = dict_compressor.compress(&msg_raw).unwrap();

        let cmd_raw = encode_plain_strings_raw(&cmd_vals);
        let cmd_comp = dict_compressor.compress(&cmd_raw).unwrap();

        let arr_off_raw = encode_u32_offsets_raw(&[0, 1, 2, 3, 4]);
        let arr_off_comp = zstd::bulk::compress(&arr_off_raw, 3).unwrap();
        let arr_val_raw = encode_plain_strings_raw(&arr_vals);
        let arr_val_comp = dict_compressor.compress(&arr_val_raw).unwrap();

        let seg_raw_filter = FuseFilter::build_16(vec![
            crate::storage::hash_token("powershell"),
            crate::storage::hash_token("payload_0000_corp_domain_local"),
        ]);
        let seg_raw_filter_bytes = seg_raw_filter.to_bytes();

        let stripe_filters = StripeFilters {
            raw_token_filter: FuseFilter::build(vec![crate::storage::hash_token("powershell")]),
            trigram_filter: FuseFilter::build(vec![crate::storage::hash_trigram(*b"pow")]),
        };
        let stripe_filter_bytes = stripe_filters.to_bytes();

        // Assemble a valid self-describing OCSF-Seg v2 binary.
        let mut buf = Vec::new();
        buf.extend_from_slice(&SEGMENT_MAGIC);
        buf.extend_from_slice(&SEGMENT_FORMAT_VERSION.to_le_bytes());

        let data_offset = buf.len() as u64;

        let id_offset = buf.len() as u64;
        buf.extend_from_slice(&id_comp);

        let zstd_dict_offset = buf.len() as u64;
        buf.extend_from_slice(&stripe_dict_comp);

        let arr_off_offset = buf.len() as u64;
        buf.extend_from_slice(&arr_off_comp);

        let compact_len = (buf.len() as u64 - data_offset) as u32;

        let mb_data_offset = buf.len() as u64;
        let msg_offset = buf.len() as u64;
        buf.extend_from_slice(&msg_comp);

        let cmd_offset = buf.len() as u64;
        buf.extend_from_slice(&cmd_comp);

        let arr_val_offset = buf.len() as u64;
        buf.extend_from_slice(&arr_val_comp);
        let mb_data_len = (buf.len() as u64 - mb_data_offset) as u32;
        let data_len = (buf.len() as u64 - data_offset) as u32;

        let filter_offset = buf.len() as u64;
        buf.extend_from_slice(&stripe_filter_bytes);

        let seg_raw_filter_offset = buf.len() as u64;
        buf.extend_from_slice(&seg_raw_filter_bytes);

        let mut columns = BTreeMap::new();
        columns.insert(
            COL_ID.to_string(),
            ColumnChunkMeta {
                codec: ColumnCodec::ZstdBinary,
                dtype: ColumnDtype::Fixed16,
                offset: id_offset,
                len: id_comp.len() as u32,
                uncompressed_len: id_raw.len() as u32,
                has_msg_eq_raw: false,
                has_uid_eq_id: false,
                has_time_eq_event_time: false,
                is_polymorphic: false,
                mini_chunks: vec![MiniChunkMeta {
                    codec: ColumnCodec::ZstdBinary,
                    offset: id_offset,
                    len: id_comp.len() as u32,
                    uncompressed_len: id_raw.len() as u32,
                    row_count: 4,
                    uses_stripe_dict: false,
                    xxh3_64: None,
                }],
                fsst_sym_table: Vec::new(),
                col_zstd_dict: Vec::new(),
                is_super_chunked: false,
                xxh3_64: None,
                min_u64: None,
                max_u64: None,
                small_int_mask: None,
                null_count: None,
                ref_columns: Vec::new(),
            },
        );
        columns.insert(
            "message".to_string(),
            ColumnChunkMeta {
                codec: ColumnCodec::ZstdStrings,
                dtype: ColumnDtype::String,
                offset: msg_offset,
                len: msg_comp.len() as u32,
                uncompressed_len: msg_raw.len() as u32,
                has_msg_eq_raw: false,
                has_uid_eq_id: false,
                has_time_eq_event_time: false,
                is_polymorphic: false,
                mini_chunks: vec![MiniChunkMeta {
                    codec: ColumnCodec::ZstdStrings,
                    offset: msg_offset,
                    len: msg_comp.len() as u32,
                    uncompressed_len: msg_raw.len() as u32,
                    row_count: 4,
                    uses_stripe_dict: true,
                    xxh3_64: None,
                }],
                fsst_sym_table: Vec::new(),
                col_zstd_dict: Vec::new(),
                is_super_chunked: false,
                xxh3_64: None,
                min_u64: None,
                max_u64: None,
                small_int_mask: None,
                null_count: None,
                ref_columns: Vec::new(),
            },
        );
        columns.insert(
            "process.cmd_line".to_string(),
            ColumnChunkMeta {
                codec: ColumnCodec::ZstdStrings,
                dtype: ColumnDtype::String,
                offset: cmd_offset,
                len: cmd_comp.len() as u32,
                uncompressed_len: cmd_raw.len() as u32,
                has_msg_eq_raw: false,
                has_uid_eq_id: false,
                has_time_eq_event_time: false,
                is_polymorphic: false,
                mini_chunks: vec![MiniChunkMeta {
                    codec: ColumnCodec::ZstdStrings,
                    offset: cmd_offset,
                    len: cmd_comp.len() as u32,
                    uncompressed_len: cmd_raw.len() as u32,
                    row_count: 4,
                    uses_stripe_dict: true,
                    xxh3_64: None,
                }],
                fsst_sym_table: Vec::new(),
                col_zstd_dict: col_dict_stream_comp,
                is_super_chunked: false,
                xxh3_64: None,
                min_u64: None,
                max_u64: None,
                small_int_mask: None,
                null_count: None,
                ref_columns: Vec::new(),
            },
        );

        let mut arr_cols = BTreeMap::new();
        arr_cols.insert(
            "value".to_string(),
            ColumnChunkMeta {
                codec: ColumnCodec::ZstdStrings,
                dtype: ColumnDtype::String,
                offset: arr_val_offset,
                len: arr_val_comp.len() as u32,
                uncompressed_len: arr_val_raw.len() as u32,
                has_msg_eq_raw: false,
                has_uid_eq_id: false,
                has_time_eq_event_time: false,
                is_polymorphic: false,
                mini_chunks: vec![MiniChunkMeta {
                    codec: ColumnCodec::ZstdStrings,
                    offset: arr_val_offset,
                    len: arr_val_comp.len() as u32,
                    uncompressed_len: arr_val_raw.len() as u32,
                    row_count: 4,
                    uses_stripe_dict: true,
                    xxh3_64: None,
                }],
                fsst_sym_table: Vec::new(),
                col_zstd_dict: Vec::new(),
                is_super_chunked: false,
                xxh3_64: None,
                min_u64: None,
                max_u64: None,
                small_int_mask: None,
                null_count: None,
                ref_columns: Vec::new(),
            },
        );
        let mut arrays = BTreeMap::new();
        arrays.insert(
            "enrichments".to_string(),
            ArrayDirectory {
                array_path: "enrichments".to_string(),
                level_offset_chunks: vec![ColumnChunkMeta {
                    codec: ColumnCodec::ZstdBinary,
                    dtype: ColumnDtype::UInt64,
                    offset: arr_off_offset,
                    len: arr_off_comp.len() as u32,
                    uncompressed_len: arr_off_raw.len() as u32,
                    has_msg_eq_raw: false,
                    has_uid_eq_id: false,
                    has_time_eq_event_time: false,
                    is_polymorphic: false,
                    mini_chunks: Vec::new(),
                    fsst_sym_table: Vec::new(),
                    col_zstd_dict: Vec::new(),
                    is_super_chunked: false,
                    xxh3_64: None,
                    min_u64: None,
                    max_u64: None,
                    small_int_mask: None,
                    null_count: None,
                    ref_columns: Vec::new(),
                }],
                columns: arr_cols,
            },
        );

        let stripe = StripeDirectory {
            stripe_idx: 0,
            row_start: 0,
            row_count: 4,
            min_event_time_ms: base_ts,
            max_event_time_ms: base_ts + 3,
            source_type_ids: vec![1],
            data_offset,
            data_len,
            compact_offset: data_offset,
            compact_len,
            zstd_dict_offset,
            zstd_dict_len: stripe_dict_comp.len() as u32,
            zstd_dict_uncomp_len: raw_dict.len() as u32,
            mini_blocks: vec![MiniBlockDir {
                row_start: 0,
                row_count: 4,
                data_offset: mb_data_offset,
                data_len: mb_data_len,
                id_ranges: vec![(1, 0, 4, ids[0], ids[3])],
                id_filter_bytes: Vec::new(),
            }],
            super_blocks: Vec::new(),
            id_ranges: vec![(1, 0, 4, ids[0], ids[3])],
            id_filter_bytes: Vec::new(),
            columns,
            arrays,
            filter_offset,
            filter_len: stripe_filter_bytes.len() as u32,
            xxh3_64: None,
            filter_xxh3_64: None,
        };

        let footer = SegmentFooter {
            format_version: SEGMENT_FORMAT_VERSION,
            meta: SegmentMeta {
                segment_id: "seg-zstd-dict-memo".into(),
                path: "seg-zstd-dict-memo.seg".into(),
                tenant_id: "default".into(),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_9,
                row_count: 4,
                min_event_time_ms: base_ts,
                max_event_time_ms: base_ts + 3,
                source_type_ids: vec![1],
                source_type_counts: BTreeMap::from([(1u16, 4u64)]),
                source_type_names: BTreeMap::from([(1u16, "sysmon".to_string())]),
                stripe_count: 1,
                raw_wire_bytes: 0,
                segment_file_bytes: 0,
                section_bytes: BTreeMap::new(),
                enrichment_provenance: Vec::new(),
            },
            ocsf_version: OcsfVersion::V1_9,
            class_uid: 1007,
            source_type_ranges: vec![SourceTypeRange {
                source_type_id: 1,
                source_type: "sysmon".into(),
                row_start: 0,
                row_end: 4,
            }],
            stripes: vec![stripe],
            all_scalar_columns: vec![
                COL_ID.into(),
                "message".into(),
                "process.cmd_line".into(),
            ],
            all_array_paths: vec!["enrichments".into()],
            shredded_unmapped_paths: Vec::new(),
            raw_ocsf_chunks: Vec::new(),
            id_filter_bytes: Vec::new(),
            seg_raw_filter_offset,
            seg_raw_filter_len: seg_raw_filter_bytes.len() as u32,
            seg_raw_filter_xxh3_64: None,
            trigram_index_version: 0,
            stripe_checksums_xxh3: Vec::new(),
            parser_revisions: BTreeMap::new(),
            writer_revision: 0,
            min_reader_revision: 0,
            footer_xxh3: None,
        };

        let footer_json = serde_json::to_vec(&footer).unwrap();
        let footer_comp = zstd::bulk::compress(&footer_json, 3).unwrap();
        let footer_offset = buf.len() as u64;
        buf.extend_from_slice(&footer_comp);

        let mut trailer = Vec::with_capacity(SEGMENT_TRAILER_LEN);
        trailer.extend_from_slice(&footer_offset.to_le_bytes());
        trailer.extend_from_slice(&(footer_comp.len() as u32).to_le_bytes());
        let mut hasher = Sha256Hasher::new();
        hasher.update(&buf);
        hasher.update(&trailer);
        let sha = hasher.finalize();
        buf.extend_from_slice(&trailer);
        buf.extend_from_slice(&sha);
        buf.extend_from_slice(&SEGMENT_MAGIC);

        let telemetry = IoTelemetry::new();
        let mem = Arc::new(MemoryByteReader::with_telemetry(buf.clone(), Arc::clone(&telemetry)));
        let reader = SegmentReader::open_header(mem).unwrap();
        reader.verify_checksum().unwrap();

        // 1a. Tail-piggybacked segment-level raw_token_filter: already populated during
        //     `open_header` with 0 extra GETs, and repeat returns the exact same `Arc`.
        telemetry.reset();
        let seg_f1 = reader.read_segment_raw_token_filter().unwrap().unwrap();
        assert_eq!(telemetry.get_count(), 0);
        assert_eq!(telemetry.bytes_read(), 0);
        assert!(seg_f1.may_contain_token("powershell"));
        telemetry.reset();
        let seg_f2 = reader.read_segment_raw_token_filter().unwrap().unwrap();
        assert_eq!(telemetry.get_count(), 0);
        assert_eq!(telemetry.bytes_read(), 0);
        assert!(Arc::ptr_eq(&seg_f1, &seg_f2));

        // 1b. Cold (non-tail) raw_token_filter fetch: evict & open with trailer-only window so
        //     first read issues 1 GET of exact `seg_raw_filter_bytes.len()`, and a fresh reader
        //     after drop hits the immutable-key cache with 0 GETs!
        let rf_key = reader.raw_token_filter_key.clone().unwrap();
        global_raw_token_filter_cache().evict_key(&rf_key);
        let cold_tel = IoTelemetry::new();
        let cold_reader = SegmentReader::open_header_with_tail_window(
            Arc::new(MemoryByteReader::with_telemetry(buf.clone(), Arc::clone(&cold_tel))),
            SEGMENT_TRAILER_LEN as u64,
        )
        .unwrap();
        cold_tel.reset();
        let cold_f1 = cold_reader.read_segment_raw_token_filter().unwrap().unwrap();
        assert_eq!(cold_tel.get_count(), 1);
        assert_eq!(cold_tel.bytes_read(), seg_raw_filter_bytes.len() as u64);
        drop(cold_reader);
        let warm_tel = IoTelemetry::new();
        let warm_reader = SegmentReader::open_header_with_tail_window(
            Arc::new(MemoryByteReader::with_telemetry(buf, Arc::clone(&warm_tel))),
            SEGMENT_TRAILER_LEN as u64,
        )
        .unwrap();
        warm_tel.reset();
        let warm_f = warm_reader.read_segment_raw_token_filter().unwrap().unwrap();
        assert_eq!(warm_tel.get_count(), 0, "filter must survive SegmentReader::drop");
        assert!(Arc::ptr_eq(&cold_f1, &warm_f));

        // 2. Stripe-level Zstd DecoderDictionary memoization:
        //    First read fetches chunk + stripe dict; second read fetches ONLY chunk (0 dict bytes!).
        assert!(reader.cached_stripe_zstd_dict(0).is_none());
        telemetry.reset();
        let msg_batch_1 = reader.read_stripe_columns(0, &["message"]).unwrap();
        let first_bytes = telemetry.bytes_read();
        assert_eq!(
            first_bytes,
            (msg_comp.len() + stripe_dict_comp.len()) as u64,
            "cold read should fetch both chunk and stripe zstd_dict"
        );
        let dict_arc_1 = reader
            .cached_stripe_zstd_dict(0)
            .expect("stripe zstd DecoderDictionary must be memoized");
        for (i, expected) in msg_vals.iter().enumerate() {
            assert_eq!(msg_batch_1.get_str("message", i), *expected);
        }

        telemetry.reset();
        let msg_batch_2 = reader.read_stripe_columns(0, &["message"]).unwrap();
        assert_eq!(
            telemetry.bytes_read(),
            msg_comp.len() as u64,
            "warm read must NOT re-read stripe zstd_dict bytes"
        );
        let dict_arc_2 = reader.cached_stripe_zstd_dict(0).unwrap();
        assert!(Arc::ptr_eq(&dict_arc_1, &dict_arc_2));
        for (i, expected) in msg_vals.iter().enumerate() {
            assert_eq!(msg_batch_2.get_str("message", i), *expected);
        }

        // 3. Column-level inline `col_zstd_dict` DecoderDictionary memoization:
        assert!(reader.cached_col_zstd_dict(0, "process.cmd_line").is_none());
        let cmd_batch_1 = reader.read_stripe_columns(0, &["process.cmd_line"]).unwrap();
        let col_dict_1 = reader
            .cached_col_zstd_dict(0, "process.cmd_line")
            .expect("col_zstd_dict DecoderDictionary must be memoized");
        let cmd_batch_2 = reader.read_stripe_columns(0, &["process.cmd_line"]).unwrap();
        let col_dict_2 = reader.cached_col_zstd_dict(0, "process.cmd_line").unwrap();
        assert!(Arc::ptr_eq(&col_dict_1, &col_dict_2));
        for (i, expected) in cmd_vals.iter().enumerate() {
            assert_eq!(cmd_batch_1.get_str("process.cmd_line", i), *expected);
            assert_eq!(cmd_batch_2.get_str("process.cmd_line", i), *expected);
        }

        // 4. Array leaf read reuses memoized stripe DecoderDictionary (0 dict bytes re-read!).
        telemetry.reset();
        let arr_stripe = reader
            .read_array_struct_columns(0, "enrichments", &["value"])
            .unwrap();
        assert_eq!(
            telemetry.bytes_read(),
            (arr_off_comp.len() + arr_val_comp.len()) as u64,
            "array read must reuse cached stripe DecoderDictionary without re-reading dict bytes"
        );
        for (i, expected) in arr_vals.iter().enumerate() {
            assert_eq!(arr_stripe.get_str("value", i), *expected);
        }

        // 5. Point fetch (`fetch_raw_event_by_id`) decodes losslessly using cached DecoderDictionaries.
        let (stid, reconstructed) = reader.fetch_raw_event_by_id(&ids[2]).unwrap().unwrap();
        assert_eq!(stid, 1);
        assert_eq!(reconstructed["message"], json!(msg_vals[2]));
        assert_eq!(reconstructed["process"]["cmd_line"], json!(cmd_vals[2]));
        assert_eq!(reconstructed["enrichments"][0]["value"], json!(arr_vals[2]));
        assert!(Arc::ptr_eq(
            &dict_arc_1,
            &reader.cached_stripe_zstd_dict(0).unwrap()
        ));
        assert!(Arc::ptr_eq(
            &col_dict_1,
            &reader.cached_col_zstd_dict(0, "process.cmd_line").unwrap()
        ));
    }

    #[test]
    fn carbon03_corrupt_fsst_presence_offsets_jsonb_and_ipv4_empty_string_safety() {
        use crate::storage::writer::{
            decode_fsst_single_row, decode_fsst_strings, decode_u32_offsets, read_presence,
            SegmentWriter, WriterConfig,
        };
        use crate::storage::filter::FuseFilter;
        use crate::types::OcsfVersion;

        // 1. FSST: sym_lens == 0 or > 8 must return Corrupt instead of UB/panic.
        let mut bad_fsst_len = vec![1, 0, 0, 0, 1]; // PresenceBitmap(len=1, all_true)
        bad_fsst_len.push(1); // n_syms = 1
        bad_fsst_len.push(9); // invalid sym_len = 9 (> 8)
        bad_fsst_len.extend_from_slice(&[b'a'; 8]);
        bad_fsst_len.push(1); // row[0] code len = 1
        bad_fsst_len.push(0); // code 0
        assert!(decode_fsst_strings(&bad_fsst_len, &[]).is_err());
        assert!(decode_fsst_single_row(&bad_fsst_len, 0, &[]).is_err());

        // 2. FSST: out-of-range code byte & trailing 0xFF escape must return Corrupt.
        let mut bad_fsst_code = vec![1, 0, 0, 0, 1];
        bad_fsst_code.push(1); // n_syms = 1
        bad_fsst_code.push(1); // valid sym_len = 1
        bad_fsst_code.extend_from_slice(&[b'a'; 8]);
        bad_fsst_code.push(1); // row[0] code len = 1
        bad_fsst_code.push(42); // OOB code >= 1
        assert!(decode_fsst_strings(&bad_fsst_code, &[]).is_err());

        let mut bad_fsst_esc = vec![1, 0, 0, 0, 1];
        bad_fsst_esc.push(1);
        bad_fsst_esc.push(1);
        bad_fsst_esc.extend_from_slice(&[b'a'; 8]);
        bad_fsst_esc.push(1);
        bad_fsst_esc.push(0xFF); // dangling trailing escape
        assert!(decode_fsst_strings(&bad_fsst_esc, &[]).is_err());
        assert!(decode_fsst_single_row(&bad_fsst_esc, 0, &[]).is_err());

        // 3. Corrupt huge counts in PresenceBitmap & decode_u32_offsets must fail fast (no OOM).
        let huge_presence = [0xFF, 0xFF, 0xFF, 0xFF, 1u8];
        let mut pos = 0;
        assert!(read_presence(&huge_presence, &mut pos).is_err());
        let huge_offsets = [0xFF, 0xFF, 0xFF, 0xFF, 0u8];
        assert!(decode_u32_offsets(&huge_offsets).is_err());

        // 4. Deep JSONB nesting (> 128) must return Corrupt instead of stack overflow.
        let mut deep_jsonb = vec![JSONB_ARRAY, 1].repeat(200);
        deep_jsonb.push(JSONB_NULL);
        let mut jpos = 0;
        assert!(decode_jsonb_value(&deep_jsonb, &mut jpos, &[], 0).is_err());

        // 5. BinaryFuse8 descriptor with seg_count_len == 0 must return Corrupt.
        let mut bad_bfuse = vec![2u8]; // TAG_FUSE
        bad_bfuse.extend_from_slice(&0u64.to_le_bytes()); // seed
        bad_bfuse.extend_from_slice(&4u32.to_le_bytes()); // seg_len = 4
        bad_bfuse.extend_from_slice(&3u32.to_le_bytes()); // seg_mask = 3
        bad_bfuse.extend_from_slice(&0u32.to_le_bytes()); // seg_count_len = 0 (invalid!)
        bad_bfuse.extend_from_slice(&[0u8; 16]);
        assert!(FuseFilter::from_bytes(&bad_bfuse).is_err());

        // 6. Ipv4Zstd must NOT corrupt a present empty string "" into "0.0.0.0".
        let dir = tempfile::tempdir().unwrap();
        let seg_path = dir.path().join("ipv4_empty.seg");
        let mut recs = Vec::with_capacity(16);
        for i in 0..16u64 {
            let ip = if i == 7 {
                "".to_string()
            } else {
                format!("10.0.0.{}", i + 1)
            };
            let ts = 1_700_000_000_000 + i as i64 * 1000;
            let payload = json!({
                "class_uid": 4001,
                "src_endpoint": { "ip": ip }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            recs.push(crate::types::OcsfRecord {
                id: crate::types::mint_uuidv8(ts, 4001, 0, i + 1),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "net".to_string(),
                wire_bytes,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        SegmentWriter::write_to_file(&seg_path, recs, WriterConfig::default()).unwrap();
        let rdr = SegmentReader::open_local(&seg_path).unwrap();
        let batch = rdr.read_stripe_columns(0, &["src_endpoint.ip"]).unwrap();
        assert_eq!(
            batch.get_str("src_endpoint.ip", 7),
            "",
            "present empty string must round-trip as empty, never 0.0.0.0"
        );
        assert_eq!(batch.get_str("src_endpoint.ip", 0), "10.0.0.1");
    }

    #[test]
    fn cp1_per_chunk_range_cache_hits_across_subset_and_superset_projections() {
        use crate::storage::object_store::{
            CachedObjectSource, InMemoryObjectStore, NvmeRangeCache, ObjectStore, SimulatedS3Store,
        };
        let dir = tempfile::tempdir().unwrap();
        let seg_path = dir.path().join("cp1_subset.seg");
        let mut recs = Vec::with_capacity(64);
        for i in 0..64u64 {
            let ts = 1_700_000_000_000 + i as i64 * 1000;
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": format!("host-{}", i % 4) },
                "process": { "name": format!("proc-{}", i % 3) },
                "actor": { "user": { "name": format!("user-{}", i % 5) } },
                "status_id": (i % 2) + 1
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            recs.push(crate::types::OcsfRecord {
                id: crate::types::mint_uuidv8(ts, 1007, 0, i + 1),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".to_string(),
                wire_bytes,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        SegmentWriter::write_to_file(&seg_path, recs, WriterConfig::default()).unwrap();
        let seg_bytes = std::fs::read(&seg_path).unwrap();

        let inner = Arc::new(InMemoryObjectStore::new());
        let meta = inner.put("seg/cp1_subset.seg", &seg_bytes).unwrap();
        let store = Arc::new(SimulatedS3Store::new(inner, Duration::ZERO).with_real_sleep(false));
        let cache =
            Arc::new(NvmeRangeCache::open(dir.path().join("cache"), 16 * 1024 * 1024).unwrap());
        let src: Arc<dyn crate::storage::object_store::SegmentByteSource> = Arc::new(
            CachedObjectSource::from_meta(store.clone(), Some(Arc::clone(&cache)), meta),
        );
        let reader = SegmentReader::open_source(src).unwrap();

        // Query 1 fetches columns A + B (cold -> populates per-chunk cache entries for A and B).
        let b1 = reader
            .read_stripe_columns(0, &["device.hostname", "process.name"])
            .unwrap();
        assert_eq!(b1.get_str("device.hostname", 0), "host-0");
        assert_eq!(b1.get_str("process.name", 0), "proc-0");
        let gets_after_q1 = store.range_gets();

        // Query 2 fetches ONLY column A (subset of Q1) -> MUST hit RAM/NVMe per-chunk cache with 0 remote GETs!
        let b2 = reader
            .read_stripe_columns(0, &["device.hostname"])
            .unwrap();
        assert_eq!(b2.get_str("device.hostname", 1), "host-1");
        assert_eq!(
            store.range_gets(),
            gets_after_q1,
            "subset projection must hit per-chunk cache with zero remote GETs"
        );

        // Query 3 fetches A + B + C (superset) -> only column C misses remote store!
        let b3 = reader
            .read_stripe_columns(0, &["device.hostname", "process.name", "actor.user.name"])
            .unwrap();
        assert_eq!(b3.get_str("actor.user.name", 2), "user-2");
        assert!(
            store.range_gets() <= gets_after_q1 + 1,
            "superset projection should fetch only the single missing column"
        );
    }

    #[test]
    fn ws6_fix1_stripe_filter_lru_cache_enforces_byte_cap_evicts_and_supports_scan_resistant_reads()
    {
        use crate::storage::object_store::{
            CachedObjectSource, InMemoryObjectStore, ObjectStore, SimulatedS3Store,
        };

        let mut recs = Vec::with_capacity(60);
        for i in 0..60u64 {
            let ts = 1_750_000_000_000 + i as i64 * 1_000;
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": format!("host-{i:02}") },
                "process": {
                    "name": format!("proc-{i:02}.exe"),
                    "cmd_line": format!("proc-{i:02}.exe --arg-token-{i:04} --extra-payload-{i:04}")
                }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            recs.push(crate::types::OcsfRecord {
                id: crate::types::mint_uuidv8(ts, 1007, 0, i + 1),
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".to_string(),
                wire_bytes,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "ws6_sf_lru".to_string(),
                stripe_rows: 10,
                ..Default::default()
            },
        )
        .unwrap();

        let inner = Arc::new(InMemoryObjectStore::new());
        let meta = inner.put("seg/ws6_sf_lru.seg", &seg_bytes).unwrap();
        let store = Arc::new(SimulatedS3Store::new(inner, Duration::ZERO).with_real_sleep(false));
        let src: Arc<dyn crate::storage::object_store::SegmentByteSource> =
            Arc::new(CachedObjectSource::from_meta(store.clone(), None, meta));
        let reader = SegmentReader::open_source(src).unwrap();
        assert_eq!(reader.footer().stripes.len(), 6);

        // Measure one stripe's exact heap footprint and cap an isolated cache at ~2.5 stripes.
        let sample = reader.read_stripe_filters_uncached(0).unwrap();
        let one_bytes = sample.estimated_heap_bytes();
        assert!(one_bytes > 0);
        let tight_cap = one_bytes.saturating_mul(2).saturating_add(one_bytes / 2);
        let cache = StripeFilterCache::new(tight_cap);

        // Churn through all 6 stripes with `cache_insert = true`: cache must never exceed cap!
        for s_idx in 0..6u32 {
            let f = reader
                .read_stripe_filters_in_cache(s_idx, &cache, true)
                .unwrap();
            assert!(f.estimated_heap_bytes() > 0);
            assert!(
                cache.current_bytes() <= cache.max_bytes(),
                "cache bytes {} exceeded tight cap {} at stripe {s_idx}",
                cache.current_bytes(),
                cache.max_bytes()
            );
        }
        assert!(
            cache.evictions() >= 3,
            "expected at least 3 LRU evictions across 6 stripes in 2.5-stripe cache, got {}",
            cache.evictions()
        );

        // Most recently accessed stripe (5) must still be a cache hit with ZERO remote GETs!
        let gets_before_hit = store.range_gets();
        let hit = reader.read_stripe_filters_in_cache(5, &cache, false).unwrap();
        assert!(hit.estimated_heap_bytes() > 0);
        assert_eq!(
            store.range_gets(),
            gets_before_hit,
            "scan-resistant read must serve existing cache hits with 0 GETs"
        );

        // Evicted stripe (0) read with `cache_insert = false` must NOT insert or evict anything!
        let bytes_before_bypass = cache.current_bytes();
        let evictions_before_bypass = cache.evictions();
        let bypass = reader.read_stripe_filters_in_cache(0, &cache, false).unwrap();
        assert!(bypass.may_contain_value("proc-00.exe"));
        assert_eq!(cache.current_bytes(), bytes_before_bypass);
        assert_eq!(cache.evictions(), evictions_before_bypass);
        assert!(
            !cache.contains(reader.reader_instance_id(), 0),
            "scan-resistant miss must drop immediately without populating cache"
        );
        assert!(
            cache.contains(reader.reader_instance_id(), 5),
            "scan-resistant miss must not evict hot cached stripe"
        );

        // Global cache cleanup on `SegmentReader::drop`:
        let reader_id = reader.reader_instance_id();
        let _ = reader.read_stripe_filters(0).unwrap();
        assert!(reader.is_stripe_filters_cached(0));
        assert!(global_stripe_filter_cache().contains(reader_id, 0));
        drop(reader);
        assert!(
            !global_stripe_filter_cache().contains(reader_id, 0),
            "dropping SegmentReader must evict its StripeFilters entries from global cache"
        );
    }

    /// NAN-6179: a quota counts what the cache counts, so even filters that hold nothing cost
    /// something, and a quota of 0 caches nothing.
    #[test]
    fn stripe_filter_cache_quota_counts_empty_filters() {
        let empty = Arc::new(StripeFilters::build_from_records(&[]));
        let size = empty.estimated_heap_bytes();
        assert!(size > 0);
        let cache = StripeFilterCache::new(1 << 20);
        let read = |stripe: u32, quota: &AtomicUsize| {
            cache
                .get_or_load_within(1, stripe, quota, || Ok(Arc::clone(&empty)))
                .unwrap()
                .1
        };
        assert!(!read(0, &AtomicUsize::new(0)));
        assert!(!read(0, &AtomicUsize::new(size - 1)));
        assert_eq!((cache.len(), cache.current_bytes()), (0, 0));

        let quota = AtomicUsize::new(size * 2 + 1);
        assert_eq!([0, 1, 0, 2, 3].map(|s| read(s, &quota)), [true, true, false, false, false]);
        assert_eq!(quota.load(Ordering::Relaxed), 0);
        assert_eq!((cache.len(), cache.current_bytes()), (2, size * 2));
    }

    /// NAN-6179: only `message` may have rows stored as "equal to `raw_data`". Such rows in
    /// `raw_data` itself, or in a `message` whose footer does not announce them, are corruption.
    #[test]
    fn unexpected_dedup_rows_are_corrupt() {
        let mut seg = crate::storage::clp_read::tests::clp_segment();
        assert!(seg.read_stripe_byte_view(0, "message").unwrap().is_some());
        let columns = &mut seg.footer.stripes[0].columns;
        let mut unannounced = columns["message"].clone();
        assert!(unannounced.has_msg_eq_raw);
        unannounced.has_msg_eq_raw = false;
        for col in ["raw_data", "message"] {
            columns.insert(col.to_string(), unannounced.clone());
        }
        for col in ["raw_data", "message"] {
            let err = seg.read_stripe_byte_view(0, col).unwrap_err();
            assert!(matches!(err, StorageError::Corrupt { .. }), "{col}: {err}");
        }
    }

    #[test]
    fn ws6_fix3a_3b_frees_id_filter_bytes_and_single_pass_footer_preserves_newer_format_guard() {
        let dir = tempfile::tempdir().unwrap();
        let seg_path = dir.path().join("ws6_fix3.seg");
        let mut recs = Vec::with_capacity(32);
        let mut first_id = [0u8; 16];
        for i in 0..32u64 {
            let ts = 1_750_000_000_000 + i as i64 * 1_000;
            let id = crate::types::mint_uuidv8(ts, 1007, 0, i + 1);
            if i == 0 {
                first_id = id;
            }
            let payload = json!({
                "class_uid": 1007,
                "device": { "hostname": format!("h-{}", i % 4) },
                "process": { "name": "net.exe" }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            recs.push(crate::types::OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "sysmon".to_string(),
                wire_bytes,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }
        SegmentWriter::write_to_file(&seg_path, recs, WriterConfig::default()).unwrap();
        let reader = SegmentReader::open_local(&seg_path).unwrap();

        // Fix 3a: parsed FuseFilters are live while duplicate raw `id_filter_bytes` Vecs are freed.
        assert!(reader.has_id_filter());
        assert!(reader.may_contain_id(&first_id));
        assert!(
            reader.footer().id_filter_bytes.is_empty(),
            "footer.id_filter_bytes must be freed immediately after FuseFilter construction"
        );
        for s in &reader.footer().stripes {
            assert!(s.id_filter_bytes.is_empty());
            for mb in &s.mini_blocks {
                assert!(mb.id_filter_bytes.is_empty());
            }
        }
        assert!(reader.estimated_heap_bytes() > 0);

        // Fix 3b helper: build a valid segment header + compressed footer + 52-byte trailer.
        let wrap_footer = |footer_json: Vec<u8>| -> Vec<u8> {
            use sha2::{Digest, Sha256};
            let comp = zstd::bulk::compress(&footer_json, 3).unwrap();
            let mut buf = Vec::with_capacity(12 + comp.len() + SEGMENT_TRAILER_LEN);
            buf.extend_from_slice(&crate::storage::SEGMENT_MAGIC);
            buf.extend_from_slice(&SEGMENT_FORMAT_VERSION.to_le_bytes());
            let footer_offset = buf.len() as u64;
            buf.extend_from_slice(&comp);
            let sha = Sha256::digest(&comp);
            buf.extend_from_slice(&footer_offset.to_le_bytes());
            buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            buf.extend_from_slice(&sha);
            buf.extend_from_slice(&crate::storage::SEGMENT_MAGIC);
            buf
        };

        // Case 1: valid v2-shaped footer with future `format_version: 99` (single-pass branch).
        let mut future_ver = reader.footer().clone();
        future_ver.format_version = 99;
        future_ver.footer_xxh3 = None;
        let bytes_ver = wrap_footer(serde_json::to_vec(&future_ver).unwrap());
        let err1 = match SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes_ver))) {
            Ok(_) => panic!("future format_version must fail with NewerFormat"),
            Err(e) => e,
        };
        assert!(
            matches!(err1, StorageError::NewerFormat { found: 99, .. }),
            "expected NewerFormat(99), got {err1:?}"
        );

        // Case 2: valid v2-shaped footer with future `min_reader_revision: 99` (single-pass branch).
        let mut future_rev = reader.footer().clone();
        future_rev.min_reader_revision = 99;
        future_rev.footer_xxh3 = None;
        let bytes_rev = wrap_footer(serde_json::to_vec(&future_rev).unwrap());
        let err2 = match SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes_rev))) {
            Ok(_) => panic!("future min_reader_revision must fail with NewerFormat"),
            Err(e) => e,
        };
        assert!(
            matches!(err2, StorageError::NewerFormat { found: 99, .. }),
            "expected NewerFormat(99), got {err2:?}"
        );

        // Case 3: incompatible future schema (missing required v2 fields, fails `serde_json` parse
        // and falls back to `probe_footer_newer_format`).
        let incompatible_future = br#"{"format_version":99,"min_reader_revision":99,"v99_new_layout":true}"#.to_vec();
        let bytes_incompat = wrap_footer(incompatible_future);
        let err3 = match SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes_incompat))) {
            Ok(_) => panic!("incompatible future schema must still fail with NewerFormat"),
            Err(e) => e,
        };
        assert!(
            matches!(err3, StorageError::NewerFormat { found: 99, .. }),
            "expected NewerFormat(99) on fallback probe, got {err3:?}"
        );
    }

    #[test]
    fn cf4_corrupt_mini_chunk_row_count_and_level_offsets_rejected() {
        use crate::storage::{MiniChunkMeta, SegmentWriter, WriterConfig};
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use sha2::{Digest, Sha256};

        // Build a valid 4-row segment containing both scalar and array-struct columns.
        let recs: Vec<OcsfRecord> = (0..4u64)
            .map(|i| OcsfRecord {
                id: mint_uuidv8(1_770_000_000_000 + i as i64, 4001, 0, i + 1),
                event_time_ms: 1_770_000_000_000 + i as i64,
                ingest_time_ms: 1_770_000_000_500 + i as i64,
                class_uid: 4001,
                ocsf_version: OcsfVersion::V2_0,
                source_type: "net".to_string(),
                source_type_id: 1,
                payload: serde_json::json!({
                    "class_uid": 4001,
                    "device": { "hostname": format!("h{i}") },
                    "observables": [{ "name": "ip", "value": format!("10.0.0.{i}") }],
                }),
                wire_bytes: 0,
                matched_rule_ids: Vec::new(),
            })
            .collect();
        let (orig_bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "seg-cf4-corrupt".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        let base_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(orig_bytes.clone()))).unwrap();
        let trailer_start = orig_bytes.len() - SEGMENT_TRAILER_LEN;
        let orig_footer_offset =
            u64::from_le_bytes(orig_bytes[trailer_start..trailer_start + 8].try_into().unwrap());
        let data_prefix = orig_bytes[..orig_footer_offset as usize].to_vec();

        // Re-pack segment with a tampered v2 JSON footer while preserving data chunks.
        let repack = |mut footer: crate::storage::SegmentFooter| -> SegmentReader {
            footer.format_version = SEGMENT_FORMAT_VERSION;
            footer.footer_xxh3 = None;
            let footer_json = serde_json::to_vec(&footer).unwrap();
            let comp = zstd::bulk::compress(&footer_json, 3).unwrap();
            let mut buf = data_prefix.clone();
            let footer_offset = buf.len() as u64;
            buf.extend_from_slice(&comp);
            let sha = Sha256::digest(&comp);
            buf.extend_from_slice(&footer_offset.to_le_bytes());
            buf.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            buf.extend_from_slice(&sha);
            buf.extend_from_slice(&crate::storage::SEGMENT_MAGIC);
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(buf))).unwrap()
        };

        // 1. Scalar empty mini-chunk claiming `row_count = u32::MAX` must return Corrupt (no OOM).
        let mut f1 = base_reader.footer().clone();
        let col1 = f1.stripes[0].columns.get_mut("device.hostname").unwrap();
        col1.len = 0;
        col1.uncompressed_len = 0;
        col1.mini_chunks = vec![MiniChunkMeta {
            codec: col1.codec,
            offset: 0,
            len: 0,
            uncompressed_len: 0,
            row_count: u32::MAX,
            uses_stripe_dict: false,
            xxh3_64: None,
        }];
        let r1 = repack(f1);
        assert!(
            matches!(
                r1.read_stripe_columns(0, &["device.hostname"]),
                Err(StorageError::Corrupt { .. })
            ),
            "scalar empty mini_chunk with row_count=u32::MAX must fail with Corrupt"
        );

        // 2. Scalar mini-chunks whose cumulative sum exceeds `stripe.row_count` must fail closed.
        let mut f2 = base_reader.footer().clone();
        let col2 = f2.stripes[0].columns.get_mut("device.hostname").unwrap();
        col2.len = 0;
        col2.uncompressed_len = 0;
        col2.mini_chunks = vec![
            MiniChunkMeta {
                codec: col2.codec,
                offset: 0,
                len: 0,
                uncompressed_len: 0,
                row_count: 3,
                uses_stripe_dict: false,
                xxh3_64: None,
            },
            MiniChunkMeta {
                codec: col2.codec,
                offset: 0,
                len: 0,
                uncompressed_len: 0,
                row_count: 3,
                uses_stripe_dict: false,
                xxh3_64: None,
            },
        ];
        let r2 = repack(f2);
        assert!(
            matches!(
                r2.read_stripe_columns(0, &["device.hostname"]),
                Err(StorageError::Corrupt { .. })
            ),
            "cumulative scalar mini_chunk row_count > stripe.row_count must fail with Corrupt"
        );

        // 3. Array leaf empty mini-chunk claiming `row_count = u32::MAX` must fail closed.
        let mut f3 = base_reader.footer().clone();
        let arr3 = f3.stripes[0].arrays.get_mut("observables").unwrap();
        let leaf3 = arr3.columns.get_mut("value").unwrap();
        leaf3.len = 0;
        leaf3.uncompressed_len = 0;
        leaf3.mini_chunks = vec![MiniChunkMeta {
            codec: leaf3.codec,
            offset: 0,
            len: 0,
            uncompressed_len: 0,
            row_count: u32::MAX,
            uses_stripe_dict: false,
            xxh3_64: None,
        }];
        let r3 = repack(f3);
        assert!(
            matches!(
                r3.read_array_struct_columns(0, "observables", &["value"]),
                Err(StorageError::Corrupt { .. })
            ),
            "array leaf empty mini_chunk with row_count=u32::MAX must fail with Corrupt"
        );

        // 4. Array `level_offset_chunks` length mismatch must fail closed.
        let mut f4 = base_reader.footer().clone();
        let arr4 = f4.stripes[0].arrays.get_mut("observables").unwrap();
        arr4.level_offset_chunks.clear();
        let r4 = repack(f4);
        assert!(
            matches!(
                r4.read_array_struct_columns(0, "observables", &["value"]),
                Err(StorageError::Corrupt { .. })
            ),
            "array with missing level_offset_chunks must fail with Corrupt"
        );

        // 5. `validate_array_level_offsets` rejects depth above the read limit, wrong outer length, and non-chaining levels.
        let bad_outer = vec![vec![0u32, 1, 2]];
        assert!(matches!(
            validate_array_level_offsets("observables", 4, &bad_outer),
            Err(StorageError::Corrupt { .. })
        ));
        let bad_chain = vec![vec![0u32, 2, 4], vec![0u32, 1]]; // level 1 needs 4 + 1 = 5 entries
        assert!(matches!(
            validate_array_level_offsets("a[].b", 2, &bad_chain),
            Err(StorageError::Corrupt { .. })
        ));
        let too_deep = crate::storage::dremel::MAX_ARRAY_NESTING_DEPTH + 1;
        let deep_path = vec!["x"; too_deep].join("[].");
        let deep_offsets: Vec<Vec<u32>> = vec![vec![0u32, 1]; too_deep];
        assert!(matches!(
            validate_array_level_offsets(&deep_path, 1, &deep_offsets),
            Err(StorageError::Corrupt { .. })
        ));
        // Sanity check valid offsets pass.
        assert_eq!(
            validate_array_level_offsets("observables", 4, &[vec![0, 1, 2, 3, 4]]).unwrap(),
            4
        );
    }

    #[test]
    fn rc17_t1_4_segment_raw_binary_fuse16_roundtrip_skip_match_legacy_and_corrupt_fallback() {
        use crate::query::filter_eval::CompiledFilter;
        use crate::storage::writer::{SegmentWriter, WriterConfig};
        use crate::types::{CmpOp, FilterExpr, OcsfRecord};

        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let mut records = Vec::new();
        for i in 0..40u64 {
            let mut id = [0u8; 16];
            id[8..16].copy_from_slice(&(i + 1).to_be_bytes());
            let payload = if i == 5 {
                json!({
                    "class_uid": 4002,
                    "status_id": 1,
                    "src_endpoint": { "ip": "45.155.205.233" },
                    "user": { "name": "alice_stripe0" },
                    "file": { "hashes": [{ "value": sha }] }
                })
            } else if i == 30 {
                json!({
                    "class_uid": 4002,
                    "status_id": 2,
                    "src_endpoint": { "ip": "10.0.0.30" },
                    "user": { "name": "bob_stripe1" },
                    "unmapped": { "rare_tag": "NeedleInStripeOneXYZ" }
                })
            } else {
                json!({
                    "class_uid": 4002,
                    "status_id": 1,
                    "src_endpoint": { "ip": format!("10.0.0.{}", (i % 20) + 1) },
                    "user": { "name": format!("svc_user_{i}") }
                })
            };
            records.push(OcsfRecord {
                id,
                event_time_ms: 1_700_000_000_000 + (i as i64) * 1000,
                ingest_time_ms: 1_700_000_000_000 + (i as i64) * 1000,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "apache_access".into(),
                wire_bytes: 128,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }

        // Force 2 stripes (20 rows per stripe) to verify cross-stripe union into ONE BinaryFuse16!
        let cfg = WriterConfig {
            segment_id: "seg-fuse16-t14".into(),
            tenant_id: "t1".into(),
            stripe_rows: 20,
            ..WriterConfig::default()
        };
        let (seg_bytes, meta) = SegmentWriter::write_to_vec(records, cfg).unwrap();
        assert_eq!(meta.stripe_count, 2);
        assert_eq!(
            meta.section_bytes.values().sum::<u64>(),
            meta.segment_file_bytes
        );

        let telemetry = IoTelemetry::new();
        let reader = SegmentReader::open_header_with_tail_window(
            Arc::new(MemoryByteReader::with_telemetry(
                seg_bytes.clone(),
                Arc::clone(&telemetry),
            )),
            SEGMENT_TRAILER_LEN as u64,
        )
        .unwrap();
        reader.verify_checksum().unwrap();
        assert!(reader.footer().seg_raw_filter_len > 0);
        assert!(reader.footer().seg_raw_filter_xxh3_64.is_some());
        assert_eq!(reader.trigram_index_version(), 2);

        // 1. Filter without raw-token pruning opportunity (`status_id = 2`) short-circuits in 0 I/O.
        let status_f = CompiledFilter::compile(&FilterExpr::Compare {
            field: "status_id".into(),
            op: CmpOp::Eq,
            value: "2".into(),
        })
        .unwrap();
        telemetry.reset();
        let heap_before = reader.estimated_heap_bytes();
        assert!(reader.segment_raw_filter_may_match(&status_f));
        assert_eq!(telemetry.get_count(), 0, "non-token filter must do 0 I/O");
        assert_eq!(reader.estimated_heap_bytes(), heap_before);

        // 2. Absent needle skips segment in 1 GET when filter wasn't inside tail, and caches in
        //    global LRU (0 GETs on repeat).
        let absent_ip = CompiledFilter::compile(&FilterExpr::Compare {
            field: "src_endpoint.ip".into(),
            op: CmpOp::Eq,
            value: "198.51.100.250".into(),
        })
        .unwrap();
        telemetry.reset();
        assert!(!reader.segment_raw_filter_may_match(&absent_ip));
        assert_eq!(telemetry.get_count(), 1);
        assert_eq!(
            telemetry.bytes_read(),
            reader.footer().seg_raw_filter_len as u64
        );
        let heap_after = reader.estimated_heap_bytes();
        assert!(
            heap_after > heap_before,
            "estimated_heap_bytes must include cached segment raw-token filter"
        );

        telemetry.reset();
        assert!(!reader.segment_raw_filter_may_match(&absent_ip));
        assert_eq!(telemetry.get_count(), 0, "repeat probe must hit global LRU cache");

        // 2b. Full tail read (`open_header`) piggybacks `seg_raw_filter` into global cache in 0 extra GETs.
        let rf_key = reader.raw_token_filter_key.clone().unwrap();
        global_raw_token_filter_cache().evict_key(&rf_key);
        let piggy_tel = IoTelemetry::new();
        let piggy_reader = SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(
            seg_bytes.clone(),
            Arc::clone(&piggy_tel),
        )))
        .unwrap();
        assert!(piggy_reader.is_segment_raw_token_filter_cached());
        piggy_tel.reset();
        assert!(!piggy_reader.segment_raw_filter_may_match(&absent_ip));
        assert_eq!(
            piggy_tel.get_count(),
            0,
            "tail-piggybacked seg_raw_filter must require 0 extra GETs"
        );

        // 3. Present needles across stripe 0, stripe 1, SHA-256, and unmapped all match (0% FN).
        for (field, val) in [
            ("src_endpoint.ip", "45.155.205.233"),
            ("user.name", "alice_stripe0"),
            ("user.name", "bob_stripe1"),
            ("file.hashes.value", sha),
            ("unmapped.rare_tag", "NeedleInStripeOneXYZ"),
        ] {
            let f = CompiledFilter::compile(&FilterExpr::Compare {
                field: field.into(),
                op: CmpOp::Eq,
                value: val.into(),
            })
            .unwrap();
            assert!(
                reader.segment_raw_filter_may_match(&f),
                "present needle {field}={val} must NEVER be pruned by segment BinaryFuse16"
            );
        }

        // 4. Legacy v2 segment (`seg_raw_filter_len == 0`) gracefully returns `true` in 0 I/O.
        let mut legacy_footer = reader.footer().clone();
        legacy_footer.format_version = SEGMENT_FORMAT_VERSION;
        legacy_footer.seg_raw_filter_offset = 0;
        legacy_footer.seg_raw_filter_len = 0;
        legacy_footer.seg_raw_filter_xxh3_64 = None;
        legacy_footer.footer_xxh3 = None;
        let legacy_json =
            crate::storage::writer::append_footer_checksum(serde_json::to_vec(&legacy_footer).unwrap());
        let legacy_comp = zstd::bulk::compress(&legacy_json, 3).unwrap();
        let orig_footer_off =
            u64::from_le_bytes(seg_bytes[seg_bytes.len() - SEGMENT_TRAILER_LEN..seg_bytes.len() - SEGMENT_TRAILER_LEN + 8].try_into().unwrap());
        let mut legacy_buf = seg_bytes[..orig_footer_off as usize].to_vec();
        let new_off = legacy_buf.len() as u64;
        legacy_buf.extend_from_slice(&legacy_comp);
        let mut tr = Vec::with_capacity(SEGMENT_TRAILER_LEN);
        tr.extend_from_slice(&new_off.to_le_bytes());
        tr.extend_from_slice(&(legacy_comp.len() as u32).to_le_bytes());
        let mut hasher = Sha256Hasher::new();
        hasher.update(&legacy_buf);
        hasher.update(&tr);
        let sha_digest = hasher.finalize();
        legacy_buf.extend_from_slice(&tr);
        legacy_buf.extend_from_slice(&sha_digest);
        legacy_buf.extend_from_slice(&SEGMENT_MAGIC);

        let legacy_tel = IoTelemetry::new();
        let legacy_reader = SegmentReader::open_header(Arc::new(
            MemoryByteReader::with_telemetry(legacy_buf, Arc::clone(&legacy_tel)),
        ))
        .unwrap();
        legacy_tel.reset();
        assert!(legacy_reader.segment_raw_filter_may_match(&absent_ip));
        assert_eq!(legacy_tel.get_count(), 0);

        // 5. Corrupt segment raw filter bytes -> fails checksum inside `read_segment_raw_token_filter`
        //    AND `segment_raw_filter_may_match` gracefully returns `true` (fail-open, 0% FN).
        let mut corrupt_buf = seg_bytes;
        let flip_pos = reader.footer().seg_raw_filter_offset as usize;
        corrupt_buf[flip_pos] ^= 0xFF;
        let corrupt_reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(corrupt_buf)))
            .unwrap();
        assert!(corrupt_reader.read_segment_raw_token_filter().is_err());
        assert!(corrupt_reader.segment_raw_filter_may_match(&absent_ip));
    }

    #[test]
    fn rc17_t2_2_selective_minichunk_read_stripe_columns_for_rows_and_byte_view() {
        use crate::storage::writer::{SegmentWriter, WriterConfig};
        use crate::types::OcsfRecord;

        // Build 1,024 rows (= 4 x 256-row mini-blocks) with high-entropy cmd_lines so Zone 0
        // drops to 256-row `FsstZstd` mini-chunks (4 mini-chunks of 256 rows each!).
        let mut records = Vec::with_capacity(1024);
        let mut rng: u64 = 0xDEAD_BEEF_CAFE_1234;
        let mut next_hex = |len: usize| -> String {
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                s.push(char::from_digit((rng & 0xF) as u32, 16).unwrap());
            }
            s
        };

        for i in 0..1024u64 {
            let mut id = [0u8; 16];
            id[8..16].copy_from_slice(&(i + 1).to_be_bytes());
            let uid_str = uuid::Uuid::from_bytes(id).hyphenated().to_string();
            let raw_msg = format!("raw_event_payload_{i}_{}", next_hex(32));
            let cmd = format!(
                "powershell.exe -NoP -Enc {} --nonce={} --idx={i}",
                next_hex(120),
                next_hex(48)
            );
            records.push(OcsfRecord {
                id,
                event_time_ms: 1_700_000_000_000 + (i as i64) * 100,
                ingest_time_ms: 1_700_000_000_000 + (i as i64) * 100,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "windows_sysmon".into(),
                wire_bytes: 384,
                payload: json!({
                    "class_uid": 1007,
                    "status_id": if i % 2 == 0 { 1 } else { 2 },
                    "metadata": { "uid": uid_str },
                    "src_endpoint": { "ip": format!("10.0.{}.{}", (i / 256) + 1, (i % 250) + 1) },
                    "process": { "cmd_line": cmd },
                    "raw_data": raw_msg,
                    "message": raw_msg
                }),
                matched_rule_ids: Vec::new(),
            });
        }

        let cfg = WriterConfig {
            segment_id: "seg-t22-minichunk".into(),
            tenant_id: "t1".into(),
            stripe_rows: 2048,
            mini_block_rows: 256,
            ..WriterConfig::default()
        };
        let (seg_bytes, _) = SegmentWriter::write_to_vec(records, cfg).unwrap();

        let telemetry = IoTelemetry::new();
        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(
            seg_bytes.clone(),
            Arc::clone(&telemetry),
        )))
        .unwrap();
        let s0 = &reader.footer().stripes[0];
        let cmd_meta = &s0.columns["process.cmd_line"];
        assert_eq!(cmd_meta.codec, ColumnCodec::FsstZstd);
        assert_eq!(
            cmd_meta.mini_chunks.len(),
            4,
            "high-entropy cmd_line must use 4 x 256-row FSST mini-chunks"
        );

        // 1. Full `read_stripe_columns` baseline.
        let cols = [
            "process.cmd_line",
            "message",
            "metadata.uid",
            "src_endpoint.ip",
            "status_id",
            "nonexistent.col",
        ];
        telemetry.reset();
        let full_cmd_only = reader.read_stripe_columns(0, &["process.cmd_line"]).unwrap();
        let full_cmd_bytes = telemetry.bytes_read();
        let full_batch = reader.read_stripe_columns(0, &cols).unwrap();

        // 2. `read_stripe_byte_view` matches full `read_stripe_columns` 1:1 on all 1,024 rows!
        let (bv_pres, bv) = reader
            .read_stripe_byte_view(0, "process.cmd_line")
            .unwrap()
            .expect("FsstZstd column must return Some(ByteViewColumn)");
        assert_eq!(bv.len(), 1024);
        assert_eq!(bv_pres.len, 1024);
        for i in 0..1024 {
            assert_eq!(bv_pres.get(i), full_cmd_only.columns["process.cmd_line"].is_present(i));
            assert_eq!(bv.get(i), full_cmd_only.get_str("process.cmd_line", i));
        }
        // Non-FSST and absent columns return Ok(None).
        assert!(reader.read_stripe_byte_view(0, "status_id").unwrap().is_none());
        assert!(reader.read_stripe_byte_view(0, "missing.col").unwrap().is_none());

        // 3. `read_stripe_columns_for_rows` selecting 2 rows in mini-chunk 0 ONLY reads 1 of 4 mini-chunks!
        telemetry.reset();
        let sparse_cmd = reader
            .read_stripe_columns_for_rows(0, &["process.cmd_line"], &[10, 200])
            .unwrap();
        let sparse_cmd_bytes = telemetry.bytes_read();
        assert!(
            sparse_cmd_bytes * 2 < full_cmd_bytes,
            "selective 1-minichunk read ({sparse_cmd_bytes} B) must transfer < 50% of full column ({full_cmd_bytes} B)"
        );
        for &r in &[10usize, 200usize] {
            assert_eq!(
                sparse_cmd.get_str("process.cmd_line", r),
                full_cmd_only.get_str("process.cmd_line", r)
            );
        }

        // 4. Multi-column selective read with unsorted + duplicate + out-of-bounds indices matches 1:1
        //    (including `msg_eq_raw` and `uid_eq_id` hydration!).
        let sel = [900u32, 5, 515, 5, 99_999];
        let sel_batch = reader
            .read_stripe_columns_for_rows(0, &cols, &sel)
            .unwrap();
        assert_eq!(sel_batch.row_count, full_batch.row_count);
        for &r in &[5usize, 515usize, 900usize] {
            for &c in &cols {
                assert_eq!(
                    sel_batch.columns[c].is_present(r),
                    full_batch.columns[c].is_present(r),
                    "presence mismatch for col `{c}` row {r}"
                );
                assert_eq!(
                    sel_batch.get_str(c, r),
                    full_batch.get_str(c, r),
                    "value mismatch for col `{c}` row {r}"
                );
            }
        }

        // 5. Empty `selected_rows` does 0 I/O!
        telemetry.reset();
        let empty_sel = reader.read_stripe_columns_for_rows(0, &cols, &[]).unwrap();
        assert_eq!(telemetry.get_count(), 0);
        assert_eq!(empty_sel.row_count, 1024);

        // 6. CF4 corrupt mini-chunk cumulative row_count mismatch MUST fail closed in both
        //    `read_stripe_columns_for_rows` AND `read_stripe_byte_view`!
        let mut bad_footer = reader.footer().clone();
        bad_footer.stripes[0]
            .columns
            .get_mut("process.cmd_line")
            .unwrap()
            .mini_chunks[3]
            .row_count = 999; // cumulative 256+256+256+999 != 1024
        bad_footer.format_version = SEGMENT_FORMAT_VERSION;
        bad_footer.footer_xxh3 = None;
        let bad_json =
            crate::storage::writer::append_footer_checksum(serde_json::to_vec(&bad_footer).unwrap());
        let bad_comp = zstd::bulk::compress(&bad_json, 3).unwrap();
        let orig_off = u64::from_le_bytes(
            seg_bytes[seg_bytes.len() - SEGMENT_TRAILER_LEN..seg_bytes.len() - SEGMENT_TRAILER_LEN + 8]
                .try_into()
                .unwrap(),
        );
        let mut bad_buf = seg_bytes[..orig_off as usize].to_vec();
        let new_off = bad_buf.len() as u64;
        bad_buf.extend_from_slice(&bad_comp);
        let mut tr = Vec::with_capacity(SEGMENT_TRAILER_LEN);
        tr.extend_from_slice(&new_off.to_le_bytes());
        tr.extend_from_slice(&(bad_comp.len() as u32).to_le_bytes());
        let mut hasher = Sha256Hasher::new();
        hasher.update(&bad_buf);
        hasher.update(&tr);
        let sha = hasher.finalize();
        bad_buf.extend_from_slice(&tr);
        bad_buf.extend_from_slice(&sha);
        bad_buf.extend_from_slice(&SEGMENT_MAGIC);

        let bad_reader = SegmentReader::open_header(Arc::new(MemoryByteReader::new(bad_buf))).unwrap();
        assert!(matches!(
            bad_reader.read_stripe_columns_for_rows(0, &["process.cmd_line"], &[5]),
            Err(StorageError::Corrupt { .. })
        ));
        assert!(matches!(
            bad_reader.read_stripe_byte_view(0, "process.cmd_line"),
            Err(StorageError::Corrupt { .. })
        ));
    }

    #[test]
    fn rc17_zone_maps_and_v2_trigrams_end_to_end_and_n_minus_1_json_compat() {
        use crate::query::filter_eval::{
            eval_stripe_pruning_with_version, stripe_column_zone_map_may_match, CompiledFilter,
        };
        use crate::storage::writer::{SegmentWriter, WriterConfig};
        use crate::types::{CmpOp, FilterExpr, OcsfRecord};

        let mut records = Vec::new();
        // Stripe 0 (rows 0..16): status_id=1, port=80..85, http_response.code=200, bytes_out=100..500,
        //   src_endpoint.ip=10.0.1.1..10.0.1.16, url.path=/health, raw_data="benign ok", delta=-50..-10
        // Stripe 1 (rows 16..32): status_id=2, port=445, http_response.code=503, bytes_out=50000..60000,
        //   src_endpoint.ip=192.168.1.1..192.168.1.16, url.path=/admin/login, raw_data="HKLM\\CurrentVersion\\Run", delta=10..50
        for i in 0..32u64 {
            let mut id = [0u8; 16];
            id[8..16].copy_from_slice(&(i + 1).to_be_bytes());
            let s1 = i >= 16;
            let local = (i % 16) as i64;
            let payload = json!({
                "class_uid": 4002,
                "status_id": if s1 { 2 } else { 1 },
                "dst_endpoint": { "port": if s1 { 445 } else { 80 + (local % 5) } },
                "http_response": { "code": if s1 { 503 } else { 200 } },
                "traffic": { "bytes_out": if s1 { 50_000 + local * 100 } else { 100 + local * 10 } },
                "src_endpoint": {
                    "ip": if s1 { format!("192.168.1.{}", local + 1) } else { format!("10.0.1.{}", local + 1) }
                },
                "http_request": {
                    "url": { "path": if s1 { "/admin/login" } else { "/health" } }
                },
                "raw_data": if s1 { "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" } else { "GET /health 200 OK" },
                "unmapped": { "delta": if s1 { 10 + local } else { -50 + local } }
            });
            records.push(OcsfRecord {
                id,
                event_time_ms: 1_700_000_000_000 + (i as i64) * 1000,
                ingest_time_ms: 1_700_000_000_000 + (i as i64) * 1000,
                class_uid: 4002,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: 1,
                source_type: "apache_access".into(),
                wire_bytes: 256,
                payload,
                matched_rule_ids: Vec::new(),
            });
        }

        let cfg = WriterConfig {
            segment_id: "seg-rc17-e2e".into(),
            tenant_id: "t1".into(),
            stripe_rows: 16,
            ..WriterConfig::default()
        };
        let (seg_bytes, _) = SegmentWriter::write_to_vec(records, cfg).unwrap();

        let telemetry = IoTelemetry::new();
        let reader = SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(
            seg_bytes,
            Arc::clone(&telemetry),
        )))
        .unwrap();
        assert_eq!(reader.stripe_count(), 2);
        assert_eq!(reader.trigram_index_version(), 2);

        let s0 = reader.stripe_dir(0).unwrap();
        let s1 = reader.stripe_dir(1).unwrap();

        // 1. Zone map checks run in strictly 0 I/O!
        telemetry.reset();
        for (field, op, val, expect_s0, expect_s1) in [
            ("status_id", CmpOp::Eq, "2", false, true),
            ("status_id", CmpOp::Eq, "Failure", false, true),
            ("dst_endpoint.port", CmpOp::Eq, "445", false, true),
            ("http_response.code", CmpOp::Gte, "500", false, true),
            ("traffic.bytes_out", CmpOp::Gt, "45000", false, true),
            ("src_endpoint.ip", CmpOp::Eq, "10.0.0.0/8", true, false),
            ("src_endpoint.ip", CmpOp::Eq, "192.168.1.5", false, true),
            ("unmapped.delta", CmpOp::Lt, "0", true, false),
            ("unmapped.delta", CmpOp::Gte, "10", false, true),
        ] {
            let cf = CompiledFilter::compile(&FilterExpr::Compare {
                field: field.into(),
                op: op.clone(),
                value: val.into(),
            })
            .unwrap();
            assert_eq!(
                stripe_column_zone_map_may_match(s0, &cf),
                expect_s0,
                "stripe 0 zone map mismatch for {field} {op:?} {val}"
            );
            assert_eq!(
                stripe_column_zone_map_may_match(s1, &cf),
                expect_s1,
                "stripe 1 zone map mismatch for {field} {op:?} {val}"
            );
        }
        assert_eq!(telemetry.get_count(), 0, "zone map checks must cost 0 I/O");

        // 2. v2 trigram pruning on `Keyword("CurrentVersion")` and `http_request.url.path=/admin*`.
        let sf0 = reader.read_stripe_filters(0).unwrap();
        let sf1 = reader.read_stripe_filters(1).unwrap();
        let kw_cv = CompiledFilter::compile(&FilterExpr::Keyword("CurrentVersion".into())).unwrap();
        assert!(!eval_stripe_pruning_with_version(&kw_cv, &sf0, reader.trigram_index_version()));
        assert!(eval_stripe_pruning_with_version(&kw_cv, &sf1, reader.trigram_index_version()));

        let admin_glob = CompiledFilter::compile(&FilterExpr::Compare {
            field: "http_request.url.path".into(),
            op: CmpOp::RegexIgnoreCase,
            value: "(?i)^/admin.*$".into(),
        })
        .unwrap();
        assert!(!eval_stripe_pruning_with_version(&admin_glob, &sf0, reader.trigram_index_version()));
        assert!(eval_stripe_pruning_with_version(&admin_glob, &sf1, reader.trigram_index_version()));

        // 3. N-1 rolling-upgrade JSON compatibility: strip all new additive fields from serialized
        //    `SegmentFooter` JSON -> deserializes cleanly with `None`/`0` and never false-negatives!
        let mut footer_val = serde_json::to_value(reader.footer()).unwrap();
        if let Some(obj) = footer_val.as_object_mut() {
            obj.remove("trigram_index_version");
            obj.remove("seg_raw_filter_xxh3_64");
            if let Some(stripes) = obj.get_mut("stripes").and_then(|v| v.as_array_mut()) {
                for st in stripes {
                    if let Some(cols) = st.get_mut("columns").and_then(|v| v.as_object_mut()) {
                        for cm in cols.values_mut() {
                            if let Some(m) = cm.as_object_mut() {
                                m.remove("min_u64");
                                m.remove("max_u64");
                                m.remove("small_int_mask");
                                m.remove("null_count");
                            }
                        }
                    }
                }
            }
        }
        let legacy_footer: SegmentFooter = serde_json::from_value(footer_val).unwrap();
        assert_eq!(legacy_footer.trigram_index_version, 0);
        assert!(legacy_footer.stripes[0].columns["status_id"].min_u64.is_none());
        let status2 = CompiledFilter::compile(&FilterExpr::Compare {
            field: "status_id".into(),
            op: CmpOp::Eq,
            value: "2".into(),
        })
        .unwrap();
        assert!(stripe_column_zone_map_may_match(&legacy_footer.stripes[0], &status2));
        assert!(eval_stripe_pruning_with_version(&kw_cv, &sf0, legacy_footer.trigram_index_version));
    }

    /// Build a rich multi-stripe OCSF corpus exercising FSST (`process.cmd_line`), `MiniBlockDir`
    /// blooms, Dremel 1-level & 2-level nested arrays, `Ipv4`, `Int64`/`UInt64`/`Bool` zone maps
    /// + `small_int_mask` + `null_count`, `unmapped_tail` + shredded `unmapped.*`, `msg_eq_raw`,
    /// `uid_eq_id`, and multiple `source_type_id`s.
    fn build_t3_1_rich_ocsf_records(num_rows: usize) -> Vec<crate::types::OcsfRecord> {
        let base_ts = 1_788_000_000_000i64;
        let mut rng: u64 = 0xC0FF_EE42_9E37_79B9;
        let mut next_hex = |len: usize| -> String {
            let mut s = String::with_capacity(len);
            for _ in 0..len {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                s.push(char::from_digit((rng & 0xF) as u32, 16).unwrap());
            }
            s
        };
        let mut records = Vec::with_capacity(num_rows);
        for i in 0..num_rows {
            let stid = if i % 2 == 0 { 11u16 } else { 22u16 };
            let src_name = if stid == 11 {
                "windows_sysmon"
            } else {
                "crowdstrike_fdr"
            };
            let ts = base_ts + (i as i64) * 250;
            let id = crate::types::mint_uuidv8(ts, 1007, stid, (i + 1) as u64);
            let uid_str = if i % 5 == 0 {
                format!("custom-uid-{i}")
            } else {
                uuid::Uuid::from_bytes(id).hyphenated().to_string()
            };
            let raw_text = if i == num_rows / 2 {
                format!("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run row={i} secret=NeedleV3Token")
            } else {
                format!("sysmon process create host=wkstn-{:02} row={i} nonce={}", i % 16, next_hex(24))
            };
            let msg_text = if i % 4 == 0 {
                format!("different-summary-{i}")
            } else {
                raw_text.clone()
            };
            let cmd_line = format!(
                "powershell.exe -NoProfile -EncodedCommand {} --host=wkstn-{:02} --seq={i}",
                next_hex(96),
                i % 16
            );
            let mut unmapped = serde_json::Map::new();
            // Frequent vendor key (>= 64 rows -> auto-shredded!)
            if i % 3 == 0 {
                unmapped.insert("vendor_score".into(), json!((i as i64 % 40) - 10));
            }
            // Rare dynamic key (< 1% -> spills to `unmapped_tail`)
            unmapped.insert(format!("ephemeral_k_{i}"), json!(format!("val_{i}")));

            let mut payload_obj = serde_json::Map::new();
            payload_obj.insert("class_uid".into(), json!(1007));
            payload_obj.insert("category_uid".into(), json!(1));
            payload_obj.insert("activity_id".into(), json!(1));
            payload_obj.insert("status_id".into(), json!(if stid == 11 { 1 } else { 2 }));
            payload_obj.insert("severity_id".into(), json!((i % 5) as i64 + 1));
            if i % 7 != 0 {
                payload_obj.insert("is_alert".into(), json!(stid == 22));
            }
            payload_obj.insert("time".into(), json!(ts));
            payload_obj.insert(
                "metadata".into(),
                json!({ "uid": uid_str, "version": "1.10.0", "log_source": src_name }),
            );
            payload_obj.insert(
                "device".into(),
                json!({ "hostname": format!("wkstn-{:02}", i % 16), "ip": format!("10.10.{}.{}", stid, (i % 200) + 1) }),
            );
            payload_obj.insert(
                "src_endpoint".into(),
                json!({ "ip": format!("10.{}.{}.{}", stid, (i / 200) % 250, (i % 200) + 1), "port": if stid == 11 { 443 } else { 445 } }),
            );
            payload_obj.insert(
                "dst_endpoint".into(),
                json!({ "ip": format!("198.51.100.{}", (i % 60) + 1), "port": 8080 + (i % 10) }),
            );
            payload_obj.insert(
                "actor".into(),
                json!({ "user": { "name": format!("analyst_{:02}", i % 20) } }),
            );
            payload_obj.insert(
                "process".into(),
                json!({
                    "name": if i % 9 == 0 { "powershell.exe" } else { "svchost.exe" },
                    "pid": 1000u64 + (i as u64),
                    "cmd_line": cmd_line,
                    "file": {
                        "path": format!("C:\\Windows\\System32\\tool_{:02}.exe", i % 12),
                        "hashes": [
                            { "algorithm": "SHA-256", "value": next_hex(64) },
                            { "algorithm": "MD5", "value": next_hex(32) }
                        ]
                    }
                }),
            );
            payload_obj.insert(
                "enrichments".into(),
                json!([
                    { "name": "geo", "value": if stid == 11 { "US" } else { "DE" } },
                    { "name": "ioc", "provider": "misp", "value": format!("tag-{}", i % 15) }
                ]),
            );
            payload_obj.insert(
                "attacks".into(),
                json!([
                    {
                        "technique": { "uid": "T1059" },
                        "tactics": [
                            { "uid": "TA0002", "name": "Execution" },
                            { "uid": "TA0005", "name": "Defense Evasion" }
                        ]
                    }
                ]),
            );
            payload_obj.insert("raw_data".into(), json!(raw_text));
            payload_obj.insert("message".into(), json!(msg_text));
            payload_obj.insert("unmapped".into(), Value::Object(unmapped));

            let payload = Value::Object(payload_obj);
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            records.push(crate::types::OcsfRecord {
                id,
                event_time_ms: ts,
                ingest_time_ms: ts + 10,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: src_name.to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            });
        }
        records
    }

    #[test]
    fn t3_1_v2_vs_v3_full_ocsf_parity_col_zstd_dict_catalog_and_gear1() {
        use crate::query::filter_eval::{
            eval_stripe_pruning_with_version, stripe_column_zone_map_may_match, CompiledFilter,
        };
        use crate::storage::catalog::{rebuild_catalog_from_object_store, InMemorySegmentCatalog};
        use crate::storage::object_store::{
            CachedObjectSource, InMemoryObjectStore, ObjectStore, SimulatedS3Store,
        };
        use crate::storage::seg_v3::encode_v3_footer;
        use crate::storage::writer::{SegmentWriter, WriterConfig};
        use crate::types::{CmpOp, FilterExpr};

        let records = build_t3_1_rich_ocsf_records(1_600);
        let mut parser_revs = BTreeMap::new();
        parser_revs.insert(11u16, "v4:11223344".to_string());
        parser_revs.insert(22u16, "builtin:aabbccdd".to_string());
        let prov = vec![EnrichmentProvenanceEntry {
            feed_id: "ipinfo_lite".into(),
            snapshot_sha256: "b".repeat(64),
            revision: "2026-12-06".into(),
            enriched_at_ms: 1_788_000_000_000,
        }];

        let base_cfg = WriterConfig {
            segment_id: "seg-t31-parity".into(),
            tenant_id: "tenant-t31".into(),
            stripe_rows: 400, // 4 multi-mini-block stripes!
            mini_block_rows: 256,
            enrichment_provenance: prov,
            parser_revisions: parser_revs,
            ..WriterConfig::default()
        };
        let (v2_bytes, v2_meta) =
            SegmentWriter::write_to_vec(records.clone(), base_cfg.clone().with_format_version(2))
                .unwrap();
        let (v3_bytes, v3_meta) =
            SegmentWriter::write_to_vec(records.clone(), base_cfg.with_format_version(3)).unwrap();

        assert_eq!(v2_meta.row_count, v3_meta.row_count);
        assert_eq!(v2_meta.stripe_count, v3_meta.stripe_count);
        assert_eq!(v3_meta.stripe_count, 4);
        assert_eq!(v2_meta.source_type_ids, v3_meta.source_type_ids);
        assert_eq!(v2_meta.source_type_counts, v3_meta.source_type_counts);
        assert_eq!(v2_meta.source_type_names, v3_meta.source_type_names);
        assert_eq!(
            v3_meta.section_bytes.values().sum::<u64>(),
            v3_meta.segment_file_bytes
        );

        let r2 = SegmentReader::open_header(Arc::new(MemoryByteReader::new(v2_bytes))).unwrap();
        let r3 = SegmentReader::open_header(Arc::new(MemoryByteReader::new(v3_bytes.clone())))
            .unwrap();
        r2.verify_checksum().unwrap();
        r3.verify_checksum().unwrap();
        assert_eq!(r2.footer().format_version, 2);
        assert_eq!(r3.footer().format_version, 3);
        assert_eq!(r3.trigram_index_version(), 2);
        assert_eq!(r2.parser_revisions(), r3.parser_revisions());
        assert_eq!(r2.enrichment_provenance(), r3.enrichment_provenance());
        assert_eq!(r2.scalar_columns(), r3.scalar_columns());
        assert_eq!(r2.array_paths(), r3.array_paths());
        assert_eq!(r2.shredded_unmapped_paths(), r3.shredded_unmapped_paths());
        assert_eq!(r2.col_dtype_masks(), r3.col_dtype_masks());
        assert_eq!(r2.array_leaf_dtype_masks(), r3.array_leaf_dtype_masks());

        // `id_filter_bytes` freed immediately on v3 while live `FuseFilter`s are populated!
        assert!(r3.footer().id_filter_bytes.is_empty());
        assert!(r3.footer().stripes.iter().all(|s| s.id_filter_bytes.is_empty()));
        assert!(r3
            .footer()
            .stripes
            .iter()
            .all(|s| s.mini_blocks.iter().all(|mb| mb.id_filter_bytes.is_empty())));
        assert!(r3.estimated_heap_bytes() > 0);
        // Multi-source + multi-stripe => per-stripe BinaryFuse16 ID filters are live!
        for si in 0..r3.stripe_count() as usize {
            assert_eq!(r2.has_stripe_id_filter(si), r3.has_stripe_id_filter(si));
            assert!(r3.has_stripe_id_filter(si));
        }

        // 1. 1:1 parity on every stripe across all reader APIs.
        let cols = [
            "process.cmd_line",
            "message",
            "raw_data",
            "metadata.uid",
            "status_id",
            "src_endpoint.ip",
            "src_endpoint.port",
            "is_alert",
            "unmapped.vendor_score",
            UNMAPPED_TAIL_COLUMN,
        ];
        for s_idx in 0..r3.stripe_count() {
            r3.verify_stripe_checksum(s_idx).unwrap();

            // `read_stripe_columns`
            let b2 = r2.read_stripe_columns(s_idx, &cols).unwrap();
            let b3 = r3.read_stripe_columns(s_idx, &cols).unwrap();
            assert_eq!(b2.row_count, b3.row_count);
            for &c in &cols {
                assert_eq!(b2.columns[c], b3.columns[c], "stripe {s_idx} col `{c}` mismatch");
            }

            // `read_stripe_columns_for_rows`
            let sel = [0u32, 7, 128, 255, 256, 399];
            let s2 = r2.read_stripe_columns_for_rows(s_idx, &cols, &sel).unwrap();
            let s3 = r3.read_stripe_columns_for_rows(s_idx, &cols, &sel).unwrap();
            for &r in &sel {
                if (r as usize) < b3.row_count {
                    for &c in &cols {
                        assert_eq!(s2.get_str(c, r as usize), s3.get_str(c, r as usize));
                    }
                }
            }

            // `read_stripe_byte_view`
            let bv2 = r2
                .read_stripe_byte_view(s_idx, "process.cmd_line")
                .unwrap()
                .expect("FSST ByteView on v2");
            let bv3 = r3
                .read_stripe_byte_view(s_idx, "process.cmd_line")
                .unwrap()
                .expect("FSST ByteView on v3");
            assert_eq!(bv2.0, bv3.0);
            assert_eq!(bv2.1.len(), bv3.1.len());
            for row in 0..bv3.1.len() {
                assert_eq!(bv2.1.get(row), bv3.1.get(row));
            }

            // `read_array_struct_columns` (1-level + 2-level nested arrays)
            for (arr, child) in [
                ("enrichments", "provider"),
                ("process.file.hashes", "value"),
                ("attacks[].tactics", "name"),
            ] {
                let a2 = r2.read_array_struct_columns(s_idx, arr, &[child]).unwrap();
                let a3 = r3.read_array_struct_columns(s_idx, arr, &[child]).unwrap();
                assert_eq!(a2.level_offsets, a3.level_offsets);
                assert_eq!(a2.columns[child], a3.columns[child]);
            }

            // `read_stripe_filters` + v2 trigram pruning + zone maps
            let f2 = r2.read_stripe_filters(s_idx).unwrap();
            let f3 = r3.read_stripe_filters(s_idx).unwrap();
            let kw = CompiledFilter::compile(&FilterExpr::Keyword("CurrentVersion".into())).unwrap();
            assert_eq!(
                eval_stripe_pruning_with_version(&kw, &f2, r2.trigram_index_version()),
                eval_stripe_pruning_with_version(&kw, &f3, r3.trigram_index_version())
            );

            for (field, op, val) in [
                ("status_id", CmpOp::Eq, "2"),
                ("src_endpoint.port", CmpOp::Eq, "445"),
                ("src_endpoint.ip", CmpOp::Eq, "10.11.0.0/16"),
                ("unmapped.vendor_score", CmpOp::Lt, "0"),
                ("is_alert", CmpOp::Eq, "true"),
            ] {
                let cf = CompiledFilter::compile(&FilterExpr::Compare {
                    field: field.into(),
                    op,
                    value: val.into(),
                })
                .unwrap();
                assert_eq!(
                    stripe_column_zone_map_may_match(r2.stripe_dir(s_idx).unwrap(), &cf),
                    stripe_column_zone_map_may_match(r3.stripe_dir(s_idx).unwrap(), &cf),
                    "zone map parity mismatch on stripe {s_idx} for {field}={val}"
                );
            }
        }

        // 2. Segment-level BinaryFuse16 raw token filter parity!
        let present_needle = CompiledFilter::compile(&FilterExpr::Compare {
            field: "raw_data".into(),
            op: CmpOp::Contains,
            value: "NeedleV3Token".into(),
        })
        .unwrap();
        let absent_needle = CompiledFilter::compile(&FilterExpr::Compare {
            field: "src_endpoint.ip".into(),
            op: CmpOp::Eq,
            value: "203.0.113.249".into(),
        })
        .unwrap();
        assert!(r3.segment_raw_filter_may_match(&present_needle));
        assert!(!r3.segment_raw_filter_may_match(&absent_needle));
        assert_eq!(
            r2.segment_raw_filter_may_match(&absent_needle),
            r3.segment_raw_filter_may_match(&absent_needle)
        );

        // 3. `fetch_raw_event_by_id` lossless reconstruction parity across stripes & absent ID!
        for idx in [0usize, 1, 255, 256, 799, 800, 1_599] {
            let rec = &records[idx];
            assert!(r3.may_contain_id(&rec.id));
            let (st2, v2_doc) = r2.fetch_raw_event_by_id(&rec.id).unwrap().unwrap();
            let (st3, v3_doc) = r3.fetch_raw_event_by_id(&rec.id).unwrap().unwrap();
            assert_eq!(st2, st3);
            assert_eq!(v2_doc, v3_doc);
            assert_eq!(v3_doc, rec.payload);
        }
        let absent_id = crate::types::mint_uuidv8(1_788_000_000_000, 1007, 11, 999_999_999);
        assert!(r3.fetch_raw_event_by_id(&absent_id).unwrap().is_none());

        // 4. Remote `SegmentReader::open_source` opens v3 in 1 tail-GET AND `rebuild_catalog_from_object_store` works!
        let inner = Arc::new(InMemoryObjectStore::new());
        // The rebuild reads only names in the writers' own layout (#10862).
        let obj_key =
            "tenant=tenant-t31/day=2026-12-06/class=1007/seg_01JEDZ0000000000000000T31A_c1007.seg";
        let obj_meta = inner.put(obj_key, &v3_bytes).unwrap();
        let sim_s3 =
            Arc::new(SimulatedS3Store::new(inner.clone(), Duration::ZERO).with_real_sleep(false));
        let src: Arc<dyn crate::storage::object_store::SegmentByteSource> =
            Arc::new(CachedObjectSource::from_meta(sim_s3.clone(), None, obj_meta));
        let remote_r3 = SegmentReader::open_source(src).unwrap();
        assert_eq!(
            sim_s3.range_gets(),
            1,
            "v3 SegmentReader::open_source must read footer + blob arena in 1 single tail-GET"
        );
        assert_eq!(remote_r3.footer().format_version, 3);
        assert_eq!(remote_r3.meta().row_count, 1_600);

        let catalog = InMemorySegmentCatalog::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let report = rt
            .block_on(rebuild_catalog_from_object_store(
                &catalog,
                inner.as_ref(),
                "",
                false,
            ))
            .unwrap();
        assert_eq!(report.seg_rebuilt, 1);
        assert!(report.errors.is_empty(), "catalog rebuild errors: {:?}", report.errors);

        // 5. Full Gear-1 query parity between v2 and v3 (scan + stats)!
        let r2_arc = Arc::new(r2);
        let r3_arc = Arc::new(r3);
        let scan_plan = crate::query::npl::parse_and_optimize(
            "status_id=2 process.name=\"powershell.exe\" | table device.hostname, process.cmd_line, status_id | head 100",
        )
        .unwrap();
        let (g1_v2, _) = crate::query::gear1::execute_gear1_scan(
            &scan_plan,
            std::slice::from_ref(&r2_arc),
            &crate::types::RbacScope::unrestricted(),
        )
        .unwrap();
        let (g1_v3, _) = crate::query::gear1::execute_gear1_scan(
            &scan_plan,
            std::slice::from_ref(&r3_arc),
            &crate::types::RbacScope::unrestricted(),
        )
        .unwrap();
        assert_eq!(g1_v2.rows.len(), g1_v3.rows.len());
        assert!(!g1_v3.rows.is_empty());
        assert_eq!(g1_v2.rows, g1_v3.rows);

        // 6. Verify `col_zstd_dict` + `stripe.zstd_dict` round-trip through v3 binary blob arena!
        let mut dict_sample = Vec::new();
        for i in 0..32 {
            dict_sample.extend_from_slice(
                format!("powershell.exe -NoP -Enc AAAA{i:04} --arg=shared_dict_pattern_{i}\n")
                    .as_bytes(),
            );
        }
        let col_dict_raw = zstd::dict::from_continuous(&dict_sample, &[64; 16], 1024)
            .unwrap_or_else(|_| dict_sample[..256].to_vec());
        let col_dict_comp = {
            use std::io::Write;
            let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
            enc.write_all(&col_dict_raw).unwrap();
            enc.finish().unwrap()
        };
        let mut cdict_enc = zstd::bulk::Compressor::with_dictionary(3, &col_dict_raw).unwrap();
        let test_strs: Vec<String> = (0..8)
            .map(|i| format!("powershell.exe -NoP -Enc AAAA{i:04} --arg=shared_dict_pattern_{i}"))
            .collect();
        let test_str_refs: Vec<&str> = test_strs.iter().map(String::as_str).collect();
        let raw_plain = encode_plain_strings_raw(&test_str_refs);
        let chunk_comp = cdict_enc.compress(&raw_plain).unwrap();

        let mut buf = Vec::new();
        buf.extend_from_slice(&SEGMENT_MAGIC);
        buf.extend_from_slice(&crate::storage::SEGMENT_FORMAT_VERSION_V3.to_le_bytes());
        let data_off = buf.len() as u64;
        buf.extend_from_slice(&chunk_comp);
        let data_len = chunk_comp.len() as u32;
        let mut s_cols = BTreeMap::new();
        s_cols.insert(
            "process.cmd_line".into(),
            ColumnChunkMeta {
                codec: ColumnCodec::ZstdStrings,
                dtype: ColumnDtype::String,
                offset: data_off,
                len: data_len,
                uncompressed_len: raw_plain.len() as u32,
                has_msg_eq_raw: false,
                has_uid_eq_id: false,
                has_time_eq_event_time: false,
                is_polymorphic: false,
                mini_chunks: vec![crate::storage::writer::MiniChunkMeta {
                    codec: ColumnCodec::ZstdStrings,
                    offset: data_off,
                    len: data_len,
                    uncompressed_len: raw_plain.len() as u32,
                    row_count: 8,
                    uses_stripe_dict: true,
                    xxh3_64: Some(xxhash_rust::xxh3::xxh3_64(&chunk_comp)),
                }],
                fsst_sym_table: Vec::new(),
                col_zstd_dict: col_dict_comp,
                is_super_chunked: false,
                xxh3_64: None,
                min_u64: None,
                max_u64: None,
                small_int_mask: None,
                null_count: None,
                ref_columns: Vec::new(),
            },
        );
        let v3_dict_footer = SegmentFooter {
            format_version: crate::storage::SEGMENT_FORMAT_VERSION_V3,
            meta: SegmentMeta {
                segment_id: "seg-v3-coldict".into(),
                path: "".into(),
                tenant_id: "t1".into(),
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                min_event_time_ms: 1000,
                max_event_time_ms: 1007,
                row_count: 8,
                stripe_count: 1,
                raw_wire_bytes: 512,
                segment_file_bytes: 0,
                source_type_ids: vec![1],
                section_bytes: BTreeMap::new(),
                enrichment_provenance: Vec::new(),
                source_type_counts: BTreeMap::new(),
                source_type_names: BTreeMap::new(),
            },
            ocsf_version: OcsfVersion::V1_10,
            class_uid: 1007,
            source_type_ranges: Vec::new(),
            stripes: vec![StripeDirectory {
                stripe_idx: 0,
                row_start: 0,
                row_count: 8,
                min_event_time_ms: 1000,
                max_event_time_ms: 1007,
                source_type_ids: vec![1],
                data_offset: data_off,
                data_len,
                compact_offset: data_off,
                compact_len: data_len,
                zstd_dict_offset: 0,
                zstd_dict_len: 0,
                zstd_dict_uncomp_len: 0,
                mini_blocks: Vec::new(),
                super_blocks: Vec::new(),
                id_ranges: Vec::new(),
                id_filter_bytes: Vec::new(),
                columns: s_cols,
                arrays: BTreeMap::new(),
                filter_offset: data_off,
                filter_len: 0,
                xxh3_64: None,
                filter_xxh3_64: None,
            }],
            all_scalar_columns: vec!["process.cmd_line".into()],
            all_array_paths: Vec::new(),
            shredded_unmapped_paths: Vec::new(),
            raw_ocsf_chunks: Vec::new(),
            id_filter_bytes: Vec::new(),
            seg_raw_filter_offset: 0,
            seg_raw_filter_len: 0,
            seg_raw_filter_xxh3_64: None,
            trigram_index_version: 2,
            stripe_checksums_xxh3: Vec::new(),
            parser_revisions: BTreeMap::new(),
            writer_revision: crate::storage::SEG3_WRITER_REVISION,
            min_reader_revision: crate::storage::SEG3_MIN_READER_REVISION,
            footer_xxh3: None,
        };
        let env = encode_v3_footer(&v3_dict_footer, 6).unwrap();
        let f_off = buf.len() as u64;
        buf.extend_from_slice(&env);
        let mut tr = Vec::with_capacity(SEGMENT_TRAILER_LEN);
        tr.extend_from_slice(&f_off.to_le_bytes());
        tr.extend_from_slice(&(env.len() as u32).to_le_bytes());
        let mut hasher = Sha256Hasher::new();
        hasher.update(&buf);
        hasher.update(&tr);
        let sha = hasher.finalize();
        buf.extend_from_slice(&tr);
        buf.extend_from_slice(&sha);
        buf.extend_from_slice(&SEGMENT_MAGIC);

        let dict_rdr = SegmentReader::open_header(Arc::new(MemoryByteReader::new(buf))).unwrap();
        dict_rdr.verify_checksum().unwrap();
        let batch = dict_rdr
            .read_stripe_columns(0, &["process.cmd_line"])
            .unwrap();
        for (i, expected) in test_strs.iter().enumerate() {
            assert_eq!(batch.get_str("process.cmd_line", i), expected.as_str());
        }
        assert!(dict_rdr.cached_col_zstd_dict(0, "process.cmd_line").is_some());
    }

    #[test]
    fn t3_1_v3_footer_wire_size_and_open_header_latency_proof() {
        use crate::storage::writer::{SegmentWriter, WriterConfig};

        // 12 stripes x 512 rows = 6,144 rows, 2 source types -> populates per-stripe FSST symbol
        // tables, MiniBlockDir blooms, per-stripe BinaryFuse16, and rich OCSF columns!
        let records = build_t3_1_rich_ocsf_records(6_144);
        let cfg = WriterConfig {
            segment_id: "seg-t31-perf-proof".into(),
            tenant_id: "tenant-perf".into(),
            stripe_rows: 512,
            mini_block_rows: 256,
            ..WriterConfig::default()
        };
        let (v2_bytes, _) =
            SegmentWriter::write_to_vec(records.clone(), cfg.clone().with_format_version(2))
                .unwrap();
        let (v3_bytes, _) =
            SegmentWriter::write_to_vec(records, cfg.with_format_version(3)).unwrap();

        let trailer_footer_len = |seg: &[u8]| -> (u64, u32) {
            let tr = &seg[seg.len() - SEGMENT_TRAILER_LEN..];
            (
                u64::from_le_bytes(tr[0..8].try_into().unwrap()),
                u32::from_le_bytes(tr[8..12].try_into().unwrap()),
            )
        };
        let (v2_off, v2_flen) = trailer_footer_len(&v2_bytes);
        let (v3_off, v3_flen) = trailer_footer_len(&v3_bytes);
        // Data & filter sections before the footer are byte-for-byte identical!
        assert_eq!(v2_off, v3_off);

        let v2_json_raw = zstd_decode_stream_bounded(
            &v2_bytes[v2_off as usize..(v2_off as usize + v2_flen as usize)],
            MAX_DECOMPRESSED_CHUNK_BYTES,
        )
        .unwrap();
        let v3_hdr = crate::storage::seg_v3::parse_v3_header(
            &v3_bytes[v3_off as usize..(v3_off as usize + v3_flen as usize)],
        )
        .unwrap();
        let v3_uncomp_total =
            v3_hdr.blob_arena_uncompressed_len + v3_hdr.footer_body_uncompressed_len;

        // Benchmark `open_header` over 25 iterations (reusing immutable readers so we measure true
        // footer decode + FuseFilter hydration without cloning the full multi-MiB segment bytes).
        const ITERS: u32 = 25;
        let v2_mem: Arc<dyn ByteRangeReader> = Arc::new(MemoryByteReader::new(v2_bytes.clone()));
        let v3_mem: Arc<dyn ByteRangeReader> = Arc::new(MemoryByteReader::new(v3_bytes.clone()));

        // Warm-up pass
        let _ = SegmentReader::open_header(Arc::clone(&v2_mem)).unwrap();
        let _ = SegmentReader::open_header(Arc::clone(&v3_mem)).unwrap();

        let t2_start = Instant::now();
        for _ in 0..ITERS {
            let r = SegmentReader::open_header(Arc::clone(&v2_mem)).unwrap();
            std::hint::black_box(r.stripe_count());
        }
        let v2_elapsed = t2_start.elapsed();

        let t3_start = Instant::now();
        for _ in 0..ITERS {
            let r = SegmentReader::open_header(Arc::clone(&v3_mem)).unwrap();
            std::hint::black_box(r.stripe_count());
        }
        let v3_elapsed = t3_start.elapsed();

        let v3_dir = crate::storage::seg_v3::decode_v3_directory(
            &v3_bytes[v3_off as usize..(v3_off as usize + v3_flen as usize)],
        )
        .unwrap();
        let r2 = SegmentReader::open_header(Arc::new(MemoryByteReader::new(v2_bytes))).unwrap();
        let r3 = SegmentReader::open_header(Arc::new(MemoryByteReader::new(v3_bytes))).unwrap();

        eprintln!(
            "[T3.1 proof] v2 footer wire={} B (uncomp={} B), v3 footer wire={} B (arena={} B + body={} B = {} B uncomp, {:.2}x smaller wire, {:.2}x smaller uncomp) | open_header ({ITERS}x): v2={:?}, v3={:?} ({:.2}x faster) | SegV3Directory={} B vs reader heap v2={} B v3={} B",
            v2_flen,
            v2_json_raw.len(),
            v3_flen,
            v3_hdr.blob_arena_uncompressed_len,
            v3_hdr.footer_body_uncompressed_len,
            v3_uncomp_total,
            v2_flen as f64 / v3_flen as f64,
            v2_json_raw.len() as f64 / v3_uncomp_total as f64,
            v2_elapsed,
            v3_elapsed,
            v2_elapsed.as_secs_f64() / v3_elapsed.as_secs_f64().max(1e-9),
            v3_dir.estimated_heap_bytes(),
            r2.estimated_heap_bytes(),
            r3.estimated_heap_bytes(),
        );

        assert!(
            v3_flen < v2_flen,
            "v3 compressed footer ({v3_flen} B) must be smaller than v2 ({v2_flen} B)"
        );
        assert!(
            (v3_uncomp_total as usize) * 3 < v2_json_raw.len(),
            "v3 uncompressed footprint ({v3_uncomp_total} B) must be >3x smaller than v2 JSON ({} B)",
            v2_json_raw.len()
        );
        assert!(
            v3_elapsed < v2_elapsed,
            "v3 open_header ({v3_elapsed:?}) must be faster than v2 ({v2_elapsed:?})"
        );
        assert!(
            v3_dir.estimated_heap_bytes() < r3.estimated_heap_bytes(),
            "compact flat SegV3Directory ({} B) must be smaller than hydrated SegmentReader ({} B)",
            v3_dir.estimated_heap_bytes(),
            r3.estimated_heap_bytes()
        );
    }

    #[test]
    fn t3_1_v3_end_to_end_corrupt_and_newer_format_rejection() {
        use crate::storage::seg_v3::{SEG3_FOOTER_MAGIC, SEG3_HEADER_LEN};
        use crate::storage::writer::{SegmentWriter, WriterConfig};

        let records = build_t3_1_rich_ocsf_records(64);
        let (v3_bytes, _) = SegmentWriter::write_to_vec(
            records,
            WriterConfig {
                segment_id: "seg-t31-corrupt".into(),
                ..WriterConfig::default()
            }
            .with_format_version(3),
        )
        .unwrap();

        let tr = &v3_bytes[v3_bytes.len() - SEGMENT_TRAILER_LEN..];
        let f_off = u64::from_le_bytes(tr[0..8].try_into().unwrap()) as usize;
        let f_len = u32::from_le_bytes(tr[8..12].try_into().unwrap()) as usize;

        let wrap_v3_tail = |env: &[u8]| -> Vec<u8> {
            let mut buf = v3_bytes[..f_off].to_vec();
            let off = buf.len() as u64;
            buf.extend_from_slice(env);
            let mut trailer = Vec::with_capacity(SEGMENT_TRAILER_LEN);
            trailer.extend_from_slice(&off.to_le_bytes());
            trailer.extend_from_slice(&(env.len() as u32).to_le_bytes());
            let mut hasher = Sha256Hasher::new();
            hasher.update(&buf);
            hasher.update(&trailer);
            let sha = hasher.finalize();
            buf.extend_from_slice(&trailer);
            buf.extend_from_slice(&sha);
            buf.extend_from_slice(&SEGMENT_MAGIC);
            buf
        };

        // 1. Truncated v3 trailer -> Corrupt.
        assert!(matches!(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(
                v3_bytes[..v3_bytes.len() - 10].to_vec()
            ))),
            Err(StorageError::Corrupt { .. } | StorageError::InvalidMagic { .. })
        ));

        // 2. Truncated v3 envelope inside valid trailer -> Corrupt.
        let trunc_env = wrap_v3_tail(&v3_bytes[f_off..f_off + 20]);
        assert!(matches!(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(trunc_env))),
            Err(StorageError::Corrupt { .. })
        ));

        // 3. Flipped bit in header, blob arena, AND footer body -> Corrupt.
        for rel in [4usize, 56, SEG3_HEADER_LEN, f_len - 1] {
            let mut mutated = v3_bytes.clone();
            mutated[f_off + rel] ^= 0x80;
            assert!(
                matches!(
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(mutated))),
                    Err(StorageError::Corrupt { .. })
                ),
                "bit flip at footer+{rel} must fail with Corrupt"
            );
        }

        // 4. Future format_version=99 and future min_reader_revision=99 in SEG3 header -> NewerFormat.
        let build_raw_seg3_header = |ver: u32, min_rev: u32| -> Vec<u8> {
            let arena_h = xxhash_rust::xxh3::xxh3_64_with_seed(&[], 0x5345_4733_4152_4E31);
            let body_h = xxhash_rust::xxh3::xxh3_64_with_seed(&[], 0x5345_4733_424F_4431);
            let mut env = Vec::with_capacity(SEG3_HEADER_LEN);
            env.extend_from_slice(&SEG3_FOOTER_MAGIC);
            env.extend_from_slice(&ver.to_le_bytes());
            env.extend_from_slice(&min_rev.to_le_bytes());
            env.extend_from_slice(&min_rev.to_le_bytes());
            env.extend_from_slice(&0u32.to_le_bytes()); // flags
            env.extend_from_slice(&0u32.to_le_bytes()); // arena stored
            env.extend_from_slice(&0u32.to_le_bytes()); // arena uncomp
            env.extend_from_slice(&arena_h.to_le_bytes());
            env.extend_from_slice(&0u32.to_le_bytes()); // body stored
            env.extend_from_slice(&0u32.to_le_bytes()); // body uncomp
            env.extend_from_slice(&body_h.to_le_bytes());
            let hdr_h = xxhash_rust::xxh3::xxh3_64_with_seed(&env[..52], 0x5345_4733_4844_5231);
            env.extend_from_slice(&hdr_h.to_le_bytes());
            env
        };

        let future_ver_seg = wrap_v3_tail(&build_raw_seg3_header(99, 1));
        assert!(matches!(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(future_ver_seg))),
            Err(StorageError::NewerFormat { found: 99, .. })
        ));
        let future_rev_seg = wrap_v3_tail(&build_raw_seg3_header(3, 99));
        assert!(matches!(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(future_rev_seg))),
            Err(StorageError::NewerFormat { found: 99, .. })
        ));

        // 5. Tampered `stripe.row_count = u32::MAX` inside valid-checksum v3 envelope -> caught by `validate_footer_row_layout`!
        let mut bad_footer =
            crate::storage::seg_v3::decode_v3_footer(&v3_bytes[f_off..f_off + f_len]).unwrap();
        bad_footer.stripes[0].row_count = u32::MAX;
        let bad_env = crate::storage::seg_v3::encode_v3_footer(&bad_footer, 3).unwrap();
        let bad_seg = wrap_v3_tail(&bad_env);
        assert!(matches!(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bad_seg))),
            Err(StorageError::Corrupt { .. })
        ));

        // 6. P1-2: 0-stripe crafted `.seg` v3 with `meta.row_count = 1_000_000_000` (and with
        //    `meta.row_count = 0`, or with non-empty `raw_ocsf_chunks`) MUST fail with `Corrupt`!
        let base_footer =
            crate::storage::seg_v3::decode_v3_footer(&v3_bytes[f_off..f_off + f_len]).unwrap();
        {
            let mut zero_stripe_huge = base_footer.clone();
            zero_stripe_huge.stripes.clear();
            zero_stripe_huge.raw_ocsf_chunks.clear();
            zero_stripe_huge.meta.stripe_count = 0;
            zero_stripe_huge.meta.row_count = 1_000_000_000;
            let env = crate::storage::seg_v3::encode_v3_footer(&zero_stripe_huge, 3).unwrap();
            assert!(
                matches!(
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(wrap_v3_tail(&env)))),
                    Err(StorageError::Corrupt { .. })
                ),
                "0-stripe v3 footer claiming 1B rows must be rejected with Corrupt"
            );

            // Even with a dummy raw_ocsf_chunks entry, v3 MUST unconditionally require stripes.
            zero_stripe_huge.raw_ocsf_chunks.push(crate::storage::RawOcsfChunkMeta {
                chunk_idx: 0,
                min_id: [0u8; 16],
                max_id: [1u8; 16],
                file_offset: 12,
                compressed_len: 10,
                uncompressed_len: 10,
                row_count: 1,
            });
            let env_with_raw =
                crate::storage::seg_v3::encode_v3_footer(&zero_stripe_huge, 3).unwrap();
            assert!(
                matches!(
                    SegmentReader::open_header(Arc::new(MemoryByteReader::new(wrap_v3_tail(
                        &env_with_raw
                    )))),
                    Err(StorageError::Corrupt { .. })
                ),
                "0-stripe v3 footer with raw_ocsf_chunks must still be rejected with Corrupt"
            );

            // 0-stripe v3 footer with meta.row_count = 0 is also rejected.
            let mut zero_stripe_zero_rows = base_footer.clone();
            zero_stripe_zero_rows.stripes.clear();
            zero_stripe_zero_rows.raw_ocsf_chunks.clear();
            zero_stripe_zero_rows.meta.stripe_count = 0;
            zero_stripe_zero_rows.meta.row_count = 0;
            let env_zero =
                crate::storage::seg_v3::encode_v3_footer(&zero_stripe_zero_rows, 3).unwrap();
            assert!(matches!(
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(wrap_v3_tail(
                    &env_zero
                )))),
                Err(StorageError::Corrupt { .. })
            ));
        }

        // 7. P1-2: mismatched `stripe_idx` or `meta.stripe_count` MUST fail with `Corrupt`!
        {
            let mut bad_idx = base_footer.clone();
            bad_idx.stripes[0].stripe_idx = 7;
            let env_idx = crate::storage::seg_v3::encode_v3_footer(&bad_idx, 3).unwrap();
            assert!(matches!(
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(wrap_v3_tail(&env_idx)))),
                Err(StorageError::Corrupt { .. })
            ));

            let mut bad_count = base_footer;
            bad_count.meta.stripe_count = bad_count.stripes.len() as u32 + 3;
            let env_cnt = crate::storage::seg_v3::encode_v3_footer(&bad_count, 3).unwrap();
            assert!(matches!(
                SegmentReader::open_header(Arc::new(MemoryByteReader::new(wrap_v3_tail(&env_cnt)))),
                Err(StorageError::Corrupt { .. })
            ));
        }
    }

    #[test]
    fn t3_bounded_ram_enrichment_provenance_compaction_and_heap_accounting() {
        use crate::storage::{
            compact_enrichment_provenance, MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS,
        };
        use crate::types::EnrichmentProvenanceEntry;

        // 1. 5,000 `prevalence` live-rN revisions + 2 distinct feeds collapse to 3 entries
        // keeping the newest revision per feed in first-seen order.
        let mut entries = Vec::with_capacity(5_002);
        entries.push(EnrichmentProvenanceEntry {
            feed_id: "geoip".into(),
            revision: "2026-12-01".into(),
            snapshot_sha256: "aaa".into(),
            enriched_at_ms: 100,
        });
        for r in 1..=5_000u64 {
            entries.push(EnrichmentProvenanceEntry {
                feed_id: "prevalence".into(),
                revision: format!("live-r{r}"),
                snapshot_sha256: format!("sha-{r}"),
                enriched_at_ms: 1_000 + r as i64,
            });
        }
        entries.push(EnrichmentProvenanceEntry {
            feed_id: "ioc".into(),
            revision: "v2".into(),
            snapshot_sha256: "bbb".into(),
            enriched_at_ms: 200,
        });
        let compacted = compact_enrichment_provenance(entries);
        assert_eq!(compacted.len(), 3);
        assert_eq!(compacted[0].feed_id, "geoip");
        assert_eq!(compacted[1].feed_id, "prevalence");
        assert_eq!(compacted[1].revision, "live-r5000");
        assert_eq!(compacted[1].enriched_at_ms, 6_000);
        assert_eq!(compacted[2].feed_id, "ioc");

        // 2. Distinct feeds beyond MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS cap cleanly to 256 newest.
        let many: Vec<EnrichmentProvenanceEntry> = (0..(MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS + 40))
            .map(|i| EnrichmentProvenanceEntry {
                feed_id: format!("feed-{i:04}"),
                revision: "r1".into(),
                snapshot_sha256: "s".into(),
                enriched_at_ms: i as i64,
            })
            .collect();
        let capped = compact_enrichment_provenance(many);
        assert_eq!(capped.len(), MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS);
        // Keeps the 256 newest (`40..=295`) in preserved first-seen order.
        assert_eq!(capped[0].enriched_at_ms, 40);
        assert_eq!(
            capped.last().unwrap().enriched_at_ms,
            (MAX_COMPACT_ENRICHMENT_PROVENANCE_FEEDS + 39) as i64
        );

        // 3. SegmentWriter compacts duplicate enrichment_provenance entries BEFORE writing AND
        // SegmentReader::open_header compacts pre-existing bloated v2 footers on read!
        let rec = OcsfRecord {
            id: [7u8; 16],
            event_time_ms: 1_767_500_000_000,
            ingest_time_ms: 1_767_500_000_000,
            class_uid: 4001,
            ocsf_version: OcsfVersion::V1_8,
            source_type_id: 1,
            source_type: "zeek_conn".into(),
            payload: serde_json::json!({
                "class_uid": 4001,
                "category_uid": 4,
                "device": { "hostname": "h1" }
            }),
            wire_bytes: 80,
            matched_rule_ids: Vec::new(),
        };
        let mut bloated_prov = Vec::with_capacity(6_000);
        for r in 1..=6_000u64 {
            bloated_prov.push(EnrichmentProvenanceEntry {
                feed_id: "prevalence".into(),
                revision: format!("live-r{r}"),
                snapshot_sha256: format!("hash-{r:064}"),
                enriched_at_ms: 10_000 + r as i64,
            });
        }
        let cfg = WriterConfig {
            segment_id: "seg_prov_compact".into(),
            enrichment_provenance: bloated_prov.clone(),
            ..Default::default()
        };
        let (seg_bytes, written_meta) = SegmentWriter::write_to_vec(vec![rec], cfg).unwrap();
        assert_eq!(
            written_meta.enrichment_provenance.len(),
            1,
            "SegmentWriter must compact enrichment_provenance before serializing footer"
        );
        assert_eq!(written_meta.enrichment_provenance[0].revision, "live-r6000");

        // Now craft a pre-fix legacy v2 segment footer containing 6,000 raw provenance entries
        // and prove `SegmentReader::open_header` compacts it immediately on read!
        let clean_reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes))).unwrap();
        let mut legacy_footer = clean_reader.footer().clone();
        legacy_footer.format_version = SEGMENT_FORMAT_VERSION;
        legacy_footer.meta.enrichment_provenance = bloated_prov;
        legacy_footer.footer_xxh3 = None;
        let json_bytes = serde_json::to_vec(&legacy_footer).unwrap();
        let comp = zstd::bulk::compress(&json_bytes, 1).unwrap();
        let mut legacy_file = Vec::new();
        legacy_file.extend_from_slice(&crate::storage::SEGMENT_MAGIC);
        legacy_file.extend_from_slice(&crate::storage::SEGMENT_FORMAT_VERSION.to_le_bytes());
        let footer_offset = legacy_file.len() as u64;
        legacy_file.extend_from_slice(&comp);
        legacy_file.extend_from_slice(&footer_offset.to_le_bytes());
        legacy_file.extend_from_slice(&(comp.len() as u32).to_le_bytes());
        legacy_file.extend_from_slice(&[0u8; 32]);
        legacy_file.extend_from_slice(&crate::storage::SEGMENT_MAGIC);

        let opened =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(legacy_file))).unwrap();
        assert_eq!(
            opened.meta().enrichment_provenance.len(),
            1,
            "SegmentReader::open_header must compact pre-existing bloated v2 enrichment_provenance on read"
        );
        assert_eq!(opened.meta().enrichment_provenance[0].revision, "live-r6000");

        // 4. `estimate_segment_reader_heap_bytes` MUST account for `enrichment_provenance`,
        // `source_type_names`, and `parser_revisions` (not ignore them like before!).
        let empty_masks: HashMap<String, u8> = HashMap::new();
        let empty_arr_masks: HashMap<String, HashMap<String, u8>> = HashMap::new();
        let base_est = estimate_segment_reader_heap_bytes(
            opened.footer(),
            &None,
            &[],
            &[],
            &empty_masks,
            &empty_arr_masks,
        );
        let mut heavier = opened.footer().clone();
        for i in 0..100 {
            heavier.meta.enrichment_provenance.push(EnrichmentProvenanceEntry {
                feed_id: format!("f-{i}"),
                revision: "r".repeat(64),
                snapshot_sha256: "h".repeat(64),
                enriched_at_ms: i,
            });
            heavier
                .meta
                .source_type_names
                .insert((1000 + i) as u16, "source_name_".repeat(16));
        }
        let heavier_est = estimate_segment_reader_heap_bytes(
            &heavier,
            &None,
            &[],
            &[],
            &empty_masks,
            &empty_arr_masks,
        );
        assert!(
            heavier_est > base_est + 25_000,
            "estimate_segment_reader_heap_bytes must count meta maps/provenance: base={base_est}, heavier={heavier_est}"
        );
    }

    #[test]
    fn rc12_review_prefetch_short_read_returns_corrupt_and_cancel_aborts_cleanly() {
        use crate::storage::{SegmentWriter, WriterConfig};
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use serde_json::json;

        struct FaultyRangeReader {
            inner: MemoryByteReader,
            short_uncached: bool,
            fail_all_reads: bool,
            reads: AtomicUsize,
        }

        impl ByteRangeReader for FaultyRangeReader {
            fn len(&self) -> Result<u64> {
                self.inner.len()
            }
            fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                if self.fail_all_reads {
                    return Err(StorageError::Io(std::io::Error::other("injected read failure")));
                }
                self.inner.read_range(offset, len)
            }
            fn read_range_uncached(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
                self.reads.fetch_add(1, Ordering::SeqCst);
                if self.fail_all_reads {
                    return Err(StorageError::Io(std::io::Error::other("injected read failure")));
                }
                let mut buf = self.inner.read_range(offset, len)?;
                if self.short_uncached && buf.len() > 4 {
                    buf.truncate(4);
                }
                Ok(buf)
            }
        }

        let base_ms = 1_766_500_000_000i64;
        let recs: Vec<OcsfRecord> = (0..512u64)
            .map(|i| {
                let ts = base_ms + (i as i64) * 100;
                OcsfRecord {
                    id: mint_uuidv8(ts, 4001, 1, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 4001,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "netflow".to_string(),
                    payload: json!({
                        "class_uid": 4001,
                        "src_endpoint": { "ip": format!("10.0.0.{}", (i % 8) + 1) },
                    }),
                    wire_bytes: 120,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "rc12_prefetch_short_read".to_string(),
                tenant_id: "default".to_string(),
                stripe_rows: 128,
                ..Default::default()
            },
        )
        .unwrap();
        let stripe_reqs: Vec<StripeColumnPrefetchReq> = (0..4u32)
            .map(|s| (s, vec!["src_endpoint.ip".to_string()]))
            .collect();

        // 1. P1 #7: Short read on coalesced super-span MUST return `StorageError::Corrupt`, NEVER panic!
        let short_rdr = Arc::new(FaultyRangeReader {
            inner: MemoryByteReader::new(seg_bytes.clone()),
            short_uncached: true,
            fail_all_reads: false,
            reads: AtomicUsize::new(0),
        });
        let seg_short = SegmentReader::open_header(short_rdr).unwrap();
        let err = seg_short
            .prefetch_stripe_column_ranges(&stripe_reqs, 256 * 1024, 4 * 1024 * 1024)
            .expect_err("short read on coalesced span must return StorageError::Corrupt");
        assert!(
            matches!(err, StorageError::Corrupt { kind: "PrefetchSpan", .. }),
            "expected StorageError::Corrupt(PrefetchSpan), got {err:?}"
        );

        // 2. P1 #8: Cancelled best-effort prefetch MUST issue 0 reads!
        let cancel_rdr = Arc::new(FaultyRangeReader {
            inner: MemoryByteReader::new(seg_bytes.clone()),
            short_uncached: false,
            fail_all_reads: false,
            reads: AtomicUsize::new(0),
        });
        let seg_cancel = SegmentReader::open_header(Arc::clone(&cancel_rdr) as Arc<dyn ByteRangeReader>).unwrap();
        let reads_before = cancel_rdr.reads.load(Ordering::SeqCst);
        let always_cancelled = || true;
        let out_cancelled = SegmentReader::prefetch_multi_segment_stripe_column_ranges_best_effort(
            &[(0, &seg_cancel, &stripe_reqs)],
            256 * 1024,
            4 * 1024 * 1024,
            8 * 1024 * 1024,
            Some(&always_cancelled),
        );
        assert!(out_cancelled.is_empty());
        assert_eq!(
            cancel_rdr.reads.load(Ordering::SeqCst),
            reads_before,
            "cancelled column prefetch must issue 0 range reads"
        );

        // 3. P1 #8: Single failing segment span MUST NOT discard healthy segment spans!
        let ok_rdr = Arc::new(FaultyRangeReader {
            inner: MemoryByteReader::new(seg_bytes.clone()),
            short_uncached: false,
            fail_all_reads: false,
            reads: AtomicUsize::new(0),
        });
        let ok_seg = SegmentReader::open_header(ok_rdr).unwrap();
        let bad_rdr = Arc::new(FaultyRangeReader {
            inner: MemoryByteReader::new(seg_bytes),
            short_uncached: true,
            fail_all_reads: false,
            reads: AtomicUsize::new(0),
        });
        let bad_seg = SegmentReader::open_header(bad_rdr).unwrap();
        let partial = SegmentReader::prefetch_multi_segment_stripe_column_ranges_best_effort(
            &[(0, &bad_seg, &stripe_reqs), (1, &ok_seg, &stripe_reqs)],
            256 * 1024,
            4 * 1024 * 1024,
            8 * 1024 * 1024,
            None,
        );
        assert!(
            partial.get(&1).is_some_and(|p| !p.is_empty()),
            "healthy segment 1 must keep its prefetched chunks even when segment 0 span fails"
        );
    }

    #[test]
    fn remote_open_and_column_prefetch_pools_scale_with_cgroup_ram() {
        // Small pods cap concurrent opens regardless of high ioPoolThreads override
        assert_eq!(remote_open_pool_thread_count(0, 2_048), 2);
        assert_eq!(remote_open_pool_thread_count(2, 2_048), 4);
        assert_eq!(remote_open_pool_thread_count(64, 2_048), 8);
        assert_eq!(remote_open_pool_thread_count(64, 4_096), 16);
        assert_eq!(remote_open_pool_thread_count(16, 8_192), 32);
        assert_eq!(remote_open_pool_thread_count(64, 8_192), 32);
        // 16 GiB search pods allow up to 64 parallel opens + 64 parallel column range-GETs
        assert_eq!(remote_open_pool_thread_count(32, 16_384), 64);
        assert_eq!(remote_open_pool_thread_count(64, 16_384), 64);
        assert_eq!(column_prefetch_pool_thread_count(0, 16_384), 4);
        assert_eq!(column_prefetch_pool_thread_count(16, 16_384), 32);
        assert_eq!(column_prefetch_pool_thread_count(32, 16_384), 64);
        assert_eq!(column_prefetch_pool_thread_count(64, 16_384), 64);
        assert_eq!(column_prefetch_pool_thread_count(64, 8_192), 32);
        // > 20 GiB large pods allow up to 128 on both pools
        assert_eq!(remote_open_pool_thread_count(64, 32_768), 128);
        assert_eq!(remote_open_pool_thread_count(256, 32_768), 128);
        assert_eq!(column_prefetch_pool_thread_count(64, 32_768), 128);
        assert_eq!(column_prefetch_pool_thread_count(256, 32_768), 128);
    }

    #[test]
    fn rc4_fast_open_pool_and_ram_scaled_raw_token_filter_cache() {
        // Fast open pool sizing stays safely bounded on small boxes and gives 16 lanes on >5 GiB.
        assert_eq!(fast_remote_open_pool_thread_count(2_048), 4);
        assert_eq!(fast_remote_open_pool_thread_count(4_096), 8);
        assert_eq!(fast_remote_open_pool_thread_count(8_192), 16);
        assert_eq!(fast_remote_open_pool_thread_count(16_384), 16);

        let doubled = fast_remote_open_pool_par_map(&[1usize, 2, 3, 4], |x| x * 2);
        assert_eq!(doubled, vec![2, 4, 6, 8]);

        // RawTokenFilterCache cap scales safely with stripe_filter_cache_bytes:
        // (stripe_filter_cache_bytes / 2).clamp(1 MiB, 128 MiB) ->
        // 1 MiB floor, 48 MiB @ 4 GiB, 96 MiB @ 8 GiB, 128 MiB @ >=16 GiB.
        assert_eq!(raw_token_filter_cache_cap_bytes(512 * 1024), 1024 * 1024);
        assert_eq!(
            raw_token_filter_cache_cap_bytes(16 * 1024 * 1024),
            8 * 1024 * 1024
        );
        assert_eq!(
            raw_token_filter_cache_cap_bytes(96 * 1024 * 1024),
            48 * 1024 * 1024
        );
        assert_eq!(
            raw_token_filter_cache_cap_bytes(192 * 1024 * 1024),
            96 * 1024 * 1024
        );
        assert_eq!(
            raw_token_filter_cache_cap_bytes(256 * 1024 * 1024),
            128 * 1024 * 1024
        );
        assert_eq!(
            raw_token_filter_cache_cap_bytes(512 * 1024 * 1024),
            128 * 1024 * 1024
        );

        // Key + map overhead accounting (CRE P2-11), zero-eviction tail piggyback (Fable P2-6),
        // on-demand LRU eviction, and hardened key isolation (CRE P1-6 / Fable P3).
        let f1 = Arc::new(FuseFilter::build_16(vec![1u64, 2, 3]));
        let f2 = Arc::new(FuseFilter::build_16(vec![4u64, 5, 6]));
        let k1 = RawTokenFilterCacheKey {
            tenant_id: "tenant-a".into(),
            segment_id: "seg-1".into(),
            file_len: 4096,
            offset: 100,
            len: 60,
            xxh3_64: Some(111),
            expected_sha256: Some([1u8; 32]),
        };
        let k2 = RawTokenFilterCacheKey {
            tenant_id: "tenant-a".into(),
            segment_id: "seg-2".into(),
            file_len: 4096,
            offset: 100,
            len: 60,
            xxh3_64: Some(222),
            expected_sha256: Some([2u8; 32]),
        };
        let k1_other_tenant = RawTokenFilterCacheKey {
            tenant_id: "tenant-b".into(),
            ..k1.clone()
        };
        let k1_other_sha = RawTokenFilterCacheKey {
            expected_sha256: Some([9u8; 32]),
            ..k1.clone()
        };
        let k1_other_len = RawTokenFilterCacheKey {
            file_len: 8192,
            ..k1.clone()
        };
        assert_ne!(k1, k1_other_tenant);
        assert_ne!(k1, k1_other_sha);
        assert_ne!(k1, k1_other_len);

        let e1 = RawTokenFilterCache::entry_est_bytes(&k1, 60);
        let e2 = RawTokenFilterCache::entry_est_bytes(&k2, 60);
        assert!(
            e1 > 60 + std::mem::size_of::<RawTokenFilterCacheKey>() * 2,
            "entry_est_bytes ({e1}) must charge key + map overhead on top of filter bytes"
        );
        // Cap fits 1 entry (`e1`) but NOT 2 entries (`e1 + e2`).
        let cap = e1 + e2 / 2;
        let cache = RawTokenFilterCache::new(cap);
        assert!(cache.has_room_for(e1));
        assert!(cache.insert_if_absent_no_evict(k1.clone(), Arc::clone(&f1), 60));
        assert!(cache.contains_key(&k1));
        assert!(!cache.contains_key(&k1_other_tenant));
        assert!(!cache.contains_key(&k1_other_sha));
        assert!(!cache.contains_key(&k1_other_len));
        assert_eq!(cache.current_bytes(), e1);

        // Speculative tail piggyback MUST NOT evict existing hunt filter `k1` when full!
        assert!(!cache.has_room_for(e2));
        assert!(!cache.insert_if_absent_no_evict(k2.clone(), Arc::clone(&f2), 60));
        assert!(cache.contains_key(&k1), "tail piggyback must never evict active hunt filter");
        assert!(!cache.contains_key(&k2));
        assert_eq!(cache.evictions(), 0);
        assert_eq!(cache.current_bytes(), e1);

        // On-demand `get_or_insert` DOES evict `k1` via LRU when a query needs `k2`.
        let (stored, inserted) = cache.get_or_insert(k2.clone(), Arc::clone(&f2), 60);
        assert!(inserted);
        assert!(Arc::ptr_eq(&stored, &f2));
        assert!(!cache.contains_key(&k1));
        assert!(cache.contains_key(&k2));
        assert_eq!(cache.evictions(), 1);
        assert_eq!(cache.current_bytes(), e2);
    }

    #[test]
    fn rc4_unverified_legacy_raw_token_filter_skips_shared_cache() {
        use crate::storage::writer::{SegmentWriter, WriterConfig};
        use crate::types::{OcsfRecord, OcsfVersion};
        use serde_json::json;

        let ts: i64 = 1_750_000_000_000;
        let rec = OcsfRecord {
            id: crate::types::mint_uuidv8(ts, 1007, 1, 1),
            event_time_ms: ts,
            ingest_time_ms: ts,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "sysmon".into(),
            payload: json!({
                "class_uid": 1007,
                "process": { "name": "legacy_needle_proc.exe" }
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let rec2 = OcsfRecord {
            id: crate::types::mint_uuidv8(ts + 1_000, 1007, 1, 2),
            event_time_ms: ts + 1_000,
            ingest_time_ms: ts + 1_000,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "sysmon".into(),
            payload: json!({
                "class_uid": 1007,
                "process": { "name": "legacy_needle_proc_2.exe" }
            }),
            wire_bytes: 128,
            matched_rule_ids: Vec::new(),
        };
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            vec![rec, rec2],
            WriterConfig {
                segment_id: "rc4_legacy_unverified_raw_tok".into(),
                tenant_id: "tenant-legacy".into(),
                stripe_rows: 1, // 2 stripes -> emits segment-level `seg_raw_filter`
                ..Default::default()
            },
        )
        .unwrap();

        let orig = SegmentReader::open_header(Arc::new(MemoryByteReader::new(seg_bytes.clone())))
            .unwrap();
        assert!(orig.footer().seg_raw_filter_len > 0);
        assert!(orig.raw_token_filter_key.is_some());
        let raw_filter_bytes = orig
            .read_raw_range(
                orig.footer().seg_raw_filter_offset,
                orig.footer().seg_raw_filter_len as usize,
            )
            .unwrap();

        // Build a synthetic legacy v2 segment carrying `seg_raw_filter` with NEITHER
        // `seg_raw_filter_xxh3_64` NOR a non-zero trailer SHA-256 (`[0u8; 32]`).
        let mut legacy_footer = orig.footer().clone();
        legacy_footer.format_version = SEGMENT_FORMAT_VERSION;
        legacy_footer.seg_raw_filter_offset = 12;
        legacy_footer.seg_raw_filter_len = raw_filter_bytes.len() as u32;
        legacy_footer.seg_raw_filter_xxh3_64 = None;
        legacy_footer.footer_xxh3 = None;
        let legacy_json = serde_json::to_vec(&legacy_footer).unwrap();
        let legacy_zstd = zstd::bulk::compress(&legacy_json, 1).unwrap();

        let mut legacy_file = Vec::new();
        legacy_file.extend_from_slice(&SEGMENT_MAGIC);
        legacy_file.extend_from_slice(&SEGMENT_FORMAT_VERSION.to_le_bytes());
        legacy_file.extend_from_slice(&raw_filter_bytes);
        let footer_off = legacy_file.len() as u64;
        legacy_file.extend_from_slice(&legacy_zstd);
        legacy_file.extend_from_slice(&footer_off.to_le_bytes());
        legacy_file.extend_from_slice(&(legacy_zstd.len() as u32).to_le_bytes());
        legacy_file.extend_from_slice(&[0u8; 32]); // missing/zero legacy trailer SHA-256
        legacy_file.extend_from_slice(&SEGMENT_MAGIC);

        let tel = IoTelemetry::new();
        let legacy_reader = SegmentReader::open_header(Arc::new(MemoryByteReader::with_telemetry(
            legacy_file,
            Arc::clone(&tel),
        )))
        .unwrap();
        assert!(
            legacy_reader.raw_token_filter_key.is_none(),
            "legacy segment with neither xxh3_64 nor trailer sha256 must skip shared cache key"
        );
        assert!(!legacy_reader.is_segment_raw_token_filter_cached());
        assert!(legacy_reader.cached_segment_raw_token_filter().is_none());

        // Reading still works directly for this reader, without populating the shared cache.
        tel.reset();
        let f1 = legacy_reader
            .read_segment_raw_token_filter()
            .unwrap()
            .expect("legacy filter should still decode directly for this reader");
        assert!(f1.may_contain_value("legacy_needle_proc.exe"));
        assert!(f1.may_contain_token("needle"));
        assert_eq!(tel.get_count(), 1);
        assert!(
            !legacy_reader.is_segment_raw_token_filter_cached(),
            "unverified legacy filter must NEVER enter global_raw_token_filter_cache"
        );
    }

    #[test]
    fn io_pool_reentrant_read_ranges_coalesced_parallel_never_deadlocks() {
        use crate::storage::writer::{SegmentWriter, WriterConfig};
        use crate::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use rayon::prelude::*;
        use serde_json::json;
        use std::sync::Condvar;

        /// Always-cold `ByteRangeReader` (mirrors `PooledLocalFileReader` / cold remote reads)
        /// that forces `read_ranges_coalesced_parallel` into its multi-span `IO_POOL` path and
        /// counts `read_range_uncached` calls so the test proves the cold path actually ran.
        struct ColdCountingReader {
            bytes: Vec<u8>,
            uncached_calls: AtomicUsize,
        }

        impl ByteRangeReader for ColdCountingReader {
            fn len(&self) -> Result<u64> {
                Ok(self.bytes.len() as u64)
            }

            fn read_range(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
                let start = offset as usize;
                let end = start + len;
                Ok(self.bytes[start..end].to_vec())
            }

            fn try_read_range_in_ram(&self, _offset: u64, _len: usize) -> Option<Vec<u8>> {
                None
            }

            fn try_read_range_cached(&self, _offset: u64, _len: usize) -> Result<Option<Vec<u8>>> {
                Ok(None)
            }

            fn read_range_uncached(&self, offset: u64, len: usize) -> Result<Vec<u8>> {
                self.uncached_calls.fetch_add(1, Ordering::Relaxed);
                self.read_range(offset, len)
            }
        }

        // Build a high-entropy stripe (> SINGLE_GET_STRIPE_FASTPATH_BYTES = 48 KiB compressed)
        // so both direct multi-span reads AND `fetch_raw_event_by_id` mini-block reads issue
        // multiple disjoint cold spans on `IO_POOL` (the exact production trigger from
        // `find_first_in_live_segments` -> `fetch_raw_event_by_id`).
        let base_ms: i64 = 1_766_600_000_000;
        let mut prng: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_hex = |words: usize| -> String {
            let mut s = String::with_capacity(words * 16);
            for _ in 0..words {
                prng ^= prng << 13;
                prng ^= prng >> 7;
                prng ^= prng << 17;
                use std::fmt::Write;
                let _ = write!(&mut s, "{prng:016x}");
            }
            s
        };
        let recs: Vec<OcsfRecord> = (0..1024u64)
            .map(|i| {
                let ts = base_ms + (i as i64) * 10;
                let blob = next_hex(12);
                OcsfRecord {
                    id: mint_uuidv8(ts, 1007, 1, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 1,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "sysmon".into(),
                    payload: json!({
                        "class_uid": 1007,
                        "device": { "hostname": format!("host-{i:04}") },
                        "process": {
                            "name": format!("proc-{i}.exe"),
                            "cmd_line": format!("proc-{i}.exe --token {blob}")
                        },
                        "raw_data": format!("raw-{i}-{blob}")
                    }),
                    wire_bytes: 512,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();
        let target_ids: Vec<[u8; 16]> = recs.iter().map(|r| r.id).collect();
        let (seg_bytes, _) = SegmentWriter::write_to_vec(
            recs,
            WriterConfig {
                segment_id: "io_pool_reentrant_deadlock_regression".into(),
                tenant_id: "default".into(),
                stripe_rows: 1024,
                ..Default::default()
            },
        )
        .unwrap();

        let cold_rdr = Arc::new(ColdCountingReader {
            bytes: seg_bytes.clone(),
            uncached_calls: AtomicUsize::new(0),
        });
        let seg = Arc::new(
            SegmentReader::open_header(Arc::clone(&cold_rdr) as Arc<dyn ByteRangeReader>).unwrap(),
        );
        assert!(
            seg.footer().stripes[0].data_len > SINGLE_GET_STRIPE_FASTPATH_BYTES,
            "test segment stripe must exceed 48 KiB fast path so fetch_raw_event_by_id uses multi-span mini-block reads"
        );

        let threads = io_thread_pool().current_num_threads();
        let disjoint_ranges: Vec<(u64, usize)> = vec![(0, 8), (32, 8), (64, 8)];
        let expected_slices: Vec<Vec<u8>> = disjoint_ranges
            .iter()
            .map(|&(off, len)| seg_bytes[off as usize..off as usize + len].to_vec())
            .collect();

        fn wait_at_gate(gate: &(Mutex<usize>, Condvar), target: usize) {
            let (lock, cv) = gate;
            let mut arrived = lock.lock().unwrap();
            *arrived += 1;
            if *arrived >= target {
                cv.notify_all();
            } else {
                let deadline = Instant::now() + Duration::from_millis(200);
                while *arrived < target {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    let (g, _) = cv.wait_timeout(arrived, rem).unwrap();
                    arrived = g;
                }
            }
        }

        // Run under a watchdog thread so any regression back to `pool.spawn` + blocking `mpsc`
        // fails fast with a clear assertion instead of hanging CI indefinitely.
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<Result<()>>(1);
        let seg_c = Arc::clone(&seg);
        let cold_c = Arc::clone(&cold_rdr);
        let expected_c = expected_slices.clone();
        let worker = std::thread::spawn(move || {
            let res: Result<()> = (|| {
                // Phase 1: All `IO_POOL` workers enter `read_ranges_coalesced_parallel`
                // simultaneously across 4 rounds with 3 disjoint cold spans each.
                for _round in 0..4 {
                    let gate = Arc::new((Mutex::new(0usize), Condvar::new()));
                    let calls_before = cold_c.uncached_calls.load(Ordering::Relaxed);
                    let results: Vec<Result<Vec<Vec<u8>>>> = io_pool_install(|| {
                        (0..threads)
                            .into_par_iter()
                            .map(|_| {
                                wait_at_gate(&gate, threads);
                                seg_c.read_ranges_coalesced_parallel(&disjoint_ranges)
                            })
                            .collect()
                    });
                    assert_eq!(results.len(), threads);
                    for r in results {
                        assert_eq!(r?, expected_c);
                    }
                    let calls_delta = cold_c.uncached_calls.load(Ordering::Relaxed) - calls_before;
                    assert_eq!(
                        calls_delta,
                        threads * disjoint_ranges.len(),
                        "every worker must execute all 3 disjoint cold spans"
                    );
                }

                // Phase 2: Mirrors the production path (`find_first_in_live_segments` ->
                // `io_pool_install` -> `fetch_raw_event_by_id` -> multi-span mini-block read),
                // spreading workers across distinct 256-row mini-blocks.
                let gate = Arc::new((Mutex::new(0usize), Condvar::new()));
                let calls_before = cold_c.uncached_calls.load(Ordering::Relaxed);
                let hits: Vec<Result<Option<(u16, Value)>>> = io_pool_install(|| {
                    (0..threads)
                        .into_par_iter()
                        .map(|i| {
                            wait_at_gate(&gate, threads);
                            let idx = (i * 257) % target_ids.len();
                            seg_c.fetch_raw_event_by_id(&target_ids[idx])
                        })
                        .collect()
                });
                for (i, hit) in hits.into_iter().enumerate() {
                    let idx = (i * 257) % target_ids.len();
                    let (st_id, ev) = hit?.expect("target event must be found");
                    assert_eq!(st_id, 1);
                    assert_eq!(
                        ev.pointer("/device/hostname").and_then(Value::as_str),
                        Some(format!("host-{idx:04}").as_str())
                    );
                }
                let calls_delta = cold_c.uncached_calls.load(Ordering::Relaxed) - calls_before;
                assert!(
                    calls_delta >= threads * 2,
                    "fetch_raw_event_by_id must exercise multi-span cold reads on IO_POOL (got {calls_delta} calls for {threads} workers)"
                );
                Ok(())
            })();
            let _ = done_tx.send(res);
        });

        match done_rx.recv_timeout(Duration::from_secs(10)) {
            Ok(Ok(())) => {
                worker.join().expect("re-entrant IO_POOL worker panicked");
            }
            Ok(Err(err)) => {
                let _ = worker.join();
                panic!("re-entrant IO_POOL coalesced read returned error: {err:?}");
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match worker.join() {
                Err(payload) => std::panic::resume_unwind(payload),
                Ok(()) => panic!("re-entrant IO_POOL worker exited without sending result"),
            },
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                panic!(
                    "DEADLOCK: re-entrant IO_POOL coalesced range read did not complete within 10s"
                );
            }
        }
    }

    #[test]
    fn nan6525_p02_single_stripe_elides_seg_raw_filter_cuts_size_piggybacks_zero_gets_and_error_propagates() {
        use crate::query::gear1::QueryEngine;
        use crate::query::npl::parse_and_optimize;
        use crate::storage::object_store::{
            CachedObjectSource, InMemoryObjectStore, ObjectStore, SimulatedS3Store,
        };
        use crate::storage::writer::{SegmentWriter, WriterConfig};
        use crate::types::{OcsfRecord, OcsfVersion, RbacScope};
        use serde_json::json;

        let base_ts: i64 = 1_792_000_000_000;
        let target_sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let records: Vec<OcsfRecord> = (0..512u64)
            .map(|i| {
                let ts = base_ts + (i as i64) * 1_000;
                // Span IPv4 range [10.0.0.1, 203.0.113.200] so absent 198.51.100.77 passes zone map
                // and MUST be pruned by `stripes[0].raw_token_filter`!
                let ip = if i == 0 {
                    "10.0.0.1".to_string()
                } else if i == 511 {
                    "203.0.113.200".to_string()
                } else if i == 137 {
                    "45.155.205.233".to_string()
                } else {
                    format!("10.1.{}.{}", (i / 256) % 256, i % 256)
                };
                let user = if i == 137 {
                    "needle_single_stripe_user".to_string()
                } else {
                    format!("user_{i:04}")
                };
                let hash = if i == 137 {
                    target_sha.to_string()
                } else {
                    format!("{i:064x}")
                };
                let payload = json!({
                    "class_uid": 1007,
                    "category_uid": 1,
                    "activity_id": 1,
                    "status_id": 1,
                    "src_endpoint": { "ip": ip },
                    "actor": { "user": { "name": user } },
                    "process": {
                        "name": format!("proc_{}.exe", i % 16),
                        "cmd_line": format!("proc_{}.exe --token-tok{i:04} --arg-val{i:04}", i % 16),
                        "file": { "hashes": { "sha256": hash } }
                    },
                    "unmapped": { "rare_tag": if i == 137 { "SingleStripeNeedleTagXYZ".to_string() } else { format!("tag_{i}") } }
                });
                let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
                OcsfRecord {
                    id: crate::types::mint_uuidv8(ts, 1007, 1, i + 1),
                    event_time_ms: ts,
                    ingest_time_ms: ts + 5,
                    class_uid: 1007,
                    ocsf_version: OcsfVersion::V1_10,
                    source_type_id: 1,
                    source_type: "windows_sysmon".into(),
                    payload,
                    wire_bytes,
                    matched_rule_ids: Vec::new(),
                }
            })
            .collect();

        // 1. Single-stripe default (SEG3) vs single-stripe v2 vs multi-stripe default (SEG3).
        let (single_v3_bytes, single_v3_meta) = SegmentWriter::write_to_vec(
            records.clone(),
            WriterConfig {
                segment_id: "nan6525-single-v3".into(),
                tenant_id: "t-p02".into(),
                stripe_rows: 8_192,
                ..Default::default()
            },
        )
        .unwrap();
        let (single_v2_bytes, _) = SegmentWriter::write_to_vec(
            records.clone(),
            WriterConfig {
                segment_id: "nan6525-single-v2".into(),
                tenant_id: "t-p02".into(),
                stripe_rows: 8_192,
                ..Default::default()
            }
            .with_format_version(SEGMENT_FORMAT_VERSION),
        )
        .unwrap();
        let (multi_v3_bytes, multi_v3_meta) = SegmentWriter::write_to_vec(
            records.clone(),
            WriterConfig {
                segment_id: "nan6525-multi-v3".into(),
                tenant_id: "t-p02".into(),
                stripe_rows: 256,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(single_v3_meta.stripe_count, 1);
        assert_eq!(multi_v3_meta.stripe_count, 2);
        assert_eq!(
            single_v3_meta.section_bytes.values().sum::<u64>(),
            single_v3_meta.segment_file_bytes
        );

        let single_v3_rdr = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(single_v3_bytes.clone())))
                .unwrap(),
        );
        let single_v2_rdr = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(single_v2_bytes.clone())))
                .unwrap(),
        );
        let multi_v3_rdr = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(multi_v3_bytes.clone())))
                .unwrap(),
        );
        single_v3_rdr.verify_checksum().unwrap();
        single_v2_rdr.verify_checksum().unwrap();
        multi_v3_rdr.verify_checksum().unwrap();

        // Single-stripe elides `seg_raw_filter`; multi-stripe preserves it!
        assert_eq!(single_v3_rdr.footer().format_version, SEGMENT_FORMAT_VERSION_V3);
        assert_eq!(single_v2_rdr.footer().format_version, SEGMENT_FORMAT_VERSION);
        assert_eq!(single_v3_rdr.footer().seg_raw_filter_offset, 0);
        assert_eq!(single_v3_rdr.footer().seg_raw_filter_len, 0);
        assert_eq!(single_v3_rdr.footer().seg_raw_filter_xxh3_64, None);
        assert!(single_v3_rdr.read_segment_raw_token_filter().unwrap().is_none());
        assert_eq!(single_v2_rdr.footer().seg_raw_filter_len, 0);

        assert!(multi_v3_rdr.footer().seg_raw_filter_len > 0);
        assert!(multi_v3_rdr.footer().seg_raw_filter_xxh3_64.is_some());
        assert!(multi_v3_rdr.read_segment_raw_token_filter().unwrap().is_some());

        // Single-stripe elides the exact duplicate Fuse16 size (~multi_v3 seg_raw_filter_len) AND
        // SEG3 shrinks the footer vs v2 JSON!
        let saved_fuse16_bytes = multi_v3_rdr.footer().seg_raw_filter_len as usize;
        assert!(
            single_v3_bytes.len() < single_v2_bytes.len(),
            "SEG3 default ({} B) must be smaller than v2 JSON ({} B)",
            single_v3_bytes.len(),
            single_v2_bytes.len()
        );
        eprintln!(
            "[NAN-6525 P0.2/P0.3] 512-row single-stripe: v2={} B, v3(SEG3)={} B (footer delta={} B), elided dup Fuse16={} B, stripe0_filter={} B",
            single_v2_bytes.len(),
            single_v3_bytes.len(),
            single_v2_bytes.len().saturating_sub(single_v3_bytes.len()),
            saved_fuse16_bytes,
            single_v3_rdr.footer().stripes[0].filter_len
        );

        // 2. Remote S3/R2 `open_source` piggybacks `stripes[0]`'s filter blob inside the initial
        //    tail GET -> 0 extra GETs for both `read_stripe_filters(0)` AND absent-needle Gear-1 pruning!
        let backing = Arc::new(InMemoryObjectStore::new());
        let obj_meta = backing.put("seg/nan6525_single.seg", &single_v3_bytes).unwrap();
        let s3 = Arc::new(SimulatedS3Store::new(backing, Duration::ZERO).with_real_sleep(false));
        let src: Arc<dyn crate::storage::object_store::SegmentByteSource> = Arc::new(
            CachedObjectSource::from_meta(s3.clone(), None, obj_meta),
        );
        s3.reset_telemetry();
        let remote_single = Arc::new(SegmentReader::open_source(src).unwrap());
        assert_eq!(s3.range_gets(), 1, "single-stripe open_source must open in 1 tail GET");
        assert!(
            remote_single.is_stripe_filters_cached(0),
            "open_source must piggyback stripes[0].filter into global StripeFilterCache"
        );

        s3.reset_telemetry();
        let f0 = remote_single.read_stripe_filters(0).unwrap();
        assert_eq!(s3.range_gets(), 0, "piggybacked stripe 0 filter must require 0 extra GETs");
        assert!(f0.may_contain_value("45.155.205.233"));
        assert!(!f0.may_contain_value("198.51.100.77"));

        let engine = QueryEngine::default();
        let rbac = RbacScope::unrestricted();
        let absent_plan =
            parse_and_optimize(r#"src_endpoint.ip = "198.51.100.77" | stats count"#).unwrap();
        s3.reset_telemetry();
        let (absent_res, absent_stats) = engine
            .execute_plan(&absent_plan, &[Arc::clone(&remote_single)], &rbac)
            .unwrap();
        assert_eq!(absent_res.rows[0]["count"].as_u64(), Some(0));
        assert_eq!(absent_stats.stripes_pruned_fuse, 1, "absent IP must be pruned by stripe 0 filter");
        assert_eq!(
            s3.range_gets(),
            0,
            "absent-needle Gear-1 prune on tail-piggybacked single-stripe remote segment must issue 0 extra GETs"
        );

        // 3. Exact search parity across single-stripe v3, single-stripe v2, and multi-stripe v3:
        //    zero false negatives and zero dropped rows!
        for (query, expected_count) in [
            (r#"src_endpoint.ip = "45.155.205.233" | stats count"#, 1u64),
            (r#"actor.user.name = "needle_single_stripe_user" | stats count"#, 1u64),
            (&format!(r#"process.file.hashes.sha256 = "{target_sha}" | stats count"#), 1u64),
            (r#"unmapped.rare_tag = "SingleStripeNeedleTagXYZ" | stats count"#, 1u64),
            (r#"process.cmd_line = "*tok0137*" | stats count"#, 1u64),
            (r#"NOT (src_endpoint.ip = "45.155.205.233") | stats count"#, 511u64),
            (r#"* | stats count"#, 512u64),
        ] {
            let plan = parse_and_optimize(query).unwrap();
            let (r_s3, _) = engine.execute_plan(&plan, &[Arc::clone(&remote_single)], &rbac).unwrap();
            let (r_s2, _) = engine.execute_plan(&plan, &[Arc::clone(&single_v2_rdr)], &rbac).unwrap();
            let (r_m3, _) = engine.execute_plan(&plan, &[Arc::clone(&multi_v3_rdr)], &rbac).unwrap();
            assert_eq!(r_s3.rows[0]["count"].as_u64(), Some(expected_count), "single v3 `{query}`");
            assert_eq!(r_s2.rows[0]["count"].as_u64(), Some(expected_count), "single v2 `{query}`");
            assert_eq!(r_m3.rows[0]["count"].as_u64(), Some(expected_count), "multi v3 `{query}`");
        }

        // Verify dropping `remote_single` actually evicts its tail-piggybacked `(rid, 0)` entry
        // from `global_stripe_filter_cache()` (no orphaned cache retention on Drop).
        let rid = remote_single.reader_instance_id();
        assert!(
            global_stripe_filter_cache().contains(rid, 0),
            "piggybacked stripe 0 filter must be resident in global_stripe_filter_cache before Drop"
        );
        drop(remote_single);
        assert!(
            !global_stripe_filter_cache().contains(rid, 0),
            "dropping SegmentReader must evict tail-piggybacked (rid, 0) from global_stripe_filter_cache"
        );

        // 4. Corrupt stripe filter / truncated footer MUST propagate errors cleanly (never silent
        //    empty results and never caching corrupt piggybacked filter bytes!).
        let mut corrupt_filter_buf = single_v3_bytes.clone();
        let s0_off = single_v3_rdr.footer().stripes[0].filter_offset as usize;
        corrupt_filter_buf[s0_off + 2] ^= 0xFF;
        let corrupt_rdr = Arc::new(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(corrupt_filter_buf)))
                .unwrap(),
        );
        assert!(
            !corrupt_rdr.is_stripe_filters_cached(0),
            "corrupt stripe 0 filter must NOT be cached by tail piggyback"
        );
        assert!(
            matches!(corrupt_rdr.read_stripe_filters(0), Err(StorageError::Corrupt { .. })),
            "reading corrupt stripe 0 filter must return StorageError::Corrupt"
        );
        let corrupt_query_res =
            engine.execute_plan(&absent_plan, &[Arc::clone(&corrupt_rdr)], &rbac);
        assert!(
            corrupt_query_res.is_err(),
            "Gear-1 query probing corrupt stripe 0 filter must propagate error (never silent empty result)"
        );

        let truncated_buf = single_v3_bytes[..single_v3_bytes.len() - 10].to_vec();
        assert!(
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(truncated_buf))).is_err(),
            "truncated segment footer/trailer must fail cleanly on open"
        );
    }

    #[test]
    fn nan6525_p02_stripe_filter_cache_insert_if_absent_no_evict_tight_cap_boundary() {
        use crate::storage::filter::{FuseFilter, StripeFilters};

        let f1 = Arc::new(StripeFilters {
            raw_token_filter: FuseFilter::build(vec![11, 22, 33, 44, 55, 66]),
            trigram_filter: FuseFilter::build(vec![101, 202, 303, 404, 505, 606]),
        });
        let f2 = Arc::new(StripeFilters {
            raw_token_filter: FuseFilter::build(vec![77, 88, 99, 111, 122, 133]),
            trigram_filter: FuseFilter::build(vec![707, 808, 909, 1010, 1111, 1212]),
        });
        let filter_bytes = f1.estimated_heap_bytes().max(1);
        let cache = StripeFilterCache::new(filter_bytes);

        // Room available before first insert; oversized entry rejected immediately.
        assert!(cache.has_room_for(1, 0, filter_bytes));
        assert!(!cache.has_room_for(1, 0, filter_bytes + 1));
        assert!(!cache.insert_if_absent_no_evict(
            99,
            0,
            Arc::clone(&f1),
            filter_bytes + 1,
        ));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.current_bytes(), 0);
        assert_eq!(cache.evictions(), 0);

        // 1st insert fits exactly at cap and succeeds.
        assert!(cache.insert_if_absent_no_evict(1, 0, Arc::clone(&f1), filter_bytes));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.current_bytes(), filter_bytes);
        assert!(cache.current_bytes() <= cache.max_bytes());
        assert!(cache.contains(1, 0));
        assert_eq!(cache.evictions(), 0);
        assert!(!cache.has_room_for(2, 0, 1));

        // 2nd distinct key MUST fail without evicting the 1st entry.
        assert!(!cache.insert_if_absent_no_evict(2, 0, Arc::clone(&f2), filter_bytes));
        assert_eq!(cache.evictions(), 0);
        assert!(cache.contains(1, 0));
        assert!(!cache.contains(2, 0));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.current_bytes(), filter_bytes);
        assert!(cache.current_bytes() <= cache.max_bytes());

        // Duplicate key (even with room on a larger cap) MUST return false without double-counting
        // `current_bytes` or pushing duplicate `by_reader` entries.
        let wide_cache = StripeFilterCache::new(filter_bytes * 4);
        assert!(wide_cache.insert_if_absent_no_evict(7, 0, Arc::clone(&f1), filter_bytes));
        assert!(!wide_cache.insert_if_absent_no_evict(7, 0, Arc::clone(&f2), filter_bytes));
        assert_eq!(wide_cache.len(), 1);
        assert_eq!(wide_cache.current_bytes(), filter_bytes);
        assert_eq!(wide_cache.evictions(), 0);
        {
            let shard = wide_cache.shard_for(7, 0);
            let guard = shard.lru.lock().unwrap();
            assert_eq!(
                guard.by_reader.get(&7).map(Vec::len),
                Some(1),
                "duplicate insert_if_absent_no_evict must not push duplicate by_reader entries"
            );
        }

        // Evicting reader 1 frees capacity and restores `has_room_for`.
        cache.evict_reader(1);
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.current_bytes(), 0);
        assert!(!cache.contains(1, 0));
        assert!(cache.has_room_for(2, 0, filter_bytes));
        assert!(cache.insert_if_absent_no_evict(2, 0, Arc::clone(&f2), filter_bytes));
        assert!(cache.contains(2, 0));
        assert_eq!(cache.current_bytes(), filter_bytes);
    }

    /// NAN-6526 Fable P1-1: `SegmentReader::may_contain_id` MUST never falsely return `false` on:
    /// 1. Single-stripe / single-source segments (`id_filter = Some`, `stripe_id_filters = [None]`)
    ///    with non-monotonic reparsed `id_ranges` or empty `id_ranges`.
    /// 2. Multi-stripe / multi-source segments (`id_filter = None`, `stripe_id_filters = [Some(..)]`)
    ///    with non-monotonic reparsed `id_ranges` (including when another stripe's range overlaps!)
    ///    or empty `id_ranges`.
    #[test]
    fn nan_6526_fable_p1_1_may_contain_id_non_monotonic_and_empty_ranges_zero_fn() {
        let make_rec = |seed: u64, stid: u16| -> OcsfRecord {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&(1_775_800_000_000u64 + seed).to_be_bytes());
            id[8..].copy_from_slice(&(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_be_bytes());
            OcsfRecord {
                id,
                event_time_ms: 1_775_800_000_000 + (seed as i64) * 1_000,
                ingest_time_ms: 1_775_800_000_100 + (seed as i64) * 1_000,
                class_uid: 1007,
                ocsf_version: OcsfVersion::V1_10,
                source_type_id: stid,
                source_type: format!("src_{stid}"),
                wire_bytes: 96,
                payload: json!({
                    "class_uid": 1007,
                    "metadata": { "uid": uuid::Uuid::from_bytes(id).to_string() },
                    "device": { "hostname": format!("h-{seed}") }
                }),
                matched_rule_ids: Vec::new(),
            }
        };
        let absent_id = make_rec(999_999, 1).id;

        // --- Case 1: Single-stripe single-source (`id_filter = Some`, `stripe_id_filters = [None]`) ---
        let single_recs: Vec<OcsfRecord> = (1..=8u64).map(|n| make_rec(n, 1)).collect();
        let target_single = single_recs[3].id;
        let (b_single, _) = SegmentWriter::write_to_vec(
            single_recs,
            WriterConfig {
                segment_id: "p1-single".into(),
                tenant_id: "t1".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let mut r_single =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(b_single))).unwrap();
        assert!(r_single.id_filter.is_some());
        assert!(r_single.stripe_id_filters[0].is_none());

        // (1a) Non-monotonic `id_ranges` excluding `target_single`!
        let lo = [0u8; 16];
        let hi = [0u8; 16];
        r_single.footer.stripes[0].id_ranges = vec![(1, 0, 8, lo, hi)];
        assert!(
            r_single.may_contain_id(&target_single),
            "single-source non-monotonic id_ranges MUST still return true via id_filter fallback"
        );
        assert!(r_single.may_contain_id_in_stripe(0, &target_single));
        assert!(!r_single.may_contain_id(&absent_id));
        assert!(!r_single.may_contain_id_in_stripe(0, &absent_id));

        // (1b) Empty `id_ranges`!
        r_single.footer.stripes[0].id_ranges.clear();
        assert!(r_single.may_contain_id(&target_single));
        assert!(r_single.may_contain_id_in_stripe(0, &target_single));
        assert!(!r_single.may_contain_id(&absent_id));

        // --- Case 2: Multi-stripe multi-source (`id_filter = None`, `stripe_id_filters = [Some(..)]`) ---
        // SegmentWriter sorts by `(source_type_id, event_time_ms, id)`, so the 10 `stid = 1` rows
        // (even `n`) land in stripe 0 and the 10 `stid = 2` rows (odd `n`) land in stripe 1.
        let mut multi_recs: Vec<OcsfRecord> = Vec::new();
        for n in 1..=20u64 {
            multi_recs.push(make_rec(n, if n % 2 == 0 { 1 } else { 2 }));
        }
        let target_s1 = multi_recs[14].id; // n = 15 -> stid = 2 -> stripe 1
        let (b_multi, _) = SegmentWriter::write_to_vec(
            multi_recs,
            WriterConfig {
                segment_id: "p1-multi".into(),
                tenant_id: "t1".into(),
                stripe_rows: 10,
                ..Default::default()
            },
        )
        .unwrap();
        let mut r_multi =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(b_multi))).unwrap();
        assert!(r_multi.id_filter.is_none());
        assert_eq!(r_multi.stripe_count(), 2);
        assert!(r_multi.stripe_id_filters[0].is_some());
        assert!(r_multi.stripe_id_filters[1].is_some());
        assert!(r_multi.may_contain_id_in_stripe(1, &target_s1));
        assert!(!r_multi.may_contain_id_in_stripe(0, &target_s1));

        // (2a) Non-monotonic `id_ranges` where NEITHER stripe's range covers `target_s1`!
        r_multi.footer.stripes[0].id_ranges = vec![(1, 0, 10, lo, hi)];
        r_multi.footer.stripes[1].id_ranges = vec![(1, 0, 10, lo, hi)];
        assert!(
            r_multi.may_contain_id(&target_s1),
            "multi-source non-monotonic id_ranges MUST still return true via stripe_id_filters fallback"
        );
        assert!(r_multi.may_contain_id_in_stripe(1, &target_s1));
        assert!(!r_multi.may_contain_id_in_stripe(0, &target_s1));
        assert!(!r_multi.may_contain_id(&absent_id));

        // (2b) Non-monotonic `id_ranges` where stripe 0's range overlaps `target_s1` (sf0 rejects!)
        //      while stripe 1's range excludes `target_s1` (sf1 accepts!) -> MUST STILL RETURN TRUE!
        r_multi.footer.stripes[0].id_ranges = vec![(1, 0, 10, [0u8; 16], [0xFFu8; 16])];
        r_multi.footer.stripes[1].id_ranges = vec![(1, 0, 10, lo, hi)];
        assert!(
            r_multi.may_contain_id(&target_s1),
            "overlapping non-matching stripe 0 range MUST NOT suppress stripe 1 fallback"
        );
        assert!(r_multi.may_contain_id_in_stripe(1, &target_s1));
        assert!(!r_multi.may_contain_id_in_stripe(0, &target_s1));

        // (2c) Empty `id_ranges` on both stripes!
        r_multi.footer.stripes[0].id_ranges.clear();
        r_multi.footer.stripes[1].id_ranges.clear();
        assert!(r_multi.may_contain_id(&target_s1));
        assert!(r_multi.may_contain_id_in_stripe(1, &target_s1));
        assert!(!r_multi.may_contain_id_in_stripe(0, &target_s1));
        assert!(!r_multi.may_contain_id(&absent_id));
    }

    /// NAN-6526 Fable P2-1: A malformed segment setting `has_time_eq_event_time = true` on a
    /// non-`"time"` Int64 column MUST fail loudly with `StorageError::Corrupt { kind: "TimeEqEventTime" }`
    /// across full reads, selected-row reads, and single-row `fetch_raw_event_by_id` (never silently
    /// returning `0i64`!).
    #[test]
    fn nan_6526_fable_p2_1_time_elision_flag_on_non_time_column_fails_loudly() {
        let rec = OcsfRecord {
            id: [0x42u8; 16],
            event_time_ms: 1_775_900_000_000,
            ingest_time_ms: 1_775_900_000_100,
            class_uid: 1007,
            ocsf_version: OcsfVersion::V1_10,
            source_type_id: 1,
            source_type: "sysmon".into(),
            wire_bytes: 96,
            payload: json!({
                "class_uid": 1007,
                "time": 1_775_900_000_000i64,
                "process": { "pid": 4242 }
            }),
            matched_rule_ids: Vec::new(),
        };
        let (bytes, _) = SegmentWriter::write_to_vec(
            vec![rec.clone()],
            WriterConfig {
                segment_id: "p2-non-time-flag".into(),
                tenant_id: "t1".into(),
                ..Default::default()
            }
            .with_format_version(crate::storage::SEGMENT_FORMAT_VERSION_V3),
        )
        .unwrap();
        let mut reader =
            SegmentReader::open_header(Arc::new(MemoryByteReader::new(bytes))).unwrap();
        reader
            .footer
            .stripes[0]
            .columns
            .get_mut("process.pid")
            .expect("process.pid column present")
            .has_time_eq_event_time = true;

        assert!(matches!(
            reader.read_stripe_columns(0, &["process.pid"]),
            Err(StorageError::Corrupt { kind: "TimeEqEventTime", .. })
        ));
        assert!(matches!(
            reader.read_stripe_columns_for_rows(0, &["process.pid"], &[0]),
            Err(StorageError::Corrupt { kind: "TimeEqEventTime", .. })
        ));
        assert!(matches!(
            reader.fetch_raw_event_by_id(&rec.id),
            Err(StorageError::Corrupt { kind: "TimeEqEventTime", .. })
        ));
    }
}
