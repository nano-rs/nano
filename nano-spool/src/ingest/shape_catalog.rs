// SPDX-License-Identifier: AGPL-3.0-or-later

//! Strictly tenant-isolated, memory-bounded per-source structural shape catalog (`NAN-6207`).
//!
//! Tracks distinct log shapes seen per `(tenant_id, source_type)` directly on the ingest hot path
//! with near-zero steady-state overhead, guaranteeing that rare 0.1% event types are never drowned
//! out by 99.9% high-volume noisy shapes during Etch parser creation, drift repair, or auto-heal.
//!
//! ## Guarantees
//! - **Strict Tenant Isolation (`P0-08`):** Keyed strictly by `(tenant_id, source_type)` where
//!   `tenant_id` is trimmed case-sensitively (defaulting to `"default"` only when empty) and
//!   `source_type` is trimmed & ASCII-lowercased. Distinct tenants NEVER share shapes, counters,
//!   or raw exemplars.
//! - **Bounded Memory & LRU Eviction:**
//!   - `MAX_SHAPES_PER_SOURCE = 128`
//!   - `MAX_EXEMPLARS_PER_SHAPE = 2`
//!   - `MAX_EXEMPLAR_BYTES = 96 KiB` (retains large webhooks like GitHub 85 KiB payloads; skips
//!     storing raw text for larger payloads while still tracking shape counters)
//!   - `MAX_BYTES_PER_SOURCE = 512 KiB`
//!   - Global cap configurable via `NANO_SHAPE_CATALOG_MAX_BYTES` (default `32 MiB`, clamped
//!     `1 MiB..=256 MiB`) with exact atomic byte accounting and global LRU eviction across
//!     `(tenant_id, source_type)` buckets.
//! - **Ultra-Low-Overhead Hot-Path Sampling:**
//!   - **100% capture** when `unmatched || drifted` (quarantined, `class_uid == 0`,
//!     `unmapped.parse_fallback == true`, VRL error, or novel unmapped key spike).
//!   - **Healthy events:** 100% capture for the first 256 healthy events per `(tenant, source)`,
//!     then lock-free **1-in-64** sampling so 63/64 healthy events skip with zero shape scan and
//!     zero mutex lock.
//! - **Stratified Round-Robin Query:** prioritizes unmatched/drifted shapes first and takes 1
//!   exemplar per distinct shape across all eligible shapes before taking a 2nd exemplar from any
//!   shape.
//! - **GDPR Art. 17 Compliance:** [`SourceShapeCatalog::scrub_for_gdpr`] removes matching raw
//!   exemplars for a single tenant, cleans empty exemplar lists, and accurately decrements both
//!   per-source and global byte counters.

use crate::ingest::fingerprint::{compute_shape_key, DEFAULT_TENANT_ID};
use serde::{Deserialize, Serialize};
use std::borrow::{Borrow, Cow};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};

/// Maximum distinct structural shapes tracked per `(tenant_id, source_type)`.
pub const MAX_SHAPES_PER_SOURCE: usize = 128;
/// Maximum raw exemplars stored per distinct shape.
pub const MAX_EXEMPLARS_PER_SHAPE: usize = 2;
/// Maximum UTF-8 byte length of a single stored exemplar (96 KiB — fits 85 KiB GitHub webhooks).
pub const MAX_EXEMPLAR_BYTES: usize = 96 * 1024;
/// Maximum retained raw exemplar bytes per `(tenant_id, source_type)` bucket (512 KiB).
pub const MAX_BYTES_PER_SOURCE: usize = 512 * 1024;
/// Default global memory cap across all `(tenant_id, source_type)` buckets (32 MiB).
pub const DEFAULT_SHAPE_CATALOG_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Cumulative raw sample byte cap for a single stratified sample response (`1_800 KiB`, leaving
/// ~248 KiB JSON framing headroom below `MAX_FORGE_TOTAL_BYTES = 2 MiB` so downstream `synth` /
/// `repair` / auto-heal payloads never trip HTTP 413; Fable R1 P2-1).
pub const MAX_STRATIFIED_SAMPLE_TOTAL_BYTES: usize = 1_800 * 1024;
/// Safe lower clamp for `NANO_SHAPE_CATALOG_MAX_BYTES` (1 MiB).
pub const MIN_SHAPE_CATALOG_MAX_BYTES: usize = 1024 * 1024;
/// Safe upper clamp for `NANO_SHAPE_CATALOG_MAX_BYTES` (256 MiB).
pub const MAX_SHAPE_CATALOG_MAX_BYTES: usize = 256 * 1024 * 1024;
/// Environment variable configuring the global shape catalog memory cap.
pub const ENV_SHAPE_CATALOG_MAX_BYTES: &str = "NANO_SHAPE_CATALOG_MAX_BYTES";
/// Number of initial healthy events captured at 100% per `(tenant_id, source_type)`.
pub const HEALTHY_WARMUP_FULL_CAPTURE: u64 = 256;
/// Steady-state sampling stride on healthy events after warmup (1-in-64).
pub const HEALTHY_SAMPLE_STRIDE: u64 = 64;
/// Hard ceiling on tracked `(tenant_id, source_type)` source buckets to bound metadata memory.
pub const MAX_CATALOG_SOURCES: usize = 4_096;

#[inline]
fn normalize_catalog_tenant_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Cow::Borrowed(DEFAULT_TENANT_ID)
    } else if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

#[inline]
fn normalize_catalog_source_cow(raw: &str) -> Cow<'_, str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Cow::Borrowed("unknown")
    } else if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    }
}

/// Canonical tenant key (trimmed and ASCII-lowercased to match the platform-wide canonical
/// lowercase tenant contract across `scope.rs`, `server.rs`, `registry.rs`, `forge_bridge.rs`,
/// `live_store.rs`, and `parsers_forge.rs`; defaults to [`DEFAULT_TENANT_ID`] when blank).
#[inline]
pub fn normalize_catalog_tenant_id(raw: &str) -> String {
    normalize_catalog_tenant_cow(raw).into_owned()
}

/// Canonical source type key (trimmed and ASCII-lowercased, defaulting to `"unknown"` when blank).
#[inline]
pub fn normalize_catalog_source_type(raw: &str) -> String {
    normalize_catalog_source_cow(raw).into_owned()
}

/// Filter mode for [`SourceShapeCatalog::sample_stratified`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SampleMode {
    /// Return exemplars across all observed shapes, prioritizing unmatched & drifted shapes first.
    #[default]
    All,
    /// Return exemplars strictly from shapes with unmatched (`class_uid == 0`, quarantined,
    /// `parse_fallback`) or drifted observations.
    Unmatched,
    /// Return exemplars strictly from shapes with drifted observations (fallback or unmapped spike).
    Drifted,
}

impl SampleMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "all" => Some(Self::All),
            "unmatched" => Some(Self::Unmatched),
            "drifted" => Some(Self::Drifted),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Unmatched => "unmatched",
            Self::Drifted => "drifted",
        }
    }
}

/// Summary telemetry for one observed structural shape within a `(tenant_id, source_type)` bucket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShapeSummary {
    /// 16-char lowercase hex encoding of the 64-bit `xxh3` shape hash (JSON/JS precision-safe).
    pub shape_hash: String,
    /// Compact bounded human-readable shape label (`<= 96` UTF-8 bytes).
    pub shape_label: String,
    pub total_count: u64,
    pub unmatched_count: u64,
    pub drifted_count: u64,
    pub exemplar_count: usize,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

/// Stratified sampling response produced by [`SourceShapeCatalog::sample_stratified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StratifiedSampleResult {
    pub source_type: String,
    pub mode: SampleMode,
    pub total_shapes_seen: usize,
    pub unmatched_shapes_seen: usize,
    pub samples: Vec<String>,
    pub shapes: Vec<ShapeSummary>,
}

trait CatalogKeyLike {
    fn key_parts(&self) -> (&str, &str);
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SourceCatalogKey {
    tenant_id: String,
    source_type: String,
}

impl CatalogKeyLike for SourceCatalogKey {
    #[inline]
    fn key_parts(&self) -> (&str, &str) {
        (self.tenant_id.as_str(), self.source_type.as_str())
    }
}

impl Hash for SourceCatalogKey {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

struct SourceCatalogKeyRef<'a>(&'a str, &'a str);

impl CatalogKeyLike for SourceCatalogKeyRef<'_> {
    #[inline]
    fn key_parts(&self) -> (&str, &str) {
        (self.0, self.1)
    }
}

impl<'a> Borrow<dyn CatalogKeyLike + 'a> for SourceCatalogKey {
    #[inline]
    fn borrow(&self) -> &(dyn CatalogKeyLike + 'a) {
        self
    }
}

impl PartialEq for dyn CatalogKeyLike + '_ {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.key_parts() == other.key_parts()
    }
}

impl Eq for dyn CatalogKeyLike + '_ {}

impl Hash for dyn CatalogKeyLike + '_ {
    #[inline]
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.key_parts().hash(state);
    }
}

#[derive(Debug, Clone)]
struct ShapeEntry {
    shape_hash: u64,
    shape_label: String,
    total_count: u64,
    unmatched_count: u64,
    drifted_count: u64,
    first_seen_ms: i64,
    last_seen_ms: i64,
    last_access_seq: u64,
    exemplars: Vec<String>,
}

impl ShapeEntry {
    #[inline]
    fn exemplar_bytes(&self) -> usize {
        self.exemplars.iter().map(String::len).sum()
    }

    #[inline]
    fn is_problem(&self) -> bool {
        self.unmatched_count > 0 || self.drifted_count > 0
    }
}

#[derive(Debug, Default)]
struct SourceShapesState {
    shapes: HashMap<u64, ShapeEntry>,
    bytes: usize,
    /// Set to `true` once this bucket has been removed from `SourceShapeCatalog::sources`
    /// and drained; prevents a concurrent `record_event` holding a cloned `Arc` from pushing
    /// exemplars into a detached bucket and leaking `global_bytes`.
    evicted: bool,
}

#[derive(Debug)]
struct SourceCatalogBucket {
    healthy_seen: AtomicU64,
    last_access_seq: AtomicU64,
    bucket_bytes: AtomicUsize,
    state: Mutex<SourceShapesState>,
}

impl SourceCatalogBucket {
    fn new(access_seq: u64) -> Self {
        Self {
            healthy_seen: AtomicU64::new(0),
            last_access_seq: AtomicU64::new(access_seq),
            bucket_bytes: AtomicUsize::new(0),
            state: Mutex::new(SourceShapesState::default()),
        }
    }
}

#[inline]
fn atomic_saturating_sub(target: &AtomicUsize, delta: usize) {
    if delta == 0 {
        return;
    }
    let mut cur = target.load(Ordering::Acquire);
    while let Err(next) = target.compare_exchange_weak(
        cur,
        cur.saturating_sub(delta),
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        cur = next;
    }
}

/// Resolve the configured global memory ceiling for [`SourceShapeCatalog`] from an optional
/// environment lookup closure (supports bare byte counts or human sizes like `"32MB"`, `"64MiB"`,
/// clamped into `[1 MiB, 256 MiB]`).
pub fn resolve_shape_catalog_max_bytes<F>(lookup: F) -> usize
where
    F: Fn(&str) -> Option<String>,
{
    lookup(ENV_SHAPE_CATALOG_MAX_BYTES)
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !nano_budget::is_auto_or_empty(s))
        .and_then(nano_budget::parse_human_memory_bytes)
        .map(|b| b.clamp(MIN_SHAPE_CATALOG_MAX_BYTES, MAX_SHAPE_CATALOG_MAX_BYTES))
        .unwrap_or(DEFAULT_SHAPE_CATALOG_MAX_BYTES)
}

/// Strictly tenant-isolated, bounded in-memory structural shape catalog for live ingest streams.
///
/// Lock hierarchy (deadlock-free by construction):
/// - Level 1: `sources` (`RwLock`) — read-locked briefly to clone an `Arc<SourceCatalogBucket>`, or
///   write-locked briefly on new `(tenant, source)` insertion / cold bucket removal.
/// - Level 2: `bucket.state` (`Mutex`) — NEVER acquired while holding `sources`, and `sources` is
///   NEVER acquired while holding `bucket.state`.
pub struct SourceShapeCatalog {
    sources: RwLock<HashMap<SourceCatalogKey, Arc<SourceCatalogBucket>>>,
    global_bytes: AtomicUsize,
    access_clock: AtomicU64,
    max_global_bytes: usize,
    max_bytes_per_source: usize,
    max_shapes_per_source: usize,
    max_exemplar_bytes: usize,
    max_sources: usize,
}

impl std::fmt::Debug for SourceShapeCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceShapeCatalog")
            .field("global_bytes", &self.global_bytes.load(Ordering::Relaxed))
            .field("max_global_bytes", &self.max_global_bytes)
            .field("source_buckets", &self.source_bucket_count())
            .finish()
    }
}

impl Default for SourceShapeCatalog {
    fn default() -> Self {
        Self::from_env()
    }
}

impl SourceShapeCatalog {
    /// Construct a catalog honoring `NANO_SHAPE_CATALOG_MAX_BYTES` (clamped `1 MiB..=256 MiB`)
    /// or otherwise using the cgroup-scaled process budget (`32 MiB` on `>= 6 GiB` hosts, scaled
    /// down proportionally on sub-6 GiB containers in lockstep with `sizing.rs`).
    pub fn from_env() -> Self {
        Self::with_max_bytes(crate::sizing::resolved_shape_catalog_max_bytes())
    }

    /// Construct a catalog with an explicit global memory cap in bytes (suitable for both
    /// production sizing and tight-cap scale-boundary unit tests).
    pub fn with_max_bytes(max_global_bytes: usize) -> Self {
        let cap = max_global_bytes.max(1);
        Self {
            sources: RwLock::new(HashMap::new()),
            global_bytes: AtomicUsize::new(0),
            access_clock: AtomicU64::new(0),
            max_global_bytes: cap,
            max_bytes_per_source: MAX_BYTES_PER_SOURCE.min(cap),
            max_shapes_per_source: MAX_SHAPES_PER_SOURCE,
            max_exemplar_bytes: MAX_EXEMPLAR_BYTES,
            max_sources: MAX_CATALOG_SOURCES,
        }
    }

    /// Current exact retained raw exemplar bytes across all tenants and sources.
    #[inline]
    pub fn global_bytes(&self) -> usize {
        self.global_bytes.load(Ordering::Acquire)
    }

    /// Configured global retained exemplar byte ceiling.
    #[inline]
    pub fn max_global_bytes(&self) -> usize {
        self.max_global_bytes
    }

    /// Current number of active `(tenant_id, source_type)` buckets.
    pub fn source_bucket_count(&self) -> usize {
        self.sources
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Current retained raw exemplar bytes for one `(tenant_id, source_type)` bucket.
    pub fn source_bytes(&self, tenant_id: &str, source_type: &str) -> usize {
        let norm_tenant = normalize_catalog_tenant_cow(tenant_id);
        let norm_source = normalize_catalog_source_cow(source_type);
        let lookup = SourceCatalogKeyRef(norm_tenant.as_ref(), norm_source.as_ref());
        let map = self.sources.read().unwrap_or_else(|e| e.into_inner());
        map.get(&lookup as &dyn CatalogKeyLike)
            .map(|b| b.bucket_bytes.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn get_or_create_bucket(
        &self,
        key: &SourceCatalogKey,
        access_seq: u64,
    ) -> Arc<SourceCatalogBucket> {
        self.get_or_create_bucket_parts(&key.tenant_id, &key.source_type, Some(access_seq))
    }

    fn get_or_create_bucket_parts(
        &self,
        tenant_id: &str,
        source_type: &str,
        initial_access_seq: Option<u64>,
    ) -> Arc<SourceCatalogBucket> {
        let lookup = SourceCatalogKeyRef(tenant_id, source_type);
        {
            let map = self.sources.read().unwrap_or_else(|e| e.into_inner());
            if let Some(bucket) = map.get(&lookup as &dyn CatalogKeyLike) {
                return Arc::clone(bucket);
            }
        }

        let access_seq = initial_access_seq
            .unwrap_or_else(|| self.access_clock.fetch_add(1, Ordering::Relaxed) + 1);
        let evicted_bucket: Option<Arc<SourceCatalogBucket>>;
        let inserted = {
            let mut map = self.sources.write().unwrap_or_else(|e| e.into_inner());
            if let Some(bucket) = map.get(&lookup as &dyn CatalogKeyLike) {
                return Arc::clone(bucket);
            }
            evicted_bucket = if map.len() >= self.max_sources {
                let victim_key = map
                    .iter()
                    .min_by_key(|(_, b)| b.last_access_seq.load(Ordering::Relaxed))
                    .map(|(k, _)| k.clone());
                victim_key.and_then(|vk| map.remove(&vk))
            } else {
                None
            };
            let bucket = Arc::new(SourceCatalogBucket::new(access_seq));
            map.insert(
                SourceCatalogKey {
                    tenant_id: tenant_id.to_string(),
                    source_type: source_type.to_string(),
                },
                Arc::clone(&bucket),
            );
            bucket
        };

        // Drain any evicted cold bucket OUTSIDE `self.sources` write lock to uphold lock hierarchy.
        if let Some(victim) = evicted_bucket {
            self.drain_bucket_exemplars(&victim);
        }

        inserted
    }

    /// Create a batch-scoped recorder that resolves each `(tenant_id, source_type)` bucket once
    /// per batch and batches skipped healthy-event `healthy_seen` updates to eliminate per-event
    /// global `RwLock` / `Arc` / `access_clock` contention (`NAN-6235`).
    pub fn batch(&self) -> ShapeCatalogBatch<'_> {
        ShapeCatalogBatch {
            catalog: self,
            buckets: Vec::new(),
        }
    }

    fn drain_bucket_exemplars(&self, bucket: &SourceCatalogBucket) -> usize {
        let mut guard = bucket.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.evicted = true;
        let mut freed = 0usize;
        for entry in guard.shapes.values_mut() {
            for ex in entry.exemplars.drain(..) {
                freed = freed.saturating_add(ex.len());
            }
        }
        guard.bytes = guard.bytes.saturating_sub(freed);
        if freed > 0 {
            atomic_saturating_sub(&bucket.bucket_bytes, freed);
            atomic_saturating_sub(&self.global_bytes, freed);
        }
        freed
    }

    /// Observe one raw event on the ingest hot path for `(tenant_id, source_type)`.
    ///
    /// - When `unmatched || drifted`, captures **100%** of events.
    /// - When healthy (`!unmatched && !drifted`), captures **100%** for the first 256 events per
    ///   `(tenant_id, source_type)` and **1-in-64** thereafter via a lock-free atomic counter.
    pub fn record_event(
        &self,
        tenant_id: &str,
        source_type: &str,
        raw: &str,
        unmatched: bool,
        drifted: bool,
        now_ms: i64,
    ) {
        let raw_trimmed = raw.trim();
        if raw_trimmed.is_empty() {
            return;
        }
        let norm_tenant = normalize_catalog_tenant_cow(tenant_id);
        let norm_source = normalize_catalog_source_cow(source_type);
        let lookup = SourceCatalogKeyRef(norm_tenant.as_ref(), norm_source.as_ref());

        // Fast path: borrowed lookup (zero heap allocs) and check 1-in-64 healthy skip BEFORE
        // cloning `Arc<SourceCatalogBucket>` or bumping the global `access_clock` atomic.
        let existing_bucket = {
            let map = self.sources.read().unwrap_or_else(|e| e.into_inner());
            if let Some(bucket) = map.get(&lookup as &dyn CatalogKeyLike) {
                if !unmatched && !drifted {
                    let seq = bucket.healthy_seen.fetch_add(1, Ordering::Relaxed);
                    if seq >= HEALTHY_WARMUP_FULL_CAPTURE
                        && (seq & (HEALTHY_SAMPLE_STRIDE - 1)) != 0
                    {
                        return;
                    }
                }
                Some(Arc::clone(bucket))
            } else {
                None
            }
        };

        let bucket = match existing_bucket {
            Some(b) => b,
            None => {
                let b = self.get_or_create_bucket_parts(
                    norm_tenant.as_ref(),
                    norm_source.as_ref(),
                    None,
                );
                if !unmatched && !drifted {
                    let seq = b.healthy_seen.fetch_add(1, Ordering::Relaxed);
                    if seq >= HEALTHY_WARMUP_FULL_CAPTURE
                        && (seq & (HEALTHY_SAMPLE_STRIDE - 1)) != 0
                    {
                        return;
                    }
                }
                b
            }
        };

        let _ = self.record_sampled_into_bucket(
            &bucket,
            norm_tenant.as_ref(),
            norm_source.as_ref(),
            raw_trimmed,
            unmatched,
            drifted,
            now_ms,
        );
    }

    /// Record a selected (sampled / warmup / unmatched / drifted) event into `bucket`.
    /// Returns `false` if `bucket` had already been detached by concurrent eviction.
    #[allow(clippy::too_many_arguments)]
    fn record_sampled_into_bucket(
        &self,
        bucket: &SourceCatalogBucket,
        norm_tenant: &str,
        norm_source: &str,
        raw_trimmed: &str,
        unmatched: bool,
        drifted: bool,
        now_ms: i64,
    ) -> bool {
        let access_seq = self.access_clock.fetch_add(1, Ordering::Relaxed) + 1;
        // Compute structural shape OUTSIDE any mutex.
        let (shape_hash, shape_label) = compute_shape_key(raw_trimmed);
        bucket.last_access_seq.store(access_seq, Ordering::Relaxed);

        let raw_len = raw_trimmed.len();
        let can_store_exemplar =
            raw_len <= self.max_exemplar_bytes && raw_len <= self.max_global_bytes;

        {
            let mut state = bucket.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.evicted {
                // Bucket was detached by concurrent LRU/capacity eviction; bail out cleanly
                // so detached buckets can never leak retained bytes in `global_bytes`.
                return false;
            }

            // Evict coldest shape if this source is already at `MAX_SHAPES_PER_SOURCE`.
            if !state.shapes.contains_key(&shape_hash)
                && state.shapes.len() >= self.max_shapes_per_source
            {
                let incoming_is_problem = unmatched || drifted;
                let victim_hash = if incoming_is_problem {
                    state
                        .shapes
                        .values()
                        .filter(|e| !e.is_problem())
                        .min_by_key(|e| e.last_access_seq)
                        .or_else(|| state.shapes.values().min_by_key(|e| e.last_access_seq))
                        .map(|e| e.shape_hash)
                } else {
                    state
                        .shapes
                        .values()
                        .min_by_key(|e| e.last_access_seq)
                        .map(|e| e.shape_hash)
                };
                if let Some(vh) = victim_hash {
                    if let Some(removed) = state.shapes.remove(&vh) {
                        let freed = removed.exemplar_bytes();
                        if freed > 0 {
                            state.bytes = state.bytes.saturating_sub(freed);
                            atomic_saturating_sub(&bucket.bucket_bytes, freed);
                            atomic_saturating_sub(&self.global_bytes, freed);
                        }
                    }
                }
            }

            let entry = state.shapes.entry(shape_hash).or_insert_with(|| ShapeEntry {
                shape_hash,
                shape_label: shape_label.clone(),
                total_count: 0,
                unmatched_count: 0,
                drifted_count: 0,
                first_seen_ms: now_ms,
                last_seen_ms: now_ms,
                last_access_seq: access_seq,
                exemplars: Vec::new(),
            });

            entry.total_count = entry.total_count.saturating_add(1);
            if unmatched {
                entry.unmatched_count = entry.unmatched_count.saturating_add(1);
            }
            if drifted {
                entry.drifted_count = entry.drifted_count.saturating_add(1);
            }
            if now_ms < entry.first_seen_ms {
                entry.first_seen_ms = now_ms;
            }
            if now_ms > entry.last_seen_ms {
                entry.last_seen_ms = now_ms;
            }
            entry.last_access_seq = access_seq;

            if can_store_exemplar {
                let already_present = entry.exemplars.iter().any(|e| e == raw_trimmed);
                let problem_refresh = (unmatched || drifted)
                    && !already_present
                    && entry.exemplars.len() >= MAX_EXEMPLARS_PER_SHAPE
                    && entry.unmatched_count.saturating_add(entry.drifted_count)
                        <= MAX_EXEMPLARS_PER_SHAPE as u64;

                let need_push = !already_present
                    && (entry.exemplars.len() < MAX_EXEMPLARS_PER_SHAPE || problem_refresh);

                if need_push {
                    // If refreshing a freshly unmatched/drifted shape that already held healthy
                    // exemplars, drop its oldest exemplar first.
                    if problem_refresh && !entry.exemplars.is_empty() {
                        let old = entry.exemplars.remove(0);
                        let freed = old.len();
                        state.bytes = state.bytes.saturating_sub(freed);
                        atomic_saturating_sub(&bucket.bucket_bytes, freed);
                        atomic_saturating_sub(&self.global_bytes, freed);
                    }

                    // Drop mutable borrow on `entry` to enforce per-source byte budget.
                    let mut budget_ok = state.bytes.saturating_add(raw_len) <= self.max_bytes_per_source;
                    while !budget_ok {
                        // Prefer trimming a 2nd exemplar from the coldest other shape before
                        // stripping any shape's last exemplar, and prefer healthy shapes first.
                        let victim = state
                            .shapes
                            .values()
                            .filter(|e| e.shape_hash != shape_hash && e.exemplars.len() > 1)
                            .min_by_key(|e| (e.is_problem(), e.last_access_seq))
                            .or_else(|| {
                                state
                                    .shapes
                                    .values()
                                    .filter(|e| e.shape_hash != shape_hash && !e.exemplars.is_empty())
                                    .min_by_key(|e| (e.is_problem(), e.last_access_seq))
                            })
                            .map(|e| e.shape_hash);
                        let Some(vh) = victim else {
                            break;
                        };
                        if let Some(other) = state.shapes.get_mut(&vh) {
                            if let Some(popped) = other.exemplars.pop() {
                                let freed = popped.len();
                                state.bytes = state.bytes.saturating_sub(freed);
                                atomic_saturating_sub(&bucket.bucket_bytes, freed);
                                atomic_saturating_sub(&self.global_bytes, freed);
                            }
                        }
                        budget_ok =
                            state.bytes.saturating_add(raw_len) <= self.max_bytes_per_source;
                    }

                    if budget_ok {
                        if let Some(target) = state.shapes.get_mut(&shape_hash) {
                            target.exemplars.push(raw_trimmed.to_string());
                            state.bytes = state.bytes.saturating_add(raw_len);
                            bucket.bucket_bytes.fetch_add(raw_len, Ordering::AcqRel);
                            self.global_bytes.fetch_add(raw_len, Ordering::AcqRel);
                        }
                    }
                }
            }
        }

        // Enforce global memory ceiling via bounded cross-source LRU eviction.
        if self.global_bytes.load(Ordering::Acquire) > self.max_global_bytes {
            let protected = SourceCatalogKey {
                tenant_id: norm_tenant.to_string(),
                source_type: norm_source.to_string(),
            };
            self.evict_global_lru(&protected);
        }
        true
    }

    fn evict_global_lru(&self, protected_key: &SourceCatalogKey) {
        let mut candidates: Vec<(SourceCatalogKey, u64, Arc<SourceCatalogBucket>)> = {
            let map = self.sources.read().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .filter(|(_, b)| b.bucket_bytes.load(Ordering::Acquire) > 0)
                .map(|(k, b)| (k.clone(), b.last_access_seq.load(Ordering::Relaxed), Arc::clone(b)))
                .collect()
        };

        // Evict coldest other `(tenant, source)` buckets first; evict from `protected_key` last.
        candidates.sort_by_key(|(k, seq, _)| (k == protected_key, *seq));

        let mut emptied_keys: Vec<(SourceCatalogKey, u64)> = Vec::new();

        for (cand_key, snapshot_seq, bucket) in candidates {
            if self.global_bytes.load(Ordering::Acquire) <= self.max_global_bytes {
                break;
            }
            let mut state = bucket.state.lock().unwrap_or_else(|e| e.into_inner());
            while self.global_bytes.load(Ordering::Acquire) > self.max_global_bytes
                && state.bytes > 0
            {
                // Pop exemplars from coldest shape in this bucket (prefer 2nd exemplars first).
                let victim_hash = state
                    .shapes
                    .values()
                    .filter(|e| e.exemplars.len() > 1)
                    .min_by_key(|e| (e.is_problem(), e.last_access_seq))
                    .or_else(|| {
                        state
                            .shapes
                            .values()
                            .filter(|e| !e.exemplars.is_empty())
                            .min_by_key(|e| (e.is_problem(), e.last_access_seq))
                    })
                    .map(|e| e.shape_hash);
                let Some(vh) = victim_hash else {
                    break;
                };
                if let Some(entry) = state.shapes.get_mut(&vh) {
                    if let Some(popped) = entry.exemplars.pop() {
                        let freed = popped.len();
                        state.bytes = state.bytes.saturating_sub(freed);
                        atomic_saturating_sub(&bucket.bucket_bytes, freed);
                        atomic_saturating_sub(&self.global_bytes, freed);
                    }
                }
            }
            let now_empty = state.bytes == 0;
            drop(state);

            if now_empty && &cand_key != protected_key {
                emptied_keys.push((cand_key, snapshot_seq));
            }
        }

        // Prune cold emptied source buckets so unbounded distinct source names do not accumulate.
        // Mark & drain removed buckets OUTSIDE `self.sources` write lock to uphold lock hierarchy
        // and reclaim any bytes that raced in before removal.
        if !emptied_keys.is_empty() {
            let mut removed_buckets: Vec<Arc<SourceCatalogBucket>> = Vec::new();
            {
                let mut map = self.sources.write().unwrap_or_else(|e| e.into_inner());
                for (ek, snapshot_seq) in emptied_keys {
                    let removable = map.get(&ek).is_some_and(|b| {
                        b.bucket_bytes.load(Ordering::Acquire) == 0
                            && b.last_access_seq.load(Ordering::Relaxed) == snapshot_seq
                    });
                    if removable {
                        if let Some(removed) = map.remove(&ek) {
                            removed_buckets.push(removed);
                        }
                    }
                }
            }
            for removed in removed_buckets {
                self.drain_bucket_exemplars(&removed);
            }
        }
    }

    /// Return up to `limit` stratified exemplars for `(tenant_id, source_type)`.
    ///
    /// - Prioritizes unmatched/drifted shapes first when `mode == SampleMode::All` (or filters
    ///   strictly when `mode == SampleMode::Unmatched` / `SampleMode::Drifted`).
    /// - Round-robins 1 exemplar per distinct shape BEFORE taking a 2nd exemplar from any shape so
    ///   a 0.1% rare event shape is NEVER drowned out by a 99.9% noisy event shape.
    pub fn sample_stratified(
        &self,
        tenant_id: &str,
        source_type: &str,
        mode: SampleMode,
        limit: usize,
    ) -> StratifiedSampleResult {
        let norm_tenant = normalize_catalog_tenant_id(tenant_id);
        let norm_source = normalize_catalog_source_type(source_type);
        let cap = limit.clamp(1, 256);

        let key = SourceCatalogKey {
            tenant_id: norm_tenant,
            source_type: norm_source.clone(),
        };

        let bucket = self
            .sources
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned();

        let Some(bucket) = bucket else {
            return StratifiedSampleResult {
                source_type: norm_source,
                mode,
                total_shapes_seen: 0,
                unmatched_shapes_seen: 0,
                samples: Vec::new(),
                shapes: Vec::new(),
            };
        };

        let snapshot: Vec<ShapeEntry> = {
            let state = bucket.state.lock().unwrap_or_else(|e| e.into_inner());
            state.shapes.values().cloned().collect()
        };

        let total_shapes_seen = snapshot.len();
        let unmatched_shapes_seen = snapshot.iter().filter(|e| e.is_problem()).count();

        let mut eligible: Vec<ShapeEntry> = snapshot
            .into_iter()
            .filter(|e| match mode {
                SampleMode::All => true,
                SampleMode::Unmatched => e.unmatched_count > 0 || e.drifted_count > 0,
                SampleMode::Drifted => e.drifted_count > 0,
            })
            .collect();

        // Deterministic priority ordering:
        // 1. Unmatched / drifted shapes strictly first
        // 2. Higher problem count first
        // 3. Most recently observed first
        // 4. Deterministic shape_hash tie-breaker
        eligible.sort_by(|a, b| {
            b.is_problem()
                .cmp(&a.is_problem())
                .then_with(|| {
                    b.unmatched_count
                        .saturating_add(b.drifted_count)
                        .cmp(&a.unmatched_count.saturating_add(a.drifted_count))
                })
                .then_with(|| b.last_seen_ms.cmp(&a.last_seen_ms))
                .then_with(|| a.shape_hash.cmp(&b.shape_hash))
        });

        // Round-robin 1 exemplar per distinct shape BEFORE taking a 2nd exemplar from any shape,
        // respecting `MAX_STRATIFIED_SAMPLE_TOTAL_BYTES` so large webhooks never push downstream
        // forge requests over the 2 MiB wire cap (skip oversized entries and continue across smaller shapes).
        let mut samples = Vec::with_capacity(cap.min(eligible.len() * MAX_EXEMPLARS_PER_SHAPE));
        let mut seen_text: HashSet<String> = HashSet::new();
        let mut total_sample_bytes = 0usize;
        for round in 0..MAX_EXEMPLARS_PER_SHAPE {
            if samples.len() >= cap {
                break;
            }
            for entry in &eligible {
                if samples.len() >= cap {
                    break;
                }
                if let Some(ex) = entry.exemplars.get(round) {
                    if total_sample_bytes.saturating_add(ex.len())
                        > MAX_STRATIFIED_SAMPLE_TOTAL_BYTES
                    {
                        continue;
                    }
                    if seen_text.insert(ex.clone()) {
                        total_sample_bytes = total_sample_bytes.saturating_add(ex.len());
                        samples.push(ex.clone());
                    }
                }
            }
        }

        let shapes: Vec<ShapeSummary> = eligible
            .iter()
            .map(|e| ShapeSummary {
                shape_hash: format!("{:016x}", e.shape_hash),
                shape_label: e.shape_label.clone(),
                total_count: e.total_count,
                unmatched_count: e.unmatched_count,
                drifted_count: e.drifted_count,
                exemplar_count: e.exemplars.len(),
                first_seen_ms: e.first_seen_ms,
                last_seen_ms: e.last_seen_ms,
            })
            .collect();

        StratifiedSampleResult {
            source_type: norm_source,
            mode,
            total_shapes_seen,
            unmatched_shapes_seen,
            samples,
            shapes,
        }
    }

    /// NAN-6208: Clear stale `unmatched_count` and `drifted_count` counters for
    /// `(tenant_id, source_type)` after a newly promoted or repaired parser is hot-swapped live
    /// so Phase 1 rare-shape evolution does not re-trigger hourly on already-healed exemplars.
    ///
    /// Preserves `total_count` and retained exemplars so `SampleMode::All` retains full shape
    /// coverage while `SampleMode::Unmatched` / `SampleMode::Drifted` reset to 0 until fresh
    /// unmatched/drifted traffic actually arrives under the new parser.
    pub fn reset_unmatched_counts(&self, tenant_id: &str, source_type: &str) -> usize {
        let norm_tenant = normalize_catalog_tenant_cow(tenant_id);
        let norm_source = normalize_catalog_source_cow(source_type);
        let lookup = SourceCatalogKeyRef(norm_tenant.as_ref(), norm_source.as_ref());
        let bucket = self
            .sources
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&lookup as &dyn CatalogKeyLike)
            .cloned();
        let Some(bucket) = bucket else {
            return 0;
        };
        Self::reset_bucket_unmatched_counts(&bucket)
    }

    /// Global variant of [`Self::reset_unmatched_counts`] used when a global parser is
    /// hot-swapped across all tenants.
    pub fn reset_unmatched_counts_all_tenants(&self, source_type: &str) -> usize {
        let norm_source = normalize_catalog_source_type(source_type);
        let buckets: Vec<Arc<SourceCatalogBucket>> = {
            let map = self.sources.read().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .filter(|(k, _)| k.source_type == norm_source)
                .map(|(_, b)| Arc::clone(b))
                .collect()
        };
        buckets
            .iter()
            .map(|b| Self::reset_bucket_unmatched_counts(b))
            .sum()
    }

    fn reset_bucket_unmatched_counts(bucket: &SourceCatalogBucket) -> usize {
        let mut state = bucket.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut reset_shapes = 0usize;
        for entry in state.shapes.values_mut() {
            if entry.unmatched_count > 0 || entry.drifted_count > 0 {
                entry.unmatched_count = 0;
                entry.drifted_count = 0;
                reset_shapes += 1;
            }
        }
        reset_shapes
    }

    /// GDPR Art. 17 erasure for a single tenant: removes every retained raw exemplar matching
    /// `matches_subject`, decrements per-source & global byte counters accurately, and cleans up
    /// emptied shape exemplar lists.
    ///
    /// Strictly isolated to `tenant_id` — other tenants are never inspected or modified.
    /// Returns the number of scrubbed exemplars/labels.
    pub fn scrub_for_gdpr(
        &self,
        tenant_id: &str,
        matches_subject: impl Fn(&str) -> bool,
    ) -> usize {
        let norm_tenant = normalize_catalog_tenant_id(tenant_id);
        let buckets: Vec<Arc<SourceCatalogBucket>> = {
            let map = self.sources.read().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .filter(|(k, _)| k.tenant_id == norm_tenant)
                .map(|(_, b)| Arc::clone(b))
                .collect()
        };

        let mut removed_count = 0usize;
        for bucket in buckets {
            let mut state = bucket.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut freed_bytes = 0usize;
            let mut emptied_shapes: Vec<u64> = Vec::new();

            for entry in state.shapes.values_mut() {
                let had_exemplars = !entry.exemplars.is_empty();
                let before_len = entry.exemplars.len();
                let mut kept = Vec::with_capacity(before_len);
                for ex in entry.exemplars.drain(..) {
                    if matches_subject(&ex) {
                        freed_bytes = freed_bytes.saturating_add(ex.len());
                        removed_count = removed_count.saturating_add(1);
                    } else {
                        kept.push(ex);
                    }
                }
                entry.exemplars = kept;

                if matches_subject(&entry.shape_label) {
                    entry.shape_label = "scrubbed".to_string();
                    removed_count = removed_count.saturating_add(1);
                }

                // Cleanly remove shapes whose exemplar list was completely emptied by erasure.
                if had_exemplars && entry.exemplars.is_empty() {
                    emptied_shapes.push(entry.shape_hash);
                }
            }

            for sh in emptied_shapes {
                state.shapes.remove(&sh);
            }

            if freed_bytes > 0 {
                state.bytes = state.bytes.saturating_sub(freed_bytes);
                atomic_saturating_sub(&bucket.bucket_bytes, freed_bytes);
                atomic_saturating_sub(&self.global_bytes, freed_bytes);
            }
        }

        removed_count
    }

    /// Adapter bridging [`Self::scrub_for_gdpr`] into `GdprMemoryScrubber::scrub_text(tenant, &mut s)`
    /// hooks (`UnknownQuarantine::set_extra_scrub_hook`, HTTP `/internal/storage/gdpr/erase`, and
    /// `control_plane_sync` background GDPR jobs).
    pub fn scrub_with_mutator(&self, scrub: &dyn Fn(&str, &mut String) -> bool) -> usize {
        let tenants: HashSet<String> = {
            let map = self.sources.read().unwrap_or_else(|e| e.into_inner());
            map.keys().map(|k| k.tenant_id.clone()).collect()
        };
        let mut total = 0usize;
        for tid in tenants {
            total += self.scrub_for_gdpr(&tid, |text| {
                let mut probe = text.to_string();
                scrub(&tid, &mut probe)
            });
        }
        total
    }
}

struct CachedShapeBucket {
    tenant_id: String,
    source_type: String,
    bucket: Arc<SourceCatalogBucket>,
    /// True once `bucket.healthy_seen >= HEALTHY_WARMUP_FULL_CAPTURE` has been observed.
    steady_state: bool,
    /// Next post-warmup local healthy sequence index for 1-in-64 sampling.
    local_seq: u64,
    /// Skipped healthy events accumulated locally and flushed once per 64 events or on drop.
    pending_healthy: u64,
}

/// Batch-scoped shape catalog recorder (`NAN-6235`).
///
/// Resolves each `(tenant_id, source_type)` `Arc<SourceCatalogBucket>` once per batch and batches
/// skipped healthy-event increments into `bucket.healthy_seen`, eliminating per-event global
/// `RwLock`, `Arc` clone/drop, `access_clock`, and `String` allocation overhead while preserving
/// exact 256-event warmup + 1-in-64 healthy sampling and 100% unmatched/drifted capture.
pub struct ShapeCatalogBatch<'a> {
    catalog: &'a SourceShapeCatalog,
    buckets: Vec<CachedShapeBucket>,
}

impl<'a> ShapeCatalogBatch<'a> {
    /// Observe one raw event within this ingest batch.
    pub fn record_event(
        &mut self,
        tenant_id: &str,
        source_type: &str,
        raw: &str,
        unmatched: bool,
        drifted: bool,
        now_ms: i64,
    ) {
        let raw_trimmed = raw.trim();
        if raw_trimmed.is_empty() {
            return;
        }
        let norm_tenant = normalize_catalog_tenant_cow(tenant_id);
        let norm_source = normalize_catalog_source_cow(source_type);

        let idx = if let Some(pos) = self.buckets.iter().position(|b| {
            b.tenant_id == norm_tenant.as_ref() && b.source_type == norm_source.as_ref()
        }) {
            pos
        } else {
            let bucket = self.catalog.get_or_create_bucket_parts(
                norm_tenant.as_ref(),
                norm_source.as_ref(),
                None,
            );
            self.buckets.push(CachedShapeBucket {
                tenant_id: norm_tenant.into_owned(),
                source_type: norm_source.into_owned(),
                bucket,
                steady_state: false,
                local_seq: 0,
                pending_healthy: 0,
            });
            self.buckets.len() - 1
        };

        let entry = &mut self.buckets[idx];
        if !unmatched && !drifted {
            if entry.steady_state {
                let seq = entry.local_seq;
                entry.local_seq = entry.local_seq.wrapping_add(1);
                if (seq & (HEALTHY_SAMPLE_STRIDE - 1)) != 0 {
                    entry.pending_healthy = entry.pending_healthy.saturating_add(1);
                    return;
                }
                let add = entry.pending_healthy.saturating_add(1);
                entry.pending_healthy = 0;
                entry.bucket.healthy_seen.fetch_add(add, Ordering::Relaxed);
            } else {
                let seq = entry.bucket.healthy_seen.fetch_add(1, Ordering::Relaxed);
                if seq >= HEALTHY_WARMUP_FULL_CAPTURE {
                    entry.steady_state = true;
                    entry.local_seq = seq.wrapping_add(1);
                    if (seq & (HEALTHY_SAMPLE_STRIDE - 1)) != 0 {
                        return;
                    }
                }
            }
        }

        if !self.catalog.record_sampled_into_bucket(
            &entry.bucket,
            &entry.tenant_id,
            &entry.source_type,
            raw_trimmed,
            unmatched,
            drifted,
            now_ms,
        ) {
            // Cached bucket was concurrently LRU-evicted mid-batch; flush nothing into the
            // detached bucket and re-resolve once so unmatched/drifted events are never lost.
            entry.pending_healthy = 0;
            entry.steady_state = false;
            entry.bucket = self.catalog.get_or_create_bucket_parts(
                &entry.tenant_id,
                &entry.source_type,
                None,
            );
            if !unmatched && !drifted {
                let seq = entry.bucket.healthy_seen.fetch_add(1, Ordering::Relaxed);
                if seq >= HEALTHY_WARMUP_FULL_CAPTURE {
                    entry.steady_state = true;
                    entry.local_seq = seq.wrapping_add(1);
                    if (seq & (HEALTHY_SAMPLE_STRIDE - 1)) != 0 {
                        return;
                    }
                }
            }
            let _ = self.catalog.record_sampled_into_bucket(
                &entry.bucket,
                &entry.tenant_id,
                &entry.source_type,
                raw_trimmed,
                unmatched,
                drifted,
                now_ms,
            );
        }
    }

    /// Flush all locally accumulated `healthy_seen` deltas into their buckets.
    pub fn flush(&mut self) {
        for entry in &mut self.buckets {
            if entry.pending_healthy > 0 {
                entry
                    .bucket
                    .healthy_seen
                    .fetch_add(entry.pending_healthy, Ordering::Relaxed);
                entry.pending_healthy = 0;
            }
        }
    }
}

impl Drop for ShapeCatalogBatch<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

/// Stratify an already-fetched batch of raw log lines (e.g. cold-start 24h storage fallback) in
/// memory at **100% capture** using [`compute_shape_key`], round-robining 1 exemplar per distinct
/// shape before taking a 2nd exemplar from any shape (`NAN-6207`).
pub fn stratify_raw_samples_in_memory(
    source_type: &str,
    mode: SampleMode,
    raw_samples: &[String],
    limit: usize,
    now_ms: i64,
) -> StratifiedSampleResult {
    let norm_source = normalize_catalog_source_type(source_type);
    let cap = limit.clamp(1, 256);
    let mut by_hash: HashMap<u64, ShapeEntry> = HashMap::new();
    let is_unmatched = !matches!(mode, SampleMode::All);
    let is_drifted = matches!(mode, SampleMode::Drifted);

    for (idx, raw) in raw_samples.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_EXEMPLAR_BYTES {
            continue;
        }
        let (shape_hash, shape_label) = compute_shape_key(trimmed);
        if !by_hash.contains_key(&shape_hash) && by_hash.len() >= MAX_SHAPES_PER_SOURCE {
            continue;
        }
        let entry = by_hash.entry(shape_hash).or_insert_with(|| ShapeEntry {
            shape_hash,
            shape_label,
            total_count: 0,
            unmatched_count: 0,
            drifted_count: 0,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            last_access_seq: idx as u64,
            exemplars: Vec::new(),
        });
        entry.total_count = entry.total_count.saturating_add(1);
        if is_unmatched {
            entry.unmatched_count = entry.unmatched_count.saturating_add(1);
        }
        if is_drifted {
            entry.drifted_count = entry.drifted_count.saturating_add(1);
        }
        if entry.exemplars.len() < MAX_EXEMPLARS_PER_SHAPE
            && !entry.exemplars.iter().any(|e| e == trimmed)
        {
            entry.exemplars.push(trimmed.to_string());
        }
    }

    let mut shapes_vec: Vec<ShapeEntry> = by_hash.into_values().collect();
    shapes_vec.sort_by(|a, b| {
        b.is_problem()
            .cmp(&a.is_problem())
            .then_with(|| b.total_count.cmp(&a.total_count))
            .then_with(|| a.shape_hash.cmp(&b.shape_hash))
    });

    let total_shapes_seen = shapes_vec.len();
    let unmatched_shapes_seen = shapes_vec.iter().filter(|e| e.is_problem()).count();

    let mut samples = Vec::with_capacity(cap.min(shapes_vec.len() * MAX_EXEMPLARS_PER_SHAPE));
    let mut seen_text: HashSet<String> = HashSet::new();
    let mut total_sample_bytes = 0usize;
    for round in 0..MAX_EXEMPLARS_PER_SHAPE {
        if samples.len() >= cap {
            break;
        }
        for entry in &shapes_vec {
            if samples.len() >= cap {
                break;
            }
            if let Some(ex) = entry.exemplars.get(round) {
                if total_sample_bytes.saturating_add(ex.len()) > MAX_STRATIFIED_SAMPLE_TOTAL_BYTES {
                    continue;
                }
                if seen_text.insert(ex.clone()) {
                    total_sample_bytes = total_sample_bytes.saturating_add(ex.len());
                    samples.push(ex.clone());
                }
            }
        }
    }

    let shapes = shapes_vec
        .iter()
        .map(|e| ShapeSummary {
            shape_hash: format!("{:016x}", e.shape_hash),
            shape_label: e.shape_label.clone(),
            total_count: e.total_count,
            unmatched_count: e.unmatched_count,
            drifted_count: e.drifted_count,
            exemplar_count: e.exemplars.len(),
            first_seen_ms: e.first_seen_ms,
            last_seen_ms: e.last_seen_ms,
        })
        .collect();

    StratifiedSampleResult {
        source_type: norm_source,
        mode,
        total_shapes_seen,
        unmatched_shapes_seen,
        samples,
        shapes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_catalog_strict_tenant_isolation_and_canonical_lowercase_normalization() {
        let cat = SourceShapeCatalog::with_max_bytes(1024 * 1024);
        cat.record_event(
            "tenant-a",
            "okta",
            r#"{"eventType":"user.session.start","actor":"alice@a.test"}"#,
            false,
            false,
            1_000,
        );
        cat.record_event(
            "tenant-b",
            "okta",
            r#"{"eventType":"user.mfa.factor.activate","actor":"bob@b.test"}"#,
            true,
            false,
            2_000,
        );
        // Mixed-case `"Tenant-A"` MUST normalize canonically to `"tenant-a"` (matching the
        // platform-wide lowercase tenant contract across scope.rs / server.rs / live_store.rs).
        cat.record_event(
            "Tenant-A",
            "okta",
            r#"{"eventType":"policy.evaluate_sign_on","actor":"carol@a.test"}"#,
            false,
            false,
            3_000,
        );

        let a = cat.sample_stratified("tenant-a", "okta", SampleMode::All, 64);
        assert_eq!(a.total_shapes_seen, 2);
        assert_eq!(a.samples.len(), 2);
        assert!(a.samples.iter().any(|s| s.contains("alice@a.test")));
        assert!(a.samples.iter().any(|s| s.contains("carol@a.test")));
        assert!(a.samples.iter().all(|s| !s.contains("bob@b.test")));

        // Querying via `"Tenant-A"` resolves the exact same canonical bucket.
        let upper = cat.sample_stratified("Tenant-A", "okta", SampleMode::All, 64);
        assert_eq!(upper.total_shapes_seen, 2);
        assert_eq!(upper.samples.len(), 2);

        // Direct `scrub_for_gdpr("tenant-a", ...)` scrubs exemplars recorded under `"Tenant-A"` too!
        let scrubbed = cat.scrub_for_gdpr("tenant-a", |s| s.contains("carol@a.test"));
        assert_eq!(scrubbed, 1);
        let a_after = cat.sample_stratified("tenant-a", "okta", SampleMode::All, 64);
        assert_eq!(a_after.total_shapes_seen, 1);
        assert!(a_after.samples[0].contains("alice@a.test"));

        // Tenant-b remains strictly isolated.
        let b = cat.sample_stratified("tenant-b", "okta", SampleMode::All, 64);
        assert_eq!(b.total_shapes_seen, 1);
        assert_eq!(b.unmatched_shapes_seen, 1);
        assert!(b.samples[0].contains("bob@b.test"));
    }

    #[test]
    fn stratified_round_robin_surfaces_rare_shapes_and_prioritizes_unmatched() {
        let cat = SourceShapeCatalog::with_max_bytes(4 * 1024 * 1024);
        // 500 noisy healthy events of one shape
        for i in 0..500u32 {
            let raw = format!(
                r#"{{"event_simpleName":"DnsRequest","DomainName":"h{i}.example.com","aid":"a1"}}"#
            );
            cat.record_event("default", "crowdstrike_fdr", &raw, false, false, 1_000 + i as i64);
        }
        // 1 rare healthy shape (captured during warmup or unmatched) + 2 rare unmatched shapes
        cat.record_event(
            "default",
            "crowdstrike_fdr",
            r#"{"event_simpleName":"ProcessRollup2","FileName":"cmd.exe","CommandLine":"whoami"}"#,
            true,
            false,
            2_000,
        );
        cat.record_event(
            "default",
            "crowdstrike_fdr",
            r#"{"event_simpleName":"UserLogon","UserName":"alice","LogonType":10}"#,
            true,
            true,
            2_001,
        );

        // Even with limit=3, ALL 3 distinct shapes must appear (1 exemplar per shape before any 2nd)!
        let all = cat.sample_stratified("default", "crowdstrike_fdr", SampleMode::All, 3);
        assert_eq!(all.total_shapes_seen, 3);
        assert_eq!(all.unmatched_shapes_seen, 2);
        assert_eq!(all.samples.len(), 3);
        // First two samples must be the unmatched/drifted shapes!
        assert!(
            all.samples[0].contains("UserLogon") || all.samples[0].contains("ProcessRollup2"),
            "unmatched/drifted shape must come first: {:?}",
            all.samples
        );
        assert!(all.samples.iter().any(|s| s.contains("DnsRequest")));
        assert!(all.samples.iter().any(|s| s.contains("ProcessRollup2")));
        assert!(all.samples.iter().any(|s| s.contains("UserLogon")));

        let unmatched =
            cat.sample_stratified("default", "crowdstrike_fdr", SampleMode::Unmatched, 64);
        assert_eq!(unmatched.samples.len(), 2);
        assert!(unmatched.samples.iter().all(|s| !s.contains("DnsRequest")));

        let drifted = cat.sample_stratified("default", "crowdstrike_fdr", SampleMode::Drifted, 64);
        assert_eq!(drifted.samples.len(), 1);
        assert!(drifted.samples[0].contains("UserLogon"));
    }

    #[test]
    fn healthy_hot_path_samples_1_in_64_after_256_while_unmatched_is_100_pct() {
        let cat = SourceShapeCatalog::with_max_bytes(4 * 1024 * 1024);
        // First 256 healthy events captured 100%; next 640 healthy events captured at 1-in-64 (10)
        for i in 0..(256 + 640) {
            let raw = format!(r#"{{"event_simpleName":"DnsRequest","seq":{i}}}"#);
            cat.record_event("t1", "cs", &raw, false, false, 1_000 + i as i64);
        }
        let res = cat.sample_stratified("t1", "cs", SampleMode::All, 64);
        assert_eq!(res.shapes.len(), 1);
        assert_eq!(res.shapes[0].total_count, 256 + 10);

        // Now send 50 unmatched events -> 100% captured (never skipped by 1-in-64 gate!)
        for i in 0..50 {
            let raw = format!(r#"{{"event_simpleName":"NovelAlert","seq":{i}}}"#);
            cat.record_event("t1", "cs", &raw, true, false, 5_000 + i as i64);
        }
        let res2 = cat.sample_stratified("t1", "cs", SampleMode::Unmatched, 64);
        assert_eq!(res2.shapes.len(), 1);
        assert_eq!(res2.shapes[0].unmatched_count, 50);
    }

    #[test]
    fn oversized_exemplar_tracks_counts_without_storing_text_and_github_85k_fits() {
        let cat = SourceShapeCatalog::with_max_bytes(4 * 1024 * 1024);

        // 85 KiB webhook (<= 96 KiB MAX_EXEMPLAR_BYTES) MUST be stored intact.
        let pad_85k = "x".repeat(85 * 1024);
        let gh_85k = format!(r#"{{"action":"completed","payload":"{pad_85k}"}}"#);
        assert!(gh_85k.len() <= MAX_EXEMPLAR_BYTES);
        cat.record_event("t1", "github_audit", &gh_85k, false, false, 1_000);
        assert_eq!(cat.global_bytes(), gh_85k.len());

        // 100 KiB payload (> 96 KiB MAX_EXEMPLAR_BYTES) MUST track counts but skip exemplar bytes.
        let pad_100k = "y".repeat(100 * 1024);
        let huge = format!(r#"{{"action":"oversized_blob","payload":"{pad_100k}"}}"#);
        assert!(huge.len() > MAX_EXEMPLAR_BYTES);
        cat.record_event("t1", "github_audit", &huge, true, false, 2_000);

        let res = cat.sample_stratified("t1", "github_audit", SampleMode::All, 64);
        assert_eq!(res.total_shapes_seen, 2);
        assert_eq!(res.unmatched_shapes_seen, 1);
        assert_eq!(res.samples.len(), 1);
        assert_eq!(res.samples[0].len(), gh_85k.len());
        assert_eq!(cat.global_bytes(), gh_85k.len());
    }

    #[test]
    fn tight_cap_global_lru_eviction_and_exact_byte_accounting_under_flood() {
        // Scale global cap tightly near fixture size: 12 KiB cap across 40 sources sending 1 KiB each.
        let cap = 12 * 1024;
        let cat = SourceShapeCatalog::with_max_bytes(cap);
        let payload_pad = "a".repeat(950);

        for src_idx in 0..40usize {
            let tenant = format!("tenant-{}", src_idx % 5);
            let source = format!("src-{src_idx:02}");
            let raw = format!(
                r#"{{"eventName":"Evt{src_idx}","blob":"{payload_pad}"}}"#
            );
            cat.record_event(&tenant, &source, &raw, true, false, 10_000 + src_idx as i64);
            assert!(
                cat.global_bytes() <= cap,
                "global_bytes {} exceeded tight cap {} at step {src_idx}",
                cat.global_bytes(),
                cap
            );
        }

        // Hottest recent source survived, coldest early source was evicted.
        let hot = cat.sample_stratified("tenant-4", "src-39", SampleMode::All, 10);
        assert_eq!(hot.samples.len(), 1);
        let cold = cat.sample_stratified("tenant-0", "src-00", SampleMode::All, 10);
        assert!(cold.samples.is_empty(), "coldest source should be LRU-evicted");

        // Exact accounting invariant: global_bytes == sum of all retained exemplar bytes.
        let mut exact_sum = 0usize;
        for src_idx in 0..40usize {
            let tenant = format!("tenant-{}", src_idx % 5);
            let source = format!("src-{src_idx:02}");
            let s = cat.sample_stratified(&tenant, &source, SampleMode::All, 10);
            let src_sum: usize = s.samples.iter().map(String::len).sum();
            assert_eq!(cat.source_bytes(&tenant, &source), src_sum);
            exact_sum += src_sum;
        }
        assert_eq!(cat.global_bytes(), exact_sum);
    }

    #[test]
    fn gdpr_scrub_purges_matching_tenant_exemplars_and_decrements_bytes_accurately() {
        let cat = SourceShapeCatalog::with_max_bytes(1024 * 1024);
        let pii = r#"{"eventName":"UserLogin","email":"alice.gdpr@victim.example","ip":"10.0.0.1"}"#;
        let clean = r#"{"eventName":"UserLogin","email":"bob.keep@victim.example","ip":"10.0.0.2"}"#;
        let pii_only_shape =
            r#"{"eventName":"PasswordReset","email":"alice.gdpr@victim.example","code":"123"}"#;

        cat.record_event("tenant-a", "idp", pii, false, false, 1_000);
        cat.record_event("tenant-a", "idp", clean, false, false, 1_001);
        cat.record_event("tenant-a", "idp", pii_only_shape, true, false, 1_002);
        // Identical PII in tenant-b MUST remain untouched when scrubbing tenant-a.
        cat.record_event("tenant-b", "idp", pii, false, false, 1_003);

        let before = pii.len() + clean.len() + pii_only_shape.len() + pii.len();
        assert_eq!(cat.global_bytes(), before);

        let scrubbed = cat.scrub_for_gdpr("tenant-a", |s| s.contains("alice.gdpr@victim.example"));
        assert_eq!(scrubbed, 2);

        let a_after = cat.sample_stratified("tenant-a", "idp", SampleMode::All, 64);
        assert_eq!(a_after.samples, vec![clean.to_string()]);
        assert_eq!(a_after.total_shapes_seen, 1, "emptied PII-only shape should be removed");
        assert_eq!(cat.source_bytes("tenant-a", "idp"), clean.len());

        let b_after = cat.sample_stratified("tenant-b", "idp", SampleMode::All, 64);
        assert_eq!(b_after.samples, vec![pii.to_string()]);
        assert_eq!(cat.source_bytes("tenant-b", "idp"), pii.len());
        assert_eq!(cat.global_bytes(), clean.len() + pii.len());
    }

    #[test]
    fn env_resolver_clamps_to_safe_floor_and_ceiling() {
        assert_eq!(
            resolve_shape_catalog_max_bytes(|_| None),
            DEFAULT_SHAPE_CATALOG_MAX_BYTES
        );
        assert_eq!(
            resolve_shape_catalog_max_bytes(|_| Some("64KB".to_string())),
            MIN_SHAPE_CATALOG_MAX_BYTES
        );
        assert_eq!(
            resolve_shape_catalog_max_bytes(|_| Some("2GB".to_string())),
            MAX_SHAPE_CATALOG_MAX_BYTES
        );
        assert_eq!(
            resolve_shape_catalog_max_bytes(|_| Some("48MiB".to_string())),
            48 * 1024 * 1024
        );
    }

    #[test]
    fn enforces_max_shapes_per_source_128_and_per_source_512kib_byte_cap() {
        let cat = SourceShapeCatalog::with_max_bytes(8 * 1024 * 1024);

        // 1. Feed 180 distinct shapes into a single source -> capped at MAX_SHAPES_PER_SOURCE (128).
        for i in 0..180usize {
            let raw = format!(
                r#"{{"event_simpleName":"ShapeType_{i:03}","seq":{i},"host":"h-{i}"}}"#
            );
            cat.record_event("t1", "poly_src", &raw, true, false, 1_000 + i as i64);
        }
        let sampled = cat.sample_stratified("t1", "poly_src", SampleMode::All, 256);
        assert_eq!(sampled.total_shapes_seen, MAX_SHAPES_PER_SOURCE);
        assert_eq!(sampled.shapes.len(), MAX_SHAPES_PER_SOURCE);
        assert!(
            sampled.samples.iter().any(|s| s.contains("ShapeType_179")),
            "most recent shape must survive per-source shape LRU eviction"
        );
        assert!(
            !sampled.samples.iter().any(|s| s.contains("ShapeType_000")),
            "coldest early shape should be evicted past MAX_SHAPES_PER_SOURCE"
        );

        // 2. Feed 12 distinct 64 KiB shapes into a single source (768 KiB total) ->
        //    per-source retained bytes MUST remain <= MAX_BYTES_PER_SOURCE (512 KiB)
        //    with exact global accounting!
        let pad_64k = "z".repeat(64 * 1024);
        for i in 0..12usize {
            let raw = format!(
                r#"{{"eventName":"BigShape_{i:02}","payload":"{pad_64k}"}}"#
            );
            assert!(raw.len() <= MAX_EXEMPLAR_BYTES);
            cat.record_event("t1", "big_src", &raw, true, false, 10_000 + i as i64);
            assert!(
                cat.source_bytes("t1", "big_src") <= MAX_BYTES_PER_SOURCE,
                "source_bytes {} exceeded MAX_BYTES_PER_SOURCE {} at step {i}",
                cat.source_bytes("t1", "big_src"),
                MAX_BYTES_PER_SOURCE
            );
        }
        let big = cat.sample_stratified("t1", "big_src", SampleMode::All, 32);
        let retained_big_bytes: usize = big.samples.iter().map(String::len).sum();
        assert_eq!(cat.source_bytes("t1", "big_src"), retained_big_bytes);
        assert!(retained_big_bytes <= MAX_BYTES_PER_SOURCE);
        assert!(
            big.samples.iter().any(|s| s.contains("BigShape_11")),
            "newest 64 KiB shape must be retained"
        );

        // Global bytes == exact sum across both sources.
        assert_eq!(
            cat.global_bytes(),
            cat.source_bytes("t1", "poly_src") + cat.source_bytes("t1", "big_src")
        );
    }

    #[test]
    fn orphaned_evicted_bucket_never_leaks_global_bytes() {
        let cat = SourceShapeCatalog::with_max_bytes(4 * 1024);
        let key = SourceCatalogKey {
            tenant_id: "t1".to_string(),
            source_type: "ephemeral".to_string(),
        };
        let bucket = cat.get_or_create_bucket(&key, 1);
        cat.record_event(
            "t1",
            "ephemeral",
            r#"{"eventName":"First","pad":"1234567890"}"#,
            true,
            false,
            1_000,
        );
        assert!(cat.global_bytes() > 0);

        // Simulate eviction removing and draining the bucket while a concurrent caller still holds `bucket`.
        {
            let mut map = cat.sources.write().unwrap();
            map.remove(&key);
        }
        cat.drain_bucket_exemplars(&bucket);
        assert_eq!(cat.global_bytes(), 0);
        assert!(bucket.state.lock().unwrap().evicted);
    }

    #[test]
    fn stratify_raw_samples_enforces_cumulative_total_byte_cap_while_keeping_smaller_shapes() {
        let pad_85k = "w".repeat(85 * 1024);
        let mut raw_samples = Vec::new();
        // 30 distinct 85 KiB GitHub-style webhook shapes (~2.55 MiB total > 1.8 MiB cap)
        for i in 0..30usize {
            raw_samples.push(format!(
                r#"{{"action":"hook_{i:02}","payload":"{pad_85k}"}}"#
            ));
        }
        // Plus 3 compact rare shapes that MUST still fit in the remaining byte budget!
        for i in 0..3usize {
            raw_samples.push(format!(r#"{{"action":"tiny_rare_{i}","ok":true}}"#));
        }

        let res = stratify_raw_samples_in_memory("github", SampleMode::All, &raw_samples, 64, 1_000);
        let total_bytes: usize = res.samples.iter().map(String::len).sum();
        assert!(
            total_bytes <= MAX_STRATIFIED_SAMPLE_TOTAL_BYTES,
            "cumulative stratified bytes {total_bytes} exceeded cap {MAX_STRATIFIED_SAMPLE_TOTAL_BYTES}"
        );
        assert!(
            res.samples.len() >= 20,
            "expected ~21 webhooks + 3 tiny shapes, got {}",
            res.samples.len()
        );
        for i in 0..3usize {
            let needle = format!("tiny_rare_{i}");
            assert!(
                res.samples.iter().any(|s| s.contains(&needle)),
                "smaller shape `{needle}` must still be selected in remaining byte budget"
            );
        }
    }

    #[test]
    fn nan_6208_reset_unmatched_counts_clears_only_target_tenant_and_preserves_all_mode_exemplars()
    {
        let cat = SourceShapeCatalog::with_max_bytes(4 * 1024 * 1024);
        let raw_a = r#"{"event":"rare_shape_a","user":"alice"}"#;
        let raw_b = r#"{"event":"rare_shape_b","user":"bob"}"#;
        cat.record_event("tenant-a", "acme_audit", raw_a, true, true, 1_000);
        cat.record_event("tenant-b", "acme_audit", raw_b, true, false, 1_000);

        assert_eq!(
            cat.sample_stratified("tenant-a", "acme_audit", SampleMode::Unmatched, 10)
                .unmatched_shapes_seen,
            1
        );

        let reset = cat.reset_unmatched_counts("tenant-a", "acme_audit");
        assert_eq!(reset, 1);

        let unmatched_a =
            cat.sample_stratified("tenant-a", "acme_audit", SampleMode::Unmatched, 10);
        assert_eq!(unmatched_a.unmatched_shapes_seen, 0);
        assert!(unmatched_a.samples.is_empty());

        // `SampleMode::All` still retains the exemplar and total shape count!
        let all_a = cat.sample_stratified("tenant-a", "acme_audit", SampleMode::All, 10);
        assert_eq!(all_a.total_shapes_seen, 1);
        assert_eq!(all_a.samples.len(), 1);

        // Tenant B is completely untouched!
        let unmatched_b =
            cat.sample_stratified("tenant-b", "acme_audit", SampleMode::Unmatched, 10);
        assert_eq!(unmatched_b.unmatched_shapes_seen, 1);
        assert_eq!(unmatched_b.samples.len(), 1);
    }

    #[test]
    fn nan_6235_shape_catalog_batch_preserves_exact_warmup_stride_and_healthy_seen() {
        let cat = SourceShapeCatalog::with_max_bytes(4 * 1024 * 1024);
        {
            let mut batch = cat.batch();
            // 256 warmup + 640 steady-state healthy events (10 sampled) across one batch.
            for i in 0..(HEALTHY_WARMUP_FULL_CAPTURE + 640) {
                let raw = format!(r#"{{"event_simpleName":"DnsRequest","seq":{i}}}"#);
                batch.record_event("t1", "cs", &raw, false, false, 1_000 + i as i64);
            }
            // Plus 25 unmatched events -> 100% captured even after warmup.
            for i in 0..25u64 {
                let raw = format!(r#"{{"event_simpleName":"NovelAlert","seq":{i}}}"#);
                batch.record_event("t1", "cs", &raw, true, false, 5_000 + i as i64);
            }
            // Also send 17 more healthy events to exercise Drop flush of partial stride remainder.
            for i in 0..17u64 {
                let raw = format!(r#"{{"event_simpleName":"DnsRequest","seq":{i}}}"#);
                batch.record_event("t1", "cs", &raw, false, false, 6_000 + i as i64);
            }
        }

        // Verify exact `healthy_seen` count after Drop flush.
        let key = SourceCatalogKey {
            tenant_id: "t1".to_string(),
            source_type: "cs".to_string(),
        };
        let healthy_seen = {
            let map = cat.sources.read().unwrap();
            map.get(&key)
                .unwrap()
                .healthy_seen
                .load(Ordering::Relaxed)
        };
        assert_eq!(healthy_seen, HEALTHY_WARMUP_FULL_CAPTURE + 640 + 17);

        let all = cat.sample_stratified("t1", "cs", SampleMode::All, 64);
        assert_eq!(all.total_shapes_seen, 2);
        assert_eq!(all.unmatched_shapes_seen, 1);
        let dns_shape = all
            .shapes
            .iter()
            .find(|s| s.unmatched_count == 0)
            .expect("healthy shape present");
        // 256 warmup + 10 from 640 (seq 256, 320, ..., 832) + 1 from tail (seq 896) = 267
        assert_eq!(dns_shape.total_count, 256 + 10 + 1);
        let unmatched = cat.sample_stratified("t1", "cs", SampleMode::Unmatched, 64);
        assert_eq!(unmatched.shapes.len(), 1);
        assert_eq!(unmatched.shapes[0].unmatched_count, 25);
    }
}
