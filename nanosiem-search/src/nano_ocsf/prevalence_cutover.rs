// SPDX-License-Identifier: AGPL-3.0-or-later

//! Zero-ClickHouse Cutover Helpers (NAN-6008) on [`NanoOcsfBackend`].
//!
//! Keeps all additive Prevalence Explorer/Detail/Export, System Overview,
//! Storage/NVMe Health, Retention Eviction, and O(segments) Live Field Discovery
//! methods cleanly isolated from `backend.rs` and `cutover.rs` to eliminate merge
//! conflicts while preserving 100% fail-closed [`ScopeSet`] RBAC enforcement.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::Hash;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use nano_spool::query::{optimize_plan, NplPlan, PipeStage, SortKey};
use nano_spool::storage::{
    compute_wal_dir_bytes, event_utc_day_bucket, evict_expired_segments, query_fs_stats,
    open_matching_live_segments, ColumnDtype, LiveSegment, LiveStoreSnapshot, SegmentManifest,
    SegmentReader, TIER_L0, TIER_L1, TIER_L2,
};
use nano_spool::types::{
    extract_registered_domain, format_parent_child_process, normalize_process_basename, CmpOp,
    FilterExpr, PrevalenceEntityKind, PrevalenceRecord, RbacScope, SegmentMeta,
};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::internal_domains::InternalDomains;
use nanosiem_core::prevalence::coverage::{PrevalenceCoverageState, PrevalenceProductState};
use nanosiem_core::prevalence::{
    is_wrapper_process, ArtifactDetailResponse, ArtifactExplorerItem, ArtifactExplorerResponse,
    ArtifactFileNameEntry, ArtifactGeoEntry, ArtifactHostEntry, ArtifactInlineContext,
    ArtifactNetworkEntry, ArtifactProcessEntry, ArtifactSourceEntry, ArtifactThreatIntelEntry,
    ArtifactType, ArtifactUserEntry, PrevalenceConfig, PrevalenceData, TimeWindow,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::adapter::{filter_2004_segments_with_masks, prevalence_snapshot_direct_read_allowed};
use super::backend::NanoOcsfBackend;
use super::scoped_prevalence::{ScopedPrevalence, SourceCoverage};
use super::prevalence_extract::{
    artifact_type_to_kind, extract_first_public_xff_value, extract_row_child_process,
    extract_src_ip_from_row, extract_web_src_ip_from_row,
    is_web_flat_row, normalize_prevalence_artifact, resolve_artifact_type,
    OCSF_PARENT_PROCESS_COLUMNS as PARENT_PROCESS_COLUMNS,
    OCSF_PROCESS_COLUMNS as CHILD_PROCESS_COLUMNS, PREVALENCE_DOMAIN_COLUMNS as DOMAIN_COLUMNS,
    PREVALENCE_DST_IP_COLUMNS as DST_IP_COLUMNS, PREVALENCE_HASH_COLUMNS as HASH_COLUMNS,
    PREVALENCE_SRC_IP_COLUMNS as SRC_IP_COLUMNS,
    PREVALENCE_WEB_CLASSIFIER_COLUMNS as WEB_CLASSIFIER_COLUMNS,
    PREVALENCE_WEB_SRC_IP_COLUMNS as WEB_SRC_IP_COLUMNS,
};
use crate::error::SearchError;

const EXPLORER_DAILY_DAYS: usize = 30;
const DETAIL_SCAN_CAP: usize = 20_000;
const INLINE_CONTEXT_SCAN_CAP: usize = 10_000;
const RBAC_ARTIFACT_SCAN_CAP: usize = 10_000;
const RBAC_FIELD_SAMPLE_CAP: usize = 512;
const RBAC_FIELD_SAMPLE_MAX_SEGMENTS: usize = 16;
const RBAC_FIELD_SAMPLE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(1);
const UNRESTRICTED_PREVALENCE_CACHE_MAX_ENTRIES: usize = 16;
const UNRESTRICTED_PREVALENCE_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const RESTRICTED_PREVALENCE_CACHE_MAX_ENTRIES: usize = 8;
const RESTRICTED_PREVALENCE_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
const EXPLORER_PAGE_CACHE_MAX_ENTRIES: usize = 64;
const EXPLORER_PAGE_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;

fn configured_detail_scan_cap() -> usize {
    DETAIL_SCAN_CAP.saturating_mul(
        nano_budget::RuntimeResourceBudget::detect().scale_tier_multiplier(),
    )
}

fn configured_inline_context_scan_cap() -> usize {
    INLINE_CONTEXT_SCAN_CAP.saturating_mul(
        nano_budget::RuntimeResourceBudget::detect().scale_tier_multiplier(),
    )
}

pub(crate) fn configured_rbac_artifact_scan_cap() -> usize {
    RBAC_ARTIFACT_SCAN_CAP.saturating_mul(
        nano_budget::RuntimeResourceBudget::detect().scale_tier_multiplier(),
    )
}

fn configured_unrestricted_prevalence_cache_max_bytes() -> usize {
    let mem = nano_budget::RuntimeResourceBudget::detect().effective_memory_bytes;
    let scaled = ((mem as u128).saturating_mul(2) / 100) as usize;
    scaled.clamp(UNRESTRICTED_PREVALENCE_CACHE_MAX_BYTES / 4, 512 * 1024 * 1024)
}

fn configured_restricted_prevalence_cache_max_bytes() -> usize {
    let mem = nano_budget::RuntimeResourceBudget::detect().effective_memory_bytes;
    let scaled = ((mem as u128) / 100) as usize;
    scaled.clamp(RESTRICTED_PREVALENCE_CACHE_MAX_BYTES / 2, 128 * 1024 * 1024)
}

fn configured_explorer_page_cache_max_bytes() -> usize {
    let mem = nano_budget::RuntimeResourceBudget::detect().effective_memory_bytes;
    let scaled = ((mem as u128) / 100) as usize;
    scaled.clamp(EXPLORER_PAGE_CACHE_MAX_BYTES / 2, 128 * 1024 * 1024)
}

// ============================================================================
// CP-11 / Opus H3: Byte-Bounded Scope-Partitioned Prevalence Snapshot & Explorer LRU Caches
// ============================================================================

struct ByteBoundedLruCache<K, V> {
    max_entries: usize,
    max_bytes: usize,
    current_bytes: usize,
    tick: u64,
    entries: HashMap<K, (u64, usize, V)>,
    lru_order: BTreeMap<u64, K>,
}

impl<K: Clone + Eq + Hash, V: Clone> ByteBoundedLruCache<K, V> {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
            current_bytes: 0,
            tick: 0,
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
        }
    }

    fn get(&mut self, key: &K) -> Option<V> {
        let (old_tick, _, val) = self.entries.get_mut(key)?;
        let prev = *old_tick;
        self.tick = self.tick.wrapping_add(1);
        *old_tick = self.tick;
        let out = val.clone();
        self.lru_order.remove(&prev);
        self.lru_order.insert(self.tick, key.clone());
        Some(out)
    }

    fn remove_key(&mut self, key: &K) {
        if let Some((old_tick, bytes, _)) = self.entries.remove(key) {
            self.lru_order.remove(&old_tick);
            self.current_bytes = self.current_bytes.saturating_sub(bytes);
        }
    }

    /// Insert `key -> val` accounting for `bytes`, immediately evicting any superseded older
    /// entries matching `supersede_pred` (e.g. stale generations for the same tenant/scope) and
    /// enforcing BOTH `max_entries` and `max_bytes` hard ceilings (`Opus H3`).
    fn insert_with_supersede<F>(&mut self, key: K, val: V, bytes: usize, mut supersede_pred: F)
    where
        F: FnMut(&K) -> bool,
    {
        self.remove_key(&key);
        let superseded: Vec<K> = self
            .entries
            .keys()
            .filter(|k| supersede_pred(k))
            .cloned()
            .collect();
        for old_k in superseded {
            self.remove_key(&old_k);
        }
        // Never exceed the hard byte ceiling for a single oversized entry.
        if bytes > self.max_bytes {
            return;
        }
        while self.entries.len() >= self.max_entries
            || self.current_bytes.saturating_add(bytes) > self.max_bytes
        {
            if let Some((&oldest_tick, _)) = self.lru_order.iter().next() {
                if let Some(evict_key) = self.lru_order.remove(&oldest_tick) {
                    if let Some((_, evicted_bytes, _)) = self.entries.remove(&evict_key) {
                        self.current_bytes = self.current_bytes.saturating_sub(evicted_bytes);
                    }
                }
            } else {
                break;
            }
        }
        self.tick = self.tick.wrapping_add(1);
        self.lru_order.insert(self.tick, key.clone());
        self.entries.insert(key, (self.tick, bytes, val));
        self.current_bytes = self.current_bytes.saturating_add(bytes);
    }

    #[cfg(test)]
    fn current_bytes(&self) -> usize {
        self.current_bytes
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Complete RBAC partition key covering all three halves of [`ScopeSet`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ScopePartitionKey {
    deny_set: Vec<String>,
    artifact_deny_set: Vec<String>,
    signals_denied: bool,
}

impl ScopePartitionKey {
    fn from_scope(scope: &ScopeSet) -> Self {
        Self {
            deny_set: scope.deny_set().iter().cloned().collect(),
            artifact_deny_set: scope.artifact_deny_set().iter().cloned().collect(),
            signals_denied: scope.signals_denied(),
        }
    }
}

/// Key for the shared unrestricted sorted tenant prevalence snapshot (`Opus H3`).
///
/// Deliberately omits `snap.generation` and `snap.total_rows`: unrestricted prevalence depends
/// ONLY on the immutable [`PrevalenceSnapshot`] digest + tenant, so steady segment flushes NEVER
/// churn or duplicate the sorted snapshot!
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UnrestrictedPrevalenceKey {
    store_data_dir: PathBuf,
    prevalence_sha256: String,
    prevalence_revision: String,
    prevalence_built_at_ms: i64,
    tenant_id: String,
}

/// Key for an RBAC-restricted prevalence view ([`RestrictedPrevalenceView`]).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RestrictedPrevalenceKey {
    /// The caller's hard tenant boundary. `None` (no boundary) and `Some("default")` read the
    /// same snapshot entries but scan different segments, so they must never share a result.
    tenant_boundary: Option<String>,
    base_key: UnrestrictedPrevalenceKey,
    snapshot_generation: u64,
    total_rows: u64,
    scope_key: ScopePartitionKey,
    scan_window_hours: i64,
    risk_new: bool,
    now_bucket_60s: i64,
}

type PrevalenceEntryTuple = (PrevalenceEntityKind, String, PrevalenceRecord);
type UnrestrictedPrevalenceBase = Arc<Vec<PrevalenceEntryTuple>>;

/// What one restricted scope sees, in the base's sort order. Entries whose sources are all
/// allowed point into the shared base (4 bytes each, zero duplicated strings/records); entries
/// with a source this scope cannot read carry their own record, computed from readable events.
#[derive(Debug, Default)]
struct RestrictedPrevalenceView {
    /// `Ok(i)` is `base[i]`, `Err(i)` is `computed[i]`.
    order: Vec<Result<u32, u32>>,
    computed: Vec<PrevalenceEntryTuple>,
    /// Some readable events were not counted, so partially readable artifacts are left out.
    truncated: bool,
}

/// Sorted prevalence entries for one scope: the shared base for unrestricted scopes, a
/// [`RestrictedPrevalenceView`] over it for restricted ones.
#[derive(Clone)]
enum ScopedPrevalenceEntries {
    Unrestricted(UnrestrictedPrevalenceBase),
    Restricted {
        base: UnrestrictedPrevalenceBase,
        view: Arc<RestrictedPrevalenceView>,
    },
}

impl ScopedPrevalenceEntries {
    fn iter(&self) -> Box<dyn Iterator<Item = &PrevalenceEntryTuple> + '_> {
        match self {
            Self::Unrestricted(base) => Box::new(base.iter()),
            Self::Restricted { base, view } => {
                Box::new(view.order.iter().filter_map(|slot| match *slot {
                    Ok(i) => base.get(i as usize),
                    Err(i) => view.computed.get(i as usize),
                }))
            }
        }
    }

    fn truncated(&self) -> bool {
        match self {
            Self::Unrestricted(_) => false,
            Self::Restricted { view, .. } => view.truncated,
        }
    }
}

/// Canonical explorer order: `last_seen DESC, host_count ASC, event_count DESC, value ASC`.
fn cmp_prevalence_entries(a: &PrevalenceEntryTuple, b: &PrevalenceEntryTuple) -> std::cmp::Ordering {
    b.2.last_seen_ms
        .cmp(&a.2.last_seen_ms)
        .then_with(|| a.2.host_count.cmp(&b.2.host_count))
        .then_with(|| b.2.event_count.cmp(&a.2.event_count))
        .then_with(|| a.1.cmp(&b.1))
}

fn estimate_prevalence_base_bytes(entries: &[PrevalenceEntryTuple]) -> usize {
    let base_vec = entries.len().saturating_mul(std::mem::size_of::<PrevalenceEntryTuple>());
    let string_bytes: usize = entries.iter().map(|(_, s, _)| s.capacity()).sum();
    base_vec.saturating_add(string_bytes).max(64)
}

fn estimate_explorer_page_bytes(resp: &ArtifactExplorerResponse) -> usize {
    // Conservative byte estimate per page item (artifact string + 30-day heatmap + inline context).
    std::mem::size_of::<ArtifactExplorerResponse>()
        .saturating_add(resp.artifacts.len().saturating_mul(1_024))
        .max(256)
}

/// Cache key for complete [`ArtifactExplorerResponse`] pages (`CP-11` / `Opus H3`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ExplorerPageCacheKey {
    /// See [`RestrictedPrevalenceKey::tenant_boundary`]: heatmaps and context are scanned too.
    tenant_boundary: Option<String>,
    store_data_dir: PathBuf,
    snapshot_generation: u64,
    total_rows: u64,
    prevalence_sha256: String,
    prevalence_revision: String,
    prevalence_built_at_ms: i64,
    tenant_id: String,
    scope_key: ScopePartitionKey,
    artifact_type: Option<String>,
    time_window_hours: i64,
    risk_filter: Option<String>,
    search: Option<String>,
    limit: usize,
    offset: usize,
    rarity_threshold: u64,
    enable_hash_tracking: bool,
    enable_domain_tracking: bool,
    enable_ip_tracking: bool,
    internal_domains: Vec<String>,
    now_bucket_60s: i64,
}

static UNRESTRICTED_PREVALENCE_CACHE: OnceLock<
    Mutex<ByteBoundedLruCache<UnrestrictedPrevalenceKey, UnrestrictedPrevalenceBase>>,
> = OnceLock::new();
static RESTRICTED_PREVALENCE_CACHE: OnceLock<
    Mutex<ByteBoundedLruCache<RestrictedPrevalenceKey, Arc<RestrictedPrevalenceView>>>,
> = OnceLock::new();
static EXPLORER_PAGE_CACHE: OnceLock<
    Mutex<ByteBoundedLruCache<ExplorerPageCacheKey, Arc<ArtifactExplorerResponse>>>,
> = OnceLock::new();
static SCOPED_PREVALENCE_HITS: AtomicU64 = AtomicU64::new(0);
static SCOPED_PREVALENCE_MISSES: AtomicU64 = AtomicU64::new(0);
static EXPLORER_PAGE_HITS: AtomicU64 = AtomicU64::new(0);
static EXPLORER_PAGE_MISSES: AtomicU64 = AtomicU64::new(0);

fn unrestricted_prevalence_cache(
) -> &'static Mutex<ByteBoundedLruCache<UnrestrictedPrevalenceKey, UnrestrictedPrevalenceBase>> {
    UNRESTRICTED_PREVALENCE_CACHE.get_or_init(|| {
        Mutex::new(ByteBoundedLruCache::new(
            UNRESTRICTED_PREVALENCE_CACHE_MAX_ENTRIES,
            configured_unrestricted_prevalence_cache_max_bytes(),
        ))
    })
}

fn restricted_prevalence_cache(
) -> &'static Mutex<ByteBoundedLruCache<RestrictedPrevalenceKey, Arc<RestrictedPrevalenceView>>> {
    RESTRICTED_PREVALENCE_CACHE.get_or_init(|| {
        Mutex::new(ByteBoundedLruCache::new(
            RESTRICTED_PREVALENCE_CACHE_MAX_ENTRIES,
            configured_restricted_prevalence_cache_max_bytes(),
        ))
    })
}

fn explorer_page_cache(
) -> &'static Mutex<ByteBoundedLruCache<ExplorerPageCacheKey, Arc<ArtifactExplorerResponse>>> {
    EXPLORER_PAGE_CACHE.get_or_init(|| {
        Mutex::new(ByteBoundedLruCache::new(
            EXPLORER_PAGE_CACHE_MAX_ENTRIES,
            configured_explorer_page_cache_max_bytes(),
        ))
    })
}

#[cfg(test)]
pub(crate) fn prevalence_cache_stats() -> (u64, u64, u64, u64) {
    (
        SCOPED_PREVALENCE_HITS.load(Ordering::Relaxed),
        SCOPED_PREVALENCE_MISSES.load(Ordering::Relaxed),
        EXPLORER_PAGE_HITS.load(Ordering::Relaxed),
        EXPLORER_PAGE_MISSES.load(Ordering::Relaxed),
    )
}

const PROCESS_COLUMNS: &[&str] = &[
    "process.name",
    "process.file.name",
    "process.file.path",
    "process.parent_process.name",
    "process.parent_process.file.name",
    "process.parent_process.file.path",
    "actor.process.name",
    "actor.process.file.name",
    "actor.process.file.path",
];

// ============================================================================
// Public Telemetry, Storage & Field Discovery Types
// ============================================================================

/// Real local NVMe filesystem statistics for the `nanostore` data directory.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NanoFsStats {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub usage_fraction: f64,
}

/// Header-only `O(segments)` storage & tier breakdown for `nanostore`
/// (`GET /api/settings/storage/overview`, `/api/settings/storage/clickhouse`,
/// `/api/settings/tiering`, `/api/settings/tiering/stats`, `/health/detailed`,
/// and `/api/system/disk-alert`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoStoreStorageStats {
    pub data_dir: String,
    pub total_size_bytes: u64,
    pub total_size_pretty: String,
    pub uncompressed_size_bytes: u64,
    pub compression_ratio: f64,
    pub row_count: u64,
    pub segment_count: u64,
    pub utc_day_partition_count: u64,
    pub l0_segments: u64,
    pub l0_bytes: u64,
    pub l0_rows: u64,
    pub l1_segments: u64,
    pub l1_bytes: u64,
    pub l1_rows: u64,
    pub l2_segments: u64,
    pub l2_bytes: u64,
    pub l2_rows: u64,
    pub wal_bytes: u64,
    pub oldest_log: Option<DateTime<Utc>>,
    pub newest_log: Option<DateTime<Utc>>,
    pub fs_stats: Option<NanoFsStats>,
    pub estimated_retention_days: Option<f64>,
    pub configured_retention_days: Option<u32>,
    pub max_data_bytes: u64,
}

/// Header-only `O(segments)` system overview event & storage metrics for
/// `GET /api/system/overview`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NanoSystemOverviewCounts {
    pub total_events: u64,
    pub events_current: u64,
    pub events_previous: u64,
    pub events_1h: u64,
    pub total_segments: usize,
    pub total_storage_bytes: u64,
    pub total_raw_wire_bytes: u64,
    pub source_type_count: usize,
    pub min_event_time_ms: Option<i64>,
    pub max_event_time_ms: Option<i64>,
    pub fs_stats: Option<NanoFsStats>,
}

/// One live OCSF field discovered in `O(segments)` directly from segment headers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveOcsfFieldInfo {
    pub name: String,
    pub field_type: String,
    pub category: String,
    pub entity_type: Option<String>,
    pub segment_count: usize,
    pub row_count: u64,
    pub frequency: f64,
    pub is_unmapped: bool,
    pub is_array: bool,
}

// ============================================================================
// NanoOcsfBackend Cutover Methods
// ============================================================================

impl NanoOcsfBackend {
    /// Refresh `LiveOcsfStore` + sync prevalence snapshot via public APIs and return
    /// the active immutable `LiveStoreSnapshot`.
    fn refresh_snapshot(&self) -> Arc<LiveStoreSnapshot> {
        self.current_live_snapshot()
    }

    /// Run an optimized plan over the caller-opened `hot` segments PLUS every cold Parquet
    /// segment in `snap` that survives RBAC / class / time pruning for the plan, so callers
    /// outside this crate (retro-hunt) cover the full retention window, not only the hot
    /// tier (NAN-6140). The cold leg uses the lane's scratch-quota-governed DuckDB config.
    pub fn execute_optimized_plan_hot_and_cold(
        &self,
        plan: &nano_spool::query::OptimizedNplPlan,
        hot: &[Arc<SegmentReader>],
        snap: &LiveStoreSnapshot,
        rbac: &RbacScope,
    ) -> Result<nano_spool::query::QueryResult, SearchError> {
        let lane =
            super::lanes::current_active_search_lane().unwrap_or_else(|| self.default_search_lane());
        self.execute_plan_hot_and_cold_refs_with_lane_and_cancel(
            plan,
            hot,
            &snap.cold_segments,
            rbac,
            lane,
            self.default_cancel_token(),
        )
    }

    // ------------------------------------------------------------------------
    // 1. Prevalence Explorer, Detail & Export (Zero-ClickHouse)
    // ------------------------------------------------------------------------

    /// Serve `GET /api/prevalence/explorer` directly from `self.store().prevalence()`
    /// with fail-closed tenant + `ScopeSet` RBAC, artifact-type filtering, rarity/new
    /// filtering, substring search, deterministic sorting, pagination, exact summary
    /// counts, 30-day packed daily heatmap arrays, and inline context subtitles.
    #[allow(clippy::too_many_arguments)]
    pub async fn prevalence_explorer(
        self: &Arc<Self>,
        artifact_type: Option<ArtifactType>,
        time_window: TimeWindow,
        risk_filter: Option<&str>,
        search: Option<&str>,
        limit: usize,
        offset: usize,
        config: &PrevalenceConfig,
        internal_domains: &InternalDomains,
        scope: &ScopeSet,
    ) -> Result<ArtifactExplorerResponse, SearchError> {
        let this = Arc::clone(self);
        let risk_filter = risk_filter.map(|s| s.trim().to_ascii_lowercase());
        let search = search
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let config = config.clone();
        let internal_domains = internal_domains.clone();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let snap = this.ensure_single_vm_prevalence_if_cold(this.refresh_metadata_snapshot());
            let now = Utc::now();
            let now_ms = now.timestamp_millis();
            let window_start = now - Duration::hours(time_window.hours());
            let cutoff_ms = window_start.timestamp_millis();
            let cutoff_24h_ms = (now - Duration::hours(24)).timestamp_millis();
            let rarity_threshold = config.rarity_threshold;

            let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);
            let default_tenant =
                nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id();
            let tenant_id = rbac.tenant_id.as_deref().unwrap_or(default_tenant.as_str());

            let Some(ref prev_snap) = snap.prevalence else {
                return Ok(empty_explorer_response(
                    limit,
                    offset,
                    rarity_threshold,
                    warming_product_state(window_start),
                ));
            };
            if prev_snap.is_empty() {
                return Ok(empty_explorer_response(
                    limit,
                    offset,
                    rarity_threshold,
                    warming_product_state(window_start),
                ));
            }

            let artifact_scope_restricted = !prevalence_snapshot_direct_read_allowed(&scope);
            let now_bucket_60s = now_ms.div_euclid(60_000);
            let store_data_dir = this.store().data_dir().to_path_buf();
            let scope_key = ScopePartitionKey::from_scope(&scope);
            let base_key = UnrestrictedPrevalenceKey {
                store_data_dir: store_data_dir.clone(),
                prevalence_sha256: prev_snap.snapshot_sha256.clone(),
                prevalence_revision: prev_snap.revision.clone(),
                prevalence_built_at_ms: prev_snap.built_at_ms,
                tenant_id: tenant_id.to_string(),
            };
            let restricted_key = artifact_scope_restricted.then(|| RestrictedPrevalenceKey {
                tenant_boundary: rbac.tenant_id.clone(),
                base_key: base_key.clone(),
                snapshot_generation: snap.generation,
                total_rows: snap.total_rows,
                scope_key: scope_key.clone(),
                scan_window_hours: time_window.hours(),
                risk_new: risk_filter.as_deref() == Some("new"),
                now_bucket_60s,
            });
            let page_key = ExplorerPageCacheKey {
                tenant_boundary: rbac.tenant_id.clone(),
                store_data_dir: store_data_dir.clone(),
                snapshot_generation: snap.generation,
                total_rows: snap.total_rows,
                prevalence_sha256: prev_snap.snapshot_sha256.clone(),
                prevalence_revision: prev_snap.revision.clone(),
                prevalence_built_at_ms: prev_snap.built_at_ms,
                tenant_id: tenant_id.to_string(),
                scope_key: scope_key.clone(),
                artifact_type: artifact_type.map(|t| format!("{t:?}")),
                time_window_hours: time_window.hours(),
                risk_filter: risk_filter.clone(),
                search: search.clone(),
                limit,
                offset,
                rarity_threshold,
                enable_hash_tracking: config.enable_hash_tracking,
                enable_domain_tracking: config.enable_domain_tracking,
                enable_ip_tracking: config.enable_ip_tracking,
                internal_domains: internal_domains.tenant_suffixes().to_vec(),
                now_bucket_60s,
            };

            let (hot_entries, disk_entries) = prevalence_cold_spill_counts(prev_snap);
            let hot_tier_only = disk_entries > hot_entries;
            if hot_tier_only {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    hot_entries,
                    disk_entries,
                    cold_entries = disk_entries.saturating_sub(hot_entries),
                    "prevalence explorer enumerates hot RAM tier only while additional keys reside in the disk .prev cold tier; reporting counts_approximate=true"
                );
            }

            // CP-11 O(1) fast path: serve repeat explorer page loads directly from the bounded
            // `(snapshot_generation, scope_key, query)` LRU cache, refreshing live `product_state`.
            if let Some(cached_page) = explorer_page_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&page_key)
            {
                EXPLORER_PAGE_HITS.fetch_add(1, Ordering::Relaxed);
                let mut resp = (*cached_page).clone();
                resp.counts_approximate = resp.counts_approximate || hot_tier_only;
                resp.product_state = Some(ready_product_state(
                    prev_snap.built_at_ms,
                    now,
                    window_start,
                ));
                return Ok(resp);
            }
            EXPLORER_PAGE_MISSES.fetch_add(1, Ordering::Relaxed);

            let scoped_entries = this.get_or_build_scoped_prevalence_entries(
                base_key,
                restricted_key,
                &snap,
                prev_snap,
                &rbac,
                &scope,
                tenant_id,
                match risk_filter.as_deref() {
                    Some("new") => cutoff_24h_ms.min(cutoff_ms),
                    _ => cutoff_ms,
                },
                now_ms,
            )?;

            // Entries are already sorted in canonical explorer order (`last_seen_ms DESC,
            // host_count ASC, event_count DESC, val ASC`), so filtering preserves exact order.
            let entries: Vec<&(PrevalenceEntityKind, String, PrevalenceRecord)> = scoped_entries
                .iter()
                .filter(|(kind, val, rec)| {
                    if !kind_matches_filter(*kind, artifact_type, &config) {
                        return false;
                    }
                    if matches!(
                        kind,
                        PrevalenceEntityKind::Domain | PrevalenceEntityKind::RegisteredDomain
                    ) && internal_domains.is_internal(val)
                    {
                        return false;
                    }
                    let time_and_risk_ok = match risk_filter.as_deref() {
                        Some("rare") => {
                            rec.last_seen_ms >= cutoff_ms
                                && (rec.host_count as u64) < rarity_threshold
                        }
                        Some("new") => rec.first_seen_ms >= cutoff_24h_ms,
                        _ => rec.last_seen_ms >= cutoff_ms,
                    };
                    if !time_and_risk_ok {
                        return false;
                    }
                    if let Some(ref term) = search {
                        if !val.to_ascii_lowercase().contains(term.as_str()) {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            let total = entries.len();
            let rare_count = entries
                .iter()
                .filter(|(_, _, rec)| (rec.host_count as u64) < rarity_threshold)
                .count();
            let new_count = entries
                .iter()
                .filter(|(_, _, rec)| rec.first_seen_ms >= cutoff_24h_ms)
                .count();
            let high_risk_asset_count = entries
                .iter()
                .filter(|(_, _, rec)| {
                    (rec.host_count as u64) < rarity_threshold && rec.last_seen_ms >= cutoff_24h_ms
                })
                .count();
            let has_more = total > offset.saturating_add(limit);

            let page: Vec<(PrevalenceEntityKind, String, &PrevalenceRecord)> = entries
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|(kind, val, rec)| (*kind, val.clone(), rec))
                .collect();

            let today = now.date_naive();
            let span_start = today - Duration::days((EXPLORER_DAILY_DAYS as i64) - 1);
            let daily_start = span_start.format("%Y-%m-%d").to_string();

            let (daily_map, context_map) = this.build_explorer_daily_and_context(
                &page,
                &snap.segments,
                &rbac,
                &scope,
                span_start,
                cutoff_ms,
                now_ms,
            )?;

            let artifacts: Vec<ArtifactExplorerItem> = page
                .into_iter()
                .map(|(kind, val, rec)| {
                    let data = record_to_prevalence_data(kind, val.clone(), rec, rarity_threshold);
                    let mut packed = daily_map
                        .get(&(kind, val.clone()))
                        .cloned()
                        .unwrap_or_else(|| vec![0u64; EXPLORER_DAILY_DAYS]);
                    // If raw segments were compacted away or absent for this snapshot entry,
                    // reflect the snapshot's observed activity in its `last_seen` day bucket so
                    // the heatmap still represents the artifact's presence accurately.
                    if packed.iter().all(|&c| c == 0) && rec.event_count > 0 {
                        if let Some(day_idx) = day_index_for_ms(rec.last_seen_ms, span_start) {
                            packed[day_idx] = rec.event_count;
                        }
                    }
                    let mut item =
                        ArtifactExplorerItem::from_prevalence_data(data, packed, daily_start.clone());
                    item.context = context_map.get(&(kind, val)).cloned();
                    item
                })
                .collect();

            let product_state = ready_product_state(prev_snap.built_at_ms, now, window_start);

            let response = ArtifactExplorerResponse {
                artifacts,
                total,
                limit: limit as i64,
                offset: offset as i64,
                has_more,
                rarity_threshold,
                rare_count,
                new_count,
                high_risk_asset_count,
                counts_approximate: hot_tier_only || scoped_entries.truncated(),
                product_state: Some(product_state),
            };
            let page_bytes = estimate_explorer_page_bytes(&response);
            let page_dir = page_key.store_data_dir.clone();
            let page_tenant = page_key.tenant_id.clone();
            let page_boundary = page_key.tenant_boundary.clone();
            let page_scope = page_key.scope_key.clone();
            let page_gen = page_key.snapshot_generation;
            let page_sha = page_key.prevalence_sha256.clone();
            explorer_page_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert_with_supersede(page_key, Arc::new(response.clone()), page_bytes, |existing| {
                    existing.store_data_dir == page_dir
                        && existing.tenant_boundary == page_boundary
                        && existing.tenant_id == page_tenant
                        && existing.scope_key == page_scope
                        && (existing.snapshot_generation != page_gen
                            || existing.prevalence_sha256 != page_sha)
                });
            Ok(response)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("prevalence explorer worker failed: {e}")))?
    }

    /// Serve `GET /api/prevalence/explorer/detail` directly from RBAC-authorized
    /// `nanostore` segments (per-host, user, source_type, process, file_name, network,
    /// geo, and OCSF enrichment threat-intel breakdowns) with ZERO ClickHouse queries.
    pub async fn prevalence_explorer_detail(
        self: &Arc<Self>,
        artifact: &str,
        artifact_type: ArtifactType,
        time_window: TimeWindow,
        scope: &ScopeSet,
    ) -> Result<ArtifactDetailResponse, SearchError> {
        let this = Arc::clone(self);
        let artifact = artifact.trim().to_string();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let empty = ArtifactDetailResponse {
                artifact: artifact.clone(),
                artifact_type,
                top_hosts: Vec::new(),
                top_users: Vec::new(),
                source_types: Vec::new(),
                processes: Vec::new(),
                top_file_names: Vec::new(),
                network: Vec::new(),
                geo: Vec::new(),
                threat_intel: Vec::new(),
            };
            if artifact.is_empty() {
                return Ok(empty);
            }

            let snap = this.refresh_snapshot();
            let now = Utc::now();
            let now_ms = now.timestamp_millis();
            let cutoff_ms = (now - Duration::hours(time_window.hours())).timestamp_millis();
            // Carbon-15 P0-1/P0-2: preserve `self.tenant_filter` and Multi-VM/cold RBAC scope.
            let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);

            let active_segs =
                open_filtered_segments(&snap.segments, &rbac, Some(cutoff_ms), Some(now_ms));
            // NAN-6140: the detail window spans cold Parquet too (7d/30d windows routinely reach
            // past the hot tier), so an artifact whose events were tiered out still resolves.
            let has_cold = this.has_overlapping_cold_for_window(
                &snap,
                None,
                Some(cutoff_ms),
                Some(now_ms),
                &rbac,
            );
            if active_segs.is_empty() && !has_cold {
                return Ok(empty);
            }

            let kind = artifact_type_to_kind(artifact_type);
            let target_norm = normalize_prevalence_artifact(kind, &artifact);
            if target_norm.is_empty() {
                return Ok(empty);
            }

            let candidate_cols = columns_for_kind(kind);
            // Hot segment footers tell which columns exist; cold Parquet columns are not
            // enumerable without I/O, so with cold in range every candidate column is matched
            // (the federated engine reads absent columns as NULL).
            let live_cols: Vec<String> = if has_cold {
                candidate_cols.iter().map(|c| (*c).to_string()).collect()
            } else {
                existing_columns_in_segments(&active_segs, candidate_cols)
            };
            if live_cols.is_empty() {
                return Ok(empty);
            }

            let match_filter = if kind == PrevalenceEntityKind::ParentChildProcess {
                let Some((parent_norm, child_norm)) = target_norm.split_once("->") else {
                    return Ok(empty);
                };
                if parent_norm.is_empty() || child_norm.is_empty() {
                    return Ok(empty);
                }
                let child_terms: Vec<FilterExpr> = live_cols
                    .iter()
                    .filter(|c| CHILD_PROCESS_COLUMNS.contains(&c.as_str()))
                    .map(|col| FilterExpr::Compare {
                        field: col.clone(),
                        op: CmpOp::ContainsIgnoreCase,
                        value: child_norm.to_string(),
                    })
                    .collect();
                let parent_terms: Vec<FilterExpr> = live_cols
                    .iter()
                    .filter(|c| PARENT_PROCESS_COLUMNS.contains(&c.as_str()))
                    .map(|col| FilterExpr::Compare {
                        field: col.clone(),
                        op: CmpOp::ContainsIgnoreCase,
                        value: parent_norm.to_string(),
                    })
                    .collect();
                if child_terms.is_empty() || parent_terms.is_empty() {
                    return Ok(empty);
                }
                let child_expr = if child_terms.len() == 1 {
                    child_terms.into_iter().next().unwrap()
                } else {
                    FilterExpr::Or(child_terms)
                };
                let parent_expr = if parent_terms.len() == 1 {
                    parent_terms.into_iter().next().unwrap()
                } else {
                    FilterExpr::Or(parent_terms)
                };
                FilterExpr::And(vec![child_expr, parent_expr])
            } else {
                let mut or_terms: Vec<FilterExpr> = Vec::with_capacity(live_cols.len());
                for col in &live_cols {
                    or_terms.push(FilterExpr::Compare {
                        field: col.clone(),
                        op: CmpOp::ContainsIgnoreCase,
                        value: target_norm.clone(),
                    });
                }
                match or_terms.len() {
                    0 => return Ok(empty),
                    1 => or_terms.pop().unwrap(),
                    _ => FilterExpr::Or(or_terms),
                }
            };
            let search = with_time_bounds(match_filter, Some(cutoff_ms), Some(now_ms));

            let mut project_cols: BTreeSet<String> = live_cols.iter().cloned().collect();
            project_cols.insert("class_uid".to_string());
            for col in detail_context_columns(artifact_type) {
                project_cols.insert((*col).to_string());
            }

            let plan = optimize_plan(NplPlan {
                search,
                stages: vec![
                    PipeStage::Sort(vec![SortKey {
                        field: "event_time_ms".to_string(),
                        descending: true,
                    }]),
                    PipeStage::Head(configured_detail_scan_cap()),
                    PipeStage::Table(project_cols.into_iter().collect()),
                ],
            });

            let qres =
                this.execute_plan_hot_and_cold_for_scope(&plan, &active_segs, &snap, &rbac, &scope)?;

            // Exact normalized verification prevents substring false positives from
            // `ContainsIgnoreCase` (e.g. `evil.example.com` vs `example.com`).
            let mut hosts: HashMap<String, (u64, i64)> = HashMap::new();
            let mut users: HashMap<String, u64> = HashMap::new();
            let mut sources: HashMap<String, u64> = HashMap::new();
            let mut processes: HashMap<(String, String), u64> = HashMap::new();
            let mut file_names: HashMap<String, u64> = HashMap::new();
            let mut networks: HashMap<(u16, String), u64> = HashMap::new();
            let mut geos: HashMap<(String, String), u64> = HashMap::new();
            let mut ioc_seen: BTreeSet<(String, String)> = BTreeSet::new();
            let mut threat_intel: Vec<ArtifactThreatIntelEntry> = Vec::new();

            for row in &qres.rows {
                if !row_exactly_contains_artifact(row, &live_cols, kind, &target_norm) {
                    continue;
                }
                let ts_ms = row
                    .get("event_time_ms")
                    .and_then(json_to_i64)
                    .unwrap_or(now_ms);
                let row_class = row
                    .get("class_uid")
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
                    })
                    .unwrap_or(0) as u32;

                if let Some(st) = row_non_empty_str(row, &["source_type", "_source_type"]) {
                    if super::adapter::scope_denies_source_name_for_class(&scope, st, row_class) {
                        continue;
                    }
                    *sources.entry(st.to_string()).or_insert(0) += 1;
                }

                if let Some(host) = row_non_empty_str(
                    row,
                    &[
                        "device.hostname",
                        "src_endpoint.hostname",
                        "device.ip",
                        "src_endpoint.ip",
                    ],
                ) {
                    let e = hosts.entry(host.to_string()).or_insert((0, ts_ms));
                    e.0 = e.0.saturating_add(1);
                    e.1 = e.1.max(ts_ms);
                }

                if let Some(user) = row_non_empty_str(row, &["actor.user.name", "user.name"]) {
                    *users.entry(user.to_string()).or_insert(0) += 1;
                }

                if artifact_type.is_hash() || artifact_type.is_process() {
                    if let Some(pname) = row_non_empty_str(
                        row,
                        &["process.name", "process.file.name", "actor.process.name"],
                    ) {
                        let cmd = row_non_empty_str(
                            row,
                            &["process.cmd_line", "actor.process.cmd_line"],
                        )
                        .unwrap_or("")
                        .to_string();
                        *processes.entry((pname.to_string(), cmd)).or_insert(0) += 1;
                    }
                    if let Some(fname) = extract_row_file_name(row) {
                        *file_names.entry(fname).or_insert(0) += 1;
                    }
                } else {
                    if let Some(port) = row
                        .get("dst_endpoint.port")
                        .and_then(json_to_u64)
                        .and_then(|p| u16::try_from(p).ok())
                        .filter(|&p| p > 0)
                    {
                        let proto = extract_row_protocol(row);
                        *networks.entry((port, proto)).or_insert(0) += 1;
                    }
                    if artifact_type.is_any_ip() {
                        let prefer_src = matches!(
                            artifact_type,
                            ArtifactType::SrcIp | ArtifactType::WebSrcIp
                        );
                        let country_cols: &[&str] = if prefer_src {
                            &[
                                "src_endpoint.location.country_name",
                                "src_endpoint.location.country",
                                "dst_endpoint.location.country_name",
                                "dst_endpoint.location.country",
                            ]
                        } else {
                            &[
                                "dst_endpoint.location.country_name",
                                "dst_endpoint.location.country",
                                "src_endpoint.location.country_name",
                                "src_endpoint.location.country",
                            ]
                        };
                        let country = row_non_empty_str(row, country_cols).unwrap_or("");
                        let asn = extract_row_asn_for_ip(row, prefer_src);
                        if !country.is_empty() || !asn.is_empty() {
                            *geos.entry((country.to_string(), asn)).or_insert(0) += 1;
                        }
                    }
                }

                extract_row_threat_intel(row, &mut ioc_seen, &mut threat_intel);
            }

            let mut top_hosts: Vec<ArtifactHostEntry> = hosts
                .into_iter()
                .map(|(host, (count, last_ms))| ArtifactHostEntry {
                    host,
                    count,
                    last_seen: DateTime::<Utc>::from_timestamp_millis(last_ms).unwrap_or(now),
                })
                .collect();
            top_hosts.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.host.cmp(&b.host)));
            top_hosts.truncate(10);

            let mut top_users: Vec<ArtifactUserEntry> = users
                .into_iter()
                .map(|(user, count)| ArtifactUserEntry { user, count })
                .collect();
            top_users.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.user.cmp(&b.user)));
            top_users.truncate(10);

            let mut source_types: Vec<ArtifactSourceEntry> = sources
                .into_iter()
                .map(|(source_type, count)| ArtifactSourceEntry { source_type, count })
                .collect();
            source_types.sort_by(|a, b| {
                b.count
                    .cmp(&a.count)
                    .then_with(|| a.source_type.cmp(&b.source_type))
            });
            source_types.truncate(10);

            let mut top_processes: Vec<ArtifactProcessEntry> = processes
                .into_iter()
                .map(|((process_name, command_line), count)| {
                    let is_wrapper = is_wrapper_process(&process_name);
                    ArtifactProcessEntry {
                        process_name,
                        command_line,
                        count,
                        is_wrapper,
                    }
                })
                .collect();
            top_processes.sort_by(|a, b| {
                b.count
                    .cmp(&a.count)
                    .then_with(|| a.process_name.cmp(&b.process_name))
            });
            top_processes.truncate(5);

            let mut top_file_names: Vec<ArtifactFileNameEntry> = file_names
                .into_iter()
                .map(|(file_name, count)| ArtifactFileNameEntry { file_name, count })
                .collect();
            top_file_names.sort_by(|a, b| {
                b.count
                    .cmp(&a.count)
                    .then_with(|| a.file_name.cmp(&b.file_name))
            });
            top_file_names.truncate(5);

            let mut top_network: Vec<ArtifactNetworkEntry> = networks
                .into_iter()
                .map(|((dest_port, protocol), count)| ArtifactNetworkEntry {
                    dest_port,
                    protocol,
                    count,
                })
                .collect();
            top_network.sort_by(|a, b| {
                b.count
                    .cmp(&a.count)
                    .then_with(|| a.dest_port.cmp(&b.dest_port))
            });
            top_network.truncate(10);

            let mut top_geo: Vec<ArtifactGeoEntry> = geos
                .into_iter()
                .map(|((country, asn), count)| ArtifactGeoEntry {
                    country,
                    asn,
                    count,
                })
                .collect();
            top_geo.sort_by(|a, b| {
                b.count
                    .cmp(&a.count)
                    .then_with(|| a.country.cmp(&b.country))
            });
            top_geo.truncate(5);

            Ok(ArtifactDetailResponse {
                artifact,
                artifact_type,
                top_hosts,
                top_users,
                source_types,
                processes: top_processes,
                top_file_names,
                network: top_network,
                geo: top_geo,
                threat_intel,
            })
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("prevalence detail worker failed: {e}")))?
    }

    /// Serve `GET /api/prevalence/export` directly from `self.store().prevalence()`
    /// with fail-closed tenant + `ScopeSet` RBAC, `max_prevalence` ceiling,
    /// `artifact_type` filter, internal-domain exclusion, and `max_rows` cap.
    ///
    /// `max_prevalence = None` exports exactly the RARE set (`host_count < rarity_threshold`,
    /// the same strict bound as `is_rare`); an explicit `Some(n)` is an inclusive ceiling.
    #[allow(clippy::too_many_arguments)]
    pub async fn prevalence_export_rows(
        self: &Arc<Self>,
        artifact_type: Option<ArtifactType>,
        time_window: TimeWindow,
        rarity_threshold: u64,
        max_prevalence: Option<u64>,
        max_rows: usize,
        config: &PrevalenceConfig,
        internal_domains: &InternalDomains,
        scope: &ScopeSet,
    ) -> Result<Vec<PrevalenceData>, SearchError> {
        let this = Arc::clone(self);
        let config = config.clone();
        let internal_domains = internal_domains.clone();
        let scope = scope.clone();

        tokio::task::spawn_blocking(move || {
            let snap = this.ensure_single_vm_prevalence_if_cold(this.refresh_metadata_snapshot());
            let now = Utc::now();
            let now_ms = now.timestamp_millis();
            let cutoff_ms = (now - Duration::hours(time_window.hours())).timestamp_millis();

            let rbac = this.scope_set_to_rbac_for_snapshot(&scope, &snap);
            let default_tenant =
                nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id();
            let tenant_id = rbac.tenant_id.as_deref().unwrap_or(default_tenant.as_str());

            let Some(ref prev_snap) = snap.prevalence else {
                return Ok(Vec::new());
            };
            if prev_snap.is_empty() {
                return Ok(Vec::new());
            }

            let artifact_scope_restricted = !prevalence_snapshot_direct_read_allowed(&scope);
            let now_bucket_60s = now_ms.div_euclid(60_000);
            let base_key = UnrestrictedPrevalenceKey {
                store_data_dir: this.store().data_dir().to_path_buf(),
                prevalence_sha256: prev_snap.snapshot_sha256.clone(),
                prevalence_revision: prev_snap.revision.clone(),
                prevalence_built_at_ms: prev_snap.built_at_ms,
                tenant_id: tenant_id.to_string(),
            };
            let restricted_key = artifact_scope_restricted.then(|| RestrictedPrevalenceKey {
                tenant_boundary: rbac.tenant_id.clone(),
                base_key: base_key.clone(),
                snapshot_generation: snap.generation,
                total_rows: snap.total_rows,
                scope_key: ScopePartitionKey::from_scope(&scope),
                scan_window_hours: time_window.hours(),
                risk_new: false,
                now_bucket_60s,
            });
            let (hot_entries, disk_entries) = prevalence_cold_spill_counts(prev_snap);
            if disk_entries > hot_entries {
                tracing::warn!(
                    tenant_id = %tenant_id,
                    hot_entries,
                    disk_entries,
                    cold_entries = disk_entries.saturating_sub(hot_entries),
                    "prevalence export enumerates hot RAM tier only while additional keys reside in the disk .prev cold tier; exported rows reflect hot-tier entries only"
                );
            }
            let scoped_entries = this.get_or_build_scoped_prevalence_entries(
                base_key,
                restricted_key,
                &snap,
                prev_snap,
                &rbac,
                &scope,
                tenant_id,
                cutoff_ms,
                now_ms,
            )?;

            let mut entries: Vec<(PrevalenceEntityKind, String, &PrevalenceRecord)> = scoped_entries
                .iter()
                .filter(|(kind, val, rec)| {
                    if !kind_matches_filter(*kind, artifact_type, &config) {
                        return false;
                    }
                    if matches!(
                        kind,
                        PrevalenceEntityKind::Domain | PrevalenceEntityKind::RegisteredDomain
                    ) && internal_domains.is_internal(val)
                    {
                        return false;
                    }
                    rec.last_seen_ms >= cutoff_ms
                        && export_prevalence_allows(
                            rec.host_count as u64,
                            rarity_threshold,
                            max_prevalence,
                        )
                })
                .map(|(kind, val, rec)| (*kind, val.clone(), rec))
                .collect();

            entries.sort_by(|a, b| {
                b.2.last_seen_ms
                    .cmp(&a.2.last_seen_ms)
                    .then_with(|| a.2.host_count.cmp(&b.2.host_count))
                    .then_with(|| a.1.cmp(&b.1))
            });
            entries.truncate(max_rows);

            Ok(entries
                .into_iter()
                .map(|(kind, val, rec)| {
                    record_to_prevalence_data(kind, val, rec, rarity_threshold)
                })
                .collect())
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("prevalence export worker failed: {e}")))?
    }

    // ------------------------------------------------------------------------
    // 2. System Overview, Storage Stats, NVMe Disk Health & Retention Eviction
    // ------------------------------------------------------------------------

    /// Query live NVMe filesystem stats for `self.store().data_dir()` via `statvfs`.
    pub fn nanostore_fs_stats(&self) -> Option<NanoFsStats> {
        let st = query_fs_stats(self.store().data_dir())?;
        let used = st.used_bytes();
        let usage_fraction = if st.total_bytes > 0 {
            (used as f64 / st.total_bytes as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        Some(NanoFsStats {
            total_bytes: st.total_bytes,
            available_bytes: st.available_bytes,
            used_bytes: used,
            usage_fraction,
        })
    }

    /// Compute `O(segments)` header-only storage statistics, L0/L1/L2 tier breakdown,
    /// UTC-day partition count, WAL size, active time bounds, and NVMe filesystem stats.
    pub fn storage_stats(&self) -> NanoStoreStorageStats {
        let snap = self.refresh_snapshot();
        let data_dir = self.store().data_dir();
        let manifest = SegmentManifest::load(data_dir).ok().flatten();

        let mut total_size_bytes = 0u64;
        let mut uncompressed_size_bytes = 0u64;
        let mut row_count = 0u64;
        let mut segment_count = 0u64;
        let mut l0_segments = 0u64;
        let mut l0_bytes = 0u64;
        let mut l0_rows = 0u64;
        let mut l1_segments = 0u64;
        let mut l1_bytes = 0u64;
        let mut l1_rows = 0u64;
        let mut l2_segments = 0u64;
        let mut l2_bytes = 0u64;
        let mut l2_rows = 0u64;
        let mut min_ms: Option<i64> = None;
        let mut max_ms: Option<i64> = None;
        let mut day_buckets: BTreeSet<i64> = BTreeSet::new();

        if let Some(ref m) = manifest {
            for seg in &m.segments {
                segment_count += 1;
                total_size_bytes = total_size_bytes.saturating_add(seg.segment_file_bytes);
                uncompressed_size_bytes = uncompressed_size_bytes.saturating_add(seg.raw_wire_bytes);
                row_count = row_count.saturating_add(seg.row_count);
                match seg.tier.as_str() {
                    TIER_L2 => {
                        l2_segments += 1;
                        l2_bytes = l2_bytes.saturating_add(seg.segment_file_bytes);
                        l2_rows = l2_rows.saturating_add(seg.row_count);
                    }
                    TIER_L1 => {
                        l1_segments += 1;
                        l1_bytes = l1_bytes.saturating_add(seg.segment_file_bytes);
                        l1_rows = l1_rows.saturating_add(seg.row_count);
                    }
                    _ => {
                        l0_segments += 1;
                        l0_bytes = l0_bytes.saturating_add(seg.segment_file_bytes);
                        l0_rows = l0_rows.saturating_add(seg.row_count);
                    }
                }
                if seg.row_count > 0 {
                    min_ms = min_opt(min_ms, seg.min_event_time_ms);
                    max_ms = max_opt(max_ms, seg.max_event_time_ms);
                    day_buckets.insert(event_utc_day_bucket(seg.min_event_time_ms));
                    day_buckets.insert(event_utc_day_bucket(seg.max_event_time_ms));
                }
            }
        } else if self.is_multi_vm() && snap.segments.is_empty() {
            // WS3 P1-3: In Multi-VM mode local `manifest.json` is absent and `snap.segments` is
            // intentionally empty; populate authoritative hot-tier segment, byte, row, tier,
            // timestamp, and UTC-day partition statistics from the object-store catalog mirror!
            let hot_catalog = self.multi_vm_hot_catalog();
            for rec in hot_catalog
                .iter()
                .filter(|rec| rec.tier != nano_spool::storage::CatalogTier::Cold)
            {
                let raw_bytes = if rec.raw_wire_bytes > 0 {
                    rec.raw_wire_bytes
                } else {
                    rec.bytes
                };
                segment_count += 1;
                total_size_bytes = total_size_bytes.saturating_add(rec.bytes);
                uncompressed_size_bytes = uncompressed_size_bytes.saturating_add(raw_bytes);
                row_count = row_count.saturating_add(rec.row_count);
                match rec.compaction_level {
                    2 => {
                        l2_segments += 1;
                        l2_bytes = l2_bytes.saturating_add(rec.bytes);
                        l2_rows = l2_rows.saturating_add(rec.row_count);
                    }
                    1 => {
                        l1_segments += 1;
                        l1_bytes = l1_bytes.saturating_add(rec.bytes);
                        l1_rows = l1_rows.saturating_add(rec.row_count);
                    }
                    _ => {
                        l0_segments += 1;
                        l0_bytes = l0_bytes.saturating_add(rec.bytes);
                        l0_rows = l0_rows.saturating_add(rec.row_count);
                    }
                }
                if rec.row_count > 0 {
                    min_ms = min_opt(min_ms, rec.min_event_time_ms);
                    max_ms = max_opt(max_ms, rec.max_event_time_ms);
                    day_buckets.insert(event_utc_day_bucket(rec.min_event_time_ms));
                    day_buckets.insert(event_utc_day_bucket(rec.max_event_time_ms));
                }
            }
        } else {
            for seg in snap.segments.iter().filter(|seg| !seg.is_cold()) {
                let meta = seg.meta();
                segment_count += 1;
                total_size_bytes = total_size_bytes.saturating_add(meta.segment_file_bytes);
                uncompressed_size_bytes = uncompressed_size_bytes.saturating_add(meta.raw_wire_bytes);
                row_count = row_count.saturating_add(meta.row_count);
                let tier = infer_tier_from_path(&meta.path);
                match tier {
                    TIER_L2 => {
                        l2_segments += 1;
                        l2_bytes = l2_bytes.saturating_add(meta.segment_file_bytes);
                        l2_rows = l2_rows.saturating_add(meta.row_count);
                    }
                    TIER_L1 => {
                        l1_segments += 1;
                        l1_bytes = l1_bytes.saturating_add(meta.segment_file_bytes);
                        l1_rows = l1_rows.saturating_add(meta.row_count);
                    }
                    _ => {
                        l0_segments += 1;
                        l0_bytes = l0_bytes.saturating_add(meta.segment_file_bytes);
                        l0_rows = l0_rows.saturating_add(meta.row_count);
                    }
                }
                if meta.row_count > 0 {
                    min_ms = min_opt(min_ms, meta.min_event_time_ms);
                    max_ms = max_opt(max_ms, meta.max_event_time_ms);
                    day_buckets.insert(event_utc_day_bucket(meta.min_event_time_ms));
                    day_buckets.insert(event_utc_day_bucket(meta.max_event_time_ms));
                }
            }
        }

        let wal_bytes = compute_wal_dir_bytes(&data_dir.join("wal"));
        let fs_stats = self.nanostore_fs_stats();
        let oldest_log = min_ms.and_then(DateTime::<Utc>::from_timestamp_millis);
        let newest_log = max_ms.and_then(DateTime::<Utc>::from_timestamp_millis);

        let compression_ratio = if total_size_bytes > 0 && uncompressed_size_bytes > 0 {
            uncompressed_size_bytes as f64 / total_size_bytes as f64
        } else {
            1.0
        };

        let max_data_bytes = std::env::var("NANO_OCSF_MAX_DATA_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);

        let configured_retention_days = std::env::var("NANO_OCSF_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .filter(|&d| d > 0)
            .or_else(|| {
                std::env::var("NANO_RETENTION_DAYS")
                    .ok()
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .filter(|&d| d > 0)
            });

        let estimated_retention_days = match (oldest_log, newest_log, fs_stats) {
            (Some(old), Some(new), Some(fs)) if total_size_bytes > 0 => {
                let span_secs = (new - old).num_seconds().max(3_600) as f64;
                let span_days = span_secs / 86_400.0;
                let bytes_per_day = total_size_bytes as f64 / span_days;
                let budget = if max_data_bytes > 0 {
                    max_data_bytes as f64
                } else {
                    // Usable budget for nanostore on this filesystem up to the 80% high watermark.
                    (total_size_bytes.saturating_add(fs.available_bytes) as f64) * 0.80
                };
                if bytes_per_day > 0.0 && budget.is_finite() {
                    Some((budget / bytes_per_day).clamp(0.0, 36_500.0))
                } else {
                    None
                }
            }
            _ => None,
        };

        NanoStoreStorageStats {
            data_dir: data_dir.display().to_string(),
            total_size_bytes,
            total_size_pretty: format_storage_bytes(total_size_bytes),
            uncompressed_size_bytes,
            compression_ratio,
            row_count,
            segment_count,
            utc_day_partition_count: day_buckets.len() as u64,
            l0_segments,
            l0_bytes,
            l0_rows,
            l1_segments,
            l1_bytes,
            l1_rows,
            l2_segments,
            l2_bytes,
            l2_rows,
            wal_bytes,
            oldest_log,
            newest_log,
            fs_stats,
            estimated_retention_days,
            configured_retention_days,
            max_data_bytes,
        }
    }

    /// Compute `O(segments)` header-only event counts for current `[now-hours, now]`,
    /// previous `[now-2*hours, now-hours]`, and last-hour `[now-1h, now]` windows, plus
    /// storage/segment/source counts and NVMe filesystem stats — fail-closed on `ScopeSet` RBAC.
    pub fn system_overview_counts(
        &self,
        hours: i64,
        now: DateTime<Utc>,
        scope: &ScopeSet,
    ) -> NanoSystemOverviewCounts {
        let snap = self.refresh_snapshot();
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);

        let window_hours = hours.max(1);
        let now_ms = now.timestamp_millis();
        let cur_start_ms = (now - Duration::hours(window_hours)).timestamp_millis();
        let prev_start_ms = (now - Duration::hours(window_hours.saturating_mul(2))).timestamp_millis();
        let one_hour_start_ms = (now - Duration::hours(1)).timestamp_millis();

        let mut total_events = 0u64;
        let mut events_current = 0u64;
        let mut events_previous = 0u64;
        let mut events_1h = 0u64;
        let mut total_segments = 0usize;
        let mut total_storage_bytes = 0u64;
        let mut total_raw_wire_bytes = 0u64;
        let mut min_event_time_ms: Option<i64> = None;
        let mut max_event_time_ms: Option<i64> = None;
        let mut source_names: BTreeSet<String> = BTreeSet::new();

        for seg in &snap.segments {
            let meta = seg.meta();
            if meta.class_uid == super::adapter::DEVIATION_CLASS_UID {
                continue;
            }
            if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                continue;
            }
            if meta.class_uid == 2004
                && scope.signals_denied()
                && super::adapter::segment_meta_is_pure_signal_2004(meta)
            {
                continue;
            }
            let (auth_rows, seg_source_names): (u64, Vec<String>) =
                if meta.class_uid == 2004 && scope.is_restricted() {
                    let Ok(reader) = seg.open() else {
                        continue;
                    };
                    // Count origin-visible `class_uid == 2004` rows directly via columnar
                    // provenance classification (0 segment rewrites, 0 `OcsfRecord` allocations).
                    let visible_rows = super::adapter::count_visible_2004_rows_reader(
                        &reader, &rbac, scope, true, None,
                    )
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                    if visible_rows == 0 {
                        continue;
                    }
                    let names: Vec<String> = authorized_segment_source_counts(meta, &rbac, scope)
                        .into_iter()
                        .map(|(n, _)| n)
                        .collect();
                    (visible_rows, names)
                } else {
                    let auth_entries = authorized_segment_source_counts(meta, &rbac, scope);
                    if auth_entries.is_empty() {
                        continue;
                    }
                    let rows: u64 = auth_entries.iter().map(|(_, c)| *c).sum();
                    let names = auth_entries.into_iter().map(|(n, _)| n).collect();
                    (rows, names)
                };
            total_segments += 1;

            let seg_total_rows = meta.row_count.max(auth_rows).max(1);
            total_events = total_events.saturating_add(auth_rows);
            total_storage_bytes = total_storage_bytes.saturating_add(proportional_bytes(
                meta.segment_file_bytes,
                auth_rows,
                seg_total_rows,
            ));
            total_raw_wire_bytes = total_raw_wire_bytes.saturating_add(proportional_bytes(
                meta.raw_wire_bytes,
                auth_rows,
                seg_total_rows,
            ));
            min_event_time_ms = min_opt(min_event_time_ms, meta.min_event_time_ms);
            max_event_time_ms = max_opt(max_event_time_ms, meta.max_event_time_ms);

            for name in &seg_source_names {
                source_names.insert(name.to_lowercase());
            }

            let frac_cur = segment_window_overlap_ratio(
                meta.min_event_time_ms,
                meta.max_event_time_ms,
                cur_start_ms,
                now_ms,
            );
            let frac_prev = segment_window_overlap_ratio(
                meta.min_event_time_ms,
                meta.max_event_time_ms,
                prev_start_ms,
                cur_start_ms,
            );
            let frac_1h = segment_window_overlap_ratio(
                meta.min_event_time_ms,
                meta.max_event_time_ms,
                one_hour_start_ms,
                now_ms,
            );

            events_current = events_current.saturating_add(scale_count(auth_rows, frac_cur));
            events_previous = events_previous.saturating_add(scale_count(auth_rows, frac_prev));
            events_1h = events_1h.saturating_add(scale_count(auth_rows, frac_1h));
        }

        NanoSystemOverviewCounts {
            total_events,
            events_current,
            events_previous,
            events_1h,
            total_segments,
            total_storage_bytes,
            total_raw_wire_bytes,
            source_type_count: source_names.len(),
            min_event_time_ms,
            max_event_time_ms,
            fs_stats: self.nanostore_fs_stats(),
        }
    }

    /// Compute `O(segments)` header-only per-`source_type` raw wire byte estimates strictly
    /// scoped to `tenant_id`, `[start_ms, end_ms]`, and caller `ScopeSet` RBAC across hot,
    /// cold, and Multi-VM catalog segments. Returns an empty map when no authorized byte
    /// metadata covers the tenant/window (never fabricates placeholder bytes).
    pub fn per_source_wire_bytes_for_window(
        &self,
        tenant_id: &str,
        start_ms: i64,
        end_ms: i64,
        scope: &ScopeSet,
    ) -> BTreeMap<String, i64> {
        let tid = tenant_id.trim();
        if tid.is_empty() || end_ms <= start_ms {
            return BTreeMap::new();
        }
        let snap = self.refresh_snapshot();
        let mut rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);
        rbac.tenant_id = Some(tid.to_string());

        let mut acc: BTreeMap<String, u64> = BTreeMap::new();

        // 1. Hot local segments (exact single-tenant header + per-source row counts).
        for seg in snap.segments.iter().filter(|seg| !seg.is_cold()) {
            let meta = seg.meta();
            if meta.class_uid == super::adapter::DEVIATION_CLASS_UID {
                continue;
            }
            if !meta.tenant_id.eq_ignore_ascii_case(tid) {
                continue;
            }
            if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                continue;
            }
            if meta.class_uid == 2004
                && scope.signals_denied()
                && super::adapter::segment_meta_is_pure_signal_2004(meta)
            {
                continue;
            }
            let overlap = segment_window_overlap_ratio(
                meta.min_event_time_ms,
                meta.max_event_time_ms,
                start_ms,
                end_ms,
            );
            if overlap <= 0.0 {
                continue;
            }
            let base_bytes = if meta.raw_wire_bytes > 0 {
                meta.raw_wire_bytes
            } else {
                meta.segment_file_bytes
            };
            if base_bytes == 0 {
                continue;
            }
            let auth_entries = authorized_segment_source_counts(meta, &rbac, scope);
            if auth_entries.is_empty() {
                continue;
            }
            let auth_rows: u64 = auth_entries.iter().map(|(_, c)| *c).sum();
            let seg_total_rows = meta.row_count.max(auth_rows).max(1);
            for (name, cnt) in auth_entries {
                let src_bytes = proportional_bytes(base_bytes, cnt, seg_total_rows);
                let win_bytes = scale_count(src_bytes, overlap);
                if win_bytes > 0 {
                    let entry = acc.entry(name.to_ascii_lowercase()).or_insert(0);
                    *entry = entry.saturating_add(win_bytes);
                }
            }
        }

        // 2. Multi-VM hot catalog mirror (when local `snap.segments` is empty): fail-closed
        //    on single-tenant, single-source catalog records only.
        if self.is_multi_vm() && snap.segments.is_empty() {
            for rec in self
                .multi_vm_hot_catalog()
                .iter()
                .filter(|r| r.tier != nano_spool::storage::CatalogTier::Cold)
            {
                if rec.class_uid == super::adapter::DEVIATION_CLASS_UID {
                    continue;
                }
                if rec.tenant_ids.len() != 1 || !rec.tenant_ids[0].eq_ignore_ascii_case(tid) {
                    continue;
                }
                if rec.source_type_names.len() != 1 {
                    continue;
                }
                let Some((&stid, name)) = rec.source_type_names.iter().next() else {
                    continue;
                };
                if !rbac.allows(stid)
                    || super::adapter::scope_denies_source_name_for_class(
                        scope,
                        name,
                        rec.class_uid,
                    )
                {
                    continue;
                }
                let overlap = segment_window_overlap_ratio(
                    rec.min_event_time_ms,
                    rec.max_event_time_ms,
                    start_ms,
                    end_ms,
                );
                if overlap <= 0.0 {
                    continue;
                }
                let base_bytes = if rec.raw_wire_bytes > 0 {
                    rec.raw_wire_bytes
                } else {
                    rec.bytes
                };
                let win_bytes = scale_count(base_bytes, overlap);
                if win_bytes > 0 {
                    let entry = acc.entry(name.to_ascii_lowercase()).or_insert(0);
                    *entry = entry.saturating_add(win_bytes);
                }
            }
        }

        // 3. Cold-tier Parquet/segment refs (strictly single-tenant matching `tid`).
        for cref in &snap.cold_segments {
            if cref.class_uid == super::adapter::DEVIATION_CLASS_UID {
                continue;
            }
            if cref.tenant_ids.len() != 1 || !cref.tenant_ids[0].eq_ignore_ascii_case(tid) {
                continue;
            }
            let overlap = segment_window_overlap_ratio(
                cref.min_event_time_ms,
                cref.max_event_time_ms,
                start_ms,
                end_ms,
            );
            if overlap <= 0.0 {
                continue;
            }
            let base_bytes = if cref.raw_wire_bytes > 0 {
                cref.raw_wire_bytes
            } else {
                cref.bytes
            };
            if base_bytes == 0 {
                continue;
            }
            if !cref.source_type_counts.is_empty() {
                let mut entries: Vec<(String, u64)> = Vec::new();
                for (&stid, &cnt) in &cref.source_type_counts {
                    if cnt == 0 || !rbac.allows(stid) {
                        continue;
                    }
                    let Some(name) = cref.source_type_names.get(&stid) else {
                        continue;
                    };
                    if super::adapter::scope_denies_source_name_for_class(
                        scope,
                        name,
                        cref.class_uid,
                    ) {
                        continue;
                    }
                    entries.push((name.clone(), cnt));
                }
                let auth_rows: u64 = entries.iter().map(|(_, c)| *c).sum();
                let seg_total_rows = cref.row_count.max(auth_rows).max(1);
                for (name, cnt) in entries {
                    let src_bytes = proportional_bytes(base_bytes, cnt, seg_total_rows);
                    let win_bytes = scale_count(src_bytes, overlap);
                    if win_bytes > 0 {
                        let entry = acc.entry(name.to_ascii_lowercase()).or_insert(0);
                        *entry = entry.saturating_add(win_bytes);
                    }
                }
            } else if cref.source_type_names.len() == 1 {
                if let Some((&stid, name)) = cref.source_type_names.iter().next() {
                    if rbac.allows(stid)
                        && !super::adapter::scope_denies_source_name_for_class(
                            scope,
                            name,
                            cref.class_uid,
                        )
                    {
                        let win_bytes = scale_count(base_bytes, overlap);
                        if win_bytes > 0 {
                            let entry = acc.entry(name.to_ascii_lowercase()).or_insert(0);
                            *entry = entry.saturating_add(win_bytes);
                        }
                    }
                }
            }
        }

        acc.into_iter()
            .map(|(k, v)| (k, i64::try_from(v).unwrap_or(i64::MAX)))
            .collect()
    }

    /// Execute atomic segment TTL eviction on `nanostore` for segments strictly older than
    /// `retention_days`, refresh the in-memory snapshot, and return the number of evicted rows.
    pub async fn run_retention_eviction(
        self: &Arc<Self>,
        retention_days: u32,
    ) -> Result<u64, SearchError> {
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let now_ms = Utc::now().timestamp_millis();
            let report = evict_expired_segments(this.store().data_dir(), retention_days, now_ms)
                .map_err(|e| SearchError::InternalError(format!("nanostore retention failed: {e}")))?;
            let _ = this.store().refresh_if_changed_nonblocking_sidecars();
            Ok(report.rows_evicted)
        })
        .await
        .map_err(|e| SearchError::InternalError(format!("retention eviction worker failed: {e}")))?
    }

    // ------------------------------------------------------------------------
    // 3. O(segments) Live OCSF Field Discovery (Fail-Closed RBAC)
    // ------------------------------------------------------------------------

    /// Discover live OCSF field names, types, categories, entity types, and segment-header
    /// frequencies in `O(segments)` directly from `SegmentReader` headers (ZERO stripe
    /// decompression for homogeneous authorized segments; fail-closed row sampling on mixed
    /// segments so columns unique to denied sources never leak!).
    pub fn discover_live_fields(&self, scope: &ScopeSet) -> Vec<LiveOcsfFieldInfo> {
        let scope = &nanosiem_core::search::tenant_findings::without_findings(scope);
        let snap = self.refresh_snapshot();
        // Carbon-15 P0-1/P0-2: preserve `self.tenant_filter` and Multi-VM/cold RBAC scope.
        let rbac = self.scope_set_to_rbac_for_snapshot(scope, &snap);

        struct FieldAcc {
            field_type: &'static str,
            segment_count: usize,
            row_count: u64,
            is_array: bool,
        }

        let mut fields: BTreeMap<String, FieldAcc> = BTreeMap::new();
        let mut total_authorized_rows = 0u64;
        let sample_deadline = std::time::Instant::now() + RBAC_FIELD_SAMPLE_DEADLINE;
        let mut sampled_mixed_segments: usize = 0;
        let mut seen_mixed_shapes: std::collections::HashSet<(u32, Vec<u16>)> =
            std::collections::HashSet::new();

        for seg in &snap.segments {
            if self
                .default_cancel_token()
                .is_some_and(super::agentlane::AgentLaneCancelToken::is_cancelled)
            {
                break;
            }
            let meta = seg.meta();
            if meta.class_uid == super::adapter::DEVIATION_CLASS_UID {
                continue;
            }
            if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                continue;
            }
            if meta.class_uid == 2004
                && scope.signals_denied()
                && super::adapter::segment_meta_is_pure_signal_2004(meta)
            {
                continue;
            }
            let auth_entries = authorized_segment_source_counts(meta, &rbac, scope);
            let auth_rows: u64 = auth_entries.iter().map(|(_, c)| *c).sum();
            if auth_rows == 0 {
                continue;
            }

            let has_denied_in_seg = meta.source_type_ids.iter().any(|&id| !rbac.allows(id))
                || meta.source_type_names.values().any(|name| {
                    super::adapter::scope_denies_source_name_for_class(scope, name, meta.class_uid)
                });
            let needs_2004_scope =
                meta.class_uid == 2004 && (scope.signals_denied() || scope.is_restricted());

            if has_denied_in_seg || needs_2004_scope {
                // Fail-closed & OOM-bounded: cap mixed-segment `Head(512)` sampling to at most
                // `RBAC_FIELD_SAMPLE_MAX_SEGMENTS` (16) segments, `1s` wall-clock deadline, and
                // `(class_uid, allowed_stids)` shape dedup so hundreds of mixed segments cannot
                // spike RAM or latency on field discovery.
                if sampled_mixed_segments >= RBAC_FIELD_SAMPLE_MAX_SEGMENTS
                    || std::time::Instant::now() >= sample_deadline
                {
                    continue;
                }
                let mut allowed_stids: Vec<u16> = meta
                    .source_type_ids
                    .iter()
                    .copied()
                    .filter(|&id| {
                        if !rbac.allows(id) {
                            return false;
                        }
                        match meta.source_type_names.get(&id) {
                            Some(name) => !super::adapter::scope_denies_source_name_for_class(
                                scope,
                                name,
                                meta.class_uid,
                            ),
                            None => !scope.is_restricted() && !scope.signals_denied(),
                        }
                    })
                    .collect();
                allowed_stids.sort_unstable();
                allowed_stids.dedup();
                let shape_key = (meta.class_uid, allowed_stids);
                if seen_mixed_shapes.contains(&shape_key) {
                    continue;
                }
                sampled_mixed_segments += 1;

                // Fail-closed: sample ONLY RBAC- and 2004-provenance-authorized rows so columns
                // unique to a denied source or denied-origin finding never leak into discovery.
                let sample_plan = optimize_plan(NplPlan {
                    search: FilterExpr::True,
                    stages: vec![PipeStage::Head(RBAC_FIELD_SAMPLE_CAP)],
                });
                let Ok(reader) = seg.open() else {
                    continue;
                };
                let mut seg_rbac = rbac.clone();
                let scoped_readers = if needs_2004_scope {
                    // Zero-rewrite fail-closed `class_uid == 2004` provenance masking.
                    let s = match filter_2004_segments_with_masks(
                        &[reader],
                        &mut seg_rbac,
                        scope,
                        true,
                        self.default_cancel_token(),
                        true,
                    ) {
                        Ok(s) => s,
                        Err(SearchError::Cancelled) => break,
                        Err(_) => continue,
                    };
                    if s.is_empty() {
                        continue;
                    }
                    s
                } else {
                    vec![reader]
                };
                let eff_auth_rows: u64 = if needs_2004_scope {
                    scoped_readers
                        .iter()
                        .map(|r| {
                            if let Some(mask) = seg_rbac.segment_row_mask(
                                &r.meta().segment_id,
                                r.file_len(),
                                r.expected_sha256(),
                            ) {
                                mask.visible_rows
                            } else {
                                authorized_segment_source_counts(r.meta(), &seg_rbac, scope)
                                    .into_iter()
                                    .map(|(_, c)| c)
                                    .sum()
                            }
                        })
                        .sum()
                } else {
                    auth_rows
                };
                if eff_auth_rows == 0 {
                    continue;
                }
                total_authorized_rows = total_authorized_rows.saturating_add(eff_auth_rows);

                if let Ok((qres, _)) =
                    self.engine()
                        .execute_plan(&sample_plan, &scoped_readers, &seg_rbac)
                {
                    if !qres.rows.is_empty() {
                        seen_mixed_shapes.insert(shape_key);
                    }
                    let mut seg_seen: BTreeMap<String, (&'static str, bool, u64)> = BTreeMap::new();
                    for row in &qres.rows {
                        if let Some(st) = row_non_empty_str(row, &["source_type", "_source_type"]) {
                            if super::adapter::scope_denies_source_name_for_class(
                                scope,
                                st,
                                meta.class_uid,
                            ) {
                                continue;
                            }
                        }
                        for (k, v) in row {
                            if !is_public_field(k) || !is_non_empty_json(v) {
                                continue;
                            }
                            let is_arr = matches!(v, Value::Array(_));
                            let ftype = infer_field_type_from_value(k, v);
                            let entry = seg_seen.entry(k.clone()).or_insert((ftype, is_arr, 0));
                            entry.2 = entry.2.saturating_add(1);
                        }
                    }
                    let sampled_total = qres.rows.len().max(1) as u64;
                    for (name, (ftype, is_arr, hits)) in seg_seen {
                        let est_rows = proportional_bytes(eff_auth_rows, hits, sampled_total).max(1);
                        let acc = fields.entry(name).or_insert(FieldAcc {
                            field_type: ftype,
                            segment_count: 0,
                            row_count: 0,
                            is_array: is_arr,
                        });
                        acc.segment_count += 1;
                        acc.row_count = acc.row_count.saturating_add(est_rows);
                        acc.is_array |= is_arr;
                    }
                }
                continue;
            }
            total_authorized_rows = total_authorized_rows.saturating_add(auth_rows);

            // Fast O(segments) header-only path: read column names + ColumnDtype straight
            // from `SegmentFooter::stripes` with ZERO data decompression!
            // A-1: the interned schema digest carries the footer's column layout, so this
            // header-only path reopens no footers.
            let schema = seg.schema();
            let mut seg_col_types: BTreeMap<String, (&'static str, bool)> = BTreeMap::new();
            for (col_name, dtype) in &schema.stripe_columns {
                if !is_public_field(col_name) {
                    continue;
                }
                let ftype = infer_field_type_from_dtype(col_name, *dtype);
                seg_col_types.entry(col_name.clone()).or_insert((ftype, false));
            }
            for col_name in &schema.scalar_columns {
                if is_public_field(col_name) {
                    seg_col_types
                        .entry(col_name.clone())
                        .or_insert_with(|| (infer_field_type_from_name(col_name), false));
                }
            }
            for col_name in &schema.shredded_unmapped_paths {
                if is_public_field(col_name) {
                    seg_col_types
                        .entry(col_name.clone())
                        .or_insert_with(|| (infer_field_type_from_name(col_name), false));
                }
            }
            for arr_path in &schema.array_paths {
                if is_public_field(arr_path) {
                    seg_col_types.insert(arr_path.clone(), ("array", true));
                }
            }

            for (name, (ftype, is_arr)) in seg_col_types {
                let acc = fields.entry(name).or_insert(FieldAcc {
                    field_type: ftype,
                    segment_count: 0,
                    row_count: 0,
                    is_array: is_arr,
                });
                acc.segment_count += 1;
                acc.row_count = acc.row_count.saturating_add(auth_rows);
                acc.is_array |= is_arr;
            }
        }

        let mut out: Vec<LiveOcsfFieldInfo> = fields
            .into_iter()
            .map(|(name, acc)| {
                let frequency = if total_authorized_rows > 0 {
                    (acc.row_count as f64 / total_authorized_rows as f64).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let is_unmapped = name.starts_with("unmapped.");
                let category = classify_field_category(&name).to_string();
                let entity_type = infer_entity_type(&name).map(str::to_string);
                LiveOcsfFieldInfo {
                    name,
                    field_type: acc.field_type.to_string(),
                    category,
                    entity_type,
                    segment_count: acc.segment_count,
                    row_count: acc.row_count,
                    frequency,
                    is_unmapped,
                    is_array: acc.is_array,
                }
            })
            .collect();

        out.sort_by(|a, b| {
            b.row_count
                .cmp(&a.row_count)
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }

    // ------------------------------------------------------------------------
    // Internal Scanning Helpers
    // ------------------------------------------------------------------------

    /// `CP-11`: Fetch or build the scope-partitioned, canonically sorted prevalence snapshot
    /// entries for `(snapshot_generation, scope_key)` from the bounded LRU cache.
    /// Build or fetch the byte-bounded sorted prevalence index (`CP-11`, `Opus H3`):
    /// - Unrestricted base index is keyed ONLY by immutable prevalence digest + tenant (zero churn
    ///   across segment flushes, immediately evicts superseded snapshot digests, <= 64 MiB cap).
    /// - Restricted scopes store a [`RestrictedPrevalenceView`] over that shared base (separate
    ///   <= 16 MiB / 8-entry cap, immediate superseded-generation eviction).
    #[allow(clippy::too_many_arguments)]
    fn get_or_build_scoped_prevalence_entries(
        &self,
        base_key: UnrestrictedPrevalenceKey,
        restricted_key: Option<RestrictedPrevalenceKey>,
        snap: &LiveStoreSnapshot,
        prev_snap: &nano_spool::types::PrevalenceSnapshot,
        rbac: &RbacScope,
        scope: &ScopeSet,
        tenant_id: &str,
        scan_start_ms: i64,
        now_ms: i64,
    ) -> Result<ScopedPrevalenceEntries, SearchError> {
        let base_cached = unrestricted_prevalence_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&base_key);

        let base = if let Some(cached) = base_cached {
            if restricted_key.is_none() {
                SCOPED_PREVALENCE_HITS.fetch_add(1, Ordering::Relaxed);
                return Ok(ScopedPrevalenceEntries::Unrestricted(cached));
            }
            cached
        } else {
            if restricted_key.is_none() {
                SCOPED_PREVALENCE_MISSES.fetch_add(1, Ordering::Relaxed);
            }
            let mut entries: Vec<PrevalenceEntryTuple> =
                collect_tenant_prevalence_entries(prev_snap, tenant_id)
                    .into_iter()
                    .map(|(kind, val, rec)| (kind, val, rec.clone()))
                    .collect();

            entries.sort_by(cmp_prevalence_entries);

            let bytes = estimate_prevalence_base_bytes(&entries);
            let arc = Arc::new(entries);
            let dir = base_key.store_data_dir.clone();
            let tid = base_key.tenant_id.clone();
            unrestricted_prevalence_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert_with_supersede(base_key, Arc::clone(&arc), bytes, |existing| {
                    existing.store_data_dir == dir && existing.tenant_id == tid
                });
            if restricted_key.is_none() {
                return Ok(ScopedPrevalenceEntries::Unrestricted(arc));
            }
            arc
        };

        let rkey = restricted_key.expect("restricted_key checked above");
        if let Some(view) = restricted_prevalence_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&rkey)
        {
            SCOPED_PREVALENCE_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(ScopedPrevalenceEntries::Restricted { base, view });
        }
        SCOPED_PREVALENCE_MISSES.fetch_add(1, Ordering::Relaxed);

        let mut scoped =
            ScopedPrevalence::new(self, snap, prev_snap, rbac, scope, tenant_id, now_ms);
        let index = scoped.index().cloned();
        let mut whole: Vec<u32> = Vec::new();
        let mut partial: Vec<(PrevalenceEntityKind, String)> = Vec::new();
        for (i, entry) in base.iter().enumerate() {
            // The base is sorted by all-source `last_seen`, an upper bound for any scope.
            if entry.2.last_seen_ms < scan_start_ms {
                break;
            }
            let coverage = index
                .as_ref()
                .and_then(|idx| idx.lookup(tenant_id, entry.0, &entry.1))
                .map_or(SourceCoverage::Partial, |e| scoped.coverage(e));
            match coverage {
                SourceCoverage::All => whole.extend(u32::try_from(i).ok()),
                SourceCoverage::Partial => partial.push((entry.0, entry.1.clone())),
                SourceCoverage::None => {}
            }
        }
        scoped.prepare(partial)?;
        let truncated = scoped.truncated();
        let mut computed = scoped.computed_for_listing();
        computed.sort_by(cmp_prevalence_entries);

        let mut order = Vec::with_capacity(whole.len() + computed.len());
        let mut next_computed = 0usize;
        for i in whole {
            while computed
                .get(next_computed)
                .is_some_and(|c| cmp_prevalence_entries(c, &base[i as usize]).is_lt())
            {
                order.push(Err(next_computed as u32));
                next_computed += 1;
            }
            order.push(Ok(i));
        }
        order.extend((next_computed..computed.len()).map(|i| Err(i as u32)));

        let view = Arc::new(RestrictedPrevalenceView {
            order,
            computed,
            truncated,
        });
        let view_bytes = estimate_prevalence_base_bytes(&view.computed).saturating_add(
            view.order
                .len()
                .saturating_mul(std::mem::size_of::<Result<u32, u32>>()),
        );
        let r_dir = rkey.base_key.store_data_dir.clone();
        let r_tid = rkey.base_key.tenant_id.clone();
        let r_boundary = rkey.tenant_boundary.clone();
        let r_scope = rkey.scope_key.clone();
        restricted_prevalence_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert_with_supersede(rkey, Arc::clone(&view), view_bytes, |existing| {
                existing.base_key.store_data_dir == r_dir
                    && existing.base_key.tenant_id == r_tid
                    && existing.tenant_boundary == r_boundary
                    && existing.scope_key == r_scope
            });

        Ok(ScopedPrevalenceEntries::Restricted { base, view })
    }

    /// Build 30-day packed daily counts and inline subtitle context for one paginated page
    /// of explorer items using a single bounded scan over RBAC-authorized segments.
    #[allow(clippy::too_many_arguments)]
    fn build_explorer_daily_and_context(
        &self,
        page: &[(PrevalenceEntityKind, String, &PrevalenceRecord)],
        segments: &[Arc<LiveSegment>],
        rbac: &RbacScope,
        scope: &ScopeSet,
        span_start: NaiveDate,
        context_cutoff_ms: i64,
        now_ms: i64,
    ) -> Result<
        (
            HashMap<(PrevalenceEntityKind, String), Vec<u64>>,
            HashMap<(PrevalenceEntityKind, String), ArtifactInlineContext>,
        ),
        SearchError,
    > {
        let mut daily_map: HashMap<(PrevalenceEntityKind, String), Vec<u64>> = HashMap::new();
        let mut context_map: HashMap<(PrevalenceEntityKind, String), ArtifactInlineContext> =
            HashMap::new();
        if page.is_empty() {
            return Ok((daily_map, context_map));
        }

        let span_start_ms = Utc
            .from_utc_datetime(&span_start.and_hms_opt(0, 0, 0).expect("midnight"))
            .timestamp_millis();
        let scan_start_ms = span_start_ms.min(context_cutoff_ms);
        let active_segs =
            open_filtered_segments(segments, rbac, Some(scan_start_ms), Some(now_ms));
        let mut masked_rbac = rbac.clone();
        let active_segs = match filter_2004_segments_with_masks(
            &active_segs,
            &mut masked_rbac,
            scope,
            true,
            self.default_cancel_token(),
            true,
        ) {
            Ok(s) => s,
            Err(SearchError::Cancelled) => return Err(SearchError::Cancelled),
            Err(_) => return Ok((daily_map, context_map)),
        };
        if active_segs.is_empty() {
            return Ok((daily_map, context_map));
        }

        let page_set: BTreeSet<(PrevalenceEntityKind, String)> =
            page.iter().map(|(k, v, _)| (*k, v.clone())).collect();
        let has_hash = page
            .iter()
            .any(|(k, _, _)| *k == PrevalenceEntityKind::FileHash);
        let has_domain = page
            .iter()
            .any(|(k, _, _)| *k == PrevalenceEntityKind::Domain);
        let has_reg_domain = page
            .iter()
            .any(|(k, _, _)| *k == PrevalenceEntityKind::RegisteredDomain);
        let has_dst_ip = page
            .iter()
            .any(|(k, _, _)| *k == PrevalenceEntityKind::DestIp);
        let has_src_ip = page
            .iter()
            .any(|(k, _, _)| *k == PrevalenceEntityKind::SrcIp);
        let has_web_src_ip = page
            .iter()
            .any(|(k, _, _)| *k == PrevalenceEntityKind::WebSrcIp);
        let has_process = page
            .iter()
            .any(|(k, _, _)| *k == PrevalenceEntityKind::ProcessName);
        let has_parent_child = page
            .iter()
            .any(|(k, _, _)| *k == PrevalenceEntityKind::ParentChildProcess);

        let mut needed_cols: BTreeSet<String> = BTreeSet::new();
        needed_cols.insert("event_time_ms".to_string());
        needed_cols.insert("class_uid".to_string());
        needed_cols.insert("source_type".to_string());
        needed_cols.insert("actor.user.name".to_string());
        needed_cols.insert("user.name".to_string());

        let mut check_cols: Vec<(PrevalenceEntityKind, String)> = Vec::new();
        let mut any_live_col = false;
        if has_hash {
            for col in existing_columns_in_segments(&active_segs, HASH_COLUMNS) {
                needed_cols.insert(col.clone());
                check_cols.push((PrevalenceEntityKind::FileHash, col));
                any_live_col = true;
            }
        }
        if has_hash || has_process || has_parent_child {
            for extra in [
                "file.name",
                "file.path",
                "process.file.name",
                "process.file.path",
                "actor.process.file.name",
                "actor.process.file.path",
                "process.name",
                "process.cmd_line",
                "process.parent_process.name",
                "process.parent_process.file.name",
                "process.parent_process.file.path",
                "actor.process.name",
                "actor.process.cmd_line",
            ] {
                needed_cols.insert(extra.to_string());
            }
        }
        if has_domain || has_reg_domain {
            for col in existing_columns_in_segments(&active_segs, DOMAIN_COLUMNS) {
                needed_cols.insert(col.clone());
                if has_domain {
                    check_cols.push((PrevalenceEntityKind::Domain, col.clone()));
                }
                if has_reg_domain {
                    check_cols.push((PrevalenceEntityKind::RegisteredDomain, col));
                }
                any_live_col = true;
            }
        }
        if has_dst_ip {
            for col in existing_columns_in_segments(&active_segs, DST_IP_COLUMNS) {
                needed_cols.insert(col.clone());
                check_cols.push((PrevalenceEntityKind::DestIp, col));
                any_live_col = true;
            }
        }
        if has_src_ip || has_web_src_ip {
            let live_src = existing_columns_in_segments(&active_segs, WEB_SRC_IP_COLUMNS);
            for col in &live_src {
                needed_cols.insert(col.clone());
                any_live_col = true;
            }
            for col in WEB_CLASSIFIER_COLUMNS {
                needed_cols.insert((*col).to_string());
            }
        }
        if has_process || has_parent_child {
            let live_proc = existing_columns_in_segments(&active_segs, PROCESS_COLUMNS);
            for col in &live_proc {
                needed_cols.insert(col.clone());
                any_live_col = true;
            }
        }
        if !any_live_col {
            return Ok((daily_map, context_map));
        }

        let search = with_time_bounds(FilterExpr::True, Some(scan_start_ms), Some(now_ms));
        let plan = optimize_plan(NplPlan {
            search,
            stages: vec![
                PipeStage::Sort(vec![SortKey {
                    field: "event_time_ms".to_string(),
                    descending: true,
                }]),
                PipeStage::Head(configured_inline_context_scan_cap()),
                PipeStage::Table(needed_cols.into_iter().collect()),
            ],
        });

        let Ok((qres, _)) = self.engine().execute_plan(&plan, &active_segs, &masked_rbac) else {
            return Ok((daily_map, context_map));
        };

        #[derive(Default)]
        struct InlineAcc {
            file_names: HashMap<String, u64>,
            processes: HashMap<(String, String), u64>,
            users: BTreeSet<String>,
            sources: HashMap<String, u64>,
        }
        let mut accs: HashMap<(PrevalenceEntityKind, String), InlineAcc> = HashMap::new();

        for row in &qres.rows {
            let row_class = row
                .get("class_uid")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_i64().and_then(|n| u64::try_from(n).ok()))
                })
                .unwrap_or(0) as u32;
            if let Some(st) = row_non_empty_str(row, &["source_type", "_source_type"]) {
                if super::adapter::scope_denies_source_name_for_class(scope, st, row_class) {
                    continue;
                }
            }
            let ts_ms = row
                .get("event_time_ms")
                .and_then(json_to_i64)
                .unwrap_or(now_ms);
            let day_idx = day_index_for_ms(ts_ms, span_start);
            let in_ctx_window = ts_ms >= context_cutoff_ms;

            let mut row_matched: BTreeSet<(PrevalenceEntityKind, String)> = BTreeSet::new();
            for (kind, col) in &check_cols {
                if let Some(val) = row.get(col) {
                    collect_matching_page_keys(*kind, val, &page_set, &mut row_matched);
                }
            }
            if has_src_ip {
                if let Some(ip) = extract_src_ip_from_row(row) {
                    if page_set.contains(&(PrevalenceEntityKind::SrcIp, ip.clone())) {
                        row_matched.insert((PrevalenceEntityKind::SrcIp, ip));
                    }
                }
            }
            if has_web_src_ip {
                if let Some(ip) = extract_web_src_ip_from_row(row) {
                    if page_set.contains(&(PrevalenceEntityKind::WebSrcIp, ip.clone())) {
                        row_matched.insert((PrevalenceEntityKind::WebSrcIp, ip));
                    }
                }
            }
            if has_process || has_parent_child {
                if let Some((child_raw, proc_name)) = extract_row_child_process(row) {
                    if has_process
                        && page_set.contains(&(PrevalenceEntityKind::ProcessName, proc_name.clone()))
                    {
                        row_matched.insert((PrevalenceEntityKind::ProcessName, proc_name));
                    }
                    if has_parent_child {
                        for &pcol in PARENT_PROCESS_COLUMNS {
                            if let Some(parent_raw) = row.get(pcol).and_then(Value::as_str) {
                                if let Some(pair) = format_parent_child_process(parent_raw, child_raw)
                                {
                                    if page_set.contains(&(
                                        PrevalenceEntityKind::ParentChildProcess,
                                        pair.clone(),
                                    )) {
                                        row_matched.insert((
                                            PrevalenceEntityKind::ParentChildProcess,
                                            pair,
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if row_matched.is_empty() {
                continue;
            }

            let user_opt = row_non_empty_str(row, &["actor.user.name", "user.name"]);
            let src_opt = row_non_empty_str(row, &["source_type", "_source_type"]);
            let wants_proc_ctx = has_hash || has_process || has_parent_child;
            let fname_opt = if wants_proc_ctx && in_ctx_window {
                extract_row_file_name(row)
            } else {
                None
            };
            let proc_opt = if wants_proc_ctx && in_ctx_window {
                row_non_empty_str(
                    row,
                    &["process.name", "process.file.name", "actor.process.name"],
                )
                .map(|p| {
                    let cmd = row_non_empty_str(
                        row,
                        &["process.cmd_line", "actor.process.cmd_line"],
                    )
                    .unwrap_or("")
                    .to_string();
                    (p.to_string(), cmd)
                })
            } else {
                None
            };

            for key in row_matched {
                if let Some(idx) = day_idx {
                    let counts = daily_map
                        .entry(key.clone())
                        .or_insert_with(|| vec![0u64; EXPLORER_DAILY_DAYS]);
                    counts[idx] = counts[idx].saturating_add(1);
                }
                if in_ctx_window {
                    let acc = accs.entry(key.clone()).or_default();
                    if let Some(u) = user_opt {
                        acc.users.insert(u.to_string());
                    }
                    if let Some(s) = src_opt {
                        *acc.sources.entry(s.to_string()).or_insert(0) += 1;
                    }
                    if matches!(
                        key.0,
                        PrevalenceEntityKind::FileHash
                            | PrevalenceEntityKind::ProcessName
                            | PrevalenceEntityKind::ParentChildProcess
                    ) {
                        if let Some(ref f) = fname_opt {
                            *acc.file_names.entry(f.clone()).or_insert(0) += 1;
                        }
                        if let Some(ref pc) = proc_opt {
                            *acc.processes.entry(pc.clone()).or_insert(0) += 1;
                        }
                    }
                }
            }
        }

        for (key, acc) in accs {
            let top_file_name = top_key(acc.file_names);
            let top_source_type = top_key(acc.sources);
            let user_count = if acc.users.is_empty() {
                None
            } else {
                Some(acc.users.len() as u64)
            };
            let (top_process_name, top_command_line, top_process_is_wrapper) =
                match top_key_pair(acc.processes) {
                    Some((pname, cmd)) => {
                        let is_wrap = is_wrapper_process(&pname);
                        let cmd_opt = if cmd.is_empty() {
                            None
                        } else {
                            Some(cmd.chars().take(240).collect())
                        };
                        (Some(pname), cmd_opt, is_wrap)
                    }
                    None => (None, None, false),
                };

            if top_file_name.is_some()
                || top_process_name.is_some()
                || user_count.is_some()
                || top_source_type.is_some()
            {
                context_map.insert(
                    key,
                    ArtifactInlineContext {
                        top_file_name,
                        top_process_name,
                        top_command_line,
                        top_process_is_wrapper,
                        country: None,
                        asn: None,
                        asn_org: None,
                        user_count,
                        top_source_type,
                    },
                );
            }
        }

        Ok((daily_map, context_map))
    }
}

// ============================================================================
// Pure Helper Functions
// ============================================================================

/// Format a byte count into a concise human-readable string (`B`, `KB`, `MB`, `GB`, `TB`).
pub fn format_storage_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = KB * 1024;
    const GB: u64 = MB * 1024;
    const TB: u64 = GB * 1024;

    if bytes >= TB {
        format!("{:.2} TB", bytes as f64 / TB as f64)
    } else if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

fn empty_explorer_response(
    limit: usize,
    offset: usize,
    rarity_threshold: u64,
    product_state: PrevalenceProductState,
) -> ArtifactExplorerResponse {
    ArtifactExplorerResponse {
        artifacts: Vec::new(),
        total: 0,
        limit: limit as i64,
        offset: offset as i64,
        has_more: false,
        rarity_threshold,
        rare_count: 0,
        new_count: 0,
        high_risk_asset_count: 0,
        counts_approximate: false,
        product_state: Some(product_state),
    }
}

fn warming_product_state(window_start: DateTime<Utc>) -> PrevalenceProductState {
    PrevalenceProductState {
        state: PrevalenceCoverageState::Warming,
        warming: true,
        stale: false,
        partial: false,
        covered_since: None,
        refreshed_at: None,
        ingest_head: None,
        window_start,
        retry_after_s: Some(5),
        age_s: None,
    }
}

fn ready_product_state(
    built_at_ms: i64,
    now: DateTime<Utc>,
    window_start: DateTime<Utc>,
) -> PrevalenceProductState {
    let refreshed_at = DateTime::<Utc>::from_timestamp_millis(built_at_ms);
    let age_s = refreshed_at.map(|ts| (now - ts).num_seconds().max(0) as u64);
    PrevalenceProductState {
        state: PrevalenceCoverageState::Ready,
        warming: false,
        stale: false,
        partial: false,
        covered_since: refreshed_at,
        refreshed_at,
        ingest_head: refreshed_at,
        window_start,
        retry_after_s: None,
        age_s,
    }
}

fn prevalence_cold_spill_counts(prev_snap: &nano_spool::types::PrevalenceSnapshot) -> (u64, u64) {
    let hot_entries = prev_snap.len() as u64;
    let disk_entries = prev_snap
        .active_disk_index()
        .map_or(0, |d| d.entry_count());
    (hot_entries, disk_entries)
}

fn collect_tenant_prevalence_entries<'a>(
    prev_snap: &'a nano_spool::types::PrevalenceSnapshot,
    tenant_id: &str,
) -> Vec<(PrevalenceEntityKind, String, &'a PrevalenceRecord)> {
    // Surface all 8 prevalence entity kinds (FileHash, Domain, RegisteredDomain, DestIp,
    // SrcIp, WebSrcIp, ProcessName, ParentChildProcess) strictly scoped to `tenant_id`.
    if !prev_snap.tenant_entries.is_empty() {
        prev_snap
            .tenant_entries
            .iter()
            .filter(|((tid, _, _), _)| tid.eq_ignore_ascii_case(tenant_id))
            .map(|((_, kind, val), rec)| (*kind, val.clone(), rec))
            .collect()
    } else {
        prev_snap
            .entries
            .iter()
            .map(|((kind, val), rec)| (*kind, val.clone(), rec))
            .collect()
    }
}

fn kind_matches_filter(
    kind: PrevalenceEntityKind,
    artifact_type: Option<ArtifactType>,
    config: &PrevalenceConfig,
) -> bool {
    let enabled = match kind {
        PrevalenceEntityKind::FileHash => config.enable_hash_tracking,
        PrevalenceEntityKind::Domain | PrevalenceEntityKind::RegisteredDomain => {
            config.enable_domain_tracking
        }
        PrevalenceEntityKind::DestIp
        | PrevalenceEntityKind::SrcIp
        | PrevalenceEntityKind::WebSrcIp => config.enable_ip_tracking,
        PrevalenceEntityKind::ProcessName | PrevalenceEntityKind::ParentChildProcess => true,
    };
    if !enabled {
        return false;
    }
    match artifact_type {
        None => true,
        Some(t) => artifact_type_to_kind(t) == kind,
    }
}

pub(crate) fn columns_for_kind(kind: PrevalenceEntityKind) -> &'static [&'static str] {
    match kind {
        PrevalenceEntityKind::FileHash => HASH_COLUMNS,
        PrevalenceEntityKind::Domain | PrevalenceEntityKind::RegisteredDomain => DOMAIN_COLUMNS,
        PrevalenceEntityKind::DestIp => DST_IP_COLUMNS,
        PrevalenceEntityKind::SrcIp => SRC_IP_COLUMNS,
        PrevalenceEntityKind::WebSrcIp => WEB_SRC_IP_COLUMNS,
        PrevalenceEntityKind::ProcessName => CHILD_PROCESS_COLUMNS,
        PrevalenceEntityKind::ParentChildProcess => PROCESS_COLUMNS,
    }
}

fn detail_context_columns(artifact_type: ArtifactType) -> &'static [&'static str] {
    if artifact_type.is_hash() || artifact_type.is_process() {
        &[
            "event_time_ms",
            "source_type",
            "device.hostname",
            "src_endpoint.hostname",
            "device.ip",
            "src_endpoint.ip",
            "actor.user.name",
            "user.name",
            "process.name",
            "process.cmd_line",
            "process.file.name",
            "process.file.path",
            "process.parent_process.name",
            "process.parent_process.cmd_line",
            "process.parent_process.file.name",
            "process.parent_process.file.path",
            "actor.process.name",
            "actor.process.cmd_line",
            "actor.process.file.name",
            "actor.process.file.path",
            "file.name",
            "file.path",
            "enrichments.provider",
            "enrichments.desc",
            "enrichments.type",
            "enrichments.name",
        ]
    } else {
        &[
            "event_time_ms",
            "class_uid",
            "source_type",
            "device.hostname",
            "src_endpoint.hostname",
            "device.ip",
            "src_endpoint.ip",
            "http_request.http_method",
            "http_request.url.hostname",
            "http_request.x_forwarded_for",
            "actor.user.name",
            "user.name",
            "dst_endpoint.port",
            "connection_info.protocol_name",
            "connection_info.protocol_num",
            "dst_endpoint.location.country",
            "dst_endpoint.location.country_name",
            "dst_endpoint.autonomous_system.name",
            "dst_endpoint.autonomous_system.number",
            "src_endpoint.location.country",
            "src_endpoint.location.country_name",
            "src_endpoint.autonomous_system.name",
            "src_endpoint.autonomous_system.number",
            "enrichments.provider",
            "enrichments.desc",
            "enrichments.type",
            "enrichments.name",
        ]
    }
}

fn existing_columns_in_segments(
    segments: &[Arc<SegmentReader>],
    candidates: &[&str],
) -> Vec<String> {
    let mut present: BTreeSet<String> = BTreeSet::new();
    for seg in segments {
        for col in seg.scalar_columns() {
            present.insert(col.clone());
        }
        // OCSF 1.10.0 fingerprint hashes (`file.hashes[].value`,
        // `process.file.hashes[].value`, `actor.process.file.hashes[].value`)
        // are stored as Dremel array-of-struct columns (`stripe.arrays`), NOT
        // `scalar_columns()`. Inspect the in-memory segment footer (0 I/O) so
        // dotted array-leaf paths match identically to Gear-1/Gear-2 resolution.
        for stripe in &seg.footer().stripes {
            for (arr_path, arr_dir) in &stripe.arrays {
                let norm = arr_path.trim_end_matches("[]").replace("[]", "");
                present.insert(norm.clone());
                for child_name in arr_dir.columns.keys() {
                    if !child_name.starts_with('\0') {
                        present.insert(format!("{norm}.{child_name}"));
                    }
                }
            }
        }
    }
    candidates
        .iter()
        .copied()
        .filter(|c| present.contains(*c))
        .map(str::to_string)
        .collect()
}

/// Open only the snapshot handles that pass the same RBAC and time pruning as
/// [`filter_segments`] (A-1: metadata first, readers through the bounded cache).
fn open_filtered_segments(
    segments: &[Arc<LiveSegment>],
    rbac: &RbacScope,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> Vec<Arc<SegmentReader>> {
    open_matching_live_segments(segments, |meta| {
        segment_meta_in_scope(meta, rbac, start_ms, end_ms)
    })
    .readers
}

fn segment_meta_in_scope(
    meta: &nano_spool::types::SegmentMeta,
    rbac: &RbacScope,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> bool {
    rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids)
        && start_ms.is_none_or(|s| meta.max_event_time_ms >= s)
        && end_ms.is_none_or(|e| meta.min_event_time_ms <= e)
}

fn filter_segments(
    segments: &[Arc<SegmentReader>],
    rbac: &RbacScope,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> Vec<Arc<SegmentReader>> {
    segments
        .iter()
        .filter(|seg| {
            let meta = seg.meta();
            if !rbac.allows_segment(&meta.tenant_id, &meta.source_type_ids) {
                return false;
            }
            if let Some(s) = start_ms {
                if meta.max_event_time_ms < s {
                    return false;
                }
            }
            if let Some(e) = end_ms {
                if meta.min_event_time_ms > e {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect()
}

fn with_time_bounds(
    filter: FilterExpr,
    start_ms: Option<i64>,
    end_ms: Option<i64>,
) -> FilterExpr {
    let mut parts = Vec::new();
    if !matches!(filter, FilterExpr::True) {
        parts.push(filter);
    }
    if let Some(s) = start_ms {
        parts.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Gte,
            value: s.to_string(),
        });
    }
    if let Some(e) = end_ms {
        parts.push(FilterExpr::Compare {
            field: "event_time_ms".to_string(),
            op: CmpOp::Lte,
            value: e.to_string(),
        });
    }
    match parts.len() {
        0 => FilterExpr::True,
        1 => parts.pop().unwrap(),
        _ => FilterExpr::And(parts),
    }
}

/// Export host-count bound: strict `< rarity_threshold` (matching `is_rare`) unless the
/// caller passed an explicit inclusive `max_prevalence` ceiling (NAN-6140).
pub fn export_prevalence_allows(
    host_count: u64,
    rarity_threshold: u64,
    max_prevalence: Option<u64>,
) -> bool {
    match max_prevalence {
        Some(max) => host_count <= max,
        None => host_count < rarity_threshold,
    }
}

fn record_to_prevalence_data(
    kind: PrevalenceEntityKind,
    artifact: String,
    rec: &PrevalenceRecord,
    rarity_threshold: u64,
) -> PrevalenceData {
    let artifact_type = resolve_artifact_type(kind, &artifact);
    let first_seen =
        DateTime::<Utc>::from_timestamp_millis(rec.first_seen_ms).unwrap_or_else(Utc::now);
    let last_seen =
        DateTime::<Utc>::from_timestamp_millis(rec.last_seen_ms).unwrap_or_else(Utc::now);
    let host_count = rec.host_count as u64;
    PrevalenceData {
        artifact,
        artifact_type,
        host_count: Some(host_count),
        total_occurrences: rec.event_count,
        first_seen,
        last_seen,
        is_rare: host_count < rarity_threshold,
        prevalence_score: rec.host_count.min(100) as u8,
    }
}

fn collect_matching_page_keys(
    kind: PrevalenceEntityKind,
    val: &Value,
    page_set: &BTreeSet<(PrevalenceEntityKind, String)>,
    out: &mut BTreeSet<(PrevalenceEntityKind, String)>,
) {
    let mut check_str = |s: &str| {
        let norm = match kind {
            PrevalenceEntityKind::RegisteredDomain => match extract_registered_domain(s) {
                Some(r) => r,
                None => return,
            },
            _ => normalize_prevalence_artifact(kind, s),
        };
        if !norm.is_empty() && page_set.contains(&(kind, norm.clone())) {
            out.insert((kind, norm));
        }
    };
    match val {
        Value::String(s) => check_str(s),
        Value::Array(items) => {
            for item in items {
                if let Some(s) = item.as_str() {
                    check_str(s);
                }
            }
        }
        _ => {}
    }
}

fn row_exactly_contains_artifact(
    row: &BTreeMap<String, Value>,
    cols: &[String],
    kind: PrevalenceEntityKind,
    target_norm: &str,
) -> bool {
    match kind {
        PrevalenceEntityKind::ParentChildProcess => {
            let Some((want_parent, want_child)) = target_norm.split_once("->") else {
                return false;
            };
            let has_child = CHILD_PROCESS_COLUMNS.iter().any(|&col| {
                row.get(col)
                    .map(json_non_empty_strings)
                    .into_iter()
                    .flatten()
                    .any(|s| normalize_process_basename(s).as_deref() == Some(want_child))
            });
            if !has_child {
                return false;
            }
            PARENT_PROCESS_COLUMNS.iter().any(|&col| {
                row.get(col)
                    .map(json_non_empty_strings)
                    .into_iter()
                    .flatten()
                    .any(|s| normalize_process_basename(s).as_deref() == Some(want_parent))
            })
        }
        PrevalenceEntityKind::ProcessName => cols.iter().any(|col| {
            row.get(col)
                .map(json_non_empty_strings)
                .into_iter()
                .flatten()
                .any(|s| normalize_process_basename(s).as_deref() == Some(target_norm))
        }),
        PrevalenceEntityKind::RegisteredDomain => cols.iter().any(|col| {
            row.get(col)
                .map(json_non_empty_strings)
                .into_iter()
                .flatten()
                .any(|s| extract_registered_domain(s).as_deref() == Some(target_norm))
        }),
        PrevalenceEntityKind::WebSrcIp => {
            if !is_web_flat_row(row) {
                return false;
            }
            if let Some(xff_ip) = row
                .get("http_request.x_forwarded_for")
                .and_then(extract_first_public_xff_value)
            {
                return xff_ip == target_norm;
            }
            row.get("src_endpoint.ip")
                .and_then(Value::as_str)
                .is_some_and(|s| normalize_prevalence_artifact(kind, s) == target_norm)
        }
        PrevalenceEntityKind::SrcIp => {
            if is_web_flat_row(row) {
                return false;
            }
            row.get("src_endpoint.ip")
                .and_then(Value::as_str)
                .is_some_and(|s| normalize_prevalence_artifact(kind, s) == target_norm)
        }
        PrevalenceEntityKind::FileHash
        | PrevalenceEntityKind::Domain
        | PrevalenceEntityKind::DestIp => {
            for col in cols {
                let Some(val) = row.get(col) else { continue };
                for s in json_non_empty_strings(val) {
                    if normalize_prevalence_artifact(kind, s) == target_norm {
                        return true;
                    }
                }
            }
            false
        }
    }
}

fn day_index_for_ms(ts_ms: i64, span_start: NaiveDate) -> Option<usize> {
    let dt = DateTime::<Utc>::from_timestamp_millis(ts_ms)?;
    let delta = (dt.date_naive() - span_start).num_days();
    if (0..EXPLORER_DAILY_DAYS as i64).contains(&delta) {
        Some(delta as usize)
    } else {
        None
    }
}

fn extract_row_file_name(row: &BTreeMap<String, Value>) -> Option<String> {
    if let Some(name) =
        row_non_empty_str(row, &["file.name", "process.file.name", "actor.process.file.name"])
    {
        return Some(name.to_string());
    }
    if let Some(path) =
        row_non_empty_str(row, &["file.path", "process.file.path", "actor.process.file.path"])
    {
        let base = path
            .rsplit(|c| c == '/' || c == '\\')
            .find(|seg| !seg.is_empty());
        if let Some(b) = base {
            return Some(b.to_string());
        }
    }
    None
}

fn json_non_empty_strings(val: &Value) -> Vec<&str> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed]
            }
        }
        Value::Array(items) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .collect(),
        _ => Vec::new(),
    }
}

fn extract_row_threat_intel(
    row: &BTreeMap<String, Value>,
    ioc_seen: &mut BTreeSet<(String, String)>,
    threat_intel: &mut Vec<ArtifactThreatIntelEntry>,
) {
    let Some(providers) = row.get("enrichments.provider").map(json_non_empty_strings) else {
        return;
    };
    if providers.is_empty() {
        return;
    }
    let verdicts: Vec<&str> = ["enrichments.desc", "enrichments.type", "enrichments.name"]
        .iter()
        .find_map(|k| {
            let vals = row.get(*k).map(json_non_empty_strings).unwrap_or_default();
            if vals.is_empty() { None } else { Some(vals) }
        })
        .unwrap_or_default();

    for (idx, provider) in providers.into_iter().enumerate() {
        let verdict = verdicts
            .get(idx)
            .or_else(|| verdicts.first())
            .copied()
            .unwrap_or("Known indicator");
        if ioc_seen.insert((provider.to_string(), verdict.to_string())) {
            threat_intel.push(ArtifactThreatIntelEntry {
                source: provider.to_string(),
                verdict: verdict.to_string(),
                score: None,
                details: None,
            });
        }
    }
}

fn extract_row_protocol(row: &BTreeMap<String, Value>) -> String {
    if let Some(name) = row_non_empty_str(row, &["connection_info.protocol_name"]) {
        return name.to_uppercase();
    }
    match row.get("connection_info.protocol_num").and_then(json_to_u64) {
        Some(1) => "ICMP".to_string(),
        Some(6) => "TCP".to_string(),
        Some(17) => "UDP".to_string(),
        Some(58) => "ICMPv6".to_string(),
        Some(n) => format!("PROTO-{n}"),
        None => "UNKNOWN".to_string(),
    }
}

fn extract_row_asn_for_ip(row: &BTreeMap<String, Value>, prefer_src: bool) -> String {
    let (num_keys, name_keys): ([&str; 2], [&str; 2]) = if prefer_src {
        (
            [
                "src_endpoint.autonomous_system.number",
                "dst_endpoint.autonomous_system.number",
            ],
            [
                "src_endpoint.autonomous_system.name",
                "dst_endpoint.autonomous_system.name",
            ],
        )
    } else {
        (
            [
                "dst_endpoint.autonomous_system.number",
                "src_endpoint.autonomous_system.number",
            ],
            [
                "dst_endpoint.autonomous_system.name",
                "src_endpoint.autonomous_system.name",
            ],
        )
    };
    let num = row
        .get(num_keys[0])
        .or_else(|| row.get(num_keys[1]))
        .and_then(|v| match v {
            Value::Number(n) => Some(n.to_string()),
            Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
            _ => None,
        });
    let name = row_non_empty_str(row, &name_keys);
    match (num, name) {
        (Some(a), Some(n)) => format!("AS{a} {n}"),
        (Some(a), None) => format!("AS{a}"),
        (None, Some(n)) => n.to_string(),
        (None, None) => String::new(),
    }
}

fn top_key(map: HashMap<String, u64>) -> Option<String> {
    map.into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|(k, _)| k)
}

fn top_key_pair(map: HashMap<(String, String), u64>) -> Option<(String, String)> {
    map.into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
        .map(|(k, _)| k)
}

fn row_non_empty_str<'a>(row: &'a BTreeMap<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(Value::String(s)) = row.get(k) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn json_to_i64(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n.as_i64().or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok())),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn json_to_u64(val: &Value) -> Option<u64> {
    match val {
        Value::Number(n) => n.as_u64().or_else(|| n.as_i64().filter(|&i| i >= 0).map(|i| i as u64)),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn is_non_empty_json(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

fn authorized_segment_source_counts(
    meta: &SegmentMeta,
    rbac: &RbacScope,
    scope: &ScopeSet,
) -> Vec<(String, u64)> {
    if !meta.source_type_counts.is_empty() {
        let mut out = Vec::with_capacity(meta.source_type_counts.len());
        for (&stid, &cnt) in &meta.source_type_counts {
            if cnt == 0 || !rbac.allows(stid) {
                continue;
            }
            // Carbon-15 P1-4: fail closed on unattributed source_type_ids when restricted.
            let name = match meta.source_type_names.get(&stid) {
                Some(n) => n.clone(),
                None if scope.is_restricted() || scope.signals_denied() => continue,
                None => format!("source_{stid}"),
            };
            if super::adapter::scope_denies_source_name_for_class(scope, &name, meta.class_uid) {
                continue;
            }
            out.push((name, cnt));
        }
        return out;
    }

    if !rbac.is_source_restricted() && !scope.is_restricted() && !scope.signals_denied() && meta.row_count > 0 {
        let name = meta
            .source_type_names
            .values()
            .next()
            .cloned()
            .unwrap_or_else(|| "unknown".to_string());
        return vec![(name, meta.row_count)];
    }

    Vec::new()
}

fn proportional_bytes(total_bytes: u64, part: u64, whole: u64) -> u64 {
    if total_bytes == 0 || part == 0 || whole == 0 {
        return 0;
    }
    if part >= whole {
        return total_bytes;
    }
    ((total_bytes as u128).saturating_mul(part as u128) / (whole as u128)) as u64
}

fn segment_window_overlap_ratio(
    seg_min_ms: i64,
    seg_max_ms: i64,
    win_start_ms: i64,
    win_end_ms: i64,
) -> f64 {
    if seg_max_ms < win_start_ms || seg_min_ms > win_end_ms || win_end_ms <= win_start_ms {
        return 0.0;
    }
    if seg_min_ms >= win_start_ms && seg_max_ms <= win_end_ms {
        return 1.0;
    }
    let seg_span = seg_max_ms.saturating_sub(seg_min_ms);
    if seg_span <= 0 {
        return if seg_min_ms >= win_start_ms && seg_min_ms <= win_end_ms {
            1.0
        } else {
            0.0
        };
    }
    let overlap_start = seg_min_ms.max(win_start_ms);
    let overlap_end = seg_max_ms.min(win_end_ms);
    if overlap_end <= overlap_start {
        return 0.0;
    }
    ((overlap_end - overlap_start) as f64 / seg_span as f64).clamp(0.0, 1.0)
}

fn scale_count(count: u64, ratio: f64) -> u64 {
    if count == 0 || ratio <= 0.0 {
        0
    } else if ratio >= 1.0 {
        count
    } else {
        ((count as f64) * ratio).round() as u64
    }
}

fn min_opt(cur: Option<i64>, val: i64) -> Option<i64> {
    Some(match cur {
        Some(c) => c.min(val),
        None => val,
    })
}

fn max_opt(cur: Option<i64>, val: i64) -> Option<i64> {
    Some(match cur {
        Some(c) => c.max(val),
        None => val,
    })
}

fn infer_tier_from_path(path: &str) -> &'static str {
    let fname = std::path::Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    if fname.starts_with("l2_") {
        TIER_L2
    } else if fname.starts_with("l1_") {
        TIER_L1
    } else {
        TIER_L0
    }
}

fn is_public_field(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('_')
        && !matches!(
            name,
            "raw_data" | "unmapped_tail" | "event_time_ms" | "ingest_time_ms"
        )
}

fn infer_field_type_from_dtype(name: &str, dtype: ColumnDtype) -> &'static str {
    if name.ends_with(".ip") || name == "src_ip" || name == "dest_ip" || name == "dst_ip" {
        return "ip_address";
    }
    if name == "time" || name == "timestamp" || name.ends_with("_time") || name.ends_with("_time_ms")
    {
        return "timestamp";
    }
    match dtype {
        ColumnDtype::String => "string",
        ColumnDtype::Int64 | ColumnDtype::UInt64 => "integer",
        ColumnDtype::Float64 => "float",
        ColumnDtype::Bool => "boolean",
        ColumnDtype::Fixed16 => "uuid",
    }
}

fn infer_field_type_from_name(name: &str) -> &'static str {
    if name.ends_with(".ip") {
        "ip_address"
    } else if name == "time" || name == "timestamp" || name.ends_with("_time") {
        "timestamp"
    } else if name.ends_with("_uid")
        || name.ends_with("_id")
        || name.ends_with(".port")
        || name.ends_with(".pid")
        || name.ends_with(".code")
        || name.ends_with(".size")
        || name.ends_with(".bytes_in")
        || name.ends_with(".bytes_out")
    {
        "integer"
    } else {
        "string"
    }
}

fn infer_field_type_from_value(name: &str, val: &Value) -> &'static str {
    if name.ends_with(".ip") {
        return "ip_address";
    }
    if name == "time" || name == "timestamp" || name.ends_with("_time") {
        return "timestamp";
    }
    match val {
        Value::Bool(_) => "boolean",
        Value::Number(n) => {
            if n.is_f64() && n.as_i64().is_none() && n.as_u64().is_none() {
                "float"
            } else {
                "integer"
            }
        }
        Value::Array(_) => "array",
        Value::Object(_) => "object",
        Value::String(s) => {
            if s.parse::<std::net::IpAddr>().is_ok() {
                "ip_address"
            } else {
                "string"
            }
        }
        Value::Null => "string",
    }
}

fn classify_field_category(name: &str) -> &'static str {
    if name.starts_with("unmapped.") {
        "unmapped"
    } else if name.starts_with("src_endpoint.")
        || name.starts_with("dst_endpoint.")
        || name.starts_with("connection_info.")
        || name.starts_with("traffic.")
    {
        "network"
    } else if name.starts_with("process.") || name.starts_with("actor.process.") {
        "process"
    } else if name.starts_with("file.") {
        "file"
    } else if name.starts_with("user.") || name.starts_with("actor.user.") {
        "identity"
    } else if name.starts_with("device.") {
        "device"
    } else if name.starts_with("query.") || name.starts_with("answers.") {
        "dns"
    } else if name.starts_with("http_request.") || name.starts_with("http_response.") {
        "http"
    } else if name.starts_with("cloud.") || name.starts_with("api.") {
        "cloud"
    } else if name.starts_with("enrichments.")
        || name.starts_with("finding_info.")
        || name.starts_with("malware.")
        || name.starts_with("attacks.")
    {
        "security"
    } else if name.starts_with("metadata.")
        || matches!(
            name,
            "class_uid" | "category_uid" | "activity_id" | "type_uid" | "severity_id" | "source_type"
        )
    {
        "metadata"
    } else {
        "general"
    }
}

fn infer_entity_type(name: &str) -> Option<&'static str> {
    if name.ends_with(".ip") {
        Some("ip")
    } else if name == "device.hostname"
        || name == "src_endpoint.hostname"
        || name == "dst_endpoint.hostname"
    {
        Some("host")
    } else if name == "user.name" || name == "actor.user.name" {
        Some("user")
    } else if name == "process.name" || name == "actor.process.name" {
        Some("process")
    } else if name.contains(".hashes.") {
        Some("hash")
    } else if name == "query.hostname"
        || name == "http_request.url.hostname"
        || name == "dst_endpoint.domain"
    {
        Some("domain")
    } else {
        None
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use nano_spool::ingest::deterministic_source_type_id;
    use nano_spool::storage::live_store::save_prevalence_snapshot_with_sources;
    use nano_spool::storage::{
        save_prevalence_snapshot, write_segment_atomic_with_sidecar, ManifestCoordinator,
        ManifestSegmentEntry, WriterConfig, TIER_L0, TIER_L1, TIER_L2,
    };
    use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion, PrevalenceSnapshot};
    use serde_json::json;

    const SHA_RARE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA_COMMON: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const SHA_SECRET: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    struct TestTempDir(std::path::PathBuf);

    impl TestTempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "nanosiem_prev_cutover_{tag}_{}_{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).expect("create test tempdir");
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_record(
        ts_ms: i64,
        class_uid: u32,
        source_type: &str,
        seq: u64,
        payload: Value,
    ) -> OcsfRecord {
        let id = mint_uuidv8(ts_ms, class_uid, 1, seq);
        let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
        OcsfRecord {
            id,
            event_time_ms: ts_ms,
            ingest_time_ms: ts_ms + 50,
            class_uid,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: deterministic_source_type_id(source_type),
            source_type: source_type.to_string(),
            payload,
            wire_bytes,
            matched_rule_ids: Vec::new(),
        }
    }

    fn build_test_backend() -> (TestTempDir, Arc<NanoOcsfBackend>, DateTime<Utc>) {
        let tmp = TestTempDir::new("suite");
        let dir = tmp.path();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(dir).expect("manifest coord");

        // L0 segment: recent Sysmon process events (source_type = "windows_sysmon")
        let l0_records = vec![
            make_record(
                now_ms - 10 * 60 * 1_000,
                1007,
                "windows_sysmon",
                1,
                json!({
                    "class_uid": 1007,
                    "time": now_ms - 10 * 60 * 1_000,
                    "device": { "hostname": "ws-alpha" },
                    "actor": { "user": { "name": "alice" } },
                    "process": {
                        "name": "svchost.exe",
                        "cmd_line": "svchost.exe -k netsvcs",
                        "file": {
                            "name": "evil_loader.dll",
                            "path": "C:\\Windows\\Temp\\evil_loader.dll",
                            "hashes": { "sha256": SHA_RARE }
                        }
                    },
                    "unmapped": { "sysmon_custom_flag": "yes" }
                }),
            ),
            make_record(
                now_ms - 5 * 60 * 1_000,
                1007,
                "windows_sysmon",
                2,
                json!({
                    "class_uid": 1007,
                    "time": now_ms - 5 * 60 * 1_000,
                    "device": { "hostname": "ws-alpha" },
                    "actor": { "user": { "name": "bob" } },
                    "process": {
                        "name": "chrome.exe",
                        "cmd_line": "chrome.exe --headless",
                        "file": {
                            "name": "chrome.exe",
                            "hashes": { "sha256": SHA_COMMON }
                        }
                    }
                }),
            ),
        ];
        let l0_name = "l0_sysmon.seg".to_string();
        let (l0_meta, _) = write_segment_atomic_with_sidecar(
            dir.join(&l0_name),
            l0_records,
            WriterConfig {
                segment_id: "seg-l0-1".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write l0");
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&l0_meta, l0_name, TIER_L0), None)
            .expect("commit l0");

        // L1 segment: DNS/network events (source_type = "zeek_dns", class 4003) from 2 hours ago
        let l1_records = vec![
            make_record(
                now_ms - 2 * 3_600 * 1_000,
                4003,
                "zeek_dns",
                3,
                json!({
                    "class_uid": 4003,
                    "time": now_ms - 2 * 3_600 * 1_000,
                    "device": { "hostname": "sensor-01" },
                    "src_endpoint": { "hostname": "ws-beta", "ip": "10.0.1.25" },
                    "dst_endpoint": {
                        "hostname": "c2.rare-evil.io",
                        "ip": "198.51.100.42",
                        "port": 443,
                        "location": { "country": "NL" },
                        "autonomous_system": { "number": 64500, "name": "Bulletproof AS" }
                    },
                    "connection_info": { "protocol_name": "TCP", "protocol_num": 6 }
                }),
            ),
            make_record(
                now_ms - 2 * 3_600 * 1_000 + 1_000,
                4003,
                "zeek_dns",
                4,
                json!({
                    "class_uid": 4003,
                    "time": now_ms - 2 * 3_600 * 1_000 + 1_000,
                    "device": { "hostname": "sensor-01" },
                    "query": { "hostname": "db01.corp.local" }
                }),
            ),
        ];
        let l1_name = "l1_zeek.seg".to_string();
        let (l1_meta, _) = write_segment_atomic_with_sidecar(
            dir.join(&l1_name),
            l1_records,
            WriterConfig {
                segment_id: "seg-l1-1".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write l1");
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&l1_meta, l1_name, TIER_L1), None)
            .expect("commit l1");

        // L2 segment: restricted source_type = "secret_edr" from 30 hours ago (previous 24h window!)
        let l2_records = vec![make_record(
            now_ms - 30 * 3_600 * 1_000,
            1007,
            "secret_edr",
            5,
            json!({
                "class_uid": 1007,
                "time": now_ms - 30 * 3_600 * 1_000,
                "device": { "hostname": "vault-host" },
                "actor": { "user": { "name": "secret_admin" } },
                "process": {
                    "name": "vaultd",
                    "file": { "hashes": { "sha256": SHA_SECRET } }
                },
                "unmapped": { "top_secret_field": "classified" }
            }),
        )];
        let l2_name = "l2_secret.seg".to_string();
        let (l2_meta, _) = write_segment_atomic_with_sidecar(
            dir.join(&l2_name),
            l2_records,
            WriterConfig {
                segment_id: "seg-l2-1".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write l2");
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&l2_meta, l2_name, TIER_L2), None)
            .expect("commit l2");

        // Build tenant-scoped PrevalenceSnapshot covering default tenant + another tenant
        let mut tenant_entries = HashMap::new();
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::FileHash, SHA_RARE.to_string()),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: now_ms - 30 * 60 * 1_000,
                last_seen_ms: now_ms - 10 * 60 * 1_000,
                event_count: 1,
            },
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::FileHash, SHA_COMMON.to_string()),
            PrevalenceRecord {
                host_count: 42,
                is_exact: false,
                first_seen_ms: now_ms - 15 * 86_400 * 1_000,
                last_seen_ms: now_ms - 5 * 60 * 1_000,
                event_count: 250,
            },
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::FileHash, SHA_SECRET.to_string()),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: now_ms - 30 * 3_600 * 1_000,
                last_seen_ms: now_ms - 30 * 3_600 * 1_000,
                event_count: 1,
            },
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::Domain, "c2.rare-evil.io".to_string()),
            PrevalenceRecord {
                host_count: 2,
                is_exact: true,
                first_seen_ms: now_ms - 3 * 3_600 * 1_000,
                last_seen_ms: now_ms - 2 * 3_600 * 1_000,
                event_count: 4,
            },
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::Domain, "db01.corp.local".to_string()),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: now_ms - 2 * 3_600 * 1_000,
                last_seen_ms: now_ms - 2 * 3_600 * 1_000,
                event_count: 1,
            },
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::DestIp, "198.51.100.42".to_string()),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: now_ms - 2 * 3_600 * 1_000,
                last_seen_ms: now_ms - 2 * 3_600 * 1_000,
                event_count: 3,
            },
        );
        // Isolated second tenant entry — must NEVER appear for default tenant!
        tenant_entries.insert(
            ("tenant_other".to_string(), PrevalenceEntityKind::Domain, "leaked.other-tenant.com".to_string()),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: now_ms - 1_000,
                last_seen_ms: now_ms - 1_000,
                event_count: 1,
            },
        );

        let snap = PrevalenceSnapshot {
            snapshot_sha256: "test-sha-1".to_string(),
            revision: "rev-1".to_string(),
            built_at_ms: now_ms,
            window_days: 30,
            entries: HashMap::new(),
            tenant_entries,
            ..Default::default()
        };
        // Attribute each artifact to the source it was built from, as ingest does.
        let sources: HashMap<_, Vec<u32>> = snap
            .tenant_entries
            .keys()
            .map(|key| {
                let source = match key.2.as_str() {
                    SHA_RARE | SHA_COMMON => "windows_sysmon",
                    SHA_SECRET => "secret_edr",
                    _ => "zeek_dns",
                };
                (key.clone(), vec![u32::from(deterministic_source_type_id(source))])
            })
            .collect();
        save_prevalence_snapshot_with_sources(dir, &snap, &sources).expect("save prevalence snap");
        coord
            .commit_prevalence_file("prevalence.snap".to_string())
            .expect("commit prev file");

        let backend = Arc::new(NanoOcsfBackend::open(dir).expect("open backend"));
        (tmp, backend, now)
    }

    const MIXED: &str = "mixed.example.net";

    /// `MIXED` was seen by one host in a readable source and by 40 hosts in a denied one.
    /// `attributed: false` writes the snapshot of an older release, without source information.
    fn mixed_source_backend(attributed: bool) -> (TestTempDir, Arc<NanoOcsfBackend>, DateTime<Utc>) {
        mixed_source_backend_with(
            attributed,
            PrevalenceEntityKind::Domain,
            MIXED,
            json!({ "class_uid": 4003, "query": { "hostname": MIXED } }),
        )
    }

    /// The same for any artifact: `event` holds it as it was sent, `value` is its index form.
    fn mixed_source_backend_with(
        attributed: bool,
        kind: PrevalenceEntityKind,
        value: &str,
        event: serde_json::Value,
    ) -> (TestTempDir, Arc<NanoOcsfBackend>, DateTime<Utc>) {
        let tmp = TestTempDir::new("mixed");
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(tmp.path()).expect("manifest");
        let row = |seq: u64, source: &str, host: String, age_ms: i64| {
            let mut event = event.clone();
            event["device"] = json!({ "hostname": host });
            let class_uid = event["class_uid"].as_u64().unwrap() as u32;
            make_record(now_ms - age_ms, class_uid, source, seq, event)
        };
        let mut rows = vec![row(1, "windows_sysmon", "ws-1".into(), 60_000)];
        rows.extend((0..40).map(|i| {
            row(100 + i, "secret_edr", format!("vault-{i}"), 6 * 3_600_000 + i as i64)
        }));
        let name = "mixed.seg".to_string();
        let (meta, _) = write_segment_atomic_with_sidecar(
            tmp.path().join(&name),
            rows,
            WriterConfig {
                segment_id: "seg-mixed".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write mixed");
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, name, TIER_L0), None)
            .expect("commit mixed");
        let key = ("default".to_string(), kind, value.to_string());
        let snap = PrevalenceSnapshot {
            snapshot_sha256: format!("mixed-{attributed}"),
            revision: "rev-mixed".to_string(),
            built_at_ms: now_ms,
            window_days: 30,
            entries: HashMap::new(),
            tenant_entries: HashMap::from([(
                key.clone(),
                PrevalenceRecord {
                    host_count: 41,
                    is_exact: true,
                    first_seen_ms: now_ms - 6 * 3_600_000 - 40,
                    last_seen_ms: now_ms - 60_000,
                    event_count: 41,
                },
            )]),
            ..Default::default()
        };
        let sources = ["windows_sysmon", "secret_edr"]
            .map(|s| u32::from(deterministic_source_type_id(s)))
            .to_vec();
        let attribution = HashMap::from([(key, sources)]);
        save_prevalence_snapshot_with_sources(
            tmp.path(),
            &snap,
            &if attributed { attribution } else { HashMap::new() },
        )
        .expect("save snapshot");
        coord
            .commit_prevalence_file("prevalence.snap".to_string())
            .expect("commit prevalence");
        let backend = Arc::new(NanoOcsfBackend::open(tmp.path()).expect("open"));
        (tmp, backend, now)
    }

    /// f088/f089 allow/deny matrix: for an artifact seen in a readable AND a denied source, every
    /// prevalence endpoint shows a restricted caller the numbers of the readable source only.
    #[tokio::test]
    async fn f088_mixed_source_artifact_shows_only_the_callers_numbers_on_every_endpoint() {
        let deny = |sources: &[&str]| {
            ScopeSet::from_denied(sources.iter().map(|s| s.to_string()).collect())
        };
        for attributed in [true, false] {
            let (_tmp, backend, now) = mixed_source_backend(attributed);
            for (who, scope, hosts) in [
                ("admin", ScopeSet::unrestricted(), Some(41u64)),
                ("restricted", deny(&["secret_edr"]), Some(1)),
                ("denied everything", deny(&["secret_edr", "windows_sysmon"]), None),
            ] {
                let ctx = format!("{who}, attributed: {attributed}");
                let window = TimeWindow::SevenDays;

                let (bulk, _) = backend
                    .prevalence_lookup_bulk(vec![MIXED.to_string()], window, 5, &scope)
                    .await
                    .unwrap();
                assert_eq!(bulk[0].host_count, Some(hosts.unwrap_or(0)), "lookup: {ctx}");
                if who == "restricted" {
                    assert_eq!(bulk[0].total_occurrences, 1, "{ctx}");
                    let first = bulk[0].first_seen;
                    assert!(first > now - Duration::hours(1), "first seen of a denied row: {ctx}");
                }

                let scatter = backend
                    .prevalence_scatter_for_artifacts(
                        vec![], vec![MIXED.to_string()], vec![], vec![], vec![], vec![], vec![],
                        vec![], window, 5, &scope,
                    )
                    .await
                    .unwrap();
                let from_query = backend
                    .prevalence_query_artifacts(
                        "class_uid=4003".to_string(),
                        now - Duration::hours(24),
                        now + Duration::minutes(1),
                        5,
                        &scope,
                    )
                    .await
                    .unwrap();
                for (endpoint, data) in [("scatter", scatter), ("query artifacts", from_query)] {
                    let point = data.domain_points.iter().find(|p| p.artifact == MIXED);
                    assert_eq!(
                        point.and_then(|p| p.host_count),
                        hosts,
                        "{endpoint}: {ctx}"
                    );
                }

                let (new, _, _) = backend
                    .prevalence_list(
                        Some(ArtifactType::Domain), window, 5, false,
                        Some(now - Duration::hours(24)), 50, 0, &scope,
                    )
                    .await
                    .unwrap();
                let listed = new.iter().find(|p| p.artifact == MIXED);
                assert_eq!(listed.and_then(|p| p.host_count), hosts, "new list: {ctx}");

                let cfg = PrevalenceConfig::default();
                let internal = InternalDomains::builtin();
                let explorer = backend
                    .prevalence_explorer(
                        None, window, None, None, 50, 0, &cfg, &internal, &scope,
                    )
                    .await
                    .unwrap();
                let shown = explorer.artifacts.iter().find(|a| a.artifact == MIXED);
                assert_eq!(shown.map(|a| a.host_count), hosts, "explorer: {ctx}");

                let export = backend
                    .prevalence_export_rows(None, window, 5, Some(100), 100, &cfg, &internal, &scope)
                    .await
                    .unwrap();
                let row = export.iter().find(|a| a.artifact == MIXED);
                assert_eq!(row.and_then(|a| a.host_count), hosts, "export: {ctx}");
            }
        }
    }

    /// An event keeps an address the way it was sent, the index keeps the short form. A caller
    /// with a denied source must still find it.
    #[tokio::test]
    async fn f088_restricted_lookup_finds_every_spelling_of_an_address() {
        let restricted = ScopeSet::from_denied(std::iter::once("secret_edr".to_string()).collect());
        for (sent, indexed) in [
            ("2606:4700:0000:0000:0000:0000:0000:1111", "2606:4700::1111"),
            ("2606:4700:0:0::1111", "2606:4700::1111"),
            ("2606:4700::1111", "2606:4700::1111"),
            ("::ffff:808:404", "8.8.4.4"),
            ("8.8.4.4", "8.8.4.4"),
        ] {
            let (_tmp, backend, _now) = mixed_source_backend_with(
                true,
                PrevalenceEntityKind::DestIp,
                indexed,
                json!({ "class_uid": 4001, "dst_endpoint": { "ip": sent } }),
            );
            for asked in [sent, indexed] {
                let (found, _) = backend
                    .prevalence_lookup_bulk(
                        vec![asked.to_string()],
                        TimeWindow::SevenDays,
                        5,
                        &restricted,
                    )
                    .await
                    .unwrap();
                assert_eq!(found[0].host_count, Some(1), "sent {sent}, asked {asked}");
            }
        }
    }

    /// The rare and new lists walk the whole index only for a caller with denied sources.
    #[test]
    fn unrestricted_listing_does_not_walk_the_index() {
        use super::super::scoped_prevalence::ScopedPrevalence;
        let (_tmp, backend, now) = mixed_source_backend(true);
        let snap = backend.refresh_metadata_snapshot();
        for (scope, visits) in [
            (ScopeSet::unrestricted(), 0),
            (ScopeSet::from_denied(std::iter::once("secret_edr".to_string()).collect()), 1),
        ] {
            let rbac = backend.scope_set_to_rbac_for_snapshot(&scope, &snap);
            let mut scoped = ScopedPrevalence::new(
                &backend,
                &snap,
                snap.prevalence.as_ref().unwrap(),
                &rbac,
                &scope,
                "default",
                now.timestamp_millis(),
            );
            let seen = std::cell::Cell::new(0);
            scoped
                .prepare_listing(|_| {
                    seen.set(seen.get() + 1);
                    true
                })
                .unwrap();
            assert_eq!(seen.get(), visits);
        }
    }

    /// f263: "may read every tenant" and "bound to the default tenant" are different callers.
    #[tokio::test]
    async fn f263_tenant_bound_and_unbound_callers_do_not_share_cached_pages() {
        let (_tmp, backend, _now) = build_test_backend();
        let bound = backend.for_tenant(Some("default".to_string()));
        let cfg = PrevalenceConfig::default();
        let internal = InternalDomains::builtin();
        let scope = ScopeSet::from_denied(std::iter::once("secret_edr".to_string()).collect());
        for caller in [&backend, &bound] {
            caller
                .prevalence_explorer(
                    None, TimeWindow::SevenDays, None, None, 50, 0, &cfg, &internal, &scope,
                )
                .await
                .unwrap();
        }
        let dir = backend.store().data_dir().to_path_buf();
        let pages = explorer_page_cache().lock().unwrap_or_else(|e| e.into_inner());
        let mut boundaries: Vec<Option<String>> = pages
            .entries
            .keys()
            .filter(|key| key.store_data_dir == dir)
            .map(|key| key.tenant_boundary.clone())
            .collect();
        boundaries.sort();
        assert_eq!(boundaries, vec![None, Some("default".to_string())]);
    }

    #[tokio::test]
    async fn prevalence_explorer_filters_paginates_summarizes_and_excludes_internal_and_other_tenant() {
        let (_tmp, backend, _now) = build_test_backend();
        let cfg = PrevalenceConfig {
            rarity_threshold: 5,
            ..PrevalenceConfig::default()
        };
        let internal = InternalDomains::builtin();
        let scope = ScopeSet::unrestricted();

        // 7-day window, all types -> 5 default-tenant artifacts (db01.corp.local excluded, other tenant excluded)
        let res = backend
            .prevalence_explorer(
                None,
                TimeWindow::SevenDays,
                None,
                None,
                2,
                0,
                &cfg,
                &internal,
                &scope,
            )
            .await
            .expect("explorer");

        assert_eq!(res.total, 5);
        assert_eq!(res.artifacts.len(), 2);
        assert!(res.has_more);
        assert!(!res.counts_approximate);
        assert_eq!(res.rare_count, 4); // SHA_RARE, SHA_SECRET, c2.rare-evil.io, 198.51.100.42
        assert_eq!(res.new_count, 3); // SHA_RARE, c2.rare-evil.io, 198.51.100.42 (first_seen within 24h)
        assert_eq!(res.high_risk_asset_count, 3);
        assert_eq!(res.artifacts[0].artifact, SHA_COMMON);
        assert_eq!(res.artifacts[1].artifact, SHA_RARE);
        assert_eq!(res.artifacts[1].daily_counts.len(), 30);
        // Inline context populated for rare hash!
        let rare_ctx = res.artifacts[1]
            .context
            .as_ref()
            .expect("inline context for SHA_RARE");
        assert_eq!(rare_ctx.top_file_name.as_deref(), Some("evil_loader.dll"));
        assert_eq!(rare_ctx.top_process_name.as_deref(), Some("svchost.exe"));
        assert!(rare_ctx.top_process_is_wrapper);
        assert_eq!(rare_ctx.top_source_type.as_deref(), Some("windows_sysmon"));

        // Page 2 with risk_level="rare" + search="evil"
        let filtered = backend
            .prevalence_explorer(
                Some(ArtifactType::Domain),
                TimeWindow::SevenDays,
                Some("rare"),
                Some("EVIL"),
                50,
                0,
                &cfg,
                &internal,
                &scope,
            )
            .await
            .expect("filtered explorer");
        assert_eq!(filtered.total, 1);
        assert_eq!(filtered.artifacts[0].artifact, "c2.rare-evil.io");
        assert!(!filtered.has_more);
    }

    #[tokio::test]
    async fn prevalence_explorer_detail_and_export_enforce_rbac_isolation() {
        let (_tmp, backend, _now) = build_test_backend();
        let cfg = PrevalenceConfig {
            rarity_threshold: 5,
            ..PrevalenceConfig::default()
        };
        let internal = InternalDomains::builtin();

        // Deny "secret_edr"
        let denied_scope = ScopeSet::from_denied(
            std::iter::once("secret_edr".to_string()).collect(),
        );

        // Explorer hides SHA_SECRET from restricted caller
        let scoped_explorer = backend
            .prevalence_explorer(
                None,
                TimeWindow::SevenDays,
                None,
                None,
                50,
                0,
                &cfg,
                &internal,
                &denied_scope,
            )
            .await
            .expect("scoped explorer");
        assert!(
            !scoped_explorer
                .artifacts
                .iter()
                .any(|a| a.artifact == SHA_SECRET),
            "denied source artifact must not appear in explorer"
        );

        // Export hides SHA_SECRET and respects max_prevalence
        let exported = backend
            .prevalence_export_rows(
                None,
                TimeWindow::SevenDays,
                5,
                Some(2),
                100,
                &cfg,
                &internal,
                &denied_scope,
            )
            .await
            .expect("export");
        assert!(!exported.iter().any(|a| a.artifact == SHA_SECRET));
        assert!(!exported.iter().any(|a| a.artifact == SHA_COMMON));
        assert!(exported.iter().any(|a| a.artifact == SHA_RARE));
        assert!(exported.iter().any(|a| a.artifact == "c2.rare-evil.io"));

        // Detail for SHA_RARE returns host, user, process wrapper, and file_name
        let hash_detail = backend
            .prevalence_explorer_detail(
                SHA_RARE,
                ArtifactType::HashSha256,
                TimeWindow::SevenDays,
                &denied_scope,
            )
            .await
            .expect("hash detail");
        assert_eq!(hash_detail.top_hosts.len(), 1);
        assert_eq!(hash_detail.top_hosts[0].host, "ws-alpha");
        assert_eq!(hash_detail.top_users[0].user, "alice");
        assert_eq!(hash_detail.processes[0].process_name, "svchost.exe");
        assert!(hash_detail.processes[0].is_wrapper);
        assert_eq!(hash_detail.top_file_names[0].file_name, "evil_loader.dll");

        // Detail for denied SHA_SECRET returns completely empty (fail-closed)
        let secret_detail = backend
            .prevalence_explorer_detail(
                SHA_SECRET,
                ArtifactType::HashSha256,
                TimeWindow::SevenDays,
                &denied_scope,
            )
            .await
            .expect("secret detail");
        assert!(secret_detail.top_hosts.is_empty());
        assert!(secret_detail.source_types.is_empty());

        // Detail for IP returns network + geo breakdown
        let ip_detail = backend
            .prevalence_explorer_detail(
                "198.51.100.42",
                ArtifactType::IpAddress,
                TimeWindow::SevenDays,
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("ip detail");
        assert_eq!(ip_detail.network.len(), 1);
        assert_eq!(ip_detail.network[0].dest_port, 443);
        assert_eq!(ip_detail.network[0].protocol, "TCP");
        assert_eq!(ip_detail.geo.len(), 1);
        assert_eq!(ip_detail.geo[0].country, "Netherlands");
        assert!(ip_detail.geo[0].asn.contains("64500"));
    }

    #[test]
    fn system_overview_storage_stats_and_live_field_discovery_are_header_only_and_rbac_safe() {
        let (_tmp, backend, now) = build_test_backend();

        // Storage stats: L0=1 (2 rows), L1=1 (2 rows), L2=1 (1 row) => 5 rows, 3 segments
        let st = backend.storage_stats();
        assert_eq!(st.segment_count, 3);
        assert_eq!(st.row_count, 5);
        assert_eq!(st.l0_segments, 1);
        assert_eq!(st.l0_rows, 2);
        assert_eq!(st.l1_segments, 1);
        assert_eq!(st.l1_rows, 2);
        assert_eq!(st.l2_segments, 1);
        assert_eq!(st.l2_rows, 1);
        assert!(st.total_size_bytes > 0);
        assert!(st.utc_day_partition_count >= 1);
        assert!(st.oldest_log.is_some());
        assert!(st.newest_log.is_some());
        assert!(st.fs_stats.is_some());

        // System overview counts (24h window): 4 events in last 24h (2 within 1h), 1 in previous 24h
        let ov_all = backend.system_overview_counts(24, now, &ScopeSet::unrestricted());
        assert_eq!(ov_all.total_events, 5);
        assert_eq!(ov_all.events_current, 4);
        assert_eq!(ov_all.events_previous, 1);
        assert_eq!(ov_all.events_1h, 2);
        assert_eq!(ov_all.total_segments, 3);
        assert_eq!(ov_all.source_type_count, 3);

        // RBAC-restricted system overview hides secret_edr completely
        let denied = ScopeSet::from_denied(std::iter::once("secret_edr".to_string()).collect());
        let ov_denied = backend.system_overview_counts(24, now, &denied);
        assert_eq!(ov_denied.total_events, 4);
        assert_eq!(ov_denied.events_previous, 0);
        assert_eq!(ov_denied.source_type_count, 2);

        // Live OCSF field discovery: discovers typed headers + excludes denied source's unique fields
        let fields_all = backend.discover_live_fields(&ScopeSet::unrestricted());
        assert!(fields_all.iter().any(|f| f.name == "dst_endpoint.ip" && f.field_type == "ip_address"));
        assert!(fields_all.iter().any(|f| f.name == "dst_endpoint.port" && f.field_type == "integer"));
        assert!(fields_all.iter().any(|f| f.name == "device.hostname" && f.entity_type.as_deref() == Some("host")));

        let fields_denied = backend.discover_live_fields(&denied);
        assert!(
            !fields_denied
                .iter()
                .any(|f| f.name == "unmapped.top_secret_field"),
            "denied segment's unique unmapped field must never leak"
        );
        assert!(fields_denied.iter().any(|f| f.name == "device.hostname"));
    }

    #[tokio::test]
    async fn empty_store_prevalence_explorer_returns_warming_not_error() {
        let tmp = TestTempDir::new("empty");
        let backend = Arc::new(NanoOcsfBackend::open(tmp.path()).expect("open empty"));
        let res = backend
            .prevalence_explorer(
                None,
                TimeWindow::TwentyFourHours,
                None,
                None,
                50,
                0,
                &PrevalenceConfig::default(),
                &InternalDomains::builtin(),
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("empty explorer should succeed");
        assert_eq!(res.total, 0);
        assert!(res.artifacts.is_empty());
        assert_eq!(
            res.product_state.as_ref().map(|p| p.state),
            Some(PrevalenceCoverageState::Warming)
        );
    }

    #[tokio::test]
    async fn run_retention_eviction_drops_expired_segments_and_refreshes_store() {
        let tmp = TestTempDir::new("evict");
        let dir = tmp.path();
        let now_ms = Utc::now().timestamp_millis();
        let coord = ManifestCoordinator::open(dir).expect("manifest coord");

        // Old segment (40 days ago)
        let old_ts = now_ms - 40 * 86_400 * 1_000;
        let (old_meta, _) = write_segment_atomic_with_sidecar(
            dir.join("l2_old.seg"),
            vec![make_record(
                old_ts,
                1007,
                "windows_sysmon",
                10,
                json!({ "class_uid": 1007, "time": old_ts, "device": { "hostname": "old-host" } }),
            )],
            WriterConfig {
                segment_id: "seg-old".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write old");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&old_meta, "l2_old.seg".to_string(), TIER_L2),
                None,
            )
            .expect("commit old");

        // Fresh segment (1 hour ago)
        let fresh_ts = now_ms - 3_600 * 1_000;
        let (fresh_meta, _) = write_segment_atomic_with_sidecar(
            dir.join("l0_fresh.seg"),
            vec![make_record(
                fresh_ts,
                1007,
                "windows_sysmon",
                11,
                json!({ "class_uid": 1007, "time": fresh_ts, "device": { "hostname": "fresh-host" } }),
            )],
            WriterConfig {
                segment_id: "seg-fresh".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write fresh");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&fresh_meta, "l0_fresh.seg".to_string(), TIER_L0),
                None,
            )
            .expect("commit fresh");

        let backend = Arc::new(NanoOcsfBackend::open(dir).expect("open"));
        assert_eq!(backend.storage_stats().segment_count, 2);
        assert_eq!(backend.storage_stats().row_count, 2);

        let evicted_rows = backend
            .run_retention_eviction(30)
            .await
            .expect("evict expired");
        assert_eq!(evicted_rows, 1);

        let after = backend.storage_stats();
        assert_eq!(after.segment_count, 1);
        assert_eq!(after.row_count, 1);
    }

    #[tokio::test]
    async fn prevalence_explorer_detail_and_inline_context_work_for_ocsf_dremel_array_hashes() {
        const OCSF_SHA256: &str =
            "4f5d4b694163d14b15abb04d2e0bdc3ddfcd83723bf4236b9718e6c199c026ef";
        const OCSF_MD5: &str = "098f6bcd4621d373cade4e832627b4f6";
        const ACTOR_SHA256: &str =
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

        let tmp = TestTempDir::new("ocsf-array-hashes");
        let dir = tmp.path();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(dir).expect("manifest coord");

        let records = vec![
            make_record(
                now_ms - 10 * 60 * 1_000,
                1007,
                "windows_sysmon",
                101,
                json!({
                    "class_uid": 1007,
                    "time": now_ms - 10 * 60 * 1_000,
                    "device": { "hostname": "wks-array-01" },
                    "actor": { "user": { "name": "dan" } },
                    "process": {
                        "name": "powershell.exe",
                        "cmd_line": "powershell.exe -enc AAAA",
                        "file": {
                            "name": "payload.exe",
                            "path": "C:\\Users\\dan\\payload.exe",
                            "hashes": [
                                { "algorithm": "MD5", "algorithm_id": 1, "value": OCSF_MD5 },
                                { "algorithm": "SHA-256", "algorithm_id": 3, "value": OCSF_SHA256 }
                            ]
                        }
                    },
                    "enrichments": [
                        { "provider": "ThreatFeedA", "type": "ioc_hash", "desc": "Known loader" },
                        { "provider": "ThreatFeedB", "type": "malware", "desc": "Trojan.Generic" }
                    ]
                }),
            ),
            make_record(
                now_ms - 5 * 60 * 1_000,
                1001,
                "crowdstrike_fdr",
                102,
                json!({
                    "class_uid": 1001,
                    "time": now_ms - 5 * 60 * 1_000,
                    "device": { "hostname": "wks-array-02" },
                    "actor": {
                        "user": { "name": "ops" },
                        "process": {
                            "name": "cmd.exe",
                            "cmd_line": "cmd.exe /c del stage.bin",
                            "file": {
                                "name": "stage.bin",
                                "hashes": [
                                    { "algorithm": "SHA-256", "algorithm_id": 3, "value": ACTOR_SHA256 }
                                ]
                            }
                        }
                    }
                }),
            ),
        ];

        let mut by_class: BTreeMap<u32, Vec<OcsfRecord>> = BTreeMap::new();
        for rec in records {
            by_class.entry(rec.class_uid).or_default().push(rec);
        }
        for (class_uid, class_recs) in by_class {
            let fname = format!("l0_array_hashes_{class_uid}.seg");
            let (meta, _) = write_segment_atomic_with_sidecar(
                dir.join(&fname),
                class_recs,
                WriterConfig {
                    segment_id: format!("seg-array-hashes-{class_uid}"),
                    ..WriterConfig::default()
                },
            )
            .expect("write segment");
            coord
                .commit_segment(ManifestSegmentEntry::from_meta(&meta, fname, TIER_L0), None)
                .expect("commit segment");
        }

        let mut tenant_entries = HashMap::new();
        for (h, hosts) in [(OCSF_SHA256, 1), (OCSF_MD5, 1), (ACTOR_SHA256, 1)] {
            tenant_entries.insert(
                ("default".to_string(), PrevalenceEntityKind::FileHash, h.to_string()),
                PrevalenceRecord {
                    host_count: hosts,
                    is_exact: true,
                    first_seen_ms: now_ms - 10 * 60 * 1_000,
                    last_seen_ms: now_ms - 5 * 60 * 1_000,
                    event_count: 1,
                },
            );
        }
        save_prevalence_snapshot(
            dir,
            &PrevalenceSnapshot {
                snapshot_sha256: "arr-sha-1".to_string(),
                revision: "rev-arr-1".to_string(),
                built_at_ms: now_ms,
                window_days: 30,
                entries: HashMap::new(),
                tenant_entries,
                ..Default::default()
            },
        )
        .expect("save prevalence snap");
        coord
            .commit_prevalence_file("prevalence.snap".to_string())
            .expect("commit prev file");

        let backend = Arc::new(NanoOcsfBackend::open(dir).expect("open backend"));
        // Verify hashes truly reside in Dremel arrays, NOT scalar columns.
        let snap = backend.current_live_snapshot();
        assert!(snap.segments.iter().all(|s| !s
            .open()
            .unwrap()
            .scalar_columns()
            .iter()
            .any(|c| c == "process.file.hashes.value")));
        assert!(snap.segments.iter().any(|s| s
            .open()
            .unwrap()
            .array_paths()
            .iter()
            .any(|p| p == "process.file.hashes")));

        // 1. Explorer populates inline context for Dremel-array hashes.
        let explorer = backend
            .prevalence_explorer(
                Some(ArtifactType::HashSha256),
                TimeWindow::SevenDays,
                None,
                None,
                50,
                0,
                &PrevalenceConfig::default(),
                &InternalDomains::builtin(),
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("explorer");
        let sha_item = explorer
            .artifacts
            .iter()
            .find(|a| a.artifact == OCSF_SHA256)
            .expect("OCSF_SHA256 in explorer");
        let ctx = sha_item.context.as_ref().expect("inline context for OCSF array hash");
        assert_eq!(ctx.top_file_name.as_deref(), Some("payload.exe"));
        assert_eq!(ctx.top_process_name.as_deref(), Some("powershell.exe"));
        assert_eq!(ctx.top_source_type.as_deref(), Some("windows_sysmon"));

        // 2. Detail returns full context + BOTH threat intel enrichments for SHA-256 in multi-hash array.
        let detail_sha = backend
            .prevalence_explorer_detail(
                OCSF_SHA256,
                ArtifactType::HashSha256,
                TimeWindow::SevenDays,
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("detail sha256");
        assert_eq!(detail_sha.top_hosts.len(), 1);
        assert_eq!(detail_sha.top_hosts[0].host, "wks-array-01");
        assert_eq!(detail_sha.top_users[0].user, "dan");
        assert_eq!(detail_sha.source_types[0].source_type, "windows_sysmon");
        assert_eq!(detail_sha.processes[0].process_name, "powershell.exe");
        assert_eq!(detail_sha.top_file_names[0].file_name, "payload.exe");
        assert_eq!(detail_sha.threat_intel.len(), 2);

        // 3. Detail also works for sibling MD5 in the same array AND actor.process.file.hashes.
        let detail_md5 = backend
            .prevalence_explorer_detail(
                OCSF_MD5,
                ArtifactType::HashMd5,
                TimeWindow::SevenDays,
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("detail md5");
        assert_eq!(detail_md5.top_hosts.len(), 1);
        assert_eq!(detail_md5.top_hosts[0].host, "wks-array-01");

        let detail_actor = backend
            .prevalence_explorer_detail(
                ACTOR_SHA256,
                ArtifactType::HashSha256,
                TimeWindow::SevenDays,
                &ScopeSet::unrestricted(),
            )
            .await
            .expect("detail actor sha256");
        assert_eq!(detail_actor.top_hosts.len(), 1);
        assert_eq!(detail_actor.top_hosts[0].host, "wks-array-02");
        assert_eq!(detail_actor.processes[0].process_name, "cmd.exe");
        assert_eq!(detail_actor.top_file_names[0].file_name, "stage.bin");

        // 4. Fail-closed RBAC on Dremel-array hashes.
        let denied = ScopeSet::from_denied(std::iter::once("windows_sysmon".to_string()).collect());
        let detail_denied = backend
            .prevalence_explorer_detail(
                OCSF_SHA256,
                ArtifactType::HashSha256,
                TimeWindow::SevenDays,
                &denied,
            )
            .await
            .expect("detail denied");
        assert!(detail_denied.top_hosts.is_empty());
        assert!(detail_denied.source_types.is_empty());
    }

    static PREVALENCE_CACHE_TEST_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> =
        std::sync::OnceLock::new();

    #[tokio::test]
    async fn cp11_prevalence_scoped_snapshot_and_explorer_caches_hit_and_isolate_scopes() {
        let _guard = PREVALENCE_CACHE_TEST_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;
        // 1. Verify ByteBoundedLruCache entry-count capacity & LRU promotion directly.
        let mut lru: ByteBoundedLruCache<&str, usize> = ByteBoundedLruCache::new(2, 1024);
        lru.insert_with_supersede("a", 1, 10, |_| false);
        lru.insert_with_supersede("b", 2, 10, |_| false);
        assert_eq!(lru.get(&"a"), Some(1));
        lru.insert_with_supersede("c", 3, 10, |_| false);
        assert_eq!(lru.get(&"a"), Some(1));
        assert_eq!(lru.get(&"b"), None);
        assert_eq!(lru.get(&"c"), Some(3));

        // 2. Verify repeat explorer loads hit the O(1) page cache, pagination hits the scoped
        //    snapshot cache, and restricted vs unrestricted scopes remain strictly isolated.
        let tmp = std::env::temp_dir().join(format!(
            "nano_cp11_prev_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let now_ms = Utc::now().timestamp_millis();

        let coord = nano_spool::storage::ManifestCoordinator::open(&tmp).unwrap();
        let st_ok = nano_spool::ingest::deterministic_source_type_id("windows_sysmon");
        let st_secret = nano_spool::ingest::deterministic_source_type_id("hr_secret");
        let pub_domain = "public-rare.example.org";
        let sec_domain = "secret-only.example.org";
        let recs = vec![
            nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(now_ms - 60_000, 4003, 1, 1),
                event_time_ms: now_ms - 60_000,
                ingest_time_ms: now_ms,
                class_uid: 4003,
                ocsf_version: nano_spool::types::OcsfVersion::V1_10,
                source_type_id: st_ok,
                source_type: "windows_sysmon".to_string(),
                payload: serde_json::json!({
                    "class_uid": 4003,
                    "source_type": "windows_sysmon",
                    "query": { "hostname": pub_domain },
                    "device": { "hostname": "host-1" }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            },
            nano_spool::types::OcsfRecord {
                id: nano_spool::types::mint_uuidv8(now_ms - 50_000, 4003, 1, 2),
                event_time_ms: now_ms - 50_000,
                ingest_time_ms: now_ms,
                class_uid: 4003,
                ocsf_version: nano_spool::types::OcsfVersion::V1_10,
                source_type_id: st_secret,
                source_type: "hr_secret".to_string(),
                payload: serde_json::json!({
                    "class_uid": 4003,
                    "source_type": "hr_secret",
                    "query": { "hostname": sec_domain },
                    "device": { "hostname": "host-2" }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            },
        ];
        let (meta, _) = nano_spool::storage::write_segment_atomic_with_sidecar(
            tmp.join("seg_prev.seg"),
            recs,
            nano_spool::storage::WriterConfig {
                segment_id: "seg_prev".to_string(),
                ..nano_spool::storage::WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                nano_spool::storage::ManifestSegmentEntry::from_meta(
                    &meta,
                    "seg_prev.seg".into(),
                    nano_spool::storage::TIER_L0,
                ),
                None,
            )
            .unwrap();

        let mut prev_snap = nano_spool::types::PrevalenceSnapshot {
            snapshot_sha256: "sha-cp11-v1".to_string(),
            revision: "rev-1".to_string(),
            built_at_ms: now_ms,
            window_days: 30,
            ..Default::default()
        };
        prev_snap.tenant_entries.insert(
            (
                "default".to_string(),
                PrevalenceEntityKind::Domain,
                pub_domain.to_string(),
            ),
            PrevalenceRecord {
                host_count: 1,
                event_count: 1,
                first_seen_ms: now_ms - 60_000,
                last_seen_ms: now_ms - 60_000,
                is_exact: true,
            },
        );
        prev_snap.tenant_entries.insert(
            (
                "default".to_string(),
                PrevalenceEntityKind::Domain,
                sec_domain.to_string(),
            ),
            PrevalenceRecord {
                host_count: 1,
                event_count: 1,
                first_seen_ms: now_ms - 50_000,
                last_seen_ms: now_ms - 50_000,
                is_exact: true,
            },
        );
        nano_spool::storage::save_prevalence_snapshot(&tmp, &prev_snap).unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&tmp).unwrap());
        let cfg = PrevalenceConfig::default();
        let internal = InternalDomains::builtin();
        let unrestricted = ScopeSet::unrestricted();
        let restricted = ScopeSet::from_denied(std::iter::once("hr_secret".to_string()).collect());

        let (sh0, sm0, eh0, em0) = prevalence_cache_stats();

        // 1st load (unrestricted): misses both page & scoped caches, sees both domains.
        let r1 = backend
            .prevalence_explorer(None, TimeWindow::SevenDays, None, None, 10, 0, &cfg, &internal, &unrestricted)
            .await
            .unwrap();
        assert_eq!(r1.total, 2);

        // 2nd identical load (unrestricted): hits explorer page cache directly (O(1))!
        let r2 = backend
            .prevalence_explorer(None, TimeWindow::SevenDays, None, None, 10, 0, &cfg, &internal, &unrestricted)
            .await
            .unwrap();
        assert_eq!(r2.total, 2);

        // 3rd load with different offset (unrestricted): misses page cache, hits scoped snapshot cache!
        let r3 = backend
            .prevalence_explorer(None, TimeWindow::SevenDays, None, None, 1, 1, &cfg, &internal, &unrestricted)
            .await
            .unwrap();
        assert_eq!(r3.total, 2);
        assert_eq!(r3.artifacts.len(), 1);

        // 4th load (restricted): distinct scope partition MUST miss unrestricted cache and hide sec_domain!
        let r4 = backend
            .prevalence_explorer(None, TimeWindow::SevenDays, None, None, 10, 0, &cfg, &internal, &restricted)
            .await
            .unwrap();
        assert_eq!(r4.total, 1);
        assert_eq!(r4.artifacts[0].artifact, pub_domain);

        // 5th load (restricted repeat): hits explorer page cache for restricted partition!
        let r5 = backend
            .prevalence_explorer(None, TimeWindow::SevenDays, None, None, 10, 0, &cfg, &internal, &restricted)
            .await
            .unwrap();
        assert_eq!(r5.total, 1);
        assert_eq!(r5.artifacts[0].artifact, pub_domain);

        let (sh1, sm1, eh1, em1) = prevalence_cache_stats();
        assert!(eh1 >= eh0 + 2, "repeat explorer loads must hit page cache");
        assert!(sh1 >= sh0 + 1, "paginated explorer load must hit scoped snapshot cache");
        assert!(em1 >= em0 + 3);
        assert!(sm1 >= sm0 + 2);

        // Opus H3: committing another segment bumps `snap.generation`, yet unrestricted explorer
        // pagination MUST STILL hit the unrestricted base cache (0 extra base misses) because
        // unrestricted prevalence depends only on the immutable prevalence digest + tenant!
        let (meta2, _) = nano_spool::storage::write_segment_atomic_with_sidecar(
            tmp.join("seg_prev_gen2.seg"),
            vec![nano_spool::types::OcsfRecord {
                id: *uuid::Uuid::new_v4().as_bytes(),
                event_time_ms: now_ms - 5_000,
                ingest_time_ms: now_ms - 5_000,
                class_uid: 4003,
                ocsf_version: nano_spool::types::OcsfVersion::V1_10,
                source_type_id: st_ok,
                source_type: "windows_sysmon".to_string(),
                payload: serde_json::json!({
                    "class_uid": 4003,
                    "source_type": "windows_sysmon",
                    "query": { "hostname": pub_domain },
                    "device": { "hostname": "host-3" }
                }),
                wire_bytes: 120,
                matched_rule_ids: Vec::new(),
            }],
            nano_spool::storage::WriterConfig {
                segment_id: "seg_prev_gen2".to_string(),
                ..nano_spool::storage::WriterConfig::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                nano_spool::storage::ManifestSegmentEntry::from_meta(
                    &meta2,
                    "seg_prev_gen2.seg".into(),
                    nano_spool::storage::TIER_L0,
                ),
                None,
            )
            .unwrap();
        let (sh_before_flush, sm_before_flush, _, _) = prevalence_cache_stats();
        let r6 = backend
            .prevalence_explorer(None, TimeWindow::SevenDays, None, None, 10, 0, &cfg, &internal, &unrestricted)
            .await
            .unwrap();
        assert_eq!(r6.total, 2);
        let (sh_after_flush, sm_after_flush, _, _) = prevalence_cache_stats();
        assert_eq!(
            sm_after_flush, sm_before_flush,
            "segment flush must NOT cause unrestricted prevalence base cache churn"
        );
        assert_eq!(
            sh_after_flush,
            sh_before_flush + 1,
            "segment flush must still hit unrestricted prevalence base cache"
        );

        // Opus H3: ByteBoundedLruCache enforces hard byte cap, skips oversized entries, and
        // immediately evicts superseded entries.
        let mut lru: ByteBoundedLruCache<(String, u64), String> = ByteBoundedLruCache::new(16, 100);
        lru.insert_with_supersede(("t1".into(), 1), "v1".into(), 60, |k| k.0 == "t1");
        assert_eq!(lru.len(), 1);
        assert_eq!(lru.current_bytes(), 60);
        // Superseded gen 1 evicted immediately on gen 2 insert for t1:
        lru.insert_with_supersede(("t1".into(), 2), "v2".into(), 60, |k| k.0 == "t1");
        assert_eq!(lru.len(), 1);
        assert_eq!(lru.current_bytes(), 60);
        assert!(lru.get(&("t1".into(), 1)).is_none());
        // Byte ceiling evicts LRU ("t1", 2) when inserting 50-byte "t2" (60+50 > 100):
        lru.insert_with_supersede(("t2".into(), 1), "v3".into(), 50, |k| k.0 == "t2");
        assert_eq!(lru.len(), 1);
        assert_eq!(lru.current_bytes(), 50);
        assert!(lru.get(&("t1".into(), 2)).is_none());
        // Oversized entry (> max_bytes) is rejected without evicting existing resident entries:
        lru.insert_with_supersede(("t3".into(), 1), "huge".into(), 500, |k| k.0 == "t3");
        assert_eq!(lru.len(), 1);
        assert_eq!(lru.current_bytes(), 50);
        assert_eq!(lru.get(&("t2".into(), 1)).as_deref(), Some("v3"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn prevalence_cutover_propagates_cancel_instead_of_swallowing() {
        let (_tmp, backend, now) = build_test_backend();
        let snap = backend.refresh_snapshot();
        let scope = ScopeSet::unrestricted();
        let rbac = backend.scope_set_to_rbac_for_snapshot(&scope, &snap);

        let cancel = Arc::new(crate::nano_ocsf::agentlane::AgentLaneCancelToken::new());
        cancel.cancel();
        let cancelled_backend = backend.for_search_lane_and_cancel(
            crate::nano_ocsf::duckdb_pushdown::SearchLane::Interactive,
            Some(cancel),
        );

        // 1. `discover_live_fields` stops immediately instead of spinning through segments.
        let discovered = cancelled_backend.discover_live_fields(&scope);
        assert!(
            discovered.is_empty(),
            "cancelled discover_live_fields must stop immediately, got {discovered:?}"
        );

        // 2. `build_explorer_daily_and_context` propagates `Err(SearchError::Cancelled)` instead
        //    of swallowing cancellation and returning an empty context map.
        let rec = PrevalenceRecord {
            host_count: 1,
            is_exact: true,
            first_seen_ms: now.timestamp_millis() - 60_000,
            last_seen_ms: now.timestamp_millis(),
            event_count: 3,
        };
        let page = vec![(
            PrevalenceEntityKind::Domain,
            "evil.example.com".to_string(),
            &rec,
        )];
        let span_start = now.date_naive() - Duration::days((EXPLORER_DAILY_DAYS as i64) - 1);
        let err = cancelled_backend
            .build_explorer_daily_and_context(
                &page,
                &snap.segments,
                &rbac,
                &scope,
                span_start,
                now.timestamp_millis() - 86_400_000,
                now.timestamp_millis(),
            )
            .expect_err("cancelled build_explorer_daily_and_context must propagate SearchError::Cancelled");
        assert!(
            matches!(err, SearchError::Cancelled),
            "expected SearchError::Cancelled, got {err:?}"
        );
    }

    #[tokio::test]
    async fn v261_all_eight_prevalence_kinds_surface_in_explorer_detail_and_export() {
        const SHA_V261: &str =
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        let tmp = TestTempDir::new("v261-8kinds");
        let dir = tmp.path();
        let now = Utc::now();
        let now_ms = now.timestamp_millis();
        let coord = ManifestCoordinator::open(dir).expect("manifest coord");

        // 1. Process event (1007): FileHash + ProcessName ("powershell.exe") + ParentChildProcess ("winword.exe->powershell.exe")
        let proc_recs = vec![make_record(
            now_ms - 10 * 60 * 1_000,
            1007,
            "windows_sysmon",
            201,
            json!({
                "class_uid": 1007,
                "time": now_ms - 10 * 60 * 1_000,
                "device": { "hostname": "wks-office-01" },
                "actor": { "user": { "name": "alice" } },
                "process": {
                    "name": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\PowerShell.EXE",
                    "cmd_line": "powershell.exe -nop -w hidden -enc SQBFAFgA",
                    "file": {
                        "name": "powershell.exe",
                        "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                        "hashes": { "sha256": SHA_V261 }
                    },
                    "parent_process": {
                        "name": "WINWORD.EXE",
                        "cmd_line": "WINWORD.EXE invoice.docm"
                    }
                }
            }),
        )];
        let (p_meta, _) = write_segment_atomic_with_sidecar(
            dir.join("l0_proc.seg"),
            proc_recs,
            WriterConfig {
                segment_id: "seg-v261-proc".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write proc seg");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&p_meta, "l0_proc.seg".to_string(), TIER_L0),
                None,
            )
            .expect("commit proc seg");

        // 2. Non-web Network/DNS event (4003): Domain + RegisteredDomain + DestIp + SrcIp
        let net_recs = vec![make_record(
            now_ms - 8 * 60 * 1_000,
            4003,
            "zeek_dns",
            202,
            json!({
                "class_uid": 4003,
                "time": now_ms - 8 * 60 * 1_000,
                "device": { "hostname": "gw-edge-01" },
                "src_endpoint": {
                    "hostname": "remote-client",
                    "ip": "198.51.100.77",
                    "location": { "country": "DE" },
                    "autonomous_system": { "number": 64512, "name": "SrcNet AS" }
                },
                "dst_endpoint": {
                    "hostname": "beacon.evil-c2.io",
                    "ip": "203.0.113.55",
                    "port": 443,
                    "location": { "country": "NL" },
                    "autonomous_system": { "number": 64501, "name": "DstNet AS" }
                },
                "connection_info": { "protocol_name": "TCP", "protocol_num": 6 }
            }),
        )];
        let (n_meta, _) = write_segment_atomic_with_sidecar(
            dir.join("l0_net.seg"),
            net_recs,
            WriterConfig {
                segment_id: "seg-v261-net".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write net seg");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&n_meta, "l0_net.seg".to_string(), TIER_L0),
                None,
            )
            .expect("commit net seg");

        // 3. Web/HTTP event (4002): WebSrcIp (XFF-first: 192.0.2.88 over proxy src_endpoint.ip 10.0.0.5)
        let web_recs = vec![make_record(
            now_ms - 6 * 60 * 1_000,
            4002,
            "cloudflare_waf",
            203,
            json!({
                "class_uid": 4002,
                "time": now_ms - 6 * 60 * 1_000,
                "device": { "hostname": "waf-01" },
                "src_endpoint": { "ip": "10.0.0.5" },
                "dst_endpoint": { "ip": "203.0.113.99", "port": 443 },
                "http_request": {
                    "http_method": "POST",
                    "url": { "hostname": "api.portal.example.org" },
                    "x_forwarded_for": "192.0.2.88, 10.0.0.5"
                },
                "connection_info": { "protocol_name": "TCP", "protocol_num": 6 }
            }),
        )];
        let (w_meta, _) = write_segment_atomic_with_sidecar(
            dir.join("l0_web.seg"),
            web_recs,
            WriterConfig {
                segment_id: "seg-v261-web".to_string(),
                ..WriterConfig::default()
            },
        )
        .expect("write web seg");
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&w_meta, "l0_web.seg".to_string(), TIER_L0),
                None,
            )
            .expect("commit web seg");

        // Populate PrevalenceSnapshot with all 8 kinds (+ an internal RegisteredDomain that must be hidden)
        let mut tenant_entries = HashMap::new();
        let rec_one = |age_min: i64| PrevalenceRecord {
            host_count: 1,
            is_exact: true,
            first_seen_ms: now_ms - age_min * 60 * 1_000,
            last_seen_ms: now_ms - age_min * 60 * 1_000,
            event_count: 1,
        };
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::FileHash, SHA_V261.to_string()),
            rec_one(10),
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::Domain, "beacon.evil-c2.io".to_string()),
            rec_one(8),
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::RegisteredDomain, "evil-c2.io".to_string()),
            rec_one(8),
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::RegisteredDomain, "corp.local".to_string()),
            rec_one(8),
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::DestIp, "203.0.113.55".to_string()),
            rec_one(8),
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::SrcIp, "198.51.100.77".to_string()),
            rec_one(8),
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::WebSrcIp, "192.0.2.88".to_string()),
            rec_one(6),
        );
        tenant_entries.insert(
            ("default".to_string(), PrevalenceEntityKind::ProcessName, "powershell.exe".to_string()),
            rec_one(10),
        );
        tenant_entries.insert(
            (
                "default".to_string(),
                PrevalenceEntityKind::ParentChildProcess,
                "winword.exe->powershell.exe".to_string(),
            ),
            rec_one(10),
        );

        save_prevalence_snapshot(
            dir,
            &PrevalenceSnapshot {
                snapshot_sha256: "v261-8kinds-sha".to_string(),
                revision: "rev-v261".to_string(),
                built_at_ms: now_ms,
                window_days: 30,
                entries: HashMap::new(),
                tenant_entries,
                ..Default::default()
            },
        )
        .expect("save snap");
        coord
            .commit_prevalence_file("prevalence.snap".to_string())
            .expect("commit snap");

        let backend = Arc::new(NanoOcsfBackend::open(dir).expect("open backend"));
        let cfg = PrevalenceConfig {
            rarity_threshold: 5,
            ..PrevalenceConfig::default()
        };
        let internal = InternalDomains::builtin();
        let scope = ScopeSet::unrestricted();

        // 1. Explorer with `None` returns all 8 kinds (and excludes internal registered domain `corp.local`).
        let all = backend
            .prevalence_explorer(None, TimeWindow::SevenDays, None, None, 50, 0, &cfg, &internal, &scope)
            .await
            .expect("explorer all");
        assert_eq!(all.total, 8);
        assert!(
            !all.artifacts.iter().any(|a| a.artifact == "corp.local"),
            "internal registered domain must be excluded"
        );
        let types: BTreeSet<String> = all
            .artifacts
            .iter()
            .map(|a| a.artifact_type.to_string())
            .collect();
        for expected in [
            "sha256",
            "subdomain",
            "registered_domain",
            "ip",
            "src_ip",
            "web_src_ip",
            "process_name",
            "parent_child_process",
        ] {
            assert!(types.contains(expected), "missing {expected} in {types:?}");
        }

        // 2. Per-kind Explorer filtering works cleanly for every new kind.
        for (filter, expected_art, expected_ty) in [
            (ArtifactType::RegisteredDomain, "evil-c2.io", ArtifactType::RegisteredDomain),
            (ArtifactType::SrcIp, "198.51.100.77", ArtifactType::SrcIp),
            (ArtifactType::WebSrcIp, "192.0.2.88", ArtifactType::WebSrcIp),
            (ArtifactType::ProcessName, "powershell.exe", ArtifactType::ProcessName),
            (
                ArtifactType::ParentChildProcess,
                "winword.exe->powershell.exe",
                ArtifactType::ParentChildProcess,
            ),
        ] {
            let page = backend
                .prevalence_explorer(
                    Some(filter),
                    TimeWindow::SevenDays,
                    None,
                    None,
                    50,
                    0,
                    &cfg,
                    &internal,
                    &scope,
                )
                .await
                .expect("filtered explorer");
            assert_eq!(page.total, 1, "filter={filter:?}");
            assert_eq!(page.artifacts[0].artifact, expected_art);
            assert_eq!(page.artifacts[0].artifact_type, expected_ty);
        }

        // 3. Detail disambiguation for ProcessName ("powershell.exe") & ParentChildProcess ("winword.exe->powershell.exe").
        let proc_detail = backend
            .prevalence_explorer_detail(
                "powershell.exe",
                ArtifactType::ProcessName,
                TimeWindow::SevenDays,
                &scope,
            )
            .await
            .expect("process detail");
        assert_eq!(proc_detail.artifact_type, ArtifactType::ProcessName);
        assert_eq!(proc_detail.top_hosts.len(), 1);
        assert_eq!(proc_detail.top_hosts[0].host, "wks-office-01");
        assert_eq!(proc_detail.processes.len(), 1);
        assert!(proc_detail.processes[0].command_line.contains("-enc"));

        let pc_detail = backend
            .prevalence_explorer_detail(
                "winword.exe->powershell.exe",
                ArtifactType::ParentChildProcess,
                TimeWindow::SevenDays,
                &scope,
            )
            .await
            .expect("parent->child detail");
        assert_eq!(pc_detail.artifact_type, ArtifactType::ParentChildProcess);
        assert_eq!(pc_detail.top_hosts.len(), 1);
        assert_eq!(pc_detail.top_hosts[0].host, "wks-office-01");
        assert_eq!(pc_detail.processes.len(), 1);

        // 4. Detail for RegisteredDomain folds subdomain (`beacon.evil-c2.io` -> `evil-c2.io`).
        let reg_detail = backend
            .prevalence_explorer_detail(
                "evil-c2.io",
                ArtifactType::RegisteredDomain,
                TimeWindow::SevenDays,
                &scope,
            )
            .await
            .expect("registered domain detail");
        assert_eq!(reg_detail.top_hosts.len(), 1);
        assert_eq!(reg_detail.network.len(), 1);
        assert_eq!(reg_detail.network[0].dest_port, 443);

        // 5. Detail for SrcIp (non-web) and WebSrcIp (XFF-first on HTTP 4002) remain cleanly separated.
        let src_detail = backend
            .prevalence_explorer_detail("198.51.100.77", ArtifactType::SrcIp, TimeWindow::SevenDays, &scope)
            .await
            .expect("src_ip detail");
        assert_eq!(src_detail.top_hosts.len(), 1);
        assert_eq!(src_detail.source_types[0].source_type, "zeek_dns");
        assert!(src_detail.geo.iter().any(|g| g.asn.contains("64512")));

        let web_detail = backend
            .prevalence_explorer_detail("192.0.2.88", ArtifactType::WebSrcIp, TimeWindow::SevenDays, &scope)
            .await
            .expect("web_src_ip detail");
        assert_eq!(web_detail.top_hosts.len(), 1);
        assert_eq!(web_detail.source_types[0].source_type, "cloudflare_waf");

        // Non-web IP must NOT match WebSrcIp detail, and XFF IP must NOT match SrcIp detail.
        let cross_web = backend
            .prevalence_explorer_detail("198.51.100.77", ArtifactType::WebSrcIp, TimeWindow::SevenDays, &scope)
            .await
            .expect("cross web detail");
        assert!(cross_web.top_hosts.is_empty());

        // 6. Export returns all 8 kinds and respects per-kind filter.
        let exported = backend
            .prevalence_export_rows(None, TimeWindow::SevenDays, 5, None, 100, &cfg, &internal, &scope)
            .await
            .expect("export all");
        assert_eq!(exported.len(), 8);
    }

    #[tokio::test]
    async fn explorer_marks_counts_approximate_when_disk_cold_tier_exceeds_hot_ram() {
        let _guard = PREVALENCE_CACHE_TEST_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await;
        let dir = std::env::temp_dir().join(format!(
            "prevalence_explorer_cold_approx_{}_{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let now_ms = Utc::now().timestamp_millis();
        let day = (now_ms / 86_400_000) as i32;
        let sec = ((now_ms / 1_000).rem_euclid(86_400)) as u32;
        let spill_dir = nano_spool::storage::prevalence_disk::PrevalenceSpillDir::new(
            dir.join("spill"),
        )
        .unwrap();
        let disk_records: Vec<nano_spool::types::PrevalenceSpillRecord> = (0..5u64)
            .map(|i| nano_spool::types::PrevalenceSpillRecord {
                key_hash: nano_spool::types::prevalence_disk_key_hash(
                    "default",
                    PrevalenceEntityKind::Domain,
                    &format!("cold-domain-{i}.example.org"),
                ),
                kind: PrevalenceEntityKind::Domain,
                days: vec![nano_spool::types::PrevalenceSpillDayBucket {
                    day,
                    first_seen_secs: sec,
                    last_seen_secs: sec,
                    event_count: 3,
                    hosts: nano_spool::types::PrevalenceSpillHostSketch::Exact(vec![100 + i]),
                }],
            })
            .collect();
        let prev_disk_path =
            dir.join(nano_spool::storage::prevalence_disk::PREVALENCE_DISK_FILE_NAME);
        nano_spool::storage::prevalence_disk::PrevalenceDiskCompactor::compact_to_disk_index(
            &spill_dir,
            disk_records,
            &prev_disk_path,
            30,
            now_ms,
            now_ms,
            0,
        )
        .expect("build real .prev disk index");

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let mut tenant_entries = HashMap::new();
        tenant_entries.insert(
            (
                "default".to_string(),
                PrevalenceEntityKind::Domain,
                "hot-only.example.org".to_string(),
            ),
            PrevalenceRecord {
                host_count: 1,
                is_exact: true,
                first_seen_ms: now_ms - 60_000,
                last_seen_ms: now_ms - 1_000,
                event_count: 5,
            },
        );
        save_prevalence_snapshot(
            &dir,
            &PrevalenceSnapshot {
                snapshot_sha256: "hot-plus-cold-test".to_string(),
                revision: "rev-cold-1".to_string(),
                built_at_ms: now_ms,
                window_days: 30,
                entries: HashMap::new(),
                tenant_entries,
                ..Default::default()
            },
        )
        .expect("save hot prevalence snapshot");
        coord
            .commit_prevalence_file("prevalence.snap".to_string())
            .expect("commit prevalence snapshot");

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let cfg = PrevalenceConfig::default();
        let internal = InternalDomains::builtin();
        let scope = ScopeSet::unrestricted();
        let page = backend
            .prevalence_explorer(
                None,
                TimeWindow::SevenDays,
                None,
                None,
                50,
                0,
                &cfg,
                &internal,
                &scope,
            )
            .await
            .expect("explorer page");
        assert_eq!(page.total, 1);
        assert!(
            page.counts_approximate,
            "Explorer must mark counts_approximate=true when disk .prev tier holds more keys than hot RAM"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prevalence_and_evidence_pack_spool_queries_execute_end_to_end_on_live_segments() {
        use nano_spool::storage::live_store::{save_prevalence_snapshot, ManifestCoordinator};
        use nano_spool::storage::{SegmentWriter, WriterConfig};
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_core::{SearchRequest, TimeRangeInput};

        let dir = std::env::temp_dir().join(format!(
            "nano_prev_evp_e2e_{}",
            uuid::Uuid::now_v7().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let coord = ManifestCoordinator::open(&dir).unwrap();

        let now = Utc::now();
        let h0 = DateTime::<Utc>::from_timestamp(now.timestamp().div_euclid(3600) * 3600, 0)
            .unwrap()
            - Duration::hours(3);
        let h0_ms = h0.timestamp_millis();
        let h2_ms = (h0 + Duration::hours(2)).timestamp_millis();

        // Tenant A: events at h0 (clock 15s ahead of ingest) and h0+2h (lag 3s behind ingest),
        // skipping h0+1h intentionally to create a real 1-hour gap!
        let tenant_a_recs = vec![
            OcsfRecord {
                id: mint_uuidv8(h0_ms + 1_000, 4003, 1, 1),
                event_time_ms: h0_ms + 1_000,
                ingest_time_ms: h0_ms - 14_000, // event_time is 15s AHEAD of ingest_time!
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 1,
                source_type: "okta".into(),
                wire_bytes: 512,
                payload: serde_json::json!({
                    "class_uid": 4003,
                    "device": { "hostname": "host-a1" },
                    "query": { "hostname": "seven-hosts.example.org" },
                    "dst_endpoint": { "ip": "198.51.100.42" },
                }),
                matched_rule_ids: Vec::new(),
            },
            OcsfRecord {
                id: mint_uuidv8(h2_ms + 2_000, 4003, 1, 2),
                event_time_ms: h2_ms + 2_000,
                ingest_time_ms: h2_ms + 5_000, // normal +3s ingest lag
                class_uid: 4003,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: 1,
                source_type: "okta".into(),
                wire_bytes: 768,
                payload: serde_json::json!({
                    "class_uid": 4003,
                    "device": { "hostname": "host-a2" },
                    "query": { "hostname": "seven-hosts.example.org" },
                    "dst_endpoint": { "ip": "198.51.100.42" },
                }),
                matched_rule_ids: Vec::new(),
            },
        ];
        // Tenant B: foreign tenant segment that MUST NOT leak into Tenant A's per-source bytes.
        let tenant_b_recs = vec![OcsfRecord {
            id: mint_uuidv8(h0_ms + 3_000, 4003, 1, 3),
            event_time_ms: h0_ms + 3_000,
            ingest_time_ms: h0_ms + 4_000,
            class_uid: 4003,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: 1,
            source_type: "okta".into(),
            wire_bytes: 9_999,
            payload: serde_json::json!({
                "class_uid": 4003,
                "device": { "hostname": "host-b1" },
            }),
            matched_rule_ids: Vec::new(),
        }];

        let seg_a_path = dir.join("seg_a.seg");
        let meta_a = SegmentWriter::write_to_file(
            &seg_a_path,
            tenant_a_recs,
            WriterConfig {
                segment_id: "seg_a".into(),
                tenant_id: "tenant-a".into(),
                ..Default::default()
            },
        )
        .unwrap();
        let seg_b_path = dir.join("seg_b.seg");
        let meta_b = SegmentWriter::write_to_file(
            &seg_b_path,
            tenant_b_recs,
            WriterConfig {
                segment_id: "seg_b".into(),
                tenant_id: "tenant-b".into(),
                ..Default::default()
            },
        )
        .unwrap();

        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_a, "seg_a.seg".to_string(), TIER_L0),
                None,
            )
            .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_b, "seg_b.seg".to_string(), TIER_L0),
                None,
            )
            .unwrap();

        let mut tenant_entries = HashMap::new();
        tenant_entries.insert(
            (
                "tenant-a".to_string(),
                PrevalenceEntityKind::Domain,
                "seven-hosts.example.org".to_string(),
            ),
            PrevalenceRecord {
                host_count: 7,
                is_exact: true,
                first_seen_ms: h0_ms,
                last_seen_ms: h2_ms,
                event_count: 20,
            },
        );
        tenant_entries.insert(
            (
                "tenant-a".to_string(),
                PrevalenceEntityKind::DestIp,
                "198.51.100.42".to_string(),
            ),
            PrevalenceRecord {
                host_count: 7,
                is_exact: true,
                first_seen_ms: h0_ms,
                last_seen_ms: h2_ms,
                event_count: 20,
            },
        );
        save_prevalence_snapshot(
            &dir,
            &PrevalenceSnapshot {
                snapshot_sha256: "e2e-parity-sha".to_string(),
                revision: "rev-1".to_string(),
                built_at_ms: h2_ms,
                window_days: 30,
                entries: HashMap::new(),
                tenant_entries,
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_prevalence_file("prevalence.snap".to_string())
            .unwrap();

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let scope = ScopeSet::unrestricted();
        let range = TimeRangeInput::new(h0 - Duration::minutes(5), h0 + Duration::hours(4));

        // 1. Live `set_prevalence_settings` updates Gear-1 rarity_threshold + tracking toggles!
        backend.set_prevalence_settings(3, true, true, true);
        let q_prev = |q: &str| SearchRequest {
            query: q.to_string(),
            time_range: range.clone(),
            limit: Some(100),
            offset: Some(0),
            include_sql: Some(false),
            skip_histogram: true,
            skip_field_stats: true,
            use_cache: false,
            table_view: false,
            request_id: None,
            async_mode: false,
            priority: None,
            dataset: Some("logs".into()),
            deep_scan: None,
        };

        let r3 = backend
            .execute_search_for_tenant(
                &q_prev(r#"device.hostname="host-a1" | prevalence query.hostname | table device.hostname, prevalence_host_count, is_rare, prevalence_rarity"#),
                &scope,
                Some("tenant-a"),
            )
            .await
            .unwrap();
        assert_eq!(r3.results.len(), 1, "segments={} r3.results = {:?}", backend.store().snapshot().segments.len(), r3.results);
        assert_eq!(r3.results[0]["is_rare"], serde_json::json!(false));
        assert_eq!(r3.results[0]["prevalence_rarity"], serde_json::json!("uncommon"));

        backend.set_prevalence_settings(10, true, true, true);
        let r10 = backend
            .execute_search_for_tenant(
                &q_prev(r#"device.hostname="host-a1" | prevalence query.hostname | table prevalence_host_count, is_rare, prevalence_rarity"#),
                &scope,
                Some("tenant-a"),
            )
            .await
            .unwrap();
        assert_eq!(r10.results[0]["is_rare"], serde_json::json!(true));
        assert_eq!(r10.results[0]["prevalence_rarity"], serde_json::json!("rare"));

        backend.set_prevalence_settings(10, true, false, true);
        let r_dom_off = backend
            .execute_search_for_tenant(
                &q_prev(r#"device.hostname="host-a1" | prevalence query.hostname | table prevalence_host_count, is_rare, prevalence_rarity"#),
                &scope,
                Some("tenant-a"),
            )
            .await
            .unwrap();
        assert_eq!(r_dom_off.results[0]["prevalence_host_count"], serde_json::json!(0));
        assert_eq!(r_dom_off.results[0]["is_rare"], serde_json::json!(false));
        let r_ip_still_on = backend
            .execute_search_for_tenant(
                &q_prev(r#"device.hostname="host-a1" | prevalence dst_endpoint.ip | table prevalence_host_count, is_rare, prevalence_rarity"#),
                &scope,
                Some("tenant-a"),
            )
            .await
            .unwrap();
        assert_eq!(r_ip_still_on.results[0]["prevalence_host_count"], serde_json::json!(7));
        assert_eq!(r_ip_still_on.results[0]["is_rare"], serde_json::json!(true));

        // 2. Per-source wire bytes are strictly tenant-scoped (tenant-a = 1280, never includes tenant-b's 9999!).
        let bytes_a = backend.per_source_wire_bytes_for_window(
            "tenant-a",
            range.start.timestamp_millis(),
            range.end.timestamp_millis(),
            &scope,
        );
        assert_eq!(bytes_a.get("okta"), Some(&1_280));
        let bytes_empty = backend.per_source_wire_bytes_for_window(
            "tenant-empty",
            range.start.timestamp_millis(),
            range.end.timestamp_millis(),
            &scope,
        );
        assert!(bytes_empty.is_empty());

        // 3. Evidence Pack hourly gap `timechart` query executes cleanly on live segments
        //    and returns long-format rows with `source_type`, `events`, and parseable bucket ts!
        let tc = backend
            .execute_search_for_tenant(
                &q_prev(r#"* | timechart span=1h count as events by source_type"#),
                &scope,
                Some("tenant-a"),
            )
            .await
            .unwrap();
        assert_eq!(
            tc.results.len(),
            2,
            "must return 2 non-empty hourly buckets (h0 and h0+2h), got: {:?}",
            tc.results
        );
        let mut bucket_hours: Vec<i64> = Vec::new();
        for row in &tc.results {
            assert_eq!(row["source_type"], serde_json::json!("okta"), "row={row}");
            assert_eq!(row["events"], serde_json::json!(1), "row={row}");
            let bucket_ms = row
                .get("_time_bucket_ms")
                .and_then(|v| v.as_i64())
                .or_else(|| {
                    row.get("time_bucket")
                        .or_else(|| row.get("_time"))
                        .and_then(|v| v.as_str())
                        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                        .map(|dt| dt.timestamp_millis())
                })
                .expect("timechart row must include _time_bucket_ms / time_bucket / _time");
            bucket_hours.push(bucket_ms);
        }
        bucket_hours.sort();
        assert_eq!(bucket_hours, vec![h0_ms, h2_ms]);

        // 4. Evidence Pack ingest lag + clock-ahead query executes cleanly on live segments!
        let lag = backend
            .execute_search_for_tenant(
                &q_prev(r#"* | where ingest_time_ms > 0 AND event_time_ms > 0 | eval lag_ms = ingest_time_ms - event_time_ms | stats p99(lag_ms) as p99_lag_ms, max(lag_ms) as max_lag_ms, min(lag_ms) as min_lag_ms by source_type"#),
                &scope,
                Some("tenant-a"),
            )
            .await
            .unwrap();
        assert_eq!(lag.results.len(), 1);
        assert_eq!(lag.results[0]["source_type"], serde_json::json!("okta"));
        assert_eq!(lag.results[0]["max_lag_ms"].as_f64(), Some(3_000.0));
        assert_eq!(lag.results[0]["min_lag_ms"].as_f64(), Some(-15_000.0));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
