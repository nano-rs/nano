// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tenant-isolated NanoStore coverage inventory cache, singleflight coalescing,
//! stale-while-revalidate (SWR), and single-rule cold preview fast path (`NAN-6248`).
//!
//! Replaces the previous serial 2×7-day `field_inventory` loop with:
//! 1. Fresh (`15m`) + stale-while-revalidate (`60m`) per-tenant cache (`<= 64` tenants,
//!    normalized case-insensitive tenant key), using a short-lived `std::sync::Mutex`
//!    (never held across `.await`).
//! 2. Per-tenant singleflight deduplication (`tokio::sync::watch`) backed by a spawned
//!    task + RAII `InflightGuard` + 45s wall-clock timeout + cooperative `AgentLaneCancelToken`,
//!    so concurrent cold misses share one scan, `force_refresh` supersedes older background
//!    refreshes without stale write-back, and failures/cancellations/panics never poison
//!    the cache or wedge singleflight.
//! 3. Bounded concurrency across sources (`effective_container_cpus().clamp(2, 6)` foreground,
//!    capped at `2` on `QueryLane::Background` for SWR/warm-up) using single-pass
//!    `NanoOcsfBackend::coverage_fields_for_source_type_with_options` and overflow-safe
//!    `last_seen`-anchored lookback windows.
//! 4. Single-rule cold fast path for `preview_import`: scans only sources matching the rule's
//!    `requires_source_types` (or hot+cold `observed_class_uids` for schema-matched OCSF rules)
//!    while seeding all non-excluded `overview.sources` keys, verifying `requires_fields`
//!    satisfaction on schema-matched rules (falling back to full inventory if a required field
//!    still appears missing with unscanned sources remaining), and triggering one deduplicated
//!    background full-inventory warm-up.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures::StreamExt;
use nano_spool::query::npl::ClassUidSet;
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::npl_parser::parse_npl;
#[cfg(test)]
use nanosiem_core::search::service::DynamicFieldBucket;
use nanosiem_rules::rule_repository::LiveInventoryAccess;
use nanosiem_rules::RepositoryRule;
use nanosiem_search::error::SearchError;
use nanosiem_search::nano_ocsf::adapter::compile_core_query;
use nanosiem_search::nano_ocsf::agentlane::AgentLaneCancelToken;
use nanosiem_search::nano_ocsf::cutover::{SourceTelemetrySummary, TelemetryOverview};
use nanosiem_search::NanoOcsfBackend;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

use crate::error::ApiError;

pub(crate) type NanoCoverageInventory = HashMap<String, HashSet<String>>;

/// Fresh cache window: served directly in 0ms with no background refresh.
pub(crate) const NANO_COVERAGE_FRESH_TTL: Duration = Duration::from_secs(15 * 60);

/// Stale-while-revalidate window: served immediately in 0ms while triggering one
/// deduplicated background refresh for the tenant.
pub(crate) const NANO_COVERAGE_STALE_TTL: Duration = Duration::from_secs(60 * 60);

/// Hard cap on distinct tenant entries retained in memory (Carbon-33 P0-2).
pub(crate) const NANO_COVERAGE_MAX_TENANTS: usize = 64;

/// Lookback window for active sources (and width of `last_seen`-anchored quiet windows).
pub(crate) const COVERAGE_RECENT_WINDOW_HOURS: i64 = 24;

/// Maximum lookback horizon for quiet sources.
pub(crate) const COVERAGE_MAX_LOOKBACK_DAYS: i64 = 7;

/// Hard wall-clock ceiling for one full-inventory refresh task (`NAN-6248` Fable R1 P2-2).
pub(crate) const NANO_COVERAGE_REFRESH_TIMEOUT: Duration = Duration::from_secs(45);

/// Maximum concurrent background SWR / warm-up refreshes across all tenants so a
/// multi-tenant fleet cannot stampede background scans simultaneously.
const MAX_CONCURRENT_BG_REFRESHES: usize = 2;

/// Cap per-tenant source concurrency during background refreshes so SWR/warm-up work on
/// `QueryLane::Background` never saturates container CPU or object-store range queues.
const BG_COVERAGE_SOURCE_CONCURRENCY: usize = 2;

type InflightResult = Result<Arc<NanoCoverageInventory>, String>;

/// Normalize a tenant cache key (`trim().to_ascii_lowercase()`, empty -> `None`) so casing
/// or whitespace differences never fragment cache/singleflight isolation (Fable R1 P3-2).
pub(crate) fn normalize_tenant_cache_key(tenant_id: Option<&str>) -> Option<String> {
    tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
}

#[derive(Clone)]
struct CachedInventory {
    captured_at: Instant,
    task_id: u64,
    inventory: Arc<NanoCoverageInventory>,
}

struct InflightRefresh {
    task_id: u64,
    is_background: bool,
    cancel: Arc<AgentLaneCancelToken>,
    superseded: Arc<AtomicBool>,
    rx: watch::Receiver<Option<InflightResult>>,
}

struct CoverageCacheState {
    entries: HashMap<Option<String>, CachedInventory>,
    inflight: HashMap<Option<String>, InflightRefresh>,
    next_task_id: u64,
}

impl CoverageCacheState {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            inflight: HashMap::new(),
            next_task_id: 1,
        }
    }

    fn alloc_task_id(&mut self) -> u64 {
        let id = self.next_task_id;
        self.next_task_id = self.next_task_id.wrapping_add(1).max(1);
        id
    }
}

/// Tenant-isolated, bounded coverage inventory cache with singleflight coalescing and SWR.
pub(crate) struct NanoCoverageCache {
    state: Mutex<CoverageCacheState>,
    fresh_ttl: Duration,
    stale_ttl: Duration,
    max_tenants: usize,
    refresh_timeout: Duration,
    bg_semaphore: Arc<Semaphore>,
}

struct InflightGuard {
    cache: Arc<NanoCoverageCache>,
    key: Option<String>,
    task_id: u64,
    cancel: Arc<AgentLaneCancelToken>,
    completed: bool,
    _bg_permit: Option<OwnedSemaphorePermit>,
}

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.cancel.cancel();
            let mut state = self.cache.lock_state();
            if state
                .inflight
                .get(&self.key)
                .is_some_and(|inf| inf.task_id == self.task_id)
            {
                state.inflight.remove(&self.key);
            }
        }
    }
}

enum CacheLookup {
    Hit(Arc<NanoCoverageInventory>),
    StaleWithBgSpawn {
        inventory: Arc<NanoCoverageInventory>,
        task_id: u64,
        cancel: Arc<AgentLaneCancelToken>,
        tx: watch::Sender<Option<InflightResult>>,
        permit: OwnedSemaphorePermit,
    },
    JoinInflight {
        rx: watch::Receiver<Option<InflightResult>>,
        superseded: Arc<AtomicBool>,
    },
    StartForeground {
        task_id: u64,
        cancel: Arc<AgentLaneCancelToken>,
        tx: watch::Sender<Option<InflightResult>>,
        rx: watch::Receiver<Option<InflightResult>>,
        superseded_cancel: Option<Arc<AgentLaneCancelToken>>,
    },
}

impl NanoCoverageCache {
    fn with_config(
        fresh_ttl: Duration,
        stale_ttl: Duration,
        max_tenants: usize,
        max_bg_refreshes: usize,
        refresh_timeout: Duration,
    ) -> Self {
        Self {
            state: Mutex::new(CoverageCacheState::new()),
            fresh_ttl,
            stale_ttl: stale_ttl.max(fresh_ttl),
            max_tenants: max_tenants.max(1),
            refresh_timeout: refresh_timeout.max(Duration::from_millis(1)),
            bg_semaphore: Arc::new(Semaphore::new(max_bg_refreshes.max(1))),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, CoverageCacheState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn insert_entry_locked(
        &self,
        state: &mut CoverageCacheState,
        key: Option<String>,
        task_id: u64,
        inventory: Arc<NanoCoverageInventory>,
    ) {
        // Fable R1 P3-1: never let an older superseded background refresh overwrite a newer
        // forced refresh entry.
        if state
            .entries
            .get(&key)
            .is_some_and(|existing| existing.task_id > task_id)
        {
            return;
        }
        let now = Instant::now();
        if !state.entries.contains_key(&key) && state.entries.len() >= self.max_tenants {
            state
                .entries
                .retain(|_, entry| now.saturating_duration_since(entry.captured_at) < self.stale_ttl);
            if state.entries.len() >= self.max_tenants {
                if let Some(oldest_key) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.captured_at)
                    .map(|(k, _)| k.clone())
                {
                    state.entries.remove(&oldest_key);
                }
            }
        }
        state.entries.insert(
            key,
            CachedInventory {
                captured_at: now,
                task_id,
                inventory,
            },
        );
    }

    fn spawn_refresh_task<F, Fut>(
        self: &Arc<Self>,
        key: Option<String>,
        task_id: u64,
        cancel: Arc<AgentLaneCancelToken>,
        tx: watch::Sender<Option<InflightResult>>,
        bg_permit: Option<OwnedSemaphorePermit>,
        loader: F,
    ) where
        F: FnOnce(Arc<AgentLaneCancelToken>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<NanoCoverageInventory, String>> + Send + 'static,
    {
        let cache = Arc::clone(self);
        let timeout = self.refresh_timeout;
        tokio::spawn(async move {
            let mut guard = InflightGuard {
                cache: Arc::clone(&cache),
                key: key.clone(),
                task_id,
                cancel: Arc::clone(&cancel),
                completed: false,
                _bg_permit: bg_permit,
            };
            let result: InflightResult =
                match tokio::time::timeout(timeout, loader(Arc::clone(&cancel))).await {
                    Ok(Ok(inv)) => {
                        if cancel.is_cancelled() {
                            Err("nanostore coverage inventory refresh cancelled".to_string())
                        } else {
                            Ok(Arc::new(inv))
                        }
                    }
                    Ok(Err(err)) => Err(err),
                    Err(_) => {
                        cancel.cancel();
                        Err(format!(
                            "nanostore coverage inventory refresh timed out after {}s",
                            timeout.as_secs()
                        ))
                    }
                };
            {
                let mut state = cache.lock_state();
                if let Ok(ref inv) = result {
                    cache.insert_entry_locked(&mut state, key.clone(), task_id, Arc::clone(inv));
                }
                if state
                    .inflight
                    .get(&key)
                    .is_some_and(|inf| inf.task_id == task_id)
                {
                    state.inflight.remove(&key);
                }
                guard.completed = true;
            }
            if let Err(ref err) = result {
                tracing::debug!(
                    tenant_id = ?key,
                    error = %err,
                    "nanostore coverage inventory refresh failed"
                );
            }
            let _ = tx.send(Some(result));
            drop(guard);
        });
    }

    /// Return a fresh or stale cached inventory immediately (spawning a deduplicated background
    /// refresh when stale), or `None` when the cache is cold/expired past `stale_ttl`.
    pub(crate) fn try_get_cached_or_trigger_swr<F, Fut>(
        self: &Arc<Self>,
        raw_key: Option<&str>,
        bg_loader: F,
    ) -> Option<Arc<NanoCoverageInventory>>
    where
        F: FnOnce(Arc<AgentLaneCancelToken>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<NanoCoverageInventory, String>> + Send + 'static,
    {
        let key = normalize_tenant_cache_key(raw_key);
        let mut spawn_bg = None;
        let cached = {
            let mut state = self.lock_state();
            let now = Instant::now();
            match state.entries.get(&key) {
                Some(entry) => {
                    let age = now.saturating_duration_since(entry.captured_at);
                    if age < self.fresh_ttl {
                        Some(Arc::clone(&entry.inventory))
                    } else if age < self.stale_ttl {
                        let inv = Arc::clone(&entry.inventory);
                        if !state.inflight.contains_key(&key) {
                            if let Ok(permit) = Arc::clone(&self.bg_semaphore).try_acquire_owned() {
                                let task_id = state.alloc_task_id();
                                let cancel = Arc::new(AgentLaneCancelToken::new());
                                let (tx, rx) = watch::channel(None);
                                state.inflight.insert(
                                    key.clone(),
                                    InflightRefresh {
                                        task_id,
                                        is_background: true,
                                        cancel: Arc::clone(&cancel),
                                        superseded: Arc::new(AtomicBool::new(false)),
                                        rx,
                                    },
                                );
                                spawn_bg = Some((task_id, cancel, tx, permit));
                            }
                        }
                        Some(inv)
                    } else {
                        None
                    }
                }
                None => None,
            }
        };
        if let Some((task_id, cancel, tx, permit)) = spawn_bg {
            self.spawn_refresh_task(key, task_id, cancel, tx, Some(permit), bg_loader);
        }
        cached
    }

    /// Trigger one deduplicated background full-inventory warm-up for `raw_key` if not already
    /// fresh or in-flight, bounded by `bg_semaphore`.
    pub(crate) fn trigger_background_warmup<F, Fut>(
        self: &Arc<Self>,
        raw_key: Option<&str>,
        bg_loader: F,
    ) -> bool
    where
        F: FnOnce(Arc<AgentLaneCancelToken>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<NanoCoverageInventory, String>> + Send + 'static,
    {
        let key = normalize_tenant_cache_key(raw_key);
        let spawn_bg = {
            let mut state = self.lock_state();
            let now = Instant::now();
            let is_fresh = state
                .entries
                .get(&key)
                .is_some_and(|e| now.saturating_duration_since(e.captured_at) < self.fresh_ttl);
            if is_fresh || state.inflight.contains_key(&key) {
                None
            } else if let Ok(permit) = Arc::clone(&self.bg_semaphore).try_acquire_owned() {
                let task_id = state.alloc_task_id();
                let cancel = Arc::new(AgentLaneCancelToken::new());
                let (tx, rx) = watch::channel(None);
                state.inflight.insert(
                    key.clone(),
                    InflightRefresh {
                        task_id,
                        is_background: true,
                        cancel: Arc::clone(&cancel),
                        superseded: Arc::new(AtomicBool::new(false)),
                        rx,
                    },
                );
                Some((task_id, cancel, tx, permit))
            } else {
                None
            }
        };
        if let Some((task_id, cancel, tx, permit)) = spawn_bg {
            self.spawn_refresh_task(key, task_id, cancel, tx, Some(permit), bg_loader);
            true
        } else {
            false
        }
    }

    /// Return fresh/stale cached inventory (with SWR) or execute a singleflight foreground load.
    ///
    /// `loader(is_background, cancel_token)` lets the caller route background SWR tasks to
    /// `QueryLane::Background` with lower concurrency while foreground cold/forced loads use
    /// `QueryLane::InteractiveFastWave`.
    pub(crate) async fn get_or_load<F, Fut>(
        self: &Arc<Self>,
        raw_key: Option<&str>,
        force_refresh: bool,
        loader: F,
    ) -> Result<Arc<NanoCoverageInventory>, String>
    where
        F: FnOnce(bool, Arc<AgentLaneCancelToken>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<NanoCoverageInventory, String>> + Send + 'static,
    {
        let key = normalize_tenant_cache_key(raw_key);
        let mut loader = Some(loader);
        let mut last_err = None;

        // Bounded retry (Fable R2 P2-1): if a foreground caller joined an in-flight background
        // warm-up/SWR task that is concurrently superseded & cancelled by `force_refresh = true`,
        // seamlessly re-check the cache/singleflight map and join the superseding refresh instead
        // of surfacing the background task's cancellation error.
        for _ in 0..2 {
            let action = {
                let mut state = self.lock_state();
                let now = Instant::now();
                if !force_refresh {
                    if let Some(entry) = state.entries.get(&key) {
                        let age = now.saturating_duration_since(entry.captured_at);
                        if age < self.fresh_ttl {
                            CacheLookup::Hit(Arc::clone(&entry.inventory))
                        } else if age < self.stale_ttl {
                            let inv = Arc::clone(&entry.inventory);
                            if !state.inflight.contains_key(&key) {
                                if let Ok(permit) =
                                    Arc::clone(&self.bg_semaphore).try_acquire_owned()
                                {
                                    let task_id = state.alloc_task_id();
                                    let cancel = Arc::new(AgentLaneCancelToken::new());
                                    let (tx, rx) = watch::channel(None);
                                    state.inflight.insert(
                                        key.clone(),
                                        InflightRefresh {
                                            task_id,
                                            is_background: true,
                                            cancel: Arc::clone(&cancel),
                                            superseded: Arc::new(AtomicBool::new(false)),
                                            rx,
                                        },
                                    );
                                    CacheLookup::StaleWithBgSpawn {
                                        inventory: inv,
                                        task_id,
                                        cancel,
                                        tx,
                                        permit,
                                    }
                                } else {
                                    CacheLookup::Hit(inv)
                                }
                            } else {
                                CacheLookup::Hit(inv)
                            }
                        } else if let Some(existing) = state.inflight.get(&key) {
                            CacheLookup::JoinInflight {
                                rx: existing.rx.clone(),
                                superseded: Arc::clone(&existing.superseded),
                            }
                        } else {
                            let task_id = state.alloc_task_id();
                            let cancel = Arc::new(AgentLaneCancelToken::new());
                            let (tx, rx) = watch::channel(None);
                            state.inflight.insert(
                                key.clone(),
                                InflightRefresh {
                                    task_id,
                                    is_background: false,
                                    cancel: Arc::clone(&cancel),
                                    superseded: Arc::new(AtomicBool::new(false)),
                                    rx: rx.clone(),
                                },
                            );
                            CacheLookup::StartForeground {
                                task_id,
                                cancel,
                                tx,
                                rx,
                                superseded_cancel: None,
                            }
                        }
                    } else if let Some(existing) = state.inflight.get(&key) {
                        CacheLookup::JoinInflight {
                            rx: existing.rx.clone(),
                            superseded: Arc::clone(&existing.superseded),
                        }
                    } else {
                        let task_id = state.alloc_task_id();
                        let cancel = Arc::new(AgentLaneCancelToken::new());
                        let (tx, rx) = watch::channel(None);
                        state.inflight.insert(
                            key.clone(),
                            InflightRefresh {
                                task_id,
                                is_background: false,
                                cancel: Arc::clone(&cancel),
                                superseded: Arc::new(AtomicBool::new(false)),
                                rx: rx.clone(),
                            },
                        );
                        CacheLookup::StartForeground {
                            task_id,
                            cancel,
                            tx,
                            rx,
                            superseded_cancel: None,
                        }
                    }
                } else {
                    // Fable R1 P3-1: coalesce concurrent foreground `force_refresh` calls, but
                    // supersede an older in-flight background SWR/warm-up task so explicit refreshes
                    // never stall behind or get overwritten by stale background work.
                    if let Some(existing) = state.inflight.get(&key) {
                        if !existing.is_background {
                            CacheLookup::JoinInflight {
                                rx: existing.rx.clone(),
                                superseded: Arc::clone(&existing.superseded),
                            }
                        } else {
                            // Mark superseded BEFORE replacing `state.inflight[key]` and cancelling
                            // so any waiter waking from the cancelled bg task immediately observes
                            // `superseded == true` and sees the superseding foreground entry.
                            existing.superseded.store(true, Ordering::Release);
                            let superseded_cancel = Arc::clone(&existing.cancel);
                            let task_id = state.alloc_task_id();
                            let cancel = Arc::new(AgentLaneCancelToken::new());
                            let (tx, rx) = watch::channel(None);
                            state.inflight.insert(
                                key.clone(),
                                InflightRefresh {
                                    task_id,
                                    is_background: false,
                                    cancel: Arc::clone(&cancel),
                                    superseded: Arc::new(AtomicBool::new(false)),
                                    rx: rx.clone(),
                                },
                            );
                            CacheLookup::StartForeground {
                                task_id,
                                cancel,
                                tx,
                                rx,
                                superseded_cancel: Some(superseded_cancel),
                            }
                        }
                    } else {
                        let task_id = state.alloc_task_id();
                        let cancel = Arc::new(AgentLaneCancelToken::new());
                        let (tx, rx) = watch::channel(None);
                        state.inflight.insert(
                            key.clone(),
                            InflightRefresh {
                                task_id,
                                is_background: false,
                                cancel: Arc::clone(&cancel),
                                superseded: Arc::new(AtomicBool::new(false)),
                                rx: rx.clone(),
                            },
                        );
                        CacheLookup::StartForeground {
                            task_id,
                            cancel,
                            tx,
                            rx,
                            superseded_cancel: None,
                        }
                    }
                }
            };

            match action {
                CacheLookup::Hit(inv) => return Ok(inv),
                CacheLookup::StaleWithBgSpawn {
                    inventory,
                    task_id,
                    cancel,
                    tx,
                    permit,
                } => {
                    let loader = loader.take().expect("loader is only consumed once");
                    self.spawn_refresh_task(
                        key,
                        task_id,
                        cancel,
                        tx,
                        Some(permit),
                        move |tok| loader(true, tok),
                    );
                    return Ok(inventory);
                }
                CacheLookup::JoinInflight { mut rx, superseded } => {
                    let res = await_inflight(&mut rx).await;
                    if res.is_err() && superseded.load(Ordering::Acquire) {
                        last_err = Some(res);
                        continue;
                    }
                    return res;
                }
                CacheLookup::StartForeground {
                    task_id,
                    cancel,
                    tx,
                    mut rx,
                    superseded_cancel,
                } => {
                    if let Some(old_cancel) = superseded_cancel {
                        old_cancel.cancel();
                    }
                    let loader = loader.take().expect("loader is only consumed once");
                    self.spawn_refresh_task(key, task_id, cancel, tx, None, move |tok| {
                        loader(false, tok)
                    });
                    return await_inflight(&mut rx).await;
                }
            }
        }

        last_err.unwrap_or_else(|| {
            Err("nanostore coverage inventory refresh superseded".to_string())
        })
    }
}

async fn await_inflight(
    rx: &mut watch::Receiver<Option<InflightResult>>,
) -> Result<Arc<NanoCoverageInventory>, String> {
    let waited = rx
        .wait_for(|v| v.is_some())
        .await
        .map_err(|_| "nanostore coverage inventory refresh task terminated unexpectedly".to_string())?;
    waited
        .as_ref()
        .cloned()
        .unwrap_or_else(|| Err("nanostore coverage inventory refresh produced no result".to_string()))
}

// Carbon-33 P0-2: strictly keyed by normalized `Option<String>` tenant_id so one tenant's
// source_types/fields can never leak across tenants.
fn global_nano_coverage_cache() -> &'static Arc<NanoCoverageCache> {
    static CACHE: OnceLock<Arc<NanoCoverageCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Arc::new(NanoCoverageCache::with_config(
            NANO_COVERAGE_FRESH_TTL,
            NANO_COVERAGE_STALE_TTL,
            NANO_COVERAGE_MAX_TENANTS,
            MAX_CONCURRENT_BG_REFRESHES,
            NANO_COVERAGE_REFRESH_TIMEOUT,
        ))
    })
}

fn coverage_scan_concurrency(is_background: bool) -> usize {
    let fg = nano_spool::sizing::effective_container_cpus().clamp(2, 6);
    if is_background {
        fg.min(BG_COVERAGE_SOURCE_CONCURRENCY)
    } else {
        fg
    }
}

/// System/internal source types excluded from rule-repository coverage inventory.
pub(crate) fn is_excluded_coverage_source(source_type: &str) -> bool {
    matches!(
        source_type.trim().to_ascii_lowercase().as_str(),
        "audit" | "findings" | "signal" | "signals" | "detection_finding"
    )
}

/// Compute an overflow-safe, `last_seen`-anchored `[start, end]` lookback window for a source
/// within the 7-day coverage horizon (`NAN-6248`, Fable R1 P1-3):
/// - Active source (`last_seen >= now - 24h`): `[now - 24h, now]` (or clamped to `now + 1h`
///   for slight forward clock skew — hits hot L0/L1/L2 segments instead of scanning 7 days).
/// - Quiet source (`now - 7d <= last_seen < now - 24h`, e.g., 4 days old): 24-hour window
///   anchored at `last_seen + 1s`, clamped strictly inside `[now - 7d, now]`.
/// - Stale source (`last_seen < now - 7d`): `None` (skip scan; keep key with empty set).
/// - Missing or out-of-range `max_event_time_ms`: fall back to `[now - 7d, now]`.
pub(crate) fn coverage_scan_window(
    now: DateTime<Utc>,
    max_event_time_ms: Option<i64>,
) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let floor = now - chrono::Duration::days(COVERAGE_MAX_LOOKBACK_DAYS);
    let recent_cutoff = now - chrono::Duration::hours(COVERAGE_RECENT_WINDOW_HOURS);
    let max_end = now + chrono::Duration::hours(1);
    let Some(last_seen_ms) = max_event_time_ms else {
        return Some((floor, now));
    };
    let Some(last_seen) = DateTime::<Utc>::from_timestamp_millis(last_seen_ms) else {
        return Some((floor, now));
    };
    if last_seen < floor {
        return None;
    }
    if last_seen >= recent_cutoff {
        let end = if last_seen > now {
            last_seen
                .checked_add_signed(chrono::Duration::seconds(1))
                .map_or(max_end, |t| t.min(max_end))
        } else {
            now
        };
        let start = (end - chrono::Duration::hours(COVERAGE_RECENT_WINDOW_HOURS)).max(floor);
        return Some((start, end));
    }
    let end = last_seen
        .checked_add_signed(chrono::Duration::seconds(1))
        .map_or(now, |t| t.min(now));
    let start = (end - chrono::Duration::hours(COVERAGE_RECENT_WINDOW_HOURS)).max(floor);
    if start >= end {
        Some((floor, (floor + chrono::Duration::seconds(1)).min(now)))
    } else {
        Some((start, end))
    }
}

/// Narrow `overview.sources` to the subset relevant for a single rule's cold preview,
/// incorporating cold-tiered `class_uid` observations (`cold_classes_by_source`, Fable R1 P1-1).
///
/// Returns:
/// - `Some(targets)` when the rule specifies `requires_source_types` (matched with the same
///   case-insensitive containment predicate as `CoverageAnalyzer::check_rule_coverage_in`) OR
///   explicit `class_uid` constraints (matched against hot `observed_class_uids` UNION
///   `cold_classes_by_source`). An empty `Vec` means zero ingested sources match that predicate.
/// - `None` when the rule is completely unconstrained (neither source nor class filter).
pub(crate) fn select_preview_target_sources_with_cold_classes(
    sources: &[SourceTelemetrySummary],
    cold_classes_by_source: &HashMap<String, Vec<u32>>,
    required_source_types: &[String],
    required_class_uids: Option<&ClassUidSet>,
) -> Option<Vec<SourceTelemetrySummary>> {
    let req_sources: Vec<String> = required_source_types
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if !req_sources.is_empty() {
        let matched = sources
            .iter()
            .filter(|s| !is_excluded_coverage_source(&s.source_type))
            .filter(|s| {
                let st_lower = s.source_type.to_ascii_lowercase();
                req_sources
                    .iter()
                    .any(|req| st_lower.contains(req.as_str()) || req.contains(st_lower.as_str()))
            })
            .cloned()
            .collect();
        return Some(matched);
    }
    if let Some(class_set) = required_class_uids {
        let matched = sources
            .iter()
            .filter(|s| !is_excluded_coverage_source(&s.source_type))
            .filter(|s| {
                if s.observed_class_uids.iter().any(|&uid| class_set.matches(uid)) {
                    return true;
                }
                let st_lower = s.source_type.trim().to_ascii_lowercase();
                cold_classes_by_source
                    .get(&st_lower)
                    .is_some_and(|cold_uids| cold_uids.iter().any(|&uid| class_set.matches(uid)))
            })
            .cloned()
            .collect();
        return Some(matched);
    }
    None
}

/// Extract `(required_source_types, required_class_uids)` from a repository rule for the
/// single-rule cold preview fast path.
pub(crate) fn extract_preview_rule_hints(rule: &RepositoryRule) -> (Vec<String>, Option<ClassUidSet>) {
    let required_sources = rule.requires_source_types.clone().unwrap_or_default();
    let required_classes = if required_sources.is_empty() {
        let query = parse_npl(&rule.raw_content)
            .ok()
            .map(|npl| npl.query)
            .or_else(|| rule.converted_npl.clone());
        query.and_then(|q| {
            let now_ms = Utc::now().timestamp_millis();
            compile_core_query(&q, None, now_ms)
                .ok()
                .and_then(|compiled| compiled.plan.class_uid_set)
        })
    } else {
        None
    };
    (required_sources, required_classes)
}

#[derive(Debug)]
struct ScanSourceError {
    message: String,
    cancelled: bool,
}

struct ScanBatchOutcome {
    inventory: NanoCoverageInventory,
    attempted_scans: usize,
    failed_scans: usize,
    any_cancelled: bool,
}

async fn fetch_telemetry_overview(
    nano: &Arc<NanoOcsfBackend>,
    now: DateTime<Utc>,
    include_cold_classes: bool,
) -> Result<(TelemetryOverview, HashMap<String, Vec<u32>>), String> {
    let nano_for_overview = Arc::clone(nano);
    let cold_start = now - chrono::Duration::days(COVERAGE_MAX_LOOKBACK_DAYS);
    tokio::task::spawn_blocking(move || {
        let scope = ScopeSet::unrestricted();
        let overview = nano_for_overview.telemetry_overview(&scope, now);
        let cold_classes = if include_cold_classes {
            nano_for_overview.cold_observed_class_uids_by_source(&scope, cold_start, now)
        } else {
            HashMap::new()
        };
        (overview, cold_classes)
    })
    .await
    .map_err(|e| format!("nanostore coverage overview failed: {e}"))
}

async fn scan_sources_with_concurrency<F>(
    all_overview_sources: &[SourceTelemetrySummary],
    sources_to_scan: Vec<SourceTelemetrySummary>,
    now: DateTime<Utc>,
    concurrency: usize,
    cancel: Option<Arc<AgentLaneCancelToken>>,
    scanner: F,
) -> ScanBatchOutcome
where
    F: Fn(
            String,
            DateTime<Utc>,
            DateTime<Utc>,
        ) -> Pin<Box<dyn Future<Output = Result<HashSet<String>, ScanSourceError>> + Send>>
        + Send
        + Sync,
{
    let mut inventory: NanoCoverageInventory = HashMap::new();
    for source in all_overview_sources {
        if !is_excluded_coverage_source(&source.source_type) {
            inventory
                .entry(source.source_type.clone())
                .or_default();
        }
    }

    let tasks: Vec<(String, DateTime<Utc>, DateTime<Utc>)> = sources_to_scan
        .into_iter()
        .filter(|s| !is_excluded_coverage_source(&s.source_type))
        .filter_map(|s| {
            coverage_scan_window(now, s.max_event_time_ms)
                .map(|(start, end)| (s.source_type, start, end))
        })
        .collect();

    let attempted_scans = tasks.len();
    let scanner = &scanner;
    let cancel_ref = cancel.as_deref();
    let results: Vec<(String, Result<HashSet<String>, ScanSourceError>)> =
        futures::stream::iter(tasks)
            .map(|(source_type, start, end)| async move {
                if cancel_ref.is_some_and(AgentLaneCancelToken::is_cancelled) {
                    return (
                        source_type,
                        Err(ScanSourceError {
                            message: "cancelled".to_string(),
                            cancelled: true,
                        }),
                    );
                }
                let res = scanner(source_type.clone(), start, end).await;
                (source_type, res)
            })
            .buffer_unordered(concurrency.max(1))
            .collect()
            .await;

    let mut failed_scans = 0usize;
    let mut any_cancelled = cancel_ref.is_some_and(AgentLaneCancelToken::is_cancelled);
    for (source_type, res) in results {
        match res {
            Ok(fields) => {
                inventory.insert(source_type, fields);
            }
            Err(err) => {
                failed_scans += 1;
                if err.cancelled {
                    any_cancelled = true;
                }
                tracing::debug!(
                    source_type = %source_type,
                    error = %err.message,
                    cancelled = err.cancelled,
                    "nanostore rule coverage field scan failed for source"
                );
                inventory.entry(source_type).or_default();
            }
        }
    }

    ScanBatchOutcome {
        inventory,
        attempted_scans,
        failed_scans,
        any_cancelled,
    }
}

fn finalize_full_scan_outcome(outcome: ScanBatchOutcome) -> Result<NanoCoverageInventory, String> {
    if outcome.any_cancelled {
        return Err("nanostore coverage inventory scan cancelled".to_string());
    }
    if outcome.attempted_scans > 0 && outcome.failed_scans == outcome.attempted_scans {
        return Err(format!(
            "all {} nanostore coverage field scans failed",
            outcome.attempted_scans
        ));
    }
    Ok(outcome.inventory)
}

async fn build_full_nanostore_inventory(
    nano: Arc<NanoOcsfBackend>,
    is_background: bool,
    cancel: Arc<AgentLaneCancelToken>,
) -> Result<NanoCoverageInventory, String> {
    if cancel.is_cancelled() {
        return Err("nanostore coverage inventory scan cancelled".to_string());
    }
    let now = Utc::now();
    // Fable R2 P3-1: full refreshes scan all overview sources directly and do not need cold
    // observed class-UID lookups.
    let (overview, _) = fetch_telemetry_overview(&nano, now, false).await?;
    if cancel.is_cancelled() {
        return Err("nanostore coverage inventory scan cancelled".to_string());
    }
    let all_sources = overview.sources;
    let to_scan = all_sources.clone();
    let scope = Arc::new(ScopeSet::unrestricted());
    let concurrency = coverage_scan_concurrency(is_background);
    let cancel_scan = Arc::clone(&cancel);

    let outcome = scan_sources_with_concurrency(
        &all_sources,
        to_scan,
        now,
        concurrency,
        Some(Arc::clone(&cancel)),
        move |source_type, start, end| {
            let nano = Arc::clone(&nano);
            let scope = Arc::clone(&scope);
            let cancel_token = Arc::clone(&cancel_scan);
            Box::pin(async move {
                nano.coverage_fields_for_source_type_with_options(
                    &source_type,
                    start,
                    end,
                    &scope,
                    is_background,
                    Some(cancel_token),
                )
                .await
                .map_err(|e| ScanSourceError {
                    cancelled: matches!(e, SearchError::Cancelled),
                    message: e.to_string(),
                })
            })
        },
    )
    .await;

    finalize_full_scan_outcome(outcome)
}

/// Fast non-blocking cache probe for `preview_import`.
/// Returns fresh/stale cached inventory immediately (triggering a deduplicated background
/// refresh on `QueryLane::Background` when stale), or `None` when the tenant cache is cold.
pub(crate) fn try_get_cached_nanostore_coverage_inventory(
    nano: &Arc<NanoOcsfBackend>,
) -> Option<Arc<NanoCoverageInventory>> {
    let nano_bg = Arc::clone(nano);
    global_nano_coverage_cache().try_get_cached_or_trigger_swr(
        nano.tenant_filter(),
        move |cancel| build_full_nanostore_inventory(nano_bg, true, cancel),
    )
}

/// Build (or return cached) raw, tenant-isolated per-`source_type` field inventory from
/// `nanostore` for rule-repository coverage analysis and explicit refresh.
///
/// The cached map is per-tenant raw/unscoped (identical to ClickHouse `CoverageAnalyzer`);
/// every read applies the caller's `LiveInventoryAccess` / `ScopeSet`.
pub(crate) async fn load_nanostore_coverage_inventory(
    nano: &Arc<NanoOcsfBackend>,
    force_refresh: bool,
) -> Result<NanoCoverageInventory, ApiError> {
    let nano_loader = Arc::clone(nano);
    let inv = global_nano_coverage_cache()
        .get_or_load(nano.tenant_filter(), force_refresh, move |is_bg, cancel| {
            build_full_nanostore_inventory(nano_loader, is_bg, cancel)
        })
        .await
        .map_err(ApiError::InternalError)?;
    Ok((*inv).clone())
}

/// True when a partial cold preview inventory for a schema-matched rule (empty
/// `requires_source_types`) cannot yet prove monotonicity with the warm full cache while
/// unscanned non-excluded sources remain in `overview.sources` (Fable R1 P1-1).
///
/// Monotonicity invariant: for a schema-matched rule (`suggested_source_types.is_empty()`),
/// once at least one caller-visible scanned source has a non-empty field census AND
/// `check_rule_coverage_for_raw_fields` reports zero `missing_fields`, adding any further
/// sources from the full inventory can only union more fields and can never change the
/// verdict. In every other case where unscanned sources exist, fall back to the full
/// singleflight inventory so cold preview matches warm full-cache verdicts 100%.
fn schema_matched_preview_needs_full_fallback(
    partial: &NanoCoverageInventory,
    all_overview_sources: &[SourceTelemetrySummary],
    scanned_count: usize,
    rule: &RepositoryRule,
    access: &LiveInventoryAccess<'_>,
) -> bool {
    let profile = nanosiem_core::schema::active_profile_from_env()
        .unwrap_or_else(|_| nanosiem_core::schema::profile_for_id(nanosiem_core::schema::SchemaId::Udm));
    schema_matched_preview_needs_full_fallback_with_profile(
        profile.as_ref(),
        partial,
        all_overview_sources,
        scanned_count,
        rule,
        access,
    )
}

fn schema_matched_preview_needs_full_fallback_with_profile(
    profile: &dyn nanosiem_core::schema::SchemaProfile,
    partial: &NanoCoverageInventory,
    all_overview_sources: &[SourceTelemetrySummary],
    scanned_count: usize,
    rule: &RepositoryRule,
    access: &LiveInventoryAccess<'_>,
) -> bool {
    let non_excluded_total = all_overview_sources
        .iter()
        .filter(|s| !is_excluded_coverage_source(&s.source_type))
        .count();
    if scanned_count >= non_excluded_total {
        return false;
    }
    let has_required_fields = rule
        .requires_fields
        .as_ref()
        .is_some_and(|fields| !fields.is_empty());
    if !has_required_fields {
        return false;
    }
    let has_visible_known_census = match access {
        LiveInventoryAccess::Denied => return false,
        LiveInventoryAccess::Scoped(scope) => partial.iter().any(|(st, fields)| {
            !fields.is_empty()
                && !is_excluded_coverage_source(st)
                && !scope.deny_set().contains(&st.trim().to_ascii_lowercase())
        }),
    };
    if !has_visible_known_census {
        return true;
    }
    let coverage = nanosiem_rules::rule_repository::check_rule_coverage_for_raw_fields_with_profile(
        profile, partial, rule, access,
    );
    !coverage.missing_fields.is_empty()
}

/// Single-rule cold-cache fast path for `GET /api/rule-repositories/{id}/rules/preview/{path}`:
/// - Serves fresh/stale full cache immediately (0ms, triggering SWR if stale).
/// - On a true cold cache, reads lightweight `telemetry_overview` + cold-tier observed classes
///   (0 Parquet opens) to seed all `available_source_types`, scans ONLY sources matching
///   `required_source_types` (or hot+cold `observed_class_uids` for schema-matched rules),
///   and spawns one deduplicated background full-inventory warm-up without polluting the full
///   cache with a partial map.
/// - For schema-matched rules (`required_source_types.is_empty()`), verifies that `rule`'s
///   `requires_fields` are satisfied by the targeted scan; if any required field still appears
///   missing and unscanned sources exist, falls back to the full singleflight inventory build
///   so cold preview never falsely reports missing fields relative to a warm full cache.
pub(crate) async fn load_nanostore_coverage_inventory_for_preview(
    nano: &Arc<NanoOcsfBackend>,
    rule: &RepositoryRule,
    required_source_types: &[String],
    required_class_uids: Option<&ClassUidSet>,
    access: &LiveInventoryAccess<'_>,
) -> Result<NanoCoverageInventory, ApiError> {
    if let Some(cached) = try_get_cached_nanostore_coverage_inventory(nano) {
        return Ok((*cached).clone());
    }

    let now = Utc::now();
    let include_cold_classes = required_source_types.iter().all(|s| s.trim().is_empty())
        && required_class_uids.is_some();
    let (overview, cold_classes) = fetch_telemetry_overview(nano, now, include_cold_classes)
        .await
        .map_err(ApiError::InternalError)?;

    let Some(targets) = select_preview_target_sources_with_cold_classes(
        &overview.sources,
        &cold_classes,
        required_source_types,
        required_class_uids,
    ) else {
        // Completely unconstrained rule on cold boot: fall back to the fast singleflight
        // full-inventory build so every source's fields are discovered cleanly.
        return load_nanostore_coverage_inventory(nano, false).await;
    };

    // Kick off one deduplicated background full-inventory warm-up for subsequent clicks and
    // `GET /api/rule-repositories/coverage`.
    let nano_bg = Arc::clone(nano);
    global_nano_coverage_cache().trigger_background_warmup(nano.tenant_filter(), move |cancel| {
        build_full_nanostore_inventory(nano_bg, true, cancel)
    });

    let target_count = targets.len();
    let scope = Arc::new(ScopeSet::unrestricted());
    let nano_scan = Arc::clone(nano);
    let concurrency = coverage_scan_concurrency(false);
    let outcome = scan_sources_with_concurrency(
        &overview.sources,
        targets,
        now,
        concurrency,
        None,
        move |source_type, start, end| {
            let nano = Arc::clone(&nano_scan);
            let scope = Arc::clone(&scope);
            Box::pin(async move {
                nano.coverage_fields_for_source_type_with_options(
                    &source_type,
                    start,
                    end,
                    &scope,
                    false,
                    None,
                )
                .await
                .map_err(|e| ScanSourceError {
                    cancelled: matches!(e, SearchError::Cancelled),
                    message: e.to_string(),
                })
            })
        },
    )
    .await;

    // Fable R1 P1-1: for schema-matched rules (`requires_source_types` empty), verify that
    // the targeted class scan satisfied every required field. If any field still appears missing
    // while unscanned sources remain, coalesce onto the full singleflight inventory so cold
    // preview matches warm full-cache verdicts without false-missing fields.
    if required_source_types.is_empty()
        && schema_matched_preview_needs_full_fallback(
            &outcome.inventory,
            &overview.sources,
            target_count,
            rule,
            access,
        )
    {
        return load_nanostore_coverage_inventory(nano, false).await;
    }

    Ok(outcome.inventory)
}

/// Re-prefix `DynamicFieldBucket::Spill` names with `"unmapped."` so
/// `CoverageAnalyzer::set_available_fields_from_field_names` matches canonical
/// OCSF `unmapped.*` paths in detection rules instead of flagging them missing.
#[cfg(test)]
pub(crate) fn normalize_coverage_bucket_field(bucket: DynamicFieldBucket, name: String) -> String {
    match bucket {
        DynamicFieldBucket::Spill => {
            if name.starts_with("unmapped.") {
                name
            } else {
                format!("unmapped.{name}")
            }
        }
        DynamicFieldBucket::Extended => name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::schema::OcsfProfile;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Notify;

    fn sample_inventory(source: &str, field: &str) -> NanoCoverageInventory {
        let mut fields = HashSet::new();
        fields.insert(field.to_string());
        let mut map = HashMap::new();
        map.insert(source.to_string(), fields);
        map
    }

    fn summary(
        source_type: &str,
        max_event_time_ms: Option<i64>,
        observed_class_uids: Vec<u32>,
    ) -> SourceTelemetrySummary {
        SourceTelemetrySummary {
            source_type: source_type.to_string(),
            total_events: 100,
            events_last_24h: 10,
            events_prior_24h: 10,
            events_last_hour: 1,
            typed_ocsf_events_last_24h: 10,
            unclassified_events_last_24h: 0,
            typed_ocsf_events_last_hour: 1,
            unclassified_events_last_hour: 0,
            observed_class_uids,
            estimated_raw_bytes: 1024,
            segment_count: 1,
            min_event_time_ms: max_event_time_ms,
            max_event_time_ms,
        }
    }

    fn make_rule(requires_fields: &[&str], requires_source_types: &[&str]) -> RepositoryRule {
        let now = Utc::now();
        RepositoryRule {
            id: uuid::Uuid::now_v7(),
            repository_id: uuid::Uuid::now_v7(),
            file_path: "ocsf/test.yml".to_string(),
            file_sha: None,
            raw_content: String::new(),
            title: Some("Test Rule".to_string()),
            description: None,
            severity: Some("high".to_string()),
            mitre_tactics: None,
            mitre_techniques: None,
            tags: None,
            requires_fields: (!requires_fields.is_empty())
                .then(|| requires_fields.iter().map(|s| (*s).to_string()).collect()),
            requires_source_types: (!requires_source_types.is_empty())
                .then(|| requires_source_types.iter().map(|s| (*s).to_string()).collect()),
            conversion_status: "converted".to_string(),
            converted_npl: None,
            conversion_confidence: None,
            conversion_warnings: None,
            conversion_field_mappings: None,
            coverage_status: None,
            coverage_missing_fields: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn spill_bucket_fields_are_reprefixed_with_unmapped() {
        assert_eq!(
            normalize_coverage_bucket_field(DynamicFieldBucket::Spill, "EventID".to_string()),
            "unmapped.EventID"
        );
        assert_eq!(
            normalize_coverage_bucket_field(
                DynamicFieldBucket::Spill,
                "unmapped.EventID".to_string()
            ),
            "unmapped.EventID"
        );
        assert_eq!(
            normalize_coverage_bucket_field(
                DynamicFieldBucket::Extended,
                "process.cmd_line".to_string()
            ),
            "process.cmd_line"
        );
    }

    #[test]
    fn last_seen_anchored_window_selection_handles_active_quiet_stale_overflow_and_clock_skew() {
        let now = DateTime::parse_from_rfc3339("2026-12-27T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let floor = now - chrono::Duration::days(COVERAGE_MAX_LOOKBACK_DAYS);

        // 1. Active source (last_seen 10m ago) -> short 24h recent window [now - 24h, now].
        let active_ts = (now - chrono::Duration::minutes(10)).timestamp_millis();
        let (s, e) = coverage_scan_window(now, Some(active_ts)).expect("active window");
        assert_eq!(s, now - chrono::Duration::hours(24));
        assert_eq!(e, now);

        // 2. Quiet source 4 days old -> 24h window anchored around last_seen strictly within 7d.
        let quiet_4d = now - chrono::Duration::days(4);
        let (s, e) =
            coverage_scan_window(now, Some(quiet_4d.timestamp_millis())).expect("4d quiet window");
        assert_eq!(e, quiet_4d + chrono::Duration::seconds(1));
        assert_eq!(s, e - chrono::Duration::hours(24));
        assert!(s >= floor && e <= now);
        assert!(quiet_4d >= s && quiet_4d <= e);

        // 3. Quiet source 6.5 days old -> start clamped cleanly to 7d floor.
        let quiet_6_5d = now - chrono::Duration::hours(6 * 24 + 12);
        let (s, e) = coverage_scan_window(now, Some(quiet_6_5d.timestamp_millis()))
            .expect("6.5d quiet window");
        assert_eq!(s, floor);
        assert_eq!(e, quiet_6_5d + chrono::Duration::seconds(1));

        // 4. Stale source (>7d old) -> skipped (None).
        let stale_10d = (now - chrono::Duration::days(10)).timestamp_millis();
        assert!(coverage_scan_window(now, Some(stale_10d)).is_none());

        // 5. Missing max_event_time_ms -> 7d fallback.
        let (s, e) = coverage_scan_window(now, None).expect("fallback window");
        assert_eq!(s, floor);
        assert_eq!(e, now);

        // 6. Fable R1 P1-3 extreme / overflow / clock-skew inputs must NEVER panic!
        let (s, e) = coverage_scan_window(now, Some(DateTime::<Utc>::MAX_UTC.timestamp_millis()))
            .expect("MAX_UTC must clamp cleanly");
        assert_eq!(e, now + chrono::Duration::hours(1));
        assert!(s < e);

        let (s, e) = coverage_scan_window(now, Some(i64::MAX)).expect("i64::MAX fallback");
        assert_eq!((s, e), (floor, now));

        let (s, e) = coverage_scan_window(now, Some(i64::MIN)).expect("i64::MIN fallback");
        assert_eq!((s, e), (floor, now));

        assert!(coverage_scan_window(now, Some(0)).is_none());
        assert!(coverage_scan_window(now, Some(-1000)).is_none());

        let skewed = (now + chrono::Duration::hours(2)).timestamp_millis();
        let (s, e) = coverage_scan_window(now, Some(skewed)).expect("clock skew window");
        assert_eq!(e, now + chrono::Duration::hours(1));
        assert_eq!(s, now - chrono::Duration::hours(23));
    }

    #[tokio::test]
    async fn fresh_cache_hit_invokes_loader_once() {
        let cache = Arc::new(NanoCoverageCache::with_config(
            Duration::from_secs(60),
            Duration::from_secs(120),
            64,
            2,
            Duration::from_secs(5),
        ));
        let calls = Arc::new(AtomicUsize::new(0));

        let c1 = Arc::clone(&calls);
        let first = cache
            .get_or_load(Some("tenant-a"), false, move |is_bg, _| async move {
                assert!(!is_bg);
                c1.fetch_add(1, Ordering::SeqCst);
                Ok(sample_inventory("windows_sysmon", "process.cmd_line"))
            })
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Fable R1 P3-2: normalized tenant key (`" Tenant-A "`) hits the exact same fresh entry!
        let c2 = Arc::clone(&calls);
        let second = cache
            .get_or_load(Some(" Tenant-A "), false, move |_, _| async move {
                c2.fetch_add(1, Ordering::SeqCst);
                Ok(sample_inventory("windows_sysmon", "should_not_run"))
            })
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(*first, *second);
        assert!(second["windows_sysmon"].contains("process.cmd_line"));
    }

    #[tokio::test]
    async fn stale_while_revalidate_serves_stale_immediately_and_dedups_background_refresh() {
        let cache = Arc::new(NanoCoverageCache::with_config(
            Duration::from_millis(25),
            Duration::from_secs(60),
            64,
            2,
            Duration::from_secs(5),
        ));

        cache
            .get_or_load(Some("tenant-a"), false, |_, _| async {
                Ok(sample_inventory("okta", "v1"))
            })
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(40)).await;

        let bg_calls = Arc::new(AtomicUsize::new(0));
        let saw_bg_flag = Arc::new(AtomicBool::new(false));
        let gate = Arc::new(Notify::new());
        let started = Arc::new(Notify::new());

        let bg1 = Arc::clone(&bg_calls);
        let saw_bg1 = Arc::clone(&saw_bg_flag);
        let gate1 = Arc::clone(&gate);
        let started1 = Arc::clone(&started);
        let r1 = cache
            .get_or_load(Some("tenant-a"), false, move |is_bg, _| async move {
                saw_bg1.store(is_bg, Ordering::SeqCst);
                bg1.fetch_add(1, Ordering::SeqCst);
                started1.notify_one();
                gate1.notified().await;
                Ok(sample_inventory("okta", "v2"))
            })
            .await
            .unwrap();
        assert!(r1["okta"].contains("v1"));

        started.notified().await;
        assert!(
            saw_bg_flag.load(Ordering::SeqCst),
            "SWR refresh must run with is_background = true (QueryLane::Background)"
        );

        let bg2 = Arc::clone(&bg_calls);
        let r2 = cache
            .get_or_load(Some("tenant-a"), false, move |_, _| async move {
                bg2.fetch_add(1, Ordering::SeqCst);
                Ok(sample_inventory("okta", "v3_dup"))
            })
            .await
            .unwrap();
        assert!(r2["okta"].contains("v1"));
        assert_eq!(bg_calls.load(Ordering::SeqCst), 1);

        gate.notify_waiters();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let cur = cache
                .get_or_load(Some("tenant-a"), false, |_, _| async {
                    panic!("fresh entry should not invoke loader")
                })
                .await
                .unwrap();
            if cur["okta"].contains("v2") {
                break;
            }
            assert!(Instant::now() < deadline, "background refresh did not land");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn cold_cache_singleflight_deduplicates_concurrent_callers() {
        let cache = Arc::new(NanoCoverageCache::with_config(
            Duration::from_secs(60),
            Duration::from_secs(120),
            64,
            2,
            Duration::from_secs(5),
        ));
        let calls = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());

        let c_a = Arc::clone(&cache);
        let calls_a = Arc::clone(&calls);
        let started_a = Arc::clone(&started);
        let release_a = Arc::clone(&release);
        let t1 = tokio::spawn(async move {
            c_a.get_or_load(Some("tenant-a"), false, move |_, _| async move {
                calls_a.fetch_add(1, Ordering::SeqCst);
                started_a.notify_one();
                release_a.notified().await;
                Ok(sample_inventory("zeek", "query.hostname"))
            })
            .await
        });

        started.notified().await;

        let c_b = Arc::clone(&cache);
        let calls_b = Arc::clone(&calls);
        let t2 = tokio::spawn(async move {
            c_b.get_or_load(Some("tenant-a"), false, move |_, _| async move {
                calls_b.fetch_add(1, Ordering::SeqCst);
                Ok(sample_inventory("zeek", "duplicate"))
            })
            .await
        });

        tokio::time::sleep(Duration::from_millis(20)).await;
        release.notify_waiters();

        let (r1, r2) = tokio::join!(t1, t2);
        let inv1 = r1.unwrap().unwrap();
        let inv2 = r2.unwrap().unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(*inv1, *inv2);
        assert!(inv1["zeek"].contains("query.hostname"));
    }

    #[tokio::test]
    async fn cache_and_singleflight_strictly_isolate_tenants() {
        let cache = Arc::new(NanoCoverageCache::with_config(
            Duration::from_secs(60),
            Duration::from_secs(120),
            64,
            2,
            Duration::from_secs(5),
        ));

        let inv_a = cache
            .get_or_load(Some("tenant-a"), false, |_, _| async {
                Ok(sample_inventory("source_a", "field_a"))
            })
            .await
            .unwrap();
        let inv_b = cache
            .get_or_load(Some("tenant-b"), false, |_, _| async {
                Ok(sample_inventory("source_b", "field_b"))
            })
            .await
            .unwrap();
        let inv_none = cache
            .get_or_load(None, false, |_, _| async {
                Ok(sample_inventory("source_default", "field_default"))
            })
            .await
            .unwrap();
        // Whitespace-only tenant normalizes to `None`.
        let inv_blank = cache
            .get_or_load(Some("   "), false, |_, _| async {
                panic!("blank tenant must hit None cache entry")
            })
            .await
            .unwrap();

        assert!(inv_a.contains_key("source_a") && !inv_a.contains_key("source_b"));
        assert!(inv_b.contains_key("source_b") && !inv_b.contains_key("source_a"));
        assert!(inv_none.contains_key("source_default") && !inv_none.contains_key("source_a"));
        assert_eq!(*inv_none, *inv_blank);
    }

    #[tokio::test]
    async fn force_refresh_supersedes_inflight_bg_refresh_and_prevents_stale_overwrite() {
        let cache = Arc::new(NanoCoverageCache::with_config(
            Duration::from_millis(25),
            Duration::from_secs(60),
            64,
            2,
            Duration::from_secs(5),
        ));

        cache
            .get_or_load(Some("tenant-a"), false, |_, _| async {
                Ok(sample_inventory("okta", "v1"))
            })
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(40)).await;

        let bg_started = Arc::new(Notify::new());
        let bg_release = Arc::new(Notify::new());
        let bg_cancelled = Arc::new(AtomicBool::new(false));
        let s1 = Arc::clone(&bg_started);
        let r1 = Arc::clone(&bg_release);
        let c1 = Arc::clone(&bg_cancelled);

        // Start a slow background SWR refresh.
        let stale = cache
            .get_or_load(Some("tenant-a"), false, move |is_bg, tok| async move {
                assert!(is_bg);
                s1.notify_one();
                r1.notified().await;
                c1.store(tok.is_cancelled(), Ordering::SeqCst);
                Ok(sample_inventory("okta", "stale_bg_v2"))
            })
            .await
            .unwrap();
        assert!(stale["okta"].contains("v1"));
        bg_started.notified().await;

        // Fable R1 P3-1: explicit `force_refresh = true` supersedes the background task!
        let forced = cache
            .get_or_load(Some("tenant-a"), true, |is_bg, _| async move {
                assert!(!is_bg);
                Ok(sample_inventory("okta", "forced_v3"))
            })
            .await
            .unwrap();
        assert!(forced["okta"].contains("forced_v3"));

        // Release the older superseded background task and confirm it saw cancellation AND
        // did NOT overwrite `forced_v3`.
        bg_release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(
            bg_cancelled.load(Ordering::SeqCst),
            "superseded background refresh must receive cooperative cancel"
        );
        let after = cache
            .get_or_load(Some("tenant-a"), false, |_, _| async {
                panic!("fresh forced_v3 must remain cached")
            })
            .await
            .unwrap();
        assert!(after["okta"].contains("forced_v3"));
    }

    #[tokio::test]
    async fn foreground_waiter_joined_to_superseded_bg_warmup_coalesces_onto_forced_refresh() {
        let cache = Arc::new(NanoCoverageCache::with_config(
            Duration::from_secs(60),
            Duration::from_secs(120),
            64,
            2,
            Duration::from_secs(5),
        ));

        let bg_started = Arc::new(Notify::new());
        let bg_release = Arc::new(Notify::new());
        let bg_started_c = Arc::clone(&bg_started);
        let bg_release_c = Arc::clone(&bg_release);

        // 1. Start a slow background warm-up on a cold tenant cache.
        assert!(cache.trigger_background_warmup(Some("tenant-a"), move |tok| async move {
            bg_started_c.notify_one();
            bg_release_c.notified().await;
            if tok.is_cancelled() {
                Err("nanostore coverage inventory scan cancelled".to_string())
            } else {
                Ok(sample_inventory("okta", "bg_v1"))
            }
        }));
        bg_started.notified().await;

        // 2. A foreground `get_or_load(..., false)` caller joins the in-flight bg warm-up.
        let joined_loader_calls = Arc::new(AtomicUsize::new(0));
        let joined_loader_calls_c = Arc::clone(&joined_loader_calls);
        let cache_joined = Arc::clone(&cache);
        let joined_handle = tokio::spawn(async move {
            cache_joined
                .get_or_load(Some("tenant-a"), false, move |_, _| async move {
                    joined_loader_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(sample_inventory("okta", "unexpected_joined_loader"))
                })
                .await
        });

        // Allow `joined_handle` to park on the background warm-up's watch receiver.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!joined_handle.is_finished());

        // 3. Concurrent `force_refresh = true` supersedes & cancels the bg warm-up, while
        //    staying in-flight long enough for `joined_handle` to wake from the cancelled bg
        //    task and seamlessly join the superseding forced refresh.
        let force_started = Arc::new(Notify::new());
        let force_release = Arc::new(Notify::new());
        let force_started_c = Arc::clone(&force_started);
        let force_release_c = Arc::clone(&force_release);
        let cache_forced = Arc::clone(&cache);
        let forced_handle = tokio::spawn(async move {
            cache_forced
                .get_or_load(Some("tenant-a"), true, move |is_bg, _| async move {
                    assert!(!is_bg);
                    force_started_c.notify_one();
                    force_release_c.notified().await;
                    Ok(sample_inventory("okta", "forced_v2"))
                })
                .await
        });

        force_started.notified().await;

        // Release the cancelled bg task first so `joined_handle` wakes with `Err` while
        // `forced_handle` is still running, proving it retries and joins `forced_handle`
        // rather than returning HTTP 500 / cancelled error.
        bg_release.notify_waiters();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !joined_handle.is_finished(),
            "joined caller must retry onto the still-running superseding forced refresh instead of returning cancelled error"
        );

        force_release.notify_waiters();

        let (forced_res, joined_res) = tokio::join!(forced_handle, joined_handle);
        let forced_inv = forced_res.unwrap().expect("forced refresh must succeed");
        let joined_inv = joined_res
            .unwrap()
            .expect("foreground waiter joined onto superseded bg warmup must succeed with forced result");
        assert!(forced_inv["okta"].contains("forced_v2"));
        assert!(joined_inv["okta"].contains("forced_v2"));
        assert_eq!(
            joined_loader_calls.load(Ordering::SeqCst),
            0,
            "joined waiter must coalesce onto superseding forced refresh without invoking its own loader"
        );
    }

    #[tokio::test]
    async fn single_rule_cold_preview_targets_sources_cold_classes_and_checks_schema_satisfaction() {
        let now = Utc::now();
        let active_ms = Some((now - chrono::Duration::minutes(5)).timestamp_millis());
        let overview_sources = vec![
            summary("windows_sysmon", active_ms, vec![1007]),
            summary("aws_cloudtrail", active_ms, vec![6003]),
            summary("beta_cold", active_ms, vec![]), // class 4001 aged to cold Parquet
            summary("audit", active_ms, vec![6003]), // excluded internal source
            summary("detection_finding", active_ms, vec![2004]), // excluded internal source
        ];
        let mut cold_classes = HashMap::new();
        cold_classes.insert("beta_cold".to_string(), vec![4001u32]);

        // 1. Source-scoped rule targeting `windows_sysmon`.
        let targets = select_preview_target_sources_with_cold_classes(
            &overview_sources,
            &cold_classes,
            &["windows_sysmon".to_string()],
            None,
        )
        .expect("targeted preview");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].source_type, "windows_sysmon");

        let scanned = Arc::new(Mutex::new(Vec::<String>::new()));
        let scanned_c = Arc::clone(&scanned);
        let outcome = scan_sources_with_concurrency(
            &overview_sources,
            targets,
            now,
            2,
            None,
            move |source_type, _start, _end| {
                let scanned = Arc::clone(&scanned_c);
                Box::pin(async move {
                    scanned.lock().unwrap().push(source_type);
                    let mut f = HashSet::new();
                    f.insert("process.cmd_line".to_string());
                    Ok(f)
                })
            },
        )
        .await;
        let inv = outcome.inventory;
        assert_eq!(*scanned.lock().unwrap(), vec!["windows_sysmon".to_string()]);
        assert!(inv["windows_sysmon"].contains("process.cmd_line"));
        assert!(inv.contains_key("aws_cloudtrail") && inv["aws_cloudtrail"].is_empty());
        assert!(inv.contains_key("beta_cold") && inv["beta_cold"].is_empty());
        assert!(!inv.contains_key("audit"));
        assert!(!inv.contains_key("detection_finding"));

        // 2. Fable R1 P1-1: schema-matched rule with `class_uid=4001` picks up `beta_cold` via
        //    `cold_classes_by_source` even though hot `observed_class_uids` is empty!
        let class_4001 = ClassUidSet::from_single(4001);
        let cold_targets = select_preview_target_sources_with_cold_classes(
            &overview_sources,
            &cold_classes,
            &[],
            Some(&class_4001),
        )
        .expect("cold class-targeted preview");
        assert_eq!(cold_targets.len(), 1);
        assert_eq!(cold_targets[0].source_type, "beta_cold");

        // 3. Fable R1 P1-1 satisfaction check:
        //    - When targeted scan satisfies every required field -> NO fallback needed (instant fast path!).
        //    - When a cross-class shared field is missing from targeted scan while unscanned
        //      sources exist -> fallback returns `true` so full inventory runs!
        let scope = ScopeSet::unrestricted();
        let access = LiveInventoryAccess::Scoped(&scope);
        let profile = OcsfProfile::new();

        let satisfied_rule = make_rule(&["process.cmd_line"], &[]);
        assert!(
            !schema_matched_preview_needs_full_fallback_with_profile(
                &profile,
                &inv,
                &overview_sources,
                1, // only 1 of 3 sources scanned, yet all required fields are already satisfied!
                &satisfied_rule,
                &access,
            ),
            "fast path must return immediately without full fallback when targets already satisfy requires_fields"
        );

        let cross_class_rule = make_rule(&["process.cmd_line", "api.operation"], &[]);
        assert!(
            schema_matched_preview_needs_full_fallback_with_profile(
                &profile,
                &inv,
                &overview_sources,
                1, // unscanned sources remain and `api.operation` is missing from `inv`
                &cross_class_rule,
                &access,
            ),
            "must fall back to full inventory when required field is missing and unscanned sources remain"
        );
        // If zero sources had a known census yet unscanned sources remain, must also fall back.
        let empty_partial: NanoCoverageInventory = overview_sources
            .iter()
            .filter(|s| !is_excluded_coverage_source(&s.source_type))
            .map(|s| (s.source_type.clone(), HashSet::new()))
            .collect();
        assert!(schema_matched_preview_needs_full_fallback_with_profile(
            &profile,
            &empty_partial,
            &overview_sources,
            0,
            &satisfied_rule,
            &access,
        ));
        assert!(!schema_matched_preview_needs_full_fallback_with_profile(
            &profile,
            &inv,
            &overview_sources,
            3, // all 3 non-excluded overview sources already scanned
            &cross_class_rule,
            &access,
        ));

        // 4. Completely unconstrained rule returns `None` (full inventory fallback).
        assert!(
            select_preview_target_sources_with_cold_classes(&overview_sources, &cold_classes, &[], None)
                .is_none()
        );
    }

    #[tokio::test]
    async fn total_scan_failure_and_timeout_preserve_healthy_stale_cache_and_cancel_workers() {
        let now = Utc::now();
        let active_ms = Some((now - chrono::Duration::minutes(5)).timestamp_millis());
        let sources = vec![
            summary("windows_sysmon", active_ms, vec![1007]),
            summary("okta", active_ms, vec![3002]),
        ];

        // 1. Fable R1 P1-4: total scan failure must return Err from `finalize_full_scan_outcome`
        //    so a healthy stale cache entry is NEVER overwritten with empty field sets!
        let all_failed = scan_sources_with_concurrency(
            &sources,
            sources.clone(),
            now,
            2,
            None,
            |_, _, _| {
                Box::pin(async {
                    Err(ScanSourceError {
                        message: "backend overloaded".to_string(),
                        cancelled: false,
                    })
                })
            },
        )
        .await;
        assert!(finalize_full_scan_outcome(all_failed).is_err());

        // Partial cancellation must also fail closed and preserve stale cache.
        let cancelled = scan_sources_with_concurrency(
            &sources,
            sources.clone(),
            now,
            2,
            None,
            |src, _, _| {
                Box::pin(async move {
                    if src == "okta" {
                        Err(ScanSourceError {
                            message: "cancelled".to_string(),
                            cancelled: true,
                        })
                    } else {
                        Ok(HashSet::from(["process.cmd_line".to_string()]))
                    }
                })
            },
        )
        .await;
        assert!(finalize_full_scan_outcome(cancelled).is_err());

        // 2. Verify SWR preserves healthy `v1` when bg refresh hits total failure OR timeout!
        let cache = Arc::new(NanoCoverageCache::with_config(
            Duration::from_millis(25),
            Duration::from_secs(60),
            64,
            1,
            Duration::from_millis(60), // short timeout to exercise P2-2 timeout + cancel
        ));
        cache
            .get_or_load(Some("tenant-err"), false, |_, _| async {
                Ok(sample_inventory("okta", "v1"))
            })
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(40)).await;

        let captured_tok: Arc<Mutex<Option<Arc<AgentLaneCancelToken>>>> = Arc::new(Mutex::new(None));
        let captured_tok_c = Arc::clone(&captured_tok);
        let stale = cache
            .get_or_load(Some("tenant-err"), false, move |_, tok| async move {
                *captured_tok_c.lock().unwrap() = Some(Arc::clone(&tok));
                // Sleep past the 60ms timeout; timeout handler must cancel `tok`.
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok(sample_inventory("okta", "too_late"))
            })
            .await
            .unwrap();
        assert!(stale["okta"].contains("v1"));

        // Wait for the 60ms timeout to fire, cancel `tok`, and release `inflight` + `bg_semaphore`.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(
            captured_tok
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|t| t.is_cancelled()),
            "timed-out refresh must cancel its AgentLaneCancelToken to abort spawn_blocking workers"
        );

        // Stale cache must STILL hold `v1` and accept a fresh retry cleanly!
        let stale_again = cache
            .get_or_load(Some("tenant-err"), false, |_, _| async {
                Ok(sample_inventory("okta", "v2"))
            })
            .await
            .unwrap();
        assert!(stale_again["okta"].contains("v1"));

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let cur = cache
                .get_or_load(Some("tenant-err"), false, |_, _| async {
                    Ok(sample_inventory("okta", "unexpected"))
                })
                .await
                .unwrap();
            if cur["okta"].contains("v2") {
                break;
            }
            assert!(Instant::now() < deadline, "recovery after timeout did not land");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn cache_enforces_max_tenant_bound_and_background_refresh_concurrency_cap() {
        let cache = Arc::new(NanoCoverageCache::with_config(
            Duration::from_secs(60),
            Duration::from_secs(120),
            2,
            1,
            Duration::from_secs(5),
        ));

        for t in ["t1", "t2", "t3"] {
            cache
                .get_or_load(Some(t), false, move |_, _| async move {
                    Ok(sample_inventory(t, "f"))
                })
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        {
            let state = cache.lock_state();
            assert_eq!(state.entries.len(), 2, "tenant cache must stay bounded");
            assert!(!state.entries.contains_key(&Some("t1".into())));
            assert!(state.entries.contains_key(&Some("t2".into())));
            assert!(state.entries.contains_key(&Some("t3".into())));
        }

        let release = Arc::new(Notify::new());
        let release_c = Arc::clone(&release);
        let started = Arc::new(Notify::new());
        let started_c = Arc::clone(&started);
        assert!(cache.trigger_background_warmup(Some("bg1"), move |_| async move {
            started_c.notify_one();
            release_c.notified().await;
            Ok(sample_inventory("bg1", "f"))
        }));
        started.notified().await;
        assert!(
            !cache.trigger_background_warmup(Some("bg2"), |_| async {
                Ok(sample_inventory("bg2", "f"))
            }),
            "second concurrent bg warmup must be shed when bg_semaphore permits are exhausted"
        );
        release.notify_waiters();
    }
}
