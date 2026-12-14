// SPDX-License-Identifier: AGPL-3.0-or-later
//! In-process, single-flight cache for the metric catalog (NAN-4098).
//!
//! The Metrics explorer loads the catalog on every visit, and several panels
//! (plus the monitor dialog) ask for it at once. Each entry is reused for
//! [`CATALOG_TTL`]; concurrent misses for one key share a single ClickHouse
//! scan instead of each running it. A failed refresh serves the last good
//! entry (stale-but-serving) rather than failing the dropdown. Process-local:
//! the shared Valkey result cache still fronts it across replicas.
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Build the process-local single-flight cache key for the metric catalog, isolating
/// `nanostore` data directories from ClickHouse and from each other (NAN-6022).
///
/// Legacy wrapper scoped to `"default"`; multi-tenant callers MUST use
/// [`catalog_cache_key_for_tenant`] (W10-P0-2).
pub fn catalog_cache_key(
    nano_data_dir: Option<&std::path::Path>,
    service: Option<&str>,
    window_hours: u32,
) -> String {
    catalog_cache_key_for_tenant(nano_data_dir, "default", service, window_hours)
}

/// Build a tenant-isolated process-local single-flight cache key for the metric catalog
/// (W10-P0-2): distinct tenants NEVER share a `METRIC_CATALOG` entry.
pub fn catalog_cache_key_for_tenant(
    nano_data_dir: Option<&std::path::Path>,
    tenant_id: &str,
    service: Option<&str>,
    window_hours: u32,
) -> String {
    let tenant = tenant_id.trim();
    let eff_tenant = if tenant.is_empty() { "default" } else { tenant };
    let svc = service.unwrap_or("");
    match nano_data_dir {
        Some(dir) => format!(
            "nano:{}\u{1f}{eff_tenant}\u{1f}{svc}\u{1f}{window_hours}",
            dir.display()
        ),
        None => format!("{eff_tenant}\u{1f}{svc}\u{1f}{window_hours}"),
    }
}

/// How long one catalog entry is served before a refresh.
pub const CATALOG_TTL: Duration = Duration::from_secs(60);
/// Bound on distinct keys (service filter × window) kept in memory.
const MAX_KEYS: usize = 256;

struct Entry<T> {
    fetched_at: Instant,
    last_access_seq: u64,
    value: Arc<T>,
}

pub struct SingleFlightCache<T> {
    ttl: Duration,
    access_clock: AtomicU64,
    entries: Mutex<HashMap<String, Entry<T>>>,
    flights: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl<T> SingleFlightCache<T> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            access_clock: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
        }
    }

    #[inline]
    fn next_seq(&self) -> u64 {
        self.access_clock.fetch_add(1, AtomicOrdering::Relaxed)
    }

    fn fresh_arc(&self, key: &str) -> Option<Arc<T>> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = entries.get_mut(key)?;
        if entry.fetched_at.elapsed() < self.ttl {
            entry.last_access_seq = self.next_seq();
            Some(Arc::clone(&entry.value))
        } else {
            None
        }
    }

    fn stale_arc(&self, key: &str) -> Option<Arc<T>> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = entries.get_mut(key)?;
        entry.last_access_seq = self.next_seq();
        Some(Arc::clone(&entry.value))
    }

    fn store_arc(&self, key: &str, value: Arc<T>) {
        let now = Instant::now();
        let seq = self.next_seq();
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= MAX_KEYS && !entries.contains_key(key) {
            // Keys are user-chosen (service filter × tenant × window): evict the single LRU entry.
            if let Some(lru_key) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_access_seq)
                .map(|(k, _)| k.clone())
            {
                entries.remove(&lru_key);
            }
        }
        entries.insert(
            key.to_owned(),
            Entry {
                fetched_at: now,
                last_access_seq: seq,
                value,
            },
        );
    }

    fn flight(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut flights = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        if flights.len() >= MAX_KEYS && !flights.contains_key(key) {
            // Only idle locks (no waiter or holder besides the map) are dropped.
            flights.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        flights.entry(key.to_owned()).or_default().clone()
    }

    /// Return a fresh cached `Arc<T>` snapshot without cloning the underlying payload.
    pub fn get_fresh_arc(&self, key: &str) -> Option<Arc<T>> {
        self.fresh_arc(key)
    }

    /// Return the last known cached `Arc<T>` snapshot even if expired (stale-while-error).
    pub fn get_stale_arc(&self, key: &str) -> Option<Arc<T>> {
        self.stale_arc(key)
    }

    /// Directly store an `Arc<T>` snapshot under `key`.
    pub fn insert_arc(&self, key: &str, value: Arc<T>) {
        self.store_arc(key, value);
    }

    /// Remove a single cached entry if present.
    pub fn invalidate(&self, key: &str) -> bool {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.remove(key).is_some()
    }

    /// Number of currently cached snapshots.
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Returns `true` when no snapshots are cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Serve `key` from the cache as a zero-clone `Arc<T>` snapshot, or run `load` once
    /// for all concurrent callers. `bypass` skips the fresh entry (an explicit refresh)
    /// but still joins an in-flight load. Returns `(Arc<T>, from_cache)`.
    pub async fn get_or_load_arc<E, F, Fut>(
        &self,
        key: &str,
        bypass: bool,
        load: F,
    ) -> Result<(Arc<T>, bool), E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        if !bypass {
            if let Some(value) = self.fresh_arc(key) {
                return Ok((value, true));
            }
        }
        let flight = self.flight(key);
        let started = Instant::now();
        let _guard = flight.lock().await;
        // Another caller refreshed while we waited: reuse its Arc snapshot with zero cloning.
        {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = entries.get_mut(key) {
                if entry.fetched_at >= started || (!bypass && entry.fetched_at.elapsed() < self.ttl)
                {
                    entry.last_access_seq = self.next_seq();
                    return Ok((Arc::clone(&entry.value), true));
                }
            }
        }
        match load().await {
            Ok(value) => {
                let shared = Arc::new(value);
                self.store_arc(key, Arc::clone(&shared));
                Ok((shared, false))
            }
            Err(error) => match self.stale_arc(key) {
                Some(value) => {
                    tracing::warn!(
                        key,
                        "metric catalog refresh failed; serving the last good catalog"
                    );
                    Ok((value, true))
                }
                None => Err(error),
            },
        }
    }
}

impl<T: Clone> SingleFlightCache<T> {
    /// Back-compatible wrapper around [`Self::get_or_load_arc`] for callers expecting an owned
    /// `T`. The internal cache stores `Arc<T>` so cloning happens strictly outside the cache
    /// mutex, and `SingleFlightCache<Arc<U>>` / [`Self::get_or_load_arc`] incur zero payload clones.
    pub async fn get_or_load<E, F, Fut>(
        &self,
        key: &str,
        bypass: bool,
        load: F,
    ) -> Result<(T, bool), E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, E>>,
    {
        let (shared, from_cache) = self.get_or_load_arc(key, bypass, load).await?;
        Ok(((*shared).clone(), from_cache))
    }
}

#[cfg(test)]
#[path = "metric_catalog_tests.rs"]
mod tests;

#[cfg(test)]
mod nano_catalog_key_tests {
    use super::{catalog_cache_key, catalog_cache_key_for_tenant};
    use std::path::Path;

    #[test]
    fn catalog_cache_key_isolates_nanostore_dirs_and_clickhouse() {
        let ch = catalog_cache_key(None, Some("checkout"), 24);
        let nano_a = catalog_cache_key(Some(Path::new("/tmp/a")), Some("checkout"), 24);
        let nano_b = catalog_cache_key(Some(Path::new("/tmp/b")), Some("checkout"), 24);
        assert_ne!(ch, nano_a);
        assert_ne!(nano_a, nano_b);
        assert!(nano_a.starts_with("nano:"));
    }

    #[test]
    fn catalog_cache_key_isolates_tenants() {
        let dir = Some(Path::new("/var/lib/nano"));
        let a = catalog_cache_key_for_tenant(dir, "tenant-a", Some("checkout"), 24);
        let b = catalog_cache_key_for_tenant(dir, "tenant-b", Some("checkout"), 24);
        let d = catalog_cache_key_for_tenant(dir, "default", Some("checkout"), 24);
        assert_ne!(a, b, "distinct tenants must never share METRIC_CATALOG keys");
        assert_ne!(a, d);
        assert_ne!(b, d);

        let ch_a = catalog_cache_key_for_tenant(None, "tenant-a", Some("checkout"), 24);
        let ch_b = catalog_cache_key_for_tenant(None, "tenant-b", Some("checkout"), 24);
        assert_ne!(ch_a, ch_b);
    }
}
