// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cached permission resolver
//!
//! Loads user permissions from PostgreSQL with a short-lived in-memory cache
//! to avoid hitting the DB on every request. Used by auth middleware to populate
//! permissions on TokenClaims after JWT validation.
//!
//! Demo users (role `demo_analyst`) get permissions from the hardcoded
//! `DEMO_PERMISSIONS` list instead of querying the DB, since ephemeral demo
//! users are not assigned to any groups.

use dashmap::DashMap;
use sqlx::PgPool;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

struct EvictionGuard<'a>(&'a AtomicBool);
impl Drop for EvictionGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Cached permission resolver -- loads user permissions from PostgreSQL
/// with a short-lived in-memory cache to avoid hitting the DB on every request.
#[derive(Clone)]
pub struct PermissionResolver {
    pool: PgPool,
    cache: Arc<DashMap<Uuid, CachedPermissions>>,
    insert_seq: Arc<AtomicU64>,
    evicting: Arc<AtomicBool>,
}

struct CachedPermissions {
    permissions: Vec<String>,
    cached_at: Instant,
    /// `users.authz_generation` the entry was computed at (NAN-3904): a hit is
    /// served only while it is still the user's current generation.
    generation: Option<i64>,
    /// Monotonic insertion sequence for O(1)-sampled quantile eviction (`M-1`).
    seq: u64,
}

const CACHE_TTL_SECS: u64 = 60;

/// Maximum number of user entries retained in the in-memory permission cache (`D30-17`).
const MAX_CACHE_ENTRIES: usize = 10_000;
const EVICTION_SAMPLE_SIZE: usize = 128;

impl PermissionResolver {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            cache: Arc::new(DashMap::new()),
            insert_seq: Arc::new(AtomicU64::new(1)),
            evicting: Arc::new(AtomicBool::new(false)),
        }
    }

    fn insert_bounded(&self, user_id: Uuid, mut entry: CachedPermissions, max_entries: usize) {
        let cap = max_entries.max(1);
        entry.seq = self.insert_seq.fetch_add(1, Ordering::Relaxed);
        if self.cache.len() >= cap && !self.cache.contains_key(&user_id) {
            // Single-flight eviction guard prevents concurrent O(N) sweep stampedes on hot auth paths (M-1).
            if self
                .evicting
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let _guard = EvictionGuard(&self.evicting);
                self.cache
                    .retain(|_, v| v.cached_at.elapsed().as_secs() < CACHE_TTL_SECS);
                if self.cache.len() >= cap {
                    // Sample at most EVICTION_SAMPLE_SIZE entries (O(1) sort) to find ~20th-percentile
                    // sequence cutoff and drop oldest entries in a single pass with zero full-map sort.
                    let mut sample: Vec<u64> = self
                        .cache
                        .iter()
                        .take(EVICTION_SAMPLE_SIZE)
                        .map(|e| e.value().seq)
                        .collect();
                    if !sample.is_empty() {
                        sample.sort_unstable();
                        let cutoff_idx = (sample.len() / 5).min(sample.len() - 1);
                        let cutoff_seq = sample[cutoff_idx];
                        self.cache.retain(|_, v| v.seq > cutoff_seq);
                    }
                    // Safety backstop if extreme skew left the map still at capacity.
                    while self.cache.len() >= cap {
                        let victim = self
                            .cache
                            .iter()
                            .take(EVICTION_SAMPLE_SIZE)
                            .min_by_key(|e| e.value().seq)
                            .map(|e| *e.key());
                        match victim {
                            Some(k) => {
                                self.cache.remove(&k);
                            }
                            None => break,
                        }
                    }
                }
            }
        }
        self.cache.insert(user_id, entry);
    }

    /// Resolve permissions for a user, returning cached results when available.
    ///
    /// Demo users (with `demo_analyst` role) get the hardcoded `DEMO_PERMISSIONS`
    /// list since they aren't assigned to database groups.
    pub async fn resolve(&self, user_id: Uuid) -> Vec<String> {
        self.resolve_with_roles(user_id, &[]).await
    }

    /// Resolve permissions with role context — allows short-circuiting for demo users.
    pub async fn resolve_with_roles(&self, user_id: Uuid, roles: &[String]) -> Vec<String> {
        self.resolve_with_roles_and_generation(user_id, roles, None)
            .await
    }

    /// Resolve permissions with role context, optionally reusing a freshly-fetched
    /// `users.authz_generation` from the same request (e.g. from `UserStatusResolver::resolve`)
    /// to avoid a duplicate Postgres round-trip while preserving NAN-3904 instant revocation.
    pub async fn resolve_with_roles_and_generation(
        &self,
        user_id: Uuid,
        roles: &[String],
        known_generation: Option<i64>,
    ) -> Vec<String> {
        // Demo users: return hardcoded permissions (they have no DB group assignments)
        if roles.iter().any(|r| r == "demo_analyst") {
            return super::permissions::demo_permissions();
        }

        // Check cache first — valid only within the TTL AND at the user's
        // current authorization generation, so a group shrink made by any
        // process is honoured on the next request (NAN-3904).
        let generation = match known_generation {
            Some(g) => Ok(Some(g)),
            None => super::authz_generation::current_authz_generation(&self.pool, user_id).await,
        };
        if let Some(cached) = self.cache.get(&user_id) {
            if cached.cached_at.elapsed().as_secs() < CACHE_TTL_SECS
                && super::authz_generation::generation_still_current(cached.generation, &generation)
            {
                return cached.permissions.clone();
            }
        }

        // Query DB
        let permissions = match Self::load(&self.pool, user_id).await {
            Ok(perms) => perms,
            Err(e) => {
                tracing::warn!(user_id = %user_id, error = %e, "Failed to resolve permissions from DB — user will have no permissions until cache expires");
                Vec::new()
            }
        };

        // Cache the result (bounded to MAX_CACHE_ENTRIES)
        self.insert_bounded(
            user_id,
            CachedPermissions {
                permissions: permissions.clone(),
                cached_at: Instant::now(),
                generation: generation.ok().flatten(),
                seq: 0,
            },
            MAX_CACHE_ENTRIES,
        );

        permissions
    }

    /// Like [`Self::resolve`] but FAIL-CLOSED and honest about failure: a
    /// database error is returned (never cached, never an empty set that the
    /// caller could mistake for "holds nothing"). Used to clamp API-key
    /// permissions to the owner's current set (NAN-5044), where an empty set
    /// on error would silently strip every key and a cached error would hide
    /// the outage.
    pub async fn resolve_checked(&self, user_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
        self.resolve_checked_with_generation(user_id, None).await
    }

    /// Like [`Self::resolve_checked`], optionally reusing a freshly-fetched
    /// `users.authz_generation` from the same request (e.g. from the API-key
    /// `LEFT JOIN users` lookup) so a warm cache hit performs zero extra DB queries
    /// while preserving NAN-3904 instant revocation and NAN-5044 fail-closed clamping.
    pub async fn resolve_checked_with_generation(
        &self,
        user_id: Uuid,
        known_generation: Option<i64>,
    ) -> Result<Vec<String>, sqlx::Error> {
        let generation = match known_generation {
            Some(g) => Ok(Some(g)),
            None => super::authz_generation::current_authz_generation(&self.pool, user_id).await,
        };
        if let Some(cached) = self.cache.get(&user_id) {
            if cached.cached_at.elapsed().as_secs() < CACHE_TTL_SECS
                && super::authz_generation::generation_still_current(cached.generation, &generation)
            {
                return Ok(cached.permissions.clone());
            }
        }
        let generation = generation?;
        let permissions = Self::load(&self.pool, user_id).await?;
        self.insert_bounded(
            user_id,
            CachedPermissions {
                permissions: permissions.clone(),
                cached_at: Instant::now(),
                generation,
                seq: 0,
            },
            MAX_CACHE_ENTRIES,
        );
        Ok(permissions)
    }

    #[cfg(test)]
    pub(crate) fn insert_cached_for_test(
        &self,
        user_id: Uuid,
        permissions: Vec<String>,
        generation: Option<i64>,
    ) {
        self.insert_bounded(
            user_id,
            CachedPermissions {
                permissions,
                cached_at: Instant::now(),
                generation,
                seq: 0,
            },
            MAX_CACHE_ENTRIES,
        );
    }

    async fn load(pool: &PgPool, user_id: Uuid) -> Result<Vec<String>, sqlx::Error> {
        sqlx::query_scalar::<_, String>(
            r#"
            SELECT DISTINCT rp.permission_id
            FROM user_groups ug
            INNER JOIN group_roles gr ON ug.group_id = gr.group_id
            INNER JOIN role_permissions rp ON gr.role_id = rp.role_id
            WHERE ug.user_id = $1
            ORDER BY rp.permission_id
            "#,
        )
        .bind(user_id)
        .fetch_all(pool)
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unreachable_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://nanosiem:nanosiem@127.0.0.1:9/nanosiem")
            .expect("build lazy pool")
    }

    #[tokio::test]
    async fn cp10_known_generation_serves_warm_cache_with_zero_db_queries_and_invalidates_on_bump() {
        let resolver = PermissionResolver::new(unreachable_pool());
        let uid = Uuid::now_v7();
        let expected = vec!["search:execute".to_string(), "dashboards:view".to_string()];
        resolver.insert_cached_for_test(uid, expected.clone(), Some(7));

        // Matching known generation hits warm cache without touching Postgres at all.
        let hit = resolver
            .resolve_with_roles_and_generation(uid, &[], Some(7))
            .await;
        assert_eq!(hit, expected);

        let checked_hit = resolver
            .resolve_checked_with_generation(uid, Some(7))
            .await
            .expect("warm cache at matching generation must not touch Postgres");
        assert_eq!(checked_hit, expected);

        // NAN-3904 instant revocation: generation bump misses immediately and fails closed on checked path.
        let bumped_checked = resolver.resolve_checked_with_generation(uid, Some(8)).await;
        assert!(
            bumped_checked.is_err(),
            "generation bump must invalidate cache and hit DB (fail closed on unreachable DB)"
        );

        let bumped_unchecked = resolver
            .resolve_with_roles_and_generation(uid, &[], Some(8))
            .await;
        assert!(
            bumped_unchecked.is_empty(),
            "generation bump must not serve stale cached permissions"
        );
    }

    #[tokio::test]
    async fn d30_17_permission_cache_evicts_expired_and_oldest_entries_at_capacity() {
        let resolver = PermissionResolver::new(unreachable_pool());
        let cap = 20;
        let now = Instant::now();
        let expired_ts = now
            .checked_sub(std::time::Duration::from_secs(CACHE_TTL_SECS + 5))
            .unwrap_or(now);

        // Insert 10 expired + 10 fresh entries to fill capacity.
        let mut fresh_ids = Vec::new();
        for i in 0..10 {
            resolver.cache.insert(
                Uuid::now_v7(),
                CachedPermissions {
                    permissions: vec![format!("expired:{i}")],
                    cached_at: expired_ts,
                    generation: Some(1),
                    seq: i as u64,
                },
            );
        }
        for i in 0..10 {
            let uid = Uuid::now_v7();
            fresh_ids.push(uid);
            resolver.cache.insert(
                uid,
                CachedPermissions {
                    permissions: vec![format!("fresh:{i}")],
                    cached_at: now,
                    generation: Some(1),
                    seq: (10 + i) as u64,
                },
            );
        }

        // Next insert triggers expired-first sweep without dropping fresh entries.
        let trigger_id = Uuid::now_v7();
        resolver.insert_bounded(
            trigger_id,
            CachedPermissions {
                permissions: vec!["trigger".to_string()],
                cached_at: Instant::now(),
                generation: Some(1),
                seq: 0,
            },
            cap,
        );
        assert_eq!(resolver.cache.len(), 11);
        for uid in &fresh_ids {
            assert!(resolver.cache.contains_key(uid));
        }

        // Now flood beyond `cap` with fresh entries -> cache stays strictly <= cap.
        let mut last_inserted = trigger_id;
        for i in 0..50 {
            last_inserted = Uuid::now_v7();
            resolver.insert_bounded(
                last_inserted,
                CachedPermissions {
                    permissions: vec![format!("flood:{i}")],
                    cached_at: Instant::now(),
                    generation: Some(1),
                    seq: 0,
                },
                cap,
            );
            assert!(
                resolver.cache.len() <= cap,
                "permission cache len {} exceeded cap {cap}",
                resolver.cache.len()
            );
        }
        assert!(resolver.cache.contains_key(&last_inserted));
        assert_eq!(MAX_CACHE_ENTRIES, 10_000);
    }
}
