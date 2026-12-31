// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fail-closed source-scope resolver (NAN-1789 / NAN-1797).
//!
//! Resolves the per-user denied `source_type` set:
//!
//! ```text
//! denied = restricted_source_types − (source_type_grants of the user's groups)
//! ```
//!
//! Structurally mirrors `PermissionResolver` (PgPool + short-TTL in-memory
//! caches) but INVERTS its failure behavior. `PermissionResolver` returns —
//! and caches — an empty permission set on PG error; for a DENY set that
//! would be fail-OPEN and sticky. Here, on ANY PG error:
//!
//! - If the global restricted set has ever loaded, return deny-ALL-restricted
//!   (`ScopeSet::from_denied(<full restricted set>)`) and do NOT cache it, so
//!   recovery is immediate once PG is back.
//! - If the restricted set has NEVER loaded, return
//!   `Err(SourceScopeError::Unavailable)` so the caller can 503.
//!
//! A fail-open (empty/partial) deny set is never returned on error and never
//! cached. Demo users (`demo_analyst`) are always deny-all-restricted — they
//! have no DB group assignments, so they can never hold a grant.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

struct ScopeEvictionGuard<'a>(&'a AtomicBool);
impl Drop for ScopeEvictionGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

use dashmap::DashMap;
use sqlx::{PgConnection, PgPool};
use uuid::Uuid;

/// Canonical SQL for loading the global restricted-source-type registry.
/// Shared by [`SourceScopeResolver::restricted_set`] and
/// [`SourceScopeResolver::resolve_on_conn`] so pooled and single-connection
/// resolution cannot drift.
const RESTRICTED_SOURCES_SQL: &str = "SELECT source_type FROM restricted_source_types";

/// Canonical SQL for loading a user's granted source types via group membership.
/// Shared by [`SourceScopeResolver::resolve_with_generation`] and
/// [`SourceScopeResolver::resolve_on_conn`] so pooled and single-connection
/// resolution cannot drift.
const USER_SOURCE_GRANTS_SQL: &str = r#"
SELECT g.source_type
FROM source_type_grants g
JOIN user_groups ug ON ug.group_id = g.group_id
WHERE ug.user_id = $1
"#;

use super::permissions::SOURCE_SCOPES_VIEW_ALL;
use super::scope::ScopeSet;

/// Errors from source-scope resolution.
#[derive(Debug, thiserror::Error)]
pub enum SourceScopeError {
    /// The restricted-source registry has never been loaded and PostgreSQL is
    /// unreachable — there is no safe deny set to fall back to. Callers must
    /// fail closed (e.g. respond 503), never proceed unscoped.
    #[error("source-scope registry unavailable — failing closed")]
    Unavailable,

    /// Underlying database error.
    #[error("source-scope database error: {0}")]
    Db(#[from] sqlx::Error),
}

/// TTL for the global restricted-source-type registry cache. Short, because a
/// newly restricted source must start being denied quickly on every replica
/// (grant/registry mutations also call [`SourceScopeResolver::invalidate`]).
const RESTRICTED_TTL_SECS: u64 = 30;

/// TTL for per-user denied-set cache entries (mirrors `PermissionResolver`).
const USER_TTL_SECS: u64 = 60;

/// Maximum number of per-user entries retained in `SourceScopeResolver::user_cache` (`D30-17`).
const MAX_USER_CACHE_ENTRIES: usize = 10_000;
const USER_CACHE_EVICTION_SAMPLE_SIZE: usize = 128;

/// Last-known global restricted set. The value is retained PAST its TTL:
/// expiry only forces a refresh attempt, it never evicts, so a stale value is
/// always available as the fail-closed (deny-all-restricted) fallback.
#[derive(Default)]
struct RestrictedCache {
    /// `None` only if the registry has never successfully loaded.
    set: Option<BTreeSet<String>>,
    /// `None` forces a refresh on next resolve while keeping `set` as the
    /// fail-closed fallback (see [`SourceScopeResolver::invalidate`]).
    fetched_at: Option<Instant>,
}

struct CachedDenied {
    denied: BTreeSet<String>,
    cached_at: Instant,
    /// `users.authz_generation` the entry was computed at (NAN-3904).
    generation: Option<i64>,
    /// Monotonic insertion sequence for O(1)-sampled quantile eviction (`M-1`).
    seq: u64,
}

/// How often each resolver re-reads the cross-process invalidation counter.
/// Bounds cross-process propagation of a scope change to roughly this interval
/// (plus one resolve), independent of the longer per-cache TTLs. One cheap PK
/// lookup per interval per process (NAN-1807).
///
/// F-35 (ACCEPTED LIMITATION): after a grant is revoked on the api process, a
/// denied user can keep seeing the just-revoked source on ANOTHER process (e.g.
/// the search service) for up to this many seconds — the poll-convergence
/// window, NOT an unbounded TTL leak. The revoke handler
/// (`nanosiem-api` `source_scopes::*` → `SourceScopeResolver::invalidate`) drops
/// caches synchronously on the LOCAL process; remote processes converge on the
/// next `sync_version` read. This bounded (~3s) staleness is knowingly accepted;
/// a synchronous cross-process fix (PG LISTEN/NOTIFY on the version bump, or an
/// authenticated api→search push) is deferred — see the F-35 recommendation.
const VERSION_CHECK_SECS: u64 = 3;

/// Tracks the last-seen value of the PG `source_scope_version` counter and when
/// it was last read, so the check is throttled to at most once per
/// [`VERSION_CHECK_SECS`].
#[derive(Default)]
struct VersionSync {
    last: Option<i64>,
    checked_at: Option<Instant>,
}

/// Outcome of a restricted-registry lookup.
enum RestrictedLookup {
    /// Loaded from cache-within-TTL or a successful refresh.
    Fresh(BTreeSet<String>),
    /// PG refresh FAILED; this is the last-known value. Callers must go
    /// deny-all-restricted with it and must not cache the result.
    FallbackAfterError(BTreeSet<String>),
}

/// Cached, fail-closed resolver of per-user source scopes.
///
/// Cheap to clone (Arc-backed) so it can live in `AuthState`.
#[derive(Clone)]
pub struct SourceScopeResolver {
    pool: PgPool,
    restricted: Arc<RwLock<RestrictedCache>>,
    user_cache: Arc<DashMap<Uuid, CachedDenied>>,
    user_cache_seq: Arc<AtomicU64>,
    user_cache_evicting: Arc<AtomicBool>,
    version: Arc<RwLock<VersionSync>>,
}

impl SourceScopeResolver {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            restricted: Arc::new(RwLock::new(RestrictedCache::default())),
            user_cache: Arc::new(DashMap::new()),
            user_cache_seq: Arc::new(AtomicU64::new(1)),
            user_cache_evicting: Arc::new(AtomicBool::new(false)),
            version: Arc::new(RwLock::new(VersionSync::default())),
        }
    }

    fn insert_user_cache_bounded(
        &self,
        user_id: Uuid,
        mut entry: CachedDenied,
        max_entries: usize,
    ) {
        let cap = max_entries.max(1);
        entry.seq = self.user_cache_seq.fetch_add(1, Ordering::Relaxed);
        if self.user_cache.len() >= cap && !self.user_cache.contains_key(&user_id) {
            // Single-flight sampled-quantile eviction avoids concurrent full-map O(N log N) sorts (M-1).
            if self
                .user_cache_evicting
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let _guard = ScopeEvictionGuard(&self.user_cache_evicting);
                self.user_cache
                    .retain(|_, v| v.cached_at.elapsed().as_secs() < USER_TTL_SECS);
                if self.user_cache.len() >= cap {
                    let mut sample: Vec<u64> = self
                        .user_cache
                        .iter()
                        .take(USER_CACHE_EVICTION_SAMPLE_SIZE)
                        .map(|e| e.value().seq)
                        .collect();
                    if !sample.is_empty() {
                        sample.sort_unstable();
                        let cutoff_idx = (sample.len() / 5).min(sample.len() - 1);
                        let cutoff_seq = sample[cutoff_idx];
                        self.user_cache.retain(|_, v| v.seq > cutoff_seq);
                    }
                    while self.user_cache.len() >= cap {
                        let victim = self
                            .user_cache
                            .iter()
                            .take(USER_CACHE_EVICTION_SAMPLE_SIZE)
                            .min_by_key(|e| e.value().seq)
                            .map(|e| *e.key());
                        match victim {
                            Some(k) => {
                                self.user_cache.remove(&k);
                            }
                            None => break,
                        }
                    }
                }
            }
        }
        self.user_cache.insert(user_id, entry);
    }

    /// Resolve the [`ScopeSet`] for a user.
    ///
    /// FAIL-CLOSED: on PG error this never returns an empty (= fail-open)
    /// scope and never caches an error-path value. If the restricted registry
    /// is known (even stale), errors degrade to deny-all-restricted; if it has
    /// never loaded, returns [`SourceScopeError::Unavailable`].
    ///
    /// ADMIN / full-visibility bypass (NAN-1841 / F-34): a caller whose
    /// `permissions` include [`SOURCE_SCOPES_VIEW_ALL`] resolves to an EMPTY
    /// (unrestricted) deny set — it sees every source. This is a POSITIVE
    /// permission check on the already-resolved permission set; it short-circuits
    /// BEFORE any PostgreSQL access, so it neither depends on nor weakens the
    /// fail-closed paths below for non-bypass callers, and it is never a
    /// fail-OPEN path (only an explicit grant reaches it). It is applied here —
    /// the single chokepoint every consumer reads `denied_sources` from — so the
    /// bypass is consistent across search, alerts, fields, dashboards, detection
    /// stats, and cases without patching each handler.
    ///
    /// Demo users (`demo_analyst` role) are always deny-all-restricted. They are
    /// granted [`DEMO_PERMISSIONS`](crate::auth::permissions::DEMO_PERMISSIONS),
    /// which never includes [`SOURCE_SCOPES_VIEW_ALL`], so they can never reach
    /// the bypass.
    pub async fn resolve(
        &self,
        user_id: Uuid,
        roles: &[String],
        permissions: &[String],
    ) -> Result<ScopeSet, SourceScopeError> {
        self.resolve_with_generation(user_id, roles, permissions, None)
            .await
    }

    /// Like [`Self::resolve`], optionally reusing a freshly-fetched
    /// `users.authz_generation` from the same request (e.g. from
    /// `UserStatusResolver::resolve`) so per-request source-scope lookup avoids
    /// a duplicate `users.authz_generation` round-trip while preserving 100% of
    /// NAN-3904 instant revocation and fail-closed error behavior.
    pub async fn resolve_with_generation(
        &self,
        user_id: Uuid,
        roles: &[String],
        permissions: &[String],
        known_generation: Option<i64>,
    ) -> Result<ScopeSet, SourceScopeError> {
        // ADMIN / full-visibility bypass — POSITIVE permission check, evaluated
        // FIRST and WITHOUT any PostgreSQL access. An admin is therefore never
        // locked out by a scope-registry outage, and the fail-closed posture for
        // everyone else (below) is untouched. Demo users never hold this
        // permission (see DEMO_PERMISSIONS), so they cannot bypass here.
        if grants_unrestricted_source_visibility(permissions) {
            return Ok(ScopeSet::unrestricted());
        }

        // Cross-process: if another process mutated the registry/grants, drop
        // our caches so the change is reflected here within VERSION_CHECK_SECS
        // rather than only at the longer per-cache TTLs (NAN-1807).
        self.sync_version().await;

        let restricted = match self.restricted_set().await? {
            RestrictedLookup::Fresh(set) => set,
            RestrictedLookup::FallbackAfterError(set) => {
                // Registry refresh failed: deny everything restricted (per the
                // last-known registry). Not cached — recovery is immediate.
                tracing::warn!(
                    user_id = %user_id,
                    denied = set.len(),
                    "source-scope registry refresh failed — failing closed to deny-all-restricted"
                );
                return Ok(ScopeSet::from_denied(set));
            }
        };

        // Demo users have no group assignments and therefore no grants:
        // always deny-all-restricted, never unrestricted.
        if roles.iter().any(|r| r == "demo_analyst") {
            return Ok(ScopeSet::from_denied(restricted));
        }

        // Nothing restricted => nothing to deny for anyone.
        if restricted.is_empty() {
            return Ok(ScopeSet::unrestricted());
        }

        // Per-user cache, valid only at the user's current authorization
        // generation (a group change by any process invalidates it, NAN-3904).
        let generation = match known_generation {
            Some(g) => Ok(Some(g)),
            None => super::authz_generation::current_authz_generation(&self.pool, user_id).await,
        };
        if let Some(cached) = self.user_cache.get(&user_id) {
            if cached.cached_at.elapsed().as_secs() < USER_TTL_SECS
                && super::authz_generation::generation_still_current(cached.generation, &generation)
            {
                return Ok(ScopeSet::from_denied(cached.denied.clone()));
            }
        }

        // Load the user's granted set via group membership.
        let granted: BTreeSet<String> = match sqlx::query_scalar::<_, String>(USER_SOURCE_GRANTS_SQL)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
        {
            Ok(rows) => rows.into_iter().map(normalize_source_type).collect(),
            Err(e) => {
                // FAIL-CLOSED: deny everything restricted; do NOT cache.
                tracing::warn!(
                    user_id = %user_id,
                    error = ?e,
                    "failed to load source-type grants — failing closed to deny-all-restricted"
                );
                return Ok(ScopeSet::from_denied(restricted));
            }
        };

        let denied = compute_denied(&restricted, &granted);

        self.insert_user_cache_bounded(
            user_id,
            CachedDenied {
                denied: denied.clone(),
                cached_at: Instant::now(),
                generation: generation.ok().flatten(),
                seq: 0,
            },
            MAX_USER_CACHE_ENTRIES,
        );

        Ok(ScopeSet::from_denied(denied))
    }

    /// Resolve the live [`ScopeSet`] for a user strictly on an existing
    /// PostgreSQL connection or open transaction (`&mut PgConnection`), with
    /// **zero** [`PgPool::acquire`] calls (`NAN-6448`).
    ///
    /// Callers that already hold a `sqlx::Transaction` (e.g., SOAR claim /
    /// visibility / admission transactions) MUST call this instead of
    /// constructing `SourceScopeResolver::new(pool.clone()).resolve(...)`:
    /// acquiring a second connection from the same `PgPool` while holding an
    /// open transaction self-deadlocks the pool whenever concurrent workers
    /// reach `pool.max_connections`.
    ///
    /// Preserves 100% of [`Self::resolve_with_generation`]'s authorization
    /// semantics (positive `source_scopes:view_all` bypass before any SQL,
    /// `normalize_source_type` normalization, `demo_analyst` deny-all, empty
    /// restricted set short-circuit, and `restricted − granted` difference).
    ///
    /// **Fail-closed & PostgreSQL `25P02` safety:** if either query fails on
    /// `conn`, this always returns `Err(SourceScopeError::Unavailable)` instead
    /// of swallowing the SQL error, so callers never proceed on an aborted
    /// transaction (`25P02`) and always fail closed.
    pub async fn resolve_on_conn(
        conn: &mut PgConnection,
        user_id: Uuid,
        roles: &[String],
        permissions: &[String],
    ) -> Result<ScopeSet, SourceScopeError> {
        // ADMIN / full-visibility bypass — POSITIVE permission check, evaluated
        // FIRST and WITHOUT any PostgreSQL access.
        if grants_unrestricted_source_visibility(permissions) {
            return Ok(ScopeSet::unrestricted());
        }

        let restricted: BTreeSet<String> = sqlx::query_scalar::<_, String>(RESTRICTED_SOURCES_SQL)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                tracing::error!(
                    user_id = %user_id,
                    error = ?e,
                    "source-scope registry query failed on connection — failing closed"
                );
                SourceScopeError::Unavailable
            })?
            .into_iter()
            .map(normalize_source_type)
            .collect();

        // Demo users have no group assignments and therefore no grants:
        // always deny-all-restricted, never unrestricted.
        if roles.iter().any(|r| r == "demo_analyst") {
            return Ok(ScopeSet::from_denied(restricted));
        }

        // Nothing restricted => nothing to deny for anyone.
        if restricted.is_empty() {
            return Ok(ScopeSet::unrestricted());
        }

        let granted: BTreeSet<String> = sqlx::query_scalar::<_, String>(USER_SOURCE_GRANTS_SQL)
            .bind(user_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| {
                tracing::warn!(
                    user_id = %user_id,
                    error = ?e,
                    "failed to load source-type grants on connection — failing closed"
                );
                SourceScopeError::Unavailable
            })?
            .into_iter()
            .map(normalize_source_type)
            .collect();

        Ok(resolve_scope_from_live_sets(roles, &restricted, &granted))
    }

    /// Drop all cached state so the next `resolve` re-reads PostgreSQL.
    ///
    /// Call after any restricted-source registry or grant mutation
    /// (create/update/delete), mirroring the invalidate-after-CRUD pattern.
    /// The last-known restricted set is kept (only marked stale) so the
    /// fail-closed fallback survives invalidation.
    pub fn invalidate(&self) {
        self.user_cache.clear();
        // Keep `set` as the fail-closed fallback; force a refresh attempt.
        self.restricted.write().unwrap_or_else(std::sync::PoisonError::into_inner).fetched_at = None;
    }

    /// Snapshot of the global restricted-`source_type` set, for write-side
    /// redaction (NAN-1800).
    ///
    /// Returns the same set [`resolve`](Self::resolve) uses: a fresh copy
    /// within TTL, or the stale last-known set when a PG refresh fails
    /// (fail-closed-to-stale — reuses [`restricted_set`](Self::restricted_set)'s
    /// existing fallback). Propagates [`SourceScopeError::Unavailable`] ONLY
    /// when the registry has never loaded and PostgreSQL is unreachable, so the
    /// caller can fail closed.
    ///
    /// `Ok(set)` is always usable; an empty set means nothing is restricted.
    pub async fn restricted_snapshot(&self) -> Result<BTreeSet<String>, SourceScopeError> {
        // Converge with cross-process mutations like resolve() does, so the
        // write-side redaction consumers (webhook / findings, which use their
        // own long-lived resolver instance) pick up a newly-restricted source
        // within VERSION_CHECK_SECS (~3s) instead of only at the 30s TTL —
        // otherwise a just-restricted source would egress to webhooks for up to
        // 30s (NAN-1800 review / NAN-1807).
        self.sync_version().await;
        match self.restricted_set().await? {
            RestrictedLookup::Fresh(set) | RestrictedLookup::FallbackAfterError(set) => Ok(set),
        }
    }

    /// Fresh-only snapshot of the global restricted-`source_type` set
    /// (NAN-6145).
    ///
    /// Unlike [`Self::restricted_snapshot`], a failed PostgreSQL refresh does
    /// NOT silently succeed with the stale cached snapshot: it returns
    /// [`SourceScopeError::Unavailable`]. Callers that decide whether to keep
    /// or widen visibility (such as storm roll-up classification) use this so a
    /// newly restricted source absent from a stale cache cannot escape a
    /// fail-closed clamp to `"private"`.
    pub async fn restricted_snapshot_fresh(&self) -> Result<BTreeSet<String>, SourceScopeError> {
        self.sync_version().await;
        match self.restricted_set().await? {
            RestrictedLookup::Fresh(set) => Ok(set),
            RestrictedLookup::FallbackAfterError(_) => {
                tracing::warn!(
                    "source-scope registry refresh failed — refusing stale snapshot (fail closed)"
                );
                Err(SourceScopeError::Unavailable)
            }
        }
    }

    /// True if ANY of `source_types` is currently restricted — THE place the
    /// write-side redaction fail-closed policy lives (NAN-1800).
    ///
    /// Inputs are normalized (`trim` + `lowercase`) before comparison because
    /// OCSF `source_type` is not ingest-lowercased. FAIL-CLOSED: if the registry
    /// is unavailable (never loaded and PostgreSQL is unreachable) this returns
    /// `true` (treat as restricted) so redaction errs toward hiding.
    ///
    /// NAN-2155: an UNRESOLVED origin
    /// ([`UNRESOLVED_SOURCE_SENTINEL`](super::scope::UNRESOLVED_SOURCE_SENTINEL))
    /// is restricted unconditionally, checked BEFORE any registry access. The
    /// sentinel is deliberately not a registry member, so a plain membership
    /// test would report it as unrestricted. Without this, a "fully attributed"
    /// engine stamp could EGRESS the matched-event sample, which is strictly
    /// worse than the unstamped behaviour it replaced.
    ///
    /// NAN-2207: the `audit` origin is NOT checked here. This predicate is
    /// shared by finding storage and webhook egress, and those two boundaries
    /// no longer agree about audit:
    ///
    /// * Finding storage keeps the hard-wire, applied by its OWN short-circuit
    ///   in `nanosiem_rules::detection::FindingLogger::origin_restricted`
    ///   before it ever calls this method — so moving the check out of here
    ///   leaves finding redaction byte-identical.
    /// * Webhook egress deliberately dropped it (see
    ///   [`is_always_restricted_origin`](super::scope::is_always_restricted_origin)):
    ///   an audit-sourced alert now egresses its evidence unless an admin has
    ///   registered `audit` as restricted, which the registry branch below
    ///   handles like any other source.
    ///
    /// Keeping the audit test inside a SHARED predicate is what made NAN-2155
    /// change both boundaries at once; each caller now states its own policy.
    pub async fn any_restricted(&self, source_types: &[String]) -> bool {
        if super::scope::is_unresolved_provenance(source_types) {
            return true;
        }
        match self.restricted_snapshot().await {
            Ok(set) => any_in_restricted(source_types, &set),
            // FAIL-CLOSED: registry unavailable => treat as restricted.
            Err(_) => true,
        }
    }

    /// Throttled read of the cross-process invalidation counter. At most once
    /// per [`VERSION_CHECK_SECS`], read `source_scope_version`; if it changed
    /// since we last saw it, [`invalidate`](Self::invalidate) our caches so a
    /// mutation made on another process (e.g. the api's admin CRUD) takes effect
    /// on this process (e.g. the search service) promptly.
    ///
    /// Best-effort: on any error (PG down, table absent on a pre-migration DB)
    /// this is a no-op — the resolver's own fail-closed paths handle PG being
    /// unreachable, and the per-cache TTLs remain as the backstop.
    async fn sync_version(&self) {
        // Throttle: skip if we checked within the interval.
        {
            let guard = self
                .version
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(checked_at) = guard.checked_at {
                if checked_at.elapsed().as_secs() < VERSION_CHECK_SECS {
                    return;
                }
            }
        }

        // Read the counter outside any lock. `fetch_optional` + `.ok()` so a
        // missing row / absent table / transient error is a silent no-op.
        let fetched: Option<i64> =
            sqlx::query_scalar::<_, i64>("SELECT version FROM source_scope_version")
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten();

        let changed = {
            let mut guard = self
                .version
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.checked_at = Some(Instant::now());
            match fetched {
                // Counter moved since we last saw a value: invalidate.
                Some(v) if guard.last.is_some() && guard.last != Some(v) => {
                    guard.last = Some(v);
                    true
                }
                // First observation (or unchanged): record, don't invalidate.
                Some(v) => {
                    guard.last = Some(v);
                    false
                }
                // Read failed: leave `last` untouched, just throttle.
                None => false,
            }
        };

        if changed {
            self.invalidate();
        }
    }

    /// Get the global restricted set, refreshing from PostgreSQL when the
    /// cached copy is missing or past TTL. The cached value is never evicted,
    /// only refreshed, so it remains available as the fail-closed fallback.
    async fn restricted_set(&self) -> Result<RestrictedLookup, SourceScopeError> {
        // Fast path: cached and fresh.
        {
            let guard = self
                .restricted
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let (Some(set), Some(fetched_at)) = (&guard.set, guard.fetched_at) {
                if fetched_at.elapsed().as_secs() < RESTRICTED_TTL_SECS {
                    return Ok(RestrictedLookup::Fresh(set.clone()));
                }
            }
        }

        // Refresh from PG (outside the lock).
        match sqlx::query_scalar::<_, String>(RESTRICTED_SOURCES_SQL)
            .fetch_all(&self.pool)
            .await
        {
            Ok(rows) => {
                let set: BTreeSet<String> =
                    rows.into_iter().map(normalize_source_type).collect();
                let mut guard = self
                    .restricted
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                guard.set = Some(set.clone());
                guard.fetched_at = Some(Instant::now());
                Ok(RestrictedLookup::Fresh(set))
            }
            Err(e) => {
                let guard = self
                    .restricted
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match &guard.set {
                    // Stale-but-known registry: fail closed against it.
                    Some(set) => Ok(RestrictedLookup::FallbackAfterError(set.clone())),
                    // Never loaded: there is no safe deny set — surface an
                    // error the caller must 503 on.
                    None => {
                        tracing::error!(
                            error = %e,
                            "source-scope registry has never loaded and PostgreSQL is unreachable — unavailable (fail closed)"
                        );
                        Err(SourceScopeError::Unavailable)
                    }
                }
            }
        }
    }
}

/// Normalize a `source_type` for set comparison. Ingest lowercases
/// `source_type`; normalizing both the restricted and granted sets defends
/// against case/whitespace drift between the two registry tables.
fn normalize_source_type(raw: String) -> String {
    raw.trim().to_lowercase()
}

/// True if `permissions` grant the ADMIN / full-visibility bypass
/// ([`SOURCE_SCOPES_VIEW_ALL`]) — the caller sees every source regardless of the
/// restricted registry. Pure so the bypass decision is unit-testable without a
/// database, and so it can be asserted to be a POSITIVE check (never fail-open).
fn grants_unrestricted_source_visibility(permissions: &[String]) -> bool {
    permissions.iter().any(|p| p == SOURCE_SCOPES_VIEW_ALL)
}

/// `denied = restricted − granted`, computed in Rust. Pure so it is unit-testable
/// without a database. Grants for sources that are not (or no longer)
/// restricted are inert.
fn compute_denied(
    restricted: &BTreeSet<String>,
    granted: &BTreeSet<String>,
) -> BTreeSet<String> {
    restricted.difference(granted).cloned().collect()
}

/// Pure scope derivation from normalized live `restricted` and `granted` sets
/// (shared by [`SourceScopeResolver::resolve_on_conn`] and unit tests).
fn resolve_scope_from_live_sets(
    roles: &[String],
    restricted: &BTreeSet<String>,
    granted: &BTreeSet<String>,
) -> ScopeSet {
    if roles.iter().any(|r| r == "demo_analyst") {
        return ScopeSet::from_denied(restricted.clone());
    }
    if restricted.is_empty() {
        return ScopeSet::unrestricted();
    }
    ScopeSet::from_denied(compute_denied(restricted, granted))
}

/// True if any of `source_types` (after normalization) is in `restricted`.
/// Pure so the match semantics of [`SourceScopeResolver::any_restricted`] are
/// unit-testable without a database.
fn any_in_restricted(source_types: &[String], restricted: &BTreeSet<String>) -> bool {
    source_types
        .iter()
        .any(|s| restricted.contains(&normalize_source_type(s.clone())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn denied_is_restricted_minus_granted() {
        let restricted = set(&["insider_threat", "hr_feed", "audit"]);
        let granted = set(&["hr_feed"]);
        assert_eq!(
            compute_denied(&restricted, &granted),
            set(&["audit", "insider_threat"])
        );
    }

    #[test]
    fn no_grants_denies_everything_restricted() {
        let restricted = set(&["insider_threat", "hr_feed"]);
        assert_eq!(
            compute_denied(&restricted, &BTreeSet::new()),
            restricted
        );
    }

    #[test]
    fn full_grants_deny_nothing() {
        let restricted = set(&["insider_threat", "hr_feed"]);
        let denied = compute_denied(&restricted, &restricted);
        assert!(denied.is_empty());
        assert!(!ScopeSet::from_denied(denied).is_restricted());
    }

    #[test]
    fn grants_outside_restricted_set_are_inert() {
        let restricted = set(&["insider_threat"]);
        let granted = set(&["syslog", "otlp_logs"]);
        assert_eq!(
            compute_denied(&restricted, &granted),
            set(&["insider_threat"])
        );
    }

    #[test]
    fn empty_restricted_set_denies_nothing() {
        let denied = compute_denied(&BTreeSet::new(), &set(&["anything"]));
        assert!(denied.is_empty());
    }

    #[test]
    fn normalize_lowercases_and_trims() {
        assert_eq!(normalize_source_type("  Insider_Threat ".to_string()), "insider_threat");
        assert_eq!(normalize_source_type("audit".to_string()), "audit");
    }

    #[test]
    fn normalized_sets_difference_correctly() {
        // Mixed-case grant rows must still cancel their restricted counterpart.
        let restricted: BTreeSet<String> = ["Insider_Threat".to_string(), "hr_feed".to_string()]
            .into_iter()
            .map(normalize_source_type)
            .collect();
        let granted: BTreeSet<String> = ["INSIDER_THREAT ".to_string()]
            .into_iter()
            .map(normalize_source_type)
            .collect();
        assert_eq!(compute_denied(&restricted, &granted), set(&["hr_feed"]));
    }

    fn strs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn any_in_restricted_true_when_one_matches() {
        let restricted = set(&["insider_threat", "hr_feed"]);
        assert!(any_in_restricted(&strs(&["syslog", "hr_feed"]), &restricted));
    }

    #[test]
    fn any_in_restricted_false_when_none_match() {
        let restricted = set(&["insider_threat", "hr_feed"]);
        assert!(!any_in_restricted(&strs(&["syslog", "otlp_logs"]), &restricted));
    }

    #[test]
    fn any_in_restricted_empty_inputs_is_false() {
        let restricted = set(&["insider_threat"]);
        assert!(!any_in_restricted(&[], &restricted));
    }

    #[test]
    fn any_in_restricted_empty_registry_is_false() {
        // Nothing restricted => nothing is ever matched. Back-compat: pre-feature.
        assert!(!any_in_restricted(&strs(&["insider_threat"]), &BTreeSet::new()));
    }

    #[test]
    fn any_in_restricted_normalizes_inputs() {
        // OCSF source_type is not ingest-lowercased; mixed-case/whitespace input
        // must still match a (normalized) restricted entry.
        let restricted = set(&["insider_threat"]);
        assert!(any_in_restricted(&strs(&["  Insider_Threat "]), &restricted));
    }

    // --- ADMIN / full-visibility bypass (NAN-1841 / F-34) ---------------------

    #[test]
    fn bypass_permission_grants_unrestricted_visibility() {
        // (a) A caller holding `source_scopes:view_all` bypasses per-source RBAC.
        assert!(grants_unrestricted_source_visibility(&strs(&[
            "search:view",
            SOURCE_SCOPES_VIEW_ALL,
            "cases:view",
        ])));
    }

    #[test]
    fn non_bypass_permissions_do_not_grant_visibility() {
        // (b) A non-bypass caller is unchanged. Notably `source_scopes:manage`
        // (config administration) does NOT confer data visibility — the bypass
        // is a distinct, positive grant.
        assert!(!grants_unrestricted_source_visibility(&strs(&[
            "search:view",
            "source_scopes:view",
            "source_scopes:manage",
        ])));
        // No permissions at all => no bypass (fail-closed for the empty set).
        assert!(!grants_unrestricted_source_visibility(&[]));
    }

    #[test]
    fn bypass_yields_empty_deny_set_that_gates_nothing() {
        // (a)+(c) The bypass resolves to `unrestricted()`: an EMPTY deny set that
        // is NOT restricted. Downstream, an empty deny set is the byte-identical
        // "no gate" path (`enforce_source_scope` returns the query verbatim; the
        // cases F-34 404 block is `!deny.is_empty()`-guarded), so a bypass caller
        // sees everything and pays no query-rewrite cost — same as a SYSTEM caller.
        assert!(grants_unrestricted_source_visibility(&strs(&[SOURCE_SCOPES_VIEW_ALL])));
        let scope = ScopeSet::unrestricted();
        assert!(!scope.is_restricted());
        assert!(scope.deny_set().is_empty());
    }

    /// A pool that can NEVER connect (nothing listens on the TCP discard port).
    /// Mirrors the fail-closed pool pattern in the integration suite and
    /// `leader.rs`; used to prove the bypass needs no PG and that non-bypass
    /// callers still fail closed when PG is unreachable.
    fn unreachable_pool() -> sqlx::PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_secs(3))
            .connect_lazy("postgres://nanosiem:nanosiem@127.0.0.1:9/nanosiem")
            .expect("build lazy pool")
    }

    #[tokio::test]
    async fn resolve_bypasses_without_touching_postgres() {
        // (a) A bypass caller resolves to an EMPTY deny set even when the registry
        // and grants could never load — the bypass short-circuits BEFORE any PG
        // access, so "sources are restricted" and "holds no grant" are moot: the
        // resolver never even reads them. Proven by a pool that can't connect.
        let resolver = SourceScopeResolver::new(unreachable_pool());
        let scope = resolver
            .resolve(
                Uuid::now_v7(),
                &[],
                &[SOURCE_SCOPES_VIEW_ALL.to_string()],
            )
            .await
            .expect("bypass caller must resolve with no PG access");
        assert!(!scope.is_restricted(), "bypass caller must be unrestricted");
        assert!(scope.deny_set().is_empty());
    }

    #[tokio::test]
    async fn resolve_fails_closed_for_non_bypass_when_registry_never_loaded() {
        // (b) A NON-bypass caller is unchanged: with the registry never loaded and
        // PG unreachable, resolve() must Err(Unavailable) — NEVER an empty
        // (fail-open) scope. Confirms the bypass is a POSITIVE check, not a
        // fail-open path that a permission-less caller could ride through.
        let resolver = SourceScopeResolver::new(unreachable_pool());
        let err = resolver
            .resolve(Uuid::now_v7(), &[], &["search:view".to_string()])
            .await
            .expect_err("non-bypass caller must fail closed, not return a scope");
        assert!(
            matches!(err, SourceScopeError::Unavailable),
            "non-bypass + never-loaded registry + PG down must be Unavailable, got {err:?}"
        );
    }

    #[tokio::test]
    async fn unresolved_sentinel_short_circuits_without_postgres() {
        // The sentinel must redact with NO PostgreSQL access at all: it is not a
        // registry member, so if this fell through to the registry branch it
        // would depend on the snapshot being loadable — exactly the dependency
        // NAN-2155 removed.
        let resolver = SourceScopeResolver::new(unreachable_pool());

        assert!(
            resolver
                .any_restricted(&[crate::auth::UNRESOLVED_SOURCE_SENTINEL.to_string()])
                .await
        );
    }

    #[tokio::test]
    async fn audit_origin_no_longer_short_circuits() {
        // NAN-2207: `audit` is no longer hard-wired into this predicate — it is
        // an ordinary registry lookup now. This pool can never connect, so the
        // registry branch fails CLOSED and the result is still `true`; the point
        // of the test is the ROUTE, not the verdict. Proven by the pure
        // predicate: nothing in `any_restricted`'s short-circuit matches audit.
        assert!(!crate::auth::is_unresolved_provenance(&[
            "audit".to_string()
        ]));

        let resolver = SourceScopeResolver::new(unreachable_pool());
        assert!(
            resolver.any_restricted(&[" Audit ".to_string()]).await,
            "registry unavailable must still fail closed for any source"
        );
    }

    #[tokio::test]
    async fn cp10_resolve_with_generation_reuses_known_generation_and_invalidates_on_bump() {
        let resolver = SourceScopeResolver::new(unreachable_pool());
        let uid = Uuid::now_v7();

        // Prime fresh version sync, global restricted set, and per-user cache at generation 42.
        {
            let mut v = resolver.version.write().unwrap();
            v.last = Some(1);
            v.checked_at = Some(Instant::now());
        }
        {
            let mut r = resolver.restricted.write().unwrap();
            r.set = Some(set(&["hr_feed", "insider_threat"]));
            r.fetched_at = Some(Instant::now());
        }
        resolver.user_cache.insert(
            uid,
            CachedDenied {
                denied: set(&["insider_threat"]),
                cached_at: Instant::now(),
                generation: Some(42),
                seq: 0,
            },
        );

        // Matching generation: 0 PG queries, serves cached deny set (`insider_threat` only).
        let hit = resolver
            .resolve_with_generation(uid, &[], &["search:execute".to_string()], Some(42))
            .await
            .expect("warm cache hit with matching generation must succeed without Postgres");
        assert_eq!(hit.deny_set(), &set(&["insider_threat"]));

        // NAN-3904 generation bump: cache invalidated immediately; DB unreachable degrades fail-closed
        // to deny-ALL-restricted (`hr_feed` + `insider_threat`).
        let bumped = resolver
            .resolve_with_generation(uid, &[], &["search:execute".to_string()], Some(43))
            .await
            .expect("known registry degrades fail-closed to deny-all-restricted on DB error");
        assert_eq!(bumped.deny_set(), &set(&["hr_feed", "insider_threat"]));
    }

    #[tokio::test]
    async fn d30_17_source_scope_user_cache_stays_bounded_under_user_churn() {
        let resolver = SourceScopeResolver::new(unreachable_pool());
        let cap = 25;
        let now = Instant::now();
        let expired_ts = now
            .checked_sub(std::time::Duration::from_secs(USER_TTL_SECS + 5))
            .unwrap_or(now);

        for i in 0..10 {
            resolver.user_cache.insert(
                Uuid::now_v7(),
                CachedDenied {
                    denied: set(&["hr_feed"]),
                    cached_at: expired_ts,
                    generation: Some(1),
                    seq: i as u64,
                },
            );
        }
        let mut latest = Uuid::now_v7();
        for _ in 0..60 {
            latest = Uuid::now_v7();
            resolver.insert_user_cache_bounded(
                latest,
                CachedDenied {
                    denied: set(&["insider_threat"]),
                    cached_at: Instant::now(),
                    generation: Some(2),
                    seq: 0,
                },
                cap,
            );
            assert!(
                resolver.user_cache.len() <= cap,
                "source-scope user_cache len {} exceeded cap {cap}",
                resolver.user_cache.len()
            );
        }
        assert!(resolver.user_cache.contains_key(&latest));
        assert_eq!(MAX_USER_CACHE_ENTRIES, 10_000);
    }

    #[tokio::test]
    async fn restricted_snapshot_fresh_rejects_stale_fallback_after_refresh_error() {
        let resolver = SourceScopeResolver::new(unreachable_pool());

        // Prime a fresh in-TTL snapshot and version check.
        {
            let mut v = resolver.version.write().unwrap();
            v.last = Some(1);
            v.checked_at = Some(Instant::now());
        }
        {
            let mut r = resolver.restricted.write().unwrap();
            r.set = Some(set(&["hr_feed"]));
            r.fetched_at = Some(Instant::now());
        }

        // Within TTL: both `restricted_snapshot` and `restricted_snapshot_fresh` succeed.
        assert_eq!(
            resolver.restricted_snapshot_fresh().await.expect("fresh snapshot"),
            set(&["hr_feed"])
        );

        // Invalidate (or expire TTL) so the next read must refresh from PG — which fails.
        resolver.invalidate();

        // Read-side `restricted_snapshot` still degrades to the last-known set.
        assert_eq!(
            resolver
                .restricted_snapshot()
                .await
                .expect("stale fallback for read-side callers"),
            set(&["hr_feed"])
        );

        // Strict write-side `restricted_snapshot_fresh` refuses the stale snapshot
        // so storm roll-up classification fails closed to `private`.
        let err = resolver
            .restricted_snapshot_fresh()
            .await
            .expect_err("stale fallback must fail closed for fresh-only callers");
        assert!(matches!(err, SourceScopeError::Unavailable), "{err:?}");
    }

    #[test]
    fn resolve_on_conn_pure_parity_covers_demo_empty_granted_and_denied() {
        let restricted: BTreeSet<String> = ["  HR_Feed ", "Insider_Threat"]
            .into_iter()
            .map(|s| normalize_source_type(s.to_string()))
            .collect();
        let granted: BTreeSet<String> = ["hr_feed ".to_string()]
            .into_iter()
            .map(normalize_source_type)
            .collect();

        // Demo analyst is ALWAYS deny-all-restricted even if grants were passed.
        let demo = resolve_scope_from_live_sets(&strs(&["demo_analyst"]), &restricted, &granted);
        assert_eq!(demo.deny_set(), &set(&["hr_feed", "insider_threat"]));

        // Empty restricted set is unrestricted (nothing to deny).
        let empty = resolve_scope_from_live_sets(&[], &BTreeSet::new(), &granted);
        assert!(!empty.is_restricted());
        assert!(empty.deny_set().is_empty());

        // Non-demo user sees granted restricted sources and is denied ungranted ones.
        let scoped = resolve_scope_from_live_sets(&strs(&["analyst"]), &restricted, &granted);
        assert_eq!(scoped.deny_set(), &set(&["insider_threat"]));

        // User with no grants is denied every restricted source.
        let none = resolve_scope_from_live_sets(&[], &restricted, &BTreeSet::new());
        assert_eq!(none.deny_set(), &set(&["hr_feed", "insider_threat"]));

        // Admin bypass stays positive and short-circuits before any DB access.
        assert!(grants_unrestricted_source_visibility(&strs(&[
            SOURCE_SCOPES_VIEW_ALL
        ])));
    }

    #[test]
    fn resolve_on_conn_never_acquires_pool_and_fails_closed_on_db_error() {
        let src = include_str!("source_scope_resolver.rs");
        let prod = src
            .split("#[cfg(test)]")
            .next()
            .expect("production code precedes tests");
        let fn_start = prod
            .find("pub async fn resolve_on_conn(")
            .expect("resolve_on_conn must exist");
        let after = &prod[fn_start..];
        let fn_end = after
            .find("\n    /// Drop all cached state")
            .expect("end of resolve_on_conn");
        let body = &after[..fn_end];

        // Strictly takes `&mut PgConnection`, never `&self` / `PgPool` / `.acquire()`.
        assert!(body.contains("conn: &mut PgConnection"));
        assert!(!body.contains("&self"));
        assert!(!body.contains("PgPool"));
        assert!(!body.contains(".acquire("));
        // Shares canonical SQL constants with pooled resolution.
        assert!(body.contains("RESTRICTED_SOURCES_SQL"));
        assert!(body.contains("USER_SOURCE_GRANTS_SQL"));
        assert!(body.contains("grants_unrestricted_source_visibility"));
        assert!(body.contains("normalize_source_type"));
        assert!(body.contains("\"demo_analyst\""));
        // Both queries propagate SourceScopeError::Unavailable (fail-closed + 25P02-safe).
        assert_eq!(
            body.matches("SourceScopeError::Unavailable").count(),
            2,
            "both restricted and grants queries in resolve_on_conn must map DB errors to SourceScopeError::Unavailable"
        );
    }
}
