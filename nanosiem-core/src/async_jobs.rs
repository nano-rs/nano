// SPDX-License-Identifier: AGPL-3.0-or-later

//! Open-core Valkey/Redis + bounded in-memory TTL store for Cloudflare-safe
//! `Prefer: respond-async` (`202 Accepted`) background jobs (`NAN-6185`).
//!
//! Used by open-core Etch forge operations (`POST /api/parsers/forge/{synth,repair}`,
//! `POST /api/parsers/forge/proposals/{id}/migrate`) and enterprise Hunts Recon
//! (`POST /api/hunts/profile/run`) so long-running operations return `202 Accepted`
//! immediately and never hit Cloudflare's 100s origin timeout, with zero SQL
//! schema migrations and full N-1 rolling-upgrade compatibility.
//!
//! ## Security & reliability invariants
//! - Every job is strictly bound to `(namespace, tenant_id, owner_principal_id,
//!   owner_principal_kind)` (mirroring `melod_job_principal` so a user's browser
//!   session and their API keys cannot inspect each other's jobs).
//! - Any mismatch on namespace, tenant, or principal returns `None` (`404 Not Found`
//!   at the HTTP layer) to prevent cross-tenant and cross-user job enumeration.
//! - Required permissions and affected source names are stored on the record so
//!   polling re-authorizes against the caller's live RBAC & source-scope state.
//! - Concurrency is capped per `(namespace, tenant_id)` (default 4) AND per
//!   `(namespace, tenant_id, principal)` (default 2) so one user/long migrate
//!   cannot starve other analysts in the same tenant.
//! - Local slot counters are bound to an RAII [`AsyncJobPermit`] BEFORE awaiting
//!   Redis so cancelling a request mid-claim can never leak a slot (`Fable P1-1`).
//! - Terminal `SETEX` writes are retried with short backoff and always mirrored
//!   locally; reads merge Redis + local copies preferring terminal/newer state,
//!   active [`AsyncJobGuard`] tasks heartbeat every 30s (refreshing both
//!   `updated_at` and Redis slot leases), stale `running` records auto-fail
//!   after 180s, and a transient boot Redis failure reconnects lazily instead of
//!   permanently dropping the replica to memory-only (`Fable P1-2`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use redis::aio::ConnectionManager;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex};
use tracing::{debug, warn};
use utoipa::ToSchema;
use uuid::Uuid;

/// Default job TTL (30 minutes).
pub const ASYNC_JOB_TTL_SECS: u64 = 30 * 60;
/// Maximum job entries retained in the in-memory fallback map.
pub const ASYNC_JOB_MAX_IN_MEMORY_ENTRIES: usize = 256;
/// Maximum estimated serialized payload bytes retained across in-memory entries (16 MiB).
pub const ASYNC_JOB_MAX_IN_MEMORY_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum concurrent in-flight jobs per `(namespace, tenant_id)`.
pub const ASYNC_JOB_MAX_CONCURRENT_PER_TENANT: usize = 4;
/// Default maximum concurrent in-flight jobs per `(namespace, tenant_id, principal)`.
pub const ASYNC_JOB_MAX_CONCURRENT_PER_PRINCIPAL: usize = 2;
/// Upper bound on a Redis active-slot lease (refreshed on every 30s heartbeat).
const ASYNC_JOB_SLOT_TTL_SECS: i64 = 10 * 60;
/// Heartbeat cadence for active [`AsyncJobGuard`] workers.
const ASYNC_JOB_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
/// Default staleness threshold after which an un-heartbeated `pending`/`running`
/// record is surfaced to pollers as `failed` (handles pod crashes mid-job).
pub const ASYNC_JOB_STALE_RUNNING_SECS: u64 = 180;

const ASYNC_JOB_KEY_PREFIX: &str = "nano:async_job:v1";
const ASYNC_JOB_SLOTS_KEY_PREFIX: &str = "nano:async_job_slots:v1";
const ASYNC_JOB_PRINCIPAL_SLOTS_KEY_PREFIX: &str = "nano:async_job_pslots:v1";
const REDIS_OP_TIMEOUT: Duration = Duration::from_millis(750);
const REDIS_BOOT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REDIS_LAZY_RECONNECT_TIMEOUT: Duration = Duration::from_millis(1500);
const REDIS_RECONNECT_COOLDOWN: Duration = Duration::from_secs(10);
const REDIS_TERMINAL_WRITE_ATTEMPTS: usize = 3;

/// Atomic per-(namespace, tenant) + per-principal concurrency claim in Valkey:
/// prunes expired leases in both ZSETs, checks tenant cap (`0`) then principal
/// sub-cap (`-1`), and records `job_id` in both with an expiry score (`1`).
const CLAIM_SLOT_SCRIPT: &str = r#"
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', ARGV[1])
local tenant_count = redis.call('ZCARD', KEYS[1])
if tenant_count >= tonumber(ARGV[2]) then
    return 0
end
local principal_count = redis.call('ZCARD', KEYS[2])
if principal_count >= tonumber(ARGV[3]) then
    return -1
end
redis.call('ZADD', KEYS[1], ARGV[4], ARGV[5])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[6]))
redis.call('ZADD', KEYS[2], ARGV[4], ARGV[5])
redis.call('EXPIRE', KEYS[2], tonumber(ARGV[6]))
return 1
"#;

/// Refresh an existing slot lease in both tenant & principal ZSETs during
/// long-running operations so the 10-minute lease never expires while alive.
const REFRESH_SLOT_SCRIPT: &str = r#"
redis.call('ZADD', KEYS[1], 'XX', ARGV[1], ARGV[2])
redis.call('EXPIRE', KEYS[1], tonumber(ARGV[3]))
redis.call('ZADD', KEYS[2], 'XX', ARGV[1], ARGV[2])
redis.call('EXPIRE', KEYS[2], tonumber(ARGV[3]))
return 1
"#;

/// Lifecycle state of an open-core async HTTP job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AsyncJobStatus {
    Pending,
    Running,
    Completed,
    Failed,
}

impl AsyncJobStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed)
    }

    /// Monotonic lifecycle precedence (`Pending < Running < Failed < Completed`).
    /// Prevents stale heartbeats from regressing terminal jobs and prevents
    /// `Failed` / stale auto-fail from overwriting `Completed` (`Fable R2 P2-1 + P3`).
    fn precedence(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::Running => 1,
            Self::Failed => 2,
            Self::Completed => 3,
        }
    }
}

/// Credential class owning an async job — browser sessions and individual API
/// keys are isolated even when they share a user ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsyncJobPrincipalKind {
    Session,
    ApiKey,
}

impl AsyncJobPrincipalKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Session => "session",
            Self::ApiKey => "api_key",
        }
    }
}

/// Exact owner identity bound to a job at submission and enforced on every poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsyncJobOwner {
    pub tenant_id: String,
    pub principal_id: Uuid,
    pub principal_kind: AsyncJobPrincipalKind,
}

impl AsyncJobOwner {
    fn principal_slot_id(&self) -> String {
        format!("{}:{}", self.principal_kind.as_str(), self.principal_id)
    }
}

/// Live permission requirement re-checked whenever a caller polls a job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "permissions", rename_all = "snake_case")]
pub enum AsyncJobPermissionCheck {
    AllOf(Vec<String>),
    AnyOf(Vec<String>),
}

/// Full internal job record stored in Valkey/memory (never serialized directly to HTTP).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AsyncJobRecord {
    pub job_id: String,
    pub namespace: String,
    pub kind: String,
    pub status: AsyncJobStatus,
    pub progress: Option<String>,
    pub result_status: Option<u16>,
    pub result: Option<serde_json::Value>,
    pub error: Option<String>,
    pub error_status: Option<u16>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub tenant_id: String,
    pub owner_principal_id: Uuid,
    pub owner_principal_kind: AsyncJobPrincipalKind,
    pub permission_check: AsyncJobPermissionCheck,
    #[serde(default)]
    pub required_sources: Vec<String>,
}

/// Response returned with `202 Accepted` and `Preference-Applied: respond-async`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AsyncJobStartResponse {
    pub job_id: String,
    pub kind: String,
    pub status: AsyncJobStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl From<&AsyncJobRecord> for AsyncJobStartResponse {
    fn from(r: &AsyncJobRecord) -> Self {
        Self {
            job_id: r.job_id.clone(),
            kind: r.kind.clone(),
            status: r.status,
            progress: r.progress.clone(),
            created_at: r.created_at,
        }
    }
}

/// Response returned by `GET .../jobs/{job_id}` polling endpoints.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AsyncJobStatusResponse {
    pub job_id: String,
    pub kind: String,
    pub status: AsyncJobStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<String>,
    /// HTTP status code of the logical outcome when `status == "completed"`
    /// (e.g., `200` on success, `422` when a verification/regression gate blocked
    /// promotion while still returning the full diagnostic JSON in `result`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_status: Option<u16>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<AsyncJobRecord> for AsyncJobStatusResponse {
    fn from(r: AsyncJobRecord) -> Self {
        Self {
            job_id: r.job_id,
            kind: r.kind,
            status: r.status,
            progress: r.progress,
            result_status: r.result_status,
            result: r.result,
            error: r.error,
            error_status: r.error_status,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum AsyncJobError {
    #[error(
        "too many concurrent async jobs in flight for this tenant (limit {limit}); wait for an active job to finish"
    )]
    TooManyConcurrentJobs { limit: usize },
    #[error(
        "too many concurrent async jobs in flight for your session or API key (limit {limit}); wait for an active job to finish"
    )]
    TooManyConcurrentJobsForPrincipal { limit: usize },
}

#[derive(Debug, Clone)]
struct MemoryEntry {
    record: AsyncJobRecord,
    expires_at: DateTime<Utc>,
    approx_bytes: usize,
}

#[derive(Default)]
struct MemoryStore {
    entries: HashMap<String, MemoryEntry>,
    total_bytes: usize,
}

#[derive(Default)]
struct LocalActiveSlots {
    by_tenant: HashMap<(String, String), usize>,
    by_principal: HashMap<(String, String, String), usize>,
}

/// Lazy-reconnecting Valkey/Redis backend so a brief Valkey outage at pod boot
/// never permanently drops a replica into isolated memory-only mode (`Fable P1-2`).
struct RedisBackend {
    redis_url: String,
    redacted_url: String,
    conn: Mutex<Option<ConnectionManager>>,
    last_attempt: StdMutex<Option<Instant>>,
}

impl RedisBackend {
    fn new(redis_url: String) -> Self {
        let redacted_url = redact_redis_url(&redis_url);
        Self {
            redis_url,
            redacted_url,
            conn: Mutex::new(None),
            last_attempt: StdMutex::new(None),
        }
    }

    async fn get_connection(&self, timeout: Duration, ignore_cooldown: bool) -> Option<ConnectionManager> {
        {
            let guard = self.conn.lock().await;
            if let Some(existing) = guard.as_ref() {
                return Some(existing.clone());
            }
        }

        if !ignore_cooldown {
            let mut last = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(prev) = *last {
                if prev.elapsed() < REDIS_RECONNECT_COOLDOWN {
                    return None;
                }
            }
            *last = Some(Instant::now());
        } else {
            let mut last = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
            *last = Some(Instant::now());
        }

        let client = match redis::Client::open(self.redis_url.as_str()) {
            Ok(c) => c,
            Err(err) => {
                warn!(
                    redis_url = %self.redacted_url,
                    error = %err,
                    "async_jobs: invalid Redis URL during reconnect"
                );
                return None;
            }
        };

        match tokio::time::timeout(timeout, ConnectionManager::new(client)).await {
            Ok(Ok(cm)) => {
                let mut guard = self.conn.lock().await;
                *guard = Some(cm.clone());
                Some(cm)
            }
            Ok(Err(err)) => {
                warn!(
                    redis_url = %self.redacted_url,
                    error = %err,
                    "async_jobs: Redis ConnectionManager connect failed; will retry lazily"
                );
                None
            }
            Err(_) => {
                warn!(
                    redis_url = %self.redacted_url,
                    timeout_ms = timeout.as_millis() as u64,
                    "async_jobs: Redis ConnectionManager connect timed out; will retry lazily"
                );
                None
            }
        }
    }
}

/// RAII concurrency slot permit. Constructed IMMEDIATELY after local slot
/// increments (before any `.await`) so cancelling a request mid-claim can
/// never leak a slot (`Fable P1-1`).
pub struct AsyncJobPermit {
    namespace: String,
    tenant_id: String,
    principal_id: String,
    job_id: String,
    local_active: Arc<StdMutex<LocalActiveSlots>>,
    redis: Option<Arc<RedisBackend>>,
    /// Set BEFORE awaiting Redis `CLAIM_SLOT_SCRIPT` eval (`Fable R2 P2-2`) so
    /// even if the claim future times out or is cancelled after Redis executed
    /// `ZADD`, release/drop always runs idempotent `ZREM` cleanup.
    redis_claim_attempted: bool,
    released: bool,
}

impl AsyncJobPermit {
    pub fn release(mut self) {
        self.release_inner();
    }

    fn slot_keys(&self) -> (String, String) {
        (
            redis_slots_key(&self.namespace, &self.tenant_id),
            redis_principal_slots_key(&self.namespace, &self.tenant_id, &self.principal_id),
        )
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        decrement_local_slots(
            &self.local_active,
            &self.namespace,
            &self.tenant_id,
            &self.principal_id,
        );
        if self.redis_claim_attempted {
            if let Some(redis) = self.redis.clone() {
                let (tenant_key, principal_key) = self.slot_keys();
                let job_id = self.job_id.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let Some(mut conn) = redis
                            .get_connection(REDIS_LAZY_RECONNECT_TIMEOUT, false)
                            .await
                        else {
                            return;
                        };
                        let res1: redis::RedisResult<i64> = bounded(
                            redis::cmd("ZREM")
                                .arg(&tenant_key)
                                .arg(&job_id)
                                .query_async(&mut conn),
                        )
                        .await;
                        let res2: redis::RedisResult<i64> = bounded(
                            redis::cmd("ZREM")
                                .arg(&principal_key)
                                .arg(&job_id)
                                .query_async(&mut conn),
                        )
                        .await;
                        if let Err(err) = res1.and(res2) {
                            debug!(error = %err, "async_jobs: ZREM slot release failed");
                        }
                    });
                }
            }
        }
    }
}

impl Drop for AsyncJobPermit {
    fn drop(&mut self) {
        self.release_inner();
    }
}

impl std::fmt::Debug for AsyncJobPermit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncJobPermit")
            .field("namespace", &self.namespace)
            .field("tenant_id", &self.tenant_id)
            .field("principal_id", &self.principal_id)
            .field("job_id", &self.job_id)
            .field("redis_claim_attempted", &self.redis_claim_attempted)
            .field("released", &self.released)
            .finish()
    }
}

/// Panic-safe lifecycle guard wrapping an [`AsyncJobPermit`].
///
/// - Periodically heartbeats `updated_at` and refreshes Redis slot leases so
///   long-running operations stay fresh and never expire their 10-minute lease.
/// - If the spawned task panics or is cancelled before calling `complete()` or
///   `fail()`, `Drop` marks the job `failed` and releases its concurrency slot.
pub struct AsyncJobGuard {
    store: Arc<AsyncJobStore>,
    namespace: String,
    job_id: String,
    permit: Option<AsyncJobPermit>,
    finished: Arc<AtomicBool>,
    /// Level-triggered shutdown signal (`Fable R2 P2-1`) so a stop fired while
    /// the heartbeat task is inside `heartbeat_job` / `refresh_redis_slots` can
    /// never be missed.
    heartbeat_stop_tx: watch::Sender<bool>,
}

impl AsyncJobGuard {
    pub fn new(
        store: Arc<AsyncJobStore>,
        namespace: impl Into<String>,
        job_id: impl Into<String>,
        permit: AsyncJobPermit,
    ) -> Self {
        let namespace = namespace.into();
        let job_id = job_id.into();
        let finished = Arc::new(AtomicBool::new(false));
        let (heartbeat_stop_tx, mut heartbeat_stop_rx) = watch::channel(false);

        // Spawn lightweight background heartbeat task to keep `updated_at` fresh
        // and extend Redis ZSET slot leases while this worker is alive.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let hb_store = Arc::clone(&store);
            let hb_ns = namespace.clone();
            let hb_job = job_id.clone();
            let hb_finished = Arc::clone(&finished);
            let hb_interval = store.heartbeat_interval;
            let hb_redis = if permit.redis_claim_attempted {
                permit.redis.clone()
            } else {
                None
            };
            let hb_slot_keys = permit.slot_keys();
            handle.spawn(async move {
                loop {
                    if *heartbeat_stop_rx.borrow() || hb_finished.load(Ordering::SeqCst) {
                        break;
                    }
                    tokio::select! {
                        biased;
                        res = heartbeat_stop_rx.changed() => {
                            if res.is_err() || *heartbeat_stop_rx.borrow() {
                                break;
                            }
                        }
                        _ = tokio::time::sleep(hb_interval) => {
                            if *heartbeat_stop_rx.borrow() || hb_finished.load(Ordering::SeqCst) {
                                break;
                            }
                            let still_live = hb_store
                                .heartbeat_job_if_live(&hb_ns, &hb_job, &hb_finished)
                                .await;
                            if !still_live
                                || *heartbeat_stop_rx.borrow()
                                || hb_finished.load(Ordering::SeqCst)
                            {
                                break;
                            }
                            if let Some(ref redis) = hb_redis {
                                refresh_redis_slots(redis, &hb_slot_keys.0, &hb_slot_keys.1, &hb_job).await;
                            }
                        }
                    }
                }
            });
        }

        Self {
            store,
            namespace,
            job_id,
            permit: Some(permit),
            finished,
            heartbeat_stop_tx,
        }
    }

    pub async fn set_running(&self, progress: Option<String>) {
        self.store
            .update_progress(&self.namespace, &self.job_id, AsyncJobStatus::Running, progress)
            .await;
    }

    pub async fn complete(
        mut self,
        result_status: u16,
        result: serde_json::Value,
        progress: Option<String>,
    ) {
        self.finished.store(true, Ordering::SeqCst);
        let _ = self.heartbeat_stop_tx.send(true);
        self.store
            .complete_job(&self.namespace, &self.job_id, result_status, result, progress)
            .await;
        if let Some(permit) = self.permit.take() {
            permit.release();
        }
    }

    pub async fn fail(mut self, error_status: u16, error: String) {
        self.finished.store(true, Ordering::SeqCst);
        let _ = self.heartbeat_stop_tx.send(true);
        self.store
            .fail_job(&self.namespace, &self.job_id, error_status, error)
            .await;
        if let Some(permit) = self.permit.take() {
            permit.release();
        }
    }
}

impl Drop for AsyncJobGuard {
    fn drop(&mut self) {
        let _ = self.heartbeat_stop_tx.send(true);
        if !self.finished.swap(true, Ordering::SeqCst) {
            let store = Arc::clone(&self.store);
            let namespace = self.namespace.clone();
            let job_id = self.job_id.clone();
            // Always update local memory synchronously first so even synchronous drop sees Failed.
            store.fail_in_memory_sync(
                &namespace,
                &job_id,
                500,
                "Background job terminated unexpectedly".to_string(),
            );
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    store
                        .fail_job(
                            &namespace,
                            &job_id,
                            500,
                            "Background job terminated unexpectedly".to_string(),
                        )
                        .await;
                });
            }
        }
        // `self.permit` drops automatically immediately after, releasing the slot.
    }
}

/// Distributed (Valkey/Redis) + bounded in-memory TTL store for async jobs.
#[derive(Clone)]
pub struct AsyncJobStore {
    redis: Option<Arc<RedisBackend>>,
    memory: Arc<StdMutex<MemoryStore>>,
    local_active: Arc<StdMutex<LocalActiveSlots>>,
    max_in_memory_entries: usize,
    max_in_memory_bytes: usize,
    max_concurrent_per_tenant: usize,
    max_concurrent_per_principal: usize,
    ttl: Duration,
    stale_running_after: Duration,
    heartbeat_interval: Duration,
}

impl Default for AsyncJobStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncJobStore {
    /// In-memory-only store (single-node dev & unit tests).
    pub fn new() -> Self {
        Self::with_limits(
            ASYNC_JOB_MAX_IN_MEMORY_ENTRIES,
            ASYNC_JOB_MAX_CONCURRENT_PER_TENANT,
            Duration::from_secs(ASYNC_JOB_TTL_SECS),
        )
    }

    /// Construct with custom bounds (useful for unit tests).
    pub fn with_limits(
        max_in_memory_entries: usize,
        max_concurrent_per_tenant: usize,
        ttl: Duration,
    ) -> Self {
        let tenant_cap = max_concurrent_per_tenant.max(1);
        let principal_cap = ASYNC_JOB_MAX_CONCURRENT_PER_PRINCIPAL.min(tenant_cap).max(1);
        Self {
            redis: None,
            memory: Arc::new(StdMutex::new(MemoryStore::default())),
            local_active: Arc::new(StdMutex::new(LocalActiveSlots::default())),
            max_in_memory_entries: max_in_memory_entries.max(1),
            max_in_memory_bytes: ASYNC_JOB_MAX_IN_MEMORY_BYTES,
            max_concurrent_per_tenant: tenant_cap,
            max_concurrent_per_principal: principal_cap,
            ttl,
            stale_running_after: Duration::from_secs(ASYNC_JOB_STALE_RUNNING_SECS),
            heartbeat_interval: ASYNC_JOB_HEARTBEAT_INTERVAL,
        }
    }

    /// Connect to Valkey/Redis with a 5-second initial connect timeout; if Redis
    /// is transiently unavailable at boot, retains the Redis backend config so
    /// subsequent operations reconnect lazily instead of stranding this replica
    /// in memory-only mode forever (`Fable P1-2`).
    pub async fn try_with_redis_url(redis_url: &str) -> Self {
        let trimmed = redis_url.trim();
        if trimmed.is_empty() {
            return Self::new();
        }
        if let Err(err) = redis::Client::open(trimmed) {
            warn!(
                redis_url = %redact_redis_url(trimmed),
                error = %err,
                "async_jobs: invalid Redis URL; using bounded in-memory fallback"
            );
            return Self::new();
        }
        let backend = Arc::new(RedisBackend::new(trimmed.to_string()));
        let _ = backend
            .get_connection(REDIS_BOOT_CONNECT_TIMEOUT, true)
            .await;
        Self {
            redis: Some(backend),
            ..Self::new()
        }
    }

    /// Atomically claim per-`(namespace, tenant_id)` AND per-principal
    /// concurrency slots and persist a new `pending` job record bound to `owner`.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_create_job(
        &self,
        namespace: &str,
        kind: &str,
        owner: AsyncJobOwner,
        permission_check: AsyncJobPermissionCheck,
        required_sources: Vec<String>,
        initial_progress: Option<String>,
    ) -> Result<(AsyncJobRecord, AsyncJobPermit), AsyncJobError> {
        let job_id = Uuid::now_v7().to_string();
        let principal_slot_id = owner.principal_slot_id();
        let permit = self
            .claim_concurrency_slot(namespace, &owner.tenant_id, &principal_slot_id, &job_id)
            .await?;

        let now = Utc::now();
        let record = AsyncJobRecord {
            job_id,
            namespace: namespace.to_string(),
            kind: kind.to_string(),
            status: AsyncJobStatus::Pending,
            progress: initial_progress,
            result_status: None,
            result: None,
            error: None,
            error_status: None,
            created_at: now,
            updated_at: now,
            tenant_id: owner.tenant_id,
            owner_principal_id: owner.principal_id,
            owner_principal_kind: owner.principal_kind,
            permission_check,
            required_sources,
        };
        self.save_record(&record).await;
        Ok((record, permit))
    }

    /// Update a job's status and progress message.
    pub async fn update_progress(
        &self,
        namespace: &str,
        job_id: &str,
        status: AsyncJobStatus,
        progress: Option<String>,
    ) {
        let Some(mut record) = self.load_record_raw(namespace, job_id).await else {
            return;
        };
        if record.status.is_terminal() {
            return;
        }
        record.status = status;
        record.progress = progress;
        record.updated_at = Utc::now();
        self.save_record(&record).await;
    }

    /// Bump `updated_at` on a live non-terminal job so staleness checks know the
    /// worker pod is still alive (`Fable P1-2`).
    pub async fn heartbeat_job(&self, namespace: &str, job_id: &str) {
        let never_finished = AtomicBool::new(false);
        let _ = self
            .heartbeat_job_if_live(namespace, job_id, &never_finished)
            .await;
    }

    /// Heartbeat helper that aborts immediately if `finished` flipped or the
    /// local/Redis record has already reached a terminal state (`Fable R2 P2-1`).
    async fn heartbeat_job_if_live(
        &self,
        namespace: &str,
        job_id: &str,
        finished: &AtomicBool,
    ) -> bool {
        if finished.load(Ordering::SeqCst) {
            return false;
        }
        let Some(mut record) = self.load_record_raw(namespace, job_id).await else {
            return false;
        };
        if record.status.is_terminal() || finished.load(Ordering::SeqCst) {
            return false;
        }
        record.updated_at = Utc::now();
        self.save_record_checked(&record, Some(finished)).await
    }

    /// Mark a job completed with its logical HTTP status code (`200`, `422`, etc.)
    /// and JSON response payload.
    pub async fn complete_job(
        &self,
        namespace: &str,
        job_id: &str,
        result_status: u16,
        result: serde_json::Value,
        progress: Option<String>,
    ) {
        let Some(mut record) = self.load_record_raw(namespace, job_id).await else {
            return;
        };
        if record.status == AsyncJobStatus::Completed {
            return;
        }
        record.status = AsyncJobStatus::Completed;
        record.result_status = Some(result_status);
        record.result = Some(result);
        record.error = None;
        record.error_status = None;
        if progress.is_some() {
            record.progress = progress;
        }
        record.updated_at = Utc::now();
        self.save_record(&record).await;
    }

    /// Mark a job failed with an HTTP status code and user-facing error message.
    /// Never overwrites an already-`Completed` job (`Fable R2 P2-1 + P3`).
    pub async fn fail_job(
        &self,
        namespace: &str,
        job_id: &str,
        error_status: u16,
        error: String,
    ) {
        let Some(mut record) = self.load_record_raw(namespace, job_id).await else {
            return;
        };
        if record.status == AsyncJobStatus::Completed {
            return;
        }
        record.status = AsyncJobStatus::Failed;
        record.error_status = Some(error_status);
        record.error = Some(error);
        record.updated_at = Utc::now();
        self.save_record(&record).await;
    }

    /// Look up a job strictly scoped to `namespace` AND exact `owner`
    /// (`tenant_id` + `principal_id` + `principal_kind`). Returns `None` on any
    /// miss, expiry, or ownership mismatch.
    ///
    /// If a non-terminal job has not been heartbeated within `stale_running_after`
    /// (default 180s), marks it failed so clients never wedge after a pod crash.
    pub async fn get_job_for_owner(
        &self,
        namespace: &str,
        job_id: &str,
        owner: &AsyncJobOwner,
    ) -> Option<AsyncJobRecord> {
        // Basic hygiene: reject non-UUID / oversized IDs before hitting Redis.
        if job_id.is_empty() || job_id.len() > 64 || Uuid::parse_str(job_id).is_err() {
            return None;
        }
        let mut record = self.load_record_raw(namespace, job_id).await?;
        if record.namespace != namespace
            || record.tenant_id != owner.tenant_id
            || record.owner_principal_id != owner.principal_id
            || record.owner_principal_kind != owner.principal_kind
        {
            return None;
        }
        if !record.status.is_terminal() {
            let stale_chrono = chrono::Duration::from_std(self.stale_running_after)
                .unwrap_or_else(|_| chrono::Duration::seconds(ASYNC_JOB_STALE_RUNNING_SECS as i64));
            if Utc::now().signed_duration_since(record.updated_at) > stale_chrono {
                record.status = AsyncJobStatus::Failed;
                record.error_status = Some(500);
                record.error = Some(
                    "Background worker restarted or timed out before completing this job. Please retry."
                        .to_string(),
                );
                record.updated_at = Utc::now();
                // If the job completed concurrently in memory, `save_record_checked`
                // refuses the regression and we return the fresher terminal record.
                if !self.save_record_checked(&record, None).await {
                    if let Some(fresher) = self.load_in_memory(namespace, job_id) {
                        return Some(fresher);
                    }
                }
            }
        }
        Some(record)
    }

    /// Current in-process active count for `(namespace, tenant_id)` (diagnostic / test helper).
    pub fn local_active_count(&self, namespace: &str, tenant_id: &str) -> usize {
        self.local_active
            .lock()
            .ok()
            .and_then(|m| {
                m.by_tenant
                    .get(&(namespace.to_string(), tenant_id.to_string()))
                    .copied()
            })
            .unwrap_or(0)
    }

    /// Current number of cached in-memory entries (diagnostic / test helper).
    pub fn in_memory_len(&self) -> usize {
        self.memory.lock().map(|m| m.entries.len()).unwrap_or(0)
    }

    /// Current estimated retained bytes in the in-memory fallback map (diagnostic / test helper).
    pub fn in_memory_bytes(&self) -> usize {
        self.memory.lock().map(|m| m.total_bytes).unwrap_or(0)
    }

    async fn claim_concurrency_slot(
        &self,
        namespace: &str,
        tenant_id: &str,
        principal_id: &str,
        job_id: &str,
    ) -> Result<AsyncJobPermit, AsyncJobError> {
        // 1. Check & increment local per-process tenant + principal caps atomically
        //    under one lock, and IMMEDIATELY construct the RAII `AsyncJobPermit`
        //    BEFORE any `.await` so future cancellation can never leak a slot (Fable P1-1).
        let mut permit = {
            let mut active = self
                .local_active
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let tenant_key = (namespace.to_string(), tenant_id.to_string());
            let cur_tenant = active.by_tenant.get(&tenant_key).copied().unwrap_or(0);
            if cur_tenant >= self.max_concurrent_per_tenant {
                return Err(AsyncJobError::TooManyConcurrentJobs {
                    limit: self.max_concurrent_per_tenant,
                });
            }
            let principal_key = (
                namespace.to_string(),
                tenant_id.to_string(),
                principal_id.to_string(),
            );
            let cur_principal = active.by_principal.get(&principal_key).copied().unwrap_or(0);
            if cur_principal >= self.max_concurrent_per_principal {
                return Err(AsyncJobError::TooManyConcurrentJobsForPrincipal {
                    limit: self.max_concurrent_per_principal,
                });
            }
            active.by_tenant.insert(tenant_key, cur_tenant + 1);
            active.by_principal.insert(principal_key, cur_principal + 1);

            AsyncJobPermit {
                namespace: namespace.to_string(),
                tenant_id: tenant_id.to_string(),
                principal_id: principal_id.to_string(),
                job_id: job_id.to_string(),
                local_active: Arc::clone(&self.local_active),
                redis: self.redis.clone(),
                redis_claim_attempted: false,
                released: false,
            }
        };

        // 2. When Redis is configured (and reachable), claim cluster-wide tenant +
        //    principal slots atomically. If this `.await` is cancelled or returns Err,
        //    dropping `permit` automatically decrements both local counters AND issues
        //    idempotent `ZREM` cleanup (`Fable P1-1 + R2 P2-2`)!
        if let Some(redis) = &self.redis {
            if let Some(mut conn) = redis
                .get_connection(REDIS_LAZY_RECONNECT_TIMEOUT, false)
                .await
            {
                // Mark BEFORE awaiting `EVAL` so a mid-EVAL timeout or cancellation
                // still triggers idempotent `ZREM` cleanup on drop.
                permit.redis_claim_attempted = true;
                let (tenant_slots_key, principal_slots_key) = permit.slot_keys();
                let now_secs = Utc::now().timestamp();
                let expires_secs = now_secs + ASYNC_JOB_SLOT_TTL_SECS;
                let script = redis::Script::new(CLAIM_SLOT_SCRIPT);
                let res: redis::RedisResult<i32> = bounded(
                    script
                        .key(&tenant_slots_key)
                        .key(&principal_slots_key)
                        .arg(now_secs)
                        .arg(self.max_concurrent_per_tenant as i64)
                        .arg(self.max_concurrent_per_principal as i64)
                        .arg(expires_secs)
                        .arg(job_id)
                        .arg(ASYNC_JOB_SLOT_TTL_SECS + 60)
                        .invoke_async(&mut conn),
                )
                .await;
                match res {
                    Ok(1) => {}
                    Ok(0) => {
                        permit.redis_claim_attempted = false;
                        return Err(AsyncJobError::TooManyConcurrentJobs {
                            limit: self.max_concurrent_per_tenant,
                        });
                    }
                    Ok(-1) => {
                        permit.redis_claim_attempted = false;
                        return Err(AsyncJobError::TooManyConcurrentJobsForPrincipal {
                            limit: self.max_concurrent_per_principal,
                        });
                    }
                    Ok(_) => {
                        permit.redis_claim_attempted = false;
                        return Err(AsyncJobError::TooManyConcurrentJobs {
                            limit: self.max_concurrent_per_tenant,
                        });
                    }
                    Err(err) => {
                        // Redis timed out or failed mid-EVAL — keep `redis_claim_attempted = true`
                        // so releasing/dropping `permit` runs idempotent `ZREM` in case Redis
                        // committed the `ZADD` before the timeout fired.
                        warn!(
                            error = %err,
                            namespace,
                            "async_jobs: Redis concurrency claim failed; enforcing local per-pod cap"
                        );
                    }
                }
            }
        }

        Ok(permit)
    }

    async fn save_record(&self, record: &AsyncJobRecord) {
        let _ = self.save_record_checked(record, None).await;
    }

    /// Persist `record` to local bounded memory and Redis, refusing to regress a
    /// terminal status (`Completed > Failed > Running > Pending`) or write after
    /// an optional `abort_if_true` guard flipped (`Fable R2 P2-1 + P3`).
    async fn save_record_checked(
        &self,
        record: &AsyncJobRecord,
        abort_if_true: Option<&AtomicBool>,
    ) -> bool {
        if abort_if_true.is_some_and(|f| f.load(Ordering::SeqCst)) {
            return false;
        }
        let serialized = match serde_json::to_string(record) {
            Ok(s) => s,
            Err(err) => {
                warn!(error = %err, job_id = %record.job_id, "async_jobs: serialize failed");
                return false;
            }
        };
        let approx_bytes = serialized.len();
        if !self.save_in_memory(record, approx_bytes, abort_if_true) {
            return false;
        }

        let Some(redis) = &self.redis else {
            return true;
        };
        let key = redis_job_key(&record.namespace, &record.job_id);
        let ttl_secs = self.ttl.as_secs().max(1);
        let max_attempts = if record.status.is_terminal() {
            REDIS_TERMINAL_WRITE_ATTEMPTS
        } else {
            1
        };

        for attempt in 0..max_attempts {
            if abort_if_true.is_some_and(|f| f.load(Ordering::SeqCst)) {
                return false;
            }
            if let Some(mut conn) = redis
                .get_connection(REDIS_LAZY_RECONNECT_TIMEOUT, false)
                .await
            {
                if abort_if_true.is_some_and(|f| f.load(Ordering::SeqCst)) {
                    return false;
                }
                let res: redis::RedisResult<()> =
                    bounded(conn.set_ex(&key, serialized.as_str(), ttl_secs)).await;
                match res {
                    Ok(()) => return true,
                    Err(err) => {
                        if attempt + 1 < max_attempts {
                            debug!(
                                error = %err,
                                job_id = %record.job_id,
                                attempt = attempt + 1,
                                "async_jobs: retrying terminal Redis SETEX"
                            );
                            tokio::time::sleep(Duration::from_millis(50 * (attempt as u64 + 1) * (attempt as u64 + 1)))
                                .await;
                        } else {
                            warn!(
                                error = %err,
                                job_id = %record.job_id,
                                terminal = record.status.is_terminal(),
                                "async_jobs: Redis SETEX failed; retained in local bounded fallback"
                            );
                        }
                    }
                }
            } else if attempt + 1 < max_attempts {
                tokio::time::sleep(Duration::from_millis(50 * (attempt as u64 + 1))).await;
            }
        }
        true
    }

    async fn load_record_raw(&self, namespace: &str, job_id: &str) -> Option<AsyncJobRecord> {
        let local_copy = self.load_in_memory(namespace, job_id);
        let mut redis_copy: Option<AsyncJobRecord> = None;

        if let Some(redis) = &self.redis {
            if let Some(mut conn) = redis
                .get_connection(REDIS_LAZY_RECONNECT_TIMEOUT, false)
                .await
            {
                let key = redis_job_key(namespace, job_id);
                match bounded(conn.get::<_, Option<String>>(&key)).await {
                    Ok(Some(raw)) => match serde_json::from_str::<AsyncJobRecord>(&raw) {
                        Ok(rec) => redis_copy = Some(rec),
                        Err(err) => {
                            warn!(
                                error = %err,
                                job_id,
                                "async_jobs: failed deserializing Redis job record"
                            );
                        }
                    },
                    Ok(None) => {}
                    Err(err) => {
                        debug!(error = %err, job_id, "async_jobs: Redis GET failed; checking local fallback");
                    }
                }
            }
        }

        pick_fresher_record(redis_copy, local_copy)
    }

    fn save_in_memory(
        &self,
        record: &AsyncJobRecord,
        approx_bytes: usize,
        abort_if_true: Option<&AtomicBool>,
    ) -> bool {
        let now = Utc::now();
        let expires_at = now
            + chrono::Duration::from_std(self.ttl)
                .unwrap_or_else(|_| chrono::Duration::seconds(ASYNC_JOB_TTL_SECS as i64));
        let mem_key = memory_key(&record.namespace, &record.job_id);
        let mut guard = self.memory.lock().unwrap_or_else(|e| e.into_inner());

        if abort_if_true.is_some_and(|f| f.load(Ordering::SeqCst)) {
            return false;
        }

        // Sweep expired entries first and keep `total_bytes` exact.
        let expired_keys: Vec<String> = guard
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_keys {
            if let Some(old) = guard.entries.remove(&k) {
                guard.total_bytes = guard.total_bytes.saturating_sub(old.approx_bytes);
            }
        }

        // Reject lifecycle regressions under the memory lock: never let a stale
        // heartbeat overwrite a terminal state, and never let `Failed` overwrite
        // `Completed` (`Fable R2 P2-1 + P3`).
        if let Some(existing) = guard.entries.get(&mem_key) {
            if record.status.precedence() < existing.record.status.precedence() {
                return false;
            }
        }

        if let Some(existing) = guard.entries.remove(&mem_key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(existing.approx_bytes);
        }

        // Enforce both hard entry count cap AND total retained byte cap; prefer
        // evicting oldest terminal jobs before touching any active running jobs.
        while !guard.entries.is_empty()
            && (guard.entries.len() >= self.max_in_memory_entries
                || guard.total_bytes.saturating_add(approx_bytes) > self.max_in_memory_bytes)
        {
            let victim = guard
                .entries
                .iter()
                .filter(|(_, e)| e.record.status.is_terminal())
                .min_by_key(|(_, e)| e.record.updated_at)
                .or_else(|| guard.entries.iter().min_by_key(|(_, e)| e.record.updated_at))
                .map(|(k, _)| k.clone());
            let Some(k) = victim else { break };
            if let Some(old) = guard.entries.remove(&k) {
                guard.total_bytes = guard.total_bytes.saturating_sub(old.approx_bytes);
            }
        }

        guard.total_bytes = guard.total_bytes.saturating_add(approx_bytes);
        guard.entries.insert(
            mem_key,
            MemoryEntry {
                record: record.clone(),
                expires_at,
                approx_bytes,
            },
        );
        true
    }

    fn load_in_memory(&self, namespace: &str, job_id: &str) -> Option<AsyncJobRecord> {
        let now = Utc::now();
        let mem_key = memory_key(namespace, job_id);
        let mut guard = self.memory.lock().unwrap_or_else(|e| e.into_inner());
        let is_expired = guard
            .entries
            .get(&mem_key)
            .is_some_and(|entry| entry.expires_at <= now);
        if is_expired {
            if let Some(old) = guard.entries.remove(&mem_key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(old.approx_bytes);
            }
            return None;
        }
        guard.entries.get(&mem_key).map(|entry| entry.record.clone())
    }

    fn fail_in_memory_sync(&self, namespace: &str, job_id: &str, error_status: u16, error: String) {
        let mem_key = memory_key(namespace, job_id);
        let mut guard = self.memory.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.entries.get_mut(&mem_key) {
            if !entry.record.status.is_terminal() {
                entry.record.status = AsyncJobStatus::Failed;
                entry.record.error_status = Some(error_status);
                entry.record.error = Some(error);
                entry.record.updated_at = Utc::now();
            }
        }
    }
}

/// Prefer higher lifecycle precedence (`Completed > Failed > Running > Pending`)
/// so a failed Redis terminal write or stale auto-fail never overrides a real
/// completion; within the same precedence, prefer the copy with the newer
/// `updated_at` (`Fable P1-2 + R2 P2-1 + P3`).
fn pick_fresher_record(
    redis_copy: Option<AsyncJobRecord>,
    local_copy: Option<AsyncJobRecord>,
) -> Option<AsyncJobRecord> {
    match (redis_copy, local_copy) {
        (Some(r), Some(l)) => {
            let lp = l.status.precedence();
            let rp = r.status.precedence();
            if lp > rp {
                Some(l)
            } else if rp > lp {
                Some(r)
            } else if l.updated_at > r.updated_at {
                Some(l)
            } else {
                Some(r)
            }
        }
        (Some(r), None) => Some(r),
        (None, Some(l)) => Some(l),
        (None, None) => None,
    }
}

async fn refresh_redis_slots(
    redis: &RedisBackend,
    tenant_slots_key: &str,
    principal_slots_key: &str,
    job_id: &str,
) {
    let Some(mut conn) = redis
        .get_connection(REDIS_LAZY_RECONNECT_TIMEOUT, false)
        .await
    else {
        return;
    };
    let expires_secs = Utc::now().timestamp() + ASYNC_JOB_SLOT_TTL_SECS;
    let script = redis::Script::new(REFRESH_SLOT_SCRIPT);
    let res: redis::RedisResult<i32> = bounded(
        script
            .key(tenant_slots_key)
            .key(principal_slots_key)
            .arg(expires_secs)
            .arg(job_id)
            .arg(ASYNC_JOB_SLOT_TTL_SECS + 60)
            .invoke_async(&mut conn),
    )
    .await;
    if let Err(err) = res {
        debug!(error = %err, job_id, "async_jobs: Redis slot lease refresh failed");
    }
}

fn memory_key(namespace: &str, job_id: &str) -> String {
    format!("{namespace}:{job_id}")
}

fn redis_job_key(namespace: &str, job_id: &str) -> String {
    format!("{ASYNC_JOB_KEY_PREFIX}:{namespace}:{job_id}")
}

fn redis_slots_key(namespace: &str, tenant_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{ASYNC_JOB_SLOTS_KEY_PREFIX}:{namespace}:{}", &digest[..16])
}

fn redis_principal_slots_key(namespace: &str, tenant_id: &str, principal_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tenant_id.as_bytes());
    hasher.update(b":");
    hasher.update(principal_id.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!(
        "{ASYNC_JOB_PRINCIPAL_SLOTS_KEY_PREFIX}:{namespace}:{}",
        &digest[..16]
    )
}

fn decrement_local_slots(
    local_active: &Arc<StdMutex<LocalActiveSlots>>,
    namespace: &str,
    tenant_id: &str,
    principal_id: &str,
) {
    let mut guard = local_active.lock().unwrap_or_else(|e| e.into_inner());
    let tenant_key = (namespace.to_string(), tenant_id.to_string());
    if let Some(cnt) = guard.by_tenant.get_mut(&tenant_key) {
        if *cnt <= 1 {
            guard.by_tenant.remove(&tenant_key);
        } else {
            *cnt -= 1;
        }
    }
    let principal_key = (
        namespace.to_string(),
        tenant_id.to_string(),
        principal_id.to_string(),
    );
    if let Some(cnt) = guard.by_principal.get_mut(&principal_key) {
        if *cnt <= 1 {
            guard.by_principal.remove(&principal_key);
        } else {
            *cnt -= 1;
        }
    }
}

async fn bounded<T>(
    op: impl std::future::Future<Output = redis::RedisResult<T>>,
) -> redis::RedisResult<T> {
    tokio::time::timeout(REDIS_OP_TIMEOUT, op)
        .await
        .unwrap_or_else(|_| {
            Err(redis::RedisError::from(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "async_jobs: Redis command timed out",
            )))
        })
}

fn redact_redis_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            if parsed.password().is_some() {
                let _ = parsed.set_password(Some("***"));
            }
            if !parsed.username().is_empty() {
                let _ = parsed.set_username("***");
            }
            parsed.to_string()
        }
        Err(_) => "<invalid-redis-url>".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn owner(tenant: &str, principal: Uuid, kind: AsyncJobPrincipalKind) -> AsyncJobOwner {
        AsyncJobOwner {
            tenant_id: tenant.to_string(),
            principal_id: principal,
            principal_kind: kind,
        }
    }

    #[tokio::test]
    async fn lifecycle_progress_complete_including_logical_422_and_fail() {
        let store = AsyncJobStore::new();
        let uid = Uuid::now_v7();
        let o = owner("acme", uid, AsyncJobPrincipalKind::Session);

        let (rec, permit) = store
            .try_create_job(
                "parsers_forge",
                "repair",
                o.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:edit".into()]),
                vec!["acme_fw".into()],
                Some("Starting...".into()),
            )
            .await
            .expect("create job");
        assert_eq!(rec.status, AsyncJobStatus::Pending);
        assert_eq!(store.local_active_count("parsers_forge", "acme"), 1);

        store
            .update_progress(
                "parsers_forge",
                &rec.job_id,
                AsyncJobStatus::Running,
                Some("Running drift repair & golden regression gate...".into()),
            )
            .await;

        let mid = store
            .get_job_for_owner("parsers_forge", &rec.job_id, &o)
            .await
            .expect("owner sees running job");
        assert_eq!(mid.status, AsyncJobStatus::Running);
        assert_eq!(
            mid.progress.as_deref(),
            Some("Running drift repair & golden regression gate...")
        );

        // Logical 422 preserves full JSON payload for UI diagnostics.
        store
            .complete_job(
                "parsers_forge",
                &rec.job_id,
                422,
                json!({ "repaired_yaml": "name: acme_fw", "promotion_allowed": false }),
                Some("Gate blocked promotion".into()),
            )
            .await;
        permit.release();
        assert_eq!(store.local_active_count("parsers_forge", "acme"), 0);

        let done = store
            .get_job_for_owner("parsers_forge", &rec.job_id, &o)
            .await
            .expect("owner sees completed 422 job");
        assert_eq!(done.status, AsyncJobStatus::Completed);
        assert_eq!(done.result_status, Some(422));
        assert_eq!(
            done.result.as_ref().and_then(|v| v.get("repaired_yaml")),
            Some(&json!("name: acme_fw"))
        );
    }

    #[tokio::test]
    async fn strict_owner_tenant_credential_and_namespace_isolation() {
        let store = AsyncJobStore::new();
        let user_a = Uuid::now_v7();
        let user_b = Uuid::now_v7();
        let owner_a = owner("tenant-a", user_a, AsyncJobPrincipalKind::Session);

        let (rec, _permit) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                owner_a.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect("create job");

        // Exact owner matches.
        assert!(store
            .get_job_for_owner("parsers_forge", &rec.job_id, &owner_a)
            .await
            .is_some());

        // Cross-tenant rejected.
        let other_tenant = owner("tenant-b", user_a, AsyncJobPrincipalKind::Session);
        assert!(store
            .get_job_for_owner("parsers_forge", &rec.job_id, &other_tenant)
            .await
            .is_none());

        // Cross-user rejected.
        let other_user = owner("tenant-a", user_b, AsyncJobPrincipalKind::Session);
        assert!(store
            .get_job_for_owner("parsers_forge", &rec.job_id, &other_user)
            .await
            .is_none());

        // Same user_id via API key instead of Session rejected.
        let api_key_same_id = owner("tenant-a", user_a, AsyncJobPrincipalKind::ApiKey);
        assert!(store
            .get_job_for_owner("parsers_forge", &rec.job_id, &api_key_same_id)
            .await
            .is_none());

        // Cross-namespace rejected.
        assert!(store
            .get_job_for_owner("hunts_recon", &rec.job_id, &owner_a)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn enforces_per_tenant_and_per_principal_concurrency_caps_and_releases_on_drop() {
        // Default store: tenant cap 4, principal sub-cap 2.
        let store = AsyncJobStore::new();
        let u1 = Uuid::now_v7();
        let u2 = Uuid::now_v7();
        let u3 = Uuid::now_v7();
        let o1 = owner("tenant-a", u1, AsyncJobPrincipalKind::Session);
        let o2 = owner("tenant-a", u2, AsyncJobPrincipalKind::Session);
        let o3 = owner("tenant-a", u3, AsyncJobPrincipalKind::Session);
        let o_other_tenant = owner("tenant-b", u1, AsyncJobPrincipalKind::Session);

        let (_r1, p1) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o1.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect("u1 slot 1");
        let (_r2, p2) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o1.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect("u1 slot 2");

        // u1's 3rd job hits per-principal sub-cap (2), NOT starving u2!
        let err_principal = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o1.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect_err("u1 3rd concurrent job should hit principal cap");
        assert!(matches!(
            err_principal,
            AsyncJobError::TooManyConcurrentJobsForPrincipal { limit: 2 }
        ));

        // u2 in the SAME tenant can still claim 2 slots up to tenant cap (4).
        let (_r3, p3) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o2.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect("u2 slot 1");
        let (_r4, p4) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o2.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect("u2 slot 2");

        // u3 hits the tenant-wide cap (4).
        let err_tenant = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o3.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect_err("5th tenant job hits tenant cap");
        assert!(matches!(
            err_tenant,
            AsyncJobError::TooManyConcurrentJobs { limit: 4 }
        ));

        // tenant-b is unaffected.
        let (_rb, _pb) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o_other_tenant,
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect("other tenant gets its own quota");

        // Dropping p1 frees both tenant and u1 principal slots.
        drop(p1);
        let (_r5, _p5) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o1,
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .expect("slot freed after drop");
        drop(p2);
        drop(p3);
        drop(p4);
    }

    #[tokio::test]
    async fn bounded_in_memory_store_caps_entries_bytes_and_expires_ttl() {
        let mut store = AsyncJobStore::with_limits(3, 10, Duration::from_secs(60));
        store.max_in_memory_bytes = 2048;
        let o = owner("default", Uuid::now_v7(), AsyncJobPrincipalKind::Session);

        for i in 0..5 {
            let (rec, permit) = store
                .try_create_job(
                    "parsers_forge",
                    "synth",
                    o.clone(),
                    AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                    vec![],
                    None,
                )
                .await
                .unwrap();
            let big = "x".repeat(700);
            store
                .complete_job(
                    "parsers_forge",
                    &rec.job_id,
                    200,
                    json!({"i": i, "pad": big}),
                    None,
                )
                .await;
            permit.release();
        }
        assert!(store.in_memory_len() <= 3);
        assert!(store.in_memory_bytes() <= 2048);

        // Short TTL expires entries cleanly.
        let tiny_ttl = AsyncJobStore::with_limits(16, 4, Duration::from_millis(20));
        let (rec, permit) = tiny_ttl
            .try_create_job(
                "parsers_forge",
                "synth",
                o.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .unwrap();
        permit.release();
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(tiny_ttl
            .get_job_for_owner("parsers_forge", &rec.job_id, &o)
            .await
            .is_none());
    }

    #[tokio::test]
    async fn guard_marks_failed_and_releases_slot_if_dropped_without_finishing() {
        let store = Arc::new(AsyncJobStore::new());
        let o = owner("default", Uuid::now_v7(), AsyncJobPrincipalKind::Session);
        let (rec, permit) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                None,
            )
            .await
            .unwrap();
        let job_id = rec.job_id.clone();

        {
            let guard = AsyncJobGuard::new(Arc::clone(&store), "parsers_forge", &job_id, permit);
            guard.set_running(Some("Working...".into())).await;
            // Drop without complete/fail (simulates panic/abort).
        }

        assert_eq!(store.local_active_count("parsers_forge", "default"), 0);
        let after = store
            .get_job_for_owner("parsers_forge", &job_id, &o)
            .await
            .expect("record still readable");
        assert_eq!(after.status, AsyncJobStatus::Failed);
        assert_eq!(after.error_status, Some(500));
    }

    #[test]
    fn pick_fresher_record_prefers_terminal_and_newer_copy() {
        let now = Utc::now();
        let older = now - chrono::Duration::seconds(10);
        let uid = Uuid::now_v7();
        let make = |status: AsyncJobStatus, updated_at: DateTime<Utc>| AsyncJobRecord {
            job_id: Uuid::now_v7().to_string(),
            namespace: "parsers_forge".into(),
            kind: "synth".into(),
            status,
            progress: None,
            result_status: if status == AsyncJobStatus::Completed {
                Some(200)
            } else {
                None
            },
            result: None,
            error: None,
            error_status: None,
            created_at: older,
            updated_at,
            tenant_id: "default".into(),
            owner_principal_id: uid,
            owner_principal_kind: AsyncJobPrincipalKind::Session,
            permission_check: AsyncJobPermissionCheck::AllOf(vec![]),
            required_sources: vec![],
        };

        // Local terminal copy beats stale Redis `running` copy even if timestamps race.
        let redis_running = make(AsyncJobStatus::Running, now);
        let local_done = make(AsyncJobStatus::Completed, older);
        let picked = pick_fresher_record(Some(redis_running), Some(local_done)).unwrap();
        assert_eq!(picked.status, AsyncJobStatus::Completed);

        // When both non-terminal, newer updated_at wins.
        let redis_older = make(AsyncJobStatus::Running, older);
        let local_newer = make(AsyncJobStatus::Running, now);
        let picked2 = pick_fresher_record(Some(redis_older), Some(local_newer)).unwrap();
        assert_eq!(picked2.updated_at, now);
    }

    #[tokio::test]
    async fn stale_running_job_auto_fails_instead_of_wedging_pollers() {
        let mut store = AsyncJobStore::new();
        store.stale_running_after = Duration::from_millis(25);
        let o = owner("default", Uuid::now_v7(), AsyncJobPrincipalKind::Session);
        let (rec, _permit) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                Some("Running...".into()),
            )
            .await
            .unwrap();
        store
            .update_progress(
                "parsers_forge",
                &rec.job_id,
                AsyncJobStatus::Running,
                Some("Working...".into()),
            )
            .await;

        tokio::time::sleep(Duration::from_millis(45)).await;
        let stale = store
            .get_job_for_owner("parsers_forge", &rec.job_id, &o)
            .await
            .expect("record still returned as failed");
        assert_eq!(stale.status, AsyncJobStatus::Failed);
        assert_eq!(stale.error_status, Some(500));
        assert!(stale
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("restarted or timed out"));
    }

    #[tokio::test]
    async fn cancelling_claim_future_mid_redis_wait_never_leaks_local_slot() {
        // Point at a non-routable TEST-NET address so Redis connect stalls briefly
        // while we drop the future mid-claim — RAII permit MUST decrement local slot!
        let backend = Arc::new(RedisBackend::new("redis://192.0.2.1:6379".to_string()));
        let mut store = AsyncJobStore::new();
        store.redis = Some(backend);
        let o = owner("tenant-cancel", Uuid::now_v7(), AsyncJobPrincipalKind::Session);

        let fut = store.try_create_job(
            "parsers_forge",
            "synth",
            o.clone(),
            AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
            vec![],
            None,
        );
        // Cancel immediately after starting while awaiting Redis connect.
        let _ = tokio::time::timeout(Duration::from_millis(15), fut).await;
        assert_eq!(
            store.local_active_count("parsers_forge", "tenant-cancel"),
            0,
            "local slot counter must never leak when claim future is cancelled"
        );
    }

    #[tokio::test]
    async fn heartbeat_stops_cleanly_and_completed_cannot_be_overwritten_by_fail_or_heartbeat() {
        let mut store = AsyncJobStore::new();
        store.heartbeat_interval = Duration::from_millis(10);
        let store = Arc::new(store);
        let o = owner("default", Uuid::now_v7(), AsyncJobPrincipalKind::Session);
        let (rec, permit) = store
            .try_create_job(
                "parsers_forge",
                "synth",
                o.clone(),
                AsyncJobPermissionCheck::AllOf(vec!["parsers:create".into()]),
                vec![],
                Some("Working".into()),
            )
            .await
            .unwrap();
        let guard = AsyncJobGuard::new(Arc::clone(&store), "parsers_forge", &rec.job_id, permit);
        guard.set_running(Some("Running...".into())).await;
        // Let multiple heartbeat ticks run while active.
        tokio::time::sleep(Duration::from_millis(35)).await;

        // Complete the job while the heartbeat task is active.
        guard
            .complete(200, serde_json::json!({ "ok": true }), Some("Done".into()))
            .await;

        let completed = store
            .get_job_for_owner("parsers_forge", &rec.job_id, &o)
            .await
            .unwrap();
        assert_eq!(completed.status, AsyncJobStatus::Completed);
        let completed_at = completed.updated_at;

        // Wait across several heartbeat intervals: heartbeat must have exited cleanly
        // and must NOT advance `updated_at` or overwrite `Completed`.
        tokio::time::sleep(Duration::from_millis(45)).await;
        let after_wait = store
            .get_job_for_owner("parsers_forge", &rec.job_id, &o)
            .await
            .unwrap();
        assert_eq!(after_wait.status, AsyncJobStatus::Completed);
        assert_eq!(after_wait.updated_at, completed_at);

        // Explicit late `fail_job` or `heartbeat_job` must NEVER overwrite `Completed`.
        store
            .fail_job("parsers_forge", &rec.job_id, 500, "late stale fail".into())
            .await;
        store.heartbeat_job("parsers_forge", &rec.job_id).await;
        let still_completed = store
            .get_job_for_owner("parsers_forge", &rec.job_id, &o)
            .await
            .unwrap();
        assert_eq!(still_completed.status, AsyncJobStatus::Completed);
        assert_eq!(still_completed.result_status, Some(200));
        assert!(still_completed.error.is_none());

        // `pick_fresher_record` prefers `Completed` over a newer `Failed` copy.
        let mut fake_failed = still_completed.clone();
        fake_failed.status = AsyncJobStatus::Failed;
        fake_failed.updated_at = Utc::now() + chrono::Duration::seconds(10);
        let picked = pick_fresher_record(Some(fake_failed), Some(still_completed)).unwrap();
        assert_eq!(picked.status, AsyncJobStatus::Completed);
    }
}
