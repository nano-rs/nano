// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cluster-wide API mutation fence for consistent cross-store backups.

use axum::{
    body::Body,
    extract::{Request, State},
    http::Method,
    middleware::Next,
    response::Response,
};
use futures::StreamExt;
use nanosiem_api_lib::ApiError;
use sqlx::{
    pool::PoolConnection,
    postgres::{PgConnection, PgPoolOptions},
    Connection as _, PgPool, Postgres,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

/// Session/xact advisory lock shared with `scripts/nano-upgrade.py`.
const BACKUP_MUTATION_LOCK_ID: i64 = 5_000_003;
const BACKUP_MUTATION_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock_shared($1)";

/// One connection per API process, independent of concurrent request count.
/// The previous per-request pool had four connections, so request five waited
/// for an entire earlier handler (including uploads and streams) to finish.
/// Keeping this at `1` also preserves the tight per-enclave PostgreSQL role
/// connection budget on hosted enclaves; non-starvation on timed-out or broken
/// sockets is enforced via [`FenceConnGuard`] synchronous detach + bounded
/// `after_release` ping rather than extra pool slots.
const FENCE_LOCK_POOL_CONNECTIONS: u32 = 1;
const FENCE_LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
/// Keep idle lock-pool sockets below PlanetScale's ~60s proxy recycle window.
const FENCE_LOCK_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Bound background `after_release` ping so a socket that dies right after
/// `ROLLBACK` is hard-closed promptly instead of wedging sqlx's timeout-less
/// post-drop `return_to_pool()` ping indefinitely.
const FENCE_LOCK_RETURN_PING_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound out-of-band `close_hard()` on detached timed-out/broken sockets so
/// detached TCP connections do not pile up under cancellation bursts.
const FENCE_LOCK_CLOSE_TIMEOUT: Duration = Duration::from_millis(250);
/// Up to 2 retries (3 attempts) so a mid-idle proxy recycle followed by a
/// fresh-connect `SSLRequest: 0x00` recovers cleanly without a false 503.
const FENCE_TRANSIENT_MAX_RETRIES: usize = 2;
/// Cap timeout-class retries (`Io(TimedOut)` on a stale/black-holed idle socket
/// under `test_before_acquire(false)`) at 1 retry (2 attempts) so stale sockets
/// recover cleanly without multiplying outage latency. `PoolTimedOut` is NOT
/// retried here because `sqlx::Pool` already retries connect errors up to
/// `acquire_timeout`.
const FENCE_TIMEOUT_MAX_RETRIES: usize = 1;

/// Owns a checked-out PostgreSQL pool connection while it performs fallible,
/// timeout-bounded, or transaction-scoped fence work.
///
/// Dropping the guard without explicitly calling [`release_clean`] detaches
/// the connection from its pool synchronously (freeing the pool permit in O(1)
/// with zero await) and closes the underlying socket out-of-band. This ensures
/// that timeouts, transient socket errors, panics, or cancelled HTTP requests
/// during `BEGIN`, advisory-lock acquisition, status checks, or `ROLLBACK` can
/// never leave `sqlx::PoolConnection::return_to_pool()` wedged on a dead proxy
/// socket starving the pool.
struct FenceConnGuard {
    conn: Option<PoolConnection<Postgres>>,
}

impl FenceConnGuard {
    fn new(conn: PoolConnection<Postgres>) -> Self {
        Self { conn: Some(conn) }
    }

    fn as_pg_mut(&mut self) -> &mut PgConnection {
        self.conn
            .as_deref_mut()
            .expect("backup mutation fence connection guard already consumed")
    }

    /// Return a verified-idle, non-transactional connection back to its pool.
    fn release_clean(mut self) {
        drop(self.conn.take());
    }

    /// Detach the connection from its pool immediately and close it out-of-band.
    fn discard(mut self) {
        if let Some(conn) = self.conn.take() {
            discard_pool_connection(conn);
        }
    }

    /// Roll back an open shared-lock transaction within `timeout`.
    ///
    /// Keeps ownership inside `self` across the `.await` so future cancellation
    /// still triggers `Drop` -> `discard_pool_connection`. Only a confirmed
    /// clean `ROLLBACK` returns the socket to the pool for reuse.
    async fn rollback_or_discard(mut self, timeout: Duration) {
        if timeout.is_zero() {
            tracing::error!(
                "backup mutation fence transaction rollback budget exhausted; discarding lock connection"
            );
            self.discard();
            return;
        }
        let result = tokio::time::timeout(
            timeout,
            sqlx::raw_sql("ROLLBACK").execute(self.as_pg_mut()),
        )
        .await;
        match result {
            Ok(Ok(_)) => self.release_clean(),
            Ok(Err(error)) => {
                tracing::error!(
                    %error,
                    "backup mutation fence transaction rollback failed; discarding lock connection"
                );
                self.discard();
            }
            Err(_) => {
                tracing::error!(
                    "backup mutation fence transaction rollback timed out; discarding lock connection"
                );
                self.discard();
            }
        }
    }
}

impl Drop for FenceConnGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            discard_pool_connection(conn);
        }
    }
}

fn discard_pool_connection(conn: PoolConnection<Postgres>) {
    // `detach()` synchronously decrements pool size and releases the semaphore
    // permit without waiting on a half-open proxy socket. Closing the detached
    // connection out-of-band tears down the TCP stream so PostgreSQL aborts
    // any open transaction and releases `pg_advisory_xact_lock_shared` promptly.
    let raw = conn.detach();
    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
        runtime.spawn(async move {
            let _ = tokio::time::timeout(FENCE_LOCK_CLOSE_TIMEOUT, raw.close_hard()).await;
        });
    }
}

#[derive(Default)]
struct FenceState {
    in_flight: usize,
    lock_tx: Option<FenceConnGuard>,
}

struct FenceInner {
    check_pool: PgPool,
    lock_pool: PgPool,
    lock_acquire_timeout: Duration,
    state: Mutex<FenceState>,
}

/// Process-local admission counter backed by one cluster-visible shared lock.
///
/// The first accepted mutation acquires the PostgreSQL advisory lock. Later
/// mutations share that lock and only perform a short flag read on the normal
/// handler pool. The last mutation releases it. Thus the coordinator still
/// drains every in-flight mutation on every API replica, without holding one
/// dedicated database connection per request.
#[derive(Clone)]
pub struct BackupMutationFence {
    inner: Arc<FenceInner>,
}

impl BackupMutationFence {
    pub fn new(check_pool: PgPool, database_url: &str) -> Self {
        Self::build(check_pool, database_url, FENCE_LOCK_ACQUIRE_TIMEOUT)
    }

    #[cfg(test)]
    fn new_with_lock_timeout(
        check_pool: PgPool,
        database_url: &str,
        lock_acquire_timeout: Duration,
    ) -> Self {
        Self::build(check_pool, database_url, lock_acquire_timeout)
    }

    fn build(check_pool: PgPool, database_url: &str, lock_acquire_timeout: Duration) -> Self {
        // Strictly shorter than `lock_acquire_timeout` so a waiting `acquire()`
        // on the 1-connection pool wakes and opens a fresh socket within the
        // same acquire window if a previously released socket died right after
        // `ROLLBACK`.
        let return_ping_timeout = (lock_acquire_timeout / 2)
            .min(FENCE_LOCK_RETURN_PING_TIMEOUT)
            .max(Duration::from_millis(1));
        let lock_pool = PgPoolOptions::new()
            .max_connections(FENCE_LOCK_POOL_CONNECTIONS)
            .acquire_timeout(lock_acquire_timeout)
            .idle_timeout(FENCE_LOCK_IDLE_TIMEOUT)
            // Skip sqlx's extra pre-acquire PING round-trip: `enter()` runs a
            // timeout-bounded liveness flag read before `BEGIN` and retries on
            // transient socket errors, avoiding an extra cold-wake RTT while
            // deterministically discarding sockets aged >= FENCE_LOCK_IDLE_TIMEOUT
            // via `before_acquire` (closes sqlx's 2x maintenance-reaper window).
            .test_before_acquire(false)
            .before_acquire(|_conn, meta| {
                Box::pin(async move { Ok(meta.idle_for < FENCE_LOCK_IDLE_TIMEOUT) })
            })
            // Bound sqlx's post-drop `return_to_pool()` check so a socket that
            // dies right after `ROLLBACK` is hard-closed within
            // `return_ping_timeout` instead of hanging on sqlx's timeout-less
            // `raw.ping()` forever. Note: on `Ok(true)`, sqlx's background
            // `return_to_pool()` task still runs its own `raw.ping()` right
            // after `after_release`, which adds no foreground request latency.
            .after_release(move |conn, _meta| {
                Box::pin(async move {
                    match tokio::time::timeout(return_ping_timeout, conn.ping()).await {
                        Ok(Ok(())) => Ok(true),
                        Ok(Err(err)) => Err(err),
                        Err(_) => Err(sqlx::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "backup mutation fence lock connection return ping timed out",
                        ))),
                    }
                })
            })
            .connect_lazy(database_url)
            .expect("validated DATABASE_URL must create the backup mutation lock pool");
        Self {
            inner: Arc::new(FenceInner {
                check_pool,
                lock_pool,
                lock_acquire_timeout,
                state: Mutex::new(FenceState::default()),
            }),
        }
    }

    async fn enter(&self) -> Result<Option<MutationLease>, sqlx::Error> {
        retry_on_transient_fence_error(
            FENCE_TRANSIENT_MAX_RETRIES,
            FENCE_TIMEOUT_MAX_RETRIES,
            || self.enter_once(),
        )
        .await
    }

    async fn check_fence_active_on_check_pool(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<bool, sqlx::Error> {
        let acquire_rem = deadline
            .checked_duration_since(tokio::time::Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(sqlx::Error::PoolTimedOut)?;
        let conn = match tokio::time::timeout(acquire_rem, self.inner.check_pool.acquire()).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err(sqlx::Error::PoolTimedOut),
        };
        let mut guard = FenceConnGuard::new(conn);
        let query_rem = remaining_until(deadline, "backup mutation fence status check timed out")?;
        match tokio::time::timeout(query_rem, fence_active_on_conn(guard.as_pg_mut())).await {
            Ok(Ok(active)) => {
                guard.release_clean();
                Ok(active)
            }
            Ok(Err(err)) => Err(err),
            Err(_) => Err(sqlx::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "backup mutation fence status check timed out",
            ))),
        }
    }

    async fn enter_once(&self) -> Result<Option<MutationLease>, sqlx::Error> {
        let mut state = self.inner.state.lock().await;
        // Single shared per-attempt deadline across all steps so a slow or
        // black-holed database cannot multiply latency across acquire, probe,
        // BEGIN, lock, and recheck while holding `self.inner.state`.
        let deadline = tokio::time::Instant::now() + self.inner.lock_acquire_timeout;

        if state.lock_tx.is_some() {
            // The shared advisory lock is already held, so this flag read is
            // the linearization point against the coordinator setting active.
            if self.check_fence_active_on_check_pool(deadline).await? {
                return Ok(None);
            }
            state.in_flight += 1;
            return Ok(Some(MutationLease::new(self.clone())));
        }

        let conn = self.inner.lock_pool.acquire().await?;
        let mut guard = FenceConnGuard::new(conn);

        // Probe liveness + fence flag with the remaining attempt budget before
        // starting a transaction. Any error, timeout, or cancellation drops
        // `guard`, detaching the socket synchronously instead of blocking
        // `lock_pool`.
        let probe_rem =
            remaining_until(deadline, "backup mutation fence lock connection timed out")?;
        match tokio::time::timeout(probe_rem, fence_active_on_conn(guard.as_pg_mut())).await {
            Ok(Ok(true)) => {
                guard.release_clean();
                return Ok(None);
            }
            Ok(Ok(false)) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(sqlx::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backup mutation fence lock connection timed out",
                )));
            }
        }

        // Start the transaction directly on the guarded `PoolConnection` (not
        // `sqlx::Transaction`) so we keep full ownership of the pool slot if
        // `BEGIN`, advisory-lock acquisition, recheck, or `ROLLBACK` times out.
        let begin_rem = remaining_until(deadline, "backup mutation fence BEGIN timed out")?;
        match tokio::time::timeout(
            begin_rem,
            sqlx::raw_sql("BEGIN").execute(guard.as_pg_mut()),
        )
        .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(sqlx::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backup mutation fence BEGIN timed out",
                )));
            }
        }

        let lock_and_recheck = async {
            sqlx::query(BACKUP_MUTATION_LOCK_SQL)
                .bind(BACKUP_MUTATION_LOCK_ID)
                .execute(guard.as_pg_mut())
                .await?;
            // The coordinator sets the flag before taking its exclusive lock. If
            // it won the advisory-lock race, this recheck rejects the request.
            fence_active_on_conn(guard.as_pg_mut()).await
        };

        let lock_rem = remaining_until(
            deadline,
            "backup mutation fence advisory lock acquisition timed out",
        )?;
        match tokio::time::timeout(lock_rem, lock_and_recheck).await {
            Ok(Ok(true)) => {
                let rollback_rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                guard.rollback_or_discard(rollback_rem).await;
                return Ok(None);
            }
            Ok(Ok(false)) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(sqlx::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backup mutation fence advisory lock acquisition timed out",
                )));
            }
        }

        state.in_flight = 1;
        state.lock_tx = Some(guard);
        Ok(Some(MutationLease::new(self.clone())))
    }

    async fn release_one(&self) {
        let mut state = self.inner.state.lock().await;
        self.release_one_locked(&mut state).await;
    }

    async fn release_one_locked(&self, state: &mut FenceState) {
        if state.in_flight == 0 {
            tracing::error!("backup mutation fence lease accounting underflow");
            return;
        }
        state.in_flight -= 1;
        if state.in_flight != 0 {
            return;
        }

        let Some(lock_tx) = state.lock_tx.take() else {
            tracing::error!("backup mutation fence lost its shared-lock transaction");
            return;
        };
        // Rollback is intentional: this transaction only owns the shared xact
        // lock. Hold the local mutex until release completes (bounded by
        // `lock_acquire_timeout`) so the coordinator sees the lock released
        // promptly and any dead/wedged socket is detached instead of starving
        // `lock_pool`.
        lock_tx
            .rollback_or_discard(self.inner.lock_acquire_timeout)
            .await;
    }
}

fn remaining_until(
    deadline: tokio::time::Instant,
    timeout_msg: &'static str,
) -> Result<Duration, sqlx::Error> {
    deadline
        .checked_duration_since(tokio::time::Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| {
            sqlx::Error::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                timeout_msg,
            ))
        })
}

struct MutationLease {
    fence: Option<BackupMutationFence>,
}

impl MutationLease {
    fn new(fence: BackupMutationFence) -> Self {
        Self { fence: Some(fence) }
    }

    async fn release(mut self) {
        let Some(fence) = self.fence.as_ref().cloned() else {
            return;
        };
        // Keep `self.fence` armed until `state.lock().await` completes so
        // cancelling this future while queued on the mutex still triggers
        // `Drop` to spawn `release_one()`, preventing permanent `in_flight` /
        // `pg_advisory_xact_lock_shared` leaks.
        let mut state = fence.inner.state.lock().await;
        self.fence = None;
        // Decrementing `in_flight` and taking `lock_tx` happen synchronously
        // before any `.await` in `release_one_locked`.
        fence.release_one_locked(&mut state).await;
    }
}

impl Drop for MutationLease {
    fn drop(&mut self) {
        if let Some(fence) = self.fence.take() {
            // Request cancellation must not strand the process-wide shared
            // lock. The normal response path awaits release directly.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move { fence.release_one().await });
            } else {
                tracing::error!(
                    "backup mutation fence lease dropped outside a Tokio runtime; pool shutdown must release the lock"
                );
            }
        }
    }
}

fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn is_oidc_callback(path: &str) -> bool {
    let Some(suffix) = path.strip_prefix("/api/auth/oidc/") else {
        return false;
    };
    let mut segments = suffix.split('/');
    matches!(
        (segments.next(), segments.next(), segments.next()),
        (Some(provider), Some("callback"), None) if !provider.is_empty()
    )
}

fn is_mssp_enclave_session_revocation(method: &Method, path: &str) -> bool {
    if *method != Method::POST {
        return false;
    }
    if path == "/api/mssp-enclave/session/end" {
        return true;
    }
    if let Some(suffix) = path.strip_prefix("/api/mssp-enclave/sessions/") {
        let mut segments = suffix.split('/');
        return matches!(
            (segments.next(), segments.next(), segments.next()),
            (Some(grant_id), Some("revoke"), None) if !grant_id.is_empty()
        );
    }
    false
}

fn is_authentication_lifecycle(method: &Method, path: &str) -> bool {
    matches!(
        (method, path),
        (&Method::POST, "/api/auth/login")
            | (&Method::POST, "/api/auth/logout")
            | (&Method::POST, "/api/auth/refresh")
            | (&Method::POST, "/api/auth/mfa/challenge")
            | (&Method::POST, "/api/auth/mfa/setup")
            | (&Method::POST, "/api/auth/mfa/verify-setup")
            | (&Method::POST, "/api/auth/mfa/backup-codes")
            | (&Method::DELETE, "/api/auth/mfa")
    ) || (*method == Method::POST && is_oidc_callback(path))
        || is_mssp_enclave_session_revocation(method, path)
}

/// Strictly zero-write `POST` routes that carry query/code payloads in the
/// request body (to avoid URL/proxy logs or length limits) and never write to
/// PostgreSQL, ClickHouse, or `nano/spool` (NANO-SERVER-21, NANO-SERVER-3R).
///
/// Note: `POST /api/log-sources/test-vrl` stays fenced because it may persist
/// an OCSF attestation receipt when `log_source_id` is provided.
fn is_readonly_post(path: &str) -> bool {
    matches!(
        path,
        "/api/log-sources/validate-vrl"
            | "/api/log-sources/validate-namespace"
            | "/api/log-sources/test-vrl-batch"
            | "/api/fields/ext"
            | "/api/rules/format"
            | "/api/rules/validate"
            | "/api/rules/test"
            | "/api/prevalence/scatter"
            | "/api/prevalence/query-artifacts"
    )
}

/// `POST` routes that perform only PG-only bookkeeping writes with zero
/// PG-to-ClickHouse/nano-spool pointer invariants, so landing on either side of
/// a snapshot boundary cannot create a torn cross-store recovery set:
///
/// - `/api/internal/backup-status` (NAN-5204): writes only `backup_status`.
/// - `/api/internal/storage-migration/{start,pause}`: authenticated by
///   `X-Nano-Internal-Token`; writes only `storage_migration_jobs`.
/// - `AGENTLANE_GATE_STATUS_PATH` (NAN-5880): authenticated by its own bearer;
///   writes only `agentlane_gates` heartbeat bookkeeping.
/// - `/api/search/explanation/lookup`: body-carrying sibling of already-exempt
///   `GET /api/search/explanation`; updates only `access_count` /
///   `last_accessed_at` on the PG-only `query_explanations` cache table
///   (`POST /api/search/explanation` stays fenced because it inserts cache rows).
fn is_pg_only_bookkeeping_post(path: &str) -> bool {
    matches!(
        path,
        "/api/internal/backup-status"
            | "/api/internal/storage-migration/start"
            | "/api/internal/storage-migration/pause"
            | AGENTLANE_GATE_STATUS_PATH
            | "/api/search/explanation/lookup"
    )
}

fn is_fence_exempt(method: &Method, path: &str) -> bool {
    // Authentication remains available during backup. Its authoritative
    // credential/session/MFA state is PostgreSQL-only, and its audit events
    // are append-only records with no PG-to-CH pointer invariant. Landing
    // those writes on either side of a snapshot boundary cannot create a torn
    // business object in the recovery set.
    is_safe_method(method)
        || is_authentication_lifecycle(method, path)
        || (*method == Method::POST && (is_readonly_post(path) || is_pg_only_bookkeeping_post(path)))
}

fn has_transient_connection_loss_message(lower: &str) -> bool {
    lower.contains("57p01")
        || lower.contains("terminating connection")
        || lower.contains("connection closed")
        || lower.contains("server closed the connection")
        || lower.contains("unexpected eof")
        || lower.contains("broken pipe")
        || lower.contains("reset by peer")
}

/// Returns `true` for transient PG transport, protocol/SSL handshake, or
/// connection-loss / admin-termination (`57P01`–`57P05`, Class `08*`) errors
/// (e.g. a remote PlanetScale proxy recycle, stale idle-socket timeout under
/// `test_before_acquire(false)`, or `unexpected response from SSLRequest: 0x00`)
/// where retrying on a fresh socket avoids a false 503.
///
/// `sqlx::Error::PoolTimedOut` is intentionally NOT retried: `sqlx::Pool`
/// already retries transient connect failures up to `acquire_timeout`, so
/// retrying `PoolTimedOut` would double real outage latency behind
/// `FenceInner::state`.
fn is_transient_fence_db_error(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Io(_) | sqlx::Error::Protocol(_) | sqlx::Error::Tls(_) => true,
        sqlx::Error::Database(db_err) => {
            if matches!(
                db_err.code().as_deref(),
                Some(
                    "57P01"
                        | "57P02"
                        | "57P03"
                        | "57P05"
                        | "08000"
                        | "08003"
                        | "08006"
                        | "08P01"
                )
            ) {
                return true;
            }
            let lower = db_err.message().to_ascii_lowercase();
            has_transient_connection_loss_message(&lower)
        }
        _ => {
            let lower = err.to_string().to_ascii_lowercase();
            has_transient_connection_loss_message(&lower)
        }
    }
}

fn is_timeout_fence_db_error(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::TimedOut
    )
}

async fn retry_on_transient_fence_error<T, F, Fut>(
    max_retries: usize,
    max_timeout_retries: usize,
    mut op: F,
) -> Result<T, sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, sqlx::Error>>,
{
    let mut retries_done = 0usize;
    let mut timeout_retries_done = 0usize;
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(err) if retries_done < max_retries && is_transient_fence_db_error(&err) => {
                let is_timeout = is_timeout_fence_db_error(&err);
                if is_timeout && timeout_retries_done >= max_timeout_retries {
                    return Err(err);
                }
                retries_done += 1;
                if is_timeout {
                    timeout_retries_done += 1;
                }
                tracing::warn!(
                    error = %err,
                    attempt = retries_done,
                    max_retries,
                    timeout_attempt = timeout_retries_done,
                    max_timeout_retries,
                    "transient database error in backup mutation fence; retrying"
                );
            }
            Err(err) => return Err(err),
        }
    }
}

/// The Agent Lane gate heartbeat route (enterprise; the path is only a
/// string here, like the IP allowlist's Agent Lane exemption).
const AGENTLANE_GATE_STATUS_PATH: &str = "/api/internal/agentlane/gate-status";

const BACKUP_PAUSED_MESSAGE: &str =
    "API mutations are temporarily paused for a consistent backup";
const FENCE_DB_UNAVAILABLE_MESSAGE: &str =
    "Database is temporarily unavailable; please retry shortly";

async fn fence_active_on_conn(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>("SELECT active FROM backup_mutation_fence WHERE singleton = true")
        .fetch_one(conn)
        .await
}

fn backup_paused() -> ApiError {
    ApiError::ServiceUnavailable(BACKUP_PAUSED_MESSAGE.to_string())
}

fn database_unavailable() -> ApiError {
    ApiError::ServiceUnavailable(FENCE_DB_UNAVAILABLE_MESSAGE.to_string())
}

fn response_with_lease(response: Response, lease: MutationLease) -> Response {
    let (parts, body) = response.into_parts();
    let mut data = body.into_data_stream();
    let guarded = async_stream::stream! {
        while let Some(chunk) = data.next().await {
            yield chunk;
        }
        lease.release().await;
    };
    Response::from_parts(parts, Body::from_stream(guarded))
}

/// Reject new cross-store mutations while a recovery-set snapshot is active.
/// Database errors remain fail-closed (HTTP 503) and retain their cause in
/// error logs, while reporting an honest database-unavailability message
/// instead of claiming a backup is in progress.
pub async fn backup_mutation_fence(
    State(fence): State<BackupMutationFence>,
    request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    let method = request.method().clone();
    let path = request.uri().path().to_string();
    if is_fence_exempt(&method, &path) {
        return Ok(next.run(request).await);
    }

    let Some(lease) = fence.enter().await.map_err(|error| {
        tracing::error!(%error, %method, %path, "backup mutation fence database unavailable; failing closed");
        database_unavailable()
    })? else {
        return Err(backup_paused());
    };

    // Keep the lease until the response body finishes, not merely until the
    // handler constructs a Response. SSE handlers continue doing PG/CH work
    // after returning their headers, so releasing here would let a backup cut
    // through an active notebook/meloD stream.
    Ok(response_with_lease(next.run(request).await, lease))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_methods_bypass_the_mutation_fence() {
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(is_fence_exempt(&method, "/api/rules"));
        }
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            assert!(!is_fence_exempt(&method, "/api/rules"));
        }
    }

    #[test]
    fn exact_authentication_lifecycle_routes_bypass_the_fence() {
        for (method, path) in [
            (Method::POST, "/api/auth/login"),
            (Method::POST, "/api/auth/logout"),
            (Method::POST, "/api/auth/refresh"),
            (Method::POST, "/api/auth/mfa/challenge"),
            (Method::POST, "/api/auth/mfa/setup"),
            (Method::POST, "/api/auth/mfa/verify-setup"),
            (Method::POST, "/api/auth/mfa/backup-codes"),
            (Method::DELETE, "/api/auth/mfa"),
            (Method::POST, "/api/auth/oidc/acme/callback"),
        ] {
            assert!(is_fence_exempt(&method, path), "{method} {path}");
        }
    }

    #[test]
    fn backup_status_report_bypasses_the_fence_exactly() {
        assert!(is_fence_exempt(&Method::POST, "/api/internal/backup-status"));
        assert!(!is_fence_exempt(&Method::PUT, "/api/internal/backup-status"));
        assert!(!is_fence_exempt(&Method::POST, "/api/internal/backup-status/x"));
    }

    #[test]
    fn storage_migration_internal_start_bypasses_the_fence_exactly() {
        assert!(is_fence_exempt(
            &Method::POST,
            "/api/internal/storage-migration/start"
        ));
        assert!(is_fence_exempt(
            &Method::POST,
            "/api/internal/storage-migration/pause"
        ));
        for (method, path) in [
            (Method::PUT, "/api/internal/storage-migration/start"),
            (Method::DELETE, "/api/internal/storage-migration/start"),
            (Method::POST, "/api/internal/storage-migration/start/x"),
            (Method::POST, "/api/internal/storage-migration/pause/x"),
            (Method::PUT, "/api/internal/storage-migration/pause"),
            (Method::POST, "/api/admin/storage-migration/start"),
        ] {
            assert!(!is_fence_exempt(&method, path), "{method} {path}");
        }
    }

    #[test]
    fn agentlane_gate_heartbeat_bypasses_the_fence_exactly() {
        assert!(is_fence_exempt(&Method::POST, "/api/internal/agentlane/gate-status"));
        assert!(is_fence_exempt(&Method::GET, "/api/internal/agentlane/gate-config"));
        for (method, path) in [
            (Method::PUT, "/api/internal/agentlane/gate-status"),
            (Method::POST, "/api/internal/agentlane/gate-status/x"),
            (Method::POST, "/api/internal/agentlane/gate-config"),
            (Method::POST, "/api/internal/agentlane/other"),
            (Method::PUT, "/api/settings/agentlane/network"),
        ] {
            assert!(!is_fence_exempt(&method, path), "{method} {path}");
        }
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn agentlane_heartbeat_path_matches_the_enterprise_route() {
        assert_eq!(AGENTLANE_GATE_STATUS_PATH, nanosiem_enterprise::agentlane::gate_protocol::GATE_STATUS_PATH);
    }

    /// An unauthenticated heartbeat never reaches the database: the fence is
    /// skipped (its pool points at an unreachable server here, so any fence
    /// work would turn into a 503) and the handler's bearer check answers.
    #[tokio::test]
    async fn unauthenticated_agentlane_heartbeat_costs_no_fence_round_trip() {
        use axum::{routing::post, Router};
        use tower::ServiceExt;
        let check_pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let fence = BackupMutationFence::new_with_lock_timeout(
            check_pool,
            "postgres://unused@127.0.0.1:1/unused",
            Duration::from_millis(200),
        );
        let app = Router::new()
            .route(AGENTLANE_GATE_STATUS_PATH, post(|| async { axum::http::StatusCode::UNAUTHORIZED }))
            .route(
                "/api/internal/storage-migration/start",
                post(|| async { axum::http::StatusCode::UNAUTHORIZED }),
            )
            .route("/api/rules", post(|| async { axum::http::StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(fence, backup_mutation_fence));
        let call = |uri: &'static str| {
            let app = app.clone();
            async move {
                app.oneshot(Request::builder().method(Method::POST).uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap()
                    .status()
            }
        };
        assert_eq!(call(AGENTLANE_GATE_STATUS_PATH).await, axum::http::StatusCode::UNAUTHORIZED);
        assert_eq!(
            call("/api/internal/storage-migration/start").await,
            axum::http::StatusCode::UNAUTHORIZED
        );
        // Control: a fenced mutation does reach the (unreachable) database.
        assert_eq!(call("/api/rules").await, axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn auth_prefixes_and_admin_security_mutations_remain_fenced() {
        for (method, path) in [
            (Method::POST, "/api/auth/login/extra"),
            (Method::PUT, "/api/auth/password"),
            (Method::DELETE, "/api/admin/users/id/mfa"),
            (Method::PUT, "/api/settings/mfa-required"),
            (Method::POST, "/api/auth/oidc/acme/callback/extra"),
        ] {
            assert!(!is_fence_exempt(&method, path), "{method} {path}");
        }
    }

    #[tokio::test]
    async fn concurrent_mutations_use_one_dedicated_lock_connection_per_process() {
        let check_pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let fence = BackupMutationFence::new(check_pool, "postgres://unused@127.0.0.1:1/unused");
        assert_eq!(
            fence.inner.lock_pool.options().get_max_connections(),
            FENCE_LOCK_POOL_CONNECTIONS
        );
        assert_eq!(
            fence.inner.lock_pool.options().get_acquire_timeout(),
            FENCE_LOCK_ACQUIRE_TIMEOUT
        );
        assert_eq!(
            fence.inner.lock_pool.options().get_idle_timeout(),
            Some(FENCE_LOCK_IDLE_TIMEOUT)
        );
        assert!(
            !fence.inner.lock_pool.options().get_test_before_acquire(),
            "lock_pool must skip pre-acquire PING; enter() probes liveness with explicit timeout"
        );
        assert_eq!(FENCE_LOCK_ACQUIRE_TIMEOUT, Duration::from_secs(10));
        assert_eq!(FENCE_LOCK_POOL_CONNECTIONS, 1);
    }

    #[test]
    fn readonly_post_query_and_validation_routes_bypass_the_fence() {
        for path in [
            "/api/fields/ext",
            "/api/search/explanation/lookup",
            "/api/rules/format",
            "/api/rules/validate",
            "/api/rules/test",
            "/api/log-sources/validate-namespace",
            "/api/prevalence/scatter",
            "/api/prevalence/query-artifacts",
        ] {
            assert!(is_fence_exempt(&Method::POST, path), "POST {path}");
            assert!(!is_fence_exempt(&Method::PUT, path), "PUT {path}");
            assert!(!is_fence_exempt(&Method::PATCH, path), "PATCH {path}");
            assert!(!is_fence_exempt(&Method::DELETE, path), "DELETE {path}");
            assert!(
                !is_fence_exempt(&Method::POST, &format!("{path}/extra")),
                "POST {path}/extra"
            );
        }

        // Mutating siblings must remain fenced.
        for path in [
            "/api/search/explanation",
            "/api/search/share",
            "/api/search/history",
            "/api/rules",
            "/api/rules/123/test",
            "/api/rules/import",
            "/api/rules/bulk-update",
            "/api/log-sources",
            "/api/log-sources/test-vrl",
            "/api/prevalence/settings",
        ] {
            assert!(!is_fence_exempt(&Method::POST, path), "POST {path} must stay fenced");
        }
    }

    /// Middleware integration test: newly exempted read-only/lookup POST routes
    /// must never touch the fence DB (so an unreachable DB pool returns 200),
    /// while mutating siblings still fail closed with 503.
    #[tokio::test]
    async fn readonly_post_routes_skip_fence_db_while_mutations_fail_closed() {
        use axum::{routing::post, Router};
        use tower::ServiceExt;

        let check_pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let fence = BackupMutationFence::new_with_lock_timeout(
            check_pool,
            "postgres://unused@127.0.0.1:1/unused",
            Duration::from_millis(200),
        );
        let exempt_paths = [
            "/api/fields/ext",
            "/api/search/explanation/lookup",
            "/api/rules/format",
            "/api/rules/validate",
            "/api/rules/test",
            "/api/log-sources/validate-namespace",
            "/api/prevalence/scatter",
            "/api/prevalence/query-artifacts",
        ];
        let fenced_paths = [
            "/api/search/explanation",
            "/api/rules",
            "/api/log-sources/test-vrl",
        ];

        let mut app = Router::new();
        for path in exempt_paths.into_iter().chain(fenced_paths) {
            app = app.route(path, post(|| async { axum::http::StatusCode::OK }));
        }
        let app = app.layer(axum::middleware::from_fn_with_state(
            fence,
            backup_mutation_fence,
        ));

        for path in exempt_paths {
            let status = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status();
            assert_eq!(
                status,
                axum::http::StatusCode::OK,
                "POST {path} must bypass the backup mutation fence"
            );
        }

        for path in fenced_paths {
            let status = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status();
            assert_eq!(
                status,
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "POST {path} must remain fenced and fail closed when DB is unreachable"
            );
        }
    }

    #[test]
    fn readonly_vrl_sandbox_routes_bypass_the_fence_while_attesting_test_vrl_stays_fenced() {
        assert!(is_fence_exempt(&Method::POST, "/api/log-sources/validate-vrl"));
        assert!(is_fence_exempt(&Method::POST, "/api/log-sources/test-vrl-batch"));
        // Single-sample test-vrl can persist an OCSF attestation receipt in PG when log_source_id is set.
        assert!(!is_fence_exempt(&Method::POST, "/api/log-sources/test-vrl"));
        assert!(!is_fence_exempt(&Method::PUT, "/api/log-sources/validate-vrl"));
        assert!(!is_fence_exempt(&Method::POST, "/api/log-sources/validate-vrl/extra"));
        assert!(!is_fence_exempt(&Method::POST, "/api/log-sources/test-vrl-batch/extra"));
    }

    #[test]
    fn classifies_transient_fence_db_errors_accurately() {
        assert!(is_transient_fence_db_error(&sqlx::Error::Protocol(
            "unexpected response from SSLRequest: 0x00".into()
        )));
        assert!(is_transient_fence_db_error(&sqlx::Error::Io(
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "connection reset by peer")
        )));
        assert!(is_transient_fence_db_error(&sqlx::Error::Io(
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "unexpected eof")
        )));
        assert!(is_transient_fence_db_error(&sqlx::Error::Io(
            std::io::Error::new(std::io::ErrorKind::TimedOut, "socket timed out")
        )));
        assert!(is_timeout_fence_db_error(&sqlx::Error::Io(
            std::io::Error::new(std::io::ErrorKind::TimedOut, "socket timed out")
        )));
        assert!(!is_timeout_fence_db_error(&sqlx::Error::Io(
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broken pipe")
        )));
        assert!(is_transient_fence_db_error(&sqlx::Error::Tls(
            Box::new(std::io::Error::other("tls unexpected eof"))
        )));
        assert!(is_transient_fence_db_error(&sqlx::Error::Configuration(
            Box::new(std::io::Error::other(
                "57P01: terminating connection due to administrator command"
            ))
        )));
        assert!(has_transient_connection_loss_message(
            "server closed the connection unexpectedly"
        ));
        assert!(!is_transient_fence_db_error(&sqlx::Error::PoolTimedOut));
        assert!(!is_timeout_fence_db_error(&sqlx::Error::PoolTimedOut));
        assert!(!is_transient_fence_db_error(&sqlx::Error::RowNotFound));
        assert!(!is_transient_fence_db_error(&sqlx::Error::PoolClosed));
    }

    #[tokio::test]
    async fn retries_up_to_max_retries_on_transient_fence_errors_only() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Stale socket (UnexpectedEof) on attempt 1 + SSLRequest on attempt 2 -> attempt 3 succeeds.
        let attempts = AtomicUsize::new(0);
        let ok = retry_on_transient_fence_error(
            FENCE_TRANSIENT_MAX_RETRIES,
            FENCE_TIMEOUT_MAX_RETRIES,
            || {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                async move {
                    match n {
                        0 => Err(sqlx::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected eof",
                        ))),
                        1 => Err(sqlx::Error::Protocol(
                            "unexpected response from SSLRequest: 0x00".into(),
                        )),
                        _ => Ok(42usize),
                    }
                }
            },
        )
        .await
        .expect("two transient errors must recover within FENCE_TRANSIENT_MAX_RETRIES");
        assert_eq!(ok, 42);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // 2. Persistent transient non-timeout error stops after max_retries (3 attempts total).
        let persistent = AtomicUsize::new(0);
        let err = retry_on_transient_fence_error(
            FENCE_TRANSIENT_MAX_RETRIES,
            FENCE_TIMEOUT_MAX_RETRIES,
            || {
                persistent.fetch_add(1, Ordering::SeqCst);
                async {
                    Err::<(), _>(sqlx::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "broken pipe",
                    )))
                }
            },
        )
        .await
        .expect_err("persistent error must fail closed after max_retries");
        assert!(matches!(err, sqlx::Error::Io(_)));
        assert_eq!(persistent.load(Ordering::SeqCst), 3);

        // 3. Stale-socket Io(TimedOut) recovers on retry (and still allows a fast SSLRequest retry).
        let io_timeout_recover = AtomicUsize::new(0);
        let recovered = retry_on_transient_fence_error(
            FENCE_TRANSIENT_MAX_RETRIES,
            FENCE_TIMEOUT_MAX_RETRIES,
            || {
                let n = io_timeout_recover.fetch_add(1, Ordering::SeqCst);
                async move {
                    match n {
                        0 => Err(sqlx::Error::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "stale idle socket timed out",
                        ))),
                        1 => Err(sqlx::Error::Protocol(
                            "unexpected response from SSLRequest: 0x00".into(),
                        )),
                        _ => Ok(7usize),
                    }
                }
            },
        )
        .await
        .expect("Io(TimedOut) followed by transient SSLRequest must recover");
        assert_eq!(recovered, 7);
        assert_eq!(io_timeout_recover.load(Ordering::SeqCst), 3);

        // 4. Persistent Io(TimedOut) is capped at FENCE_TIMEOUT_MAX_RETRIES (2 attempts total).
        let persistent_io_timeout = AtomicUsize::new(0);
        let err = retry_on_transient_fence_error(
            FENCE_TRANSIENT_MAX_RETRIES,
            FENCE_TIMEOUT_MAX_RETRIES,
            || {
                persistent_io_timeout.fetch_add(1, Ordering::SeqCst);
                async {
                    Err::<(), _>(sqlx::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "timed out",
                    )))
                }
            },
        )
        .await
        .expect_err("persistent Io(TimedOut) must fail closed within timeout retry cap");
        assert!(matches!(err, sqlx::Error::Io(_)));
        assert_eq!(persistent_io_timeout.load(Ordering::SeqCst), 2);

        // 5. PoolTimedOut and non-transient errors fail closed immediately (1 attempt total).
        for make_err in [
            || sqlx::Error::PoolTimedOut,
            || sqlx::Error::RowNotFound,
            || sqlx::Error::PoolClosed,
        ] {
            let non_transient = AtomicUsize::new(0);
            let err = retry_on_transient_fence_error(
                FENCE_TRANSIENT_MAX_RETRIES,
                FENCE_TIMEOUT_MAX_RETRIES,
                || {
                    non_transient.fetch_add(1, Ordering::SeqCst);
                    async { Err::<(), _>(make_err()) }
                },
            )
            .await
            .expect_err("non-transient error must not retry");
            assert!(!is_transient_fence_db_error(&err));
            assert_eq!(non_transient.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn response_body_owns_the_lease_until_stream_completion() {
        let check_pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let fence = BackupMutationFence::new_with_lock_timeout(
            check_pool,
            "postgres://unused@127.0.0.1:1/unused",
            Duration::from_millis(200),
        );
        // No database transaction is needed for this ownership test. The
        // missing transaction deliberately exercises only the counter path.
        fence.inner.state.lock().await.in_flight = 1;
        let response = response_with_lease(
            Response::new(Body::from("complete")),
            MutationLease::new(fence.clone()),
        );

        assert_eq!(fence.inner.state.lock().await.in_flight, 1);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(body.as_ref(), b"complete");
        assert_eq!(fence.inner.state.lock().await.in_flight, 0);
    }

    #[test]
    fn accepted_mutations_use_the_shared_cluster_drain_lock() {
        assert_eq!(
            BACKUP_MUTATION_LOCK_SQL,
            "SELECT pg_advisory_xact_lock_shared($1)"
        );
    }

    // ---- Minimal in-process PostgreSQL v3 wire mock for fault-injection tests ----

    #[derive(Clone, Debug)]
    enum MockConnBehavior {
        /// Normal healthy PG session returning `active` on fence reads.
        Healthy { active: bool },
        /// Healthy PG session whose `active` flag can be flipped live by tests.
        DynamicActive(Arc<std::sync::atomic::AtomicBool>),
        /// Pre-lock check sees `false`, then post-lock recheck sees `true`.
        ActiveAfterLock,
        /// `SELECT active FROM backup_mutation_fence` hangs (half-open proxy).
        BlackHoleOnFenceActive,
        /// Pre-lock check sees `false`, then `BEGIN` never responds (half-open proxy).
        BlackHoleOnBegin,
        /// Pre-lock check + `BEGIN` succeed, then `pg_advisory_xact_lock_shared` hangs.
        BlackHoleOnAdvisoryLock,
        /// Entry succeeds, then `ROLLBACK` hangs (half-open socket after long handler).
        BlackHoleOnRollback,
        /// Entry + `ROLLBACK` succeed, then post-drop `return_to_pool` `Sync` ping hangs.
        BlackHoleOnReturnPing,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum MockQueryKind {
        FenceActive,
        AdvisoryLock,
    }

    struct MockPgStats {
        connections: std::sync::atomic::AtomicUsize,
        closed_connections: std::sync::atomic::AtomicUsize,
        begins: std::sync::atomic::AtomicUsize,
        locks: std::sync::atomic::AtomicUsize,
        rollbacks: std::sync::atomic::AtomicUsize,
    }

    struct ConnCloseGuard(Arc<MockPgStats>);

    impl Drop for ConnCloseGuard {
        fn drop(&mut self) {
            self.0
                .closed_connections
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct MockPgServer {
        url: String,
        stats: Arc<MockPgStats>,
        _task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockPgServer {
        fn drop(&mut self) {
            self._task.abort();
        }
    }

    fn pg_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + payload.len());
        out.push(tag);
        out.extend_from_slice(&((payload.len() + 4) as i32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn pg_command_complete(tag: &str) -> Vec<u8> {
        let mut p = tag.as_bytes().to_vec();
        p.push(0);
        pg_frame(b'C', &p)
    }

    fn pg_ready_for_query(status: u8) -> Vec<u8> {
        pg_frame(b'Z', &[status])
    }

    fn pg_row_description(name: &str, type_oid: i32, type_size: i16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&1i16.to_be_bytes()); // 1 column
        p.extend_from_slice(name.as_bytes());
        p.push(0);
        p.extend_from_slice(&0i32.to_be_bytes()); // table OID
        p.extend_from_slice(&0i16.to_be_bytes()); // column attr
        p.extend_from_slice(&type_oid.to_be_bytes());
        p.extend_from_slice(&type_size.to_be_bytes());
        p.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
        p.extend_from_slice(&1i16.to_be_bytes()); // binary format
        pg_frame(b'T', &p)
    }

    fn pg_data_row(bytes: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&1i16.to_be_bytes());
        p.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
        p.extend_from_slice(bytes);
        pg_frame(b'D', &p)
    }

    async fn serve_mock_pg_conn(
        mut stream: tokio::net::TcpStream,
        behavior: MockConnBehavior,
        stats: Arc<MockPgStats>,
    ) {
        use std::collections::HashMap;
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _close_guard = ConnCloseGuard(Arc::clone(&stats));

        // Read StartupMessage: [len: i32][body: len-4 bytes].
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).await.is_err() {
            return;
        }
        let startup_len = i32::from_be_bytes(len_buf) as usize;
        if startup_len < 4 || startup_len > 65_536 {
            return;
        }
        let mut startup_body = vec![0u8; startup_len - 4];
        if stream.read_exact(&mut startup_body).await.is_err() {
            return;
        }

        // Send AuthenticationOk + ReadyForQuery('I').
        let mut greeting = pg_frame(b'R', &0i32.to_be_bytes());
        greeting.extend_from_slice(&pg_ready_for_query(b'I'));
        if stream.write_all(&greeting).await.is_err() {
            return;
        }

        let mut tx_status = b'I';
        let mut stmts: HashMap<String, MockQueryKind> = HashMap::new();
        let mut portals: HashMap<String, MockQueryKind> = HashMap::new();
        let mut saw_query_since_sync = false;
        let mut saw_rollback = false;

        loop {
            let mut header = [0u8; 5];
            if stream.read_exact(&mut header).await.is_err() {
                return;
            }
            let msg_type = header[0];
            let msg_len = i32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
            if msg_len < 4 || msg_len > 65_536 {
                return;
            }
            let mut payload = vec![0u8; msg_len - 4];
            if !payload.is_empty() && stream.read_exact(&mut payload).await.is_err() {
                return;
            }

            match msg_type {
                b'Q' => {
                    let sql = payload
                        .split(|&b| b == 0)
                        .next()
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .unwrap_or("")
                        .trim();
                    if sql.eq_ignore_ascii_case("BEGIN") {
                        stats.begins.fetch_add(1, Ordering::SeqCst);
                        if matches!(behavior, MockConnBehavior::BlackHoleOnBegin) {
                            // Hold socket open without replying until peer closes.
                            let mut drain = [0u8; 64];
                            while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
                            return;
                        }
                        tx_status = b'T';
                        let mut resp = pg_command_complete("BEGIN");
                        resp.extend_from_slice(&pg_ready_for_query(tx_status));
                        if stream.write_all(&resp).await.is_err() {
                            return;
                        }
                    } else if sql.eq_ignore_ascii_case("ROLLBACK") {
                        stats.rollbacks.fetch_add(1, Ordering::SeqCst);
                        if matches!(behavior, MockConnBehavior::BlackHoleOnRollback) {
                            let mut drain = [0u8; 64];
                            while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
                            return;
                        }
                        saw_rollback = true;
                        tx_status = b'I';
                        let mut resp = pg_command_complete("ROLLBACK");
                        resp.extend_from_slice(&pg_ready_for_query(tx_status));
                        if stream.write_all(&resp).await.is_err() {
                            return;
                        }
                    } else {
                        let mut resp = pg_command_complete("SELECT 0");
                        resp.extend_from_slice(&pg_ready_for_query(tx_status));
                        if stream.write_all(&resp).await.is_err() {
                            return;
                        }
                    }
                }
                b'P' => {
                    saw_query_since_sync = true;
                    let mut parts = payload.split(|&b| b == 0);
                    let stmt = std::str::from_utf8(parts.next().unwrap_or(&[]))
                        .unwrap_or("")
                        .to_string();
                    let query = std::str::from_utf8(parts.next().unwrap_or(&[]))
                        .unwrap_or("");
                    let kind = if query.contains("pg_advisory_xact_lock_shared") {
                        MockQueryKind::AdvisoryLock
                    } else {
                        MockQueryKind::FenceActive
                    };
                    stmts.insert(stmt, kind);
                    if stream.write_all(&pg_frame(b'1', &[])).await.is_err() {
                        return;
                    }
                }
                b'D' => {
                    saw_query_since_sync = true;
                    let target_kind = payload.first().copied().unwrap_or(b'S');
                    let name = payload
                        .get(1..)
                        .and_then(|rest| rest.split(|&b| b == 0).next())
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .unwrap_or("");
                    let kind = if target_kind == b'P' {
                        portals.get(name).copied()
                    } else {
                        stmts.get(name).copied()
                    }
                    .unwrap_or(MockQueryKind::FenceActive);

                    let mut resp = Vec::new();
                    match kind {
                        MockQueryKind::FenceActive => {
                            if target_kind == b'S' {
                                resp.extend_from_slice(&pg_frame(b't', &0i16.to_be_bytes()));
                            }
                            resp.extend_from_slice(&pg_row_description("active", 16, 1));
                        }
                        MockQueryKind::AdvisoryLock => {
                            if target_kind == b'S' {
                                let mut params = Vec::new();
                                params.extend_from_slice(&1i16.to_be_bytes());
                                params.extend_from_slice(&20i32.to_be_bytes()); // INT8
                                resp.extend_from_slice(&pg_frame(b't', &params));
                            }
                            resp.extend_from_slice(&pg_row_description(
                                "pg_advisory_xact_lock_shared",
                                2278,
                                4,
                            ));
                        }
                    }
                    if stream.write_all(&resp).await.is_err() {
                        return;
                    }
                }
                b'B' => {
                    saw_query_since_sync = true;
                    let mut parts = payload.split(|&b| b == 0);
                    let portal = std::str::from_utf8(parts.next().unwrap_or(&[]))
                        .unwrap_or("")
                        .to_string();
                    let stmt = std::str::from_utf8(parts.next().unwrap_or(&[]))
                        .unwrap_or("");
                    let kind = stmts
                        .get(stmt)
                        .copied()
                        .unwrap_or(MockQueryKind::FenceActive);
                    portals.insert(portal, kind);
                    if stream.write_all(&pg_frame(b'2', &[])).await.is_err() {
                        return;
                    }
                }
                b'E' => {
                    saw_query_since_sync = true;
                    let portal = payload
                        .split(|&b| b == 0)
                        .next()
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .unwrap_or("");
                    let kind = portals
                        .get(portal)
                        .copied()
                        .unwrap_or(MockQueryKind::FenceActive);
                    match kind {
                        MockQueryKind::AdvisoryLock => {
                            stats.locks.fetch_add(1, Ordering::SeqCst);
                            if matches!(behavior, MockConnBehavior::BlackHoleOnAdvisoryLock) {
                                let mut drain = [0u8; 64];
                                while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
                                return;
                            }
                            let mut resp = pg_data_row(&[]);
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            if stream.write_all(&resp).await.is_err() {
                                return;
                            }
                        }
                        MockQueryKind::FenceActive => {
                            if matches!(behavior, MockConnBehavior::BlackHoleOnFenceActive) {
                                let mut drain = [0u8; 64];
                                while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
                                return;
                            }
                            let active = match &behavior {
                                MockConnBehavior::Healthy { active } => *active,
                                MockConnBehavior::DynamicActive(flag) => {
                                    flag.load(Ordering::SeqCst)
                                }
                                MockConnBehavior::ActiveAfterLock => tx_status == b'T',
                                MockConnBehavior::BlackHoleOnFenceActive
                                | MockConnBehavior::BlackHoleOnBegin
                                | MockConnBehavior::BlackHoleOnAdvisoryLock
                                | MockConnBehavior::BlackHoleOnRollback
                                | MockConnBehavior::BlackHoleOnReturnPing => false,
                            };
                            let mut resp = pg_data_row(&[u8::from(active)]);
                            resp.extend_from_slice(&pg_command_complete("SELECT 1"));
                            if stream.write_all(&resp).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                b'S' => {
                    let is_standalone_ping = !saw_query_since_sync;
                    saw_query_since_sync = false;
                    if is_standalone_ping
                        && saw_rollback
                        && matches!(behavior, MockConnBehavior::BlackHoleOnReturnPing)
                    {
                        let mut drain = [0u8; 64];
                        while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
                        return;
                    }
                    if stream
                        .write_all(&pg_ready_for_query(tx_status))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                b'X' => return,
                _ => {}
            }
        }
    }

    async fn spawn_mock_pg_server(
        scripted: Vec<MockConnBehavior>,
        fallback: MockConnBehavior,
    ) -> MockPgServer {
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock PG listener");
        let addr = listener.local_addr().unwrap();
        let stats = Arc::new(MockPgStats {
            connections: AtomicUsize::new(0),
            closed_connections: AtomicUsize::new(0),
            begins: AtomicUsize::new(0),
            locks: AtomicUsize::new(0),
            rollbacks: AtomicUsize::new(0),
        });
        let stats_clone = Arc::clone(&stats);
        let mut queue = VecDeque::from(scripted);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                stats_clone.connections.fetch_add(1, Ordering::SeqCst);
                let behavior = queue.pop_front().unwrap_or_else(|| fallback.clone());
                let conn_stats = Arc::clone(&stats_clone);
                tokio::spawn(serve_mock_pg_conn(stream, behavior, conn_stats));
            }
        });
        MockPgServer {
            url: format!("postgres://test:test@127.0.0.1:{}/test?sslmode=disable", addr.port()),
            stats,
            _task: task,
        }
    }

    /// Regression test for NANO-SERVER-3V: even under a 1-slot `lock_pool`, a
    /// black-holed `BEGIN` or `pg_advisory_xact_lock_shared` must detach its
    /// dead socket immediately so the bounded retry acquires a fresh socket
    /// instead of starving with `PoolTimedOut`.
    #[tokio::test]
    async fn dead_begin_and_advisory_lock_teardown_do_not_starve_pool() {
        use std::sync::atomic::Ordering;

        for fault in [
            MockConnBehavior::BlackHoleOnBegin,
            MockConnBehavior::BlackHoleOnAdvisoryLock,
        ] {
            let server = spawn_mock_pg_server(
                vec![fault.clone()],
                MockConnBehavior::Healthy { active: false },
            )
            .await;
            let check_pool = PgPoolOptions::new()
                .max_connections(2)
                .acquire_timeout(Duration::from_millis(250))
                .connect_lazy(&server.url)
                .unwrap();
            let fence = BackupMutationFence::new_with_lock_timeout(
                check_pool,
                &server.url,
                Duration::from_millis(250),
            );

            let lease = fence
                .enter()
                .await
                .unwrap_or_else(|e| panic!("fault {fault:?} must recover on retry, got {e}"))
                .expect("fence is inactive; mutation must receive a lease");
            lease.release().await;
            assert!(
                server.stats.connections.load(Ordering::SeqCst) >= 2,
                "fault {fault:?} must have opened a fresh replacement connection"
            );
            assert_eq!(server.stats.rollbacks.load(Ordering::SeqCst), 1);
        }
    }

    /// Regression test for NANO-SERVER-3V: when a lock socket dies while a
    /// handler is in flight and `ROLLBACK` times out in `release_one()`, the
    /// dead connection is detached so the very next mutation acquires a fresh
    /// connection without hitting `PoolTimedOut`.
    #[tokio::test]
    async fn dead_rollback_teardown_does_not_starve_subsequent_mutations() {
        use std::sync::atomic::Ordering;

        let server = spawn_mock_pg_server(
            vec![MockConnBehavior::BlackHoleOnRollback],
            MockConnBehavior::Healthy { active: false },
        )
        .await;
        let check_pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_millis(250))
            .connect_lazy(&server.url)
            .unwrap();
        let fence = BackupMutationFence::new_with_lock_timeout(
            check_pool,
            &server.url,
            Duration::from_millis(250),
        );

        let lease1 = fence
            .enter()
            .await
            .expect("first mutation must enter")
            .expect("fence is inactive");
        // Release times out on the black-holed ROLLBACK and detaches conn 1.
        lease1.release().await;

        // Immediately enter again: must succeed on fresh conn 2 (zero PoolTimedOut).
        let lease2 = fence
            .enter()
            .await
            .expect("mutation after timed-out rollback must not hit PoolTimedOut")
            .expect("fence is inactive");
        lease2.release().await;

        assert!(
            server.stats.connections.load(Ordering::SeqCst) >= 2,
            "second mutation must have opened a fresh lock connection"
        );
        assert_eq!(server.stats.rollbacks.load(Ordering::SeqCst), 2);
    }

    /// If a lock socket dies in the tiny window right after `ROLLBACK` succeeds
    /// (during sqlx's background `return_to_pool` ping), `after_release` bounds
    /// the ping to half `lock_acquire_timeout` and hard-closes the dead socket,
    /// releasing the single permit in time for the next mutation to succeed.
    #[tokio::test]
    async fn dead_return_ping_does_not_starve_lock_pool() {
        use std::sync::atomic::Ordering;

        let server = spawn_mock_pg_server(
            vec![MockConnBehavior::BlackHoleOnReturnPing],
            MockConnBehavior::Healthy { active: false },
        )
        .await;
        let check_pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_millis(400))
            .connect_lazy(&server.url)
            .unwrap();
        let fence = BackupMutationFence::new_with_lock_timeout(
            check_pool,
            &server.url,
            Duration::from_millis(400),
        );

        let lease1 = fence
            .enter()
            .await
            .expect("first mutation must enter")
            .expect("fence is inactive");
        lease1.release().await;

        // Conn 1's background `return_to_pool()` ping hits the black hole;
        // `after_release` times out at 200ms (half of 400ms) and hard-closes
        // it, freeing the 1-slot pool so lease 2 opens conn 2 and succeeds on
        // attempt 1 without needing any PoolTimedOut retry.
        let lease2 = fence
            .enter()
            .await
            .expect("second mutation must recover after bounded after_release timeout")
            .expect("fence is inactive");
        lease2.release().await;
        assert!(
            server.stats.connections.load(Ordering::SeqCst) >= 2,
            "dead return-ping socket must have been replaced by a fresh connection"
        );
    }

    /// Concurrent mutations share one active lock transaction on `lock_pool`
    /// and check the fence flag on `check_pool`, only rolling back when the
    /// final in-flight lease completes.
    #[tokio::test]
    async fn concurrent_mutations_share_single_lock_transaction() {
        use std::sync::atomic::Ordering;

        let server = spawn_mock_pg_server(
            vec![],
            MockConnBehavior::Healthy { active: false },
        )
        .await;
        let check_pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_millis(250))
            .connect_lazy(&server.url)
            .unwrap();
        let fence = BackupMutationFence::new_with_lock_timeout(
            check_pool,
            &server.url,
            Duration::from_millis(250),
        );

        let lease1 = fence.enter().await.unwrap().expect("lease 1");
        let lease2 = fence.enter().await.unwrap().expect("lease 2");

        assert_eq!(fence.inner.state.lock().await.in_flight, 2);
        assert_eq!(server.stats.begins.load(Ordering::SeqCst), 1);
        assert_eq!(server.stats.locks.load(Ordering::SeqCst), 1);
        assert_eq!(server.stats.rollbacks.load(Ordering::SeqCst), 0);

        lease1.release().await;
        assert_eq!(fence.inner.state.lock().await.in_flight, 1);
        assert_eq!(server.stats.rollbacks.load(Ordering::SeqCst), 0);

        lease2.release().await;
        assert_eq!(fence.inner.state.lock().await.in_flight, 0);
        assert_eq!(server.stats.rollbacks.load(Ordering::SeqCst), 1);
    }

    /// Middleware must return HTTP 503 fail-closed in both cases, while
    /// clearly distinguishing an active backup pause from database
    /// unavailability (NANO-SERVER-3V).
    #[tokio::test]
    async fn middleware_503_distinguishes_active_backup_from_database_unavailability() {
        use axum::{routing::post, Router};
        use std::sync::atomic::Ordering;
        use tower::ServiceExt;

        // 1. Active backup fence (pre-check returns true) -> backup pause 503.
        let active_server = spawn_mock_pg_server(
            vec![],
            MockConnBehavior::Healthy { active: true },
        )
        .await;
        let active_check_pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(250))
            .connect_lazy(&active_server.url)
            .unwrap();
        let active_fence = BackupMutationFence::new_with_lock_timeout(
            active_check_pool,
            &active_server.url,
            Duration::from_millis(250),
        );
        let active_app = Router::new()
            .route(
                "/api/onboarding/complete-step",
                post(|| async { axum::http::StatusCode::OK }),
            )
            .layer(axum::middleware::from_fn_with_state(
                active_fence,
                backup_mutation_fence,
            ));

        let resp = active_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/onboarding/complete-step")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let body = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            body.contains(BACKUP_PAUSED_MESSAGE),
            "active backup must report backup pause message, got: {body}"
        );

        // 2. Coordinator wins the advisory-lock race (post-lock recheck sees true)
        //    -> rolls back lock transaction cleanly and returns backup pause 503.
        let race_server = spawn_mock_pg_server(
            vec![MockConnBehavior::ActiveAfterLock],
            MockConnBehavior::Healthy { active: true },
        )
        .await;
        let race_check_pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(250))
            .connect_lazy(&race_server.url)
            .unwrap();
        let race_fence = BackupMutationFence::new_with_lock_timeout(
            race_check_pool,
            &race_server.url,
            Duration::from_millis(250),
        );
        let race_app = Router::new()
            .route(
                "/api/onboarding/complete-step",
                post(|| async { axum::http::StatusCode::OK }),
            )
            .layer(axum::middleware::from_fn_with_state(
                race_fence,
                backup_mutation_fence,
            ));
        let race_resp = race_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/onboarding/complete-step")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            race_resp.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        let race_body = String::from_utf8(
            axum::body::to_bytes(race_resp.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            race_body.contains(BACKUP_PAUSED_MESSAGE),
            "post-lock active fence must report backup pause message, got: {race_body}"
        );
        assert_eq!(
            race_server.stats.rollbacks.load(Ordering::SeqCst),
            1,
            "post-lock active fence must roll back its shared-lock transaction"
        );

        // 3. Unreachable DB (no backup active) -> fail-closed 503 with honest
        //    database-unavailability message, NOT claiming a backup is running.
        let down_check_pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(150))
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let down_fence = BackupMutationFence::new_with_lock_timeout(
            down_check_pool,
            "postgres://unused@127.0.0.1:1/unused",
            Duration::from_millis(150),
        );
        let down_app = Router::new()
            .route(
                "/api/onboarding/complete-step",
                post(|| async { axum::http::StatusCode::OK }),
            )
            .layer(axum::middleware::from_fn_with_state(
                down_fence,
                backup_mutation_fence,
            ));
        let down_resp = down_app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/onboarding/complete-step")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            down_resp.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        let down_body = String::from_utf8(
            axum::body::to_bytes(down_resp.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            down_body.contains(FENCE_DB_UNAVAILABLE_MESSAGE),
            "DB unavailability must report honest 503 message, got: {down_body}"
        );
        assert!(
            !down_body.contains("consistent backup"),
            "DB unavailability must NOT falsely claim a backup is running, got: {down_body}"
        );
    }

    /// Regression test (Fable HIGH): dropping `MutationLease::release()` while
    /// it is queued waiting on `FenceInner::state` mutex must keep
    /// `MutationLease::drop` armed so `in_flight` is decremented and `lock_tx`
    /// is rolled back instead of leaking permanently.
    #[tokio::test]
    async fn dropping_release_while_mutex_held_still_releases_lease_and_lock_tx() {
        use std::sync::atomic::Ordering;

        let server = spawn_mock_pg_server(
            vec![],
            MockConnBehavior::Healthy { active: false },
        )
        .await;
        let check_pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_millis(250))
            .connect_lazy(&server.url)
            .unwrap();
        let fence = BackupMutationFence::new_with_lock_timeout(
            check_pool,
            &server.url,
            Duration::from_millis(250),
        );

        let lease = fence
            .enter()
            .await
            .expect("initial enter must succeed")
            .expect("fence is inactive");
        assert_eq!(fence.inner.state.lock().await.in_flight, 1);
        assert!(fence.inner.state.lock().await.lock_tx.is_some());

        // Hold `state` mutex (simulating a concurrent `enter_once()` awaiting
        // network I/O), start `lease.release()`, and cancel/drop it while
        // queued on `state.lock().await`.
        let held_state = fence.inner.state.lock().await;
        let cancelled = tokio::time::timeout(Duration::from_millis(30), lease.release()).await;
        assert!(
            cancelled.is_err(),
            "release() must remain pending while state mutex is held"
        );
        // Release the mutex; the `Drop`-spawned `release_one()` task must now
        // drain `in_flight` to 0 and roll back `lock_tx`.
        drop(held_state);

        let mut drained = false;
        for _ in 0..50 {
            let st = fence.inner.state.lock().await;
            if st.in_flight == 0
                && st.lock_tx.is_none()
                && server.stats.rollbacks.load(Ordering::SeqCst) == 1
            {
                drained = true;
                break;
            }
            drop(st);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            drained,
            "dropping release() while mutex held must still decrement in_flight and roll back lock_tx"
        );

        // Confirm subsequent mutations enter and release cleanly.
        let lease2 = fence
            .enter()
            .await
            .expect("subsequent enter must succeed")
            .expect("fence is inactive");
        lease2.release().await;
        assert_eq!(server.stats.rollbacks.load(Ordering::SeqCst), 2);
    }

    /// Regression test (Fable): cancelling `fence.enter()` mid-`BEGIN` or
    /// mid-`pg_advisory_xact_lock_shared` (e.g. client disconnect) must drop
    /// `FenceConnGuard`, synchronously freeing the 1-slot `lock_pool` permit
    /// and closing the detached socket out-of-band.
    #[tokio::test]
    async fn cancelling_enter_mid_begin_and_mid_advisory_lock_frees_pool_slot_and_closes_socket() {
        use std::sync::atomic::Ordering;

        for fault in [
            MockConnBehavior::BlackHoleOnBegin,
            MockConnBehavior::BlackHoleOnAdvisoryLock,
        ] {
            let server = spawn_mock_pg_server(
                vec![fault.clone()],
                MockConnBehavior::Healthy { active: false },
            )
            .await;
            let check_pool = PgPoolOptions::new()
                .max_connections(2)
                .acquire_timeout(Duration::from_secs(5))
                .connect_lazy(&server.url)
                .unwrap();
            // Long internal timeout so cancellation happens solely via dropping
            // the `enter()` future mid-query, not via internal timeout.
            let fence = BackupMutationFence::new_with_lock_timeout(
                check_pool,
                &server.url,
                Duration::from_secs(5),
            );

            let cancelled = tokio::time::timeout(Duration::from_millis(80), fence.enter()).await;
            assert!(
                cancelled.is_err(),
                "fault {fault:?} must block until outer cancellation drops enter()"
            );

            {
                let st = fence.inner.state.lock().await;
                assert_eq!(st.in_flight, 0);
                assert!(st.lock_tx.is_none());
            }

            // The 1-slot pool permit must already be free so a fresh enter
            // succeeds immediately on conn 2.
            let lease = tokio::time::timeout(Duration::from_secs(1), fence.enter())
                .await
                .unwrap_or_else(|_| panic!("fault {fault:?}: pool slot starved after cancellation"))
                .unwrap_or_else(|e| panic!("fault {fault:?}: fresh enter failed: {e}"))
                .expect("fence is inactive");
            lease.release().await;

            // Out-of-band `close_hard()` must have closed the detached socket.
            let mut closed = false;
            for _ in 0..50 {
                if server.stats.closed_connections.load(Ordering::SeqCst) >= 1 {
                    closed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert!(
                closed,
                "fault {fault:?}: detached socket must be closed out-of-band after cancellation"
            );
            assert!(server.stats.connections.load(Ordering::SeqCst) >= 2);
        }
    }

    /// Regression test (Fable): on the concurrent-mutation path (`state.lock_tx`
    /// already held), flipping `active` to `true` rejects a second mutation
    /// with `BACKUP_PAUSED_MESSAGE` via `check_pool`, and a `check_pool`
    /// timeout detaches cleanly without disturbing `state.lock_tx`/`in_flight`.
    #[tokio::test]
    async fn concurrent_path_check_pool_rejects_active_flip_and_handles_timeout_cleanly() {
        use axum::{routing::post, Router};
        use std::sync::atomic::{AtomicBool, Ordering};
        use tower::ServiceExt;

        // Long enough for the healthy steps on a busy CI runner (200 ms was not).
        // The two black-hole parts wait for it in full.
        const STEP_TIMEOUT: Duration = Duration::from_secs(2);

        // Part 1: active flips false -> true while lease 1 holds `state.lock_tx`.
        let active_flag = Arc::new(AtomicBool::new(false));
        let server = spawn_mock_pg_server(
            vec![],
            MockConnBehavior::DynamicActive(Arc::clone(&active_flag)),
        )
        .await;
        let check_pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(STEP_TIMEOUT)
            .connect_lazy(&server.url)
            .unwrap();
        let fence = BackupMutationFence::new_with_lock_timeout(
            check_pool,
            &server.url,
            STEP_TIMEOUT,
        );

        let lease1 = fence.enter().await.unwrap().expect("lease 1");
        assert_eq!(fence.inner.state.lock().await.in_flight, 1);
        assert_eq!(server.stats.begins.load(Ordering::SeqCst), 1);

        // Flip backup fence active while lease 1 is still running.
        active_flag.store(true, Ordering::SeqCst);

        let app = Router::new()
            .route(
                "/api/onboarding/complete-step",
                post(|| async { axum::http::StatusCode::OK }),
            )
            .layer(axum::middleware::from_fn_with_state(
                fence.clone(),
                backup_mutation_fence,
            ));
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/onboarding/complete-step")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), axum::http::StatusCode::SERVICE_UNAVAILABLE);
        let body = String::from_utf8(
            axum::body::to_bytes(resp.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            body.contains(BACKUP_PAUSED_MESSAGE),
            "concurrent check_pool active flip must report backup pause message, got: {body}"
        );
        // Lease 1's lock transaction and accounting must remain intact.
        {
            let st = fence.inner.state.lock().await;
            assert_eq!(st.in_flight, 1);
            assert!(st.lock_tx.is_some());
        }
        assert_eq!(server.stats.begins.load(Ordering::SeqCst), 1);
        assert_eq!(server.stats.rollbacks.load(Ordering::SeqCst), 0);

        lease1.release().await;
        assert_eq!(fence.inner.state.lock().await.in_flight, 0);
        assert_eq!(server.stats.rollbacks.load(Ordering::SeqCst), 1);

        // Part 2a: transient `check_pool` timeout on concurrent path detaches
        // the dead 1-slot check_pool connection and recovers on retry without
        // disturbing `state.lock_tx`.
        let lock_server = spawn_mock_pg_server(
            vec![],
            MockConnBehavior::Healthy { active: false },
        )
        .await;
        let flaky_check_server = spawn_mock_pg_server(
            vec![MockConnBehavior::BlackHoleOnFenceActive],
            MockConnBehavior::Healthy { active: false },
        )
        .await;
        let flaky_check_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(STEP_TIMEOUT)
            .connect_lazy(&flaky_check_server.url)
            .unwrap();
        let fence_flaky = BackupMutationFence::new_with_lock_timeout(
            flaky_check_pool,
            &lock_server.url,
            STEP_TIMEOUT,
        );

        let lease_a = fence_flaky.enter().await.unwrap().expect("lease A");
        let lease_b = fence_flaky
            .enter()
            .await
            .expect("transient check_pool timeout must detach and recover on retry")
            .expect("lease B");
        assert_eq!(fence_flaky.inner.state.lock().await.in_flight, 2);
        assert_eq!(lock_server.stats.begins.load(Ordering::SeqCst), 1);
        assert_eq!(lock_server.stats.rollbacks.load(Ordering::SeqCst), 0);
        assert!(flaky_check_server.stats.connections.load(Ordering::SeqCst) >= 2);
        lease_b.release().await;
        lease_a.release().await;
        assert_eq!(lock_server.stats.rollbacks.load(Ordering::SeqCst), 1);

        // Part 2b: persistent `check_pool` timeout fails closed with honest DB
        // 503 while leaving `lease_c`'s `state.lock_tx` and `in_flight` intact.
        let blackhole_check_server = spawn_mock_pg_server(
            vec![],
            MockConnBehavior::BlackHoleOnFenceActive,
        )
        .await;
        let blackhole_check_pool = PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(STEP_TIMEOUT)
            .connect_lazy(&blackhole_check_server.url)
            .unwrap();
        let fence_blackhole = BackupMutationFence::new_with_lock_timeout(
            blackhole_check_pool,
            &lock_server.url,
            STEP_TIMEOUT,
        );

        let lease_c = fence_blackhole.enter().await.unwrap().expect("lease C");
        let app_bh = Router::new()
            .route(
                "/api/onboarding/complete-step",
                post(|| async { axum::http::StatusCode::OK }),
            )
            .layer(axum::middleware::from_fn_with_state(
                fence_blackhole.clone(),
                backup_mutation_fence,
            ));
        let bh_resp = app_bh
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/onboarding/complete-step")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            bh_resp.status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        let bh_body = String::from_utf8(
            axum::body::to_bytes(bh_resp.into_body(), 4096)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(
            bh_body.contains(FENCE_DB_UNAVAILABLE_MESSAGE),
            "persistent check_pool timeout must return honest DB 503, got: {bh_body}"
        );
        {
            let st = fence_blackhole.inner.state.lock().await;
            assert_eq!(st.in_flight, 1);
            assert!(st.lock_tx.is_some());
        }
        assert_eq!(lock_server.stats.rollbacks.load(Ordering::SeqCst), 1);

        lease_c.release().await;
        assert_eq!(fence_blackhole.inner.state.lock().await.in_flight, 0);
        assert!(fence_blackhole.inner.state.lock().await.lock_tx.is_none());
        assert_eq!(lock_server.stats.rollbacks.load(Ordering::SeqCst), 2);
    }
}
