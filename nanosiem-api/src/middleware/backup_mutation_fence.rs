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
    pool::MaybePoolConnection,
    postgres::{PgConnection, PgPoolOptions},
    PgPool, Postgres, Transaction,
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
const FENCE_LOCK_POOL_CONNECTIONS: u32 = 1;
const FENCE_LOCK_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
/// Keep idle lock-pool sockets below PlanetScale's ~60s proxy recycle window.
const FENCE_LOCK_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
/// Up to 2 retries (3 attempts) so a mid-idle proxy recycle followed by a
/// fresh-connect `SSLRequest: 0x00` recovers cleanly without a false 503.
const FENCE_TRANSIENT_MAX_RETRIES: usize = 2;

#[derive(Default)]
struct FenceState {
    in_flight: usize,
    transaction: Option<Transaction<'static, Postgres>>,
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
        retry_on_transient_fence_error(FENCE_TRANSIENT_MAX_RETRIES, || self.enter_once()).await
    }

    async fn enter_once(&self) -> Result<Option<MutationLease>, sqlx::Error> {
        let mut state = self.inner.state.lock().await;

        if state.transaction.is_some() {
            // The shared advisory lock is already held, so this flag read is
            // the linearization point against the coordinator setting active.
            if fence_active_on_pool(&self.inner.check_pool).await? {
                return Ok(None);
            }
            state.in_flight += 1;
            return Ok(Some(MutationLease::new(self.clone())));
        }

        let mut conn = self.inner.lock_pool.acquire().await?;
        // Probe liveness + fence flag with an explicit timeout while we still
        // own `conn`: on a black-holed / half-open proxy socket we mark
        // `close_on_drop()` so PoolConnection::drop runs bounded `take_and_close`
        // instead of timeout-less `return_to_pool()` (avoiding 1-conn starvation).
        match tokio::time::timeout(
            self.inner.lock_acquire_timeout,
            fence_active_on_conn(&mut conn),
        )
        .await
        {
            Ok(Ok(true)) => return Ok(None),
            Ok(Ok(false)) => {}
            Ok(Err(err)) => {
                if is_transient_fence_db_error(&err) {
                    conn.close_on_drop();
                }
                return Err(err);
            }
            Err(_) => {
                conn.close_on_drop();
                return Err(sqlx::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backup mutation fence lock connection timed out",
                )));
            }
        }

        let mut transaction = match tokio::time::timeout(
            self.inner.lock_acquire_timeout,
            Transaction::begin(MaybePoolConnection::PoolConnection(conn), None),
        )
        .await
        {
            Ok(Ok(tx)) => tx,
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(sqlx::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "backup mutation fence BEGIN timed out",
                )));
            }
        };

        let lock_and_recheck = async {
            sqlx::query(BACKUP_MUTATION_LOCK_SQL)
                .bind(BACKUP_MUTATION_LOCK_ID)
                .execute(&mut *transaction)
                .await?;
            // The coordinator sets the flag before taking its exclusive lock. If
            // it won the advisory-lock race, this recheck rejects the request.
            fence_active_in_transaction(&mut transaction).await
        };

        match tokio::time::timeout(self.inner.lock_acquire_timeout, lock_and_recheck).await {
            Ok(Ok(true)) => return Ok(None),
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
        state.transaction = Some(transaction);
        Ok(Some(MutationLease::new(self.clone())))
    }

    async fn release_one(&self) {
        let mut state = self.inner.state.lock().await;
        if state.in_flight == 0 {
            tracing::error!("backup mutation fence lease accounting underflow");
            return;
        }
        state.in_flight -= 1;
        if state.in_flight != 0 {
            return;
        }

        let Some(transaction) = state.transaction.take() else {
            tracing::error!("backup mutation fence lost its shared-lock transaction");
            return;
        };
        // Rollback is intentional: this transaction only owns the shared xact
        // lock. Hold the local mutex until release completes (bounded by
        // `lock_acquire_timeout`) so the next first mutation cannot queue behind
        // the one-connection lock pool or wedge forever on a dead proxy socket.
        match tokio::time::timeout(self.inner.lock_acquire_timeout, transaction.rollback()).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                tracing::error!(%error, "backup mutation fence transaction rollback failed");
            }
            Err(_) => {
                tracing::error!("backup mutation fence transaction rollback timed out");
            }
        }
    }
}

struct MutationLease {
    fence: Option<BackupMutationFence>,
}

impl MutationLease {
    fn new(fence: BackupMutationFence) -> Self {
        Self { fence: Some(fence) }
    }

    async fn release(mut self) {
        if let Some(fence) = self.fence.take() {
            fence.release_one().await;
        }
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
/// (e.g. a remote PlanetScale proxy recycle or `unexpected response from
/// SSLRequest: 0x00`) where retrying on a fresh socket avoids a false 503.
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

async fn retry_on_transient_fence_error<T, F, Fut>(
    max_retries: usize,
    mut op: F,
) -> Result<T, sqlx::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, sqlx::Error>>,
{
    let mut retries_done = 0usize;
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(err) if retries_done < max_retries && is_transient_fence_db_error(&err) => {
                retries_done += 1;
                tracing::warn!(
                    error = %err,
                    attempt = retries_done,
                    max_retries,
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

async fn fence_active_on_pool(pool: &PgPool) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>("SELECT active FROM backup_mutation_fence WHERE singleton = true")
        .fetch_one(pool)
        .await
}

async fn fence_active_on_conn(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>("SELECT active FROM backup_mutation_fence WHERE singleton = true")
        .fetch_one(conn)
        .await
}

async fn fence_active_in_transaction(
    transaction: &mut Transaction<'_, Postgres>,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar::<_, bool>("SELECT active FROM backup_mutation_fence WHERE singleton = true")
        .fetch_one(&mut **transaction)
        .await
}

fn unavailable() -> ApiError {
    ApiError::ServiceUnavailable(
        "API mutations are temporarily paused for a consistent backup".to_string(),
    )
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
/// Database errors remain fail-closed and retain their cause in error logs.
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
        unavailable()
    })? else {
        return Err(unavailable());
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
            "lock_pool must skip pre-acquire PING; retry_once handles stale proxy sockets"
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
        assert!(!is_transient_fence_db_error(&sqlx::Error::RowNotFound));
        assert!(!is_transient_fence_db_error(&sqlx::Error::PoolTimedOut));
    }

    #[tokio::test]
    async fn retries_up_to_max_retries_on_transient_fence_errors_only() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Stale socket (UnexpectedEof) on attempt 1 + SSLRequest on attempt 2 -> attempt 3 succeeds.
        let attempts = AtomicUsize::new(0);
        let ok = retry_on_transient_fence_error(FENCE_TRANSIENT_MAX_RETRIES, || {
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
        })
        .await
        .expect("two transient errors must recover within FENCE_TRANSIENT_MAX_RETRIES");
        assert_eq!(ok, 42);
        assert_eq!(attempts.load(Ordering::SeqCst), 3);

        // 2. Persistent transient error stops after max_retries (3 attempts total).
        let persistent = AtomicUsize::new(0);
        let err = retry_on_transient_fence_error(FENCE_TRANSIENT_MAX_RETRIES, || {
            persistent.fetch_add(1, Ordering::SeqCst);
            async {
                Err::<(), _>(sqlx::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "broken pipe",
                )))
            }
        })
        .await
        .expect_err("persistent error must fail closed after max_retries");
        assert!(matches!(err, sqlx::Error::Io(_)));
        assert_eq!(persistent.load(Ordering::SeqCst), 3);

        // 3. Non-transient error fails closed immediately (1 attempt total).
        let non_transient = AtomicUsize::new(0);
        let err = retry_on_transient_fence_error(FENCE_TRANSIENT_MAX_RETRIES, || {
            non_transient.fetch_add(1, Ordering::SeqCst);
            async { Err::<(), _>(sqlx::Error::PoolTimedOut) }
        })
        .await
        .expect_err("non-transient error must not retry");
        assert!(matches!(err, sqlx::Error::PoolTimedOut));
        assert_eq!(non_transient.load(Ordering::SeqCst), 1);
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
}
