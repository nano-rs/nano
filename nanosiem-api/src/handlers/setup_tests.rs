// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5237: `POST /api/setup/initialize` admission, as the handler applies
//! it to real request headers and the TCP peer.

use std::net::SocketAddr;

use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use nanosiem_core::auth::first_admin::{SetupAdmission, SetupToken};

use super::authorize_setup;

const TOKEN: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

fn token() -> SetupToken {
    SetupToken::new(Some(TOKEN.to_string()))
}

fn bearer(value: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {value}")).unwrap());
    h
}

fn remote() -> SocketAddr {
    "203.0.113.9:51000".parse().unwrap()
}

fn nginx_container() -> SocketAddr {
    "172.18.0.4:40000".parse().unwrap()
}

fn loopback() -> SocketAddr {
    "127.0.0.1:52000".parse().unwrap()
}

fn status(r: Result<SetupAdmission, (StatusCode, axum::Json<super::SetupError>)>) -> Result<SetupAdmission, (StatusCode, String)> {
    r.map_err(|(s, body)| (s, body.0.error.clone()))
}

#[test]
fn setup_token_accepted() {
    assert_eq!(status(authorize_setup(&token(), &bearer(TOKEN), nginx_container())), Ok(SetupAdmission::Token));
    assert_eq!(status(authorize_setup(&token(), &bearer(TOKEN), remote())), Ok(SetupAdmission::Token));
}

#[test]
fn setup_token_missing_is_401() {
    assert_eq!(
        status(authorize_setup(&token(), &HeaderMap::new(), remote())),
        Err((StatusCode::UNAUTHORIZED, "setup_token_required".into()))
    );
    // Loopback is no substitute once a token is configured.
    assert_eq!(
        status(authorize_setup(&token(), &HeaderMap::new(), loopback())),
        Err((StatusCode::UNAUTHORIZED, "setup_token_required".into()))
    );
}

#[test]
fn setup_token_wrong_is_403() {
    assert_eq!(
        status(authorize_setup(&token(), &bearer("not-the-token"), remote())),
        Err((StatusCode::FORBIDDEN, "invalid_setup_token".into()))
    );
}

#[test]
fn repeated_authorization_header_is_not_a_token() {
    let mut h = bearer(TOKEN);
    h.append(header::AUTHORIZATION, HeaderValue::from_static("Bearer other"));
    assert_eq!(
        status(authorize_setup(&token(), &h, remote())),
        Err((StatusCode::UNAUTHORIZED, "setup_token_required".into()))
    );
}

#[test]
fn no_token_non_loopback_is_refused() {
    let none = SetupToken::new(None);
    for peer in [remote(), nginx_container()] {
        assert_eq!(
            status(authorize_setup(&none, &HeaderMap::new(), peer)),
            Err((StatusCode::FORBIDDEN, "setup_not_local".into()))
        );
    }
}

#[test]
fn no_token_loopback_via_proxy_is_refused() {
    let none = SetupToken::new(None);
    for (name, value) in [
        ("x-forwarded-for", "127.0.0.1"),
        ("x-real-ip", "127.0.0.1"),
        ("forwarded", "for=127.0.0.1"),
        ("x-forwarded-proto", "https"),
        ("cf-connecting-ip", "127.0.0.1"),
    ] {
        let mut h = HeaderMap::new();
        h.insert(name, HeaderValue::from_static(value));
        assert_eq!(
            status(authorize_setup(&none, &h, loopback())),
            Err((StatusCode::FORBIDDEN, "setup_not_local".into())),
            "{name} must mark the request as proxied"
        );
    }
}

#[test]
fn no_token_direct_loopback_is_allowed() {
    let none = SetupToken::new(None);
    assert_eq!(status(authorize_setup(&none, &HeaderMap::new(), loopback())), Ok(SetupAdmission::Loopback));
    let v6: SocketAddr = "[::1]:52000".parse().unwrap();
    assert_eq!(status(authorize_setup(&none, &HeaderMap::new(), v6)), Ok(SetupAdmission::Loopback));
}

#[test]
fn refusal_bodies_never_echo_the_token() {
    for headers in [bearer("wrong"), HeaderMap::new()] {
        if let Err((_, body)) = authorize_setup(&token(), &headers, remote()) {
            let json = serde_json::to_string(&body.0).unwrap();
            assert!(!json.contains(TOKEN));
        }
    }
}

#[test]
fn transient_pg_error_classifier_matches_connection_drops_only() {
    use std::borrow::Cow;
    use std::error::Error as StdError;
    use std::fmt;

    #[derive(Debug)]
    struct FakeDbError {
        code: &'static str,
    }
    impl fmt::Display for FakeDbError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "fake pg error {}", self.code)
        }
    }
    impl StdError for FakeDbError {}
    impl sqlx::error::DatabaseError for FakeDbError {
        fn message(&self) -> &str {
            "fake"
        }
        fn code(&self) -> Option<Cow<'_, str>> {
            Some(Cow::Borrowed(self.code))
        }
        fn as_error(&self) -> &(dyn StdError + Send + Sync + 'static) {
            self
        }
        fn as_error_mut(&mut self) -> &mut (dyn StdError + Send + Sync + 'static) {
            self
        }
        fn into_error(self: Box<Self>) -> Box<dyn StdError + Send + Sync + 'static> {
            self
        }
        fn kind(&self) -> sqlx::error::ErrorKind {
            sqlx::error::ErrorKind::Other
        }
    }

    assert!(super::is_transient_pg_connection_error(&sqlx::Error::PoolTimedOut));
    assert!(super::is_transient_pg_connection_error(&sqlx::Error::Io(
        std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer")
    )));
    assert!(super::is_transient_pg_connection_error(&sqlx::Error::Protocol(
        "unexpected EOF".into()
    )));
    for code in ["57P01", "57P02", "57P03", "08000", "08003", "08006", "08P01"] {
        let err = sqlx::Error::Database(Box::new(FakeDbError { code }));
        assert!(
            super::is_transient_pg_connection_error(&err),
            "SQLSTATE {code} must be classified as transient"
        );
    }

    assert!(!super::is_transient_pg_connection_error(&sqlx::Error::RowNotFound));
    let non_transient = sqlx::Error::Database(Box::new(FakeDbError { code: "23505" }));
    assert!(!super::is_transient_pg_connection_error(&non_transient));
}

#[tokio::test]
async fn setup_status_retries_once_on_transient_pg_drop_and_caches_when_complete() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use nanosiem_core::auth::UserRepositoryError;

    let cached = AtomicBool::new(false);
    let init_calls = AtomicUsize::new(0);
    let users_calls = AtomicUsize::new(0);

    // First call hits transient errors on both queries, succeeds on single retry, and populates cache.
    let resp = super::resolve_setup_status_with_cache(
        &cached,
        true,
        || {
            let attempt = init_calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    Err(sqlx::Error::Io(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "idle socket closed",
                    )))
                } else {
                    Ok(true)
                }
            }
        },
        || {
            let attempt = users_calls.fetch_add(1, Ordering::SeqCst);
            async move {
                if attempt == 0 {
                    Err(UserRepositoryError::DatabaseError(sqlx::Error::Protocol(
                        "connection closed".into(),
                    )))
                } else {
                    Ok(true)
                }
            }
        },
    )
    .await
    .expect("single transient retry should succeed");

    assert!(resp.initialized);
    assert!(resp.has_users);
    assert!(!resp.setup_token_required);
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
    assert_eq!(users_calls.load(Ordering::SeqCst), 2);
    assert!(cached.load(Ordering::Acquire));

    // Subsequent call must short-circuit with ZERO DB queries.
    let cached_resp = super::resolve_setup_status_with_cache(
        &cached,
        true,
        || {
            init_calls.fetch_add(1, Ordering::SeqCst);
            async { Err(sqlx::Error::PoolTimedOut) }
        },
        || {
            users_calls.fetch_add(1, Ordering::SeqCst);
            async { Err(UserRepositoryError::DatabaseError(sqlx::Error::PoolTimedOut)) }
        },
    )
    .await
    .expect("cached status must bypass DB");

    assert!(cached_resp.initialized);
    assert!(cached_resp.has_users);
    assert!(!cached_resp.setup_token_required);
    assert_eq!(init_calls.load(Ordering::SeqCst), 2);
    assert_eq!(users_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn setup_status_does_not_cache_incomplete_state_or_retry_non_transient_errors() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    // Incomplete state (initialized=true, has_users=false) must NOT set the cache.
    let cached = AtomicBool::new(false);
    let resp = super::resolve_setup_status_with_cache(
        &cached,
        true,
        || async { Ok(true) },
        || async { Ok(false) },
    )
    .await
    .unwrap();
    assert!(resp.initialized);
    assert!(!resp.has_users);
    assert!(!cached.load(Ordering::Acquire));

    // Non-transient error must NOT retry (attempts == 1).
    let init_calls = AtomicUsize::new(0);
    let err = super::resolve_setup_status_with_cache(
        &cached,
        false,
        || {
            init_calls.fetch_add(1, Ordering::SeqCst);
            async { Err(sqlx::Error::RowNotFound) }
        },
        || async { Ok(true) },
    )
    .await
    .unwrap_err();
    assert_eq!(err.0, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(init_calls.load(Ordering::SeqCst), 1);

    // Two consecutive transient failures must stop after 1 retry (attempts == 2) and return 500.
    let transient_calls = AtomicUsize::new(0);
    let err2 = super::resolve_setup_status_with_cache(
        &cached,
        false,
        || {
            transient_calls.fetch_add(1, Ordering::SeqCst);
            async { Err(sqlx::Error::PoolTimedOut) }
        },
        || async { Ok(true) },
    )
    .await
    .unwrap_err();
    assert_eq!(err2.0, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(transient_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn setup_status_cache_short_circuits_db_and_does_not_leak_across_app_state_instances() {
    use std::sync::atomic::Ordering;
    use axum::extract::State;
    use nanosiem_core::db::DualPool;
    use crate::config::ApiConfig;
    use crate::state::AppState;

    // Initialize a deterministic 32-byte encryption key once for unit-test repositories
    // (`IdentityRepository`, `OidcRepository`) when the environment does not already supply one.
    static INIT_ENC_KEY: std::sync::Once = std::sync::Once::new();
    INIT_ENC_KEY.call_once(|| {
        if std::env::var_os("NANOSIEM_ENCRYPTION_KEY").is_none() {
            // SAFETY: initialized once before `EncryptionService::process_ring` OnceLock reads it.
            #[allow(unused_unsafe)]
            unsafe {
                std::env::set_var(
                    "NANOSIEM_ENCRYPTION_KEY",
                    "9f4c2b7e1d8a5036c1e748b92f6a3d058e2b4c7f1a9d6e035b8c2a4f7e1d9b30",
                );
            }
        }
    });

    let pool_a = DualPool::new_lazy_standalone("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy standalone pool A");
    let pool_b = DualPool::new_lazy_standalone("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy standalone pool B");

    let state_a = AppState::new_for_standalone_unit_test(pool_a, ApiConfig::default()).await;
    let state_b = AppState::new_for_standalone_unit_test(pool_b, ApiConfig::default()).await;

    // Close both lazy pools so any DB access fails immediately (PoolClosed) instead of
    // waiting on a 30s acquire timeout; this also proves the cached path does ZERO pool calls.
    state_a.pool.close().await;
    state_b.pool.close().await;

    assert!(!state_a.system_initialized_cached.load(Ordering::Acquire));
    assert!(!state_b.system_initialized_cached.load(Ordering::Acquire));

    // Mark state_a initialized — its clone shares the same Arc<AtomicBool> and answers 200
    // with ZERO DB queries even though its pool is closed.
    state_a
        .system_initialized_cached
        .store(true, Ordering::Release);
    let state_a_clone = state_a.clone();
    let res_a = super::get_setup_status(State(state_a_clone))
        .await
        .expect("cached AppState must return 200 without touching Postgres");
    assert!(res_a.0.initialized);
    assert!(res_a.0.has_users);
    assert!(!res_a.0.setup_token_required);

    // Fresh AppState instance state_b must remain completely isolated (not cached -> hits closed DB -> 500).
    assert!(!state_b.system_initialized_cached.load(Ordering::Acquire));
    let res_b = super::get_setup_status(State(state_b)).await;
    let (status_b, err_b) = res_b.expect_err("uncached fresh AppState must not inherit cache from state_a");
    assert_eq!(status_b, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(err_b.0.error, "database_error");
}
