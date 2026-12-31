// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6308: every kind of sign-in reaches both the api and the search service,
//! through their real auth middleware, and stops reaching both the moment the
//! session behind it ends.
//!
//! `#[ignore]`d DB suite: `NANOSIEM_TEST_DATABASE_URL=...
//! NANOSIEM_ALLOW_DESTRUCTIVE_TESTS=1 cargo test -p nanosiem-api --test
//! sign_in_matrix_integration -- --ignored`.

use axum::{body::Body, http::Request, http::StatusCode, routing::get, Router};
use nanosiem_core::auth::repository::{
    ApiKeyRepository, GroupRepository, SessionRepository, UserRepository,
};
use nanosiem_core::auth::{
    encrypt_backup_codes, encrypt_secret, generate_totp_secret, hash_backup_codes, hash_password,
    ApiKeyService, AuthConfig, AuthService, CreateApiKeyRequest, LoginResult, PermissionResolver,
    TokenConfig, TokenPair, TokenService, UserStatusResolver,
};
use nanosiem_core::crypto::EncryptionService;
use nanosiem_core::db::repository::RateLimitRepository;
use nanosiem_core::settings::local_auth::LocalAuthSettings;
use sqlx::PgPool;
use tokio::sync::OnceCell;
use tower::ServiceExt;
use uuid::Uuid;

const SECRET: &str = "sign-in-matrix-secret-not-for-production";
const PASSWORD: &str = "S1gn-In-Matrix!pw";
static MIGRATED: OnceCell<()> = OnceCell::const_new();

async fn pool() -> PgPool {
    let pool = nanosiem_test_db::require_pg_pool(10).await;
    MIGRATED
        .get_or_init(|| async {
            nanosiem_core::db::run_postgres_migrations(&pool).await.expect("migrate");
        })
        .await;
    pool
}

fn tokens() -> TokenService {
    TokenService::new(TokenConfig::new(SECRET.to_string()))
}

fn auth_service(pool: &PgPool) -> AuthService {
    AuthService::new(
        UserRepository::new(pool.clone()),
        SessionRepository::new(pool.clone()),
        GroupRepository::new(pool.clone()),
        tokens(),
        AuthConfig::default(),
        LocalAuthSettings::new(pool.clone()),
    )
}

fn api_keys(pool: &PgPool) -> ApiKeyService {
    ApiKeyService::new(ApiKeyRepository::new(pool.clone()), RateLimitRepository::new(pool.clone()))
}

async fn user(pool: &PgPool) -> (Uuid, String) {
    let id = Uuid::now_v7();
    let email = format!("matrix-{id}@example.invalid");
    sqlx::query(
        "INSERT INTO users (id, email, name, password_hash, status) VALUES ($1, $2, 'm', $3, 'active')",
    )
    .bind(id)
    .bind(&email)
    .bind(hash_password(PASSWORD).unwrap())
    .execute(pool)
    .await
    .unwrap();
    (id, email)
}

/// Status of one request with `header` on (api, search).
async fn reach(pool: &PgPool, header: (&str, &str)) -> (StatusCode, StatusCode) {
    let api = Router::new().route("/api/probe", get(|| async { "ok" })).layer(
        axum::middleware::from_fn_with_state(
            nanosiem_api::middleware::AuthState::new(tokens(), Some(api_keys(pool)), true)
                .with_permission_resolver(PermissionResolver::new(pool.clone()))
                .with_user_status_resolver(UserStatusResolver::new(pool.clone())),
            nanosiem_api::middleware::auth_middleware,
        ),
    );
    let search = Router::new().route("/api/probe", get(|| async { "ok" })).layer(
        axum::middleware::from_fn_with_state(
            nanosiem_search::middleware::AuthState::from_jwt_secret(SECRET)
                .with_api_key_service(api_keys(pool))
                .with_permission_resolver(PermissionResolver::new(pool.clone()))
                .with_user_status_resolver(UserStatusResolver::new(pool.clone())),
            nanosiem_search::middleware::auth_middleware,
        ),
    );
    let mut got = Vec::new();
    for app in [api, search] {
        let request = Request::builder()
            .uri("/api/probe")
            .header(header.0, header.1)
            .body(Body::empty())
            .unwrap();
        got.push(app.oneshot(request).await.unwrap().status());
    }
    (got[0], got[1])
}

const IN: (StatusCode, StatusCode) = (StatusCode::OK, StatusCode::OK);
const OUT: (StatusCode, StatusCode) = (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED);

async fn reach_with(pool: &PgPool, pair: &TokenPair) -> (StatusCode, StatusCode) {
    reach(pool, ("authorization", &format!("Bearer {}", pair.access_token))).await
}

/// The session works on both services, and ending it ends it on both.
async fn assert_works_until_terminated(pool: &PgPool, pair: &TokenPair, kind: &str) {
    assert_eq!(reach_with(pool, pair).await, IN, "{kind}: signed in");
    let sid = tokens().validate_access_token(&pair.access_token).unwrap().sid.unwrap();
    SessionRepository::new(pool.clone()).delete_session(sid).await.unwrap();
    assert_eq!(reach_with(pool, pair).await, OUT, "{kind}: session terminated");
}

#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn local_password_sign_in() {
    let pool = pool().await;
    let (_, email) = user(&pool).await;
    let auth = auth_service(&pool);
    let LoginResult::Success(first) = auth.login(&email, PASSWORD, None, None).await.unwrap()
    else {
        panic!("expected a full sign-in")
    };
    let LoginResult::Success(second) = auth.login(&email, PASSWORD, None, None).await.unwrap()
    else {
        panic!("expected a full sign-in")
    };
    assert_works_until_terminated(&pool, &first.tokens, "local").await;
    assert_eq!(reach_with(&pool, &second.tokens).await, IN, "the other browser stays signed in");
}

/// The OIDC callback issues its session with `create_session_for_user`.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn sso_sign_in() {
    let pool = pool().await;
    let (id, _) = user(&pool).await;
    let user = UserRepository::new(pool.clone()).get_user_by_id(id).await.unwrap();
    let pair = auth_service(&pool).create_session_for_user(&user, &[], None, None).await.unwrap();
    assert_works_until_terminated(&pool, &pair, "sso").await;
}

#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn mfa_sign_in() {
    let pool = pool().await;
    let (id, email) = user(&pool).await;
    let encryption = EncryptionService::new(&[7u8; 32]);
    let (totp, secret) = generate_totp_secret(&email).unwrap();
    let (secret_ct, secret_nonce) =
        encrypt_secret(&secret, &encryption).unwrap().to_bytea().unwrap();
    let (codes_ct, codes_nonce) =
        encrypt_backup_codes(&hash_backup_codes(&["unused".into()]), &encryption)
            .unwrap()
            .to_bytea()
            .unwrap();
    UserRepository::new(pool.clone())
        .enable_mfa(id, &secret_ct, &secret_nonce, &codes_ct, &codes_nonce)
        .await
        .unwrap();

    let auth = auth_service(&pool);
    let LoginResult::MfaRequired { challenge_token } =
        auth.login(&email, PASSWORD, None, None).await.unwrap()
    else {
        panic!("expected an MFA challenge")
    };
    assert_eq!(
        reach(&pool, ("authorization", &format!("Bearer {challenge_token}"))).await,
        OUT,
        "a challenge is not a session"
    );
    let done = auth
        .complete_mfa_login(
            &challenge_token,
            &totp.generate_current().to_string(),
            &encryption,
            None,
            None,
        )
        .await
        .unwrap();
    assert_works_until_terminated(&pool, &done.response.tokens, "mfa").await;
}

/// API keys have no session: ending their owner's sessions leaves them working.
#[tokio::test]
#[ignore = "requires a live Postgres (NANOSIEM_TEST_DATABASE_URL); run with --ignored"]
async fn api_key_sign_in() {
    let pool = pool().await;
    let (id, _) = user(&pool).await;
    let created = api_keys(&pool)
        .create_key(
            CreateApiKeyRequest {
                name: format!("matrix-{id}"),
                description: None,
                permissions: vec!["search:view".into()],
                expires_at: None,
                rate_limit: None,
                preset: None,
                agent_lane: false,
            },
            Some(id),
            None,
            None,
        )
        .await
        .unwrap();
    let header = ("x-api-key", created.key.as_str());
    assert_eq!(reach(&pool, header).await, IN);
    SessionRepository::new(pool.clone()).delete_user_sessions(id).await.unwrap();
    assert_eq!(reach(&pool, header).await, IN);
    assert_eq!(reach(&pool, ("x-api-key", "nsk_not-a-key")).await, OUT);
}
