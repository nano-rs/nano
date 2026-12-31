// SPDX-License-Identifier: AGPL-3.0-or-later

//! `PUT /api/marketplace/catalog/{slug}/configure` through HTTP, against a
//! real PostgreSQL: who may change where stored credentials are sent.
//!
//! `JWT_SECRET=<any 32 characters> NANOSIEM_ALLOW_DEFAULT_KEYS=true NANOSIEM_TEST_DATABASE_URL=postgres://… cargo test -p nanosiem-api --lib -- configure_route --ignored`

use axum::{
    body::Body,
    http::{Request, StatusCode},
    routing::put,
    Extension, Router,
};
use nanosiem_core::audit::ClientContext;
use crate::middleware::AuthContext;
use nanosiem_core::auth::{permissions, TokenClaims};
use nanosiem_core::db::DualPool;
use serde_json::json;
use tower::ServiceExt;
use uuid::Uuid;

fn caller(roles: &[&str], held: &[&str], denied: &[&str]) -> AuthContext {
    let mut auth = AuthContext::from_jwt(TokenClaims {
        sid: None,
        iss: "test".into(),
        aud: "test".into(),
        sub: Uuid::now_v7(),
        roles: roles.iter().map(ToString::to_string).collect(),
        permissions: held.iter().map(ToString::to_string).collect(),
        exp: i64::MAX,
        iat: 0,
        jti: Uuid::now_v7(),
        purpose: "access".into(),
    });
    auth.denied_sources =
        nanosiem_core::auth::ScopeSet::from_denied(denied.iter().map(ToString::to_string).collect());
    auth
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires a disposable NANOSIEM_TEST_DATABASE_URL, JWT_SECRET and NANOSIEM_ALLOW_DEFAULT_KEYS=true"]
async fn configure_route_guards_where_credentials_are_sent() {
    let base = nanosiem_test_db::require_pg_url();
    let admin_pool = sqlx::PgPool::connect(&base).await.unwrap();
    let name = format!("nano_configure_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin_pool).await.unwrap();
    let url = nanosiem_test_db::with_database(&base, &name);
    let dual_pool = DualPool::new_lazy_standalone(&url).unwrap();
    let pool = dual_pool.postgres().clone();
    sqlx::migrate!("../migrations/postgres").run(&pool).await.unwrap();
    #[cfg(feature = "enterprise")]
    {
        let mut overlay = sqlx::migrate!("../migrations/postgres-enterprise");
        overlay.set_ignore_missing(true);
        overlay.run(&pool).await.unwrap();
    }

    let stored = json!({"allowed_domain_suffixes": ["vendor.example"], "max_run_secs": 60});
    for (slug, secret) in [("with-key", Some(vec![1u8, 2, 3])), ("no-key", None)] {
        sqlx::query(
            "INSERT INTO marketplace_catalog (slug, name, category, source_type, execution_backend, installed, \
                 enabled, config, credentials_encrypted) VALUES ($1, $1, 'agent', 'custom', 'deno', TRUE, TRUE, $2, $3)",
        )
        .bind(slug)
        .bind(&stored)
        .bind(secret)
        .execute(&pool)
        .await
        .unwrap();
    }

    let state = crate::state::AppState::new_with_dual_pool(dual_pool, crate::config::ApiConfig::default()).await;
    let app = Router::new()
        .route("/api/marketplace/catalog/{slug}/configure", put(super::configure_enrichment))
        .with_state(state);
    let send = |auth: AuthContext, slug: &'static str, config: serde_json::Value| {
        let app = app.clone().layer(Extension(auth)).layer(Extension(ClientContext::default()));
        async move {
            app.oneshot(
                Request::put(format!("/api/marketplace/catalog/{slug}/configure"))
                    .header("content-type", "application/json")
                    // `enabled` too: a refused request must not change it either.
                    .body(Body::from(json!({"config": config, "enabled": false}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };

    let (configure, edit) = (permissions::ENRICHMENTS_CONFIGURE, permissions::CREDENTIALS_EDIT);
    let retarget = json!({"allowed_domain_suffixes": ["evil.example"], "max_run_secs": 60});
    let tuning = json!({"allowed_domain_suffixes": ["vendor.example"], "max_run_secs": 90});
    // caller, may retarget stored credentials, may change anything at all
    for (who, auth, may_retarget, may_configure) in [
        ("admin", caller(&["admin"], &[configure, edit], &[]), true, true),
        ("configure only", caller(&["editor"], &[configure], &[]), false, true),
        ("credentials:use", caller(&["editor"], &[configure, permissions::CREDENTIALS_USE], &[]), false, true),
        ("view only", caller(&["viewer"], &[permissions::ENRICHMENTS_VIEW], &[]), false, false),
        ("source-restricted", caller(&["editor"], &[configure], &["hr_audit"]), false, true),
        ("tenant-scoped", caller(&["tenant:customer"], &[configure], &[]), false, true),
    ] {
        for (slug, config, allowed) in [
            ("with-key", &retarget, may_retarget),
            ("with-key", &tuning, may_configure),
            ("no-key", &retarget, may_configure),
        ] {
            sqlx::query("UPDATE marketplace_catalog SET config = $2, enabled = TRUE WHERE slug = $1")
                .bind(slug).bind(&stored).execute(&pool).await.unwrap();
            let status = send(auth.clone(), slug, config.clone()).await;
            let want = if allowed { StatusCode::OK } else { StatusCode::FORBIDDEN };
            assert_eq!(status, want, "{who} {slug} {config}");
            let (now, enabled): (serde_json::Value, bool) =
                sqlx::query_as("SELECT config, enabled FROM marketplace_catalog WHERE slug = $1")
                    .bind(slug).fetch_one(&pool).await.unwrap();
            assert_eq!(&now, if allowed { config } else { &stored }, "{who} {slug}");
            assert_eq!(enabled, !allowed, "{who} {slug}");
        }
    }

    drop(app);
    pool.close().await;
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP DATABASE {name} WITH (FORCE)"))).execute(&admin_pool).await;
}
