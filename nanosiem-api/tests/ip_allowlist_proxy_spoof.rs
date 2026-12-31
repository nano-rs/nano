// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6322: with the bundled proxy trusted by name, a client-sent `X-Forwarded-For` cannot get
//! past the IP allowlist. Its own test binary: the trusted-proxy settings are per process.

use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
    middleware::from_fn_with_state,
    routing::get,
    Router,
};
use nanosiem_api::middleware::ip_allowlist::{ip_allowlist_middleware, IpAllowlistState};
use nanosiem_core::ip_allowlist::{IpAllowlistScope, IpAllowlistService};
use nanosiem_test_db::PgSchema;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tower::ServiceExt;

const PROXY: &str = "127.0.0.1:40000"; // `localhost`, the proxy name used below
const ALLOWED: &str = "203.0.113.9";
const OTHER: &str = "198.51.100.66";

async fn status(app: &Router, peer: &str, forwarded: Option<&str>) -> StatusCode {
    let mut request = Request::get("/api/rules");
    if let Some(value) = forwarded {
        request = request
            .header("x-forwarded-for", value)
            .header("cf-connecting-ip", ALLOWED)
            .header("true-client-ip", ALLOWED)
            .header("x-real-ip", ALLOWED);
    }
    let mut request = request.body(Body::empty()).unwrap();
    request.extensions_mut().insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
    app.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
#[ignore = "requires NANOSIEM_TEST_DATABASE_URL (any throwaway Postgres)"]
async fn a_client_sent_address_never_passes_the_allowlist() {
    // Before anything reads them: this binary has one test.
    std::env::set_var("TRUSTED_PROXY_HOSTS", "localhost");
    std::env::remove_var("TRUSTED_PROXY_CIDRS");
    std::env::remove_var("TRUSTED_CLIENT_IP_HEADERS");
    std::env::remove_var("NANO_IP_ALLOWLIST_DISABLED");
    nanosiem_api_lib::headers::start_trusted_proxy_host_resolver();

    let schema = PgSchema::create("nan6322_allowlist", 2).await.unwrap();
    sqlx::raw_sql(
        "CREATE TABLE ip_allowlists (id UUID PRIMARY KEY DEFAULT gen_random_uuid(), scope TEXT NOT NULL,
           cidr TEXT NOT NULL, description TEXT, enabled BOOLEAN NOT NULL DEFAULT TRUE, created_by UUID,
           created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW());
         INSERT INTO ip_allowlists (scope, cidr) VALUES ('global', '203.0.113.9/32')",
    )
    .execute(&schema.pool)
    .await
    .unwrap();
    let state = IpAllowlistState {
        service: Arc::new(IpAllowlistService::new(schema.pool.clone())),
        scope: IpAllowlistScope::Api,
    };
    let app = Router::new()
        .route("/api/rules", get(|| async { "ok" }))
        .layer(from_fn_with_state(state, ip_allowlist_middleware));

    // The proxy forwards the address it saw. (Wait for the first DNS answer.)
    for _ in 0..100 {
        if status(&app, PROXY, Some(ALLOWED)).await == StatusCode::OK {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(status(&app, PROXY, Some(ALLOWED)).await, StatusCode::OK);
    // This user is not loopback just because the proxy is.
    assert_eq!(status(&app, PROXY, Some(OTHER)).await, StatusCode::FORBIDDEN);
    // Even if a proxy appended instead of replacing, only the entry it added counts.
    for spoofed in [ALLOWED, "127.0.0.1", "::1"] {
        assert_eq!(status(&app, PROXY, Some(&format!("{spoofed}, {OTHER}"))).await, StatusCode::FORBIDDEN);
    }
    assert_eq!(status(&app, PROXY, Some("127.0.0.1")).await, StatusCode::FORBIDDEN, "a forwarded loopback claim");
    // Anyone who reaches the API without the proxy is judged by their own address.
    for claim in [None, Some(ALLOWED), Some("127.0.0.1")] {
        assert_eq!(status(&app, "10.0.0.5:5000", claim).await, StatusCode::FORBIDDEN, "{claim:?}");
    }
    assert_eq!(status(&app, "203.0.113.9:5000", None).await, StatusCode::OK);

    // A hosted enclave from before this change: its list holds only the address it saw for everyone.
    let hosted = IpAllowlistService::new(schema.pool.clone()).with_ignore_loopback_only(true);
    let healthy = hosted.status().await.unwrap();
    assert!(healthy.active && healthy.warning.is_none());
    sqlx::raw_sql("UPDATE ip_allowlists SET cidr = '127.0.0.1/32'").execute(&schema.pool).await.unwrap();
    let user = |service: IpAllowlistService| async move {
        service.is_allowed_client(OTHER, false, IpAllowlistScope::Api).await.is_allowed()
    };
    assert!(user(hosted.clone()).await);
    let ignored = hosted.status().await.unwrap();
    assert!(!ignored.active && ignored.warning.unwrap().contains("only loopback addresses"));
    let tested = hosted.test_ip(OTHER, None).await.unwrap();
    assert!(tested.allowed && !tested.allowlist_active);
    // Anywhere else that list still means what it says.
    let elsewhere = IpAllowlistService::new(schema.pool.clone());
    assert!(!user(elsewhere.clone()).await);
    assert!(elsewhere.status().await.unwrap().active);

    // Switched off by an operator, the status must not claim that the rules are enforced.
    std::env::set_var("NANO_IP_ALLOWLIST_DISABLED", "true");
    let off = IpAllowlistService::new(schema.pool.clone());
    assert!(user(off.clone()).await);
    let status = off.status().await.unwrap();
    assert!(!status.active && status.enabled_rules == 1 && status.warning.unwrap().contains("turned off"));
    let tested = off.test_ip(OTHER, None).await.unwrap();
    assert!(tested.allowed && !tested.allowlist_active);
}
