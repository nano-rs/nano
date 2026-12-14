// SPDX-License-Identifier: AGPL-3.0-or-later

//! R3-a1-1: after an in-place cutover, remote OTLP goes through the nginx front door, which
//! checks the sender's credential with nano-api, clears `Authorization` and forwards a signed
//! identity assertion. nanostore must accept a valid assertion (as Vector did) and nothing else.

use hmac::{KeyInit, Mac};
use nano_spool::ingest::{serve_with_config, IngestServerConfig, ParserRegistry};
use std::sync::Arc;

const KEY: &str = "r3-edge-key-0123456789abcdef";

fn assertion(key: &str, cred: &str, route: &str, expires: i64) -> String {
    let mut mac = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key.as_bytes()).unwrap();
    mac.update(format!("nanosiem.otlp-identity.v2|vector-otlp-logs|{cred}|{route}|{expires}").as_bytes());
    let hex: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
    format!("{expires}.{hex}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_fix_otlp_edge_identity_assertion_is_accepted_and_forgeries_are_not() {
    let server = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            ingest_tokens: vec!["real-ingest-token".into()],
            allow_unauthenticated_ingest: false,
            otlp_edge_key: Some(KEY.into()),
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .unwrap();
    let base = server.base_url();
    let client = reqwest::Client::new();
    let now = chrono::Utc::now().timestamp();
    let cred = "5b0e2f4e-1111-4222-8333-944455556666";
    let post = |a: Option<String>, route: &str, path: &str| {
        let mut r = client
            .post(format!("{base}{path}"))
            .header("Content-Type", "application/x-protobuf")
            .header("X-Nano-Credential-Id", cred)
            .header("X-Nano-Source-Route", route);
        if let Some(a) = a {
            r = r.header("X-Nano-Identity-Assertion", a);
        }
        r.body(Vec::<u8>::new()).send()
    };
    for path in ["/v1/logs", "/v1/traces", "/v1/metrics"] {
        let ok = post(Some(assertion(KEY, cred, "okta_auth", now + 120)), "okta_auth", path).await.unwrap();
        assert_ne!(ok.status().as_u16(), 401, "{path}: a valid edge assertion must authenticate");
    }
    let cases = [
        ("no assertion", None, "okta_auth"),
        ("wrong key", Some(assertion("other-key", cred, "okta_auth", now + 120)), "okta_auth"),
        ("expired", Some(assertion(KEY, cred, "okta_auth", now - 1)), "okta_auth"),
        ("lifetime too long", Some(assertion(KEY, cred, "okta_auth", now + 3600)), "okta_auth"),
        ("route swapped", Some(assertion(KEY, cred, "okta_auth", now + 120)), "aws_cloudtrail"),
        ("garbage", Some("123.zz".to_string()), "okta_auth"),
    ];
    for (label, a, route) in cases {
        let r = post(a, route, "/v1/logs").await.unwrap();
        assert_eq!(r.status().as_u16(), 401, "{label} must be refused");
    }
    // The assertion is OTLP-only: it does not open the generic /ingest endpoint.
    let r = client
        .post(format!("{base}/ingest"))
        .header("X-Nano-Credential-Id", cred)
        .header("X-Nano-Source-Route", "okta_auth")
        .header("X-Nano-Identity-Assertion", assertion(KEY, cred, "okta_auth", now + 120))
        .body("{\"message\":\"x\"}\n")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    server.shutdown().await;
}
