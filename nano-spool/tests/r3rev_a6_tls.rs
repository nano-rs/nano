// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 adversarial review, lane a6: internal TLS / mTLS and NANO_INTERNAL_TLS_REQUIRED.
//! `r3_bug_*` tests assert the behavior the fix promises and FAIL while the gap exists.
//! `r3_ok_*` tests are attacks the code withstood.

use nano_spool::ingest::{serve_with_config, IngestServerConfig, ParserRegistry};
use nano_spool::internal_tls::{check_plaintext_bind, InternalTlsClientConfig};
use nano_spool::internal_tls::InternalTlsServerConfig;
use nano_spool::storage::{
    serve_compactor_metrics_with_tls, serve_compactor_metrics_with_tokens, CompactorGcConfig, DistributedCompactorGc,
    InMemoryObjectStore, InMemorySegmentCatalog, ScopedInternalTokens, SegmentCatalog,
    NANO_INTERNAL_TOKEN_HEADER,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct Pki {
    _dir: tempfile::TempDir,
    ca_pem: String,
    ca: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
}

fn pki() -> Pki {
    let dir = tempfile::tempdir().unwrap();
    let w = |name: &str, body: String| {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_pem = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let sk = KeyPair::generate().unwrap();
    let mut sp = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    sp.subject_alt_names.push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    sp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = sp.signed_by(&sk, &issuer).unwrap();
    Pki {
        ca: w("ca.crt", ca_pem.clone()),
        ca_pem,
        server_cert: w("server.crt", server.pem()),
        server_key: w("server.key", sk.serialize_pem()),
        _dir: dir,
    }
}

/// The NANO_INTERNAL_TLS_REQUIRED loopback exemption must not be widened by address spelling.
#[test]
fn r3_ok_tls_required_loopback_exemption_is_not_widened_by_address_forms() {
    let refused = ["0.0.0.0:1", "[::]:1", "[::ffff:127.0.0.1]:1", "10.0.0.5:1", "[fe80::1]:1"];
    for a in refused {
        let addr: SocketAddr = a.parse().unwrap();
        assert!(check_plaintext_bind(addr, true, "t").is_err(), "{a} must be refused when TLS is required");
    }
    for a in ["127.0.0.1:1", "127.0.0.2:1", "[::1]:1"] {
        let addr: SocketAddr = a.parse().unwrap();
        assert!(check_plaintext_bind(addr, true, "t").is_ok(), "{a} is loopback");
    }
}

/// NANO_INTERNAL_TLS_REQUIRED is documented as "refuse to start a plain-HTTP internal listener on
/// a non-loopback address", but the compactor metrics server (admin-token protected, Prometheus
/// scrape target) never consults it and always serves plain HTTP.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_bug_tls_required_does_not_cover_compactor_metrics_listener() {
    // SAFETY: this test binary only sets this variable here and reads it in-process.
    std::env::set_var("NANO_INTERNAL_TLS_REQUIRED", "true");
    let scratch = tempfile::tempdir().unwrap();
    let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
    let store = Arc::new(InMemoryObjectStore::new());
    let cfg = CompactorGcConfig::new("r3rev-a6", scratch.path());
    let comp = Arc::new(DistributedCompactorGc::new(cfg, catalog, store));
    let res = serve_compactor_metrics_with_tokens(
        "0.0.0.0:0".parse().unwrap(),
        comp,
        ScopedInternalTokens::from_control_token(Some("r3rev-admin".to_string())),
    )
    .await;
    std::env::remove_var("NANO_INTERNAL_TLS_REQUIRED");
    match res {
        Err(e) => println!("compactor metrics refused as expected: {e}"),
        Ok(srv) => {
            let port = srv.addr().port();
            let r = reqwest::Client::new()
                .get(format!("http://127.0.0.1:{port}/metrics"))
                .header(NANO_INTERNAL_TOKEN_HEADER, "r3rev-admin")
                .send()
                .await
                .unwrap();
            let status = r.status();
            srv.shutdown().await;
            panic!(
                "compactor metrics served PLAIN HTTP on 0.0.0.0 with NANO_INTERNAL_TLS_REQUIRED=true \
                 (admin token accepted over cleartext, status {status})"
            );
        }
    }
}

fn tls_connector(pki: &Pki) -> tokio_rustls::TlsConnector {
    use rustls_pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pki_types::CertificateDer::pem_slice_iter(pki.ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

async fn livez_ok(url: String, client: reqwest::Client) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(3), client.get(url).send()).await,
        Ok(Ok(r)) if r.status().is_success()
    )
}

/// Control: on the plain listener, idle connections that never send a request are dropped after
/// the header read timeout, so they cannot hold the connection cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_ok_plain_listener_releases_idle_connections() {
    let srv = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            max_connections: 2,
            request_timeout: Duration::from_secs(1),
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .unwrap();
    let port = srv.addr.port();
    let mut idle = Vec::new();
    for _ in 0..2 {
        idle.push(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_secs(4)).await;
    let ok = livez_ok(format!("http://127.0.0.1:{port}/livez"), reqwest::Client::new()).await;
    drop(idle);
    srv.shutdown().await;
    assert!(ok, "plain listener should have released idle connections after the header timeout");
}

/// The TLS listener (ingest D9 HTTPS, and since round 3 #6 the search RPC too) has a handshake
/// timeout but no header read timeout: a client that completes the handshake and then sends
/// nothing holds a connection permit forever. With TLS enabled, N idle sockets lock out ingest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_bug_tls_listener_idle_connections_hold_the_connection_cap() {
    let pki = pki();
    let srv = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            tls_cert_path: Some(pki.server_cert.clone()),
            tls_key_path: Some(pki.server_key.clone()),
            max_connections: 2,
            request_timeout: Duration::from_secs(1),
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .unwrap();
    let port = srv.addr.port();
    let connector = tls_connector(&pki);
    let mut idle = Vec::new();
    for _ in 0..2 {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
        idle.push(connector.connect(name, tcp).await.expect("handshake completes"));
    }
    // Well past the 1 s request timeout the plain listener enforces.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let client = InternalTlsClientConfig { ca_path: Some(pki.ca.clone()), ..Default::default() }
        .apply(reqwest::Client::builder())
        .unwrap()
        .build()
        .unwrap();
    let ok = livez_ok(format!("https://localhost:{port}/livez"), client).await;
    drop(idle);
    srv.shutdown().await;
    assert!(
        ok,
        "two idle post-handshake TLS connections still hold the 2-connection cap after 6 s: \
         legitimate HTTPS requests are locked out (no header read timeout on the TLS path)"
    );
}

/// Control for the test above: the same TLS listener (cap 2) serves the request when no idle
/// sockets hold permits, so the failure above is the idle sockets, not the TLS client setup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_ok_tls_listener_control_without_idle_connections() {
    let pki = pki();
    let srv = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            tls_cert_path: Some(pki.server_cert.clone()),
            tls_key_path: Some(pki.server_key.clone()),
            max_connections: 2,
            request_timeout: Duration::from_secs(1),
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .unwrap();
    let port = srv.addr.port();
    let client = InternalTlsClientConfig { ca_path: Some(pki.ca.clone()), ..Default::default() }
        .apply(reqwest::Client::builder())
        .unwrap()
        .build()
        .unwrap();
    let ok = livez_ok(format!("https://localhost:{port}/livez"), client).await;
    srv.shutdown().await;
    assert!(ok, "control: TLS /livez must succeed with free permits");
}

/// Wave 6B (a6-4): the compactor metrics listener serves HTTPS with the same
/// `NANO_INTERNAL_TLS_*` material as the other listeners, and the admin token works over it.
/// With TLS required and no certificate, a non-loopback bind is refused (explicit settings,
/// no environment).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn w6b_compactor_metrics_serves_tls_with_the_internal_cert() {
    let pki = pki();
    let mk = || {
        let scratch = tempfile::tempdir().unwrap();
        let catalog: Arc<dyn SegmentCatalog> = Arc::new(InMemorySegmentCatalog::new());
        let store = Arc::new(InMemoryObjectStore::new());
        let cfg = CompactorGcConfig::new("w6b-a6-4", scratch.path());
        (Arc::new(DistributedCompactorGc::new(cfg, catalog, store)), scratch)
    };
    let (comp, _s1) = mk();
    let refused = serve_compactor_metrics_with_tls(
        "0.0.0.0:0".parse().unwrap(),
        comp,
        ScopedInternalTokens::from_control_token(Some("w6b-admin".to_string())),
        None,
        true,
    )
    .await;
    assert!(refused.is_err(), "plain HTTP on 0.0.0.0 with TLS required must be refused");

    let (comp, _s2) = mk();
    let srv = serve_compactor_metrics_with_tls(
        "127.0.0.1:0".parse().unwrap(),
        comp,
        ScopedInternalTokens::from_control_token(Some("w6b-admin".to_string())),
        Some(InternalTlsServerConfig {
            cert_path: pki.server_cert.clone(),
            key_path: pki.server_key.clone(),
            client_ca_path: None,
        }),
        true,
    )
    .await
    .expect("TLS compactor metrics");
    assert!(srv.is_tls() && srv.base_url().starts_with("https://"));
    let port = srv.addr().port();
    let client = InternalTlsClientConfig { ca_path: Some(pki.ca.clone()), ..Default::default() }
        .apply(reqwest::Client::builder())
        .unwrap()
        .build()
        .unwrap();
    let r = client
        .get(format!("https://localhost:{port}/metrics"))
        .header(NANO_INTERNAL_TOKEN_HEADER, "w6b-admin")
        .send()
        .await
        .expect("https metrics");
    assert!(r.status().is_success(), "{}", r.status());
    let plain = reqwest::Client::new()
        .get(format!("http://127.0.0.1:{port}/metrics"))
        .header(NANO_INTERNAL_TOKEN_HEADER, "w6b-admin")
        .timeout(Duration::from_secs(3))
        .send()
        .await;
    assert!(
        plain.map(|r| !r.status().is_success()).unwrap_or(true),
        "plain HTTP must not be served on the TLS listener"
    );
    srv.shutdown().await;
}
