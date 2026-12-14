// SPDX-License-Identifier: AGPL-3.0-or-later

//! Round 3 #6 (R2 C5 residual, D9): opt-in TLS / mTLS on nanostore's internal search RPC and
//! the HTTP ingest listener, and the fail-closed "TLS required" policy.

use nano_spool::ingest::{serve_with_config, IngestServerConfig, ParserRegistry};
use nano_spool::internal_tls::{InternalTlsClientConfig, InternalTlsServerConfig};
use nano_spool::storage::{
    serve_stateless_search_with_tls, InMemorySegmentCatalog, LocalFsObjectStore, NvmeLruCache,
    ObjectStore, ScopedInternalTokens, StatelessSearchNode, NANO_INTERNAL_TOKEN_HEADER,
};
use rcgen::{
    BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use std::path::PathBuf;
use std::sync::Arc;

const TOKEN: &str = "r3-6-query-token";

struct Pki {
    _dir: tempfile::TempDir,
    ca: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
    client_cert: PathBuf,
    client_key: PathBuf,
    rogue_cert: PathBuf,
    rogue_key: PathBuf,
}

fn ca() -> (CertificateParams, KeyPair, String) {
    let key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let pem = p.self_signed(&key).unwrap().pem();
    (p, key, pem)
}

fn pki() -> Pki {
    let dir = tempfile::tempdir().unwrap();
    let w = |name: &str, body: String| {
        let p = dir.path().join(name);
        std::fs::write(&p, body).unwrap();
        p
    };
    let (ca_params, ca_key, ca_pem) = ca();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let sk = KeyPair::generate().unwrap();
    let mut sp = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    sp.subject_alt_names.push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
    sp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = sp.signed_by(&sk, &issuer).unwrap();
    let ck = KeyPair::generate().unwrap();
    let mut cp = CertificateParams::new(vec!["nanosiem-api".to_string()]).unwrap();
    cp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let client = cp.signed_by(&ck, &issuer).unwrap();
    let (rca_params, rca_key, _) = ca();
    let rogue_issuer = Issuer::from_params(&rca_params, &rca_key);
    let rk = KeyPair::generate().unwrap();
    let mut rp = CertificateParams::new(vec!["rogue".to_string()]).unwrap();
    rp.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let rogue = rp.signed_by(&rk, &rogue_issuer).unwrap();
    Pki {
        ca: w("ca.crt", ca_pem),
        server_cert: w("server.crt", server.pem()),
        server_key: w("server.key", sk.serialize_pem()),
        client_cert: w("client.crt", client.pem()),
        client_key: w("client.key", ck.serialize_pem()),
        rogue_cert: w("rogue.crt", rogue.pem()),
        rogue_key: w("rogue.key", rk.serialize_pem()),
        _dir: dir,
    }
}

fn client(pki: &Pki, cert: Option<(&PathBuf, &PathBuf)>) -> reqwest::Client {
    let cfg = InternalTlsClientConfig {
        ca_path: Some(pki.ca.clone()),
        client_cert_path: cert.map(|c| c.0.clone()),
        client_key_path: cert.map(|c| c.1.clone()),
    };
    cfg.apply(reqwest::Client::builder()).unwrap().build().unwrap()
}

fn search_node() -> (Arc<StatelessSearchNode>, Vec<tempfile::TempDir>) {
    let store_dir = tempfile::tempdir().unwrap();
    let cache_dir = tempfile::tempdir().unwrap();
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(store_dir.path()).unwrap());
    let catalog = Arc::new(InMemorySegmentCatalog::new());
    let cache = Arc::new(NvmeLruCache::open(cache_dir.path(), 1024 * 1024).unwrap());
    (
        Arc::new(StatelessSearchNode::new("r3-6-search", catalog, store, cache)),
        vec![store_dir, cache_dir],
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_6_search_rpc_serves_mtls_and_refuses_clients_without_a_trusted_cert() {
    let pki = pki();
    let (node, _dirs) = search_node();
    let tls = InternalTlsServerConfig {
        cert_path: pki.server_cert.clone(),
        key_path: pki.server_key.clone(),
        client_ca_path: Some(pki.ca.clone()),
    };
    let srv = serve_stateless_search_with_tls(
        "127.0.0.1:0".parse().unwrap(),
        node,
        ScopedInternalTokens::from_control_token(Some(TOKEN.to_string())),
        Some(tls),
        true,
    )
    .await
    .unwrap();
    let base = srv.base_url();
    assert!(base.starts_with("https://"), "{base}");
    let port = srv.addr().port();

    let ok = client(&pki, Some((&pki.client_cert, &pki.client_key)))
        .get(format!("https://localhost:{port}/health"))
        .send()
        .await
        .expect("trusted client certificate is accepted");
    assert!(ok.status().is_success());
    let q = client(&pki, Some((&pki.client_cert, &pki.client_key)))
        .post(format!("https://localhost:{port}/query"))
        .header(NANO_INTERNAL_TOKEN_HEADER, TOKEN)
        .json(&serde_json::json!({ "npl": "* | stats count", "rbac": { "tenant_id": "t" } }))
        .send()
        .await
        .unwrap();
    assert!(q.status().is_success(), "{}", q.status());

    for (label, c) in [
        ("no client certificate", client(&pki, None)),
        ("client certificate from another CA", client(&pki, Some((&pki.rogue_cert, &pki.rogue_key)))),
    ] {
        let r = c.get(format!("https://localhost:{port}/health")).send().await;
        assert!(r.is_err(), "{label} must fail the mTLS handshake, got {:?}", r.map(|r| r.status()));
    }
    let plain = reqwest::Client::new().get(format!("http://127.0.0.1:{port}/health")).send().await;
    assert!(
        plain.map(|r| !r.status().is_success()).unwrap_or(true),
        "plain HTTP must not be served on the TLS port"
    );
    srv.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_6_tls_required_refuses_plain_non_loopback_listeners_before_binding() {
    let (node, _dirs) = search_node();
    let err = serve_stateless_search_with_tls(
        "0.0.0.0:0".parse().unwrap(),
        node,
        ScopedInternalTokens::from_control_token(Some(TOKEN.to_string())),
        None,
        true,
    )
    .await
    .err()
    .expect("plain search RPC on a non-loopback address must be refused");
    assert!(err.to_string().contains("NANO_INTERNAL_TLS_REQUIRED"), "{err}");

    let err = serve_with_config(
        "0.0.0.0:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig { require_tls: true, ..IngestServerConfig::for_unauthenticated_tests() },
    )
    .await
    .err()
    .expect("plain ingest on a non-loopback address must be refused");
    assert!(err.to_string().contains("NANO_INTERNAL_TLS_REQUIRED"), "{err}");

    // Loopback stays allowed (local development, sidecars).
    let srv = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig { require_tls: true, ..IngestServerConfig::for_unauthenticated_tests() },
    )
    .await
    .unwrap();
    srv.shutdown().await;

    // A client CA without a server certificate is a configuration error, not plain HTTP.
    let err = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            tls_client_ca_path: Some(PathBuf::from("/nonexistent/ca.crt")),
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .err()
    .expect("client CA alone must fail closed");
    assert!(err.to_string().contains("mTLS"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r3_6_ingest_listener_mtls() {
    let pki = pki();
    let srv = serve_with_config(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(ParserRegistry::new()),
        None,
        IngestServerConfig {
            tls_cert_path: Some(pki.server_cert.clone()),
            tls_key_path: Some(pki.server_key.clone()),
            tls_client_ca_path: Some(pki.ca.clone()),
            ..IngestServerConfig::for_unauthenticated_tests()
        },
    )
    .await
    .unwrap();
    let port = srv.addr.port();
    let ok = client(&pki, Some((&pki.client_cert, &pki.client_key)))
        .get(format!("https://localhost:{port}/livez"))
        .send()
        .await
        .expect("trusted client accepted");
    assert!(ok.status().is_success(), "{}", ok.status());
    let r = client(&pki, None).get(format!("https://localhost:{port}/livez")).send().await;
    assert!(r.is_err(), "no client certificate must fail the handshake");
    srv.shutdown().await;
}
