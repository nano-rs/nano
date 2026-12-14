// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end verification that `sqlx` (PostgreSQL TLS, both `verify-full` and
//! `verify-ca`) and `reqwest` honor `rustls::crypto::CryptoProvider::get_default()`
//! installed by `nanosiem_core::db::tls_provider::install_default_crypto_provider()`.
//!
//! Because `CryptoProvider::install_default` is process-global, the parent test
//! spawns isolated child processes with `NANO_TLS_POST_QUANTUM=true` and
//! `NANO_TLS_POST_QUANTUM=false`, so this suite is deterministic regardless of
//! the outer test runner's environment.

use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::{NamedGroup, ProtocolVersion, ServerConfig};
use sqlx::postgres::{PgConnectOptions, PgConnection};
use sqlx::Connection;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const CHILD_ENV: &str = "NANO_PQC_DEFAULT_PROVIDER_TEST_CHILD";
const FIXTURES_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/clickhouse-tls/");

fn pqc_server_acceptor() -> TlsAcceptor {
    let cert = CertificateDer::from(
        include_bytes!("fixtures/clickhouse-tls/server.der").to_vec(),
    );
    let key = PrivatePkcs8KeyDer::from(
        include_bytes!("fixtures/clickhouse-tls/server.pk8").to_vec(),
    )
    .into();
    let cfg = ServerConfig::builder_with_provider(
        nanosiem_core::db::tls_provider::crypto_provider_with_pqc(true),
    )
    .with_safe_default_protocol_versions()
    .expect("safe TLS versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .expect("fixture server cert/key");
    TlsAcceptor::from(Arc::new(cfg))
}

async fn assert_sqlx_negotiates(sslmode: &str, host: &str, expected_group: NamedGroup) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake pg");
    let port = listener.local_addr().unwrap().port();
    let acceptor = pqc_server_acceptor();

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept pg client");
        let mut ssl_request = [0u8; 8];
        socket
            .read_exact(&mut ssl_request)
            .await
            .expect("read pg SSLRequest");
        // PostgreSQL SSLRequest magic: length=8, code=80877103 (0x04d2162f)
        assert_eq!(ssl_request, [0, 0, 0, 8, 4, 210, 22, 47]);
        socket.write_all(b"S").await.expect("send 'S' TLS accept");
        let mut tls = acceptor.accept(socket).await.expect("pg TLS accept");
        let ver = tls.get_ref().1.protocol_version();
        let group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        // Read the PostgreSQL StartupMessage length/bytes so the client finishes TLS cleanly
        // before we close the socket.
        let mut startup_prefix = [0u8; 4];
        let _ = tls.read_exact(&mut startup_prefix).await;
        let _ = tls.shutdown().await;
        (ver, group)
    });

    let ca_pem_path = Path::new(FIXTURES_DIR).join("ca.pem");
    let options: PgConnectOptions = format!(
        "postgres://nano:nano@{host}:{port}/nano?sslmode={sslmode}&sslrootcert={}",
        ca_pem_path.display()
    )
    .parse()
    .expect("parse PgConnectOptions");

    // Connection fails after TLS completes because our fake server closes instead of speaking PG auth.
    let res = tokio::time::timeout(Duration::from_secs(10), PgConnection::connect_with(&options))
        .await
        .expect("sqlx connect timed out");
    assert!(
        res.is_err(),
        "fake PG server terminates after TLS handshake; connect should not complete auth"
    );

    let (server_ver, server_group) = tokio::time::timeout(Duration::from_secs(10), server_task)
        .await
        .expect("fake pg server timed out")
        .expect("fake pg server panicked");

    assert_eq!(
        server_ver,
        Some(ProtocolVersion::TLSv1_3),
        "sqlx ({sslmode}) must negotiate TLS 1.3"
    );
    assert_eq!(
        server_group,
        Some(expected_group),
        "sqlx ({sslmode}) negotiated unexpected key-exchange group"
    );
}

async fn assert_reqwest_negotiates(expected_group: NamedGroup) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fake https");
    let addr = listener.local_addr().unwrap();
    let acceptor = pqc_server_acceptor();

    let server_task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.expect("accept https client");
        let mut tls = acceptor.accept(socket).await.expect("https TLS accept");
        let ver = tls.get_ref().1.protocol_version();
        let group = tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        let mut req_buf = [0u8; 1024];
        let _ = tls.read(&mut req_buf).await;
        let _ = tls
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await;
        let _ = tls.shutdown().await;
        (ver, group)
    });

    let ca_pem = include_bytes!("fixtures/clickhouse-tls/ca.pem");
    let ca_cert = reqwest::Certificate::from_pem(ca_pem).expect("parse fixture CA pem");
    let client = reqwest::Client::builder()
        .tls_certs_only([ca_cert])
        .http1_only()
        .resolve("localhost", addr)
        .no_proxy()
        .build()
        .expect("build reqwest client");

    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        client.get(format!("https://localhost:{}/", addr.port())).send(),
    )
    .await
    .expect("reqwest timed out")
    .expect("reqwest HTTPS request failed");
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.expect("body"), "ok");

    let (server_ver, server_group) = tokio::time::timeout(Duration::from_secs(10), server_task)
        .await
        .expect("fake https server timed out")
        .expect("fake https server panicked");

    assert_eq!(
        server_ver,
        Some(ProtocolVersion::TLSv1_3),
        "reqwest must negotiate TLS 1.3"
    );
    assert_eq!(
        server_group,
        Some(expected_group),
        "reqwest negotiated unexpected key-exchange group"
    );
}

async fn run_child_assertions(expected_group: NamedGroup) {
    assert!(
        !nanosiem_core::db::tls_provider::crypto_provider_installed(),
        "child process must start without a pre-installed provider"
    );
    nanosiem_core::db::tls_provider::install_default_crypto_provider();
    assert!(nanosiem_core::db::tls_provider::crypto_provider_installed());

    // 1. sqlx PostgreSQL TLS (`verify-ca` exercises `WebPkiServerVerifier::builder_with_provider`).
    assert_sqlx_negotiates("verify-ca", "127.0.0.1", expected_group).await;
    // 2. sqlx PostgreSQL TLS (`verify-full` exercises standard `with_root_certificates`).
    assert_sqlx_negotiates("verify-full", "localhost", expected_group).await;
    // 3. reqwest HTTPS client (uses `CryptoProvider::get_default()`).
    assert_reqwest_negotiates(expected_group).await;
}

async fn run_mode_in_subprocess(env_value: &str) {
    let output = tokio::time::timeout(
        Duration::from_secs(30),
        tokio::process::Command::new(std::env::current_exe().expect("current_exe"))
            .arg("--exact")
            .arg("sqlx_and_reqwest_honor_default_pqc_crypto_provider")
            .arg("--nocapture")
            .env(CHILD_ENV, env_value)
            .env(
                nanosiem_core::db::tls_provider::TLS_POST_QUANTUM_ENV,
                env_value,
            )
            .stdin(Stdio::null())
            .output(),
    )
    .await
    .expect("child subprocess timed out")
    .expect("spawn child subprocess");

    assert!(
        output.status.success(),
        "child process for NANO_TLS_POST_QUANTUM={env_value} failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

#[tokio::test]
async fn sqlx_and_reqwest_honor_default_pqc_crypto_provider() {
    if let Ok(mode) = std::env::var(CHILD_ENV) {
        let expected = match mode.as_str() {
            "true" => NamedGroup::X25519MLKEM768,
            "false" => NamedGroup::X25519,
            other => panic!("unexpected {CHILD_ENV}={other}"),
        };
        run_child_assertions(expected).await;
        return;
    }

    run_mode_in_subprocess("true").await;
    run_mode_in_subprocess("false").await;
}
