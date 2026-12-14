// SPDX-License-Identifier: AGPL-3.0-or-later
//! Round 3 #6 (R2 C5 residual, D9): opt-in TLS and mutual TLS for nanostore's internal RPC
//! (the Multi-VM stateless search server) and the HTTP ingest listener, plus the matching
//! client settings for callers.
//!
//! Server side (env):
//! - `NANO_INTERNAL_TLS_CERT_FILE` + `NANO_INTERNAL_TLS_KEY_FILE`: serve HTTPS. Both or neither.
//! - `NANO_INTERNAL_TLS_CLIENT_CA_FILE`: also require a client certificate issued by this CA
//!   (mTLS). A connection without one fails the handshake.
//! - `NANO_INTERNAL_TLS_REQUIRED=true`: refuse to start a listener on a non-loopback address
//!   without TLS. When unset, such a listener starts with a warning.
//!
//! Client side (env), applied with [`apply_client_tls`]:
//! - `NANO_INTERNAL_TLS_CA_FILE`: extra root CA(s) to trust for internal endpoints.
//! - `NANO_INTERNAL_TLS_CLIENT_CERT_FILE` + `NANO_INTERNAL_TLS_CLIENT_KEY_FILE`: the client
//!   certificate presented to mTLS listeners. Both or neither.

use anyhow::{anyhow, bail, Context, Result};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};
use tokio_rustls::TlsAcceptor;

pub const INTERNAL_TLS_CERT_FILE_ENV: &str = "NANO_INTERNAL_TLS_CERT_FILE";
pub const INTERNAL_TLS_KEY_FILE_ENV: &str = "NANO_INTERNAL_TLS_KEY_FILE";
pub const INTERNAL_TLS_CLIENT_CA_FILE_ENV: &str = "NANO_INTERNAL_TLS_CLIENT_CA_FILE";
pub const INTERNAL_TLS_REQUIRED_ENV: &str = "NANO_INTERNAL_TLS_REQUIRED";
pub const INTERNAL_TLS_CA_FILE_ENV: &str = "NANO_INTERNAL_TLS_CA_FILE";
pub const INTERNAL_TLS_CLIENT_CERT_FILE_ENV: &str = "NANO_INTERNAL_TLS_CLIENT_CERT_FILE";
pub const INTERNAL_TLS_CLIENT_KEY_FILE_ENV: &str = "NANO_INTERNAL_TLS_CLIENT_KEY_FILE";

/// Environment variable controlling Phase 1 Hybrid Post-Quantum TLS key exchange
/// (`X25519MLKEM768`, FIPS 203 ML-KEM-768 + X25519).
///
/// - Default (unset, empty, `true`, `1`, `yes`, `on`, `prefer`, case-insensitive):
///   `X25519MLKEM768` preferred first, with seamless fallback to classical
///   `X25519`, `SECP256R1`, and `SECP384R1`.
/// - Opt-out escape hatch (`false`, `0`, `no`, `off`, `classical`, case-insensitive):
///   strips post-quantum groups for deployments behind legacy TLS middleboxes
///   that drop ~1.5 KB hybrid `ClientHello` packets.
/// - Unrecognized values warn once and default safely to PQC enabled.
pub const TLS_POST_QUANTUM_ENV: &str = "NANO_TLS_POST_QUANTUM";

static INSTALL_DEFAULT_PROVIDER: Once = Once::new();
static INVALID_PQC_ENV_WARNED: Once = Once::new();

fn parse_pqc_preference(raw: Option<&str>) -> Result<bool, &str> {
    let Some(raw) = raw else {
        return Ok(true);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(true);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" | "prefer" => Ok(true),
        "false" | "0" | "no" | "off" | "classical" => Ok(false),
        _ => Err(trimmed),
    }
}

fn is_classical_kx_group(group: rustls::NamedGroup) -> bool {
    matches!(
        group,
        rustls::NamedGroup::X25519
            | rustls::NamedGroup::secp256r1
            | rustls::NamedGroup::secp384r1
            | rustls::NamedGroup::secp521r1
    )
}

fn build_crypto_provider(prefer_pqc: bool) -> rustls::crypto::CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !prefer_pqc {
        provider
            .kx_groups
            .retain(|group| is_classical_kx_group(group.name()));
        assert!(
            !provider.kx_groups.is_empty(),
            "classical TLS kx_groups allowlist must retain at least one group"
        );
    }
    provider
}

/// Whether hybrid post-quantum TLS (`X25519MLKEM768`) is enabled according to
/// [`TLS_POST_QUANTUM_ENV`]. Defaults to `true`; warns once and stays enabled
/// on unrecognized values.
pub fn post_quantum_tls_enabled() -> bool {
    let raw = std::env::var(TLS_POST_QUANTUM_ENV).ok();
    match parse_pqc_preference(raw.as_deref()) {
        Ok(enabled) => enabled,
        Err(bad) => {
            INVALID_PQC_ENV_WARNED.call_once(|| {
                let msg = format!(
                    "Unrecognized {TLS_POST_QUANTUM_ENV}={bad:?}; expected true/1/on/prefer or false/0/off/classical — defaulting to hybrid post-quantum TLS (X25519MLKEM768) enabled"
                );
                if tracing::dispatcher::has_been_set() {
                    tracing::warn!(env = TLS_POST_QUANTUM_ENV, value = bad, "{msg}");
                } else {
                    eprintln!("WARN: {msg}");
                }
            });
            true
        }
    }
}

/// Build an `aws-lc-rs` rustls [`rustls::crypto::CryptoProvider`] with explicit
/// post-quantum preference (deterministic; does not inspect environment variables).
pub fn crypto_provider_with_pqc(prefer_pqc: bool) -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(build_crypto_provider(prefer_pqc))
}

/// Return the `aws-lc-rs` rustls [`rustls::crypto::CryptoProvider`] honoring
/// [`TLS_POST_QUANTUM_ENV`].
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    crypto_provider_with_pqc(post_quantum_tls_enabled())
}

/// Install the PQC-aware `aws-lc-rs` crypto provider as the process default so
/// outbound `reqwest` / `sqlx` TLS clients also prefer `X25519MLKEM768` (or
/// classical ECDHE when `NANO_TLS_POST_QUANTUM=false`). Idempotent.
pub fn install_default_crypto_provider() {
    INSTALL_DEFAULT_PROVIDER.call_once(|| {
        let _ = build_crypto_provider(post_quantum_tls_enabled()).install_default();
    });
}

/// Whether a process-level rustls crypto provider has been installed.
pub fn crypto_provider_installed() -> bool {
    rustls::crypto::CryptoProvider::get_default().is_some()
}

/// Server TLS material for one listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InternalTlsServerConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    /// When set, clients must present a certificate issued by this CA (mTLS).
    pub client_ca_path: Option<PathBuf>,
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

impl InternalTlsServerConfig {
    /// Read the `NANO_INTERNAL_TLS_*` server variables. `Ok(None)` when TLS is not configured;
    /// an error (fail closed) when only one of cert / key is set.
    pub fn from_env() -> Result<Option<Self>> {
        match (env_path(INTERNAL_TLS_CERT_FILE_ENV), env_path(INTERNAL_TLS_KEY_FILE_ENV)) {
            (Some(cert_path), Some(key_path)) => Ok(Some(Self {
                cert_path,
                key_path,
                client_ca_path: env_path(INTERNAL_TLS_CLIENT_CA_FILE_ENV),
            })),
            (None, None) => {
                if env_path(INTERNAL_TLS_CLIENT_CA_FILE_ENV).is_some() {
                    bail!(
                        "{INTERNAL_TLS_CLIENT_CA_FILE_ENV} is set but {INTERNAL_TLS_CERT_FILE_ENV} / {INTERNAL_TLS_KEY_FILE_ENV} are not: mTLS needs a server certificate (fail-closed)"
                    );
                }
                Ok(None)
            }
            _ => bail!(
                "both {INTERNAL_TLS_CERT_FILE_ENV} and {INTERNAL_TLS_KEY_FILE_ENV} must be set to enable internal TLS (fail-closed)"
            ),
        }
    }

    /// Build the rustls acceptor (HTTP/2 and HTTP/1.1 via ALPN).
    pub fn build_acceptor(&self) -> Result<TlsAcceptor> {
        build_tls_acceptor(&self.cert_path, &self.key_path, self.client_ca_path.as_deref())
    }

    pub fn is_mutual(&self) -> bool {
        self.client_ca_path.is_some()
    }
}

/// `NANO_INTERNAL_TLS_REQUIRED` is `1` / `true` / `yes`.
pub fn tls_required_from_env() -> bool {
    std::env::var(INTERNAL_TLS_REQUIRED_ENV)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
}

/// Policy for a listener about to bind without TLS: refuse a non-loopback address when TLS is
/// required, otherwise warn. Loopback binds are always allowed.
pub fn check_plaintext_bind(addr: SocketAddr, required: bool, what: &str) -> Result<()> {
    if addr.ip().is_loopback() {
        return Ok(());
    }
    if required {
        bail!(
            "refusing to serve {what} on {addr} without TLS: {INTERNAL_TLS_REQUIRED_ENV} is set; configure {INTERNAL_TLS_CERT_FILE_ENV} and {INTERNAL_TLS_KEY_FILE_ENV}"
        );
    }
    tracing::warn!(
        %addr,
        "{what} is serving plain HTTP on a non-loopback address; set {INTERNAL_TLS_CERT_FILE_ENV} / {INTERNAL_TLS_KEY_FILE_ENV} (and {INTERNAL_TLS_CLIENT_CA_FILE_ENV} for mTLS)"
    );
    Ok(())
}

fn read_nonempty(path: &Path, what: &str) -> Result<Vec<u8>> {
    let bytes = std::fs::read(path).with_context(|| format!("read {what} {}", path.display()))?;
    if bytes.is_empty() {
        bail!("{what} {} is empty (fail-closed)", path.display());
    }
    Ok(bytes)
}

fn load_certs(path: &Path, what: &str) -> Result<Vec<CertificateDer<'static>>> {
    let bytes = read_nonempty(path, what)?;
    let mut certs = Vec::new();
    for item in CertificateDer::pem_slice_iter(&bytes) {
        certs.push(item.map_err(|e| anyhow!("invalid PEM certificate in {}: {e}", path.display()))?);
    }
    if certs.is_empty() {
        bail!("{what} {} contains 0 valid PEM certificates", path.display());
    }
    Ok(certs)
}

/// Build a TLS acceptor from PEM files, requiring client certificates issued by `client_ca`
/// when given. Every problem is an error before any socket is bound.
pub fn build_tls_acceptor(cert: &Path, key: &Path, client_ca: Option<&Path>) -> Result<TlsAcceptor> {
    let certs = load_certs(cert, "TLS certificate file")?;
    let key_bytes = read_nonempty(key, "TLS private key file")?;
    let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
        anyhow!(
            "invalid PEM private key in {} (expected PKCS#8, RSA, or SEC1 EC key): {e}",
            key.display()
        )
    })?;
    let provider = crypto_provider();
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("configure safe TLS protocol versions: {e}"))?;
    let mut cfg = match client_ca {
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            for c in load_certs(ca, "TLS client CA file")? {
                roots
                    .add(c)
                    .map_err(|e| anyhow!("invalid client CA certificate in {}: {e}", ca.display()))?;
            }
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| anyhow!("build mTLS client verifier: {e}"))?;
            builder
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| anyhow!("configure TLS certificate / key: {e}"))?
        }
        None => builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| anyhow!("configure TLS certificate / key: {e}"))?,
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Client TLS material for calls to internal endpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InternalTlsClientConfig {
    pub ca_path: Option<PathBuf>,
    pub client_cert_path: Option<PathBuf>,
    pub client_key_path: Option<PathBuf>,
}

impl InternalTlsClientConfig {
    pub fn from_env() -> Self {
        Self {
            ca_path: env_path(INTERNAL_TLS_CA_FILE_ENV),
            client_cert_path: env_path(INTERNAL_TLS_CLIENT_CERT_FILE_ENV),
            client_key_path: env_path(INTERNAL_TLS_CLIENT_KEY_FILE_ENV),
        }
    }

    /// The configured CA bundle and client identity as PEM bytes, validated (both client files
    /// or neither). For callers on another reqwest version than this crate's.
    pub fn load_pems(&self) -> Result<ClientTlsPems> {
        let ca_pem = match &self.ca_path {
            Some(ca) => {
                let pem = read_nonempty(ca, "internal TLS CA file")?;
                load_certs(ca, "internal TLS CA file")?;
                Some(pem)
            }
            None => None,
        };
        let identity_pem = match (&self.client_cert_path, &self.client_key_path) {
            (Some(cert), Some(key)) => {
                let mut pem = read_nonempty(cert, "internal TLS client certificate")?;
                pem.push(b'\n');
                pem.extend_from_slice(&read_nonempty(key, "internal TLS client key")?);
                Some(pem)
            }
            (None, None) => None,
            _ => bail!(
                "both {INTERNAL_TLS_CLIENT_CERT_FILE_ENV} and {INTERNAL_TLS_CLIENT_KEY_FILE_ENV} must be set for an mTLS client identity"
            ),
        };
        Ok(ClientTlsPems { ca_pem, identity_pem })
    }

    /// Add the configured root CA(s) and client identity to `builder`.
    pub fn apply(&self, mut builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
        let pems = self.load_pems()?;
        if let Some(pem) = &pems.ca_pem {
            for c in reqwest::Certificate::from_pem_bundle(pem).context("parse internal TLS CA file")? {
                builder = builder.add_root_certificate(c);
            }
        }
        if let Some(pem) = &pems.identity_pem {
            let id = reqwest::Identity::from_pem(pem).context("load internal TLS client certificate and key")?;
            builder = builder.identity(id);
        }
        Ok(builder)
    }
}

/// PEM material from [`InternalTlsClientConfig::load_pems`].
#[derive(Debug, Clone, Default)]
pub struct ClientTlsPems {
    /// One or more CA certificates to trust.
    pub ca_pem: Option<Vec<u8>>,
    /// Client certificate chain followed by its private key.
    pub identity_pem: Option<Vec<u8>>,
}

/// Apply the `NANO_INTERNAL_TLS_*` client variables to a reqwest builder.
pub fn apply_client_tls(builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
    InternalTlsClientConfig::from_env().apply(builder)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose, SanType,
    };
    use rustls::{ClientConfig, NamedGroup, ProtocolVersion};
    use rustls_pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::TlsConnector;

    struct EphemeralPki {
        _dir: tempfile::TempDir,
        ca_der: CertificateDer<'static>,
        server_cert_der: CertificateDer<'static>,
        server_key_der: PrivateKeyDer<'static>,
        server_cert_path: PathBuf,
        server_key_path: PathBuf,
    }

    fn ephemeral_pki() -> EphemeralPki {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca_key = KeyPair::generate().expect("CA key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("CA cert");
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let server_key = KeyPair::generate().expect("server key");
        let mut server_params =
            CertificateParams::new(vec!["localhost".to_string()]).expect("server params");
        server_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_cert = server_params
            .signed_by(&server_key, &issuer)
            .expect("server cert");

        let server_cert_path = dir.path().join("server.crt");
        let server_key_path = dir.path().join("server.key");
        std::fs::write(&server_cert_path, server_cert.pem()).expect("write server cert");
        std::fs::write(&server_key_path, server_key.serialize_pem()).expect("write server key");

        let server_key_der =
            PrivateKeyDer::from_pem_slice(server_key.serialize_pem().as_bytes()).expect("key der");

        EphemeralPki {
            _dir: dir,
            ca_der: ca_cert.der().clone(),
            server_cert_der: server_cert.der().clone(),
            server_key_der,
            server_cert_path,
            server_key_path,
        }
    }

    fn x25519_only_provider() -> Arc<rustls::crypto::CryptoProvider> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        Arc::new(provider)
    }

    fn build_client(
        ca_der: CertificateDer<'static>,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> TlsConnector {
        let mut roots = RootCertStore::empty();
        roots.add(ca_der).expect("add CA root");
        let cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        TlsConnector::from(Arc::new(cfg))
    }

    fn build_server(
        cert: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> TlsAcceptor {
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("safe TLS versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("server cert/key");
        TlsAcceptor::from(Arc::new(cfg))
    }

    async fn run_handshake(
        connector: TlsConnector,
        acceptor: TlsAcceptor,
        expected_group: NamedGroup,
    ) {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.expect("server accept");
            let version = tls.get_ref().1.protocol_version();
            let group = tls
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name());
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.expect("server read");
            assert_eq!(&buf, b"ping");
            tls.write_all(b"pong").await.expect("server write");
            tls.shutdown().await.expect("server shutdown");
            (version, group)
        });

        let mut client_tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), client_io)
            .await
            .expect("client connect");
        let client_version = client_tls.get_ref().1.protocol_version();
        let client_group = client_tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name());
        client_tls.write_all(b"ping").await.expect("client write");
        let mut reply = [0u8; 4];
        client_tls
            .read_exact(&mut reply)
            .await
            .expect("client read");
        assert_eq!(&reply, b"pong");
        let _ = client_tls.shutdown().await;

        let (server_version, server_group) = server_task.await.expect("server task");
        assert_eq!(client_version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(server_version, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(client_group, Some(expected_group));
        assert_eq!(server_group, Some(expected_group));
    }

    #[test]
    fn installs_a_process_default_provider() {
        install_default_crypto_provider();
        install_default_crypto_provider();
        assert!(crypto_provider_installed());
    }

    #[test]
    fn parses_pqc_env_values_and_flags_invalid() {
        for raw in [
            None,
            Some(""),
            Some("  "),
            Some("true"),
            Some("1"),
            Some("yes"),
            Some("on"),
            Some("prefer"),
            Some("PREFER"),
        ] {
            assert_eq!(parse_pqc_preference(raw), Ok(true), "raw={raw:?}");
        }
        for raw in [
            Some("false"),
            Some("FALSE"),
            Some("0"),
            Some("no"),
            Some("off"),
            Some("classical"),
        ] {
            assert_eq!(parse_pqc_preference(raw), Ok(false), "raw={raw:?}");
        }
        for bad in ["maybe", "2", "kyber"] {
            assert_eq!(parse_pqc_preference(Some(bad)), Err(bad));
        }
    }

    #[test]
    fn provider_kx_groups_order_and_kill_switch() {
        let pqc = crypto_provider_with_pqc(true);
        let pqc_groups: Vec<NamedGroup> = pqc.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(pqc_groups.first().copied(), Some(NamedGroup::X25519MLKEM768));
        assert!(pqc_groups.contains(&NamedGroup::X25519));

        let classical = crypto_provider_with_pqc(false);
        let classical_groups: Vec<NamedGroup> =
            classical.kx_groups.iter().map(|g| g.name()).collect();
        assert!(
            !classical_groups.is_empty()
                && classical_groups.iter().all(|g| is_classical_kx_group(*g)),
            "kill-switch provider must retain only classical groups, got {classical_groups:?}"
        );
        assert_eq!(classical_groups.first().copied(), Some(NamedGroup::X25519));
    }

    #[tokio::test]
    async fn tls13_pqc_handshake_negotiates_x25519mlkem768() {
        let pki = ephemeral_pki();
        let acceptor = build_server(
            pki.server_cert_der,
            pki.server_key_der,
            crypto_provider_with_pqc(true),
        );
        let connector = build_client(pki.ca_der, crypto_provider_with_pqc(true));
        run_handshake(connector, acceptor, NamedGroup::X25519MLKEM768).await;
    }

    #[tokio::test]
    async fn tls13_build_tls_acceptor_honors_pqc_env_preference() {
        let pki = ephemeral_pki();
        let acceptor = build_tls_acceptor(&pki.server_cert_path, &pki.server_key_path, None)
            .expect("build_tls_acceptor");
        let connector = build_client(pki.ca_der, crypto_provider_with_pqc(true));
        let expected = if post_quantum_tls_enabled() {
            NamedGroup::X25519MLKEM768
        } else {
            NamedGroup::X25519
        };
        run_handshake(connector, acceptor, expected).await;
    }

    #[tokio::test]
    async fn tls13_pqc_server_falls_back_to_x25519_for_classical_client() {
        let pki = ephemeral_pki();
        let acceptor = build_tls_acceptor(&pki.server_cert_path, &pki.server_key_path, None)
            .expect("build_tls_acceptor");
        let connector = build_client(pki.ca_der, x25519_only_provider());
        run_handshake(connector, acceptor, NamedGroup::X25519).await;
    }

    #[tokio::test]
    async fn tls13_pqc_client_falls_back_to_x25519_for_classical_server() {
        let pki = ephemeral_pki();
        let acceptor = build_server(
            pki.server_cert_der,
            pki.server_key_der,
            x25519_only_provider(),
        );
        let connector = build_client(pki.ca_der, crypto_provider_with_pqc(true));
        run_handshake(connector, acceptor, NamedGroup::X25519).await;
    }

    #[tokio::test]
    async fn tls13_kill_switch_provider_negotiates_classical_x25519() {
        let pki = ephemeral_pki();
        let acceptor = build_server(
            pki.server_cert_der.clone(),
            pki.server_key_der.clone_key(),
            crypto_provider_with_pqc(true),
        );
        let connector = build_client(pki.ca_der.clone(), crypto_provider_with_pqc(false));
        run_handshake(connector, acceptor, NamedGroup::X25519).await;

        let acceptor_classical = build_server(
            pki.server_cert_der,
            pki.server_key_der,
            crypto_provider_with_pqc(false),
        );
        let connector_pqc = build_client(pki.ca_der, crypto_provider_with_pqc(true));
        run_handshake(connector_pqc, acceptor_classical, NamedGroup::X25519).await;
    }
}
