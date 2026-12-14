// SPDX-License-Identifier: AGPL-3.0-or-later

//! Process-wide rustls crypto provider (NAN-5214) with Phase 1 Hybrid
//! Post-Quantum Cryptography (`X25519MLKEM768`, FIPS 203 ML-KEM-768 + X25519).
//!
//! The dependency graph enables both rustls providers (`aws-lc-rs` through
//! hyper-rustls / sqlx / the ClickHouse client, `ring` through transitive
//! reqwest/platform-verifier dependencies). rustls then cannot pick one on its
//! own and PANICS the first time a caller builds a TLS config without an
//! explicit provider. Install `aws-lc-rs`, the provider the rest of the
//! workspace uses, once per process before any pool or HTTP client is built.
//!
//! With `rustls`'s `prefer-post-quantum` feature enabled across the workspace,
//! [`crypto_provider`] orders `NamedGroup::X25519MLKEM768` first in `kx_groups`,
//! followed by classical `X25519`, `SECP256R1`, and `SECP384R1` for seamless
//! fallback with classical peers. Operators behind legacy TLS middleboxes that
//! drop ~1.5 KB hybrid `ClientHello` packets can set
//! `NANO_TLS_POST_QUANTUM=false` (or `0` / `off` / `classical`) to strip
//! post-quantum groups and negotiate classical ECDHE only.

use std::sync::{Arc, Once};

/// Environment variable controlling hybrid post-quantum TLS key exchange
/// (`X25519MLKEM768`).
///
/// - Default (unset, empty, `true`, `1`, `yes`, `on`, `prefer`, case-insensitive):
///   `X25519MLKEM768` preferred first, with classical fallback.
/// - Opt-out escape hatch (`false`, `0`, `no`, `off`, `classical`, case-insensitive):
///   classical key exchange only (`X25519`, `SECP256R1`, `SECP384R1`).
/// - Unrecognized values log a single warning and default safely to PQC enabled
///   so a typo never prevents service startup.
pub const TLS_POST_QUANTUM_ENV: &str = "NANO_TLS_POST_QUANTUM";

static INSTALL: Once = Once::new();
static INVALID_ENV_WARNED: Once = Once::new();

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
/// [`TLS_POST_QUANTUM_ENV`].
///
/// Defaults to `true`. On unrecognized values, emits a warning once and
/// defaults safely to `true`.
pub fn post_quantum_tls_enabled() -> bool {
    let raw = std::env::var(TLS_POST_QUANTUM_ENV).ok();
    match parse_pqc_preference(raw.as_deref()) {
        Ok(enabled) => enabled,
        Err(bad) => {
            INVALID_ENV_WARNED.call_once(|| {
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
/// hybrid post-quantum key-exchange preference (deterministic; ignores env).
///
/// - `prefer_pqc = true`: `NamedGroup::X25519MLKEM768` first, followed by
///   classical `X25519`, `SECP256R1`, `SECP384R1`.
/// - `prefer_pqc = false`: strips post-quantum groups so only classical ECDHE
///   groups are advertised and accepted.
pub fn crypto_provider_with_pqc(prefer_pqc: bool) -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(build_crypto_provider(prefer_pqc))
}

/// Return the workspace's `aws-lc-rs` rustls [`rustls::crypto::CryptoProvider`],
/// respecting [`TLS_POST_QUANTUM_ENV`].
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    crypto_provider_with_pqc(post_quantum_tls_enabled())
}

/// Install the workspace `aws-lc-rs` provider (respecting
/// [`TLS_POST_QUANTUM_ENV`]) as the process default. Idempotent; a provider
/// some other code installed first is left in place.
pub fn install_default_crypto_provider() {
    INSTALL.call_once(|| {
        let _ = build_crypto_provider(post_quantum_tls_enabled()).install_default();
    });
}

/// Whether a process-level rustls provider is installed (for startup
/// assertions and the regression test in nanosiem-api).
pub fn crypto_provider_installed() -> bool {
    rustls::crypto::CryptoProvider::get_default().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConfig, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[test]
    fn installs_a_process_default_provider() {
        install_default_crypto_provider();
        install_default_crypto_provider();
        assert!(rustls::crypto::CryptoProvider::get_default().is_some());
    }

    #[test]
    fn parses_pqc_env_values_and_defaults_safely_on_invalid() {
        for raw in [
            None,
            Some(""),
            Some("   "),
            Some("true"),
            Some("TRUE"),
            Some("1"),
            Some("yes"),
            Some("on"),
            Some("ON"),
            Some("prefer"),
            Some("  Prefer "),
        ] {
            assert_eq!(parse_pqc_preference(raw), Ok(true), "raw={raw:?}");
        }
        for raw in [
            Some("false"),
            Some("FALSE"),
            Some("0"),
            Some("no"),
            Some("off"),
            Some("OFF"),
            Some("classical"),
            Some(" Classical "),
        ] {
            assert_eq!(parse_pqc_preference(raw), Ok(false), "raw={raw:?}");
        }
        for bad in ["maybe", "2", "mlkem", "disabled"] {
            assert_eq!(parse_pqc_preference(Some(bad)), Err(bad));
        }
    }

    #[test]
    fn provider_kx_groups_order_and_kill_switch() {
        let pqc = crypto_provider_with_pqc(true);
        let pqc_groups: Vec<NamedGroup> = pqc.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(
            pqc_groups.first().copied(),
            Some(NamedGroup::X25519MLKEM768),
            "PQC provider must prefer X25519MLKEM768 first, got {pqc_groups:?}"
        );
        assert!(
            pqc_groups.contains(&NamedGroup::X25519),
            "PQC provider must retain classical X25519 fallback, got {pqc_groups:?}"
        );

        let classical = crypto_provider_with_pqc(false);
        let classical_groups: Vec<NamedGroup> =
            classical.kx_groups.iter().map(|g| g.name()).collect();
        assert!(
            !classical_groups.is_empty()
                && classical_groups.iter().all(|g| is_classical_kx_group(*g)),
            "kill-switch provider must retain only classical groups, got {classical_groups:?}"
        );
        assert_eq!(
            classical_groups.first().copied(),
            Some(NamedGroup::X25519),
            "kill-switch provider should prefer classical X25519 first, got {classical_groups:?}"
        );
    }

    fn fixture_server_config(provider: Arc<rustls::crypto::CryptoProvider>) -> Arc<ServerConfig> {
        let cert = CertificateDer::from(
            include_bytes!("../../tests/fixtures/clickhouse-tls/server.der").to_vec(),
        );
        let key = PrivatePkcs8KeyDer::from(
            include_bytes!("../../tests/fixtures/clickhouse-tls/server.pk8").to_vec(),
        )
        .into();
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("safe TLS protocol versions")
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .expect("fixture server cert/key"),
        )
    }

    fn fixture_client_config(provider: Arc<rustls::crypto::CryptoProvider>) -> Arc<ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../../tests/fixtures/clickhouse-tls/ca.der").to_vec(),
            ))
            .expect("fixture root CA");
        Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("safe TLS protocol versions")
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    fn x25519_only_provider() -> Arc<rustls::crypto::CryptoProvider> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        Arc::new(provider)
    }

    async fn handshake_and_assert_group(
        client_provider: Arc<rustls::crypto::CryptoProvider>,
        server_provider: Arc<rustls::crypto::CryptoProvider>,
        expected_group: NamedGroup,
    ) {
        let acceptor = TlsAcceptor::from(fixture_server_config(server_provider));
        let connector = TlsConnector::from(fixture_client_config(client_provider));
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut tls = acceptor.accept(server_io).await.expect("server TLS accept");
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

        let server_name = ServerName::try_from("localhost").expect("localhost SNI");
        let mut client_tls = connector
            .connect(server_name, client_io)
            .await
            .expect("client TLS connect");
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

    #[tokio::test]
    async fn tls13_handshake_negotiates_x25519mlkem768_by_default() {
        handshake_and_assert_group(
            crypto_provider_with_pqc(true),
            crypto_provider_with_pqc(true),
            NamedGroup::X25519MLKEM768,
        )
        .await;
    }

    #[tokio::test]
    async fn tls13_pqc_server_falls_back_to_x25519_for_classical_client() {
        handshake_and_assert_group(
            x25519_only_provider(),
            crypto_provider_with_pqc(true),
            NamedGroup::X25519,
        )
        .await;
    }

    #[tokio::test]
    async fn tls13_pqc_client_falls_back_to_x25519_for_classical_server() {
        handshake_and_assert_group(
            crypto_provider_with_pqc(true),
            x25519_only_provider(),
            NamedGroup::X25519,
        )
        .await;
    }

    #[tokio::test]
    async fn tls13_kill_switch_provider_negotiates_classical_x25519() {
        handshake_and_assert_group(
            crypto_provider_with_pqc(false),
            crypto_provider_with_pqc(true),
            NamedGroup::X25519,
        )
        .await;
        handshake_and_assert_group(
            crypto_provider_with_pqc(true),
            crypto_provider_with_pqc(false),
            NamedGroup::X25519,
        )
        .await;
    }
}
