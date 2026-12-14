// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared rustls TLS crypto provider for `nano-connector` (`broker` HTTPS egress
//! and `kafka_pull` wire TLS).
//!
//! Delegates to [`nanosiem_core::db::tls_provider`] so the entire workspace
//! enforces one consistent Phase 1 Hybrid Post-Quantum TLS policy
//! (`X25519MLKEM768` preferred by default, classical fallback, and the
//! `NANO_TLS_POST_QUANTUM=false` middlebox escape hatch).

pub use nanosiem_core::db::tls_provider::{
    crypto_provider, crypto_provider_installed, crypto_provider_with_pqc,
    install_default_crypto_provider, post_quantum_tls_enabled, TLS_POST_QUANTUM_ENV,
};

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    use rustls::{NamedGroup, ProtocolVersion, ServerConfig};
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{PrivateKeyDer, ServerName};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    #[test]
    fn shared_provider_prefers_x25519mlkem768_and_supports_kill_switch() {
        let pqc = crypto_provider_with_pqc(true);
        let pqc_groups: Vec<NamedGroup> = pqc.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(pqc_groups.first().copied(), Some(NamedGroup::X25519MLKEM768));
        assert!(pqc_groups.contains(&NamedGroup::X25519));

        let classical = crypto_provider_with_pqc(false);
        let classical_groups: Vec<NamedGroup> =
            classical.kx_groups.iter().map(|g| g.name()).collect();
        assert!(!classical_groups.contains(&NamedGroup::X25519MLKEM768));
        assert_eq!(classical_groups.first().copied(), Some(NamedGroup::X25519));
    }

    #[tokio::test]
    async fn kafka_wire_tls_config_negotiates_x25519mlkem768_and_falls_back_to_x25519() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);

        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();
        let srv_key_der = PrivateKeyDer::from_pem_slice(srv_key.serialize_pem().as_bytes()).unwrap();

        let client_cfg = crate::kafka_pull::wire::build_tls_config(Some(&ca_cert.pem()))
            .expect("kafka wire TLS config");
        let expected_against_pqc_server = if post_quantum_tls_enabled() {
            NamedGroup::X25519MLKEM768
        } else {
            NamedGroup::X25519
        };

        for (server_provider, expected_group) in [
            (crypto_provider_with_pqc(true), expected_against_pqc_server),
            (crypto_provider_with_pqc(false), NamedGroup::X25519),
        ] {
            let server_cfg = Arc::new(
                ServerConfig::builder_with_provider(server_provider)
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![srv_cert.der().clone()], srv_key_der.clone_key())
                    .unwrap(),
            );
            let acceptor = TlsAcceptor::from(server_cfg);
            let connector = TlsConnector::from(Arc::clone(&client_cfg));
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);

            let server_task = tokio::spawn(async move {
                let mut tls = acceptor.accept(server_io).await.expect("server accept");
                let ver = tls.get_ref().1.protocol_version();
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
                (ver, group)
            });

            let mut client_tls = connector
                .connect(ServerName::try_from("localhost").unwrap(), client_io)
                .await
                .expect("client connect");
            let client_ver = client_tls.get_ref().1.protocol_version();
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

            let (server_ver, server_group) = server_task.await.unwrap();
            assert_eq!(client_ver, Some(ProtocolVersion::TLSv1_3));
            assert_eq!(server_ver, Some(ProtocolVersion::TLSv1_3));
            assert_eq!(client_group, Some(expected_group));
            assert_eq!(server_group, Some(expected_group));
        }
    }
}
