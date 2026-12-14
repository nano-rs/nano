// SPDX-License-Identifier: AGPL-3.0-or-later

use super::pki::*;
use super::*;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{Duration, Utc};
use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
use nanosiem_core::auth::{permissions, TokenClaims};
use nanosiem_core::crypto::EncryptionService;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use std::sync::{Arc, Mutex};
use x509_parser::prelude::*;

fn parse_pem_cert(pem_str: &str) -> Vec<u8> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem_str.as_bytes()).expect("valid PEM cert");
    assert_eq!(pem.label, "CERTIFICATE");
    pem.contents
}

fn verify_leaf_signed_by_ca(leaf_pem: &str, ca_pem: &str) {
    let leaf_der = parse_pem_cert(leaf_pem);
    let ca_der = parse_pem_cert(ca_pem);
    let (_, leaf) = parse_x509_certificate(&leaf_der).expect("parse leaf X.509");
    let (_, ca) = parse_x509_certificate(&ca_der).expect("parse CA X.509");
    leaf.verify_signature(Some(ca.public_key()))
        .expect("leaf certificate signature MUST verify against per-sender CA");
}

#[test]
fn mint_generated_creates_per_sender_ca_and_client_leaf_and_encrypts_ca_key() {
    let now = Utc::now();
    let minted = mint_sender_cert("edge-gateway-01", 365, None, now).expect("mint generated cert");

    assert_eq!(minted.mode, CertIssuanceMode::Generated);
    assert!(minted.client_key_pem.is_some());
    assert!(!minted.serial_hex.is_empty());
    assert_eq!(minted.fingerprint_sha256.len(), 64);

    // Debug output MUST NEVER contain private key PEM material.
    let debug_str = format!("{minted:?}");
    assert!(!debug_str.contains("PRIVATE KEY"), "Debug leaked key: {debug_str}");

    // Verify per-sender CA constraints (CA:TRUE, pathlen:0, KeyCertSign | CrlSign, CN).
    let ca_der = parse_pem_cert(&minted.ca_cert_pem);
    let (_, ca) = parse_x509_certificate(&ca_der).expect("parse CA");
    assert!(ca.is_ca());
    let ca_bc = ca
        .basic_constraints()
        .expect("parse BC")
        .expect("CA has BasicConstraints");
    assert!(ca_bc.value.ca);
    assert_eq!(ca_bc.value.path_len_constraint, Some(0));
    let ca_ku = ca.key_usage().expect("parse KU").expect("CA has KeyUsage");
    assert!(ca_ku.value.key_cert_sign());
    assert!(ca_ku.value.crl_sign());
    let ca_cn = ca
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok());
    assert_eq!(ca_cn, Some("nano-vector-client-ca:edge-gateway-01"));

    // Verify client leaf constraints (CA:FALSE, DigitalSignature, EKU clientAuth only, CN).
    let leaf_der = parse_pem_cert(&minted.leaf_cert_pem);
    let (_, leaf) = parse_x509_certificate(&leaf_der).expect("parse leaf");
    assert!(!leaf.is_ca());
    let leaf_ku = leaf
        .key_usage()
        .expect("parse leaf KU")
        .expect("leaf has KeyUsage");
    assert!(leaf_ku.value.digital_signature());
    assert!(!leaf_ku.value.key_cert_sign());
    let leaf_eku = leaf
        .extended_key_usage()
        .expect("parse leaf EKU")
        .expect("leaf has EKU");
    assert!(leaf_eku.value.client_auth);
    assert!(!leaf_eku.value.server_auth);
    let leaf_cn = leaf
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok());
    assert_eq!(leaf_cn, Some("edge-gateway-01"));

    // Verify cryptographic chain leaf -> sender CA.
    verify_leaf_signed_by_ca(&minted.leaf_cert_pem, &minted.ca_cert_pem);

    // Verify AES-256-GCM sealing/opening of sender CA private key (never plaintext).
    let enc = EncryptionService::new(b"0123456789abcdef0123456789abcdef");
    let sealed = seal_ca_key_with(&enc, &minted.ca_key_pem).expect("seal CA key");
    let sealed_str = String::from_utf8_lossy(&sealed);
    assert!(!sealed_str.contains("PRIVATE KEY"));
    assert!(!sealed_str.contains(minted.ca_key_pem.as_str()));
    let opened = open_ca_key_with(&enc, &sealed).expect("open CA key");
    assert_eq!(opened.as_str(), minted.ca_key_pem.as_str());
}

#[test]
fn mint_csr_signs_valid_csr_overrides_cn_and_rejects_ca_or_server_auth_csrs() {
    let now = Utc::now();

    // 1. Valid client CSR (even attempting a spoofed CN & SAN) -> signed with strict server policy.
    let client_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut csr_params = CertificateParams::new(vec!["spoofed.evil.example".to_string()]).unwrap();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "spoofed-cn");
    csr_params.distinguished_name = dn;
    let csr_pem = csr_params
        .serialize_request(&client_key)
        .unwrap()
        .pem()
        .unwrap();

    let minted = mint_sender_cert("prod-vector-eu", 180, Some(&csr_pem), now).expect("mint CSR");
    assert_eq!(minted.mode, CertIssuanceMode::Csr);
    assert!(
        minted.client_key_pem.is_none(),
        "CSR mode MUST NOT return a client private key"
    );
    verify_leaf_signed_by_ca(&minted.leaf_cert_pem, &minted.ca_cert_pem);

    let leaf_der = parse_pem_cert(&minted.leaf_cert_pem);
    let (_, leaf) = parse_x509_certificate(&leaf_der).unwrap();
    assert!(!leaf.is_ca());
    let cn = leaf
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok());
    assert_eq!(
        cn,
        Some("prod-vector-eu"),
        "server MUST override untrusted CSR CN with canonical sender name"
    );
    assert!(
        leaf.subject_alternative_name().unwrap().is_none(),
        "server MUST strip untrusted SANs from client CSR"
    );

    // 2. CSR requesting BasicConstraints CA:TRUE -> REJECTED!
    let evil_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_csr_params = CertificateParams::default();
    ca_csr_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_csr_pem = ca_csr_params
        .serialize_request(&evil_key)
        .unwrap()
        .pem()
        .unwrap();
    let err = mint_sender_cert("evil-ca", 365, Some(&ca_csr_pem), now).unwrap_err();
    assert!(
        matches!(err, PkiError::InvalidInput(ref m) if m.contains("CA")),
        "expected CA CSR rejection, got: {err:?}"
    );

    // 3. CSR requesting KeyCertSign -> REJECTED!
    let mut ku_csr_params = CertificateParams::default();
    ku_csr_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ku_csr_pem = ku_csr_params
        .serialize_request(&evil_key)
        .unwrap()
        .pem()
        .unwrap();
    assert!(matches!(
        mint_sender_cert("evil-ku", 365, Some(&ku_csr_pem), now),
        Err(PkiError::InvalidInput(_))
    ));

    // 4. CSR requesting ServerAuth EKU -> REJECTED!
    let mut eku_csr_params = CertificateParams::default();
    eku_csr_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let eku_csr_pem = eku_csr_params
        .serialize_request(&evil_key)
        .unwrap()
        .pem()
        .unwrap();
    assert!(matches!(
        mint_sender_cert("evil-eku", 365, Some(&eku_csr_pem), now),
        Err(PkiError::InvalidInput(_))
    ));

    // 5. Accidentally pasting a PRIVATE KEY into csr_pem -> REJECTED!
    let private_key_pem = evil_key.serialize_pem();
    let err = mint_sender_cert("oops-key", 365, Some(&private_key_pem), now).unwrap_err();
    assert!(matches!(err, PkiError::InvalidInput(ref m) if m.contains("private key")));

    // 6. Oversized CSR (> 32 KiB) -> REJECTED!
    let huge = "A".repeat(MAX_CSR_PEM_BYTES + 10);
    assert!(matches!(
        mint_sender_cert("huge-csr", 365, Some(&huge), now),
        Err(PkiError::InvalidInput(_))
    ));
}

#[test]
fn renew_signs_fresh_leaf_under_same_sender_ca_for_zero_downtime_rollover() {
    let t0 = Utc::now();
    let minted = mint_sender_cert("collector-west", 90, None, t0).expect("mint");

    let t1 = t0 + Duration::days(60);
    let renewed = renew_sender_cert(
        "collector-west",
        &minted.ca_cert_pem,
        &minted.ca_key_pem,
        365,
        None,
        t1,
    )
    .expect("renew under same sender CA");

    assert_eq!(renewed.mode, CertIssuanceMode::Generated);
    assert!(renewed.client_key_pem.is_some());
    assert_ne!(renewed.serial_hex, minted.serial_hex);
    assert_ne!(renewed.fingerprint_sha256, minted.fingerprint_sha256);
    assert!(renewed.expires_at > minted.expires_at);

    // Zero-downtime guarantee: BOTH old leaf AND new leaf verify against the SAME per-sender CA!
    verify_leaf_signed_by_ca(&minted.leaf_cert_pem, &minted.ca_cert_pem);
    verify_leaf_signed_by_ca(&renewed.leaf_cert_pem, &minted.ca_cert_pem);

    // Renewal also works in CSR mode under the same CA.
    let csr_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let csr_pem = CertificateParams::default()
        .serialize_request(&csr_key)
        .unwrap()
        .pem()
        .unwrap();
    let renewed_csr = renew_sender_cert(
        "collector-west",
        &minted.ca_cert_pem,
        &minted.ca_key_pem,
        730,
        Some(&csr_pem),
        t1,
    )
    .expect("renew CSR under same sender CA");
    assert_eq!(renewed_csr.mode, CertIssuanceMode::Csr);
    assert!(renewed_csr.client_key_pem.is_none());
    verify_leaf_signed_by_ca(&renewed_csr.leaf_cert_pem, &minted.ca_cert_pem);

    // Renewal fails with Conflict if the sender CA itself is expired.
    let expired_time = t0 + Duration::days(SENDER_CA_VALIDITY_DAYS + 10);
    assert!(matches!(
        renew_sender_cert(
            "collector-west",
            &minted.ca_cert_pem,
            &minted.ca_key_pem,
            365,
            None,
            expired_time
        ),
        Err(PkiError::Conflict(_))
    ));
}

#[test]
fn revoke_excludes_revoked_sender_ca_from_active_bundle_without_affecting_others() {
    let now = Utc::now();
    let a = mint_sender_cert("sender-alpha", 365, None, now).unwrap();
    let b = mint_sender_cert("sender-beta", 365, None, now).unwrap();

    let before = assemble_active_ca_bundle(&[a.ca_cert_pem.clone(), b.ca_cert_pem.clone()]);
    assert!(before.contains(a.ca_cert_pem.trim()));
    assert!(before.contains(b.ca_cert_pem.trim()));

    // After revoking sender-beta, active rows contain only sender-alpha.
    let after = assemble_active_ca_bundle(&[a.ca_cert_pem.clone()]);
    assert!(after.contains(a.ca_cert_pem.trim()));
    assert!(!after.contains(b.ca_cert_pem.trim()));

    // Verify rustls/nano-spool strict parser accepts the assembled bundle!
    let parsed = nano_spool::ingest::parse_strict_ca_bundle_pem(&after).unwrap();
    assert_eq!(parsed.len(), 1);
}

#[test]
fn validates_sender_names_validity_days_source_slug_and_vector_toml() {
    for good in ["a", "edge-1", "fw_us.east-01", "0-collector"] {
        assert_eq!(validate_sender_name(good).unwrap(), good);
    }
    for bad in [
        "",
        "   ",
        "UpperCase",
        "-leading-dash",
        ".leading-dot",
        "_leading_underscore",
        "bad/slash",
        "bad space",
        "semi;colon",
        &"a".repeat(64),
    ] {
        assert!(
            matches!(validate_sender_name(bad), Err(PkiError::InvalidInput(_))),
            "expected invalid name for {bad:?}"
        );
    }

    assert_eq!(validate_validity_days(None).unwrap(), 365);
    assert_eq!(validate_validity_days(Some(1)).unwrap(), 1);
    assert_eq!(validate_validity_days(Some(1095)).unwrap(), 1095);
    assert!(matches!(
        validate_validity_days(Some(0)),
        Err(PkiError::InvalidInput(_))
    ));
    assert!(matches!(
        validate_validity_days(Some(1096)),
        Err(PkiError::InvalidInput(_))
    ));

    assert_eq!(validate_source_slug(None).unwrap(), None);
    assert_eq!(validate_source_slug(Some("  ")).unwrap(), None);
    assert_eq!(
        validate_source_slug(Some("okta_auth")).unwrap().as_deref(),
        Some("okta_auth")
    );
    assert!(matches!(
        validate_source_slug(Some("bad\"quote")),
        Err(PkiError::InvalidInput(_))
    ));

    let toml_with_slug = build_vector_toml("siem.example.com", 6000, "edge-1", Some("okta_auth"));
    assert!(toml_with_slug.contains("address = \"siem.example.com:6000\""));
    assert!(toml_with_slug.contains("tls.crt_file = \"/etc/nano/edge-1.crt\""));
    assert!(toml_with_slug.contains("tls.key_file = \"/etc/nano/edge-1.key\""));
    assert!(toml_with_slug.contains("tls.ca_file = \"/etc/nano/ca.crt\""));
    assert!(toml_with_slug.contains(".\"metadata.log_source\" = \"okta_auth\""));

    let toml_ipv6 = build_vector_toml("2001:db8::1", 16000, "edge-v6", None);
    assert!(toml_ipv6.contains("address = \"[2001:db8::1]:16000\""));
    assert!(!toml_ipv6.contains("[transforms."));
}

#[test]
fn rbac_enforces_log_sources_view_for_reads_and_settings_system_for_mutations() {
    let make_ctx = |perms: &[&str]| {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::new_v4(),
            roles: vec!["analyst".to_string()],
            permissions: perms.iter().map(|s| (*s).to_string()).collect(),
            exp: i64::MAX,
            iat: Utc::now().timestamp(),
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    };

    let unpriv = make_ctx(&["search:view"]);
    assert!(ensure_permission(&unpriv, permissions::LOG_SOURCES_VIEW).is_err());
    assert!(ensure_permission(&unpriv, permissions::SETTINGS_SYSTEM).is_err());

    let viewer = make_ctx(&[permissions::LOG_SOURCES_VIEW]);
    assert!(ensure_permission(&viewer, permissions::LOG_SOURCES_VIEW).is_ok());
    assert!(ensure_permission(&viewer, permissions::SETTINGS_SYSTEM).is_err());

    let admin = make_ctx(&[permissions::LOG_SOURCES_VIEW, permissions::SETTINGS_SYSTEM]);
    assert!(ensure_permission(&admin, permissions::LOG_SOURCES_VIEW).is_ok());
    assert!(ensure_permission(&admin, permissions::SETTINGS_SYSTEM).is_ok());
}

#[tokio::test]
async fn fanout_status_and_client_ca_push_sends_internal_token_generation_and_handles_disabled_node() {
    let received_bundle = Arc::new(Mutex::new(String::new()));
    let received_token = Arc::new(Mutex::new(Option::<String>::None));
    let received_generation = Arc::new(Mutex::new(Option::<u64>::None));

    let b1 = Arc::clone(&received_bundle);
    let t1 = Arc::clone(&received_token);
    let g1 = Arc::clone(&received_generation);
    let enabled_app = Router::new()
        .route(
            "/internal/vector-native/status",
            get(|| async {
                Json(serde_json::json!({
                    "enabled": true,
                    "listen_addr": "0.0.0.0:6000",
                    "server_cert_pem": "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n",
                    "server_ca_pem": "-----BEGIN CERTIFICATE-----\nSRVCA\n-----END CERTIFICATE-----\n",
                    "server_not_after": "2029-01-01T00:00:00Z",
                    "client_ca_count": 2,
                    "ui_client_ca_count": 1,
                }))
            }),
        )
        .route(
            "/internal/vector-native/client-ca",
            post(move |headers: axum::http::HeaderMap, Json(body): Json<serde_json::Value>| {
                let b = Arc::clone(&b1);
                let t = Arc::clone(&t1);
                let g = Arc::clone(&g1);
                async move {
                    *t.lock().unwrap() = headers
                        .get(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    *b.lock().unwrap() = body["client_ca_bundle_pem"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    *g.lock().unwrap() = body["generation"].as_u64();
                    Json(serde_json::json!({ "ok": true, "client_ca_count": 1, "ui_client_ca_count": 1, "persisted": true, "changed": true, "stale_ignored": false }))
                }
            }),
        );

    let disabled_app = Router::new()
        .route(
            "/internal/vector-native/status",
            get(|| async {
                Json(serde_json::json!({
                    "enabled": false,
                    "listen_addr": null,
                    "server_cert_pem": null,
                    "server_ca_pem": null,
                    "server_not_after": null,
                    "client_ca_count": 0,
                    "ui_client_ca_count": 0,
                }))
            }),
        )
        .route(
            "/internal/vector-native/client-ca",
            post(|| async {
                (
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    Json(serde_json::json!({ "error": "vector_native_disabled" })),
                )
            }),
        );

    let bare_leaf_app = Router::new().route(
        "/internal/vector-native/status",
        get(|| async {
            Json(serde_json::json!({
                "enabled": true,
                "listen_addr": "0.0.0.0:6000",
                "server_cert_pem": "-----BEGIN CERTIFICATE-----\nBARE_LEAF\n-----END CERTIFICATE-----\n",
                "server_ca_pem": null,
                "server_not_after": "2029-01-01T00:00:00Z",
                "client_ca_count": 1,
                "ui_client_ca_count": 0,
            }))
        }),
    );

    let l1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = l1.local_addr().unwrap();
    let h1 = tokio::spawn(async move { axum::serve(l1, enabled_app).await.unwrap() });

    let l2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a2 = l2.local_addr().unwrap();
    let h2 = tokio::spawn(async move { axum::serve(l2, disabled_app).await.unwrap() });

    let l3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a3 = l3.local_addr().unwrap();
    let h3 = tokio::spawn(async move { axum::serve(l3, bare_leaf_app).await.unwrap() });

    let urls = vec![format!("http://{a1}"), format!("http://{a2}")];
    let http = reqwest::Client::new();

    let status = fetch_vector_native_status(&http, &urls, Some("secret-ctrl-token")).await;
    assert!(status.enabled);
    assert_eq!(status.listen_addr.as_deref(), Some("0.0.0.0:6000"));
    assert_eq!(
        status.server_ca_pem.as_deref(),
        Some("-----BEGIN CERTIFICATE-----\nSRVCA\n-----END CERTIFICATE-----\n")
    );
    assert_eq!(status.ingest_nodes_total, 2);
    assert_eq!(status.ingest_nodes_enabled, 1);
    assert_eq!(status.ingest_nodes_reachable, 2);

    // When ingest returns server_ca_pem: null (bare CA-signed server leaf), API MUST NOT fall back to server_cert_pem.
    let bare_status = fetch_vector_native_status(&http, &[format!("http://{a3}")], None).await;
    assert!(bare_status.enabled);
    assert_eq!(bare_status.server_ca_pem, None);

    let sync = push_client_ca_bundle_to_nanostore(
        &http,
        &urls,
        Some("secret-ctrl-token"),
        1,
        "-----BEGIN CERTIFICATE-----\nCA1\n-----END CERTIFICATE-----\n",
        Some(7),
    )
    .await;
    assert_eq!(sync.total_nodes, 2);
    assert_eq!(sync.synced_nodes, 1);
    assert_eq!(sync.disabled_nodes, 1);
    assert_eq!(sync.failed_nodes, 0);
    assert_eq!(
        received_token.lock().unwrap().as_deref(),
        Some("secret-ctrl-token")
    );
    assert!(received_bundle.lock().unwrap().contains("CA1"));
    assert_eq!(*received_generation.lock().unwrap(), Some(7));

    h1.abort();
    h2.abort();
    h3.abort();
}

#[tokio::test]
async fn push_surfaces_stale_ignored_generation_regression_as_failure_never_synced() {
    let stale_app = Router::new().route(
        "/internal/vector-native/client-ca",
        post(|| async {
            Json(serde_json::json!({
                "ok": true,
                "client_ca_count": 3,
                "ui_client_ca_count": 2,
                "persisted": false,
                "changed": false,
                "stale_ignored": true,
                "applied_generation": 50
            }))
        }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move { axum::serve(listener, stale_app).await.unwrap() });

    let http = reqwest::Client::new();
    let urls = vec![format!("http://{addr}")];
    let (report, max_stale_gen) = push_client_ca_bundle_detailed(
        &http,
        &urls,
        Some("tok"),
        0,
        "",
        Some(13),
    )
    .await;

    assert_eq!(report.total_nodes, 1);
    assert_eq!(
        report.synced_nodes, 0,
        "stale_ignored: true MUST NEVER be counted as synced"
    );
    assert_eq!(report.failed_nodes, 1);
    assert_eq!(max_stale_gen, Some(50));
    assert!(
        report.errors[0].contains("50") && report.errors[0].contains("13"),
        "error should report node generation and pushed generation, got: {:?}",
        report.errors
    );

    handle.abort();
}
