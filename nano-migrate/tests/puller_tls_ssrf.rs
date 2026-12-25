// SPDX-License-Identifier: AGPL-3.0-or-later

//! Real TLS (ephemeral X.509 certificates + local rustls HTTPS server) and
//! hosted/self-hosted SSRF & TLS policy enforcement tests for SIEM Migration Hub.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use nano_migrate::pullers::{
    is_hosted_enclave_from_lookup, pull_vendor_rules_with_policy, LivePullRequest, PullCredentials,
    PullError, PullNetworkPolicy, VendorPullOptions, MAX_CA_PEM_BYTES, MAX_CA_PEM_CERTS,
};
use nano_migrate::VendorKind;

struct EphemeralPki {
    ca_pem: String,
    leaf_der: Vec<u8>,
    leaf_key_pkcs8: Vec<u8>,
}

fn generate_ca_and_leaf(san_ip: IpAddr, san_dns: &str) -> EphemeralPki {
    let ca_key = KeyPair::generate().expect("generate CA key");
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Nano Test Internal SIEM Root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA cert");
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let leaf_key = KeyPair::generate().expect("generate leaf key");
    let mut leaf_params = CertificateParams::default();
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, san_dns);
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.subject_alt_names = vec![
        SanType::IpAddress(san_ip),
        SanType::DnsName(san_dns.try_into().expect("valid DNS SAN")),
    ];
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf cert with CA");

    EphemeralPki {
        ca_pem: ca_cert.pem(),
        leaf_der: leaf_cert.der().to_vec(),
        leaf_key_pkcs8: leaf_key.serialize_der(),
    }
}

fn generate_self_signed_leaf(san_ip: IpAddr, san_dns: &str) -> (String, Vec<u8>, Vec<u8>) {
    let key = KeyPair::generate().expect("generate self-signed key");
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, san_dns);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![
        SanType::IpAddress(san_ip),
        SanType::DnsName(san_dns.try_into().expect("valid DNS SAN")),
    ];
    let cert = params.self_signed(&key).expect("self-sign leaf cert");
    (cert.pem(), cert.der().to_vec(), key.serialize_der())
}

/// Spawn a minimal real TLS 1.2/1.3 HTTPS server serving canned Splunk & Wazuh
/// rule API responses over loopback. Returns `(port, abort_handle)`.
async fn spawn_https_mock(
    cert_chain_der: Vec<Vec<u8>>,
    key_pkcs8_der: Vec<u8>,
) -> (u16, tokio::task::JoinHandle<()>) {
    nanosiem_core::db::tls_provider::install_default_crypto_provider();
    let certs: Vec<CertificateDer<'static>> = cert_chain_der
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pkcs8_der));
    let server_cfg = rustls::ServerConfig::builder_with_provider(
        nanosiem_core::db::tls_provider::crypto_provider(),
    )
    .with_safe_default_protocol_versions()
    .expect("protocol versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("rustls server config");

    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    // Handshake failure (e.g. client rejected untrusted cert) — close cleanly.
                    return;
                };
                let mut req_buf = Vec::with_capacity(2048);
                let mut chunk = [0u8; 1024];
                while req_buf.len() < 8192 {
                    match tokio::time::timeout(Duration::from_secs(3), tls.read(&mut chunk)).await {
                        Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                        Ok(Ok(n)) => {
                            req_buf.extend_from_slice(&chunk[..n]);
                            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let req_str = String::from_utf8_lossy(&req_buf);
                let first_line = req_str.lines().next().unwrap_or("");
                let (content_type, body) = if first_line.starts_with("POST /security/user/authenticate") {
                    ("text/plain", "eyJ.real.tls.wazuh.jwt".to_string())
                } else if first_line.starts_with("GET /rules") {
                    (
                        "application/json",
                        json!({
                            "data": {
                                "total_affected_items": 1,
                                "affected_items": [{
                                    "id": 100777,
                                    "description": "Wazuh TLS test rule",
                                    "level": 10,
                                    "status": "enabled",
                                    "groups": ["sshd"],
                                    "details": { "match": "Failed password" }
                                }]
                            }
                        })
                        .to_string(),
                    )
                } else {
                    (
                        "application/json",
                        json!({
                            "paging": { "total": 1, "perPage": 100, "offset": 0 },
                            "entry": [{
                                "name": "ES - Real TLS Saved Search",
                                "id": "https://splunk.corp:8089/services/saved/searches/tls_rule",
                                "acl": { "app": "SA-AccessProtection" },
                                "content": {
                                    "search": "index=wineventlog EventCode=4625 | stats count by src_ip | where count > 5",
                                    "description": "Verified over real rustls HTTPS",
                                    "disabled": false,
                                    "action.notable": "1",
                                    "action.notable.param.severity": "high"
                                }
                            }]
                        })
                        .to_string(),
                    )
                };

                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tls.write_all(response.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    (port, handle)
}

fn splunk_req(url: String, ca_pem: Option<String>, allow_insecure_tls: bool) -> LivePullRequest {
    LivePullRequest {
        vendor: VendorKind::Splunk,
        endpoint_url: Some(url),
        credentials: PullCredentials::bearer("splunk-tls-secret-token"),
        options: VendorPullOptions::default(),
        max_rules: 10,
        ca_pem,
        allow_insecure_tls,
    }
}

#[tokio::test]
async fn tls_default_pull_against_self_signed_https_fails_closed_with_actionable_error() {
    let (_cert_pem, leaf_der, leaf_key) =
        generate_self_signed_leaf("127.0.0.1".parse().unwrap(), "localhost");
    let (port, server) = spawn_https_mock(vec![leaf_der], leaf_key).await;

    let self_hosted_https = PullNetworkPolicy::loopback_https_test_only(false);
    let hosted_https = PullNetworkPolicy::loopback_https_test_only(true);

    // 1. Default pull (no ca_pem, allow_insecure_tls=false) MUST fail closed with actionable TLS guidance.
    let req = splunk_req(format!("https://127.0.0.1:{port}"), None, false);
    let err = pull_vendor_rules_with_policy(&req, &self_hosted_https)
        .await
        .expect_err("default pull against self-signed HTTPS must fail closed");
    assert!(matches!(err, PullError::Upstream(_)), "expected Upstream TLS error, got {err:?}");
    let msg = err.to_string();
    assert!(
        msg.contains("TLS certificate verification failed"),
        "expected actionable TLS guidance, got: {msg}"
    );
    assert!(
        msg.contains("CA PEM") && msg.contains("Allow self-signed TLS"),
        "self-hosted TLS error should mention CA PEM and self-signed toggle, got: {msg}"
    );
    assert!(
        !msg.contains("splunk-tls-secret-token"),
        "credentials must never leak in TLS error"
    );

    // 2. Hosted enclave TLS failure gives hosted-appropriate guidance (does NOT suggest self-signed bypass).
    let hosted_err = pull_vendor_rules_with_policy(&req, &hosted_https)
        .await
        .expect_err("hosted default pull against self-signed HTTPS must fail closed");
    let hosted_msg = hosted_err.to_string();
    assert!(
        hosted_msg.contains("Hosted enclaves require valid TLS"),
        "hosted TLS error should explain hosted requirement, got: {hosted_msg}"
    );

    // 3. Plain http:// is strictly blocked under HTTPS-only policy.
    let http_req = splunk_req(format!("http://127.0.0.1:{port}"), None, false);
    let http_err = pull_vendor_rules_with_policy(&http_req, &self_hosted_https)
        .await
        .expect_err("plain http:// must be blocked");
    assert!(matches!(http_err, PullError::SsrfBlocked(_)), "got {http_err:?}");

    server.abort();
}

#[tokio::test]
async fn tls_custom_ca_pem_validates_chain_and_rejects_wrong_ca_san_mismatch_and_malformed_pem() {
    let good_pki = generate_ca_and_leaf("127.0.0.1".parse().unwrap(), "localhost");
    let wrong_pki = generate_ca_and_leaf("127.0.0.1".parse().unwrap(), "localhost");
    let wrong_san_pki = generate_ca_and_leaf("10.255.255.1".parse().unwrap(), "other.corp.invalid");

    let (port, server) = spawn_https_mock(vec![good_pki.leaf_der], good_pki.leaf_key_pkcs8).await;
    let (wrong_san_port, wrong_san_server) =
        spawn_https_mock(vec![wrong_san_pki.leaf_der], wrong_san_pki.leaf_key_pkcs8).await;

    let self_hosted_https = PullNetworkPolicy::loopback_https_test_only(false);
    let hosted_https = PullNetworkPolicy::loopback_https_test_only(true);

    // 1. Pull with the matching CA PEM succeeds (both IP literal and DNS hostname pinning!).
    let ok_ip_req = splunk_req(
        format!("https://127.0.0.1:{port}"),
        Some(good_pki.ca_pem.clone()),
        false,
    );
    let res = pull_vendor_rules_with_policy(&ok_ip_req, &self_hosted_https)
        .await
        .expect("pull with matching CA PEM over IP literal must succeed");
    assert_eq!(res.rules.len(), 1);
    assert_eq!(res.rules[0].name, "ES - Real TLS Saved Search");
    assert!(res.warnings.is_empty(), "verified custom CA pull should not warn");

    // 2. Pull with matching CA PEM over hostname (`localhost`) exercises DNS pinning + SNI + custom CA together!
    let ok_dns_req = splunk_req(
        format!("https://localhost:{port}"),
        Some(good_pki.ca_pem.clone()),
        false,
    );
    let res_dns = pull_vendor_rules_with_policy(&ok_dns_req, &self_hosted_https)
        .await
        .expect("pull with matching CA PEM + DNS pinning must succeed");
    assert_eq!(res_dns.rules.len(), 1);

    // 3. Hosted enclave ALSO allows valid custom CA PEM (still enforces full TLS verification).
    let res_hosted_ca = pull_vendor_rules_with_policy(&ok_ip_req, &hosted_https)
        .await
        .expect("hosted enclave pull with valid custom CA PEM should succeed");
    assert_eq!(res_hosted_ca.rules.len(), 1);

    // 4. Multi-cert PEM bundle (wrong CA + good CA) works when bundle contains the issuing CA.
    let bundle = format!("{}\n{}", wrong_pki.ca_pem, good_pki.ca_pem);
    let bundle_req = splunk_req(format!("https://127.0.0.1:{port}"), Some(bundle), false);
    let res_bundle = pull_vendor_rules_with_policy(&bundle_req, &self_hosted_https)
        .await
        .expect("multi-cert CA PEM bundle containing issuing CA must succeed");
    assert_eq!(res_bundle.rules.len(), 1);

    // 5. Wrong CA PEM MUST fail closed!
    let wrong_ca_req = splunk_req(
        format!("https://127.0.0.1:{port}"),
        Some(wrong_pki.ca_pem.clone()),
        false,
    );
    let err_wrong = pull_vendor_rules_with_policy(&wrong_ca_req, &self_hosted_https)
        .await
        .expect_err("wrong CA PEM must fail TLS verification");
    assert!(matches!(err_wrong, PullError::Upstream(_)), "got {err_wrong:?}");
    assert!(
        err_wrong.to_string().contains("custom CA PEM did not verify"),
        "wrong CA error should give specific guidance: {err_wrong}"
    );

    // 6. Right CA PEM but server cert SAN does not match 127.0.0.1 MUST STILL fail hostname/SAN verification!
    let wrong_san_req = splunk_req(
        format!("https://127.0.0.1:{wrong_san_port}"),
        Some(wrong_san_pki.ca_pem.clone()),
        false,
    );
    let err_san = pull_vendor_rules_with_policy(&wrong_san_req, &self_hosted_https)
        .await
        .expect_err("SAN mismatch must fail TLS verification even with trusted CA");
    assert!(matches!(err_san, PullError::Upstream(_)), "got {err_san:?}");

    // 7. Malformed, private-key, oversized, and too-many-certs ca_pem inputs return crisp InvalidRequest
    //    and NEVER echo PEM contents!
    let sentinel_secret = "SUPER_SECRET_PEM_MARKER_DO_NOT_ECHO";
    let bad_pems = [
        format!("not a pem {sentinel_secret}"),
        format!("-----BEGIN CERTIFICATE-----\nnot-base64-{sentinel_secret}\n-----END CERTIFICATE-----"),
        format!("-----BEGIN PRIVATE KEY-----\n{sentinel_secret}\n-----END PRIVATE KEY-----"),
        format!("-----BEGIN RSA PRIVATE KEY-----\n{sentinel_secret}\n-----END RSA PRIVATE KEY-----"),
        "A".repeat(MAX_CA_PEM_BYTES + 1),
        good_pki.ca_pem.repeat(MAX_CA_PEM_CERTS + 1),
    ];
    for bad_pem in bad_pems {
        let req = splunk_req(format!("https://127.0.0.1:{port}"), Some(bad_pem), false);
        let dbg = format!("{req:?}");
        assert!(
            !dbg.contains(sentinel_secret) && !dbg.contains("BEGIN CERTIFICATE"),
            "Debug must redact ca_pem: {dbg}"
        );
        let err = pull_vendor_rules_with_policy(&req, &self_hosted_https)
            .await
            .expect_err("malformed/oversized/private-key ca_pem must be rejected");
        assert!(matches!(err, PullError::InvalidRequest(_)), "got {err:?}");
        assert!(
            !err.to_string().contains(sentinel_secret),
            "InvalidRequest error must never echo PEM contents: {err}"
        );
    }

    server.abort();
    wrong_san_server.abort();
}

#[tokio::test]
async fn tls_allow_insecure_tls_works_for_self_hosted_onprem_and_refuses_hosted_and_saas() {
    let (_cert_pem, leaf_der, leaf_key) =
        generate_self_signed_leaf("127.0.0.1".parse().unwrap(), "localhost");
    let (port, server) = spawn_https_mock(vec![leaf_der], leaf_key).await;

    let self_hosted_https = PullNetworkPolicy::loopback_https_test_only(false);
    let hosted_https = PullNetworkPolicy::loopback_https_test_only(true);
    let strict_prod = PullNetworkPolicy::production_strict();
    let hosted_prod = PullNetworkPolicy::hosted_enclave();

    // 1. Self-hosted Splunk with allow_insecure_tls=true succeeds against self-signed HTTPS & emits warning.
    let splunk_insecure = splunk_req(format!("https://127.0.0.1:{port}"), None, true);
    let res = pull_vendor_rules_with_policy(&splunk_insecure, &self_hosted_https)
        .await
        .expect("self-hosted Splunk allow_insecure_tls=true should succeed");
    assert_eq!(res.rules.len(), 1);
    assert!(
        res.warnings.iter().any(|w| w.contains("allowInsecureTls=true")),
        "insecure TLS pull should record a warning, got: {:?}",
        res.warnings
    );

    // 2. Self-hosted Wazuh (2-step POST /security/user/authenticate -> GET /rules) with allow_insecure_tls=true succeeds!
    let wazuh_insecure = LivePullRequest {
        vendor: VendorKind::Wazuh,
        endpoint_url: Some(format!("https://127.0.0.1:{port}")),
        credentials: PullCredentials::basic("wazuh-wui", "wazuh-pw"),
        options: VendorPullOptions::default(),
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: true,
    };
    let w_res = pull_vendor_rules_with_policy(&wazuh_insecure, &self_hosted_https)
        .await
        .expect("self-hosted Wazuh 2-step JWT pull with allow_insecure_tls=true should succeed");
    assert_eq!(w_res.rules.len(), 1);
    assert_eq!(w_res.rules[0].vendor_rule_id, "100777");

    // 3. Hosted enclave STRICTLY REFUSES allow_insecure_tls=true for EVERY on-prem vendor!
    for vendor in [
        VendorKind::Splunk,
        VendorKind::Elastic,
        VendorKind::Wazuh,
        VendorKind::Qradar,
    ] {
        let req = LivePullRequest {
            vendor,
            endpoint_url: Some(format!("https://127.0.0.1:{port}")),
            credentials: PullCredentials::bearer("tok"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: true,
        };
        for policy in [&hosted_https, &hosted_prod, &strict_prod] {
            let err = pull_vendor_rules_with_policy(&req, policy)
                .await
                .expect_err("hosted / strict policy MUST refuse allow_insecure_tls=true");
            assert!(
                matches!(err, PullError::PolicyDenied(_)),
                "expected PolicyDenied for {vendor:?} under {policy:?}, got {err:?}"
            );
        }
    }

    // 4. Public cloud SaaS vendors STRICTLY REFUSE allow_insecure_tls=true even on self-hosted!
    for vendor in [
        VendorKind::Sentinel,
        VendorKind::Chronicle,
        VendorKind::Datadog,
        VendorKind::SumoLogic,
    ] {
        let req = LivePullRequest {
            vendor,
            endpoint_url: Some(format!("https://127.0.0.1:{port}")),
            credentials: PullCredentials::bearer("tok"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: true,
        };
        let err = pull_vendor_rules_with_policy(&req, &self_hosted_https)
            .await
            .expect_err("cloud SaaS vendor MUST refuse allow_insecure_tls=true");
        assert!(
            matches!(err, PullError::InvalidRequest(_)),
            "expected InvalidRequest for cloud SaaS {vendor:?}, got {err:?}"
        );
    }

    server.abort();
}

#[tokio::test]
async fn ssrf_policy_matrix_enforces_hosted_lock_self_hosted_opt_out_and_always_blocked_targets() {
    // 1. Pure env-lookup policy resolution matrix (no global env mutation)
    let self_hosted_default = PullNetworkPolicy::from_lookup(false, |_| None);
    assert!(!self_hosted_default.is_hosted_enclave());
    assert!(self_hosted_default.allows_private_networks());
    assert!(self_hosted_default.allows_insecure_tls());

    // Explicit opt-out on self-hosted disables RFC 1918 private networks
    for off_val in ["false", "0", "off", "no", "FALSE", "unrecognized_typo"] {
        let pol = PullNetworkPolicy::from_lookup(false, |k| {
            (k == "NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS").then(|| off_val.to_string())
        });
        assert!(!pol.is_hosted_enclave());
        assert!(
            !pol.allows_private_networks(),
            "self-hosted opt-out {off_val:?} must disable private networks"
        );
    }

    // Hosted markers ALWAYS force strict public-only + no insecure TLS, ignoring NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS=true!
    let hosted_cases: &[(&str, &str)] = &[
        ("NANO_ENCLAVE_ID", "01945000-0000-7000-8000-000000000001"),
        ("NANO_ENCLAVE_SLUG", "acme-soc"),
        ("NANO_HOSTED_INGEST_MODE", "https_edge"),
        ("DEPLOYMENT_MODE", "managed"),
        ("DEPLOYMENT_MODE", "demo"),
    ];
    for &(marker_key, marker_val) in hosted_cases {
        let lookup = |k: &str| {
            if k == marker_key {
                Some(marker_val.to_string())
            } else if k == "NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS" {
                Some("true".to_string())
            } else {
                None
            }
        };
        assert!(is_hosted_enclave_from_lookup(lookup));
        let pol = PullNetworkPolicy::from_lookup(false, lookup);
        assert!(pol.is_hosted_enclave(), "marker {marker_key}={marker_val} must mark hosted");
        assert!(
            !pol.allows_private_networks(),
            "hosted enclave must ignore NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS=true"
        );
        assert!(
            !pol.allows_insecure_tls(),
            "hosted enclave must disable allow_insecure_tls"
        );
    }

    // force_hosted=true (e.g. from ApiConfig::deployment_mode != SelfHosted) also hard-locks.
    let forced = PullNetworkPolicy::from_lookup(true, |k| {
        (k == "NANO_SIEM_MIGRATION_ALLOW_PRIVATE_NETWORKS").then(|| "true".to_string())
    });
    assert!(forced.is_hosted_enclave());
    assert!(!forced.allows_private_networks());
    assert!(!forced.allows_insecure_tls());

    // 2. Even when RFC 1918 is enabled on self-hosted, loopback, link-local, IMDS (v4 & v6),
    //    K8s metadata, and plain http:// MUST stay strictly blocked!
    let onprem = PullNetworkPolicy::production_with_private_networks();
    let always_blocked = [
        "http://10.0.0.5:8089",
        "http://192.168.1.50:55000",
        "http://splunk.example.com:8089",
        "https://127.0.0.1:8089",
        "https://127.0.0.2:8089",
        "https://[::1]:8089",
        "https://localhost:8089",
        "https://169.254.1.1:8089",
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://168.63.129.16/machine/",
        "https://[fe80::1]:8089",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://kubernetes.default.svc/api",
        "https://100.64.0.1:8089",
    ];
    for target in always_blocked {
        let req = splunk_req(target.into(), None, false);
        let err = pull_vendor_rules_with_policy(&req, &onprem)
            .await
            .expect_err(&format!("on-prem policy MUST strictly block {target}"));
        assert!(
            matches!(err, PullError::SsrfBlocked(_)),
            "expected SsrfBlocked for {target}, got {err:?}"
        );
    }

    // 3. Hosted enclave policy blocks RFC 1918 and IPv6 ULA with actionable hosted guidance.
    let hosted = PullNetworkPolicy::hosted_enclave();
    for priv_target in [
        "https://10.10.1.5:8089",
        "https://172.16.4.20:5601",
        "https://192.168.100.5:55000",
        "https://[fd12:3456:789a::1]:8089",
    ] {
        let req = splunk_req(priv_target.into(), None, false);
        let err = pull_vendor_rules_with_policy(&req, &hosted)
            .await
            .expect_err(&format!("hosted policy MUST block private IP {priv_target}"));
        assert!(
            matches!(err, PullError::SsrfBlocked(_)),
            "expected SsrfBlocked for {priv_target}, got {err:?}"
        );
        assert!(
            err.to_string().contains("Hosted enclaves cannot connect"),
            "hosted RFC 1918 block should include actionable guidance: {err}"
        );
    }

    // 4. Cloud SaaS vendors block RFC 1918 even on self-hosted installs!
    for (vendor, creds, opts) in [
        (
            VendorKind::Sentinel,
            PullCredentials::bearer("tok"),
            VendorPullOptions {
                subscription_id: Some("sub1".into()),
                resource_group: Some("rg1".into()),
                workspace_name: Some("ws1".into()),
                ..Default::default()
            },
        ),
        (
            VendorKind::Chronicle,
            PullCredentials::bearer("tok"),
            VendorPullOptions {
                project_id: Some("p1".into()),
                location: Some("us".into()),
                instance_id: Some("i1".into()),
                ..Default::default()
            },
        ),
        (
            VendorKind::Datadog,
            PullCredentials::datadog("k1", "k2"),
            VendorPullOptions::default(),
        ),
        (
            VendorKind::SumoLogic,
            PullCredentials::basic("id", "key"),
            VendorPullOptions::default(),
        ),
    ] {
        let req = LivePullRequest {
            vendor,
            endpoint_url: Some("https://10.0.0.5:8089".into()),
            credentials: creds,
            options: opts,
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        };
        let err = pull_vendor_rules_with_policy(&req, &onprem)
            .await
            .expect_err(&format!("cloud SaaS {vendor:?} MUST block RFC 1918 even on self-hosted"));
        assert!(
            matches!(err, PullError::SsrfBlocked(_)),
            "expected SsrfBlocked for SaaS {vendor:?} targeting RFC 1918, got {err:?}"
        );
    }
}
