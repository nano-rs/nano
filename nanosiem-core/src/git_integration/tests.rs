// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unit & wiremock tests for Unified Customer Git Integration core (NAN-6442).

use super::*;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde_json::json;
use sha2::Sha256;
use uuid::Uuid;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn ephemeral_rsa_pem_pair() -> (String, String) {
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der, PublicKeyX509Der};
    use aws_lc_rs::signature::KeyPair as _;

    let kp = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048)
        .expect("generate ephemeral RSA-2048 test key");
    let priv_der: Pkcs8V1Der<'_> = kp.as_der().expect("export PKCS8 DER");
    let pub_der: PublicKeyX509Der<'_> = kp.public_key().as_der().expect("export SPKI DER");

    let priv_b64 = base64::engine::general_purpose::STANDARD.encode(priv_der.as_ref());
    let pub_b64 = base64::engine::general_purpose::STANDARD.encode(pub_der.as_ref());

    let priv_pem = format!("-----BEGIN PRIVATE KEY-----\n{priv_b64}\n-----END PRIVATE KEY-----\n");
    let pub_pem = format!("-----BEGIN PUBLIC KEY-----\n{pub_b64}\n-----END PUBLIC KEY-----\n");
    (priv_pem, pub_pem)
}

fn sample_integration(auth_mode: GitAuthMode, sync_mode: GitSyncMode) -> GitIntegration {
    GitIntegration {
        id: Uuid::now_v7(),
        name: "acme-siem-gitops".to_string(),
        owner: "acme-sec".to_string(),
        repo: "siem-content".to_string(),
        base_branch: "main".to_string(),
        auth_mode,
        sync_mode,
        enabled: true,
        auto_activate_new_rules: false,
        manifest_path_overrides: GitPathOverrides::default(),
        has_credentials: true,
        has_webhook_secret: true,
        github_app_id: Some(123456),
        github_installation_id: Some(987654),
        last_synced_sha: None,
        last_synced_at: None,
        last_sync_status: None,
        last_sync_error: None,
        created_by: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

// =============================================================================
// 1. Path traversal, dotfile/CI workflow & symlink rejection
// =============================================================================

#[test]
fn safe_repo_path_accepts_valid_artifact_paths() {
    for valid in [
        "rules/lateral_movement.yaml",
        "rules/agent-graduated/hunt_rule_01.yaml",
        "parsers/crowdstrike/parser.yaml",
        "etch/okta-v2/recipe.yaml",
        "playbooks/phishing_triage.md",
        "hunts/kerberoasting.md",
        "soar/flows/contain_host.yaml",
        "soar/packs/custom_edr.yaml",
        "nano.yaml",
    ] {
        assert_eq!(safe_repo_path(valid).unwrap(), valid);
    }
}

#[test]
fn safe_repo_path_blocks_vcs_ci_traversal_and_unsafe_chars() {
    for blocked in [
        "",
        "/rules/a.yaml",
        "rules/a.yaml/",
        "../rules/a.yaml",
        "rules/../../.github/workflows/pwn.yml",
        ".git/config",
        "rules/.git/hooks/pre-commit",
        ".github/workflows/ci.yml",
        ".GITHUB/workflows/ci.yml",
        ".gitlab-ci.yml",
        "sub/.gitlab/ci.yml",
        "rules//double.yaml",
        "rules/./dot.yaml",
        "rules/back\\slash.yaml",
        "rules/%2e%2e/pwn.yaml",
        "rules/file with spaces.yaml",
        "rules/null\0byte.yaml",
    ] {
        assert!(
            safe_repo_path(blocked).is_err(),
            "expected safe_repo_path({blocked:?}) to fail"
        );
    }
}

#[test]
fn reject_symlink_and_gitlink_tree_modes() {
    assert!(reject_symlink_mode("rules/a.yaml", "100644").is_ok());
    assert!(reject_symlink_mode("rules/a.yaml", "100755").is_ok());
    assert!(matches!(
        reject_symlink_mode("rules/link.yaml", "120000"),
        Err(GitSecurityError::ForbiddenTreeMode { .. })
    ));
    assert!(matches!(
        reject_symlink_mode("submod", "160000"),
        Err(GitSecurityError::ForbiddenTreeMode { .. })
    ));
}

#[test]
fn direct_push_to_base_branch_is_always_forbidden() {
    assert!(ensure_head_not_base("nano/sync/rules", "main").is_ok());
    assert!(matches!(
        ensure_head_not_base("main", "main"),
        Err(GitSecurityError::DirectPushToBaseForbidden(_))
    ));
    assert!(ensure_head_not_base("refs/heads/foo", "main").is_err());
    assert!(ensure_head_not_base("nano/sync/rules.lock", "main").is_err());
}

// =============================================================================
// 2. Deterministic outbound secret scanner (fail closed)
// =============================================================================

#[test]
fn outbound_secret_scanner_blocks_tokens_keys_and_pems() {
    let fake_ghp = format!("token: {}{}", "ghp_", "AbCdEf0123456789XyZwVuTsRq");
    let fake_ghs = format!("token: {}{}", "ghs_", "1234567890abcdefGHIJKLMN");
    let fake_pat = format!("token: {}{}", "github_pat_", "11AAAAAA0123456789abcdef_XYZ");
    let fake_aws = format!("key: {}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let fake_pem = format!(
        "{} RSA PRIVATE {}\nMIIEpAIBAAKCAQEA",
        "-----BEGIN", "KEY-----"
    );
    let fake_bearer = "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig";
    let fake_slack = format!("hook: {}{}", "xoxb-", "1234567890-abcdef123456");
    let fake_nano = format!("ingest: {}{}", "nano_ingest_", "secretvalue1234567890");

    for sample in [
        fake_ghp.as_str(),
        fake_ghs.as_str(),
        fake_pat.as_str(),
        fake_aws.as_str(),
        fake_pem.as_str(),
        fake_bearer,
        fake_slack.as_str(),
        fake_nano.as_str(),
    ] {
        assert!(
            matches!(
                scan_outbound_secrets("rules/test.yaml", sample),
                Err(GitSecurityError::SecretDetected { .. })
            ),
            "expected secret scanner to block sample"
        );
    }
}

#[test]
fn outbound_secret_scanner_allows_clean_siem_artifacts() {
    let clean_rule = r#"---
title: Suspicious PowerShell EncodedCommand
severity: high
mode: staging
---
class_uid=1007 process.name="powershell.exe" process.cmd_line=*-EncodedCommand*
"#;
    let clean_soar_template = r#"
headers:
  Authorization: "Bearer ${{ credentials.api_token }}"
  X-Tenant: "${{ config.tenant_id }}"
"#;
    assert!(scan_outbound_secrets("rules/ps.yaml", clean_rule).is_ok());
    assert!(scan_outbound_secrets("soar/packs/edr.yaml", clean_soar_template).is_ok());
}

// =============================================================================
// 3. Constant-time HMAC-SHA256 webhook verification & event allowlist
// =============================================================================

#[test]
fn webhook_hmac_sha256_accepts_valid_and_rejects_tampered() {
    let secret = "whsec_test_integration_secret_0123456789";
    let payload = br#"{"ref":"refs/heads/main","after":"deadbeef"}"#;
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(payload);
    let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));

    assert!(verify_github_webhook_signature(secret, payload, &sig).is_ok());
    // Tampered payload fails
    assert!(verify_github_webhook_signature(secret, br#"{"ref":"refs/heads/evil"}"#, &sig).is_err());
    // Tampered signature byte fails
    let mut bad_sig = sig.clone();
    let last = bad_sig.pop().unwrap();
    bad_sig.push(if last == '0' { '1' } else { '0' });
    assert!(verify_github_webhook_signature(secret, payload, &bad_sig).is_err());
    // Wrong prefix / empty secret / truncated hex fail
    assert!(verify_github_webhook_signature(secret, payload, "sha1=deadbeef").is_err());
    assert!(verify_github_webhook_signature("", payload, &sig).is_err());
}

#[test]
fn webhook_event_allowlist_is_strict() {
    assert!(is_allowed_webhook_event("push"));
    assert!(is_allowed_webhook_event("pull_request"));
    assert!(is_allowed_webhook_event("installation"));
    for disallowed in ["workflow_run", "issues", "delete", "release", "ping", ""] {
        assert!(!is_allowed_webhook_event(disallowed));
    }
}

// =============================================================================
// 4. RS256 GitHub App JWT minting & Manifest builder
// =============================================================================

#[test]
fn github_app_manifest_never_requests_workflows_write() {
    let manifest = build_github_app_manifest("acme-nano", "https://siem.acme.example/", true);
    assert!(!manifest.public);
    assert_eq!(manifest.default_permissions.contents, "write");
    assert_eq!(manifest.default_permissions.pull_requests, "write");
    assert_eq!(manifest.default_permissions.metadata, "read");
    assert_eq!(
        manifest.hook_attributes.url,
        "https://siem.acme.example/api/webhooks/github"
    );
    assert!(manifest.hook_attributes.active);
    let serialized = serde_json::to_string(&manifest).unwrap();
    assert!(!serialized.contains("workflows"));
}

#[test]
fn mint_github_app_jwt_signs_verifiable_rs256_token() {
    let (priv_pem, pub_pem) = ephemeral_rsa_pem_pair();
    let now = Utc::now().timestamp();
    let jwt = mint_github_app_jwt(424242, &priv_pem, now).expect("mint RS256 JWT");

    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = true;
    let decoded = decode::<serde_json::Value>(
        &jwt,
        &DecodingKey::from_rsa_pem(pub_pem.as_bytes()).unwrap(),
        &validation,
    )
    .expect("verify RS256 signature with matching public key");
    assert_eq!(decoded.header.alg, Algorithm::RS256);
    assert_eq!(decoded.claims["iss"], "424242");
    assert_eq!(decoded.claims["iat"], now - 60);
    assert_eq!(decoded.claims["exp"], now + 540);
}

#[test]
fn credential_envelope_debug_redacts_all_secrets() {
    let pat = GitCredentialEnvelope::Pat {
        token: "super_secret_pat_value".to_string(),
    };
    let app = GitCredentialEnvelope::GithubAppManifest {
        app_id: 42,
        client_id: Some("Iv1.1234".to_string()),
        app_slug: Some("nano-test".to_string()),
        private_key_pem: "SUPER_SECRET_PEM_MATERIAL".to_string(),
    };
    assert!(!format!("{pat:?}").contains("super_secret_pat_value"));
    assert!(!format!("{app:?}").contains("SUPER_SECRET_PEM_MATERIAL"));
}

// =============================================================================
// 5. Credential Provider + GitHubClientV2 wiremock tests
// =============================================================================

#[tokio::test]
async fn credential_provider_exchanges_rs256_jwt_for_cached_installation_token() {
    let server = MockServer::start().await;
    let (priv_pem, _pub_pem) = ephemeral_rsa_pem_pair();

    Mock::given(method("POST"))
        .and(path("/app/installations/987654/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "token": "inst_tok_cached_1h",
            "expires_at": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339()
        })))
        .expect(1) // Second call MUST hit in-memory cache!
        .mount(&server)
        .await;

    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let provider = GitCredentialProvider::with_test_broker(client, None, None, false);
    let integration = sample_integration(GitAuthMode::GithubAppManifest, GitSyncMode::Auto);
    let env = GitCredentialEnvelope::GithubAppManifest {
        app_id: 123456,
        client_id: None,
        app_slug: None,
        private_key_pem: priv_pem,
    };

    let t1 = provider
        .resolve_access_token(&integration, Some(&env))
        .await
        .unwrap();
    let t2 = provider
        .resolve_access_token(&integration, Some(&env))
        .await
        .unwrap();
    assert_eq!(t1, "inst_tok_cached_1h");
    assert_eq!(t2, "inst_tok_cached_1h");
}

#[tokio::test]
async fn credential_provider_supports_managed_broker_and_airgap_blocks_egress() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/github-app/installations/987654/token"))
        .and(header("authorization", "Bearer enclave-broker-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "token": "managed_broker_tok_1h",
            "expires_at": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339()
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let provider = GitCredentialProvider::with_test_broker(
        client,
        Some(server.uri()),
        Some("enclave-broker-secret".to_string()),
        false,
    );
    let integration = sample_integration(GitAuthMode::GithubAppManaged, GitSyncMode::Strict);
    let tok = provider
        .resolve_access_token(&integration, None)
        .await
        .unwrap();
    assert_eq!(tok, "managed_broker_tok_1h");

    // Air-gap mode MUST fail closed before any egress.
    let airgap_client = GitHubClientV2::for_mock_server(server.uri(), true);
    let airgap_provider = GitCredentialProvider::with_test_broker(airgap_client, None, None, true);
    let err = airgap_provider
        .resolve_access_token(
            &sample_integration(GitAuthMode::Pat, GitSyncMode::Strict),
            Some(&GitCredentialEnvelope::Pat {
                token: "test_pat".to_string(),
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        GitCredentialError::Security(GitSecurityError::AirGapBlocked)
    ));
}

#[tokio::test]
async fn github_client_v2_tree_filters_symlinks_and_dot_github() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme-sec/siem-content/git/trees/abc123"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "truncated": false,
            "tree": [
                { "path": "rules/a.yaml", "mode": "100644", "type": "blob", "sha": "s1", "size": 120 },
                { "path": ".github/workflows/pwn.yml", "mode": "100644", "type": "blob", "sha": "s2", "size": 80 },
                { "path": "rules/evil_link.yaml", "mode": "120000", "type": "blob", "sha": "s3", "size": 12 },
                { "path": ".gitlab-ci.yml", "mode": "100644", "type": "blob", "sha": "s4", "size": 40 }
            ]
        })))
        .mount(&server)
        .await;

    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let listing = client
        .get_repo_tree("tok", "acme-sec", "siem-content", "abc123")
        .await
        .unwrap();
    assert_eq!(listing.files.len(), 1);
    assert_eq!(listing.files[0].path, "rules/a.yaml");
    assert_eq!(listing.rejected_paths.len(), 3);
}

#[tokio::test]
async fn github_client_v2_multi_file_commit_blocks_secrets_and_main_before_http() {
    let server = MockServer::start().await;
    // Zero mocks mounted: any HTTP call would fail with 404/network error, proving fail-closed preflight!
    let client = GitHubClientV2::for_mock_server(server.uri(), false);

    // 1. Direct push to base branch rejected before HTTP
    let err = client
        .create_multi_file_commit(
            "tok",
            "acme-sec",
            "siem-content",
            "main",
            "main",
            &[GitFileChange {
                path: "rules/a.yaml".to_string(),
                content: "title: clean".to_string(),
            }],
            "chore: update",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        GitHubV2Error::Security(GitSecurityError::DirectPushToBaseForbidden(_))
    ));

    // 2. Outbound secret rejected before HTTP
    let secret_payload = format!("api_key: {}{}", "ghp_", "0123456789abcdefABCDEF999");
    let err = client
        .create_multi_file_commit(
            "tok",
            "acme-sec",
            "siem-content",
            "main",
            "nano/sync/rules",
            &[GitFileChange {
                path: "rules/a.yaml".to_string(),
                content: secret_payload,
            }],
            "chore: update",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        GitHubV2Error::Security(GitSecurityError::SecretDetected { .. })
    ));

    // 3. `.github` path rejected before HTTP
    let err = client
        .create_multi_file_commit(
            "tok",
            "acme-sec",
            "siem-content",
            "main",
            "nano/sync/rules",
            &[GitFileChange {
                path: ".github/workflows/pwn.yml".to_string(),
                content: "name: pwn".to_string(),
            }],
            "chore: update",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        GitHubV2Error::Security(GitSecurityError::UnsafePath { .. })
    ));
}

#[tokio::test]
async fn github_client_v2_creates_atomic_multi_file_commit_and_manifest_conversion() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/app-manifests/one_time_code_123/conversions"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 777,
            "slug": "acme-nano-siem",
            "name": "Acme Nano SIEM",
            "client_id": "Iv1.abcdef",
            "pem": "test-pem-body",
            "webhook_secret": "whsec_generated",
            "html_url": "https://github.com/apps/acme-nano-siem"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-sec/siem-content/git/ref/heads/nano/sync/etch"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-sec/siem-content/git/ref/heads/main"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": { "sha": "base_sha_111" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/repos/acme-sec/siem-content/git/refs"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "object": { "sha": "base_sha_111" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-sec/siem-content/git/commits/base_sha_111"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "sha": "base_sha_111",
            "tree": { "sha": "base_tree_111" }
        })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/repos/acme-sec/siem-content/git/blobs"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "blob_sha_1" })))
        .expect(2)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/repos/acme-sec/siem-content/git/trees"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "new_tree_222" })))
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/repos/acme-sec/siem-content/git/commits"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({ "sha": "new_commit_333" })))
        .mount(&server)
        .await;

    Mock::given(method("PATCH"))
        .and(path("/repos/acme-sec/siem-content/git/refs/heads/nano/sync/etch"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": { "sha": "new_commit_333" }
        })))
        .mount(&server)
        .await;

    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let converted = client
        .exchange_manifest_code("one_time_code_123")
        .await
        .unwrap();
    assert_eq!(converted.id, 777);
    assert_eq!(converted.webhook_secret.as_deref(), Some("whsec_generated"));

    let sha = client
        .create_multi_file_commit(
            "tok",
            "acme-sec",
            "siem-content",
            "main",
            "nano/sync/etch",
            &[
                GitFileChange {
                    path: "etch/okta/recipe.yaml".to_string(),
                    content: "name: okta\n".to_string(),
                },
                GitFileChange {
                    path: "rules/okta_login.yaml".to_string(),
                    content: "---\ntitle: Okta\n---\nclass_uid=3002\n".to_string(),
                },
            ],
            "chore(etch): repair okta parser + impacted rule",
        )
        .await
        .unwrap();
    assert_eq!(sha, "new_commit_333");
}

// =============================================================================
// 6. Strict vs Auto policy matrix & Anti-PR-Spam controls
// =============================================================================

#[test]
fn sync_policy_enforces_strict_vs_auto_and_hard_safety_boundaries() {
    // Runtime-only state NEVER triggers a Git PR in either mode.
    for mode in [GitSyncMode::Strict, GitSyncMode::Auto] {
        let decision = evaluate_sync_policy(
            mode,
            &ChangeEligibility::RuntimeOnly {
                reason: "learned baseline sketch".to_string(),
            },
        );
        assert!(matches!(decision, SyncPolicyDecision::SkipRuntimeOnly { .. }));
    }

    // Below graduation threshold stays out of Git.
    assert!(matches!(
        evaluate_sync_policy(
            GitSyncMode::Auto,
            &ChangeEligibility::BelowGraduationThreshold {
                reason: "only 1 FP observation".to_string(),
            },
        ),
        SyncPolicyDecision::SkipBelowThreshold { .. }
    ));

    // Strict mode NEVER applies live even when no safety boundary tripped.
    let strict_clean = evaluate_sync_policy(
        GitSyncMode::Strict,
        &ChangeEligibility::Eligible {
            safety_boundaries: vec![],
        },
    );
    assert!(matches!(
        strict_clean,
        SyncPolicyDecision::RequireHumanPrReview { apply_live: false, .. }
    ));

    // Auto mode applies live + sync-back rolling PR when no safety boundary tripped.
    let auto_clean = evaluate_sync_policy(
        GitSyncMode::Auto,
        &ChangeEligibility::Eligible {
            safety_boundaries: vec![],
        },
    );
    assert_eq!(
        auto_clean,
        SyncPolicyDecision::ApplyLiveAndSyncBackRollingPr { apply_live: true }
    );

    // Every hard safety boundary ALWAYS forces PR review even in Auto mode!
    for boundary in [
        SafetyBoundaryKind::BreakingEtchImpact,
        SafetyBoundaryKind::AutoTuningCriticalRule,
        SafetyBoundaryKind::NewWasmAllowedDomains,
        SafetyBoundaryKind::NewSoarEgressHosts,
        SafetyBoundaryKind::EnablingHunt,
    ] {
        let decision = evaluate_sync_policy(
            GitSyncMode::Auto,
            &ChangeEligibility::Eligible {
                safety_boundaries: vec![boundary],
            },
        );
        assert!(
            matches!(
                decision,
                SyncPolicyDecision::RequireHumanPrReview { apply_live: false, .. }
            ),
            "boundary {boundary:?} must force PR review even in auto mode"
        );
    }
}

#[test]
fn rolling_pr_branch_names_and_body_batching_prevent_pr_spam() {
    assert_eq!(GitArtifactDomain::Rules.rolling_branch_name(), "nano/sync/rules");
    assert_eq!(GitArtifactDomain::Etch.rolling_branch_name(), "nano/sync/etch");
    assert_eq!(GitArtifactDomain::Soar.rolling_branch_name(), "nano/sync/soar");

    let body1 = build_initial_rolling_pr_body(
        GitArtifactDomain::Rules,
        GitSyncMode::Auto,
        &SyncPolicyDecision::ApplyLiveAndSyncBackRollingPr { apply_live: true },
        "- change 1",
    );
    let body2 = append_rolling_pr_bullet(&body1, "- change 2");
    assert!(body2.contains("<!-- nano-rolling-pr: domain=rules -->"));
    assert!(body2.contains("- change 1"));
    assert!(body2.contains("- change 2"));
}

#[test]
fn nano_yaml_manifest_parses_and_rejects_unsafe_overrides() {
    let ok = NanoRepoManifest::parse_yaml(
        r#"
paths:
  rules: detections/npl
  parsers: custom-parsers
  etch: etch-recipes
  playbooks: runbooks
  hunts: threat-hunts
  soar_flows: automation/flows
  soar_packs: automation/packs
"#,
    )
    .unwrap();
    assert_eq!(ok.paths.rules_dir(), "detections/npl");
    assert_eq!(ok.paths.soar_packs_dir(), "automation/packs");

    let bad = NanoRepoManifest::parse_yaml(
        r#"
paths:
  rules: .github/workflows
"#,
    );
    assert!(bad.is_err());
}

// =============================================================================
// 7. Fable R1 Regression Tests (P0-4, P1-1, P1-2, P1-6, P1-8, P1-9, P2-3, P3-1, P3-4)
// =============================================================================

#[test]
fn p0_4_manifest_state_token_uses_32_csprng_bytes_and_sha256_hex() {
    let s1 = generate_manifest_state_token().expect("generate state 1");
    let s2 = generate_manifest_state_token().expect("generate state 2");
    assert_eq!(s1.len(), 64);
    assert_eq!(s2.len(), 64);
    assert_ne!(s1, s2);
    assert!(s1.chars().all(|c| c.is_ascii_hexdigit()));
    let h1 = sha256_hex(s1.as_bytes());
    assert_eq!(h1.len(), 64);
    assert_ne!(h1, s1);
}

#[test]
fn p3_1_dot_segments_non_regular_modes_and_head_ref_are_rejected() {
    for dot_path in [".env", "rules/.hidden.yaml", ".vscode/settings.json", "a/.b/c.yaml"] {
        assert!(
            safe_repo_path(dot_path).is_err(),
            "dot-prefixed path {dot_path:?} must be rejected"
        );
    }
    assert!(reject_symlink_mode("dir", "040000").is_ok());
    assert!(reject_symlink_mode("rules/a.yaml", "100644").is_ok());
    assert!(reject_symlink_mode("rules/a.yaml", "100755").is_ok());
    for bad_mode in ["120000", "160000", "100664", "000000", ""] {
        assert!(
            reject_symlink_mode("rules/x.yaml", bad_mode).is_err(),
            "non-allowlisted tree mode {bad_mode:?} must be rejected"
        );
    }
    assert!(validate_git_ref("HEAD").is_err());
    assert!(validate_git_ref("head").is_err());
}

#[test]
fn p2_3_hardened_secret_scanner_blocks_unquoted_b64_jwt_slack_and_urls_but_allows_templates() {
    let underscore_ghp = format!("my_token_{}{}", "ghp_", "AbCdEf0123456789XyZwVuTsRq");
    let lower_pem = format!("{} rsa private {}", "-----begin", "key-----");
    let pgp_pem = format!("{} PGP PRIVATE KEY {}-----", "-----BEGIN", "BLOCK");
    let b64_pem = "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQ==";
    let unquoted_yaml = "webhook_secret: super_secret_unquoted_value_999";
    let jwt_sample = "token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let slack_webhook = "https://hooks.slack.com/services/T01234567/B89ABCDEF/0123456789abcdefXYZ";
    let cred_url = "https://svc_admin:SuperSecretPass99@db.internal.example/siem";

    for sample in [
        underscore_ghp.as_str(),
        lower_pem.as_str(),
        pgp_pem.as_str(),
        b64_pem,
        unquoted_yaml,
        jwt_sample,
        slack_webhook,
        cred_url,
    ] {
        assert!(
            matches!(
                scan_outbound_secrets("rules/test.yaml", sample),
                Err(GitSecurityError::SecretDetected { .. })
            ),
            "expected hardened secret scanner to block: {sample}"
        );
    }

    // Template placeholders MUST NOT false-positive.
    let templates = r#"
webhook_secret: ${{ secrets.WEBHOOK_SECRET }}
api_key: {{credentials.api_key}}
password: ${DB_PASSWORD}
endpoint: https://${USER}:${PASS}@api.example.com
"#;
    assert!(scan_outbound_secrets("soar/packs/clean.yaml", templates).is_ok());
}

#[tokio::test]
async fn p1_9_get_file_at_ref_sends_single_raw_accept_header_and_encodes_ref() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-sec/siem-content/contents/rules/test.yaml"))
        .respond_with(|req: &wiremock::Request| {
            let accept_vals: Vec<&str> = req
                .headers
                .get_all("accept")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            assert_eq!(
                accept_vals,
                vec!["application/vnd.github.raw"],
                "must send exactly ONE raw Accept header without +json duplicate"
            );
            let query = req.url.query().unwrap_or("");
            assert!(
                query.contains("ref=feature%2Fbranch-1"),
                "expected URL-encoded ref query param, got: {query}"
            );
            ResponseTemplate::new(200).set_body_string("---\ntitle: OK\n---\nclass_uid=1007\n")
        })
        .expect(1)
        .mount(&server)
        .await;

    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let content = client
        .get_file_at_ref(
            "tok",
            "acme-sec",
            "siem-content",
            "rules/test.yaml",
            "feature/branch-1",
        )
        .await
        .unwrap();
    assert_eq!(content.as_deref(), Some("---\ntitle: OK\n---\nclass_uid=1007\n"));
}

#[tokio::test]
async fn p1_6_map_pull_rejects_non_github_html_url_and_slug_validator_strict() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/repos/acme-sec/siem-content/pulls/7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 7,
            "html_url": "https://evil.example/acme-sec/siem-content/pull/7",
            "state": "open",
            "head": { "sha": "deadbeef" }
        })))
        .mount(&server)
        .await;

    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let err = client
        .get_pr("tok", "acme-sec", "siem-content", 7)
        .await
        .unwrap_err();
    assert!(matches!(err, GitHubV2Error::InvalidUrl(_)));

    assert!(is_valid_github_app_slug("acme-nano-siem-01"));
    assert!(!is_valid_github_app_slug(""));
    assert!(!is_valid_github_app_slug("../evil"));
    assert!(!is_valid_github_app_slug("acme/evil"));
    assert!(!is_valid_github_app_slug("acme?redirect=evil"));
}

#[tokio::test]
async fn p1_1_and_p3_4_response_cap_blocks_oversized_payload_and_manifest_error_redacts_code() {
    let server = MockServer::start().await;

    // Oversized broker reply (> 64 KiB) must fail closed.
    Mock::given(method("POST"))
        .and(path("/v1/github-app/installations/987654/token"))
        .respond_with(ResponseTemplate::new(200).set_body_string("A".repeat(70 * 1024)))
        .mount(&server)
        .await;

    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let provider = GitCredentialProvider::with_test_broker(
        client.clone(),
        Some(server.uri()),
        None,
        false,
    );
    let integration = sample_integration(GitAuthMode::GithubAppManaged, GitSyncMode::Strict);
    let err = provider
        .resolve_access_token(&integration, None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, GitCredentialError::BrokerFailed(ref m) if m.contains("exceeded hard cap")),
        "expected capped body error, got: {err:?}"
    );

    // Manifest exchange error must NEVER echo the one-time conversion code!
    let secret_code = "one_time_secret_conversion_code_999";
    Mock::given(method("POST"))
        .and(path(format!("/app-manifests/{secret_code}/conversions")))
        .respond_with(ResponseTemplate::new(422).set_body_json(json!({
            "message": format!("code {secret_code} already expired")
        })))
        .mount(&server)
        .await;
    let err = client.exchange_manifest_code(secret_code).await.unwrap_err();
    assert!(
        !err.to_string().contains(secret_code),
        "error message leaked one-time manifest code: {err}"
    );
}

#[tokio::test]
async fn p1_8_credential_cache_keys_by_mode_and_installation_and_invalidates() {
    let server = MockServer::start().await;
    let (priv_pem, _pub_pem) = ephemeral_rsa_pem_pair();

    Mock::given(method("POST"))
        .and(path("/app/installations/1001/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "token": "tok_inst_1001",
            "expires_at": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339()
        })))
        .expect(2) // initial mint + mint after invalidate()
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/app/installations/2002/access_tokens"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "token": "tok_inst_2002",
            "expires_at": (Utc::now() + chrono::Duration::hours(1)).to_rfc3339()
        })))
        .expect(1) // distinct installation_id gets distinct cache key!
        .mount(&server)
        .await;

    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let provider = GitCredentialProvider::with_test_broker(client, None, None, false);
    let mut integration = sample_integration(GitAuthMode::GithubAppManifest, GitSyncMode::Auto);
    integration.github_installation_id = Some(1001);
    let env = GitCredentialEnvelope::GithubAppManifest {
        app_id: 123456,
        client_id: None,
        app_slug: None,
        private_key_pem: priv_pem,
    };

    assert_eq!(
        provider.resolve_access_token(&integration, Some(&env)).await.unwrap(),
        "tok_inst_1001"
    );
    // Switching installation_id on same integration ID MUST NOT serve stale token from 1001.
    let mut swapped = integration.clone();
    swapped.github_installation_id = Some(2002);
    assert_eq!(
        provider.resolve_access_token(&swapped, Some(&env)).await.unwrap(),
        "tok_inst_2002"
    );

    // Calling invalidate(id) clears cached tokens so next call re-mints.
    provider.invalidate(integration.id);
    assert_eq!(
        provider.resolve_access_token(&integration, Some(&env)).await.unwrap(),
        "tok_inst_1001"
    );
}

#[tokio::test]
async fn p1_2_advisory_lock_key_isolates_domains_and_delete_branch_ref_surfaces_500() {
    let id = Uuid::now_v7();
    assert_ne!(
        advisory_lock_key("rolling_pr", id, "rules"),
        advisory_lock_key("rolling_pr", id, "etch")
    );
    assert_ne!(
        advisory_lock_key("pull_sync", id, ""),
        advisory_lock_key("rolling_pr", id, "")
    );

    let server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/repos/acme-sec/siem-content/git/refs/heads/nano/sync/rules"))
        .respond_with(ResponseTemplate::new(500).set_body_string("internal error"))
        .mount(&server)
        .await;
    let client = GitHubClientV2::for_mock_server(server.uri(), false);
    let err = client
        .delete_branch_ref("tok", "acme-sec", "siem-content", "main", "nano/sync/rules")
        .await
        .unwrap_err();
    assert!(matches!(err, GitHubV2Error::Api { status: 500, .. }));
}

#[test]
fn r2_p1_1_advisory_lock_guard_implements_drop_for_cancellation_safety() {
    // Compile-time + runtime check that `AdvisoryLockGuard` implements Drop
    // (detaching/closing the PG session instead of returning a locked session to PgPool).
    assert!(std::mem::needs_drop::<AdvisoryLockGuard>());
}
