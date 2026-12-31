// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::proof_engine::{
    convert_and_prove_rule, convert_and_prove_rule_with_skill, run_gate1_compile_check,
    RuleConversionLlm, MAX_CEGIS_ROUNDS,
};
use super::pullers::{
    parse_pasted_rules, pull_vendor_rules_with_policy, LivePullRequest, PullCredentials, PullError,
    PullNetworkPolicy, VendorPullOptions,
};
use super::skill::{
    current_skill, install_skill_overlay, reset_skill_to_embedded, NanoDetectionSkill,
    BUNDLE_SKILL_PATH, EMBEDDED_SKILL_VERSION,
};
use super::{ConversionClassification, RuleFormat, VendorKind, VendorRule};

// =========================================================================
// 1. SSRF & Credential Redaction Security Tests
// =========================================================================

#[tokio::test]
async fn ssrf_rejects_http_private_loopback_link_local_and_cloud_metadata() {
    let strict = PullNetworkPolicy::production_strict();
    let bad_urls = [
        "http://splunk.example.com:8089",
        "https://127.0.0.1:8089",
        "https://10.0.0.42:8089",
        "https://192.168.1.10:55000",
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://168.63.129.16/machine/",
        "https://metadata.google.internal/computeMetadata/v1/",
    ];

    for bad in bad_urls {
        let req = LivePullRequest {
            vendor: VendorKind::Splunk,
            endpoint_url: Some(bad.into()),
            credentials: PullCredentials::bearer("super-secret-splunk-token"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        };
        let err = pull_vendor_rules_with_policy(&req, &strict)
            .await
            .expect_err(&format!("expected SSRF block for {bad}"));
        assert!(
            matches!(err, PullError::SsrfBlocked(_)),
            "expected SsrfBlocked for {bad}, got {err:?}"
        );
        assert!(
            !err.to_string().contains("super-secret-splunk-token"),
            "credential leaked into error message"
        );
    }

    // Even when allow_private_networks=true (on-prem opt-in via explicit RFC1918/ULA CIDRs),
    // loopback (127.0.0.0/8, ::1), link-local (169.254.0.0/16, fe80::/10), and IMDS MUST stay blocked!
    let mut onprem = PullNetworkPolicy::production_with_private_networks();
    onprem.max_response_bytes = 1024 * 1024;
    onprem.max_pages = 5;
    for still_blocked in [
        "https://127.0.0.1:8089",
        "https://[::1]:8089",
        "https://169.254.1.1:8089",
        "https://169.254.169.254",
        "https://[fe80::1]:8089",
    ] {
        let req_blocked = LivePullRequest {
            vendor: VendorKind::Splunk,
            endpoint_url: Some(still_blocked.into()),
            credentials: PullCredentials::bearer("tok"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        };
        let err = pull_vendor_rules_with_policy(&req_blocked, &onprem)
            .await
            .expect_err(&format!("expected SSRF block for {still_blocked} even with private networks enabled"));
        assert!(
            matches!(err, PullError::SsrfBlocked(_)),
            "expected SsrfBlocked for {still_blocked} under production_with_private_networks, got {err:?}"
        );
    }
}

#[test]
fn sigma_yaml_rejects_billion_laughs_anchors_and_aliases_before_parsing() {
    let billion_laughs = r#"
title: YAML Bomb
a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]
h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]
i: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]
"#;
    let err = parse_pasted_rules(RuleFormat::SigmaYaml, billion_laughs, None)
        .expect_err("YAML bomb with anchors/aliases must be rejected before deserialization");
    assert!(
        matches!(err, PullError::ParseError(ref m) if m.contains("anchors")),
        "expected anchor/alias ParseError, got {err:?}"
    );

    // A plain scalar ending in `|` MUST NOT trick the scanner into skipping a following anchor.
    let fake_block_scalar = "title: decoy |\n  a: &bomb [1, 2]\n  b: [*bomb, *bomb]\n";
    let err2 = parse_pasted_rules(RuleFormat::SigmaYaml, fake_block_scalar, None)
        .expect_err("plain scalar ending in `|` must not bypass anchor/alias rejection");
    assert!(
        matches!(err2, PullError::ParseError(ref m) if m.contains("anchors")),
        "expected anchor/alias ParseError for fake block scalar, got {err2:?}"
    );

    // Legitimate Sigma YAML with quoted wildcards, query strings containing `&`, and comments passes!
    let legit_sigma = r#"
# Comment mentioning &anchor and *alias is safe
title: Suspicious PowerShell Download
id: 11111111-2222-3333-4444-555555555555
description: |
  Detects curl & wget * downloads
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '*\powershell.exe'
    CommandLine|contains:
      - "https://example.invalid/a?x=1&y=2"
      - "cmd /c echo * & whoami"
  condition: selection
level: high
"#;
    let parsed = parse_pasted_rules(RuleFormat::SigmaYaml, legit_sigma, None)
        .expect("legitimate Sigma YAML with quoted wildcards and comments must parse");
    assert_eq!(parsed.rules.len(), 1);
    assert_eq!(parsed.rules[0].name, "Suspicious PowerShell Download");
}

#[test]
fn credentials_debug_never_leaks_secrets_and_rejects_url_userinfo() {
    let mut creds = PullCredentials::default();
    creds.token = Some("tok-very-secret-123".into());
    creds.username = Some("admin".into());
    creds.password = Some("pass-very-secret-456".into());
    creds.api_key = Some("dd-api-secret".into());
    creds.app_key = Some("dd-app-secret".into());
    creds.sec_token = Some("qradar-sec-secret".into());
    creds.client_secret = Some("azure-client-secret".into());
    let dbg = format!("{creds:?}");
    for secret in [
        "tok-very-secret-123",
        "pass-very-secret-456",
        "dd-api-secret",
        "dd-app-secret",
        "qradar-sec-secret",
        "azure-client-secret",
    ] {
        assert!(!dbg.contains(secret), "Debug leaked secret: {secret}");
    }
    assert!(dbg.contains("[REDACTED]"));
}

#[tokio::test]
async fn url_embedded_credentials_and_path_traversal_are_rejected() {
    let policy = PullNetworkPolicy::loopback_test_only();
    let req_userinfo = LivePullRequest {
        vendor: VendorKind::Splunk,
        endpoint_url: Some("http://user:pass@127.0.0.1:8089".into()),
        credentials: PullCredentials::bearer("tok"),
        options: VendorPullOptions::default(),
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    assert!(matches!(
        pull_vendor_rules_with_policy(&req_userinfo, &policy).await,
        Err(PullError::InvalidRequest(_))
    ));

    let req_trav = LivePullRequest {
        vendor: VendorKind::Sentinel,
        endpoint_url: Some("http://127.0.0.1:9999".into()),
        credentials: PullCredentials::bearer("tok"),
        options: VendorPullOptions {
            subscription_id: Some("../admin".into()),
            resource_group: Some("rg".into()),
            workspace_name: Some("ws".into()),
            ..Default::default()
        },
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    assert!(matches!(
        pull_vendor_rules_with_policy(&req_trav, &policy).await,
        Err(PullError::InvalidRequest(_))
    ));
}

// =========================================================================
// 2. Loopback Mock HTTP Puller Tests (All 8 Vendor APIs + Pagination + Caps)
// =========================================================================

#[tokio::test]
async fn pull_splunk_bearer_pagination_and_correlation_filter() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/saved/searches"))
        .and(query_param("output_mode", "json"))
        .and(header("authorization", "Bearer splunk-jwt-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "paging": { "total": 2, "perPage": 100, "offset": 0 },
            "entry": [
                {
                    "name": "ES - Brute Force Access Behavior",
                    "id": "https://splunk/services/saved/searches/es_brute_force",
                    "acl": { "app": "SA-AccessProtection" },
                    "content": {
                        "search": "index=wineventlog EventCode=4625 | stats count by src_ip | where count > 5",
                        "description": "Detects brute force logons",
                        "disabled": false,
                        "action.notable": "1",
                        "action.notable.param.severity": "high"
                    }
                },
                {
                    "name": "Daily Capacity Report",
                    "id": "https://splunk/services/saved/searches/capacity_report",
                    "acl": { "app": "search" },
                    "content": {
                        "search": "index=_internal | stats count by host",
                        "disabled": false,
                        "action.notable": "0"
                    }
                }
            ]
        })))
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Splunk,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("splunk-jwt-token"),
        options: VendorPullOptions {
            correlation_only: true,
            ..Default::default()
        },
        max_rules: 50,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("splunk pull");
    assert_eq!(res.rules.len(), 1);
    assert_eq!(res.rules[0].name, "ES - Brute Force Access Behavior");
    assert_eq!(res.rules[0].severity.as_deref(), Some("high"));
}

#[tokio::test]
async fn pull_sentinel_arm_pagination_and_rejects_cross_origin_nextlink() {
    let server = MockServer::start().await;
    let base_path = "/subscriptions/sub-1/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/ws-prod/providers/Microsoft.SecurityInsights/alertRules";

    Mock::given(method("GET"))
        .and(path(base_path))
        .and(query_param("api-version", "2025-09-01"))
        .and(header("authorization", "Bearer az-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [
                {
                    "id": "/subscriptions/sub-1/.../alertRules/r1",
                    "name": "r1",
                    "kind": "Scheduled",
                    "properties": {
                        "displayName": "Failed Logon Burst",
                        "description": "Detects >5 failed logons",
                        "severity": "High",
                        "enabled": true,
                        "query": "SecurityEvent | where EventID == 4625 | summarize count() by IpAddress | where count_ > 5",
                        "tactics": ["CredentialAccess"],
                        "techniques": ["T1110"]
                    }
                }
            ],
            "nextLink": format!("{}{}?api-version=2025-09-01&skipToken=page2", server.uri(), base_path)
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(base_path))
        .and(query_param("skipToken", "page2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [
                {
                    "name": "r2",
                    "kind": "NRT",
                    "properties": {
                        "displayName": "Encoded PowerShell NRT",
                        "severity": "High",
                        "enabled": true,
                        "query": "DeviceProcessEvents | where FileName == \"powershell.exe\" and ProcessCommandLine contains \"-enc\""
                    }
                }
            ]
        })))
        .with_priority(1)
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Sentinel,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("az-token"),
        options: VendorPullOptions {
            subscription_id: Some("sub-1".into()),
            resource_group: Some("rg-sec".into()),
            workspace_name: Some("ws-prod".into()),
            ..Default::default()
        },
        max_rules: 50,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("sentinel pull");
    assert_eq!(res.rules.len(), 2);
    assert_eq!(res.rules[0].mitre_techniques, vec!["T1110"]);
    assert_eq!(res.rules[1].name, "Encoded PowerShell NRT");

    // Verify a malicious cross-origin nextLink is rejected!
    let evil_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(base_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [],
            "nextLink": "https://169.254.169.254/latest/meta-data/"
        })))
        .mount(&evil_server)
        .await;
    let evil_req = LivePullRequest {
        endpoint_url: Some(evil_server.uri()),
        ..req
    };
    assert!(matches!(
        pull_vendor_rules_with_policy(&evil_req, &PullNetworkPolicy::loopback_test_only()).await,
        Err(PullError::SsrfBlocked(_))
    ));
}

#[tokio::test]
async fn pull_chronicle_elastic_wazuh_datadog_sumo_and_qradar_mock_apis() {
    let policy = PullNetworkPolicy::loopback_test_only();

    // Chronicle
    let chron = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1alpha/projects/proj1/locations/us/instances/inst1/rules"))
        .and(query_param("view", "FULL"))
        .and(header("authorization", "Bearer gcp-tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rules": [{
                "name": "projects/proj1/locations/us/instances/inst1/rules/ru_123",
                "displayName": "Chronicle Encoded PowerShell",
                "text": "rule encoded_ps { events: $e.metadata.event_type = \"PROCESS_LAUNCH\" $e.target.process.command_line = /powershell.*-enc/ nocase condition: $e }",
                "severity": { "displayName": "High" },
                "liveRuleEnabled": true
            }]
        })))
        .mount(&chron)
        .await;
    let c_res = pull_vendor_rules_with_policy(
        &LivePullRequest {
            vendor: VendorKind::Chronicle,
            endpoint_url: Some(chron.uri()),
            credentials: PullCredentials::bearer("gcp-tok"),
            options: VendorPullOptions {
                project_id: Some("proj1".into()),
                location: Some("us".into()),
                instance_id: Some("inst1".into()),
                ..Default::default()
            },
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        },
        &policy,
    )
    .await
    .expect("chronicle pull");
    assert_eq!(c_res.rules.len(), 1);
    assert_eq!(c_res.rules[0].vendor_rule_id, "ru_123");

    // Elastic (with space + kbn-xsrf + ApiKey)
    let elastic = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/s/secops/api/detection_engine/rules/_find"))
        .and(header("kbn-xsrf", "true"))
        .and(header("authorization", "ApiKey el-key-b64"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total": 1,
            "page": 1,
            "per_page": 100,
            "data": [{
                "rule_id": "elastic-001",
                "name": "Elastic Certutil Download",
                "severity": "high",
                "enabled": true,
                "type": "query",
                "language": "kuery",
                "query": "process.name: \"certutil.exe\" and process.command_line: \"*urlcache*\""
            }]
        })))
        .mount(&elastic)
        .await;
    let e_res = pull_vendor_rules_with_policy(
        &LivePullRequest {
            vendor: VendorKind::Elastic,
            endpoint_url: Some(elastic.uri()),
            credentials: PullCredentials::api_key("el-key-b64"),
            options: VendorPullOptions { space_id: Some("secops".into()), ..Default::default() },
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        },
        &policy,
    )
    .await
    .expect("elastic pull");
    assert_eq!(e_res.rules.len(), 1);
    assert_eq!(e_res.rules[0].vendor_rule_id, "elastic-001");

    // Wazuh (2-step Basic -> JWT -> GET /rules)
    let wazuh = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/security/user/authenticate"))
        .and(query_param("raw", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_string("wazuh-jwt-900s"))
        .mount(&wazuh)
        .await;
    Mock::given(method("GET"))
        .and(path("/rules"))
        .and(header("authorization", "Bearer wazuh-jwt-900s"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "total_affected_items": 1,
                "affected_items": [{
                    "id": 5763,
                    "description": "sshd: brute force trying to get access to the system",
                    "level": 10,
                    "status": "enabled",
                    "groups": ["sshd", "authentication_failures"],
                    "mitre": { "id": ["T1110"], "tactic": ["Credential Access"] },
                    "details": { "match": "Failed password" }
                }]
            }
        })))
        .mount(&wazuh)
        .await;
    let w_res = pull_vendor_rules_with_policy(
        &LivePullRequest {
            vendor: VendorKind::Wazuh,
            endpoint_url: Some(wazuh.uri()),
            credentials: PullCredentials::basic("wazuh", "secret"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        },
        &policy,
    )
    .await
    .expect("wazuh pull");
    assert_eq!(w_res.rules.len(), 1);
    assert_eq!(w_res.rules[0].mitre_techniques, vec!["T1110"]);

    // Datadog Cloud SIEM
    let dd = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v2/security_monitoring/rules"))
        .and(header("dd-api-key", "dd-api"))
        .and(header("dd-application-key", "dd-app"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "meta": { "page": { "totalCount": 1, "size": 100, "number": 0 } },
            "data": [{
                "id": "dd-rule-1",
                "type": "security_rules",
                "attributes": {
                    "name": "Datadog IAM Access Key Created",
                    "isEnabled": true,
                    "queries": [{ "query": "@evt.name:CreateAccessKey", "groupByFields": ["@usr.name"] }],
                    "cases": [{ "status": "high", "condition": "a > 0" }],
                    "tags": ["technique:T1098"]
                }
            }]
        })))
        .mount(&dd)
        .await;
    let d_res = pull_vendor_rules_with_policy(
        &LivePullRequest {
            vendor: VendorKind::Datadog,
            endpoint_url: Some(dd.uri()),
            credentials: PullCredentials::datadog("dd-api", "dd-app"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        },
        &policy,
    )
    .await
    .expect("datadog pull");
    assert_eq!(d_res.rules.len(), 1);
    assert_eq!(d_res.rules[0].vendor_rule_id, "dd-rule-1");

    // Sumo Logic CSE
    let sumo = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/sec/v1/rules"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {
                "hasNextPage": false,
                "objects": [{
                    "id": "MATCH-S001",
                    "name": "Sumo Suspicious Login",
                    "enabled": true,
                    "severity": 7,
                    "ruleType": "THRESHOLD",
                    "limit": 5,
                    "groupByFields": ["srcDevice_ip"],
                    "expression": "success = false AND user_username = \"admin\""
                }]
            }
        })))
        .mount(&sumo)
        .await;
    let s_res = pull_vendor_rules_with_policy(
        &LivePullRequest {
            vendor: VendorKind::SumoLogic,
            endpoint_url: Some(sumo.uri()),
            credentials: PullCredentials::basic("access-id", "access-key"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        },
        &policy,
    )
    .await
    .expect("sumo pull");
    assert_eq!(s_res.rules.len(), 1);
    assert_eq!(s_res.rules[0].severity.as_deref(), Some("high"));

    // IBM QRadar (SEC + Version + Range)
    let qr = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/analytics/rules"))
        .and(header("sec", "qradar-sec-tok"))
        .and(header("version", "20.0"))
        .and(header("range", "items=0-49"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {
                "id": 10042,
                "identifier": "qr-uuid-1",
                "name": "QRadar Suspicious PowerShell",
                "type": "EVENT",
                "enabled": true,
                "aql": "SELECT sourceip, username FROM events WHERE \"CommandLine\" ILIKE '%-enc%'"
            }
        ])))
        .mount(&qr)
        .await;
    let q_res = pull_vendor_rules_with_policy(
        &LivePullRequest {
            vendor: VendorKind::Qradar,
            endpoint_url: Some(qr.uri()),
            credentials: PullCredentials::sec_token("qradar-sec-tok"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        },
        &policy,
    )
    .await
    .expect("qradar pull");
    assert_eq!(q_res.rules.len(), 1);
    assert_eq!(q_res.rules[0].vendor_rule_id, "qr-uuid-1");
}

#[tokio::test]
async fn response_size_cap_rejects_oversized_vendor_body() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/saved/searches"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(4096)))
        .mount(&server)
        .await;

    let tiny_cap = PullNetworkPolicy::loopback_test_with_limits(512, 5);
    let req = LivePullRequest {
        vendor: VendorKind::Splunk,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("tok"),
        options: VendorPullOptions::default(),
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    assert!(matches!(
        pull_vendor_rules_with_policy(&req, &tiny_cap).await,
        Err(PullError::ResponseTooLarge(_))
    ));
}

// =========================================================================
// 3. Signed `migrations.main` Skill Overlay Tests
// =========================================================================

#[test]
fn skill_overlay_merges_bundle_updates_cleanly_over_embedded_baseline() {
    let mut overlay = NanoDetectionSkill::embedded();
    overlay.version = "2026.12.99-channel".into();
    overlay.source_channel = "migrations.main".into();
    overlay
        .field_crosswalks
        .entry("splunk".into())
        .or_default()
        .insert("custom_vendor_actor".into(), "actor.user.name".into());

    let mut files = BTreeMap::new();
    files.insert(
        BUNDLE_SKILL_PATH.to_string(),
        serde_json::to_vec(&overlay).unwrap(),
    );

    let installed_ver = install_skill_overlay(&files).expect("install overlay");
    assert_eq!(installed_ver, "2026.12.99-channel");
    let active = current_skill();
    assert_eq!(active.version, "2026.12.99-channel");
    assert_eq!(
        active.map_vendor_field(VendorKind::Splunk, "custom_vendor_actor", Some(1007)).as_deref(),
        Some("actor.user.name")
    );
    reset_skill_to_embedded();
    assert_eq!(current_skill().version, EMBEDDED_SKILL_VERSION);
}

// =========================================================================
// 4. End-to-End 4-Gate Synthetic Proof Engine Tests (All Major Vendors)
// =========================================================================

#[tokio::test]
async fn proof_engine_verifies_splunk_spl_threshold_rule_end_to_end() {
    let pull = parse_pasted_rules(
        RuleFormat::Spl,
        "index=wineventlog sourcetype=WinEventLog:Security EventCode=4625 action=failure | stats count by src_ip | where count > 5",
        Some("Splunk Brute Force Logon"),
    )
    .expect("parse spl");

    let out = convert_and_prove_rule(&pull.rules[0], None).await;
    assert!(out.proof_bundle.gate1_compile.passed, "Gate 1 failed: {:?}", out.proof_bundle.gate1_compile);
    assert!(out.proof_bundle.gate2_positive.passed, "Gate 2 failed: {:?}", out.proof_bundle.gate2_positive);
    assert!(out.proof_bundle.gate3_negative.passed, "Gate 3 failed: {:?}", out.proof_bundle.gate3_negative);
    assert_eq!(out.classification, ConversionClassification::VerifiedExact);
    assert_eq!(out.detection_mode, "scheduled");
    assert!(out.converted_npl.contains("class_uid=3002"));
    assert!(out.converted_npl.contains("src_endpoint.ip"));
    assert!(!out.converted_npl.contains("src_ip"));
    assert!(out.required_ocsf_classes.contains(&3002));
    assert!(out.required_log_sources.contains(&"windows_security".to_string()));
    assert!(out.proof_bundle.gate2_positive.alert_preview.is_some());
    assert_eq!(out.proof_bundle.gate3_negative.false_positive_count, 0);
}

#[tokio::test]
async fn proof_engine_verifies_sentinel_kql_scheduled_rule_end_to_end() {
    let pull = parse_pasted_rules(
        RuleFormat::Kql,
        "SecurityEvent | where EventID == 4625 and TargetUserName != \"svc_scanner\" | summarize count() by IpAddress | where count_ >= 4",
        Some("Sentinel Brute Force KQL"),
    )
    .expect("parse kql");

    let out = convert_and_prove_rule(&pull.rules[0], None).await;
    assert!(out.proof_bundle.gate1_compile.passed, "{:?}", out.proof_bundle.gate1_compile);
    assert!(out.proof_bundle.gate2_positive.passed, "{:?}", out.proof_bundle.gate2_positive);
    assert!(out.proof_bundle.gate3_negative.passed, "{:?}", out.proof_bundle.gate3_negative);
    assert_eq!(out.classification, ConversionClassification::VerifiedExact);
    assert!(out.converted_npl.contains("user.name!=\"svc_scanner\""));
    assert!(out.converted_npl.contains("src_endpoint.ip"));
    assert!(out.required_ocsf_classes.contains(&3002));
}

#[tokio::test]
async fn proof_engine_verifies_chronicle_yaral_rule_end_to_end() {
    let yaral = r#"
rule suspicious_encoded_powershell {
  meta:
    description = "Detects encoded PowerShell command line execution"
    severity = "High"
    technique = "T1059.001"
  events:
    $e.metadata.event_type = "PROCESS_LAUNCH"
    $e.target.process.file.full_path = /powershell\.exe$/ nocase
    re.regex($e.target.process.command_line, `-enc|-encodedcommand`)
  condition:
    $e
}
"#;
    let pull = parse_pasted_rules(RuleFormat::Yaral, yaral, None).expect("parse yaral");
    let out = convert_and_prove_rule(&pull.rules[0], None).await;
    assert!(out.proof_bundle.gate1_compile.passed, "{:?}", out.proof_bundle.gate1_compile);
    assert!(out.proof_bundle.gate2_positive.passed, "{:?}", out.proof_bundle.gate2_positive);
    assert!(out.proof_bundle.gate3_negative.passed, "{:?}", out.proof_bundle.gate3_negative);
    assert_eq!(out.detection_mode, "real-time");
    assert!(out.converted_npl.contains("class_uid=1007"));
    assert!(out.converted_npl.contains("process.cmd_line"));
    assert!(out.mitre_techniques.contains(&"T1059.001".to_string()));
}

#[tokio::test]
async fn proof_engine_verifies_elastic_kql_and_eql_rules_end_to_end() {
    let elastic_json = serde_json::to_string(&json!([
        {
            "rule_id": "el-eql-1",
            "name": "Elastic EQL Suspicious Certutil",
            "severity": "high",
            "type": "eql",
            "language": "eql",
            "query": "process where process.name == \"certutil.exe\" and process.command_line : \"*urlcache*\""
        },
        {
            "rule_id": "el-thresh-2",
            "name": "Elastic Auth Brute Force",
            "severity": "high",
            "type": "threshold",
            "language": "kuery",
            "query": "event.code: \"4625\" and event.outcome: \"failure\"",
            "threshold": { "field": ["source.ip"], "value": 5 }
        }
    ]))
    .unwrap();

    let pull = parse_pasted_rules(RuleFormat::ElasticJson, &elastic_json, None).expect("parse elastic");
    assert_eq!(pull.rules.len(), 2);

    for rule in &pull.rules {
        let out = convert_and_prove_rule(rule, None).await;
        assert!(out.proof_bundle.gate1_compile.passed, "rule {}: {:?}", rule.name, out.proof_bundle.gate1_compile);
        assert!(out.proof_bundle.gate2_positive.passed, "rule {}: {:?}", rule.name, out.proof_bundle.gate2_positive);
        assert!(out.proof_bundle.gate3_negative.passed, "rule {}: {:?}", rule.name, out.proof_bundle.gate3_negative);
    }
}

#[tokio::test]
async fn proof_engine_verifies_wazuh_xml_custom_rule_with_frequency_and_if_sid_note() {
    let xml = r#"
<group name="local,sshd,">
  <rule id="100501" level="10" frequency="4" timeframe="60">
    <if_sid>5716</if_sid>
    <same_source_ip />
    <match>Failed password</match>
    <description>Multiple SSH authentication failures from same source IP</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>
</group>
"#;
    let pull = parse_pasted_rules(RuleFormat::WazuhXml, xml, None).expect("parse wazuh xml");
    assert_eq!(pull.rules.len(), 1);
    let out = convert_and_prove_rule(&pull.rules[0], None).await;
    assert!(out.proof_bundle.gate1_compile.passed, "{:?}", out.proof_bundle.gate1_compile);
    assert!(out.proof_bundle.gate2_positive.passed, "{:?}", out.proof_bundle.gate2_positive);
    assert!(out.proof_bundle.gate3_negative.passed, "{:?}", out.proof_bundle.gate3_negative);
    assert_eq!(out.classification, ConversionClassification::AdaptedWithNotes);
    assert!(out.adaptation_notes.iter().any(|n| n.contains("if_sid")));
    assert!(out.converted_npl.contains("| stats count by src_endpoint.ip | where count >= 4"));
    assert_eq!(out.mitre_techniques, vec!["T1110.001"]);
}

#[tokio::test]
async fn proof_engine_verifies_sigma_yaml_with_selection_and_not_filter() {
    let sigma = r#"
title: Suspicious PowerShell Encoded Command Execution
id: 6d3b2c4e-9f1a-4b2c-8e1a-1234567890ab
status: test
description: Detects PowerShell executing encoded commands excluding IT automation
level: high
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_cmd:
    CommandLine|contains:
      - '-enc'
      - '-EncodedCommand'
  filter_automation:
    User: 'svc_ansible'
  condition: selection_img and selection_cmd and not filter_automation
"#;
    let pull = parse_pasted_rules(RuleFormat::SigmaYaml, sigma, None).expect("parse sigma");
    assert_eq!(pull.rules.len(), 1);
    let out = convert_and_prove_rule(&pull.rules[0], None).await;
    assert!(out.proof_bundle.gate1_compile.passed, "{:?}", out.proof_bundle.gate1_compile);
    assert!(out.proof_bundle.gate2_positive.passed, "{:?}", out.proof_bundle.gate2_positive);
    assert!(out.proof_bundle.gate3_negative.passed, "{:?}", out.proof_bundle.gate3_negative);
    assert_eq!(out.classification, ConversionClassification::VerifiedExact);
    assert_eq!(out.detection_mode, "real-time");
    assert!(out.converted_npl.contains("class_uid=1007"));
    assert!(out.converted_npl.contains("process.file.path ENDSWITH"));
    assert!(out.converted_npl.contains("process.cmd_line CONTAINS"));
    assert!(out.converted_npl.contains("NOT"));
    assert!(out
        .proof_bundle
        .gate3_negative
        .fixtures
        .iter()
        .any(|f| f.label.contains("Allowlisted") && !f.actual_match));
    assert!(out.mitre_techniques.contains(&"T1059.001".to_string()));
}

// =========================================================================
// 5. Gate 1 Schema Catch + Gate 4 CEGIS Multi-Round Repair Tests
// =========================================================================

struct FlakyThenFixedLlm {
    calls: AtomicUsize,
}

#[async_trait]
impl RuleConversionLlm for FlakyThenFixedLlm {
    async fn complete(&self, _system_prompt: &str, user_prompt: &str) -> Result<String, String> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        if n == 0 {
            // Round 1: intentionally emit legacy UDM `src_ip`, wrong `actor.user.name` on 3002,
            // and a hallucinated column `fake.hallucinated_col`!
            Ok(json!({
                "converted_npl": "class_uid=3002 AND status_id=2 AND actor.user.name=\"admin\" AND src_ip=\"198.51.100.5\" AND fake.hallucinated_col=\"yes\"",
                "title": "Admin Failed Logon",
                "severity": "high"
            })
            .to_string())
        } else {
            // Confirm Gate 4 fed exact Gate 1 errors back into the repair prompt!
            assert!(
                user_prompt.contains("fake.hallucinated_col")
                    && user_prompt.contains("user.name")
                    && user_prompt.contains("src_ip"),
                "CEGIS prompt missing exact Gate 1 error trace: {user_prompt}"
            );
            Ok(json!({
                "converted_npl": "class_uid=3002 AND status_id=2 AND user.name=\"admin\" AND src_endpoint.ip=\"198.51.100.5\"",
                "title": "Admin Failed Logon",
                "severity": "high",
                "adaptation_notes": []
            })
            .to_string())
        }
    }

    fn label(&self) -> &str {
        "mock_cegis_llm"
    }
}

#[tokio::test]
async fn gate4_cegis_catches_hallucinated_fields_and_repairs_on_round_2() {
    let skill = NanoDetectionSkill::embedded();

    // Direct Gate 1 unit verification first:
    let bad_g1 = run_gate1_compile_check(
        "class_uid=3002 AND actor.user.name=\"admin\" AND src_ip=\"1.2.3.4\" AND bogus.col=\"x\"",
        &skill,
    );
    assert!(!bad_g1.passed);
    assert!(!bad_g1.legacy_udm_violations.is_empty());
    assert!(!bad_g1.unknown_fields.is_empty());
    assert!(!bad_g1.semantic_errors.is_empty());

    let rule = VendorRule {
        vendor: VendorKind::Splunk,
        format: RuleFormat::Spl,
        vendor_rule_id: "r-cegis-1".into(),
        name: "Admin Failed Logon".into(),
        description: Some("Detect failed admin login".into()),
        severity: Some("high".into()),
        enabled: true,
        raw_rule: "index=win EventCode=4625 user=admin src_ip=198.51.100.5".into(),
        metadata: json!({}),
        mitre_tactics: vec!["Credential Access".into()],
        mitre_techniques: vec!["T1110".into()],
        tags: vec![],
    };

    let mock_llm = FlakyThenFixedLlm {
        calls: AtomicUsize::new(0),
    };
    let out = convert_and_prove_rule_with_skill(&rule, &skill, Some(&mock_llm)).await;
    assert_eq!(out.proof_bundle.gate4_cegis.rounds_executed, 2);
    assert!(out.proof_bundle.gate4_cegis.repaired);
    assert!(!out.proof_bundle.gate4_cegis.history[0].gate1_passed);
    assert!(out.proof_bundle.gate4_cegis.history[1].gate1_passed);
    assert!(out.proof_bundle.gate2_positive.passed);
    assert!(out.proof_bundle.gate3_negative.passed);
    assert_eq!(out.classification, ConversionClassification::VerifiedExact);
    assert!(out.converted_npl.contains("user.name=\"admin\""));
    assert!(out.converted_npl.contains("src_endpoint.ip=\"198.51.100.5\""));
}

struct AlwaysBrokenLlm;

#[async_trait]
impl RuleConversionLlm for AlwaysBrokenLlm {
    async fn complete(&self, _system_prompt: &str, _user_prompt: &str) -> Result<String, String> {
        Ok(json!({
            "converted_npl": "class_uid=999999 AND ||| invalid syntax ===",
            "title": "Broken Rule"
        })
        .to_string())
    }
    fn label(&self) -> &str {
        "broken_llm"
    }
}

#[tokio::test]
async fn gate4_honestly_marks_unrepairable_rules_as_needs_review_after_3_rounds() {
    let skill = NanoDetectionSkill::embedded();
    let rule = VendorRule {
        vendor: VendorKind::Qradar,
        format: RuleFormat::QradarAql,
        vendor_rule_id: "broken-1".into(),
        name: "Opaque Proprietary Rule".into(),
        description: None,
        severity: Some("medium".into()),
        enabled: true,
        raw_rule: "".into(),
        metadata: json!({}),
        mitre_tactics: vec![],
        mitre_techniques: vec![],
        tags: vec![],
    };

    let out = convert_and_prove_rule_with_skill(&rule, &skill, Some(&AlwaysBrokenLlm)).await;
    assert_eq!(out.proof_bundle.gate4_cegis.rounds_executed, MAX_CEGIS_ROUNDS);
    assert!(!out.proof_bundle.gate1_compile.passed);
    assert_eq!(out.classification, ConversionClassification::NeedsReview);
}

#[tokio::test]
async fn vendor_region_and_site_allowlists_prevent_credential_exfiltration() {
    let strict = PullNetworkPolicy::production_strict();

    let bad_dd = LivePullRequest {
        vendor: VendorKind::Datadog,
        endpoint_url: None,
        credentials: PullCredentials::datadog("dd-api", "dd-app"),
        options: VendorPullOptions {
            datadog_site: Some("attacker.example.com".into()),
            ..Default::default()
        },
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    assert!(matches!(
        pull_vendor_rules_with_policy(&bad_dd, &strict).await,
        Err(PullError::InvalidRequest(_))
    ));

    let bad_sumo = LivePullRequest {
        vendor: VendorKind::SumoLogic,
        endpoint_url: None,
        credentials: PullCredentials::basic("id", "key"),
        options: VendorPullOptions {
            sumo_region: Some("evil.attacker".into()),
            ..Default::default()
        },
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    assert!(matches!(
        pull_vendor_rules_with_policy(&bad_sumo, &strict).await,
        Err(PullError::InvalidRequest(_))
    ));

    let bad_chron = LivePullRequest {
        vendor: VendorKind::Chronicle,
        endpoint_url: None,
        credentials: PullCredentials::bearer("tok"),
        options: VendorPullOptions {
            project_id: Some("p1".into()),
            location: Some("us.evil.com".into()),
            instance_id: Some("i1".into()),
            ..Default::default()
        },
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    assert!(matches!(
        pull_vendor_rules_with_policy(&bad_chron, &strict).await,
        Err(PullError::InvalidRequest(_))
    ));
}

// =========================================================================
// 6. Server-Side Paste Format Validation Regression Tests
// =========================================================================

#[test]
fn paste_parsers_reject_gibberish_csdddsd_across_all_nine_vendor_formats() {
    // Regression test for P0 bug: `csdddsd` previously parsed as a valid Sigma YAML
    // scalar, passed verification as "Adapted, 88% conf", and was offered for import.
    let sigma_err = parse_pasted_rules(RuleFormat::SigmaYaml, "csdddsd", None)
        .expect_err("Sigma YAML parser MUST reject plain scalar gibberish `csdddsd`");
    assert!(
        matches!(sigma_err, PullError::ParseError(ref m) if m.contains("title") && m.contains("detection")),
        "expected Sigma ParseError mentioning title & detection, got {sigma_err:?}"
    );

    // Sigma YAML mapping missing `detection` or `title` must also fail before conversion.
    assert!(matches!(
        parse_pasted_rules(RuleFormat::SigmaYaml, "title: Missing Detection Only\nlevel: high\n", None),
        Err(PullError::ParseError(_))
    ));
    assert!(matches!(
        parse_pasted_rules(RuleFormat::SigmaYaml, "detection:\n  selection:\n    EventID: 4625\n  condition: selection\n", None),
        Err(PullError::ParseError(_))
    ));
    assert!(matches!(
        parse_pasted_rules(RuleFormat::SigmaYaml, "title: Empty Detection\ndetection: {}\n", None),
        Err(PullError::ParseError(_))
    ));

    // All 9 supported vendor paste formats MUST reject `csdddsd` server-side!
    let all_formats = [
        RuleFormat::SigmaYaml,
        RuleFormat::Spl,
        RuleFormat::Kql,
        RuleFormat::Yaral,
        RuleFormat::ElasticJson,
        RuleFormat::WazuhXml,
        RuleFormat::DatadogJson,
        RuleFormat::SumoJson,
        RuleFormat::QradarAql,
    ];
    for fmt in all_formats {
        let err = parse_pasted_rules(fmt, "csdddsd", None)
            .expect_err(&format!("format {fmt:?} MUST reject gibberish `csdddsd`"));
        assert!(
            matches!(err, PullError::ParseError(_)),
            "expected ParseError for {fmt:?} on `csdddsd`, got {err:?}"
        );
    }

    // YARA-L missing `events:` or `condition:` must be rejected.
    assert!(matches!(
        parse_pasted_rules(RuleFormat::Yaral, "rule empty_rule { meta: author = \"x\" }", None),
        Err(PullError::ParseError(_))
    ));

    // JSON formats with empty objects `{}` must be rejected.
    for json_fmt in [
        RuleFormat::ElasticJson,
        RuleFormat::DatadogJson,
        RuleFormat::SumoJson,
        RuleFormat::WazuhXml,
        RuleFormat::Kql,
    ] {
        assert!(
            matches!(
                parse_pasted_rules(json_fmt, "{}", None),
                Err(PullError::ParseError(_))
            ),
            "format {json_fmt:?} must reject empty JSON object"
        );
    }
}

#[test]
fn paste_parsers_accept_valid_multidoc_and_vendor_rules() {
    // Multi-document SPL separated by `---`
    let spl = "index=wineventlog EventCode=4625 | stats count by src_ip | where count > 5\n---\n| tstats count from datamodel=Authentication where Authentication.action=failure by Authentication.src";
    let parsed_spl = parse_pasted_rules(RuleFormat::Spl, spl, None).expect("valid multi-doc SPL");
    assert_eq!(parsed_spl.rules.len(), 2);

    // Valid QRadar AQL
    let aql = "SELECT sourceip, COUNT(*) AS c FROM events WHERE eventid = '4625' GROUP BY sourceip HAVING COUNT(*) >= 5";
    let parsed_aql = parse_pasted_rules(RuleFormat::QradarAql, aql, None).expect("valid AQL");
    assert_eq!(parsed_aql.rules.len(), 1);

    // Valid KQL with `let` statement
    let kql = "let threshold = 5;\nSecurityEvent | where EventID == 4625 | summarize count() by IpAddress | where count_ > threshold";
    let parsed_kql = parse_pasted_rules(RuleFormat::Kql, kql, None).expect("valid KQL");
    assert_eq!(parsed_kql.rules.len(), 1);
}

#[tokio::test]
async fn sigma_attack_tactic_names_normalize_to_canonical_ta_ids_for_rule_import() {
    let sigma = r#"
title: Suspicious PowerShell Encoded Command Execution
id: 6d3b2c4e-9f1a-4b2c-8e1a-1234567890ab
status: test
description: Detects PowerShell executing encoded commands
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_cmd:
    CommandLine|contains:
      - '-enc'
      - '-EncodedCommand'
  condition: selection_img and selection_cmd
tags:
  - attack.execution
  - attack.defense_evasion
  - attack.t1059.001
  - attack.g0007
"#;
    let pulled = parse_pasted_rules(RuleFormat::SigmaYaml, sigma, None)
        .expect("Sigma PowerShell rule must parse");
    assert_eq!(pulled.rules.len(), 1);
    assert_eq!(pulled.rules[0].mitre_tactics, vec!["TA0002", "TA0005"]);
    assert_eq!(pulled.rules[0].mitre_techniques, vec!["T1059.001"]);

    let outcome = convert_and_prove_rule(&pulled.rules[0], None).await;
    assert_eq!(outcome.mitre_tactics, vec!["TA0002", "TA0005"]);
    assert_eq!(outcome.mitre_techniques, vec!["T1059.001"]);

    // Verify canonicalization across Sentinel/Elastic CamelCase names, slugs, and orphan checks.
    assert_eq!(
        crate::normalize_mitre_mappings_for_rule_write(
            &["Execution".into(), "CredentialAccess".into(), "command_and_control".into(), "TA0008".into(), "bogus".into()],
            &["t1059.001".into(), "attack.t1003".into(), "S0001".into()],
        ),
        (
            vec!["TA0002".into(), "TA0006".into(), "TA0008".into(), "TA0011".into()],
            vec!["T1003".into(), "T1059.001".into()],
        )
    );
    // Incomplete (only tactic, no technique) clears both to satisfy detection_rules_mitre_mapping_check.
    assert_eq!(
        crate::normalize_mitre_mappings_for_rule_write(&["execution".into()], &[]),
        (Vec::<String>::new(), Vec::<String>::new())
    );
}

// ---------------------------------------------------------------------------
// NAN-6307: small rules must not expand to huge text
// ---------------------------------------------------------------------------

fn assert_yaml_refused(yaml: &str) {
    let start = std::time::Instant::now();
    let err = parse_pasted_rules(RuleFormat::SigmaYaml, yaml, None).expect_err("aliases must be refused");
    assert!(matches!(err, PullError::ParseError(ref m) if m.contains("anchors")), "{err:?}\n{yaml}");
    assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
}

/// f081: a quoted scalar over several lines, or an apostrophe in plain text,
/// hid the anchors after it from the scan.
#[test]
fn sigma_yaml_aliases_cannot_hide_behind_quotes() {
    let tail = "title: x\ndetection:\n  a: ";
    for decoy in [
        // The closing quote was read as an opening one.
        "d: \"two\n  lines\", z: ",
        "d: 'two\n  lines'\n",
        "d: it's\n",
        "d: x\n  \"\n",
        "d: x - \"\n",
        "d: x, \"\n",
        "d: x\n  - \"\n",
        "d: x\n  - '\n",
        "d: b:\"\n",
        "d: !!str \"\n  x\"\n",
        "d: \"a\\\n  \\\" b\"\n",
    ] {
        // Enough repetition that each expands well past its own text.
        let big = "lol".repeat(400);
        let bomb = format!("{decoy}{tail}&a [{big}]\n  b: &b [*a,*a,*a,*a,*a,*a,*a,*a]\n  c: [*b,*b,*b,*b,*b,*b]\n");
        if serde_yaml::from_str::<serde_yaml::Value>(&bomb).is_ok() {
            assert_yaml_refused(&bomb);
        }
    }
    // Everything after the closing quote of a multi-line scalar, or after an
    // apostrophe, was read as quoted text: anchors and aliases included.
    let bomb = format!(
        "&a [{}], &b [*a,*a,*a,*a,*a,*a,*a,*a,*a], &c [*b,*b,*b,*b,*b,*b,*b,*b,*b], [*c,*c,*c,*c,*c,*c,*c,*c,*c]",
        "lol,".repeat(100)
    );
    for hidden in [
        format!("title: x\nd: [\"p\n  q\", {bomb}]\n"),
        format!("title: x\nd: ['p\n  q', {bomb}]\n"),
        format!("title: x\nd: [it's, {bomb}]\n"),
        format!("title: x\nd: {{k: \"p\n  q\", z: [{bomb}]}}\n"),
    ] {
        serde_yaml::from_str::<serde_yaml::Value>(&hidden).expect("the bomb is valid YAML");
        assert_yaml_refused(&hidden);
    }
    // The aliases on the closing line of a multi-line quoted scalar.
    let big = "lol".repeat(4000);
    assert_yaml_refused(&format!(
        "title: x\nk: &a {big}\nl: [\"p\n q\", *a, *a, *a, *a, \"r\n s\", *a, *a]\n"
    ));
    assert_yaml_refused("title: x\nd: \"one\n  two\"\na: &a [1]\nb: *a\n");
}

#[test]
fn ordinary_multi_line_sigma_text_still_parses() {
    let yaml = r#"
title: Don't trust it's name
id: 11111111-2222-3333-4444-555555555555
description: "Detects a wildcard
  *star and an &ampersand in quoted text
  over several lines"
falsepositives:
  - 'Admin''s scripts
    *often do this'
logsource: {category: "process_creation", product: 'windows'}
detection:
  selection:
    Image|endswith: ['*\a.exe', "*\\b.exe"]
    CommandLine: '*'
  condition: selection
level: high
"#;
    let parsed = parse_pasted_rules(RuleFormat::SigmaYaml, yaml, None).expect("must parse");
    assert_eq!(parsed.rules.len(), 1);
}

fn vendor_rule(vendor: VendorKind, format: RuleFormat, raw_rule: String) -> VendorRule {
    let mut rule = parse_pasted_rules(
        RuleFormat::SigmaYaml,
        "title: t\nlogsource: {category: process_creation}\ndetection: {selection: {Image: a}, condition: selection}\n",
        None,
    )
    .unwrap()
    .rules
    .remove(0);
    rule.vendor = vendor;
    rule.format = format;
    rule.raw_rule = raw_rule;
    rule.metadata = json!({});
    rule
}

async fn assert_not_converted(rule: &VendorRule) {
    let start = std::time::Instant::now();
    let out = super::proof_engine::convert_and_prove_rule(rule, None).await;
    assert_eq!(out.classification, ConversionClassification::NeedsReview);
    let report = serde_json::to_string(&out).unwrap();
    assert!(report.contains("expand to too much text"), "{}", &report[..report.len().min(2000)]);
    assert!(start.elapsed() < std::time::Duration::from_secs(10), "{:?}", start.elapsed());
}

/// f005: each block's text was searched for the next block's name.
#[tokio::test]
async fn sigma_blocks_do_not_expand_into_each_other() {
    let mut blocks = String::new();
    for i in 0..40 {
        blocks.push_str(&format!("  s{i:02}:\n    CommandLine: 's{0:02} s{0:02}'\n", i + 1));
    }
    let raw = format!(
        "title: t\nlogsource:\n  category: process_creation\ndetection:\n{blocks}  condition: s00 or s01\n"
    );
    let rule = vendor_rule(VendorKind::Sigma, RuleFormat::SigmaYaml, raw);
    let out = super::proof_engine::convert_and_prove_rule(&rule, None).await;
    let report = serde_json::to_string(&out).unwrap();
    assert!(report.contains("s01 s01") && report.contains("s02 s02"), "{}", &report[..report.len().min(2000)]);
    assert!(report.len() < 200_000, "{}", report.len());
}

/// One block used very many times is refused, not written out.
#[tokio::test]
async fn sigma_condition_that_repeats_a_block_is_refused() {
    let raw = format!(
        "title: t\nlogsource:\n  category: process_creation\ndetection:\n  s:\n    CommandLine: '{}'\n  condition: {}\n",
        "x".repeat(50_000),
        vec!["s"; 5_000].join(" or ")
    );
    assert_not_converted(&vendor_rule(VendorKind::Sigma, RuleFormat::SigmaYaml, raw)).await;
}

/// f026: `let a1 = a0 a0; let a2 = a1 a1; …`
#[tokio::test]
async fn kql_let_chains_are_refused_not_expanded() {
    // Names were replaced in alphabetical order, so the descending chain is
    // the one that used to grow. Neither may.
    for name in [|i: usize| 99 - i, |i: usize| i] {
        let mut raw = format!("let a{:02} = \"x\";\n", name(0));
        for i in 1..60 {
            raw.push_str(&format!("let a{:02} = a{1:02} + a{1:02};\n", name(i), name(i - 1)));
        }
        raw.push_str(&format!("SecurityEvent\n| where Account == a{:02}\n", name(59)));
        assert_not_converted(&vendor_rule(VendorKind::Sentinel, RuleFormat::Kql, raw)).await;
    }
}

#[tokio::test]
async fn ordinary_kql_lets_still_convert() {
    let raw = "let base = 5;\nlet zlimit = base;\nlet names = dynamic([\"alice\", \"zoé\"]);\n\
               SecurityEvent\n| where EventID == 4625\n| where Account in (names)\n\
               | summarize count_ = count() by Account\n| where count_ > zlimit\n";
    let rule = vendor_rule(VendorKind::Sentinel, RuleFormat::Kql, raw.into());
    let out = super::proof_engine::convert_and_prove_rule(&rule, None).await;
    let report = serde_json::to_string(&out).unwrap();
    assert!(report.contains("| where count > 5"), "{report}");
    assert!(report.contains("alice") && report.contains("zoé"), "{report}");
    assert!(!report.contains("too much text"), "{report}");
}

/// f025: the sample event was as long as the rule's own threshold.
#[tokio::test]
async fn a_huge_length_threshold_does_not_size_the_sample() {
    for limit in ["9000000000", "18446744073709551615", "1e300"] {
        let raw = format!("index=main sourcetype=sysmon | eval n=len(CommandLine) | where n > {limit}");
        let rule = vendor_rule(VendorKind::Splunk, RuleFormat::Spl, raw);
        let start = std::time::Instant::now();
        let out = super::proof_engine::convert_and_prove_rule(&rule, None).await;
        assert!(serde_json::to_string(&out).unwrap().len() < 1_000_000);
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }
}

/// None of these holds an alias; each was refused as if it did.
#[test]
fn sigma_text_with_stars_in_quotes_is_not_an_alias() {
    for (field, detection) in [
        ("d: x", "Image|endswith: ['\\a.exe', 'foo\n      *\\b.exe']"),
        ("description: Detects \"powershell *enc\n  commands\"", "Image: 'a'"),
        ("description: it's 5 *stars and R&D &more", "Image: 'a'"),
        ("description: >\n  see *this\n  &that", "Image: [\"*a\", '*b']"),
        ("x: &unused 1", "Image: '&unused *unused'"),
    ] {
        let yaml = format!(
            "title: t\n{field} # a *comment\nlogsource: {{category: process_creation, product: windows}}\n\
             detection:\n  selection:\n    {detection}\n  condition: selection\n"
        );
        let value: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap_or_else(|e| panic!("{e}\n{yaml}"));
        assert!(value.is_mapping());
        parse_pasted_rules(RuleFormat::SigmaYaml, &yaml, None).unwrap_or_else(|e| panic!("{e:?}\n{yaml}"));
    }
    // One small alias is still refused with a clear message.
    assert_yaml_refused("title: t\na: &n 1\nb: [*n]\n");
    assert_yaml_refused("title: t\na: &x0 1\nb: *x0\n");
}

/// A harmless `*foo` in the text, and a bomb whose names have characters
/// beyond letters and digits. The answer must come from a bounded read.
#[test]
fn an_alias_bomb_with_unusual_names_is_refused_quickly() {
    for name in [".", "@", "é", ":", "a.", "!", "日", "*", "x", "-", "_"] {
        let mut bomb = format!("title: \"*foo\"\nk0: &{name}0 [{}]\n", vec!["lol"; 9].join(","));
        for level in 1..10 {
            // The space keeps `*:0` apart from the comma.
            let items = vec![format!("*{name}{} ", level - 1); 9].join(",");
            bomb.push_str(&format!("k{level}: &{name}{level} [{items}]\n"));
        }
        let start = std::time::Instant::now();
        let valid = serde_yaml::Deserializer::from_str(&bomb)
            .all(|d| <serde::de::IgnoredAny as serde::Deserialize>::deserialize(d).is_ok());
        if valid {
            assert_yaml_refused(&bomb);
        } else {
            // The parser takes no such name, so nothing can expand.
            parse_pasted_rules(RuleFormat::SigmaYaml, &bomb, None).expect_err("not valid YAML");
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(2), "{name}: {:?}", start.elapsed());
    }
}

/// The document reader repeats a syntax error forever.
#[test]
fn malformed_yaml_is_an_error_not_a_hang() {
    for yaml in ["a: [[*nope, 1]]\nb: 2\n", "title: [x\n", "a: *b c\n  d: ]\n", "\"open\n", "title: x\n---\n]\n---\ntitle: y\n", "a:\n\t- *x\n", "%\n"] {
        let start = std::time::Instant::now();
        let _ = parse_pasted_rules(RuleFormat::SigmaYaml, yaml, None);
        crate::pullers::contains_yaml_anchor_or_alias(yaml);
        assert!(start.elapsed() < std::time::Duration::from_secs(2), "{yaml}");
    }
}

/// No YAML file in this repository uses an alias unless the parser says so.
#[test]
fn repository_yaml_files_are_read_as_the_parser_reads_them() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let (mut dirs, mut checked) = (vec![root.join("deploy"), root.join("clickhouse"), root.join(".github")], 0);
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "yml" || e == "yaml") {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                // Files with no `&name` cannot hold a valid alias.
                let could_alias = text.split('&').skip(1).any(|t| t.starts_with(|c: char| c.is_alphanumeric()));
                if serde_yaml::from_str::<serde_yaml::Value>(&text).is_ok() && !could_alias {
                    assert!(!crate::pullers::contains_yaml_anchor_or_alias(&text), "{}", path.display());
                    checked += 1;
                }
            }
        }
    }
    // The open-core mirror has fewer of these directories.
    println!("checked {checked} files");
}

#[tokio::test]
async fn kql_scalar_lets_reach_into_dynamic_lists() {
    let raw = "let admin = \"administrator\";\nlet targets = dynamic([admin, \"root\"]);\n\
               SecurityEvent\n| where Account in (targets)\n";
    let rule = vendor_rule(VendorKind::Sentinel, RuleFormat::Kql, raw.into());
    let report = serde_json::to_string(&convert_and_prove_rule(&rule, None).await).unwrap();
    assert!(report.contains(r#"user.name IN (\"administrator\", \"root\")"#), "{report}");
}
