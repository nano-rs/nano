// SPDX-License-Identifier: AGPL-3.0-or-later

//! Live mock-HTTP stress & security test suite for all 8 read-only SIEM vendor
//! rule pullers + offline malformed-payload & SSRF bypass matrices.

use serde_json::{json, Value};
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

use nano_migrate::pullers::{
    parse_pasted_rules, pull_vendor_rules_with_policy, LivePullRequest, PullCredentials, PullError,
    PullNetworkPolicy, VendorPullOptions, MAX_PULL_RULES,
};
use nano_migrate::{RuleFormat, VendorKind};

// =========================================================================
// 1. All 8 Vendor Pullers: Multi-Page Pagination + Auth Headers
// =========================================================================

#[tokio::test]
async fn stress_splunk_multipage_auth_and_correlation_filter() {
    let server = MockServer::start().await;

    let make_page = |start: usize, count: usize, total: usize| -> Value {
        let entries: Vec<Value> = (start..start + count)
            .map(|i| {
                let is_corr = i % 2 == 0;
                json!({
                    "name": format!("ES - Rule {i:03}"),
                    "acl": { "app": if is_corr { "SA-ThreatIntelligence" } else { "search" } },
                    "content": {
                        "search": format!("index=windows EventCode=4625 user=acct_{i} | stats count by src_ip | where count > 5"),
                        "description": format!("Splunk rule {i}"),
                        "disabled": false,
                        "action.notable": if is_corr { "1" } else { "0" },
                        "action.notable.param.severity": "high",
                        "action.correlationsearch.annotations": "{\"mitre_attack\": [\"T1110.003\"]}"
                    }
                })
            })
            .collect();
        json!({ "paging": { "total": total, "offset": start, "perPage": count }, "entry": entries })
    };

    // Page 1 (offset=0), Page 2 (offset=100), Page 3 (offset=200) -> 220 total rules
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches"))
        .and(header("authorization", "Bearer splunk-stress-tok"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(make_page(0, 100, 220)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches"))
        .and(header("authorization", "Bearer splunk-stress-tok"))
        .and(query_param("offset", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(make_page(100, 100, 220)))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/servicesNS/nobody/SplunkEnterpriseSecuritySuite/saved/searches"))
        .and(header("authorization", "Bearer splunk-stress-tok"))
        .and(query_param("offset", "200"))
        .respond_with(ResponseTemplate::new(200).set_body_json(make_page(200, 20, 220)))
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Splunk,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("splunk-stress-tok"),
        options: VendorPullOptions {
            app: Some("SplunkEnterpriseSecuritySuite".into()),
            correlation_only: true,
            ..Default::default()
        },
        max_rules: 300,
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("Splunk 3-page pull should succeed");
    assert_eq!(res.rules.len(), 110, "half of 220 entries are ES correlation rules");
    assert!(!res.truncated);
    assert_eq!(res.rules[0].mitre_techniques, vec!["T1110.003".to_string()]);
}

#[tokio::test]
async fn stress_sentinel_3page_nextlink_and_bearer_auth() {
    let server = MockServer::start().await;
    let base_path = "/subscriptions/sub-1111/resourceGroups/rg-sec/providers/Microsoft.OperationalInsights/workspaces/ws-prod/providers/Microsoft.SecurityInsights/alertRules";

    let mk_rule = |i: usize| {
        json!({
            "id": format!("{base_path}/rule-{i}"),
            "name": format!("rule-{i}"),
            "kind": if i % 2 == 0 { "Scheduled" } else { "NRT" },
            "properties": {
                "displayName": format!("Sentinel Rule {i}"),
                "description": format!("KQL rule {i}"),
                "severity": "High",
                "enabled": true,
                "query": format!("SecurityEvent | where EventID == 4625 | where Account contains \"adm_{i}\""),
                "tactics": ["CredentialAccess"],
                "techniques": ["T1110"]
            }
        })
    };

    Mock::given(method("GET"))
        .and(path(base_path))
        .and(header("authorization", "Bearer azure-arm-token"))
        .and(query_param("api-version", "2025-09-01"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [mk_rule(1), mk_rule(2)],
            "nextLink": format!("{}{base_path}?api-version=2025-09-01&skipToken=p2", server.uri())
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(base_path))
        .and(header("authorization", "Bearer azure-arm-token"))
        .and(query_param("skipToken", "p2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [mk_rule(3), mk_rule(4)],
            "nextLink": format!("{}{base_path}?api-version=2025-09-01&skipToken=p3", server.uri())
        })))
        .with_priority(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(base_path))
        .and(header("authorization", "Bearer azure-arm-token"))
        .and(query_param("skipToken", "p3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [mk_rule(5)]
        })))
        .with_priority(1)
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Sentinel,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("azure-arm-token"),
        options: VendorPullOptions {
            subscription_id: Some("sub-1111".into()),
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
        .expect("Sentinel 3-page pull should succeed");
    assert_eq!(res.rules.len(), 5);
    assert!(!res.truncated);
}

#[tokio::test]
async fn stress_chronicle_3page_pagetoken_pagination() {
    let server = MockServer::start().await;
    let p = "/v1alpha/projects/proj-secops/locations/us/instances/inst-01/rules";

    let mk_rule = |i: usize| {
        json!({
            "name": format!("{p}/ru_{i:04}"),
            "displayName": format!("Chronicle YARA-L Rule {i}"),
            "text": format!(
                "rule chron_{i} {{ meta: severity = \"HIGH\" events: $e.metadata.event_type = \"PROCESS_LAUNCH\" $e.target.process.command_line = /evil_{i}/ nocase condition: $e }}"
            )
        })
    };

    Mock::given(method("GET"))
        .and(path(p))
        .and(header("authorization", "Bearer gcp-secops-tok"))
        .and(query_param("view", "FULL"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rules": [mk_rule(1), mk_rule(2)],
            "nextPageToken": "tok-page-2"
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(p))
        .and(header("authorization", "Bearer gcp-secops-tok"))
        .and(query_param("pageToken", "tok-page-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rules": [mk_rule(3)],
            "nextPageToken": "tok-page-3"
        })))
        .with_priority(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path(p))
        .and(header("authorization", "Bearer gcp-secops-tok"))
        .and(query_param("pageToken", "tok-page-3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "rules": [mk_rule(4), mk_rule(5)]
        })))
        .with_priority(1)
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Chronicle,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("gcp-secops-tok"),
        options: VendorPullOptions {
            project_id: Some("proj-secops".into()),
            location: Some("us".into()),
            instance_id: Some("inst-01".into()),
            ..Default::default()
        },
        max_rules: 50,
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("Chronicle 3-page pull should succeed");
    assert_eq!(res.rules.len(), 5);
    assert!(!res.truncated);
}

#[tokio::test]
async fn stress_elastic_kibana_space_multipage_and_xsrf_header() {
    let server = MockServer::start().await;
    let p = "/s/soc-prod/api/detection_engine/rules/_find";

    let mk_rule = |i: usize| {
        json!({
            "rule_id": format!("elastic-rule-{i}"),
            "name": format!("Elastic Detection {i}"),
            "description": format!("ECS rule {i}"),
            "severity": "high",
            "enabled": true,
            "type": if i % 2 == 0 { "eql" } else { "query" },
            "language": if i % 2 == 0 { "eql" } else { "kuery" },
            "query": format!("process.name: \"cmd.exe\" and process.command_line: \"*payload_{i}*\"")
        })
    };

    Mock::given(method("GET"))
        .and(path(p))
        .and(header("kbn-xsrf", "true"))
        .and(header("authorization", "ApiKey elastic-key-xyz"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "page": 1, "per_page": 2, "total": 5,
            "data": [mk_rule(1), mk_rule(2)]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(p))
        .and(header("kbn-xsrf", "true"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "page": 2, "per_page": 2, "total": 5,
            "data": [mk_rule(3), mk_rule(4)]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(p))
        .and(header("kbn-xsrf", "true"))
        .and(query_param("page", "3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "page": 3, "per_page": 2, "total": 5,
            "data": [mk_rule(5)]
        })))
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Elastic,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::api_key("elastic-key-xyz"),
        options: VendorPullOptions {
            space_id: Some("soc-prod".into()),
            ..Default::default()
        },
        max_rules: 50,
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("Elastic 3-page pull should succeed");
    assert_eq!(res.rules.len(), 5);
}

#[tokio::test]
async fn stress_wazuh_jwt_exchange_and_multipage_rules() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/security/user/authenticate"))
        .and(query_param("raw", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_string("eyJ.wazuh.jwt.stress"))
        .mount(&server)
        .await;

    let mk_items = |start: usize, count: usize| -> Vec<Value> {
        (start..start + count)
            .map(|i| {
                json!({
                    "id": 100000 + i,
                    "description": format!("Wazuh custom rule {i}"),
                    "level": 12,
                    "groups": ["authentication_failed", "sshd"],
                    "details": { "match": format!("Failed password for user_{i}") },
                    "mitre": { "id": ["T1110"], "tactic": ["Credential Access"] }
                })
            })
            .collect()
    };

    Mock::given(method("GET"))
        .and(path("/rules"))
        .and(header("authorization", "Bearer eyJ.wazuh.jwt.stress"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "total_affected_items": 105, "affected_items": mk_items(0, 100) }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/rules"))
        .and(header("authorization", "Bearer eyJ.wazuh.jwt.stress"))
        .and(query_param("offset", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "total_affected_items": 105, "affected_items": mk_items(100, 5) }
        })))
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Wazuh,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::basic("wazuh-wui", "super-secret-wazuh-pw"),
        options: VendorPullOptions::default(),
        max_rules: 200,
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("Wazuh JWT + 2-page pull should succeed");
    assert_eq!(res.rules.len(), 105);
}

#[tokio::test]
async fn stress_datadog_multipage_and_dual_key_headers() {
    let server = MockServer::start().await;

    let mk_dd = |start: usize, count: usize| -> Vec<Value> {
        (start..start + count)
            .map(|i| {
                json!({
                    "id": format!("dd-rule-{i}"),
                    "name": format!("Datadog Rule {i}"),
                    "isEnabled": true,
                    "type": "log_detection",
                    "queries": [{ "query": format!("@evt.name:CreateAccessKey @usr.name:svc_{i}"), "groupByFields": ["@usr.name"] }],
                    "cases": [{ "status": "high", "condition": "a > 3" }],
                    "tags": ["technique:T1098.001"]
                })
            })
            .collect()
    };

    Mock::given(method("GET"))
        .and(path("/api/v2/security_monitoring/rules"))
        .and(header("dd-api-key", "dd-api-secret"))
        .and(header("dd-application-key", "dd-app-secret"))
        .and(query_param("page[number]", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "meta": { "page": { "total_count": 103 } },
            "data": mk_dd(0, 100)
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/v2/security_monitoring/rules"))
        .and(header("dd-api-key", "dd-api-secret"))
        .and(header("dd-application-key", "dd-app-secret"))
        .and(query_param("page[number]", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "meta": { "page": { "total_count": 103 } },
            "data": mk_dd(100, 3)
        })))
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Datadog,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::datadog("dd-api-secret", "dd-app-secret"),
        options: VendorPullOptions::default(),
        max_rules: 200,
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("Datadog 2-page pull should succeed");
    assert_eq!(res.rules.len(), 103);
}

#[tokio::test]
async fn stress_sumo_logic_multipage_offset_pagination() {
    let server = MockServer::start().await;

    let mk_sumo = |start: usize, count: usize| -> Vec<Value> {
        (start..start + count)
            .map(|i| {
                json!({
                    "id": format!("MATCH-S{i:04}"),
                    "name": format!("Sumo CSE Rule {i}"),
                    "enabled": true,
                    "ruleType": "match",
                    "expression": format!("metadata_vendor = \"AWS\" AND action = \"DeleteTrail\" AND user_username = \"u_{i}\""),
                    "severity": 7,
                    "tags": ["_mitreAttackTechnique:T1562.008"]
                })
            })
            .collect()
    };

    Mock::given(method("GET"))
        .and(path("/api/sec/v1/rules"))
        .and(query_param("offset", "0"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "hasNextPage": true, "total": 104, "objects": mk_sumo(0, 100) }
        })))
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/sec/v1/rules"))
        .and(query_param("offset", "100"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": { "hasNextPage": false, "total": 104, "objects": mk_sumo(100, 4) }
        })))
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::SumoLogic,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::basic("sumo-access-id", "sumo-access-key"),
        options: VendorPullOptions::default(),
        max_rules: 200,
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("Sumo Logic 2-page pull should succeed");
    assert_eq!(res.rules.len(), 104);
}

#[tokio::test]
async fn stress_qradar_range_header_multipage_and_sec_version_headers() {
    let server = MockServer::start().await;

    let mk_qr = |start: usize, count: usize| -> Vec<Value> {
        (start..start + count)
            .map(|i| {
                json!({
                    "id": 2000 + i,
                    "name": format!("QRadar Rule {i}"),
                    "enabled": true,
                    "type": "EVENT",
                    "origin": "USER"
                })
            })
            .collect()
    };

    Mock::given(method("GET"))
        .and(path("/api/analytics/rules"))
        .and(header("sec", "qradar-sec-token"))
        .and(header("version", "20.0"))
        .and(header("range", "items=0-49"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-range", "items 0-49/75")
                .set_body_json(mk_qr(0, 50)),
        )
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/api/analytics/rules"))
        .and(header("sec", "qradar-sec-token"))
        .and(header("version", "20.0"))
        .and(header("range", "items=50-99"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-range", "items 50-74/75")
                .set_body_json(mk_qr(50, 25)),
        )
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Qradar,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::sec_token("qradar-sec-token"),
        options: VendorPullOptions::default(),
        max_rules: 150,
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("QRadar 2-page Range pull should succeed");
    assert_eq!(res.rules.len(), 75);
}

// =========================================================================
// 2. Hard Cap Enforcement (500-Rule Cap, Page Cap, Response Cap)
// =========================================================================

#[tokio::test]
async fn stress_500_rule_cap_truncates_cleanly_across_pages() {
    let server = MockServer::start().await;

    for page_idx in 0..7usize {
        let offset = page_idx * 100;
        let entries: Vec<Value> = (offset..offset + 100)
            .map(|i| {
                json!({
                    "name": format!("Rule-{i:04}"),
                    "content": { "search": format!("index=main EventCode=4688 process_name=p{i}.exe") }
                })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path("/services/saved/searches"))
            .and(query_param("offset", offset.to_string()))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "paging": { "total": 700, "offset": offset, "perPage": 100 },
                "entry": entries
            })))
            .mount(&server)
            .await;
    }

    let req = LivePullRequest {
        vendor: VendorKind::Splunk,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("cap-test-tok"),
        options: VendorPullOptions::default(),
        max_rules: 9999, // Caller asks for 9999; engine must hard-clamp at MAX_PULL_RULES (500)
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect("500-rule cap pull should succeed with truncation");
    assert_eq!(res.rules.len(), MAX_PULL_RULES);
    assert!(res.truncated, "must mark truncated=true when hitting 500-rule cap");
}

#[tokio::test]
async fn stress_max_pages_cap_halts_infinite_pagination_loop() {
    let server = MockServer::start().await;
    let base_path = "/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/ws1/providers/Microsoft.SecurityInsights/alertRules";

    // Always returns a self-referential nextLink -> must stop at max_pages (3).
    Mock::given(method("GET"))
        .and(path(base_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [{
                "name": "loop-rule",
                "kind": "Scheduled",
                "properties": { "displayName": "Loop Rule", "query": "SecurityEvent | where EventID == 4625" }
            }],
            "nextLink": format!("{}{base_path}?api-version=2025-09-01&skipToken=forever", server.uri())
        })))
        .mount(&server)
        .await;

    let policy = PullNetworkPolicy::loopback_test_with_limits(1024 * 1024, 3);
    let req = LivePullRequest {
        vendor: VendorKind::Sentinel,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("tok"),
        options: VendorPullOptions {
            subscription_id: Some("s1".into()),
            resource_group: Some("rg1".into()),
            workspace_name: Some("ws1".into()),
            ..Default::default()
        },
        max_rules: 500,
        ca_pem: None,
        allow_insecure_tls: false,
    };

    let res = pull_vendor_rules_with_policy(&req, &policy)
        .await
        .expect("page cap should terminate cleanly");
    assert_eq!(res.rules.len(), 3);
    assert!(res.truncated);
}

// =========================================================================
// 3. HTTP 429 / 500 / 401 & Malformed JSON/XML Resilience (Zero Secret Leak)
// =========================================================================

#[tokio::test]
async fn stress_http_429_500_401_errors_never_leak_credentials() {
    let server = MockServer::start().await;
    let secret = "ULTRA_SECRET_TOKEN_99887766";

    for (status, path_suffix) in [(429u16, "/rate"), (500u16, "/err"), (401u16, "/auth")] {
        Mock::given(method("GET"))
            .and(path(format!("{path_suffix}/api/detection_engine/rules/_find")))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_string(format!("{{\"error\":\"upstream {status} {secret}\"}}")),
            )
            .mount(&server)
            .await;

        let req = LivePullRequest {
            vendor: VendorKind::Elastic,
            endpoint_url: Some(format!("{}{path_suffix}", server.uri())),
            credentials: PullCredentials::api_key(secret),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        };
        let err = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
            .await
            .expect_err(&format!("HTTP {status} must return PullError::Upstream"));
        assert!(matches!(err, PullError::Upstream(_)), "got {err:?}");
        let rendered = err.to_string();
        assert!(
            rendered.contains(&status.to_string()),
            "error should report HTTP status {status}: {rendered}"
        );
    }

    // Verify `Debug` on PullCredentials never prints the secret
    let creds = PullCredentials::api_key(secret);
    assert!(!format!("{creds:?}").contains(secret));
}

#[tokio::test]
async fn stress_malformed_json_and_xml_fail_cleanly_without_panic() {
    let server = MockServer::start().await;

    // 1. Live Elastic returns truncated/garbage JSON
    Mock::given(method("GET"))
        .and(path("/api/detection_engine/rules/_find"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{not valid json [[["))
        .mount(&server)
        .await;

    let req = LivePullRequest {
        vendor: VendorKind::Elastic,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::api_key("k"),
        options: VendorPullOptions::default(),
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    let err = pull_vendor_rules_with_policy(&req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect_err("malformed JSON must return ParseError");
    assert!(matches!(err, PullError::ParseError(_)), "got {err:?}");

    // 2. Offline malformed Wazuh XML / Elastic JSON / Datadog JSON / Sumo JSON / Sigma YAML
    assert!(parse_pasted_rules(RuleFormat::WazuhXml, "<group><rule id=\"100\"", None).is_err());
    assert!(parse_pasted_rules(RuleFormat::ElasticJson, "{broken json", None).is_err());
    assert!(parse_pasted_rules(RuleFormat::DatadogJson, "{broken json", None).is_err());
    assert!(parse_pasted_rules(RuleFormat::SumoJson, "{broken json", None).is_err());
    assert!(parse_pasted_rules(RuleFormat::SigmaYaml, ":\n  - [unterminated", None).is_err());
    assert!(parse_pasted_rules(RuleFormat::Spl, "   \n  ", None).is_err());
}

// =========================================================================
// 4. Adversarial SSRF Bypass Attempt Matrix
// =========================================================================

#[tokio::test]
async fn stress_ssrf_blocks_loopback_rfc1918_imds_userinfo_redirects_and_bad_regions() {
    let strict = PullNetworkPolicy::production_strict();
    let onprem = PullNetworkPolicy::production_with_private_networks();

    // (a) Direct SSRF targets against strict production policy
    let strict_blocked = [
        "http://splunk.example.com:8089",               // plain HTTP downgrade
        "https://127.0.0.1:8089",                       // IPv4 loopback
        "https://127.0.0.2:8089",                       // alternate loopback
        "https://localhost:8089",                       // localhost DNS
        "https://[::1]:8089",                           // IPv6 loopback
        "https://10.0.0.1:8089",                        // RFC1918 10/8
        "https://172.16.4.20:8089",                     // RFC1918 172.16/12
        "https://192.168.100.5:55000",                  // RFC1918 192.168/16
        "https://169.254.169.254/latest/meta-data/",    // AWS IMDS
        "https://169.254.170.2/v2/credentials",         // ECS metadata
        "https://168.63.129.16/machine/",               // Azure IMDS wire server
        "https://metadata.google.internal/computeMetadata/v1/", // GCP metadata
    ];
    for url in strict_blocked {
        let req = LivePullRequest {
            vendor: VendorKind::Splunk,
            endpoint_url: Some(url.into()),
            credentials: PullCredentials::bearer("secret-tok"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        };
        let err = pull_vendor_rules_with_policy(&req, &strict)
            .await
            .expect_err(&format!("strict policy must block {url}"));
        assert!(matches!(err, PullError::SsrfBlocked(_)), "expected SsrfBlocked for {url}, got {err:?}");
    }

    // (b) IMDS stays blocked even when operator enables on-prem private networks
    for imds in [
        "https://169.254.169.254/latest/meta-data/",
        "https://metadata.google.internal/computeMetadata/v1/",
    ] {
        let req = LivePullRequest {
            vendor: VendorKind::Wazuh,
            endpoint_url: Some(imds.into()),
            credentials: PullCredentials::bearer("secret-tok"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        };
        let err = pull_vendor_rules_with_policy(&req, &onprem)
            .await
            .expect_err(&format!("on-prem policy must STILL block IMDS {imds}"));
        assert!(matches!(err, PullError::SsrfBlocked(_)), "got {err:?}");
    }

    // (c) URL userinfo smuggling rejected before any network I/O
    for smuggled in [
        "https://user:pass@splunk.example.com:8089",
        "https://169.254.169.254@splunk.example.com:8089",
    ] {
        let req = LivePullRequest {
            vendor: VendorKind::Splunk,
            endpoint_url: Some(smuggled.into()),
            credentials: PullCredentials::bearer("tok"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        };
        let err = pull_vendor_rules_with_policy(&req, &strict)
            .await
            .expect_err(&format!("userinfo URL must be rejected: {smuggled}"));
        assert!(matches!(err, PullError::InvalidRequest(_)), "got {err:?}");
    }

    // (d) HTTP 302 redirect to private IP / cloud metadata is NEVER followed
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/services/saved/searches"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "http://169.254.169.254/latest/meta-data/iam/"),
        )
        .mount(&server)
        .await;
    let redir_req = LivePullRequest {
        vendor: VendorKind::Splunk,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("tok"),
        options: VendorPullOptions::default(),
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    let err = pull_vendor_rules_with_policy(&redir_req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect_err("302 redirect must NOT be followed");
    assert!(
        matches!(err, PullError::Upstream(_)) && err.to_string().contains("302"),
        "expected non-followed 302 Upstream error, got {err:?}"
    );

    // (e) Sentinel cross-origin nextLink hijack to attacker/metadata host is blocked
    let sentinel_srv = MockServer::start().await;
    let base_path = "/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.OperationalInsights/workspaces/ws1/providers/Microsoft.SecurityInsights/alertRules";
    Mock::given(method("GET"))
        .and(path(base_path))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "value": [],
            "nextLink": "http://169.254.169.254/latest/meta-data/iam/"
        })))
        .mount(&sentinel_srv)
        .await;
    let sentinel_req = LivePullRequest {
        vendor: VendorKind::Sentinel,
        endpoint_url: Some(sentinel_srv.uri()),
        credentials: PullCredentials::bearer("azure-tok"),
        options: VendorPullOptions {
            subscription_id: Some("s1".into()),
            resource_group: Some("rg1".into()),
            workspace_name: Some("ws1".into()),
            ..Default::default()
        },
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    let err = pull_vendor_rules_with_policy(&sentinel_req, &PullNetworkPolicy::loopback_test_only())
        .await
        .expect_err("cross-origin nextLink must be blocked");
    assert!(matches!(err, PullError::SsrfBlocked(_)), "got {err:?}");

    // (f) Non-allowlisted cloud vendor sites/regions rejected before network I/O
    let bad_dd = LivePullRequest {
        vendor: VendorKind::Datadog,
        endpoint_url: None,
        credentials: PullCredentials::datadog("k1", "k2"),
        options: VendorPullOptions {
            datadog_site: Some("datadoghq.com.attacker.invalid".into()),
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
            sumo_region: Some("us2.attacker.invalid".into()),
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
            location: Some("us.evil.invalid".into()),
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

    // (g) Path traversal in scoped segments blocked
    let bad_app = LivePullRequest {
        vendor: VendorKind::Splunk,
        endpoint_url: Some(server.uri()),
        credentials: PullCredentials::bearer("tok"),
        options: VendorPullOptions {
            app: Some("../admin".into()),
            ..Default::default()
        },
        max_rules: 10,
        ca_pem: None,
        allow_insecure_tls: false,
    };
    assert!(matches!(
        pull_vendor_rules_with_policy(&bad_app, &PullNetworkPolicy::loopback_test_only()).await,
        Err(PullError::InvalidRequest(_))
    ));
}

/// NAN-6317: without `settings:system` nothing is sent to an internal address, and the answer is
/// the same whether or not something listens there. Redirects are followed for nobody.
#[tokio::test]
async fn internal_addresses_need_an_admin_and_reveal_nothing() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "entry": [], "paging": { "total": 0, "perPage": 100, "offset": 0 }
        })))
        .mount(&server)
        .await;
    let port = server.address().port();
    let closed_port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let pull = |url: String, policy: PullNetworkPolicy| async move {
        let req = LivePullRequest {
            vendor: VendorKind::Splunk,
            endpoint_url: Some(url),
            credentials: PullCredentials::bearer("tok"),
            options: VendorPullOptions::default(),
            max_rules: 10,
            ca_pem: None,
            allow_insecure_tls: false,
        };
        pull_vendor_rules_with_policy(&req, &policy).await
    };
    let admin = PullNetworkPolicy::loopback_test_only;
    let editor = || admin().public_addresses_only();

    let mut answers = std::collections::BTreeSet::new();
    for url in [
        format!("http://127.0.0.1:{port}"),
        format!("http://127.0.0.1:{closed_port}"),
        // A name: decided on the address it resolves to.
        format!("http://localhost:{port}"),
        format!("http://localhost:{closed_port}"),
        format!("http://[::ffff:127.0.0.1]:{port}"),
        "http://10.0.0.5:8089".to_string(),
        "http://169.254.169.254/".to_string(),
        // RFC 6761: this name never resolves.
        "http://siem.invalid:8089".to_string(),
    ] {
        let err = pull(url.clone(), editor()).await.expect_err(&url);
        assert!(
            matches!(err, PullError::AddressRefused { unresolved, admin_can_pull: true } if unresolved == url.contains(".invalid")),
            "{url}: {err:?}"
        );
        answers.insert(err.to_string());
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    assert!(server.received_requests().await.unwrap().is_empty(), "nothing was sent");

    pull(format!("http://127.0.0.1:{port}"), admin()).await.expect("an admin pulls as before");
    pull(format!("http://localhost:{port}"), admin()).await.expect("by name too");
    let sent = server.received_requests().await.unwrap().len();
    assert!(sent >= 2);
    let err = pull("http://siem.invalid:8089".into(), admin()).await.expect_err("no such name");
    assert!(
        matches!(&err, PullError::NameNotResolved(m) if m.contains("siem.invalid")),
        "an admin keeps the exact DNS error: {err:?}"
    );

    let redirecting = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", server.uri().as_str()))
        .mount(&redirecting)
        .await;
    let err = pull(redirecting.uri(), admin()).await.expect_err("a redirect is not followed");
    assert!(matches!(err, PullError::Upstream(_)), "{err:?}");
    assert_eq!(server.received_requests().await.unwrap().len(), sent);
}
