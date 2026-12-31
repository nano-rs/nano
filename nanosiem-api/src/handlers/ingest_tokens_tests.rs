// SPDX-License-Identifier: AGPL-3.0-or-later

//! Request-shape, redaction and install-token state tests for the ingest token
//! handlers (ported from main's NAN-3770 / NAN-3806 tests, plus NAN-4907
//! rotation and legacy multiplex mode).

use super::*;

fn token() -> IngestToken {
    IngestToken {
        credential_id: Uuid::nil(),
        name: "fw".into(),
        token_prefix: "nit_abcdefgh".into(),
        state: "active".into(),
        source_id: None,
        source_name: None,
        route_key: None,
        source_bound_at: None,
        rotated_from: None,
        request_count: 0,
        created_at: chrono::Utc::now(),
        created_by: None,
        last_used_at: None,
        revoked_at: None,
        revoked_by: None,
        revocable: true,
        ingest_mode: Default::default(),
        skip_enrichment: false,
        skip_pipelines: false,
    }
}

#[test]
fn create_request_rejects_unknown_fields() {
    let source = Uuid::nil().to_string();
    assert!(serde_json::from_value::<CreateIngestTokenRequest>(
        serde_json::json!({"name": "fw", "source_id": source, "token": "chosen-by-caller"})
    )
    .is_err());
    // Every token is bound at creation: no source, no token.
    assert!(
        serde_json::from_value::<CreateIngestTokenRequest>(serde_json::json!({"name": "fw"}))
            .is_err()
    );
    // A sourcetype is never a binding.
    assert!(serde_json::from_value::<CreateIngestTokenRequest>(
        serde_json::json!({"name": "fw", "sourcetype": "apache_access"})
    )
    .is_err());
    assert!(serde_json::from_value::<CreateIngestTokenRequest>(
        serde_json::json!({"name": "fw", "source_id": source})
    )
    .is_ok());
}

#[test]
fn install_token_request_accepts_mode() {
    let req: UpdateInstallTokenRequest =
        serde_json::from_value(serde_json::json!({"mode": "strict"})).unwrap();
    assert_eq!(req.mode, Some(InstallTokenMode::Strict));
    let req: UpdateInstallTokenRequest =
        serde_json::from_value(serde_json::json!({"mode": "legacy_multiplex"})).unwrap();
    assert_eq!(req.mode, Some(InstallTokenMode::LegacyMultiplex));
    assert!(serde_json::from_value::<UpdateInstallTokenRequest>(
        serde_json::json!({"mode": "open"})
    )
    .is_err());
    assert!(serde_json::from_value::<UpdateInstallTokenRequest>(
        serde_json::json!({"value": "x"})
    )
    .is_err());
}

#[test]
fn issued_token_debug_is_redacted() {
    let issued = IssuedIngestToken {
        credential: token(),
        token: "nit_abcdefghSECRETSECRET".into(),
        replaced: Some(token()),
        active_within_secs: TOKEN_ACTIVE_WITHIN_SECS,
        ingest_ready: ready(true),
    };
    assert!(!format!("{issued:?}").contains("SECRET"));
    let json = serde_json::to_value(&issued).unwrap();
    assert_eq!(json["token"], "nit_abcdefghSECRETSECRET", "shown once, in the response");
    assert!(json["replaced"].is_object());
    let fresh = IssuedIngestToken {
        credential: token(),
        token: "x".into(),
        replaced: None,
        active_within_secs: TOKEN_ACTIVE_WITHIN_SECS,
        ingest_ready: ready(false),
    };
    let fresh = serde_json::to_value(&fresh).unwrap();
    assert!(fresh.get("replaced").is_none());
    // NAN-5285 (F7): the sender is told how long a new token takes to work.
    assert_eq!(fresh["active_within_secs"], TOKEN_ACTIVE_WITHIN_SECS);
    // NAN-5395: and whether it already works on every ingest host.
    assert_eq!(fresh["ingest_ready"]["ready"], false);
    assert_eq!(fresh["ingest_ready"]["retry_after_secs"], 5);
    assert_eq!(fresh["ingest_ready"]["delivery"], "http");
    assert!(fresh["ingest_ready"].get("ingest_hosts").is_none());
}

fn ready(ready: bool) -> IngestReadiness {
    IngestReadiness {
        ready,
        delivery: if ready { TokenDelivery::SharedVolume } else { TokenDelivery::Http },
        waited_ms: if ready { 2_100 } else { 0 },
        retry_after_secs: (!ready).then_some(5),
    }
}

#[test]
fn listed_token_schema_has_no_secret_fields() {
    let value = serde_json::to_value(token()).unwrap();
    let keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
    for forbidden in ["token", "value", "token_sha256", "sha256", "hash"] {
        assert!(!keys.iter().any(|k| k == forbidden), "{forbidden} in {keys:?}");
    }
}

#[test]
fn install_token_state_labels() {
    let mut settings = IngestTokenSettings::default();
    assert_eq!(install_state_label(false, false, &settings, true), "not_configured");
    assert_eq!(install_state_label(true, false, &settings, false), "unbound");
    assert_eq!(install_state_label(true, false, &settings, true), "active");
    settings.install_token_mode = InstallTokenMode::LegacyMultiplex;
    assert_eq!(install_state_label(true, false, &settings, false), "legacy_multiplex");
    settings.install_token_enabled = false;
    assert_eq!(install_state_label(true, false, &settings, false), "disabled");
    // NAN-5013: a public install token is refused whatever its settings say.
    for enabled in [true, false] {
        for mode in [InstallTokenMode::LegacyMultiplex, InstallTokenMode::Strict] {
            settings.install_token_enabled = enabled;
            settings.install_token_mode = mode;
            assert_eq!(install_state_label(true, true, &settings, true), "public_refused");
        }
    }
    assert_eq!(install_state_label(false, true, &settings, true), "not_configured");
}

#[test]
fn undelivered_tokens_are_a_clear_error_not_a_success() {
    match service_error(IngestTokenServiceError::DeliveryNotConfigured) {
        ApiError::ServiceUnavailable(message) => {
            assert!(message.contains("not configured for this deployment"), "{message}");
            assert!(message.contains("none was issued"), "{message}");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn list_reports_the_delivery_mode() {
    let list = IngestTokenList {
        tokens: vec![],
        install_token: InstallTokenState {
            name: INSTALL_TOKEN_NAME.into(),
            enabled: true,
            mode: InstallTokenMode::Strict,
            state: "unbound".into(),
            deprecated: false,
            source_id: None,
            source_name: None,
            route_key: None,
            source_bound_at: None,
            updated_at: None,
            updated_by: None,
        },
        sources: vec![],
        delivery: TokenDelivery::None,
    };
    assert_eq!(serde_json::to_value(&list).unwrap()["delivery"], "none");
}

/// NAN-4902: the request bodies accept a log source TypeID (`ls_…`) or a bare
/// UUID, so the published schema must not restrict `source_id` to `format: uuid`.
#[test]
fn request_source_id_schema_is_a_string_not_a_uuid() {
    use utoipa::OpenApi;
    let spec = serde_json::to_value(IngestTokensApiDoc::openapi()).unwrap();
    for schema in ["CreateIngestTokenRequest", "BindIngestTokenRequest", "UpdateInstallTokenRequest"] {
        let prop = &spec["components"]["schemas"][schema]["properties"]["source_id"];
        assert!(prop.is_object(), "{schema}.source_id missing: {prop}");
        assert!(prop.get("format").is_none(), "{schema}.source_id must not be format uuid: {prop}");
        let ty = &prop["type"];
        assert!(ty == "string" || ty.as_array().is_some_and(|t| t.contains(&"string".into())), "{schema}: {prop}");
    }
}

#[test]
fn build_nanostore_tokens_payload_maps_bound_and_multiplex_entries() {
    let bound_id = Uuid::from_u128(10);
    let mux_id = Uuid::from_u128(20);
    let entries = vec![
        TokenFileEntry {
            id: bound_id,
            sha256: "ABCDEF".repeat(10) + "1234",
            route: "okta".to_string(),
            policy: Default::default(),
        },
        TokenFileEntry {
            id: mux_id,
            sha256: "01234567".repeat(8),
            route: MULTIPLEX_ROUTE.to_string(),
            policy: Default::default(),
        },
    ];
    let payload = build_nanostore_tokens_payload(&entries);
    assert_eq!(payload.tokens.len(), 2);
    assert_eq!(payload.tokens[0].id, bound_id.to_string());
    assert_eq!(payload.tokens[0].source_type.as_deref(), Some("okta"));
    assert!(payload.tokens[0].enabled);
    assert!(payload.tokens[0].token_hash.chars().all(|c| !c.is_ascii_uppercase()));
    assert_eq!(payload.tokens[1].id, mux_id.to_string());
    assert_eq!(payload.tokens[1].source_type, None);
    assert!(payload.tokens[1].enabled);
}

#[tokio::test]
async fn push_ingest_tokens_to_nanostore_sends_exact_contract_and_internal_token() {
    use axum::{routing::post, Router};
    use std::sync::{Arc, Mutex};

    let received = Arc::new(Mutex::new(None::<NanostoreIngestTokensPayload>));
    let cap = Arc::clone(&received);
    let app = Router::new().route(
        "/internal/ingest/tokens",
        post(move |headers: axum::http::HeaderMap, Json(body): Json<NanostoreIngestTokensPayload>| {
            let cap = Arc::clone(&cap);
            async move {
                assert_eq!(
                    headers
                        .get(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER)
                        .and_then(|v| v.to_str().ok()),
                    Some("internal-ctrl-secret")
                );
                let count = body.tokens.len();
                *cap.lock().unwrap() = Some(body);
                Json(serde_json::json!({ "loaded": count }))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let payload = build_nanostore_tokens_payload(&[TokenFileEntry {
        id: Uuid::from_u128(42),
        sha256: "a".repeat(64),
        route: "firewall".to_string(),
        policy: Default::default(),
    }]);
    let http = reqwest::Client::new();
    let loaded = push_ingest_tokens_to_nanostore(
        &http,
        &[format!("http://{addr}")],
        Some("internal-ctrl-secret"),
        &payload,
    )
    .await
    .unwrap();
    assert_eq!(loaded, 1);
    assert_eq!(received.lock().unwrap().as_ref(), Some(&payload));
}

#[test]
fn create_request_refuses_skip_options_on_a_standard_token() {
    let request = |extra: serde_json::Value| {
        let mut body = serde_json::json!({"name": "fw", "source_id": Uuid::nil().to_string()});
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::from_value::<CreateIngestTokenRequest>(body)
    };
    // An older client sends neither field and gets a standard token.
    assert_eq!(request(serde_json::json!({})).unwrap().policy().unwrap(), IngestTokenPolicy::default());
    for extra in [
        serde_json::json!({"skip_enrichment": true}),
        serde_json::json!({"skip_pipelines": true}),
        serde_json::json!({"ingest_mode": "standard", "skip_pipelines": true}),
    ] {
        assert!(matches!(request(extra).unwrap().policy(), Err(ApiError::BadRequest(_))));
    }
    assert!(request(serde_json::json!({"ingest_mode": "anything"})).is_err());

    let direct = request(serde_json::json!({"ingest_mode": "direct_ocsf", "skip_enrichment": false}))
        .unwrap()
        .policy()
        .unwrap();
    let payload = build_nanostore_tokens_payload(&[TokenFileEntry {
        id: Uuid::from_u128(7),
        sha256: "a".repeat(64),
        route: "okta".into(),
        policy: direct,
    }]);
    let wire = serde_json::to_value(&payload.tokens[0]).unwrap();
    assert_eq!(wire["ingest_mode"], "direct_ocsf");
    assert_eq!(wire["skip_enrichment"], false);
    assert_eq!(wire["skip_pipelines"], true);
}

#[test]
fn list_ingest_tokens_filter_hides_denied_tokens_sources_and_redacts_install_binding() {
    let allowed_src_id = Uuid::from_u128(1);
    let denied_src_id = Uuid::from_u128(2);
    let alias_denied_src_id = Uuid::from_u128(3);
    let unknown_src_id = Uuid::from_u128(4);

    let mut tok_allowed = token();
    tok_allowed.credential_id = Uuid::from_u128(11);
    tok_allowed.name = "allowed-sender".into();
    tok_allowed.source_id = Some(allowed_src_id);
    tok_allowed.route_key = Some("okta".into());

    let mut tok_denied = token();
    tok_denied.credential_id = Uuid::from_u128(12);
    tok_denied.name = "hr-sender".into();
    tok_denied.source_id = Some(denied_src_id);
    tok_denied.route_key = Some("hr_payroll".into());

    let mut tok_alias_denied = token();
    tok_alias_denied.credential_id = Uuid::from_u128(13);
    tok_alias_denied.name = "alias-denied".into();
    tok_alias_denied.source_id = Some(alias_denied_src_id);
    tok_alias_denied.route_key = Some("workday".into());

    let mut tok_unknown = token();
    tok_unknown.credential_id = Uuid::from_u128(14);
    tok_unknown.name = "missing-source".into();
    tok_unknown.source_id = Some(unknown_src_id);
    tok_unknown.route_key = Some("mystery".into());

    let mut tok_unbound = token();
    tok_unbound.credential_id = Uuid::from_u128(15);
    tok_unbound.name = "unbound-sender".into();
    tok_unbound.state = "unbound".into();

    let sources = vec![
        BindableSource {
            source_id: allowed_src_id,
            name: "Okta".into(),
            source_type: "okta".into(),
            route_key: "okta".into(),
            enabled: true,
            deployed: true,
            may_receive: true,
        },
        BindableSource {
            source_id: denied_src_id,
            name: "HR Payroll".into(),
            source_type: "hr_payroll".into(),
            route_key: "hr_payroll".into(),
            enabled: true,
            deployed: true,
            may_receive: true,
        },
        BindableSource {
            source_id: alias_denied_src_id,
            name: "Workday".into(),
            source_type: "workday".into(),
            route_key: "workday".into(),
            enabled: true,
            deployed: true,
            may_receive: true,
        },
    ];

    let install_token = InstallTokenState {
        name: INSTALL_TOKEN_NAME.into(),
        enabled: true,
        mode: InstallTokenMode::Strict,
        state: "active".into(),
        deprecated: false,
        source_id: Some(denied_src_id),
        source_name: Some("HR Payroll".into()),
        route_key: Some("hr_payroll".into()),
        source_bound_at: Some(chrono::Utc::now()),
        updated_at: None,
        updated_by: None,
    };

    let mut source_denied_by_id = std::collections::HashMap::new();
    source_denied_by_id.insert(allowed_src_id, false);
    source_denied_by_id.insert(denied_src_id, true);
    source_denied_by_id.insert(alias_denied_src_id, true);

    let mut deny_set = std::collections::BTreeSet::new();
    deny_set.insert("hr_payroll".to_string());

    let (filtered_tokens, filtered_install, filtered_sources) =
        filter_ingest_token_list_by_source_deny_set(
            vec![
                tok_allowed,
                tok_denied,
                tok_alias_denied,
                tok_unknown,
                tok_unbound,
            ],
            install_token,
            sources,
            &source_denied_by_id,
            &deny_set,
        );

    let token_names: Vec<&str> = filtered_tokens.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(token_names, vec!["allowed-sender", "unbound-sender"]);

    let source_ids: Vec<Uuid> = filtered_sources.iter().map(|s| s.source_id).collect();
    assert_eq!(source_ids, vec![allowed_src_id]);

    assert_eq!(filtered_install.source_id, None);
    assert_eq!(filtered_install.source_name, None);
    assert_eq!(filtered_install.route_key, None);
    assert_eq!(filtered_install.source_bound_at, None);
}

/// Every handler that turns a source on or off calls the push of the token
/// list. That push is for nano/spool only: with Vector and a shared token file,
/// the change arrives with the next reconcile, and this test says nothing about it.
#[test]
fn every_source_switch_pushes_the_token_list() {
    let src = include_str!("log_sources.rs");
    for handler in [
        "pub async fn update_log_source(",
        "async fn delete_and_audit(",
        "pub async fn toggle_log_source(",
        "pub async fn deploy_log_source(",
        "pub async fn undeploy_log_source(",
        "pub async fn publish_log_source(",
    ] {
        let start = src.find(handler).unwrap_or_else(|| panic!("{handler} not found"));
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").unwrap()];
        assert!(body.contains("sync_ingest_tokens_after_source_change("), "{handler}");
    }
    for handler in ["pub async fn delete_log_source(", "pub async fn bulk_delete_log_sources("] {
        let body = &src[src.find(handler).unwrap()..];
        assert!(body[..body.find("\n}\n").unwrap()].contains("delete_and_audit("), "{handler}");
    }
}
