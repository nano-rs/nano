// SPDX-License-Identifier: AGPL-3.0-or-later

//! Unit tests for per-source health alert rules authz, scoping, channel binding,
//! and validation (NAN-6187).

use std::collections::BTreeSet;

use chrono::Utc;
use nanosiem_core::auth::api_key::ApiKeyInfo;
use nanosiem_core::auth::{permissions, ScopeSet};
use nanosiem_core::log_sources::health_alerts::{
    NotificationChannelInfo, UpdateLogSourceHealthAlertRequest,
};
use nanosiem_core::log_sources::LogSource;
use uuid::Uuid;

use super::{ensure_health_alerts_scope, validate_channel_binding};
use crate::error::ApiError;
use crate::middleware::{ensure_permission, AuthContext};

fn api_key_with_scope(perms: &[&str], denied: &[&str]) -> AuthContext {
    let mut auth = AuthContext::from_api_key(&ApiKeyInfo {
        id: Uuid::now_v7(),
        user_id: Some(Uuid::now_v7()),
        name: "test".into(),
        permissions: perms.iter().map(ToString::to_string).collect(),
        agent_lane: false,
    });
    if !denied.is_empty() {
        let deny_set: BTreeSet<String> = denied.iter().map(|s| s.to_string()).collect();
        auth.denied_sources = ScopeSet::from_denied(deny_set);
    }
    auth
}

fn fixture_source(name: &str, match_values: Option<&[&str]>) -> LogSource {
    let now = Utc::now();
    LogSource {
        id: Uuid::now_v7(),
        name: name.to_string(),
        description: None,
        namespace: "default".to_string(),
        timezone: "UTC".to_string(),
        source_type: "routed".to_string(),
        dispatch_source_config_id: None,
        dispatch_source_config_type: None,
        parser_vrl: ".".to_string(),
        output_fields: None,
        extension_vrl: None,
        extension_enabled: false,
        category: None,
        vendor: None,
        product: None,
        icon: None,
        color: None,
        match_field: None,
        match_pattern: None,
        match_values: match_values.map(|vals| vals.iter().map(|s| s.to_string()).collect()),
        validated: true,
        validation_error: None,
        deployed: true,
        deployed_at: Some(now),
        first_deployed_at: Some(now),
        enabled: true,
        auto_heal_enabled: true,
        lifecycle_status: "active".to_string(),
        stale_alert_enabled: false,
        stale_threshold_minutes: 60,
        sampling_ratio: None,
        sampling_exclude_condition: None,
        kind: "log".to_string(),
        enrich_kind: None,
        enrich_source: None,
        target_table: None,
        normalize_vrl: None,
        source_parser_repository_id: None,
        source_parser_path: None,
        source_parser_linked: false,
        created_at: now,
        updated_at: now,
        pipeline_updated_at: None,
    }
}

#[test]
fn denied_viewer_scope_returns_not_found_for_health_alerts() {
    let secret = fixture_source("HR Payroll", Some(&["hr_payroll"]));
    let okta = fixture_source("Okta", Some(&["okta"]));
    let auth = api_key_with_scope(
        &[permissions::LOG_SOURCES_VIEW, permissions::LOG_SOURCES_EDIT],
        &["hr_payroll"],
    );

    let err = ensure_health_alerts_scope(&auth, &secret).unwrap_err();
    assert!(
        matches!(err, ApiError::NotFound(_)),
        "scope-denied source must return 404 (no existence oracle): {err:?}"
    );
    assert!(ensure_health_alerts_scope(&auth, &okta).is_ok());
}

#[test]
fn permission_guards_require_view_for_get_and_edit_for_put() {
    let view_only = api_key_with_scope(&[permissions::LOG_SOURCES_VIEW], &[]);
    assert!(ensure_permission(&view_only, permissions::LOG_SOURCES_VIEW).is_ok());
    assert!(matches!(
        ensure_permission(&view_only, permissions::LOG_SOURCES_EDIT),
        Err(ApiError::Forbidden(_))
    ));
}

#[test]
fn channel_binding_rejects_missing_disabled_and_email_channels() {
    assert!(matches!(
        validate_channel_binding(None),
        Err(ApiError::ValidationError(_))
    ));

    let disabled = NotificationChannelInfo {
        name: "#sec-ops".into(),
        enabled: false,
        channel_type: "slack".into(),
    };
    assert!(matches!(
        validate_channel_binding(Some(&disabled)),
        Err(ApiError::ValidationError(_))
    ));

    let email = NotificationChannelInfo {
        name: "soc-email".into(),
        enabled: true,
        channel_type: "email".into(),
    };
    assert!(matches!(
        validate_channel_binding(Some(&email)),
        Err(ApiError::ValidationError(_))
    ));

    let unknown = NotificationChannelInfo {
        name: "mystery".into(),
        enabled: true,
        channel_type: "carrier_pigeon".into(),
    };
    assert!(matches!(
        validate_channel_binding(Some(&unknown)),
        Err(ApiError::ValidationError(_))
    ));

    for kind in ["generic", "slack", "teams", "pagerduty"] {
        let valid = NotificationChannelInfo {
            name: format!("ch-{kind}"),
            enabled: true,
            channel_type: kind.into(),
        };
        assert!(
            validate_channel_binding(Some(&valid)).is_ok(),
            "{kind} must be accepted"
        );
    }
}

#[test]
fn request_rejects_unknown_fields_and_out_of_range_values() {
    let unknown_field = serde_json::from_value::<UpdateLogSourceHealthAlertRequest>(
        serde_json::json!({
            "silent_enabled": true,
            "silent_minutes": 30,
            "volume_anomaly_enabled": false,
            "parse_failure_enabled": false,
            "parse_failure_pct": 2.0,
            "unexpected": true
        }),
    );
    assert!(unknown_field.is_err());

    let too_short = UpdateLogSourceHealthAlertRequest {
        silent_enabled: true,
        silent_minutes: 4,
        volume_anomaly_enabled: false,
        parse_failure_enabled: false,
        parse_failure_pct: 2.0,
        notification_channel_id: None,
    };
    assert!(too_short.validate().is_err());

    let too_high_pct = UpdateLogSourceHealthAlertRequest {
        silent_enabled: false,
        silent_minutes: 30,
        volume_anomaly_enabled: false,
        parse_failure_enabled: true,
        parse_failure_pct: 101.0,
        notification_channel_id: None,
    };
    assert!(too_high_pct.validate().is_err());
}
