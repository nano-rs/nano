// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-6112: RBAC and error mapping for the saved Add Feed session endpoints.
//! Ownership (one user never reads, overwrites or deletes another's session;
//! admins list and discard) and secret stripping are covered against a real
//! database in `nanosiem-core/src/log_sources/add_feed_sessions_tests.rs`.

use nanosiem_core::auth::api_key::ApiKeyInfo;
use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
use nanosiem_core::auth::TokenClaims;

use super::*;

fn session(permissions: &[&str]) -> AuthContext {
    AuthContext::from_jwt(TokenClaims {
        sid: None,
        iss: DEFAULT_TOKEN_ISSUER.to_string(),
        aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
        sub: Uuid::now_v7(),
        roles: Vec::new(),
        permissions: permissions.iter().map(ToString::to_string).collect(),
        exp: chrono::Utc::now().timestamp() + 60,
        iat: chrono::Utc::now().timestamp(),
        jti: Uuid::now_v7(),
        purpose: "access".to_string(),
    })
}

fn api_key(permissions: &[&str]) -> AuthContext {
    AuthContext::from_api_key(&ApiKeyInfo {
        id: Uuid::now_v7(),
        name: "automation".to_string(),
        permissions: permissions.iter().map(ToString::to_string).collect(),
        user_id: Some(Uuid::now_v7()),
        agent_lane: false,
    })
}

#[test]
fn reading_own_sessions_needs_log_sources_view() {
    assert!(can_read_own(&session(&["log_sources:view"])).is_ok());
    assert!(matches!(can_read_own(&session(&[])), Err(ApiError::Forbidden(_))));
    assert!(matches!(can_read_own(&session(&["log_sources:edit"])), Err(ApiError::Forbidden(_))));
}

#[test]
fn saving_needs_view_plus_create_or_edit() {
    assert!(can_write_own(&session(&["log_sources:view", "log_sources:create"])).is_ok());
    assert!(can_write_own(&session(&["log_sources:view", "log_sources:edit"])).is_ok());
    assert!(matches!(can_write_own(&session(&["log_sources:view"])), Err(ApiError::Forbidden(_))));
    assert!(matches!(can_write_own(&session(&["log_sources:edit"])), Err(ApiError::Forbidden(_))));
}

#[test]
fn managing_everyones_sessions_needs_log_sources_delete() {
    assert!(can_manage_all(&session(&["log_sources:view", "log_sources:delete"])));
    assert!(!can_manage_all(&session(&["log_sources:view", "log_sources:edit", "log_sources:create"])));
    assert!(!can_manage_all(&session(&["log_sources:delete"])), "view is still required");
}

#[test]
fn api_keys_never_reach_saved_sessions() {
    // An API key's subject is its owner: it must not act as that human here.
    let all = ["log_sources:view", "log_sources:create", "log_sources:edit", "log_sources:delete"];
    assert!(matches!(can_read_own(&api_key(&all)), Err(ApiError::Forbidden(_))));
    assert!(matches!(can_write_own(&api_key(&all)), Err(ApiError::Forbidden(_))));
    assert!(!can_manage_all(&api_key(&all)));
}

#[test]
fn errors_map_without_leaking_details() {
    assert!(matches!(map_err(AddFeedSessionError::NotFound), ApiError::NotFound(_)));
    assert!(matches!(map_err(AddFeedSessionError::Invalid("x".into())), ApiError::ValidationError(_)));
    assert!(matches!(
        map_err(AddFeedSessionError::SourceGone),
        ApiError::ConflictWithDetails { code: SOURCE_DELETED, .. }
    ));
    // NAN-6112 review P1-2: a published source is told apart, so the wizard closes the session.
    assert!(matches!(
        map_err(AddFeedSessionError::SourcePublished),
        ApiError::ConflictWithDetails { code: SOURCE_PUBLISHED, .. }
    ));
    match map_err(AddFeedSessionError::Database(sqlx::Error::Protocol("relation secret_table".into()))) {
        ApiError::InternalError(m) => assert!(!m.contains("secret_table")),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn discard_audit_names_the_owner_when_an_admin_discards() {
    let admin = session(&["log_sources:view", "log_sources:delete"]);
    let owner = Uuid::now_v7();
    let gone = AddFeedSessionSummary {
        id: Uuid::now_v7(),
        user_id: owner,
        user_name: Some("Alice".into()),
        log_source_id: None,
        step: "details".into(),
        title: "Okta".into(),
        revision: 3,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
        log_source_name: None,
        log_source_lifecycle_status: None,
    };
    let event = discard_event(&admin, &ClientContext::default(), &gone);
    assert_eq!(event.action, ADD_FEED_SESSION_DISCARDED);
    assert_eq!(event.actor_id, Some(admin.user_id()));
    let details = event.details.unwrap();
    assert_eq!(details["owner_id"], serde_json::json!(owner));
    assert_eq!(details["on_behalf_of_other_user"], true);
}

#[test]
fn save_body_accepts_the_web_clients_shape() {
    let body: SaveAddFeedSession = serde_json::from_value(serde_json::json!({
        "step": "parse",
        "title": "Okta",
        "state": { "v": 1, "vrl": "." },
        "base_revision": 4
    }))
    .unwrap();
    assert_eq!(body.base_revision, Some(4));
    assert_eq!(body.log_source_id, None);
}
