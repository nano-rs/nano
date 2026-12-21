// SPDX-License-Identifier: AGPL-3.0-or-later

//! Bulk operations for detection rules

use axum::{extract::State, Extension, Json};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, RULES_BULK_UPDATED};
use nanosiem_core::auth::permissions;
use nanosiem_core::models::detection_rule::RuleMode;

use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{
    error::{ApiError, ErrorResponse},
    state::AppState,
};

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Request for bulk updating detection rules
#[derive(Debug, Deserialize, ToSchema)]
pub struct BulkUpdateRulesRequest {
    /// IDs of rules to update
    pub rule_ids: Vec<String>,
    /// Target mode to set for all selected rules
    pub mode: String,
}

/// Response from bulk update operation
#[derive(Debug, Serialize, ToSchema)]
pub struct BulkUpdateRulesResponse {
    /// Number of rules successfully updated
    pub updated: usize,
    /// Number of rules skipped (already in target mode)
    pub skipped: usize,
    /// Rules that failed to update
    pub failed: Vec<BulkRuleFailure>,
}

/// A single rule that failed during bulk update
#[derive(Debug, Serialize, ToSchema)]
pub struct BulkRuleFailure {
    /// Rule ID that failed
    pub rule_id: String,
    /// Error message
    pub error: String,
}

/// Bulk update detection rule modes
///
/// Set the mode (staging, live, alerting, paused) for multiple rules at once.
/// Rules already in the target mode are skipped.
#[utoipa::path(
    post,
    path = "/api/rules/bulk-update",
    tag = "detections",
    request_body = BulkUpdateRulesRequest,
    responses(
        (status = 200, description = "Bulk update result", body = BulkUpdateRulesResponse),
        (status = 400, description = "Invalid request", body = ErrorResponse),
        (status = 403, description = "Missing permission: detections:promote", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn bulk_update_rules(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<BulkUpdateRulesRequest>,
) -> Result<Json<BulkUpdateRulesResponse>, ApiError> {
    ensure_permission(&auth, permissions::DETECTIONS_PROMOTE)?;

    // Validate mode
    let target_mode = match request.mode.to_lowercase().as_str() {
        "staging" => RuleMode::Staging,
        "live" => RuleMode::Live,
        "alerting" => RuleMode::Alerting,
        "paused" => RuleMode::Paused,
        _ => {
            return Err(ApiError::ValidationError(format!(
                "Invalid mode: {}. Must be one of: staging, live, alerting, paused",
                request.mode
            )));
        }
    };

    // Limit batch size
    if request.rule_ids.len() > 500 {
        return Err(ApiError::ValidationError(
            "Maximum 500 rules per bulk update".to_string(),
        ));
    }

    // Fail closed immediately before any DB lookups when caller carries an invalid tenant claim.
    ensure_bulk_targets_authorized(&auth, std::iter::empty())?;

    let mode_str = request.mode.to_lowercase();
    let mut updated = 0usize;
    let mut skipped = 0usize;
    let mut failed: Vec<BulkRuleFailure> = Vec::new();

    // Pass 1 (preflight): resolve every requested rule, then enforce tenant-scope
    // authorization on ALL targets BEFORE mutating any rule, so a mixed batch
    // containing even one out-of-scope rule fails closed with 403 Forbidden.
    let mut authorized_targets = Vec::with_capacity(request.rule_ids.len());
    for rule_id_str in &request.rule_ids {
        let rule_id = match nanosiem_core::typeid::parse_any(rule_id_str) {
            Ok((_, id)) => id,
            Err(e) => {
                failed.push(BulkRuleFailure {
                    rule_id: rule_id_str.clone(),
                    error: format!("Invalid rule ID: {}", e),
                });
                continue;
            }
        };

        // Get current rule to check scope and mode. A deleted (archived) rule is
        // reported as not found, never "skipped" (NAN-5672).
        let current_rule = match state.detection_service.get_active_rule(rule_id).await {
            Ok(rule) => rule,
            Err(e) => {
                failed.push(BulkRuleFailure {
                    rule_id: rule_id_str.clone(),
                    error: format!("Rule not found: {}", e),
                });
                continue;
            }
        };

        authorized_targets.push((rule_id_str.clone(), rule_id, current_rule));
    }
    ensure_bulk_targets_authorized(
        &auth,
        authorized_targets.iter().map(|(_, _, r)| r.tags.as_slice()),
    )?;

    // Pass 2 (execute): every target in `authorized_targets` passed tenant-scope preflight.
    for (rule_id_str, rule_id, current_rule) in authorized_targets {
        if current_rule.mode == target_mode {
            skipped += 1;
            continue;
        }

        match state.detection_service.set_mode(rule_id, &mode_str).await {
            Ok(rule) => {
                // Handle scheduling side effects based on target mode
                match target_mode {
                    RuleMode::Paused | RuleMode::Staging => {
                        // Clear scheduling
                        if let Err(e) = state
                            .detection_service
                            .update_next_run_at(rule_id, None)
                            .await
                        {
                            tracing::warn!(
                                "Failed to clear next_run_at for rule {}: {}",
                                rule_id,
                                e
                            );
                        }
                    }
                    RuleMode::Live | RuleMode::Alerting => {
                        // Sync scheduling
                        state.detection_service.sync_next_run_at(&rule).await;
                    }
                }
                updated += 1;
            }
            Err(e) => {
                failed.push(BulkRuleFailure {
                    rule_id: rule_id_str,
                    error: e.to_string(),
                });
            }
        }
    }

    if updated > 0 {
        state.spawn_nano_tier0_rules_sync();
    }

    tracing::info!(
        "Bulk update rules: mode={}, updated={}, skipped={}, failed={}",
        mode_str,
        updated,
        skipped,
        failed.len()
    );

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, RULES_BULK_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .details(serde_json::json!({
                "mode": mode_str,
                "updated": updated,
                "skipped": skipped,
                "failed": failed.len(),
                "total_requested": request.rule_ids.len(),
            }))
            .client_context(&client)
            .build(),
    );

    Ok(Json(BulkUpdateRulesResponse {
        updated,
        skipped,
        failed,
    }))
}

/// Enforce fail-closed tenant-scope authorization across every target rule in a
/// bulk update BEFORE performing any mutation.
fn ensure_bulk_targets_authorized<'a, I>(
    auth: &AuthContext,
    target_tags: I,
) -> Result<(), ApiError>
where
    I: IntoIterator<Item = &'a [String]>,
{
    if auth.explicit_tenant_id().as_deref() == Some(nanosiem_core::auth::INVALID_TENANT_SENTINEL) {
        return Err(ApiError::Forbidden(
            nanosiem_core::auth::RuleTenantTagError::InvalidCallerTenant.to_string(),
        ));
    }
    for tags in target_tags {
        super::crud::ensure_caller_can_mutate_rule_scope(auth, tags)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::TokenClaims;
    use uuid::Uuid;

    fn test_auth(roles: &[&str], perms: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: roles.iter().map(|r| (*r).to_string()).collect(),
            permissions: perms.iter().map(|p| (*p).to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    #[test]
    fn bulk_preflight_rejects_whole_batch_on_any_foreign_or_unpinned_rule() {
        let acme = test_auth(&["tenant:acme"], &[permissions::DETECTIONS_PROMOTE]);
        let unscoped_editor = test_auth(&["editor"], &[permissions::DETECTIONS_PROMOTE]);
        let platform_admin = test_auth(
            &["admin"],
            &[permissions::DETECTIONS_PROMOTE, permissions::SETTINGS_SYSTEM],
        );
        let bad_caller = test_auth(
            &["tenant:acme", "tenant:globex"],
            &[permissions::DETECTIONS_PROMOTE, permissions::SETTINGS_SYSTEM],
        );

        let acme_rule = vec!["tenant:acme".to_string()];
        let victim_rule = vec!["tenant:victim".to_string()];
        let unpinned_rule = vec!["mitre".to_string()];

        // Pure acme batch succeeds for acme.
        assert!(ensure_bulk_targets_authorized(&acme, [acme_rule.as_slice()]).is_ok());
        // Mixed batch with victim rule OR unpinned rule fails closed 403 before mutating anything!
        assert!(matches!(
            ensure_bulk_targets_authorized(&acme, [acme_rule.as_slice(), victim_rule.as_slice()]),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            ensure_bulk_targets_authorized(&acme, [acme_rule.as_slice(), unpinned_rule.as_slice()]),
            Err(ApiError::Forbidden(_))
        ));
        // Unscoped non-platform editor: unpinned batch ok, mixed batch with victim rule -> 403!
        assert!(ensure_bulk_targets_authorized(&unscoped_editor, [unpinned_rule.as_slice()]).is_ok());
        assert!(matches!(
            ensure_bulk_targets_authorized(
                &unscoped_editor,
                [unpinned_rule.as_slice(), victim_rule.as_slice()]
            ),
            Err(ApiError::Forbidden(_))
        ));
        // Platform admin succeeds across mixed tenants.
        assert!(ensure_bulk_targets_authorized(
            &platform_admin,
            [acme_rule.as_slice(), victim_rule.as_slice(), unpinned_rule.as_slice()]
        )
        .is_ok());
        // Malformed/conflicting caller tenant fails closed even on an empty batch!
        assert!(matches!(
            ensure_bulk_targets_authorized(&bad_caller, std::iter::empty()),
            Err(ApiError::Forbidden(_))
        ));
    }
}
