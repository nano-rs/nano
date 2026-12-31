// SPDX-License-Identifier: AGPL-3.0-or-later

//! Source Onboarding Tracker HTTP handlers (`nano/spool` + OCSF 1.10).
//!
//! | Method | Path                                   | Permission         |
//! |--------|----------------------------------------|--------------------|
//! | GET    | `/api/source-onboarding`               | `log_sources:view` |
//! | PATCH  | `/api/source-onboarding/{source_key}`  | `log_sources:edit` |
//! | POST   | `/api/source-onboarding/export.csv`    | `log_sources:view` |

use axum::{
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Utc;
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, LOG_SOURCE_UPDATED};
use nanosiem_core::auth::permissions;
use nanosiem_parsers::log_sources::pipe_route_keys;
use nanosiem_core::models::detection_rule::RuleMode;
use nanosiem_core::query::extract_query_field_refs;
use nanosiem_core::source_onboarding::csv::export_csv;
use nanosiem_core::source_onboarding::repository::{
    SourceOnboardingRepoError, SourceOnboardingRepository,
};
use nanosiem_core::source_onboarding::{
    classify_health, join_overview, normalize_and_validate_source_key, ActiveRuleUsage,
    LiveSourceSnapshot, OnboardingProgress, OnboardingStatus, SourceLiveTelemetry,
    SourceOnboardingItem, SourceOnboardingOverview, SourceOnboardingSummary, TelemetryFlowState,
    UpdateSourceOnboardingInput,
};
use utoipa::OpenApi;

use super::AuditExt;
use crate::error::{ApiError, ErrorResponse};
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

fn resolve_tenant_id(auth: &AuthContext) -> Result<String, ApiError> {
    match auth.explicit_tenant_id() {
        Some(t) if t == nanosiem_core::auth::INVALID_TENANT_SENTINEL => Err(ApiError::Forbidden(
            "Malformed or conflicting tenant role claim".to_string(),
        )),
        Some(t) if !t.trim().is_empty() => Ok(t),
        _ => Ok("default".to_string()),
    }
}

/// Determine whether a detection rule's tenant tag scope is visible to the caller on
/// Source Onboarding Tracker (prevents cross-tenant active-rule count leakage).
fn rule_visible_to_onboarding_caller(
    rule_tags: &[String],
    caller_tenant: Option<&str>,
    enclave_tenant: Option<&str>,
    is_unscoped_system_admin: bool,
) -> bool {
    let rule_scope = nanosiem_core::auth::rule_tenant_scope_from_tags(rule_tags);
    if rule_scope.as_deref() == Some(nanosiem_core::auth::INVALID_TENANT_SENTINEL) {
        return false;
    }
    if let Some(caller_tid) = caller_tenant {
        return match rule_scope.as_deref() {
            Some(rule_tid) => rule_tid.eq_ignore_ascii_case(caller_tid),
            None => {
                enclave_tenant
                    .is_some_and(|eid| eid.eq_ignore_ascii_case(caller_tid))
                    || caller_tid.eq_ignore_ascii_case("default")
            }
        };
    }
    if is_unscoped_system_admin {
        return true;
    }
    rule_scope.is_none()
}

fn map_repo_err(err: SourceOnboardingRepoError) -> ApiError {
    match err {
        SourceOnboardingRepoError::Invalid(msg) => ApiError::ValidationError(msg),
        SourceOnboardingRepoError::Database(e) => {
            tracing::error!(error = %e, "source onboarding storage query failed");
            ApiError::InternalError("Source onboarding storage unavailable".to_string())
        }
    }
}

/// Gather live log source snapshots under the caller's effective RBAC scope
/// (`nano/spool` primary, ClickHouse fallback), plus active detection rule usage.
async fn build_overview(
    state: &AppState,
    auth: &AuthContext,
) -> Result<SourceOnboardingOverview, ApiError> {
    let tenant_id = resolve_tenant_id(auth)?;
    let explicit_tenant = auth.explicit_tenant_id();
    #[cfg(feature = "enterprise")]
    let enclave_tenant = state
        .mssp_enclave
        .as_ref()
        .map(|rt| rt.config.enclave_id.to_string());
    #[cfg(not(feature = "enterprise"))]
    let enclave_tenant: Option<String> = None;
    let effective_nano_tenant = explicit_tenant.clone().or_else(|| enclave_tenant.clone());
    let is_unscoped_system_admin =
        effective_nano_tenant.is_none() && auth.has_permission(permissions::SETTINGS_SYSTEM);
    let scope = auth.effective_viewer_scope();
    let now = Utc::now();
    let backend = if state.nano_ocsf.is_some() {
        "nano_spool"
    } else {
        "clickhouse"
    };

    let repo = SourceOnboardingRepository::new(state.pool.clone());
    let stored = repo.list(&tenant_id).await.map_err(map_repo_err)?;

    let log_sources = state.log_source_service.list(None).await?;
    let mut live_snapshots = Vec::with_capacity(log_sources.len());

    // Compute the RBAC-scoped `nano/spool` telemetry overview ONCE for all sources (O(segments)
    // instead of O(N_sources * segments)) while deriving real 24h OCSF parse rates and classes!
    let spool_overview = state.nano_ocsf.as_ref().map(|nano| {
        // P2-3: when running inside a hosted MSSP enclave and the caller carries no explicit
        // `tenant:` role claim, pin `for_tenant(Some(enclave_id))` instead of clearing
        // `tenant_filter`.
        nano.for_tenant(effective_nano_tenant.clone())
            .telemetry_overview(&scope, now)
    });

    for ls in log_sources {
        let route_keys = pipe_route_keys(&ls);
        // NAN-2059: denied source_types never leak live telemetry.
        let denied = route_keys.iter().any(|k| scope.deny_set().contains(k));
        let (telemetry, inferred_ocsf_classes) = if denied {
            (SourceLiveTelemetry::missing(backend), Vec::new())
        } else if let Some(ref overview) = spool_overview {
            let health =
                nanosiem_search::nano_ocsf::NanoOcsfBackend::log_source_health_from_overview(
                    overview, &ls, now,
                );
            let classes =
                nanosiem_search::nano_ocsf::NanoOcsfBackend::observed_ocsf_classes_from_overview(
                    overview, &ls,
                );
            (
                classify_health(
                    &health,
                    ls.enabled,
                    ls.validation_error.is_some(),
                    backend,
                    now,
                ),
                classes,
            )
        } else {
            let t = match state.log_source_service.get_health(ls.id, &scope).await {
                Ok(health) => classify_health(
                    &health,
                    ls.enabled,
                    ls.validation_error.is_some(),
                    backend,
                    now,
                ),
                Err(_) => SourceLiveTelemetry::missing(backend),
            };
            (t, Vec::new())
        };

        live_snapshots.push(LiveSourceSnapshot {
            id: ls.id,
            name: ls.name,
            vendor: ls.vendor.unwrap_or_default(),
            category: ls.category.unwrap_or_else(|| "other".to_string()),
            enabled: ls.enabled,
            has_validation_error: ls.validation_error.is_some(),
            route_keys,
            telemetry,
            inferred_ocsf_classes,
        });
    }

    // Count active (live/alerting) detection rules visible within the caller's tenant scope
    // so cross-tenant rule counts never leak.
    let read_scope = auth.rule_read_scope();
    let active_rules: Vec<ActiveRuleUsage> = state
        .detection_service
        .list_rules()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| {
            !r.archived
                && matches!(r.mode, RuleMode::Live | RuleMode::Alerting)
                && read_scope.allows(&r.tags)
                && rule_visible_to_onboarding_caller(
                    &r.tags,
                    effective_nano_tenant.as_deref(),
                    enclave_tenant.as_deref(),
                    is_unscoped_system_admin,
                )
        })
        .map(|r| {
            let refs = extract_query_field_refs(&r.query);
            ActiveRuleUsage {
                rule_id: r.id,
                source_types: refs.source_types,
                class_uids: refs.class_uids,
            }
        })
        .collect();

    Ok(join_overview(
        &stored,
        &live_snapshots,
        &active_rules,
        backend,
        now,
    ))
}

/// List per-source onboarding status, live `nano/spool` telemetry readiness,
/// linked live & migrated detection rule counts, and required OCSF 1.10 classes.
#[utoipa::path(
    get,
    path = "/api/source-onboarding",
    tag = "source_onboarding",
    responses(
        (status = 200, description = "Source onboarding overview", body = SourceOnboardingOverview),
        (status = 403, description = "Missing permission: log_sources:view", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_source_onboarding(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<SourceOnboardingOverview>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let overview = build_overview(&state, &auth).await?;
    Ok(Json(overview))
}

/// Update planning fields (`owner`, `targetDate`, `notes`, `status`, `wave`,
/// `priority`, `requiredOcsfClasses`, `linkedLogSourceId`) for one source.
#[utoipa::path(
    patch,
    path = "/api/source-onboarding/{source_key}",
    tag = "source_onboarding",
    params(
        ("source_key" = String, Path, description = "Normalized source onboarding key (e.g. windows_security)")
    ),
    request_body = UpdateSourceOnboardingInput,
    responses(
        (status = 200, description = "Updated source onboarding item", body = SourceOnboardingItem),
        (status = 400, description = "Invalid source key or planning field", body = ErrorResponse),
        (status = 403, description = "Missing permission: log_sources:edit", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn patch_source_onboarding(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(source_key): Path<String>,
    Json(patch): Json<UpdateSourceOnboardingInput>,
) -> Result<Json<SourceOnboardingItem>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_EDIT)?;
    let normalized =
        normalize_and_validate_source_key(&source_key).map_err(ApiError::ValidationError)?;
    let tenant_id = resolve_tenant_id(&auth)?;

    let repo = SourceOnboardingRepository::new(state.pool.clone());
    let updated = repo
        .upsert_patch(&tenant_id, &normalized, &patch, auth.user_id())
        .await
        .map_err(map_repo_err)?;

    state
        .emit_audit_durable(
            AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_UPDATED)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("source_onboarding", None, Some(updated.source_key.clone()))
                .client_context(&client)
                .details(serde_json::json!({
                    "source_key": updated.source_key,
                    "status": updated.status.as_str(),
                    "owner": updated.owner,
                    "target_date": updated.target_date,
                    "priority": updated.priority,
                }))
                .build(),
        )
        .await;

    let overview = build_overview(&state, &auth).await?;
    let enriched = overview
        .items
        .into_iter()
        .find(|i| i.source_key == updated.source_key)
        .ok_or_else(|| ApiError::InternalError("Updated onboarding item missing".to_string()))?;

    Ok(Json(enriched))
}

/// Export the current source onboarding tracker as a spreadsheet-safe CSV
/// (every cell neutralized against Excel/Sheets/LibreOffice formula injection).
#[utoipa::path(
    post,
    path = "/api/source-onboarding/export.csv",
    tag = "source_onboarding",
    responses(
        (status = 200, description = "Formula-injection-safe CSV export", content_type = "text/csv", body = String),
        (status = 403, description = "Missing permission: log_sources:view", body = ErrorResponse),
        (status = 429, description = "Export rate limit exceeded", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn export_source_onboarding_csv(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Response, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let overview = build_overview(&state, &auth).await?;
    let csv_body = export_csv(&overview.items).map_err(ApiError::InternalError)?;

    let mut resp = (StatusCode::OK, csv_body).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/csv; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"source-onboarding.csv\""),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Ok(resp)
}

#[derive(OpenApi)]
#[openapi(
    paths(
        get_source_onboarding,
        patch_source_onboarding,
        export_source_onboarding_csv,
    ),
    components(schemas(
        OnboardingStatus,
        TelemetryFlowState,
        SourceLiveTelemetry,
        OnboardingProgress,
        SourceOnboardingItem,
        SourceOnboardingSummary,
        SourceOnboardingOverview,
        UpdateSourceOnboardingInput,
    ))
)]
pub struct SourceOnboardingApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::source_onboarding::compute_progress;

    #[test]
    fn csv_export_response_neutralizes_formula_injection_cells() {
        let now = Utc::now();
        let telemetry = SourceLiveTelemetry::missing("nano_spool");
        let item = SourceOnboardingItem {
            source_key: "windows_security".into(),
            display_name: "=HYPERLINK(\"https://evil.invalid\",\"click\")".into(),
            vendor: "Microsoft".into(),
            category: "endpoint".into(),
            status: OnboardingStatus::Planned,
            owner: "+cmd|'/c calc'!A0".into(),
            target_date: None,
            priority: 1,
            wave: "Wave 1".into(),
            notes: "@SUM(1+1)".into(),
            required_ocsf_classes: vec![3002],
            linked_log_source_id: None,
            linked_log_source_name: None,
            telemetry: telemetry.clone(),
            live_rule_count: 0,
            migrated_rule_count: 1,
            progress: compute_progress(OnboardingStatus::Planned, None, false, &telemetry, 1, now),
            updated_at: now,
        };

        let csv_text = export_csv(&[item]).expect("export csv");
        assert!(csv_text.contains("\"'=HYPERLINK"));
        assert!(csv_text.contains("'+cmd"));
        assert!(csv_text.contains("'@SUM(1+1)"));
    }

    #[test]
    fn p2_3_resolve_tenant_id_rejects_invalid_tenant_sentinel_and_filters_cross_tenant_rules() {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
        use nanosiem_core::auth::TokenClaims;
        use uuid::Uuid;

        let mk_auth = |roles: Vec<String>| {
            AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: DEFAULT_TOKEN_AUDIENCE.to_string(),
                aud: DEFAULT_TOKEN_ISSUER.to_string(),
                sub: Uuid::now_v7(),
                roles,
                permissions: vec![permissions::LOG_SOURCES_VIEW.to_string()],
                exp: chrono::Utc::now().timestamp() + 60,
                iat: chrono::Utc::now().timestamp(),
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            })
        };

        let conflicting = mk_auth(vec!["tenant:acme".into(), "tenant:globex".into()]);
        assert!(
            matches!(resolve_tenant_id(&conflicting), Err(ApiError::Forbidden(_))),
            "conflicting tenant roles must fail closed with 403"
        );
        let malformed = mk_auth(vec!["tenant:../etc".into()]);
        assert!(
            matches!(resolve_tenant_id(&malformed), Err(ApiError::Forbidden(_))),
            "malformed tenant role must fail closed with 403"
        );
        let acme = mk_auth(vec!["tenant:acme".into()]);
        assert_eq!(resolve_tenant_id(&acme).unwrap(), "acme");

        // Cross-tenant rule filtering: acme sees ONLY tenant:acme, never tenant:globex or malformed!
        assert!(rule_visible_to_onboarding_caller(
            &["tenant:acme".into()],
            Some("acme"),
            None,
            false
        ));
        assert!(!rule_visible_to_onboarding_caller(
            &["tenant:globex".into()],
            Some("acme"),
            None,
            false
        ));
        assert!(!rule_visible_to_onboarding_caller(
            &[],
            Some("acme"),
            None,
            false
        ));
        assert!(!rule_visible_to_onboarding_caller(
            &["tenant:../bad".into()],
            Some("acme"),
            None,
            false
        ));
        // Hosted MSSP enclave operator sees untagged local customer rules too.
        assert!(rule_visible_to_onboarding_caller(
            &[],
            Some("enclave-1"),
            Some("enclave-1"),
            false
        ));
        // Unscoped non-admin sees untagged rules but never foreign tenant-pinned rules.
        assert!(rule_visible_to_onboarding_caller(&[], None, None, false));
        assert!(!rule_visible_to_onboarding_caller(
            &["tenant:globex".into()],
            None,
            None,
            false
        ));
    }

    #[test]
    fn source_key_path_validation_rejects_traversal() {
        assert!(normalize_and_validate_source_key("../etc").is_err());
        assert_eq!(
            normalize_and_validate_source_key("AWS_CloudTrail").unwrap(),
            "aws_cloudtrail"
        );
    }

    #[test]
    fn rbac_boundaries_enforce_log_sources_view_and_edit() {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
        use nanosiem_core::auth::TokenClaims;

        let mk = |perms: &[&str]| {
            AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: DEFAULT_TOKEN_ISSUER.to_string(),
                aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
                sub: uuid::Uuid::now_v7(),
                roles: Vec::new(),
                permissions: perms.iter().map(ToString::to_string).collect(),
                exp: chrono::Utc::now().timestamp() + 60,
                iat: chrono::Utc::now().timestamp(),
                jti: uuid::Uuid::now_v7(),
                purpose: "access".to_string(),
            })
        };

        let no_perms = mk(&[]);
        assert!(matches!(
            ensure_permission(&no_perms, permissions::LOG_SOURCES_VIEW),
            Err(ApiError::Forbidden(_))
        ));

        let view_only = mk(&[permissions::LOG_SOURCES_VIEW]);
        assert!(ensure_permission(&view_only, permissions::LOG_SOURCES_VIEW).is_ok());
        assert!(matches!(
            ensure_permission(&view_only, permissions::LOG_SOURCES_EDIT),
            Err(ApiError::Forbidden(_))
        ));

        let editor = mk(&[permissions::LOG_SOURCES_VIEW, permissions::LOG_SOURCES_EDIT]);
        assert!(ensure_permission(&editor, permissions::LOG_SOURCES_EDIT).is_ok());
    }

    #[test]
    fn migration_434_is_additive_and_declares_all_required_tables() {
        let sql = include_str!("../../../migrations/postgres/434_source_onboarding_and_siem_migration.sql");
        assert!(sql.contains("SET LOCAL lock_timeout = '5s';"));
        for table in [
            "CREATE TABLE IF NOT EXISTS source_onboarding_items",
            "CREATE TABLE IF NOT EXISTS siem_migration_sessions",
            "CREATE TABLE IF NOT EXISTS siem_migration_rule_conversions",
            "CREATE TABLE IF NOT EXISTS detection_rule_synthetic_fixtures",
        ] {
            assert!(sql.contains(table), "migration 434 missing: {table}");
        }
        assert!(
            !sql.to_ascii_uppercase().contains("DROP TABLE"),
            "migration 434 must stay strictly additive (N-1 safe)"
        );
    }
}
