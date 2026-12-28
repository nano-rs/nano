// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-source health alert rule endpoints ("Tell me when" on Source Detail, NAN-6187).
//!
//! * `GET /api/log-sources/{id}/health-alerts`: read per-source alert rules
//!   (`log_sources:view` + viewer source scope check; returns clean defaults
//!   when no row exists yet or before migration 447 applies).
//! * `PUT /api/log-sources/{id}/health-alerts`: save per-source alert rules
//!   (`log_sources:edit` + viewer source scope check + strict threshold
//!   validation + enabled/supported notification channel verification + durable audit event).

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, LOG_SOURCE_MONITORING_CHANGED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::log_sources::connect::scope_denies_log_source;
use nanosiem_core::log_sources::health_alerts::{
    HealthAlertRepoError, LogSourceHealthAlertConfig, LogSourceHealthAlertKind,
    LogSourceHealthAlertRepository, NotificationChannelInfo, UpdateLogSourceHealthAlertRequest,
};
use nanosiem_core::log_sources::LogSource;
use nanosiem_core::typeid::TypeIdParam;
use nanosiem_core::webhooks::channels::ChannelType;

use super::AuditExt;
use crate::error::{ApiError, ErrorResponse};
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Enforce that the caller's viewer source scope does not deny this log source.
///
/// Health alert rules expose telemetry-derived timestamps (`last_*_alert_at`)
/// and control out-of-band webhook dispatch, so a principal denied a source's
/// data must not inspect or attach external channels to its alert rules.
/// Returns `404 Not Found` (zero existence oracle, matching `log_source_dependents`;
/// NAN-6187 P3).
pub(crate) fn ensure_health_alerts_scope(
    auth: &AuthContext,
    source: &LogSource,
) -> Result<(), ApiError> {
    if scope_denies_log_source(&auth.effective_viewer_scope(), source) {
        return Err(ApiError::NotFound("Log source not found".into()));
    }
    Ok(())
}

/// Validate that a selected notification channel exists, is enabled, and
/// supports automated delivery (rejects disabled channels and unsupported
/// `email` channels; NAN-6187 P2-8).
pub(crate) fn validate_channel_binding(
    info: Option<&NotificationChannelInfo>,
) -> Result<(), ApiError> {
    let Some(channel) = info else {
        return Err(ApiError::ValidationError(
            "Selected notification channel does not exist".into(),
        ));
    };
    if !channel.enabled {
        return Err(ApiError::ValidationError(format!(
            "Selected notification channel '{}' is disabled",
            channel.name
        )));
    }
    let supported = ChannelType::parse(&channel.channel_type.trim().to_ascii_lowercase())
        .is_some_and(|c| c.supports_delivery());
    if !supported {
        return Err(ApiError::ValidationError(format!(
            "Notification channel type '{}' does not support automated alert delivery",
            channel.channel_type
        )));
    }
    Ok(())
}

fn map_repo_err(err: HealthAlertRepoError) -> ApiError {
    match err {
        HealthAlertRepoError::TableNotMigrated => ApiError::ServiceUnavailable(
            "Health alert settings are temporarily unavailable until database migration completes"
                .into(),
        ),
        HealthAlertRepoError::LogSourceNotFound => {
            ApiError::NotFound("Log source not found".into())
        }
        HealthAlertRepoError::ChannelNotFound => ApiError::ValidationError(
            "Selected notification channel does not exist".into(),
        ),
        HealthAlertRepoError::Database(e) => {
            tracing::error!(error = %e, "log source health alerts database query failed");
            ApiError::InternalError("Failed to access log source health alert settings".into())
        }
    }
}

/// Get per-source health alert settings ("Tell me when").
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/health-alerts",
    tag = "log_sources",
    params(("id" = String, Path, description = "Log source ID")),
    responses(
        (status = 200, description = "Per-source health alert configuration (defaults if not yet customized)", body = LogSourceHealthAlertConfig),
        (status = 403, description = "Forbidden: requires log_sources:view", body = ErrorResponse),
        (status = 404, description = "Log source not found, enrichment source, or denied by viewer source scope", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_health_alerts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<LogSourceHealthAlertConfig>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let source = state.log_source_service.get(*id).await?;
    if source.kind == "enrichment" {
        return Err(ApiError::NotFound(
            "Enrichment sources do not support log health alerts".into(),
        ));
    }
    ensure_health_alerts_scope(&auth, &source)?;
    let repo = LogSourceHealthAlertRepository::new(state.pool.clone());
    let config = repo.get(source.id).await.map_err(map_repo_err)?;
    Ok(Json(config))
}

/// Update per-source health alert settings ("Tell me when").
#[utoipa::path(
    put,
    path = "/api/log-sources/{id}/health-alerts",
    tag = "log_sources",
    params(("id" = String, Path, description = "Log source ID")),
    request_body = UpdateLogSourceHealthAlertRequest,
    responses(
        (status = 200, description = "Updated per-source health alert configuration", body = LogSourceHealthAlertConfig),
        (status = 400, description = "Invalid threshold bounds, disabled channel, unsupported channel type, or unknown notification channel", body = ErrorResponse),
        (status = 403, description = "Forbidden: requires log_sources:edit", body = ErrorResponse),
        (status = 404, description = "Log source not found, enrichment source, or denied by viewer source scope", body = ErrorResponse),
        (status = 503, description = "Health alert storage temporarily unavailable during upgrade", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_health_alerts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateLogSourceHealthAlertRequest>,
) -> Result<Json<LogSourceHealthAlertConfig>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_EDIT)?;
    let source = state.log_source_service.get(*id).await?;
    if source.kind == "enrichment" {
        return Err(ApiError::NotFound(
            "Enrichment sources do not support log health alerts".into(),
        ));
    }
    ensure_health_alerts_scope(&auth, &source)?;

    request.validate().map_err(ApiError::ValidationError)?;

    let repo = LogSourceHealthAlertRepository::new(state.pool.clone());
    if let Some(channel_id) = request.notification_channel_id {
        let info = repo
            .find_channel_info(channel_id)
            .await
            .map_err(map_repo_err)?;
        validate_channel_binding(info.as_ref())?;
    }

    let before = repo.get(source.id).await.map_err(map_repo_err)?;
    let updated = repo
        .upsert(source.id, &request)
        .await
        .map_err(map_repo_err)?;

    state
        .emit_audit_durable(
            AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_MONITORING_CHANGED)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("log_source", Some(source.id), Some(source.name.clone()))
                .client_context(&client)
                .details(serde_json::json!({
                    "surface": "log_source_health_alerts",
                    "before": {
                        "silent_enabled": before.silent_enabled,
                        "silent_minutes": before.silent_minutes,
                        "volume_anomaly_enabled": before.volume_anomaly_enabled,
                        "parse_failure_enabled": before.parse_failure_enabled,
                        "parse_failure_pct": before.parse_failure_pct,
                        "notification_channel_id": before.notification_channel_id,
                    },
                    "after": {
                        "silent_enabled": updated.silent_enabled,
                        "silent_minutes": updated.silent_minutes,
                        "volume_anomaly_enabled": updated.volume_anomaly_enabled,
                        "parse_failure_enabled": updated.parse_failure_enabled,
                        "parse_failure_pct": updated.parse_failure_pct,
                        "notification_channel_id": updated.notification_channel_id,
                    },
                }))
                .build(),
        )
        .await;

    Ok(Json(updated))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(get_health_alerts, update_health_alerts),
    components(schemas(
        LogSourceHealthAlertConfig,
        UpdateLogSourceHealthAlertRequest,
        LogSourceHealthAlertKind,
    )),
    tags((name = "log_sources", description = "Log source management"))
)]
pub struct LogSourceAlertsApiDoc;

#[cfg(test)]
#[path = "log_source_alerts_tests.rs"]
mod tests;
