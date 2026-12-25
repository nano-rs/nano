// SPDX-License-Identifier: AGPL-3.0-or-later

//! Prevalence settings handlers — configuration management

use axum::http::StatusCode;
use axum::{extract::State, Extension, Json};
use serde::{Deserialize, Serialize};
use tracing::error;

use crate::handlers::AuditExt;
use crate::middleware::{check_permission, AuthContext};
use crate::state::AppState;
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, SETTINGS_UPDATED};
use nanosiem_core::auth::permissions;
use nanosiem_core::prevalence::{PrevalenceConfig, PrevalenceSettings, PrevalenceSettingsError};

/// Rolling prevalence baseline window enforced by `nano-spool`'s `PrevalenceBuilder` (days).
pub(crate) const NANOSTORE_PREVALENCE_RETENTION_DAYS: u32 = 30;

fn response_for_mode(config: PrevalenceConfig, is_nanostore: bool) -> PrevalenceSettingsResponse {
    let mut resp = PrevalenceSettingsResponse::from(config);
    if is_nanostore {
        resp.retention_days = NANOSTORE_PREVALENCE_RETENTION_DAYS;
    }
    resp
}

/// Response for prevalence settings
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PrevalenceSettingsResponse {
    /// Number of hosts below which an artifact is considered "rare"
    pub rarity_threshold: u64,
    /// Whether hash tracking is enabled
    pub enable_hash_tracking: bool,
    /// Whether domain tracking is enabled
    pub enable_domain_tracking: bool,
    /// Whether IP-address tracking is enabled (gates the IP prevalence lanes)
    pub enable_ip_tracking: bool,
    /// Number of days prevalence data is retained.
    ///
    /// NOTE: informational only. ClickHouse TTLs are fixed in the schema DDL and
    /// are NOT driven by this value, so it is read-only and cannot be changed via
    /// the PUT endpoint (P1 audit — previously accepted but wired to nothing).
    pub retention_days: u32,
    /// Cache TTL in seconds
    pub cache_ttl_seconds: u64,
}

impl From<PrevalenceConfig> for PrevalenceSettingsResponse {
    fn from(config: PrevalenceConfig) -> Self {
        Self {
            rarity_threshold: config.rarity_threshold,
            enable_hash_tracking: config.enable_hash_tracking,
            enable_domain_tracking: config.enable_domain_tracking,
            enable_ip_tracking: config.enable_ip_tracking,
            retention_days: config.retention_days,
            cache_ttl_seconds: config.cache_ttl_seconds,
        }
    }
}

/// Request to update prevalence settings
///
/// Only provided fields are updated. `retention_days` is intentionally NOT
/// accepted: ClickHouse TTLs are fixed in DDL, so a retention value here would
/// silently do nothing (P1 audit).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdatePrevalenceSettingsRequest {
    /// Number of hosts below which an artifact is considered "rare" (1-1000)
    pub rarity_threshold: Option<u64>,
    /// Whether to enable hash tracking
    pub enable_hash_tracking: Option<bool>,
    /// Whether to enable domain tracking
    pub enable_domain_tracking: Option<bool>,
    /// Whether to enable IP-address tracking (gates the IP prevalence lanes)
    pub enable_ip_tracking: Option<bool>,
    /// Cache TTL in seconds (0-3600)
    pub cache_ttl_seconds: Option<u64>,
}

/// Convert PrevalenceSettingsError to HTTP response
pub(super) fn prevalence_settings_error_to_response(
    err: PrevalenceSettingsError,
) -> (StatusCode, String) {
    match &err {
        PrevalenceSettingsError::InvalidRarityThreshold(_)
        | PrevalenceSettingsError::InvalidRetentionDays(_)
        | PrevalenceSettingsError::InvalidCacheTtl(_) => (StatusCode::BAD_REQUEST, err.to_string()),
        PrevalenceSettingsError::Database(_) => {
            error!("Database error in prevalence settings: {}", err);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Database error".to_string(),
            )
        }
    }
}

/// GET /api/settings/prevalence
///
/// Get current prevalence tracking settings.
/// Requirements: 8.1, 8.2, 8.3, 8.4
#[utoipa::path(
    get,
    path = "/api/settings/prevalence",
    tag = "prevalence",
    responses(
        (status = 200, description = "Current prevalence settings", body = PrevalenceSettingsResponse),
        (status = 403, description = "Forbidden - Missing permission: prevalence:configure"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_prevalence_settings(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<PrevalenceSettingsResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_CONFIGURE).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:configure".to_string(),
        )
    })?;

    let settings = PrevalenceSettings::new(state.pool.clone());
    let config = settings
        .get_config()
        .await
        .map_err(prevalence_settings_error_to_response)?;

    Ok(Json(response_for_mode(config, state.nano_ocsf.is_some())))
}

/// PUT /api/settings/prevalence
///
/// Update prevalence tracking settings.
/// Only provided fields are updated.
/// Changes are applied immediately without restart (hot-reload).
/// Requirements: 8.1, 8.2, 8.3, 8.4, 8.5
#[utoipa::path(
    put,
    path = "/api/settings/prevalence",
    tag = "prevalence",
    request_body = UpdatePrevalenceSettingsRequest,
    responses(
        (status = 200, description = "Updated prevalence settings", body = PrevalenceSettingsResponse),
        (status = 400, description = "Bad request - Invalid settings"),
        (status = 403, description = "Forbidden - Missing permission: prevalence:configure"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_prevalence_settings(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<UpdatePrevalenceSettingsRequest>,
) -> Result<Json<PrevalenceSettingsResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_CONFIGURE).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:configure".to_string(),
        )
    })?;

    let settings = PrevalenceSettings::new(state.pool.clone());

    // Get current config
    let before = settings
        .get_config()
        .await
        .map_err(prevalence_settings_error_to_response)?;
    let mut config = before.clone();

    // Apply updates. `retention_days` is deliberately not settable — ClickHouse TTLs are
    // fixed in DDL and nanostore maintains a rolling 30-day prevalence window.
    if let Some(rarity_threshold) = request.rarity_threshold {
        config.rarity_threshold = rarity_threshold;
    }
    if let Some(enable_hash_tracking) = request.enable_hash_tracking {
        config.enable_hash_tracking = enable_hash_tracking;
    }
    if let Some(enable_domain_tracking) = request.enable_domain_tracking {
        config.enable_domain_tracking = enable_domain_tracking;
    }
    if let Some(enable_ip_tracking) = request.enable_ip_tracking {
        config.enable_ip_tracking = enable_ip_tracking;
    }
    if let Some(cache_ttl_seconds) = request.cache_ttl_seconds {
        config.cache_ttl_seconds = cache_ttl_seconds;
    }

    // Save updated config
    let updated = settings
        .update_config(config)
        .await
        .map_err(prevalence_settings_error_to_response)?;

    // Hot-reload (P0/P1): propagate updated rarity_threshold + tracking toggles immediately to
    // BOTH the in-process ClickHouse PrevalenceService AND `state.nano_ocsf` (Gear-1, pipes,
    // detections, retro-hunts, API `| prevalence`). Other pods pick up changes within 60s.
    if let Some(ref nano) = state.nano_ocsf {
        nano.set_prevalence_settings(
            updated.rarity_threshold,
            updated.enable_hash_tracking,
            updated.enable_domain_tracking,
            updated.enable_ip_tracking,
        );
    }
    state
        .prevalence_service
        .update_config(updated.clone())
        .await;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Settings, SETTINGS_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("settings", None, Some("prevalence".to_string()))
            .client_context(&client)
            .details(nanosiem_core::audit::changes::changes_between(
                &before, &updated,
            ))
            .build(),
    );

    Ok(Json(response_for_mode(updated, state.nano_ocsf.is_some())))
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod settings_tests;
