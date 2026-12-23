// SPDX-License-Identifier: AGPL-3.0-or-later

//! Proactive capacity headroom inspection endpoint (`GET /api/system/headroom`).
//!
//! Strictly admin-gated (`settings:system`, fail-closed) because the report exposes
//! internal container memory limits, `nano/spool` segment counts, spill caps, disk volumes,
//! query lane occupancy, and PostgreSQL pool saturation.

use axum::{extract::State, Extension, Json};
use nanosiem_core::auth::permissions;
use nanosiem_core::system_health::{
    HeadroomCategory, HeadroomItem, HeadroomReport, HeadroomStatus,
};

use crate::error::{ApiError, ErrorResponse};
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Enforce fail-closed admin RBAC (`settings:system`) for `/api/system/headroom`.
pub(crate) fn authorize_headroom(auth: &AuthContext) -> Result<(), ApiError> {
    ensure_permission(auth, permissions::SETTINGS_SYSTEM)
}

/// Proactive capacity headroom report
///
/// Returns current utilization and proactive 75% / 85% / 95% headroom bands across
/// container RSS vs cgroup limits, DuckDB spill usage, `nano/spool` active segments,
/// open reader FD pool, L0/L1 compaction backlog, NVMe/PostgreSQL/cache disk usage,
/// query lanes, and PostgreSQL connection pool saturation. Admin-only (`settings:system`).
#[utoipa::path(
    get,
    path = "/api/system/headroom",
    tag = "system",
    responses(
        (status = 200, description = "Proactive capacity headroom report", body = HeadroomReport),
        (status = 401, description = "Authentication required", body = ErrorResponse),
        (status = 403, description = "Requires admin permission settings:system", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_system_headroom(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<HeadroomReport>, ApiError> {
    authorize_headroom(&auth)?;
    let report = crate::state::headroom_monitor::cached_headroom_report(&state).await;
    Ok(Json(report))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(get_system_headroom),
    components(schemas(
        HeadroomReport,
        HeadroomItem,
        HeadroomStatus,
        HeadroomCategory,
    ))
)]
pub struct SystemHeadroomApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::api_key::ApiKeyInfo;
    use utoipa::OpenApi;
    use uuid::Uuid;

    fn auth_with_perms(perms: &[&str]) -> AuthContext {
        AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            user_id: Some(Uuid::now_v7()),
            name: "headroom-test".into(),
            permissions: perms.iter().map(ToString::to_string).collect(),
            agent_lane: false,
        })
    }

    #[test]
    fn authorize_headroom_enforces_admin_settings_system_fail_closed() {
        // Empty permissions -> 403 Forbidden
        let empty = auth_with_perms(&[]);
        assert!(matches!(authorize_headroom(&empty), Err(ApiError::Forbidden(_))));

        // Non-admin read permissions (settings:view, system_health:view, search:execute) -> 403 Forbidden
        let analyst = auth_with_perms(&[
            permissions::SETTINGS_VIEW,
            permissions::SYSTEM_HEALTH_VIEW,
            permissions::SEARCH_EXECUTE,
        ]);
        assert!(matches!(authorize_headroom(&analyst), Err(ApiError::Forbidden(_))));

        // Demo user permissions -> 403 Forbidden
        let demo = auth_with_perms(permissions::DEMO_PERMISSIONS);
        assert!(matches!(authorize_headroom(&demo), Err(ApiError::Forbidden(_))));

        // Admin permission (`settings:system`) -> allowed
        let admin = auth_with_perms(&[permissions::SETTINGS_SYSTEM]);
        assert!(authorize_headroom(&admin).is_ok());
    }

    #[test]
    fn system_headroom_openapi_documents_route_and_schemas() {
        let spec = serde_json::to_value(SystemHeadroomApiDoc::openapi()).expect("serialize spec");
        let op = &spec["paths"]["/api/system/headroom"]["get"];
        assert!(op.is_object(), "/api/system/headroom GET must be registered");
        assert!(op["responses"]["200"]["description"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(op["responses"]["401"]["description"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(op["responses"]["403"]["description"]
            .as_str()
            .is_some_and(|s| s.contains("settings:system")));

        let schemas = spec["components"]["schemas"].as_object().expect("schemas");
        for name in ["HeadroomReport", "HeadroomItem", "HeadroomStatus", "HeadroomCategory"] {
            assert!(schemas.contains_key(name), "missing schema {name}");
        }
    }
}
