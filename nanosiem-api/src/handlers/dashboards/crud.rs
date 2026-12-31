// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dashboard CRUD handlers: list, get, create, update, share, delete

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, DASHBOARD_CREATED, DASHBOARD_DELETED, DASHBOARD_SHARED,
    DASHBOARD_UPDATED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::typeid::TypeIdParam;
use nanosiem_core::{
    Dashboard, DashboardRepository, DashboardShareResult, DashboardWithContext, NewDashboard,
    ShareDashboardRequest, UpdateDashboard,
};

use super::export::{
    normalize_dashboard_description, validate_dashboard_name, validate_layout, validate_panels,
};
use super::types::{
    CreateDashboardRequest, DashboardSummary, ListDashboardsQuery, ReassignDashboardRequest,
    UpdateDashboardRequest,
};
use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// List dashboards
///
/// Query params:
/// - filter: "my" (default) for user's own dashboards, "all" for all accessible dashboards,
///   "orphaned" (administrators only) for unshared dashboards whose owner was deleted
/// - limit: page size, 1..=1000 (default 1000); offset: rows to skip (default 0)
#[utoipa::path(
    get,
    path = "/api/dashboards",
    tag = "dashboards",
    params(ListDashboardsQuery),
    responses(
        (status = 200, description = "List of dashboards", body = Vec<DashboardSummary>),
        (status = 403, description = "Forbidden - missing dashboards:view permission"),
    ),
    security(("api_key" = []))
)]
pub async fn list_dashboards(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListDashboardsQuery>,
) -> Result<Json<Vec<DashboardSummary>>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_VIEW)?;

    let repo = DashboardRepository::new(state.pool.clone());

    // Bounded (limit 1..=1000, default 1000; offset >= 0): never an unbounded
    // read of every dashboard's JSONB panels/layout.
    let (limit, offset) = nanosiem_core::db::repository::dashboards::clamp_list_page(
        query.limit,
        query.offset,
    );
    let dashboards = match query.filter.as_str() {
        "orphaned" => {
            acts_on_any_dashboard(&auth)?;
            repo.list_orphaned(limit, offset).await?
        }
        "all" => repo.list_for_user(auth.user_id(), limit, offset).await?,
        _ => repo.list_owned_by_user(auth.user_id(), limit, offset).await?, // "my" or default
    };

    let mut summaries: Vec<DashboardSummary> =
        dashboards.into_iter().map(DashboardSummary::from).collect();
    if let Some(accounts) = auth.readable_accounts(&state.pool).await? {
        summaries.retain(|d| d.owner_id.is_some_and(|owner| accounts.contains(&owner)));
    }

    // Demo isolation (fail-closed): hide dashboards created by other demo users.
    // Fails closed with 500 if demo ownership cannot be verified (matching calibration.rs).
    if auth.claims.roles.iter().any(|r| r == "demo_analyst") {
        let demo_lookup = state
            .try_get_demo_exclude_ids(
                auth.user_id(),
                nanosiem_core::demo::DemoResourceType::Dashboard,
            )
            .await;
        let exclude = resolve_demo_dashboard_exclude_ids(&auth.claims.roles, demo_lookup)?;
        if !exclude.is_empty() {
            summaries.retain(|d| !exclude.contains(&d.id));
        }
    }

    // DSH42: populate `shared_groups` (both `From` impls default it to empty).
    // A share edit seeded from list data would otherwise wipe the real group
    // set, since `share()` replaces groups wholesale. Fetched in one query to
    // avoid an N+1 per dashboard.
    let ids: Vec<_> = summaries.iter().map(|d| d.id).collect();
    let groups_by_dashboard = repo.get_shared_groups_for_dashboards(&ids).await?;
    for summary in &mut summaries {
        if let Some(groups) = groups_by_dashboard.get(&summary.id) {
            summary.shared_groups = groups.clone();
        }
    }

    Ok(Json(summaries))
}

/// Create a new dashboard
#[utoipa::path(
    post,
    path = "/api/dashboards",
    tag = "dashboards",
    request_body = CreateDashboardRequest,
    responses(
        (status = 200, description = "Dashboard created successfully", body = Dashboard),
        (status = 400, description = "Validation error"),
        (status = 403, description = "Forbidden - missing dashboards:create permission"),
    ),
    security(("api_key" = []))
)]
pub async fn create_dashboard(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(mut request): Json<CreateDashboardRequest>,
) -> Result<Json<Dashboard>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_CREATE)?;

    // DSH14 / NAN-6253: enforce the same field limits and description
    // normalization as import on create — name length, description length,
    // panels, layout structure, and visibility.
    validate_create_request(&mut request)?;

    let repo = DashboardRepository::new(state.pool.clone());

    let new_dashboard = NewDashboard {
        name: request.name,
        description: request.description,
        layout: request.layout,
        panels: request.panels,
        refresh_interval: request.refresh_interval,
        owner_id: Some(auth.user_id()),
        visibility: request.visibility,
    };

    let dashboard = repo.create(&new_dashboard).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Dashboard, DASHBOARD_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "dashboard",
                Some(dashboard.id),
                Some(dashboard.name.clone()),
            )
            .client_context(&client)
            .details(serde_json::json!({ "visibility": dashboard.visibility }))
            .build(),
    );

    // Track resource for demo session cleanup
    state.track_demo_resource(
        auth.user_id(),
        nanosiem_core::demo::DemoResourceType::Dashboard,
        dashboard.id,
    );

    Ok(Json(dashboard))
}

/// Get a dashboard by ID (checks access for private dashboards)
#[utoipa::path(
    get,
    path = "/api/dashboards/{id}",
    tag = "dashboards",
    params(
        ("id" = String, Path, description = "Dashboard ID")
    ),
    responses(
        (status = 200, description = "Dashboard details", body = DashboardWithContext),
        (status = 403, description = "Forbidden - access denied or missing dashboards:view permission"),
        (status = 404, description = "Dashboard not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_dashboard(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<DashboardWithContext>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_VIEW)?;
    ensure_dashboard_in_reach(&state, &auth, *id).await?;

    let repo = DashboardRepository::new(state.pool.clone());
    let dashboard = repo.find_by_id_for_user(*id, auth.user_id()).await?;
    Ok(Json(dashboard))
}

/// Update a dashboard (checks access permissions)
#[utoipa::path(
    put,
    path = "/api/dashboards/{id}",
    tag = "dashboards",
    params(
        ("id" = String, Path, description = "Dashboard ID")
    ),
    request_body = UpdateDashboardRequest,
    responses(
        (status = 200, description = "Dashboard updated successfully", body = Dashboard),
        (status = 400, description = "Validation error"),
        (status = 403, description = "Forbidden - not owner or missing dashboards:edit permission"),
        (status = 404, description = "Dashboard not found"),
    ),
    security(("api_key" = []))
)]
pub async fn update_dashboard(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(mut request): Json<UpdateDashboardRequest>,
) -> Result<Json<Dashboard>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_EDIT)?;
    ensure_dashboard_in_reach(&state, &auth, *id).await?;

    // DSH14 / NAN-6253: enforce the same field limits and description
    // normalization as import/create, only for the fields actually being
    // changed (partial PUT).
    validate_update_request(&mut request)?;

    let repo = DashboardRepository::new(state.pool.clone());

    let update = UpdateDashboard {
        name: request.name,
        description: request.description,
        layout: request.layout,
        panels: request.panels,
        refresh_interval: request.refresh_interval,
    };

    // DSH2: owner-or-admin only. Public/legacy (owner-less) dashboards are no
    // longer world-editable by any `dashboards:edit` user — admins go through
    // the explicit admin path (mirrors share/share_as_admin). DSH9: forward the
    // client's last-seen `updated_at` so a concurrent edit yields 409 Conflict
    // instead of a silent clobber.
    let is_admin = acts_on_any_dashboard(&auth).is_ok();
    let dashboard = if is_admin {
        repo.update_as_admin(*id, &update, request.expected_updated_at)
            .await?
    } else {
        repo.update_owned(*id, auth.user_id(), &update, request.expected_updated_at)
            .await?
    };

    state.emit_audit(
        AuditEvent::builder(AuditSource::Dashboard, DASHBOARD_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "dashboard",
                Some(dashboard.id),
                Some(dashboard.name.clone()),
            )
            .client_context(&client)
            .build(),
    );

    Ok(Json(dashboard))
}

/// Share a dashboard (owner only)
///
/// Changes the visibility of a dashboard and optionally shares with groups.
#[utoipa::path(
    post,
    path = "/api/dashboards/{id}/share",
    tag = "dashboards",
    params(
        ("id" = String, Path, description = "Dashboard ID")
    ),
    request_body = ShareDashboardRequest,
    responses(
        (status = 200, description = "Dashboard sharing updated successfully", body = DashboardShareResult),
        (status = 400, description = "Validation error"),
        (status = 403, description = "Forbidden - not owner or missing dashboards:edit permission"),
        (status = 404, description = "Dashboard not found"),
    ),
    security(("api_key" = []))
)]
pub async fn share_dashboard(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(dashboard_id): Path<TypeIdParam>,
    Json(request): Json<ShareDashboardRequest>,
) -> Result<Json<DashboardShareResult>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_EDIT)?;
    ensure_dashboard_in_reach(&state, &auth, *dashboard_id).await?;

    // Validate visibility
    let visibility = request.visibility.as_str();
    if !["public", "group", "private"].contains(&visibility) {
        return Err(ApiError::ValidationError(format!(
            "Invalid visibility '{}'. Must be one of: public, group, private",
            visibility
        )));
    }

    // Require group_ids when visibility is 'group'
    if visibility == "group" {
        let group_ids = request.group_ids.as_ref();
        if group_ids.is_none() || group_ids.map(|g| g.is_empty()).unwrap_or(true) {
            return Err(ApiError::ValidationError(
                "group_ids is required when visibility is 'group'".to_string(),
            ));
        }
    }

    let groups = request.group_ids.as_deref().unwrap_or_default();
    auth.ensure_groups_in_reach(&state.pool, groups).await?;

    let repo = DashboardRepository::new(state.pool.clone());

    // Check if user is admin (for share_as_admin)
    let is_admin = acts_on_any_dashboard(&auth).is_ok();

    // Security: Defense-in-depth ownership check at handler level
    // Non-admins must own the dashboard to change its sharing settings
    if !is_admin {
        let dashboard = repo
            .find_by_id_for_user(*dashboard_id, auth.user_id())
            .await?;
        if dashboard.owner_id != Some(auth.user_id()) {
            return Err(ApiError::Forbidden(
                "Only the dashboard owner can change sharing settings".to_string(),
            ));
        }
    }

    let mut result = if is_admin {
        repo.share_as_admin(*dashboard_id, &request, auth.user_id())
            .await?
    } else {
        repo.share(*dashboard_id, &request, auth.user_id()).await?
    };

    state.emit_audit(
        AuditEvent::builder(AuditSource::Dashboard, DASHBOARD_SHARED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("dashboard", Some(*dashboard_id), None)
            .client_context(&client)
            .details(serde_json::json!({ "visibility": request.visibility }))
            .build(),
    );

    // The response names only people the sharer may already know about.
    nanosiem_core::db::repository::share_disclosure::limit_affected_people(
        &state.pool,
        auth.user_id(),
        auth.has_permission(permissions::USERS_VIEW) || auth.has_permission(permissions::GROUPS_VIEW),
        &mut result.users_who_lost_access,
    )
    .await;
    if let Some(accounts) = auth.readable_accounts(&state.pool).await? {
        result.users_who_lost_access.retain(|user| accounts.contains(&user.user_id));
    }
    Ok(Json(result))
}

/// Dashboards record no tenant, so acting on ones the caller does not own needs
/// an administrator who is not limited to one tenant.
fn acts_on_any_dashboard(auth: &AuthContext) -> Result<(), ApiError> {
    ensure_permission(auth, permissions::SETTINGS_SYSTEM)?;
    crate::handlers::settings::ensure_not_tenant_limited(auth)
}

/// Give a dashboard whose owner was deleted to another user
///
/// Its visibility does not change: a private dashboard becomes private to the
/// new owner. List the candidates with `GET /api/dashboards?filter=orphaned`.
#[utoipa::path(
    put,
    path = "/api/dashboards/{id}/owner",
    tag = "dashboards",
    params(
        ("id" = String, Path, description = "Dashboard ID")
    ),
    request_body = ReassignDashboardRequest,
    responses(
        (status = 200, description = "Dashboard has a new owner", body = Dashboard),
        (status = 400, description = "The new owner does not exist or is not active"),
        (status = 403, description = "Forbidden - needs dashboards:edit and settings:system, and no tenant limit"),
        (status = 404, description = "Dashboard not found"),
        (status = 409, description = "The dashboard already has an owner"),
    ),
    security(("api_key" = []))
)]
pub async fn reassign_dashboard_owner(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<ReassignDashboardRequest>,
) -> Result<Json<Dashboard>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_EDIT)?;
    acts_on_any_dashboard(&auth)?;

    let owner = state.user_repo.get_user_by_id(request.owner_id).await;
    if !owner.is_ok_and(|user| user.status == "active") {
        return Err(ApiError::BadRequest("The new owner must be an active user".to_string()));
    }

    let dashboard = DashboardRepository::new(state.pool.clone())
        .reassign_owner(*id, request.owner_id)
        .await
        .map_err(|error| match error {
            nanosiem_core::db::repository::DashboardRepositoryError::Conflict(_) => {
                ApiError::Conflict("This dashboard already has an owner.".to_string())
            }
            other => other.into(),
        })?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Dashboard, DASHBOARD_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("dashboard", Some(dashboard.id), Some(dashboard.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({ "new_owner_id": request.owner_id }))
            .build(),
    );

    Ok(Json(dashboard))
}

/// Delete a dashboard (only owner can delete their private dashboards)
#[utoipa::path(
    delete,
    path = "/api/dashboards/{id}",
    tag = "dashboards",
    params(
        ("id" = String, Path, description = "Dashboard ID")
    ),
    responses(
        (status = 200, description = "Dashboard deleted successfully"),
        (status = 403, description = "Forbidden - missing dashboards:delete permission, or a dashboard the caller can see but does not own"),
        (status = 404, description = "Dashboard not found, or not visible to the caller (existence is not disclosed)"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_dashboard(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::DASHBOARDS_DELETE)?;
    ensure_dashboard_in_reach(&state, &auth, *id).await?;

    let repo = DashboardRepository::new(state.pool.clone());
    // DSH2: owner-or-admin only. Legacy (owner-less) dashboards are no longer
    // deletable by arbitrary users; admins use the explicit admin path.
    let is_admin = acts_on_any_dashboard(&auth).is_ok();
    if is_admin {
        repo.delete_as_admin(*id).await?;
    } else {
        repo.delete_owned(*id, auth.user_id()).await?;
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Dashboard, DASHBOARD_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("dashboard", Some(*id), None)
            .client_context(&client)
            .build(),
    );

    Ok(Json(serde_json::json!({ "success": true })))
}

// ============================================================================
// Validation & Demo Isolation Helpers
// ============================================================================

/// Validate visibility on `POST /api/dashboards`.
///
/// `CreateDashboardRequest` carries no `group_ids`, so creating a dashboard
/// directly with `visibility: "group"` would leave an orphaned group-scoped
/// dashboard with zero shared groups (inconsistent with `share_dashboard`,
/// which requires non-empty `group_ids`).
pub(super) fn validate_create_visibility(visibility: &str) -> Result<(), ApiError> {
    match visibility {
        "public" | "private" => Ok(()),
        "group" => Err(ApiError::ValidationError(
            "Cannot create a dashboard with visibility 'group' without group_ids; create it as 'private' and use POST /api/dashboards/{id}/share to share with groups".to_string(),
        )),
        _ => Err(ApiError::ValidationError(format!(
            "Invalid visibility '{}'. Must be one of: public, private",
            visibility
        ))),
    }
}

/// Validate and normalize all fields on `POST /api/dashboards`.
fn validate_create_request(request: &mut CreateDashboardRequest) -> Result<(), ApiError> {
    validate_dashboard_name(&request.name)?;
    request.description = normalize_dashboard_description(request.description.take())?;
    validate_layout(&request.layout)?;
    validate_panels(&request.panels)?;
    validate_create_visibility(&request.visibility)?;
    Ok(())
}

/// Validate and normalize changed fields on `PUT /api/dashboards/{id}`.
///
/// Preserves tri-state semantics for `description`:
/// - `None` (absent) -> unchanged (`None`)
/// - `Some(None)` (explicit JSON `null`) -> clear (`Some(None)`)
/// - `Some(Some(s))` -> trimmed non-empty `Some(Some(trimmed))`, or `Some(None)` if blank-only
fn validate_update_request(request: &mut UpdateDashboardRequest) -> Result<(), ApiError> {
    if let Some(ref name) = request.name {
        validate_dashboard_name(name)?;
    }
    if let Some(desc_opt) = request.description.take() {
        request.description = Some(normalize_dashboard_description(desc_opt)?);
    }
    if let Some(ref layout) = request.layout {
        validate_layout(layout)?;
    }
    if let Some(ref panels) = request.panels {
        validate_panels(panels)?;
    }
    Ok(())
}

/// Fail-closed demo-isolation exclusion resolver (matching `calibration.rs`):
/// returns `500 InternalError` if demo ownership verification fails for a
/// `demo_analyst` instead of failing open to an empty exclusion set.
pub(super) fn resolve_demo_dashboard_exclude_ids(
    roles: &[String],
    demo_lookup: Result<std::collections::HashSet<uuid::Uuid>, String>,
) -> Result<std::collections::HashSet<uuid::Uuid>, ApiError> {
    if !roles.iter().any(|r| r == "demo_analyst") {
        return Ok(std::collections::HashSet::new());
    }
    demo_lookup.map_err(|e| {
        tracing::error!(error = %e, "demo ownership lookup failed; denying dashboard access");
        ApiError::InternalError("Failed to verify demo resource ownership".to_string())
    })
}

/// Pure fail-closed demo-isolation check for single-dashboard read, export,
/// and mutation handlers: returns `500 InternalError` on ownership-lookup
/// failure and `404 Not Found` when `dashboard_id` belongs to another demo
/// session (avoiding 403-vs-404 existence oracles on update/share/delete).
pub(super) fn check_demo_dashboard_exclusion(
    roles: &[String],
    dashboard_id: uuid::Uuid,
    demo_lookup: Result<std::collections::HashSet<uuid::Uuid>, String>,
) -> Result<(), ApiError> {
    let exclude = resolve_demo_dashboard_exclude_ids(roles, demo_lookup)?;
    if exclude.contains(&dashboard_id) {
        return Err(ApiError::NotFound("Dashboard not found".to_string()));
    }
    Ok(())
}

/// Enforce fail-closed demo isolation on single-dashboard read, export, and
/// mutation endpoints (`get`, `export`, `update`, `share`, `delete`).
pub(crate) async fn ensure_dashboard_in_reach(
    state: &AppState,
    auth: &AuthContext,
    dashboard_id: uuid::Uuid,
) -> Result<(), ApiError> {
    // NAN-6308: a shared dashboard is still another tenant's when its owner is.
    if let Some(accounts) = auth.readable_accounts(&state.pool).await? {
        let owner: Option<Option<uuid::Uuid>> =
            sqlx::query_scalar("SELECT owner_id FROM dashboards WHERE id = $1")
                .bind(dashboard_id)
                .fetch_optional(&state.pool)
                .await?;
        if !owner.flatten().is_some_and(|owner| accounts.contains(&owner)) {
            return Err(ApiError::NotFound("Dashboard not found".to_string()));
        }
    }
    if !auth.claims.roles.iter().any(|r| r == "demo_analyst") {
        return Ok(());
    }
    let demo_lookup = state
        .try_get_demo_exclude_ids(
            auth.user_id(),
            nanosiem_core::demo::DemoResourceType::Dashboard,
        )
        .await;
    check_demo_dashboard_exclusion(&auth.claims.roles, dashboard_id, demo_lookup)
}

#[cfg(test)]
mod tests {
    use super::super::types::MAX_DESCRIPTION_LENGTH;
    use super::*;

    /// NAN-6308 review round 1, P1 7: `settings:system` with a tenant claim is
    /// not authority over other tenants' dashboards.
    #[test]
    fn only_an_admin_of_every_tenant_acts_on_any_dashboard() {
        use crate::handlers::test_callers::caller;
        let system = &[permissions::SETTINGS_SYSTEM][..];
        assert!(acts_on_any_dashboard(&caller(&["admin"], system, &[])).is_ok());
        assert!(acts_on_any_dashboard(&caller(&["ops"], system, &["hr"])).is_ok());
        for (roles, held) in [
            (&["admin", "tenant:acme"][..], system),
            (&["admin", "tenant:"], system),
            (&["analyst"], &[permissions::DASHBOARDS_VIEW][..]),
            (&["viewer"], &[]),
        ] {
            assert!(acts_on_any_dashboard(&caller(roles, held, &[])).is_err(), "{roles:?}");
        }
    }

    use std::collections::HashSet;
    use uuid::Uuid;

    fn valid_create_req(visibility: &str, description: Option<String>) -> CreateDashboardRequest {
        CreateDashboardRequest {
            name: "SOC Overview".to_string(),
            description,
            layout: serde_json::json!({ "columns": 12, "rowHeight": 80, "items": [] }),
            panels: serde_json::json!([]),
            refresh_interval: None,
            visibility: visibility.to_string(),
        }
    }

    #[test]
    fn create_visibility_rejects_orphaned_group_and_invalid_values() {
        assert!(validate_create_visibility("private").is_ok());
        assert!(validate_create_visibility("public").is_ok());

        let group_err = validate_create_visibility("group")
            .expect_err("group visibility without group_ids must be rejected on create");
        assert!(
            matches!(group_err, ApiError::ValidationError(ref msg) if msg.contains("group_ids")),
            "expected ValidationError mentioning group_ids, got {group_err:?}"
        );

        let bad_err = validate_create_visibility("internal")
            .expect_err("unknown visibility must be rejected");
        assert!(matches!(bad_err, ApiError::ValidationError(_)));
    }

    #[test]
    fn create_request_enforces_max_description_length_unicode_and_normalizes() {
        // Multi-byte Unicode at exact char limit (4000 UTF-8 bytes, 2000 chars) succeeds
        let unicode_at_limit = "é".repeat(MAX_DESCRIPTION_LENGTH);
        let mut at_limit = valid_create_req("private", Some(format!("  {unicode_at_limit}  ")));
        assert!(validate_create_request(&mut at_limit).is_ok());
        assert_eq!(at_limit.description, Some(unicode_at_limit));

        // Multi-byte Unicode over char limit is rejected with char count
        let mut over_limit =
            valid_create_req("private", Some("é".repeat(MAX_DESCRIPTION_LENGTH + 1)));
        let err = validate_create_request(&mut over_limit)
            .expect_err("description over MAX_DESCRIPTION_LENGTH chars must fail create");
        assert!(
            matches!(
                err,
                ApiError::ValidationError(ref msg)
                    if msg.contains("description too long")
                        && msg.contains(&format!("{} chars", MAX_DESCRIPTION_LENGTH + 1))
            ),
            "expected ValidationError with char count, got {err:?}"
        );

        // Blank-only description normalizes to None
        let mut blank_desc = valid_create_req("private", Some("   \t\n  ".to_string()));
        assert!(validate_create_request(&mut blank_desc).is_ok());
        assert_eq!(blank_desc.description, None);

        let mut group_req = valid_create_req("group", None);
        assert!(validate_create_request(&mut group_req).is_err());
    }

    #[test]
    fn update_request_enforces_max_description_length_unicode_and_normalizes_tristate() {
        let mut clear_req: UpdateDashboardRequest = serde_json::from_value(serde_json::json!({
            "description": null
        }))
        .expect("deserialize explicit null description");
        assert!(validate_update_request(&mut clear_req).is_ok());
        assert_eq!(clear_req.description, Some(None));

        let mut absent_req: UpdateDashboardRequest = serde_json::from_value(serde_json::json!({
            "name": "Renamed"
        }))
        .expect("deserialize absent description");
        assert!(validate_update_request(&mut absent_req).is_ok());
        assert_eq!(absent_req.description, None);

        let mut blank_req: UpdateDashboardRequest = serde_json::from_value(serde_json::json!({
            "description": "   \t  "
        }))
        .expect("deserialize blank description");
        assert!(validate_update_request(&mut blank_req).is_ok());
        assert_eq!(blank_req.description, Some(None));

        let unicode_at_limit = "é".repeat(MAX_DESCRIPTION_LENGTH);
        let mut at_limit_req: UpdateDashboardRequest = serde_json::from_value(serde_json::json!({
            "description": format!("  {unicode_at_limit}  ")
        }))
        .expect("deserialize max-length unicode description");
        assert!(validate_update_request(&mut at_limit_req).is_ok());
        assert_eq!(at_limit_req.description, Some(Some(unicode_at_limit)));

        let mut over_limit_req: UpdateDashboardRequest =
            serde_json::from_value(serde_json::json!({
                "description": "é".repeat(MAX_DESCRIPTION_LENGTH + 1)
            }))
            .expect("deserialize over-length unicode description");
        let err = validate_update_request(&mut over_limit_req)
            .expect_err("description over MAX_DESCRIPTION_LENGTH chars must fail update");
        assert!(
            matches!(
                err,
                ApiError::ValidationError(ref msg)
                    if msg.contains("description too long")
                        && msg.contains(&format!("{} chars", MAX_DESCRIPTION_LENGTH + 1))
            ),
            "expected ValidationError with char count, got {err:?}"
        );
    }

    #[test]
    fn demo_isolation_fails_closed_and_returns_404_for_other_demo_users_dashboard() {
        let other_demo_dash = Uuid::now_v7();
        let own_demo_dash = Uuid::now_v7();
        let exclude: HashSet<Uuid> = [other_demo_dash].into_iter().collect();

        let demo_roles = vec!["demo_analyst".to_string()];

        // Excluded dashboard yields 404 (not 403) across read/export/update/share/delete guards.
        let err = check_demo_dashboard_exclusion(&demo_roles, other_demo_dash, Ok(exclude.clone()))
            .expect_err("demo_analyst must receive 404 for another demo user's dashboard");
        assert!(
            matches!(err, ApiError::NotFound(_)),
            "expected ApiError::NotFound, got {err:?}"
        );

        assert!(
            check_demo_dashboard_exclusion(&demo_roles, own_demo_dash, Ok(exclude.clone())).is_ok(),
            "demo_analyst must retain access to dashboards outside exclude set"
        );

        // Fail-closed: if demo_service is unavailable or errors, demo_analyst gets 500 InternalError
        // on both list (`resolve_demo_dashboard_exclude_ids`) and single-resource operations.
        let list_err = resolve_demo_dashboard_exclude_ids(
            &demo_roles,
            Err("demo isolation service unavailable".to_string()),
        )
        .expect_err("list_dashboards demo isolation must fail closed on lookup error");
        assert!(
            matches!(list_err, ApiError::InternalError(ref msg) if msg == "Failed to verify demo resource ownership"),
            "expected fail-closed InternalError, got {list_err:?}"
        );

        let single_err = check_demo_dashboard_exclusion(
            &demo_roles,
            other_demo_dash,
            Err("db connection reset".to_string()),
        )
        .expect_err("single-dashboard demo isolation must fail closed on lookup error");
        assert!(
            matches!(single_err, ApiError::InternalError(ref msg) if msg == "Failed to verify demo resource ownership"),
            "expected fail-closed InternalError, got {single_err:?}"
        );

        // Non-demo roles are unaffected even if demo lookup errors or ID is excluded.
        let admin_roles = vec!["admin".to_string()];
        assert!(
            check_demo_dashboard_exclusion(&admin_roles, other_demo_dash, Ok(exclude)).is_ok(),
            "non-demo roles are unaffected by demo exclusion set"
        );
        assert!(
            check_demo_dashboard_exclusion(
                &admin_roles,
                other_demo_dash,
                Err("demo isolation service unavailable".to_string())
            )
            .is_ok(),
            "non-demo roles must not fail when demo service is absent"
        );
    }

    #[test]
    fn demo_mutation_handlers_guard_before_validation_and_ownership() {
        // Guard-order check: verify that for a demo_analyst targeting another demo user's
        // dashboard, the demo exclusion check returns 404 BEFORE any update/share/delete
        // validation or ownership check can produce a 400/403 existence oracle.
        let other_demo_dash = Uuid::now_v7();
        let exclude: HashSet<Uuid> = [other_demo_dash].into_iter().collect();
        let demo_roles = vec!["demo_analyst".to_string()];

        // Simulate update / share / delete guard sequence: demo check runs first.
        let update_guard = check_demo_dashboard_exclusion(&demo_roles, other_demo_dash, Ok(exclude.clone()))
            .and_then(|()| {
                let mut invalid_update = UpdateDashboardRequest {
                    name: Some("".to_string()),
                    description: None,
                    layout: None,
                    panels: None,
                    refresh_interval: None,
                    expected_updated_at: None,
                };
                validate_update_request(&mut invalid_update)
            });
        assert!(
            matches!(update_guard, Err(ApiError::NotFound(_))),
            "excluded demo dashboard on update must return 404 before validation, got {update_guard:?}"
        );

        let share_guard = check_demo_dashboard_exclusion(&demo_roles, other_demo_dash, Ok(exclude.clone()))
            .and_then(|()| Err::<(), ApiError>(ApiError::Forbidden("not owner".to_string())));
        assert!(
            matches!(share_guard, Err(ApiError::NotFound(_))),
            "excluded demo dashboard on share must return 404 before 403 ownership check, got {share_guard:?}"
        );

        let delete_guard = check_demo_dashboard_exclusion(&demo_roles, other_demo_dash, Ok(exclude))
            .and_then(|()| Err::<(), ApiError>(ApiError::Forbidden("not owner".to_string())));
        assert!(
            matches!(delete_guard, Err(ApiError::NotFound(_))),
            "excluded demo dashboard on delete must return 404 before 403 ownership check, got {delete_guard:?}"
        );
    }
}
