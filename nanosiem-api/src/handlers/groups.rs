// SPDX-License-Identifier: AGPL-3.0-or-later

//! Group Management API handlers
//!
//! Requirements: 11.2
//!
//! This module provides handlers for:
//! - list_groups() - List all groups with role assignments and member counts
//! - get_group() - Get group details
//! - create_group() - Create a new group
//! - update_group() - Update group details
//! - delete_group() - Delete a group
//! - update_group_roles() - Update group's role assignments
//! - get_group_members() - List members of a group

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, GROUP_CREATED, GROUP_DELETED, GROUP_ROLES_UPDATED,
    GROUP_UPDATED,
};
use nanosiem_core::auth::{
    permissions, CreateGroupRequest, Group, GroupRepositoryError, RoleSummary, UpdateGroupRequest,
    User,
};
use nanosiem_core::typeid::TypeIdParam;

use crate::handlers::AuditExt;
use crate::middleware::{check_permission, AuthContext};
use crate::state::AppState;

/// Error response for group endpoints
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupApiError {
    pub error: String,
    pub message: String,
}

impl GroupApiError {
    pub fn new(error: &str, message: &str) -> Self {
        Self {
            error: error.to_string(),
            message: message.to_string(),
        }
    }

    pub fn from_repo_error(err: &GroupRepositoryError) -> (StatusCode, Self) {
        let (status, error_type) = match err {
            GroupRepositoryError::NotFound(_) => (StatusCode::NOT_FOUND, "group_not_found"),
            GroupRepositoryError::NameExists(_) => (StatusCode::CONFLICT, "name_exists"),
            GroupRepositoryError::CannotModifySystemGroup(_) => {
                (StatusCode::FORBIDDEN, "cannot_modify_system_group")
            }
            GroupRepositoryError::CannotDeleteSystemGroup(_) => {
                (StatusCode::FORBIDDEN, "cannot_delete_system_group")
            }
            GroupRepositoryError::GrantAuthorityChanged => {
                (StatusCode::CONFLICT, "grant_authority_changed")
            }
            // Never echo raw database text to the client (NAN-5742).
            GroupRepositoryError::DatabaseError(e) => {
                tracing::error!(error = %e, "group repository database error");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Self::new("database_error", "An error occurred"),
                );
            }
            // NAN-5742: the delete is refused with a 409. A foreign-key refusal
            // is expected; a broken NOT NULL / CHECK is a schema bug and is
            // logged at error level. The admin sees which constraint.
            GroupRepositoryError::DeleteBlocked(v) => {
                if v.is_foreign_key() {
                    tracing::warn!(constraint = %v.label(), "group delete blocked by a foreign-key reference");
                } else {
                    tracing::error!(
                        sqlstate = %v.sqlstate,
                        table = ?v.table,
                        column = ?v.column,
                        constraint = ?v.constraint,
                        "group delete broke a constraint on a dependent table (schema bug)"
                    );
                }
                return (
                    StatusCode::CONFLICT,
                    Self::new(
                        "group_still_referenced",
                        &format!(
                            "This group is still referenced by other records and cannot be \
                             deleted (constraint {}).",
                            v.label()
                        ),
                    ),
                );
            }
        };

        (status, Self::new(error_type, &err.to_string()))
    }
}

/// Group with details (roles and member count)
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupWithDetails {
    #[serde(flatten)]
    pub group: Group,
    pub roles: Vec<RoleSummary>,
    pub member_count: i64,
}

/// Group list response
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupListResponse {
    pub groups: Vec<GroupWithDetails>,
    pub total: i64,
}

/// List all groups
///
/// Requirements: 11.2 - List groups with role assignments and member counts
///
/// GET /api/groups
#[utoipa::path(
    get,
    path = "/api/groups",
    tag = "groups",
    responses(
        (status = 200, description = "List of all groups with roles and member counts", body = GroupListResponse),
        (status = 403, description = "Forbidden - insufficient permissions", body = GroupApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_groups(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
) -> Result<Json<GroupListResponse>, (StatusCode, Json<GroupApiError>)> {
    check_permission(&auth, permissions::GROUPS_VIEW)
        .map_err(|(s, j)| (s, Json(GroupApiError::new(&j.error, &j.message))))?;

    let accounts = auth.readable_accounts(&state.pool).await.map_err(db_error)?;
    let groups = state.group_repo.list_groups().await.map_err(repo_error)?;
    let mut roles = state.group_repo.roles_by_group().await.map_err(repo_error)?;
    let members = state.group_repo.member_counts(accounts.as_deref()).await.map_err(repo_error)?;

    let groups_with_details: Vec<GroupWithDetails> = groups
        .into_iter()
        .map(|group| GroupWithDetails {
            roles: roles.remove(&group.id).unwrap_or_default(),
            member_count: members.get(&group.id).copied().unwrap_or(0),
            group,
        })
        .filter(|g| g.roles.iter().all(|role| auth.may_see_role_name(&role.name)))
        .collect();

    let total = groups_with_details.len() as i64;
    Ok(Json(GroupListResponse {
        groups: groups_with_details,
        total,
    }))
}

fn repo_error(e: GroupRepositoryError) -> (StatusCode, Json<GroupApiError>) {
    let (status, err) = GroupApiError::from_repo_error(&e);
    (status, Json(err))
}

fn db_error(e: sqlx::Error) -> (StatusCode, Json<GroupApiError>) {
    repo_error(GroupRepositoryError::DatabaseError(e))
}

/// The roles of a group the caller may see. One that carries another tenant's
/// role is not found for a tenant-limited caller (NAN-6308).
async fn visible_group_roles(
    state: &AppState,
    auth: &AuthContext,
    group: Uuid,
) -> Result<Vec<RoleSummary>, (StatusCode, Json<GroupApiError>)> {
    let roles = state.group_repo.get_group_roles(group).await.map_err(repo_error)?;
    if roles.iter().all(|role| auth.may_see_role_name(&role.name)) {
        Ok(roles)
    } else {
        Err(repo_error(GroupRepositoryError::NotFound(group)))
    }
}

/// NAN-6308: a tenant-limited caller changes only groups that carry its own
/// tenant's role and no other tenant's. Any other group is shared, or another
/// tenant's, and changing it would change what other tenants' users can do.
async fn ensure_own_tenant_group(
    state: &AppState,
    auth: &AuthContext,
    group: Uuid,
) -> Result<(), (StatusCode, Json<GroupApiError>)> {
    if !auth.is_limited_to_one_tenant() {
        return Ok(());
    }
    let roles = visible_group_roles(state, auth, group).await?;
    ensure_own_tenant_roles(auth, roles.iter().map(|r| r.name.as_str()))
}

fn ensure_own_tenant_roles<'a>(
    auth: &AuthContext,
    role_names: impl Iterator<Item = &'a str>,
) -> Result<(), (StatusCode, Json<GroupApiError>)> {
    if !auth.is_limited_to_one_tenant() {
        return Ok(());
    }
    let (mut has_own, mut has_other) = (false, false);
    for name in role_names {
        has_own |= auth.is_own_tenant_role(name);
        has_other |= !auth.may_see_role_name(name);
    }
    if has_own && !has_other {
        return Ok(());
    }
    Err((
        StatusCode::FORBIDDEN,
        Json(GroupApiError::new(
            "group_outside_tenant",
            "You can only create or change groups that belong to your own tenant.",
        )),
    ))
}

async fn visible_member_count(
    state: &AppState,
    auth: &AuthContext,
    group: Uuid,
) -> Result<i64, (StatusCode, Json<GroupApiError>)> {
    let accounts = auth.readable_accounts(&state.pool).await.map_err(db_error)?;
    let counts = state.group_repo.member_counts(accounts.as_deref()).await.map_err(repo_error)?;
    Ok(counts.get(&group).copied().unwrap_or(0))
}

/// Get group details
///
/// GET /api/groups/{id}
#[utoipa::path(
    get,
    path = "/api/groups/{id}",
    tag = "groups",
    params(
        ("id" = String, Path, description = "Group ID")
    ),
    responses(
        (status = 200, description = "Group details with roles and member count", body = GroupWithDetails),
        (status = 403, description = "Forbidden - insufficient permissions", body = GroupApiError),
        (status = 404, description = "Group not found", body = GroupApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_group(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<GroupWithDetails>, (StatusCode, Json<GroupApiError>)> {
    check_permission(&auth, permissions::GROUPS_VIEW)
        .map_err(|(s, j)| (s, Json(GroupApiError::new(&j.error, &j.message))))?;

    let group = state.group_repo.get_group(*id).await.map_err(|e| {
        let (status, err) = GroupApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    let roles = visible_group_roles(&state, &auth, *id).await?;

    let member_count = visible_member_count(&state, &auth, *id).await?;

    Ok(Json(GroupWithDetails {
        group,
        roles,
        member_count,
    }))
}

/// Create a new group
///
/// POST /api/groups
#[utoipa::path(
    post,
    path = "/api/groups",
    tag = "groups",
    request_body = CreateGroupRequest,
    responses(
        (status = 201, description = "Group created successfully", body = GroupWithDetails),
        (status = 400, description = "Bad request - unknown role id", body = GroupApiError),
        (status = 403, description = "Forbidden - insufficient permissions", body = GroupApiError),
        (status = 409, description = "Conflict - group name exists or grant authority changed", body = GroupApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_group(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Json(request): Json<CreateGroupRequest>,
) -> Result<(StatusCode, Json<GroupWithDetails>), (StatusCode, Json<GroupApiError>)> {
    check_permission(&auth, permissions::GROUPS_CREATE)
        .map_err(|(s, j)| (s, Json(GroupApiError::new(&j.error, &j.message))))?;

    // NAN-2121: groups:create authorizes creating the group, NOT granting the
    // privileges its roles confer. Deny unless the caller holds every permission
    // conferred by the assigned roles (prevents an Admin-role-bearing group).
    let grant_stamp = crate::handlers::grant_authz::ensure_can_grant_roles(
        &auth,
        &state.pool,
        permissions::GROUPS_CREATE,
        &request.role_ids,
    )
    .await
    .map_err(|g| (g.status, Json(GroupApiError::new(g.code, &g.message))))?;

    if auth.is_limited_to_one_tenant() {
        let names: Vec<String> = sqlx::query_scalar("SELECT name FROM roles WHERE id = ANY($1)")
            .bind(&request.role_ids)
            .fetch_all(&state.pool)
            .await
            .map_err(|e| {
                let (status, err) =
                    GroupApiError::from_repo_error(&GroupRepositoryError::DatabaseError(e));
                (status, Json(err))
            })?;
        ensure_own_tenant_roles(&auth, names.iter().map(String::as_str))?;
    }

    let group = state
        .group_repo
        .create_group_authorized(&request, grant_stamp)
        .await
        .map_err(|e| {
            let (status, err) = GroupApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let roles = state
        .group_repo
        .get_group_roles(group.id)
        .await
        .map_err(repo_error)?;

    let member_count = 0; // New group has no members

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::Group, GROUP_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("group", Some(group.id), Some(group.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok((
        StatusCode::CREATED,
        Json(GroupWithDetails {
            group,
            roles,
            member_count,
        }),
    ))
}

/// Update a group
///
/// PUT /api/groups/{id}
#[utoipa::path(
    put,
    path = "/api/groups/{id}",
    tag = "groups",
    params(
        ("id" = String, Path, description = "Group ID")
    ),
    request_body = UpdateGroupRequest,
    responses(
        (status = 200, description = "Group updated successfully", body = GroupWithDetails),
        (status = 403, description = "Forbidden - insufficient permissions or system group", body = GroupApiError),
        (status = 404, description = "Group not found", body = GroupApiError),
        (status = 409, description = "Conflict - group name already exists", body = GroupApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_group(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateGroupRequest>,
) -> Result<Json<GroupWithDetails>, (StatusCode, Json<GroupApiError>)> {
    check_permission(&auth, permissions::GROUPS_EDIT)
        .map_err(|(s, j)| (s, Json(GroupApiError::new(&j.error, &j.message))))?;
    ensure_own_tenant_group(&state, &auth, *id).await?;

    let group = state
        .group_repo
        .update_group(*id, &request)
        .await
        .map_err(|e| {
            let (status, err) = GroupApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let roles = state
        .group_repo
        .get_group_roles(*id)
        .await
        .map_err(repo_error)?;

    let member_count = visible_member_count(&state, &auth, *id).await?;

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::Group, GROUP_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("group", Some(group.id), Some(group.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(GroupWithDetails {
        group,
        roles,
        member_count,
    }))
}

/// Delete a group
///
/// DELETE /api/groups/{id}
#[utoipa::path(
    delete,
    path = "/api/groups/{id}",
    tag = "groups",
    params(
        ("id" = String, Path, description = "Group ID")
    ),
    responses(
        (status = 204, description = "Group deleted successfully"),
        (status = 403, description = "Forbidden - insufficient permissions or system group", body = GroupApiError),
        (status = 404, description = "Group not found", body = GroupApiError),
        (status = 409, description = "Group is still referenced by other records (group_still_referenced)", body = GroupApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn delete_group(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<StatusCode, (StatusCode, Json<GroupApiError>)> {
    check_permission(&auth, permissions::GROUPS_DELETE)
        .map_err(|(s, j)| (s, Json(GroupApiError::new(&j.error, &j.message))))?;
    ensure_own_tenant_group(&state, &auth, *id).await?;

    // NAN-5027 (sweep): deleting a group strips what it confers from every
    // member — the caller must currently hold all of it.
    crate::handlers::grant_authz::ensure_can_revoke_group(
        &auth,
        &state.pool,
        permissions::GROUPS_DELETE,
        *id,
    )
    .await
    .map_err(|g| (g.status, Json(GroupApiError::new(g.code, &g.message))))?;

    // Get group name for audit before deleting
    let group_name = state
        .group_repo
        .get_group(*id)
        .await
        .map(|g| g.name)
        .unwrap_or_else(|_| "unknown".to_string());

    // NAN-5742: handoffs the delete will cancel (only target is this group),
    // audited after commit.
    #[cfg(feature = "enterprise")]
    let removed = crate::handlers::case_target_removal::RemovedTarget::Group(*id);
    #[cfg(feature = "enterprise")]
    let canceled_candidates =
        crate::handlers::case_target_removal::pending_sole_target(&state.pool, removed).await;

    state.group_repo.delete_group(*id).await.map_err(|e| {
        let (status, err) = GroupApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    #[cfg(feature = "enterprise")]
    crate::handlers::case_target_removal::audit_canceled(
        &state,
        &state.pool,
        &auth.0,
        &client.0,
        removed,
        &canceled_candidates,
    )
    .await;

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::Group, GROUP_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("group", Some(*id), Some(group_name))
            .client_context(&client)
            .build(),
    );

    Ok(StatusCode::NO_CONTENT)
}

/// 409 when two authority checks of one request saw different generations.
fn grant_authority_changed() -> (StatusCode, Json<GroupApiError>) {
    (
        StatusCode::CONFLICT,
        Json(GroupApiError::new(
            "grant_authority_changed",
            "Authorization changed while the request was being validated; retry",
        )),
    )
}

/// Update group roles request
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateGroupRolesRequest {
    #[serde(with = "nanosiem_core::typeid::role::vec")]
    #[schema(value_type = Vec<String>)]
    pub role_ids: Vec<Uuid>,
}

/// Update group's role assignments
///
/// PUT /api/groups/{id}/roles
#[utoipa::path(
    put,
    path = "/api/groups/{id}/roles",
    tag = "groups",
    params(
        ("id" = String, Path, description = "Group ID")
    ),
    request_body = UpdateGroupRolesRequest,
    responses(
        (status = 200, description = "Group roles updated successfully", body = GroupWithDetails),
        (status = 400, description = "Bad request - unknown role id", body = GroupApiError),
        (status = 403, description = "Forbidden - insufficient permissions or system group", body = GroupApiError),
        (status = 404, description = "Group not found", body = GroupApiError),
        (status = 409, description = "Grant authority changed; retry the request", body = GroupApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_group_roles(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateGroupRolesRequest>,
) -> Result<Json<GroupWithDetails>, (StatusCode, Json<GroupApiError>)> {
    check_permission(&auth, permissions::GROUPS_EDIT)
        .map_err(|(s, j)| (s, Json(GroupApiError::new(&j.error, &j.message))))?;
    ensure_own_tenant_group(&state, &auth, *id).await?;

    // NAN-2121: deny unless the caller holds every permission conferred by the
    // roles it is assigning to the group (groups:edit is not authority to grant
    // Admin — including to system groups like `Everyone`).
    let grant_stamp = crate::handlers::grant_authz::ensure_can_grant_roles(
        &auth,
        &state.pool,
        permissions::GROUPS_EDIT,
        &request.role_ids,
    )
    .await
    .map_err(|g| (g.status, Json(GroupApiError::new(g.code, &g.message))))?;
    // NAN-5027 (sweep): replacing the roles also REMOVES what the group confers
    // today from every member — the caller must hold that too. Both checks
    // must observe the same authority generation.
    let revoke_stamp = crate::handlers::grant_authz::ensure_can_revoke_group(
        &auth,
        &state.pool,
        permissions::GROUPS_EDIT,
        *id,
    )
    .await
    .map_err(|g| (g.status, Json(GroupApiError::new(g.code, &g.message))))?;
    if revoke_stamp != grant_stamp {
        return Err(grant_authority_changed());
    }

    state
        .group_repo
        .set_group_roles_authorized(*id, &request.role_ids, grant_stamp)
        .await
        .map_err(|e| {
            let (status, err) = GroupApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let group = state.group_repo.get_group(*id).await.map_err(|e| {
        let (status, err) = GroupApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    let roles = state
        .group_repo
        .get_group_roles(*id)
        .await
        .map_err(repo_error)?;

    let member_count = visible_member_count(&state, &auth, *id).await?;

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::Group, GROUP_ROLES_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("group", Some(group.id), Some(group.name.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "role_ids": request.role_ids,
            }))
            .build(),
    );

    Ok(Json(GroupWithDetails {
        group,
        roles,
        member_count,
    }))
}

/// Group member summary (minimal user info)
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupMemberSummary {
    #[serde(with = "nanosiem_core::typeid::user")]
    #[schema(value_type = String)]
    pub id: Uuid,
    pub email: String,
    pub name: String,
    pub status: String,
    pub last_login_at: Option<chrono::DateTime<chrono::Utc>>,
}

impl From<User> for GroupMemberSummary {
    fn from(user: User) -> Self {
        Self {
            id: user.id,
            email: user.email,
            name: user.name,
            status: user.status,
            last_login_at: user.last_login_at,
        }
    }
}

/// Group members response
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct GroupMembersResponse {
    pub members: Vec<GroupMemberSummary>,
    pub total: i64,
}

/// Get members of a group
///
/// GET /api/groups/{id}/members
#[utoipa::path(
    get,
    path = "/api/groups/{id}/members",
    tag = "groups",
    params(
        ("id" = String, Path, description = "Group ID")
    ),
    responses(
        (status = 200, description = "List of group members", body = GroupMembersResponse),
        (status = 403, description = "Forbidden - insufficient permissions", body = GroupApiError),
        (status = 404, description = "Group not found", body = GroupApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_group_members(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<GroupMembersResponse>, (StatusCode, Json<GroupApiError>)> {
    check_permission(&auth, permissions::GROUPS_VIEW)
        .map_err(|(s, j)| (s, Json(GroupApiError::new(&j.error, &j.message))))?;

    visible_group_roles(&state, &auth, *id).await?;
    let accounts = auth.readable_accounts(&state.pool).await.map_err(db_error)?;
    let mut members = state.group_repo.get_group_members(*id).await.map_err(repo_error)?;
    if let Some(accounts) = accounts {
        members.retain(|m| accounts.contains(&m.id));
    }

    let total = members.len() as i64;
    let members: Vec<GroupMemberSummary> = members.into_iter().map(|u| u.into()).collect();

    Ok(Json(GroupMembersResponse { members, total }))
}

/// OpenAPI documentation for Groups endpoints
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_groups,
        get_group,
        create_group,
        update_group,
        delete_group,
        update_group_roles,
        get_group_members,
    ),
    components(schemas(
        GroupApiError,
        GroupWithDetails,
        GroupListResponse,
        UpdateGroupRolesRequest,
        GroupMemberSummary,
        GroupMembersResponse,
    )),
    tags(
        (name = "groups", description = "Group management endpoints")
    )
)]
pub struct GroupsApiDoc;

#[cfg(test)]
#[path = "groups_error_tests.rs"]
mod groups_error_tests;
