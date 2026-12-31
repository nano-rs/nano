// SPDX-License-Identifier: AGPL-3.0-or-later

//! User Management API handlers
//!
//! Requirements: 11.1
//!
//! This module provides handlers for:
//! - list_users() - List all users with status, groups, and last login
//! - get_user() - Get user details
//! - create_user() - Create a new local user
//! - update_user() - Update user details
//! - delete_user() - Delete a user
//! - update_user_groups() - Update user's group memberships
//! - unlock_user() - Unlock a locked user account
//! - disable_user() - Disable a user account
//! - enable_user() - Enable a disabled user account

use axum::{
    extract::{Path, Query, State},
    http::{header::CACHE_CONTROL, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, USER_CREATED, USER_DELETED, USER_DISABLED,
    USER_ENABLED, USER_GROUPS_UPDATED, USER_INVITED, USER_INVITE_REGENERATED, USER_UNLOCKED,
    USER_UPDATED,
};
use nanosiem_core::auth::{
    build_invite_path, generate_invite_token, hash_token, permissions,
    resolve_invite_expiry_hours, CreateUserRequest, InviteUserRequest, InviteUserResponse,
    PrincipalAction, RegenerateInviteRequest, UpdateUserPreferencesRequest, UpdateUserRequest,
    UserPreferences, UserRepositoryError, UserWithGroups,
};
use nanosiem_core::typeid::TypeIdParam;

use crate::handlers::AuditExt;
use crate::middleware::{check_permission, AuthContext};
use crate::state::AppState;

/// Error response for user endpoints
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct UserApiError {
    pub error: String,
    pub message: String,
}

impl UserApiError {
    pub fn new(error: &str, message: &str) -> Self {
        Self {
            error: error.to_string(),
            message: message.to_string(),
        }
    }

    pub fn from_repo_error(err: &UserRepositoryError) -> (StatusCode, Self) {
        // SECURITY: Normalize email-related errors to prevent enumeration attacks
        // Don't reveal whether an email already exists in the system
        let (status, error_type, message) = match err {
            UserRepositoryError::NotFound(_) => {
                (StatusCode::NOT_FOUND, "user_not_found", "User not found")
            }
            UserRepositoryError::NotFoundByEmail(_) => {
                (StatusCode::NOT_FOUND, "user_not_found", "User not found")
            }
            // SECURITY: Return generic error for email conflicts to prevent enumeration
            UserRepositoryError::EmailExists(_) => (
                StatusCode::BAD_REQUEST,
                "validation_error",
                "Unable to create user with provided details",
            ),
            // The policy message names only the unmet requirements, never the
            // submitted password, so it is safe to return to the admin.
            UserRepositoryError::PasswordRequirementsNotMet(msg) => (
                StatusCode::BAD_REQUEST,
                "password_requirements",
                msg.as_str(),
            ),
            UserRepositoryError::PasswordHashError(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "An error occurred",
            ),
            UserRepositoryError::InvalidResetToken => (
                StatusCode::BAD_REQUEST,
                "invalid_reset_token",
                "Invalid reset token",
            ),
            UserRepositoryError::ResetTokenExpired => (
                StatusCode::BAD_REQUEST,
                "reset_token_expired",
                "Reset token has expired",
            ),
            UserRepositoryError::InviteNotPending => (
                StatusCode::CONFLICT,
                "invite_not_pending",
                "This user does not have a pending invite.",
            ),
            UserRepositoryError::InviteMustBeAcceptedFirst => (
                StatusCode::BAD_REQUEST,
                "invite_must_be_accepted_first",
                "This user has a pending invite and must accept it to set a password before the account can be activated.",
            ),
            UserRepositoryError::InvalidOrExpiredInvite => (
                StatusCode::BAD_REQUEST,
                "invalid_or_expired_invite",
                "This invite link is invalid or has expired.",
            ),
            UserRepositoryError::InviteSchemaUnavailable => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                "User invite links are temporarily unavailable while database migrations finish; retry shortly.",
            ),
            UserRepositoryError::InvalidDisplayName(msg) => (
                StatusCode::BAD_REQUEST,
                "validation_error",
                msg.as_str(),
            ),
            UserRepositoryError::GrantAuthorityChanged => (
                StatusCode::CONFLICT,
                "grant_authority_changed",
                "Authorization changed while the request was being validated; retry",
            ),
            UserRepositoryError::CannotRemoveOwnAdmin => (
                StatusCode::FORBIDDEN,
                "cannot_modify_self",
                "You cannot remove your own administrator access. Ask another administrator.",
            ),
            UserRepositoryError::LastAdminRequired => (
                StatusCode::CONFLICT,
                "last_admin_required",
                "At least one active administrator is required.",
            ),
            UserRepositoryError::MfaAlreadyEnabled => (
                StatusCode::CONFLICT,
                "already_enabled",
                "MFA is already enabled for this account",
            ),
            // NAN-5721: a record still points at this user through a foreign
            // key that does not detach deleted users. The constraint name goes
            // to the server log, not the client.
            UserRepositoryError::StillReferenced { constraint } => {
                tracing::warn!(
                    constraint = %constraint,
                    "user delete blocked by a foreign-key reference"
                );
                (
                    StatusCode::CONFLICT,
                    "user_still_referenced",
                    "This user is still referenced by other records and cannot be deleted. \
                     Disable the account instead.",
                )
            }
            // NAN-5742: detaching the user broke a NOT NULL column or a CHECK.
            // That is a schema bug, so it is logged at error level with the
            // constraint / column, and the admin sees which one; the client
            // still gets a 409 (the delete is refused, nothing changed).
            UserRepositoryError::DeleteBreaksConstraint(v) => {
                tracing::error!(
                    sqlstate = %v.sqlstate,
                    table = ?v.table,
                    column = ?v.column,
                    constraint = ?v.constraint,
                    "user delete broke a constraint on a dependent table (schema bug)"
                );
                return (
                    StatusCode::CONFLICT,
                    Self::new(
                        "user_still_referenced",
                        &format!(
                            "This user cannot be deleted: removing it would break {} \
                             (SQLSTATE {}). Disable the account instead, and report this \
                             to your nano administrator.",
                            v.label(),
                            v.sqlstate
                        ),
                    ),
                );
            }
            UserRepositoryError::DatabaseError(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                "An error occurred",
            ),
        };

        (status, Self::new(error_type, message))
    }
}

/// Query parameters for listing users
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ListUsersQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// User list response
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct UserListResponse {
    pub users: Vec<UserWithGroups>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// List all users
///
/// Requirements: 11.1 - List all users with status, groups, and last login
///
/// GET /api/users
#[utoipa::path(
    get,
    path = "/api/users",
    tag = "users",
    params(ListUsersQuery),
    responses(
        (status = 200, description = "List of users with groups", body = UserListResponse),
        (status = 403, description = "Forbidden - insufficient permissions", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_users(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    Query(query): Query<ListUsersQuery>,
) -> Result<Json<UserListResponse>, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_VIEW)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    let (limit, offset) =
        nanosiem_api_lib::Pagination::new(query.limit, query.offset).resolved_capped(50, 100);

    let repo_error = |e: UserRepositoryError| {
        let (status, err) = UserApiError::from_repo_error(&e);
        (status, Json(err))
    };
    let (users, total) = match readable_accounts(&state, &auth).await? {
        None => (
            state.user_repo.list_users(limit, offset).await.map_err(repo_error)?,
            state.user_repo.count_users().await.map_err(repo_error)?,
        ),
        Some(accounts) => {
            let page = state.user_repo.list_users_among(&accounts, limit, offset).await;
            (page.map_err(repo_error)?, accounts.len() as i64)
        }
    };

    // Get groups for each user
    let ids: Vec<Uuid> = users.iter().map(|user| user.id).collect();
    let mut groups = state.user_repo.groups_by_user(&ids).await.map_err(repo_error)?;
    let users_with_groups = users
        .into_iter()
        .map(|user| {
            let groups = groups.remove(&user.id).unwrap_or_default();
            UserWithGroups::new(user, groups)
        })
        .collect();

    Ok(Json(UserListResponse {
        users: users_with_groups,
        total,
        limit,
        offset,
    }))
}

/// The accounts the caller may read, see `AuthContext::readable_accounts`.
async fn readable_accounts(
    state: &AppState,
    auth: &AuthContext,
) -> Result<Option<Vec<Uuid>>, (StatusCode, Json<UserApiError>)> {
    auth.readable_accounts(&state.pool).await.map_err(|e| {
        let (status, err) = UserApiError::from_repo_error(&UserRepositoryError::DatabaseError(e));
        (status, Json(err))
    })
}

/// Get user details
///
/// GET /api/users/{id}
#[utoipa::path(
    get,
    path = "/api/users/{id}",
    tag = "users",
    params(
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "User details with groups", body = UserWithGroups),
        (status = 403, description = "Forbidden - insufficient permissions", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_user(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<UserWithGroups>, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_VIEW)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    if readable_accounts(&state, &auth).await?.is_some_and(|accounts| !accounts.contains(&*id)) {
        let (status, err) = UserApiError::from_repo_error(&UserRepositoryError::NotFound(*id));
        return Err((status, Json(err)));
    }
    let user = state.user_repo.get_user_by_id(*id).await.map_err(|e| {
        let (status, err) = UserApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    let groups = state
        .user_repo
        .get_user_groups(*id)
        .await
        .unwrap_or_default();

    Ok(Json(UserWithGroups::new(user, groups)))
}

/// Create a new user
///
/// POST /api/users
#[utoipa::path(
    post,
    path = "/api/users",
    tag = "users",
    request_body = CreateUserRequest,
    responses(
        (status = 201, description = "User created successfully", body = UserWithGroups),
        (status = 400, description = "Bad request - validation error", body = UserApiError),
        (status = 403, description = "Forbidden - insufficient permissions", body = UserApiError),
        (status = 409, description = "Email exists, grant authority changed, or the change would leave no active administrator (last_admin_required)", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_user(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Json(request): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserWithGroups>), (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_CREATE)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    // NAN-2121: users:create authorizes creating the account, NOT placing it in
    // privileged groups. Deny unless the caller holds every permission the
    // requested groups transitively confer (prevents creating an Admin-group
    // member).
    let grant_stamp = crate::handlers::grant_authz::ensure_can_create_account(
        &auth,
        &state.pool,
        permissions::USERS_CREATE,
        &request.group_ids,
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    // Tier enforcement: check team member limit
    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let tier_limits = tier_settings.get_tier_limits().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(UserApiError::new("tier_error", &e.to_string())),
        )
    })?;
    if tier_limits.is_enforced() {
        let user_count = state
            .user_repo
            .count_users()
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "create_user: failed to count users for tier check");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(UserApiError::new("internal_error", "An error occurred")),
                )
            })? as u32;
        nanosiem_core::check_limit(
            "team members",
            user_count,
            tier_limits.max_team_members,
            tier_limits.tier,
            "Upgrade your plan for more team members.",
        )
        .map_err(|e| {
            (
                StatusCode::FORBIDDEN,
                Json(UserApiError::new("tier_limit_exceeded", &e.to_string())),
            )
        })?;
    }

    let user = state
        .user_repo
        .create_user_authorized(&request, grant_stamp)
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let groups = state
        .user_repo
        .get_user_groups(user.id)
        .await
        .unwrap_or_default();

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::User, USER_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("user", Some(user.id), Some(user.email.clone()))
            .client_context(&client)
            .build(),
    );

    Ok((StatusCode::CREATED, Json(UserWithGroups::new(user, groups))))
}

/// Attach `Cache-Control: no-store` to a JSON response carrying a one-time invite secret.
fn no_store_json<T: Serialize>(status: StatusCode, body: T) -> Response {
    let mut res = (status, Json(body)).into_response();
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// Validate and normalize email & name fields on an invite request before hitting PostgreSQL.
/// - Normalizes `email` via `.trim().to_ascii_lowercase()` so case variants
///   cannot create shadow duplicate accounts against case-insensitive OIDC/SCIM lookups.
/// - Enforces strict `local@domain` structure (exactly one `@`, non-empty local and
///   domain, no whitespace, no leading/trailing/consecutive domain dots).
/// - Rejects NUL and other control characters (`char::is_control`) on both `email` and `name`.
fn validate_invite_user_input(
    email: &str,
    name: &str,
) -> Result<(String, String), (StatusCode, Json<UserApiError>)> {
    if email.chars().any(char::is_control) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(UserApiError::new(
                "validation_error",
                "A valid email address is required.",
            )),
        ));
    }
    let email = email.trim().to_ascii_lowercase();
    let email_valid = !email.is_empty()
        && email.len() <= 255
        && !email.contains(char::is_whitespace)
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| {
                !local.is_empty()
                    && !domain.is_empty()
                    && !domain.contains('@')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                    && !domain.contains("..")
            });
    if !email_valid {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(UserApiError::new(
                "validation_error",
                "A valid email address is required.",
            )),
        ));
    }
    if name.chars().any(char::is_control) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(UserApiError::new(
                "validation_error",
                "Display name contains invalid characters.",
            )),
        ));
    }
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 255 {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(UserApiError::new(
                "validation_error",
                "A display name is required.",
            )),
        ));
    }
    Ok((email, name.to_string()))
}

/// Invite a new local user via a single-use cryptographic link (NAN-6301)
///
/// Creates the account in a pending (`disabled`, passwordless) state and returns
/// a one-time invite link (`invite_path`) and token (`invite_token`) that the
/// recipient uses on `/invite` to choose their own password. Only the SHA-256
/// digest of the token is persisted.
///
/// POST /api/users/invite
#[utoipa::path(
    post,
    path = "/api/users/invite",
    tag = "users",
    request_body = InviteUserRequest,
    responses(
        (status = 201, description = "User invited; single-use invite token and path returned once (Cache-Control: no-store)", body = InviteUserResponse),
        (status = 400, description = "Bad request - validation error or email already exists", body = UserApiError),
        (status = 403, description = "Forbidden - insufficient permissions, privilege escalation denied, or tier seat limit exceeded", body = UserApiError),
        (status = 409, description = "Grant authority changed while validating request", body = UserApiError),
        (status = 503, description = "Service unavailable - invite database migration has not completed yet", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn invite_user(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Json(request): Json<InviteUserRequest>,
) -> Result<Response, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_CREATE)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    let (email, name) = validate_invite_user_input(&request.email, &request.name)?;
    let normalized = InviteUserRequest {
        email,
        name,
        group_ids: request.group_ids,
        expires_in_hours: request.expires_in_hours,
    };

    // NAN-2121: deny placing the invited user in any group whose permissions
    // or data scopes exceed the caller's own authority.
    let grant_stamp = crate::handlers::grant_authz::ensure_can_create_account(
        &auth,
        &state.pool,
        permissions::USERS_CREATE,
        &normalized.group_ids,
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    // Tier enforcement: check team member limit (identical to POST /api/users)
    let tier_settings = nanosiem_core::TierSettings::new(state.pool.clone());
    let tier_limits = tier_settings.get_tier_limits().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(UserApiError::new("tier_error", &e.to_string())),
        )
    })?;
    if tier_limits.is_enforced() {
        let user_count = state
            .user_repo
            .count_users()
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "invite_user: failed to count users for tier check");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(UserApiError::new("internal_error", "An error occurred")),
                )
            })? as u32;
        nanosiem_core::check_limit(
            "team members",
            user_count,
            tier_limits.max_team_members,
            tier_limits.tier,
            "Upgrade your plan for more team members.",
        )
        .map_err(|e| {
            (
                StatusCode::FORBIDDEN,
                Json(UserApiError::new("tier_limit_exceeded", &e.to_string())),
            )
        })?;
    }

    let expires_in_hours = resolve_invite_expiry_hours(normalized.expires_in_hours);
    let expires_at = Utc::now() + Duration::hours(i64::from(expires_in_hours));
    let invite_token = generate_invite_token();
    let token_hash = hash_token(&invite_token);
    let invite_path = build_invite_path(&nanosiem_api_lib::public_base_path(), &invite_token);

    let user = state
        .user_repo
        .create_invited_user_authorized(&normalized, &token_hash, expires_at, grant_stamp)
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let groups = state
        .user_repo
        .get_user_groups(user.id)
        .await
        .unwrap_or_default();

    // Durable audit event (NEVER log invite_token or invite_token_hash).
    state
        .emit_audit_durable(
            AuditEvent::builder(AuditSource::User, USER_INVITED)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("user", Some(user.id), Some(user.email.clone()))
                .client_context(&client)
                .details(serde_json::json!({
                    "expires_at": expires_at,
                    "expires_in_hours": expires_in_hours,
                    "group_count": groups.len(),
                }))
                .build(),
        )
        .await;

    Ok(no_store_json(
        StatusCode::CREATED,
        InviteUserResponse {
            user: UserWithGroups::new(user, groups.clone()),
            groups,
            invite_token,
            invite_path,
            expires_at,
        },
    ))
}

/// Regenerate / rotate the single-use invite link for a pending-invite user (NAN-6301)
///
/// Immediately invalidates any previous invite link for the user and issues a
/// fresh single-use link. Refuses with `409 Conflict` (`invite_not_pending`) if
/// the user is already active, has already accepted an invite, has a local
/// password set, or is SSO-managed so this endpoint can never be used for
/// account takeover.
///
/// POST /api/users/{id}/invite
#[utoipa::path(
    post,
    path = "/api/users/{id}/invite",
    tag = "users",
    params(
        ("id" = String, Path, description = "User ID")
    ),
    request_body(content = Option<RegenerateInviteRequest>, description = "Optional custom expiry in hours (1..=168, default 48)"),
    responses(
        (status = 200, description = "New single-use invite link issued (previous link invalidated; Cache-Control: no-store)", body = InviteUserResponse),
        (status = 403, description = "Forbidden - insufficient permissions or target user's groups exceed caller authority", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
        (status = 409, description = "Target user does not have a pending invite (invite_not_pending) or grant authority changed", body = UserApiError),
        (status = 503, description = "Service unavailable - invite database migration has not completed yet", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn regenerate_user_invite(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    body: Option<Json<RegenerateInviteRequest>>,
) -> Result<Response, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_CREATE)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    let current_group_ids: Vec<Uuid> = state
        .user_repo
        .get_user_groups(*id)
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?
        .into_iter()
        .map(|g| g.id)
        .collect();

    // Enforce both target-principal coverage AND group-grant authority over the
    // target user's current groups in one repeatable-read snapshot so a narrow
    // caller can never rotate an invite link for a higher-privileged user (e.g., Admin).
    let grant_stamp = crate::handlers::grant_authz::ensure_can_manage_principal(
        &auth,
        &state.pool,
        permissions::USERS_CREATE,
        *id,
        Some(&current_group_ids),
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    let requested_hours = body.and_then(|Json(r)| r.expires_in_hours);
    let expires_in_hours = resolve_invite_expiry_hours(requested_hours);
    let expires_at = Utc::now() + Duration::hours(i64::from(expires_in_hours));
    let invite_token = generate_invite_token();
    let token_hash = hash_token(&invite_token);
    let invite_path = build_invite_path(&nanosiem_api_lib::public_base_path(), &invite_token);

    let user = state
        .user_repo
        .regenerate_invite_authorized(*id, &token_hash, expires_at, grant_stamp)
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let groups = state
        .user_repo
        .get_user_groups(user.id)
        .await
        .unwrap_or_default();

    // Durable audit event (NEVER log invite_token or invite_token_hash).
    state
        .emit_audit_durable(
            AuditEvent::builder(AuditSource::User, USER_INVITE_REGENERATED)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("user", Some(user.id), Some(user.email.clone()))
                .client_context(&client)
                .details(serde_json::json!({
                    "expires_at": expires_at,
                    "expires_in_hours": expires_in_hours,
                }))
                .build(),
        )
        .await;

    Ok(no_store_json(
        StatusCode::OK,
        InviteUserResponse {
            user: UserWithGroups::new(user, groups.clone()),
            groups,
            invite_token,
            invite_path,
            expires_at,
        },
    ))
}

/// Update a user
///
/// PUT /api/users/{id}
#[utoipa::path(
    put,
    path = "/api/users/{id}",
    tag = "users",
    params(
        ("id" = String, Path, description = "User ID")
    ),
    request_body = UpdateUserRequest,
    responses(
        (status = 200, description = "User updated successfully", body = UserWithGroups),
        (status = 400, description = "Bad request - validation error", body = UserApiError),
        (status = 403, description = "Forbidden - insufficient permissions", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
        (status = 409, description = "Email exists, grant authority changed, or the change would leave no active administrator (last_admin_required)", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_user(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateUserRequest>,
) -> Result<Json<UserWithGroups>, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_EDIT)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    // NAN-5014: your OWN password / email go through the self-service flow,
    // which re-authenticates with the current password and is session-only.
    // `users:edit` on yourself is not a way around that re-auth.
    if *id == auth.user_id() && (request.password.is_some() || request.email.is_some()) {
        return Err((
            StatusCode::CONFLICT,
            Json(UserApiError::new(
                "use_self_service",
                "Change your own password or email from your profile (PUT /api/auth/password).",
            )),
        ));
    }

    // NAN-5027: the SSO break-glass flag keeps a local password usable on an
    // IdP-managed account. It is tenant-level security policy, not account
    // administration: interactive session + `settings:system` only.
    if request.local_login_break_glass.is_some() {
        if auth.is_api_key {
            return Err((
                StatusCode::FORBIDDEN,
                Json(UserApiError::new(
                    "interactive_session_required",
                    "Changing local_login_break_glass requires an interactive session.",
                )),
            ));
        }
        check_permission(&auth, permissions::SETTINGS_SYSTEM)
            .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;
    }

    // NAN-5027: `status` is limited to the two values an administrator may set.
    // `locked` is owned by the login throttle and `system` marks platform
    // service accounts (exempt from the API-key owner checks) — neither may be
    // assigned through this endpoint.
    if let Some(ref status) = request.status {
        if status != "active" && status != "disabled" {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(UserApiError::new(
                    "invalid_status",
                    "status must be \"active\" or \"disabled\"",
                )),
            ));
        }
    }
    // NAN-5707: `PUT {status: "disabled"}` on yourself is the same self-lockout
    // as `POST /api/users/{id}/disable`.
    if request.status.as_deref() == Some("disabled") {
        refuse_self_lockout(auth.user_id(), *id, SelfLockoutAction::Disable)?;
    }

    // NAN-5027: an SSO-linked account's email and password belong to the
    // identity provider. Writing a local password would open a side door around
    // the IdP (and its MFA); rewriting the email re-targets SSO account linking.
    if request.password.is_some() || request.email.is_some() {
        let target = state.user_repo.get_user_by_id(*id).await.map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;
        if target.oidc_provider_id.is_some() {
            return Err((
                StatusCode::CONFLICT,
                Json(UserApiError::new(
                    "sso_managed",
                    "Email and password of an SSO user are managed by the identity provider.",
                )),
            ));
        }
    }

    // NAN-2121 P1 #4: decode + authorize BEFORE any write. Decode once and
    // reuse for both the check and the write so they cannot diverge.
    let group_uuids: Option<Vec<uuid::Uuid>> = request.group_ids.as_ref().map(|group_id_strings| {
        group_id_strings
            .iter()
            .filter_map(|s| nanosiem_core::typeid::decode("group", s).ok())
            .collect()
    });
    // NAN-5027: authority over the TARGET runs for EVERY field (it used to run
    // only when `group_ids` was present, so `{"password": ..}` alone rewrote an
    // Admin's credential). The requested group grants are validated in the
    // same snapshot, under one stamp.
    let grant_stamp = crate::handlers::grant_authz::ensure_can_manage_principal(
        &auth,
        &state.pool,
        permissions::USERS_EDIT,
        *id,
        group_uuids.as_deref(),
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    // NAN-2121: commit the profile change and the (already-authorized) group
    // membership replacement in ONE transaction, under the verified stamp.
    let user = state
        .user_repo
        .update_user_with_groups_authorized(
            *id,
            &request,
            group_uuids.as_deref(),
            grant_stamp,
            auth.user_id(),
        )
        .await
    .map_err(|e| {
        let (status, err) = UserApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    let groups = state
        .user_repo
        .get_user_groups(*id)
        .await
        .unwrap_or_default();

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::User, USER_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("user", Some(user.id), Some(user.email.clone()))
            .client_context(&client)
            // NAN-5014/5027: say WHICH fields changed (never their values) so an
            // administrator setting someone else's password is distinguishable
            // from a rename in the audit trail.
            .details(serde_json::json!({
                "fields_changed": update_user_fields_changed(&request),
                "credential_reset": request.password.is_some() || request.email.is_some(),
                "api_keys_revoked": request.revoke_api_keys == Some(true),
            }))
            .build(),
    );

    Ok(Json(UserWithGroups::new(user, groups)))
}

/// Names (never values) of the profile fields an update request touches.
fn update_user_fields_changed(request: &UpdateUserRequest) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if request.email.is_some() {
        fields.push("email");
    }
    if request.name.is_some() {
        fields.push("name");
    }
    if request.password.is_some() {
        fields.push("password");
    }
    if request.status.is_some() {
        fields.push("status");
    }
    if request.group_ids.is_some() {
        fields.push("group_ids");
    }
    if request.local_login_break_glass.is_some() {
        fields.push("local_login_break_glass");
    }
    fields
}

/// What a caller must not do to the account the request acts as (NAN-5707).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelfLockoutAction {
    Disable,
    Delete,
}

/// NAN-5707: refuse disabling or deleting your own account. A session doing it
/// signs itself out for good (disable deletes every session), and the last
/// administrator doing it leaves the tenant with no one able to undo it. An
/// API key acting on its owner is refused too: the key acts AS that account,
/// and the owner can do it from another administrator's session instead.
pub(crate) fn refuse_self_lockout(
    actor_user_id: Uuid,
    target_user_id: Uuid,
    action: SelfLockoutAction,
) -> Result<(), (StatusCode, Json<UserApiError>)> {
    if actor_user_id != target_user_id {
        return Ok(());
    }
    let message = match action {
        SelfLockoutAction::Disable => {
            "You cannot disable your own account. Ask another administrator."
        }
        SelfLockoutAction::Delete => {
            "You cannot delete your own account. Ask another administrator."
        }
    };
    Err((
        StatusCode::FORBIDDEN,
        Json(UserApiError::new("cannot_modify_self", message)),
    ))
}

/// Delete a user
///
/// DELETE /api/users/{id}
#[utoipa::path(
    delete,
    path = "/api/users/{id}",
    tag = "users",
    params(
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 204, description = "User deleted successfully"),
        (status = 403, description = "Forbidden - insufficient permissions, or the target is the caller's own account (cannot_modify_self)", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
        (status = 409, description = "Grant authority changed, the delete would leave no active administrator (last_admin_required), or the user is still referenced by other records (user_still_referenced)", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn delete_user(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<StatusCode, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_DELETE)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;
    refuse_self_lockout(auth.user_id(), *id, SelfLockoutAction::Delete)?;

    // Get user email for audit before deleting
    let user_email = state
        .user_repo
        .get_user_by_id(*id)
        .await
        .map(|u| u.email)
        .unwrap_or_else(|_| "unknown".to_string());

    // NAN-5027: authority over the target, re-verified in the write transaction.
    let stamp = crate::handlers::grant_authz::ensure_can_manage_principal(
        &auth,
        &state.pool,
        permissions::USERS_DELETE,
        *id,
        None,
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    // NAN-5742: handoffs the delete will cancel (only target is this user),
    // audited after commit.
    #[cfg(feature = "enterprise")]
    let removed = crate::handlers::case_target_removal::RemovedTarget::User(*id);
    #[cfg(feature = "enterprise")]
    let canceled_candidates =
        crate::handlers::case_target_removal::pending_sole_target(&state.pool, removed).await;

    state
        .user_repo
        .apply_principal_action_authorized(*id, PrincipalAction::Delete, stamp)
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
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
        AuditEvent::builder(AuditSource::User, USER_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("user", Some(*id), Some(user_email))
            .client_context(&client)
            .build(),
    );

    Ok(StatusCode::NO_CONTENT)
}

/// Update user groups request
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateUserGroupsRequest {
    #[serde(with = "nanosiem_core::typeid::group::vec")]
    #[schema(value_type = Vec<String>)]
    pub group_ids: Vec<Uuid>,
}

/// Update user's group memberships
///
/// PUT /api/users/{id}/groups
#[utoipa::path(
    put,
    path = "/api/users/{id}/groups",
    tag = "users",
    params(
        ("id" = String, Path, description = "User ID")
    ),
    request_body = UpdateUserGroupsRequest,
    responses(
        (status = 200, description = "User groups updated successfully", body = UserWithGroups),
        (status = 400, description = "Bad request - unknown group id", body = UserApiError),
        (status = 403, description = "Forbidden - insufficient permissions, or removing your own administrator access (cannot_modify_self)", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
        (status = 409, description = "Grant authority changed, or the change would leave no active administrator (last_admin_required)", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_user_groups(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateUserGroupsRequest>,
) -> Result<Json<UserWithGroups>, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_EDIT)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    // NAN-2121: deny unless the caller holds every permission the requested
    // groups confer (users:edit is not authority to add a user to Admins).
    // NAN-5027: AND authority over the target — replacing an Admin's groups
    // with `[]` demotes them, after which a narrow caller could manage them.
    // Same check as `update_user`, in one snapshot under one stamp.
    let grant_stamp = crate::handlers::grant_authz::ensure_can_manage_principal(
        &auth,
        &state.pool,
        permissions::USERS_EDIT,
        *id,
        Some(&request.group_ids),
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    state
        .user_repo
        .set_user_groups_authorized(*id, &request.group_ids, grant_stamp, auth.user_id())
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let user = state.user_repo.get_user_by_id(*id).await.map_err(|e| {
        let (status, err) = UserApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    let groups = state
        .user_repo
        .get_user_groups(*id)
        .await
        .unwrap_or_default();

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::User, USER_GROUPS_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("user", Some(user.id), Some(user.email.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "group_ids": request.group_ids,
            }))
            .build(),
    );

    Ok(Json(UserWithGroups::new(user, groups)))
}

/// Unlock a locked user account
///
/// POST /api/users/{id}/unlock
#[utoipa::path(
    post,
    path = "/api/users/{id}/unlock",
    tag = "users",
    params(
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "User unlocked successfully", body = UserWithGroups),
        (status = 403, description = "Forbidden - insufficient permissions", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn unlock_user(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<UserWithGroups>, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_EDIT)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    // NAN-5027: authority over the target, re-verified in the write transaction.
    let stamp = crate::handlers::grant_authz::ensure_can_manage_principal(
        &auth,
        &state.pool,
        permissions::USERS_EDIT,
        *id,
        None,
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    state
        .user_repo
        .apply_principal_action_authorized(*id, PrincipalAction::Unlock, stamp)
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let user = state.user_repo.get_user_by_id(*id).await.map_err(|e| {
        let (status, err) = UserApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    let groups = state
        .user_repo
        .get_user_groups(*id)
        .await
        .unwrap_or_default();

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::User, USER_UNLOCKED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("user", Some(user.id), Some(user.email.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(UserWithGroups::new(user, groups)))
}

/// Disable a user account
///
/// POST /api/users/{id}/disable
#[utoipa::path(
    post,
    path = "/api/users/{id}/disable",
    tag = "users",
    params(
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "User disabled successfully", body = UserWithGroups),
        (status = 403, description = "Forbidden - insufficient permissions, or the target is the caller's own account (cannot_modify_self)", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn disable_user(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<UserWithGroups>, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_EDIT)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;
    refuse_self_lockout(auth.user_id(), *id, SelfLockoutAction::Disable)?;

    // F-32 / NAN-5014: the disable flips the status, stamps the revocation
    // watermark and deletes every session in ONE transaction.
    // NAN-5027: authority over the target, re-verified in the write transaction.
    let stamp = crate::handlers::grant_authz::ensure_can_manage_principal(
        &auth,
        &state.pool,
        permissions::USERS_EDIT,
        *id,
        None,
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    state
        .user_repo
        .apply_principal_action_authorized(*id, PrincipalAction::Disable, stamp)
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let user = state.user_repo.get_user_by_id(*id).await.map_err(|e| {
        let (status, err) = UserApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    let groups = state
        .user_repo
        .get_user_groups(*id)
        .await
        .unwrap_or_default();

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::User, USER_DISABLED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("user", Some(user.id), Some(user.email.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(UserWithGroups::new(user, groups)))
}

/// Enable a disabled user account
///
/// POST /api/users/{id}/enable
#[utoipa::path(
    post,
    path = "/api/users/{id}/enable",
    tag = "users",
    params(
        ("id" = String, Path, description = "User ID")
    ),
    responses(
        (status = 200, description = "User enabled successfully", body = UserWithGroups),
        (status = 403, description = "Forbidden - insufficient permissions", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn enable_user(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<UserWithGroups>, (StatusCode, Json<UserApiError>)> {
    check_permission(&auth, permissions::USERS_EDIT)
        .map_err(|(s, j)| (s, Json(UserApiError::new(&j.error, &j.message))))?;

    // NAN-5027: authority over the target, re-verified in the write transaction.
    let stamp = crate::handlers::grant_authz::ensure_can_manage_principal(
        &auth,
        &state.pool,
        permissions::USERS_EDIT,
        *id,
        None,
    )
    .await
    .map_err(|g| (g.status, Json(UserApiError::new(g.code, &g.message))))?;

    state
        .user_repo
        .apply_principal_action_authorized(*id, PrincipalAction::Enable, stamp)
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    let user = state.user_repo.get_user_by_id(*id).await.map_err(|e| {
        let (status, err) = UserApiError::from_repo_error(&e);
        (status, Json(err))
    })?;

    let groups = state
        .user_repo
        .get_user_groups(*id)
        .await
        .unwrap_or_default();

    // Emit audit event
    state.emit_audit(
        AuditEvent::builder(AuditSource::User, USER_ENABLED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("user", Some(user.id), Some(user.email.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(UserWithGroups::new(user, groups)))
}

/// NAN-2099: 403 for an API key on interactive preference self-service. An API
/// key's `claims.sub` is its owner, so the ownership shortcut would let any key
/// read or mutate the human owner's UI preferences. Preferences are interactive
/// session state, not a machine capability.
fn preferences_interactive_only() -> (StatusCode, Json<UserApiError>) {
    (
        StatusCode::FORBIDDEN,
        Json(UserApiError::new(
            "interactive_session_required",
            "Preference self-service requires an interactive session; API keys are not permitted.",
        )),
    )
}

/// Get current user's preferences
///
/// GET /api/users/me/preferences
#[utoipa::path(
    get,
    path = "/api/users/me/preferences",
    tag = "users",
    responses(
        (status = 200, description = "User preferences", body = UserPreferences),
        (status = 403, description = "Forbidden — interactive session required (API keys not permitted)", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
    ),
    security(("bearer_auth" = []))
)]
pub async fn get_my_preferences(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
) -> Result<Json<UserPreferences>, (StatusCode, Json<UserApiError>)> {
    if auth.is_api_key {
        return Err(preferences_interactive_only());
    }
    let preferences = state
        .user_repo
        .get_preferences(auth.user_id())
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    Ok(Json(preferences))
}

/// Update current user's preferences
///
/// PATCH /api/users/me/preferences
#[utoipa::path(
    patch,
    path = "/api/users/me/preferences",
    tag = "users",
    request_body = UpdateUserPreferencesRequest,
    responses(
        (status = 200, description = "User preferences updated successfully", body = UserPreferences),
        (status = 403, description = "Forbidden — interactive session required (API keys not permitted)", body = UserApiError),
        (status = 404, description = "User not found", body = UserApiError),
    ),
    security(("bearer_auth" = []))
)]
pub async fn update_my_preferences(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    Json(request): Json<UpdateUserPreferencesRequest>,
) -> Result<Json<UserPreferences>, (StatusCode, Json<UserApiError>)> {
    if auth.is_api_key {
        return Err(preferences_interactive_only());
    }
    let preferences = state
        .user_repo
        .update_preferences(
            auth.user_id(),
            request.preferred_query_mode,
            request.default_time_range,
            request.search_hub_style,
            request.landing_page,
        )
        .await
        .map_err(|e| {
            let (status, err) = UserApiError::from_repo_error(&e);
            (status, Json(err))
        })?;

    Ok(Json(preferences))
}

/// OpenAPI documentation for Users endpoints
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_users,
        get_user,
        create_user,
        invite_user,
        regenerate_user_invite,
        update_user,
        delete_user,
        update_user_groups,
        unlock_user,
        disable_user,
        enable_user,
        get_my_preferences,
        update_my_preferences,
    ),
    components(schemas(
        UserApiError,
        UserListResponse,
        UpdateUserGroupsRequest,
        InviteUserRequest,
        RegenerateInviteRequest,
        InviteUserResponse,
    )),
    tags(
        (name = "users", description = "User management endpoints")
    )
)]
pub struct UsersApiDoc;

#[cfg(test)]
mod password_policy_tests {
    use super::*;

    /// The admin create/update endpoints must surface a policy rejection as a
    /// 400 the UI can act on — not the 500 that `PasswordHashError` returns.
    #[test]
    fn policy_rejection_maps_to_bad_request() {
        let (status, body) = UserApiError::from_repo_error(
            &UserRepositoryError::PasswordRequirementsNotMet(
                "Password must contain at least one digit".to_string(),
            ),
        );

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.error, "password_requirements");
        assert!(body.message.contains("digit"));
    }

    /// A hashing failure is an internal fault and must stay opaque.
    #[test]
    fn hash_failure_stays_a_generic_500() {
        let (status, body) =
            UserApiError::from_repo_error(&UserRepositoryError::PasswordHashError("bcrypt".into()));

        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body.error, "internal_error");
        assert!(!body.message.contains("bcrypt"));
    }

    /// NAN-6301: invite error variants map to their exact HTTP status and codes.
    #[test]
    fn invite_repo_errors_map_to_clean_responses() {
        let (status, body) =
            UserApiError::from_repo_error(&UserRepositoryError::InviteNotPending);
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(body.error, "invite_not_pending");

        let (status, body) =
            UserApiError::from_repo_error(&UserRepositoryError::InviteMustBeAcceptedFirst);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.error, "invite_must_be_accepted_first");

        let (status, body) =
            UserApiError::from_repo_error(&UserRepositoryError::InvalidOrExpiredInvite);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.error, "invalid_or_expired_invite");

        let (status, body) =
            UserApiError::from_repo_error(&UserRepositoryError::InviteSchemaUnavailable);
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body.error, "service_unavailable");

        let (status, body) = UserApiError::from_repo_error(
            &UserRepositoryError::InvalidDisplayName("bad name".to_string()),
        );
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body.error, "validation_error");
    }

    #[test]
    fn invite_input_validation_normalizes_case_and_rejects_malformed_or_control_chars() {
        // Mixed-case email normalizes to ASCII lowercase.
        let (email, name) =
            validate_invite_user_input("  Alice.Admin@Acme.IO  ", "  Alice  ").unwrap();
        assert_eq!(email, "alice.admin@acme.io");
        assert_eq!(name, "Alice");

        // Malformed email shapes must be rejected.
        for bad_email in [
            "",
            "not-an-email",
            "@acme.io",
            "alice@",
            "a@b@c.com",
            "alice@.acme.io",
            "alice@acme.io.",
            "alice@acme..io",
            "has space@acme.io",
            "alice\0@acme.io",
            "alice\n@acme.io",
            "alice\t@acme.io",
        ] {
            assert!(
                validate_invite_user_input(bad_email, "Alice").is_err(),
                "email {bad_email:?} must be rejected"
            );
        }

        // Blank, oversized, or control/NUL display names must be rejected.
        let too_long_name = "A".repeat(256);
        for bad_name in ["", "   ", "Alice\0Bob", "Alice\nBob", "Alice\rBob", &too_long_name] {
            assert!(
                validate_invite_user_input("alice@acme.io", bad_name).is_err(),
                "name {bad_name:?} must be rejected"
            );
        }
    }

    #[test]
    fn no_store_json_sets_cache_control_no_store() {
        let res = no_store_json(StatusCode::CREATED, serde_json::json!({ "ok": true }));
        assert_eq!(res.status(), StatusCode::CREATED);
        assert_eq!(
            res.headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
    }

    /// Source-level security guards for NAN-6301:
    /// - `invite_user` enforces `USERS_CREATE` + `ensure_can_create_account` + durable audit
    /// - `regenerate_user_invite` enforces `USERS_CREATE` + `ensure_can_manage_principal`
    ///   with target's current groups + durable audit
    /// - neither audit payload includes `invite_token` or `token_hash`
    #[test]
    fn invite_handlers_enforce_privilege_guards_and_never_audit_tokens() {
        let src = include_str!("users.rs");
        let body_of = |name: &str| -> &str {
            let start = src
                .find(&format!("pub async fn {name}("))
                .unwrap_or_else(|| panic!("handler {name} not found"));
            let rest = &src[start..];
            let end = rest[1..]
                .find("\npub async fn ")
                .map(|i| i + 1)
                .unwrap_or(rest.len());
            &rest[..end]
        };

        let invite = body_of("invite_user");
        assert!(invite.contains("permissions::USERS_CREATE"));
        assert!(invite.contains("ensure_can_create_account"));
        assert!(invite.contains("emit_audit_durable"));
        assert!(invite.contains("USER_INVITED"));
        let audit_slice = &invite[invite.find("emit_audit_durable").unwrap()..];
        let audit_end = audit_slice.find(".await;").unwrap();
        assert!(!audit_slice[..audit_end].contains("invite_token"));
        assert!(!audit_slice[..audit_end].contains("token_hash"));

        let regen = body_of("regenerate_user_invite");
        assert!(regen.contains("permissions::USERS_CREATE"));
        assert!(regen.contains("ensure_can_manage_principal"));
        assert!(regen.contains("Some(&current_group_ids)"));
        assert!(regen.contains("emit_audit_durable"));
        assert!(regen.contains("USER_INVITE_REGENERATED"));
        let audit_slice = &regen[regen.find("emit_audit_durable").unwrap()..];
        let audit_end = audit_slice.find(".await;").unwrap();
        assert!(!audit_slice[..audit_end].contains("invite_token"));
        assert!(!audit_slice[..audit_end].contains("token_hash"));
    }
}

#[cfg(test)]
#[path = "users_self_lockout_tests.rs"]
mod self_lockout_tests;
