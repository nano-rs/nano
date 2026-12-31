// SPDX-License-Identifier: AGPL-3.0-or-later

//! Saved search CRUD and sharing endpoints.

use axum::extract::Extension;
use axum::{
    Json,
    extract::{Path, State},
};
use nanosiem_core::{
    NewNotification, NewSavedSearch, SavedSearch, SavedSearchWithContext, ShareSavedSearchRequest,
    UpdateSavedSearch,
    audit::{AuditEvent, AuditSource, ClientContext, SAVED_SEARCH_CREATED, SAVED_SEARCH_SHARED},
    auth::{TokenClaims, permissions},
    models::notification::NotificationType as ModelNotificationType,
    typeid::TypeIdParam,
};

use crate::error::ErrorResponse;
use crate::{SearchState, error::SearchError};

/// NAN-2033: feature-capability gate for the saved-search surface.
/// This is ADDITIVE to the repository's per-record ownership/visibility checks:
/// the capability decides *whether* the caller may use the saved-search feature;
/// the repository decides *which* records they may touch. A valid token is not a
/// capability — an owner whose role lost the capability must still be refused.
fn require_capability(claims: &TokenClaims, permission: &str) -> Result<(), SearchError> {
    if claims.has_permission(permission) {
        Ok(())
    } else {
        Err(SearchError::Forbidden(format!(
            "Missing permission: {permission}"
        )))
    }
}

/// Who may create a saved search. Creating it already shared does what the share endpoint does,
/// so it needs the same permission (NAN-6312). An omitted visibility means private.
fn require_create_capability(
    claims: &TokenClaims,
    visibility: Option<&str>,
) -> Result<(), SearchError> {
    require_capability(claims, permissions::SEARCH_SAVE)?;
    if visibility.is_some_and(|v| v != "private") && !claims.has_permission(permissions::SEARCH_SHARE)
    {
        return Err(SearchError::Forbidden(format!(
            "Missing permission: {}. Save the search as private, or ask an administrator for permission to share",
            permissions::SEARCH_SHARE
        )));
    }
    Ok(())
}

/// NAN-2145 + NAN-6425: the `users(id)` to write as the OWNER when CREATING a saved search.
///
/// For an API key, `claims.sub` is the KEY id (NAN-2043) — it can never satisfy
/// the `saved_searches.user_id` FK to `users(id)` (create 500'd on it), so the
/// create path stamps the key's OWNER in `user_id` and stamps the key's own ID
/// in `created_by_api_key_id`. For a JWT session the owner IS `claims.sub` and
/// `created_by_api_key_id` is NULL. Fails closed (403) for an API key with no
/// recorded owner rather than writing a bad FK.
fn ownership_user_id(auth: &crate::AuthContext) -> Result<uuid::Uuid, SearchError> {
    auth.ownership_user_id().ok_or_else(|| {
        SearchError::Forbidden(
            "This API key has no owner account; saved searches are unavailable".to_string(),
        )
    })
}

/// NAN-6425: map the caller's `AuthContext` to a `SavedSearchPrincipal`:
/// - API keys own only saved searches stamped with their own `api_key_id` and never
///   inherit their human owner's UI-created or group-shared saved searches (NAN-2145).
/// - Human JWT sessions own all rows under their `user_id` (including ones created
///   by their API keys) and retain group-share visibility.
fn saved_search_principal(
    auth: &crate::AuthContext,
) -> nanosiem_core::db::repository::SavedSearchPrincipal {
    nanosiem_core::db::repository::SavedSearchPrincipal::from_parts(
        auth.claims.sub,
        auth.is_api_key,
        auth.api_key_id,
    )
}

/// NAN-5162: map a saved-search repository failure to a client error.
/// Database failures are logged and masked (raw PostgreSQL text names tables
/// and constraints); validation failures are a 400 with their own message.
fn repo_error(
    e: nanosiem_core::db::repository::SavedSearchRepositoryError,
    id: Option<uuid::Uuid>,
    denied: &str,
) -> SearchError {
    use nanosiem_core::db::repository::SavedSearchRepositoryError as E;
    match e {
        E::NotFound(missing) => SearchError::NotFound(format!(
            "Saved search not found: {}",
            id.unwrap_or(missing)
        )),
        E::AccessDenied => SearchError::Forbidden(denied.to_string()),
        E::InvalidInput(msg) => SearchError::BadRequest(msg),
        E::DatabaseError(err) => {
            tracing::error!(error = %err, "Saved search database error");
            SearchError::InternalError("A database error occurred".to_string())
        }
    }
}

/// NAN-6308: a search shared with everyone is still another tenant's when its
/// owner is. `None` is a caller without a tenant limit.
async fn readable_accounts(
    state: &SearchState,
    auth: &crate::AuthContext,
) -> Result<Option<Vec<uuid::Uuid>>, SearchError> {
    nanosiem_core::auth::readable_accounts(
        state.dual_pool.postgres(),
        auth.ownership_user_id().unwrap_or(auth.claims.sub),
        auth.explicit_tenant_id().as_deref(),
    )
    .await
    .map_err(|e| repo_error(e.into(), None, "Access denied"))
}

/// NAN-6308: single-record tenant reach guard so cross-tenant saved-search IDs
/// always return 404 (never 403), regardless of visibility or HTTP method.
async fn ensure_saved_search_in_reach(
    state: &SearchState,
    auth: &crate::AuthContext,
    id: uuid::Uuid,
) -> Result<(), SearchError> {
    let Some(accounts) = readable_accounts(state, auth).await? else {
        return Ok(());
    };
    let repo = nanosiem_core::db::repository::SavedSearchRepository::new(
        state.dual_pool.postgres().clone(),
    );
    let principal = saved_search_principal(auth);
    let row = match repo.find_by_id(id).await {
        Ok(row) => row,
        Err(nanosiem_core::db::repository::SavedSearchRepositoryError::NotFound(_)) => {
            return Err(SearchError::NotFound(format!("Saved search not found: {id}")));
        }
        Err(e) => return Err(repo_error(e, Some(id), "Access denied")),
    };
    let in_reach = principal.owns_row(row.user_id, row.created_by_api_key_id)
        || row.user_id.is_some_and(|owner| accounts.contains(&owner));
    if !in_reach {
        return Err(SearchError::NotFound(format!("Saved search not found: {id}")));
    }
    Ok(())
}

/// NAN-6308: a tenant-limited caller cannot share with another tenant's group.
async fn ensure_groups_in_reach(
    state: &SearchState,
    claims: &TokenClaims,
    groups: Option<&[uuid::Uuid]>,
) -> Result<(), SearchError> {
    let tenant = nanosiem_core::auth::explicit_tenant_from_roles(&claims.roles);
    let known = nanosiem_core::auth::groups_in_reach(
        state.dual_pool.postgres(),
        groups.unwrap_or_default(),
        tenant.as_deref(),
    )
    .await
    .map_err(|e| repo_error(e.into(), None, "Access denied"))?;
    if known {
        Ok(())
    } else {
        Err(SearchError::BadRequest("One or more groups do not exist".to_string()))
    }
}

fn owner_in_reach(accounts: &Option<Vec<uuid::Uuid>>, search: &SavedSearchWithContext) -> bool {
    match accounts {
        None => true,
        Some(accounts) => {
            search.is_owner || search.user_id.is_some_and(|owner| accounts.contains(&owner))
        }
    }
}

/// List all saved searches visible to user
#[utoipa::path(
    get,
    path = "/api/search/saved",
    tag = "search",
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "List of saved searches visible to user", body = Vec<SavedSearchWithContext>),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing search:view permission", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse),
    )
)]
pub async fn list_saved_searches(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
) -> Result<Json<Vec<SavedSearchWithContext>>, SearchError> {
    // NAN-2033: reading saved searches requires search:view, on top of the
    // per-record ownership/visibility filtering the repository already applies.
    require_capability(&auth.claims, permissions::SEARCH_VIEW)?;

    use nanosiem_core::db::repository::SavedSearchRepository;

    let repo = SavedSearchRepository::new(state.dual_pool.postgres().clone());
    // NAN-2145 + NAN-6425: API keys see saved searches they created + public searches;
    // human sessions see their own + public + group-shared searches.
    let searches = repo
        .list_for_principal(saved_search_principal(&auth))
        .await
        .map_err(|e| repo_error(e, None, "Access denied"))?;
    let accounts = readable_accounts(&state, &auth).await?;
    let searches: Vec<_> =
        searches.into_iter().filter(|s| owner_in_reach(&accounts, s)).collect();

    // Demo isolation: hide saved searches created by other demo users
    let searches = if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let exclude = nanosiem_core::demo::get_other_demo_resource_ids_standalone(
            state.dual_pool.postgres(),
            auth.claims.sub,
            "saved_search",
        )
        .await;
        if exclude.is_empty() {
            searches
        } else {
            let exclude_set: std::collections::HashSet<uuid::Uuid> =
                exclude.into_iter().collect();
            searches
                .into_iter()
                .filter(|s| !exclude_set.contains(&s.id))
                .collect()
        }
    } else {
        searches
    };

    Ok(Json(searches))
}

/// List searches shared with user (not owned by user)
#[utoipa::path(
    get,
    path = "/api/search/saved/shared",
    tag = "search",
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "List of searches shared with user", body = Vec<SavedSearchWithContext>),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing search:view permission", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse),
    )
)]
pub async fn list_shared_searches(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
) -> Result<Json<Vec<SavedSearchWithContext>>, SearchError> {
    // NAN-2033: reading saved searches requires search:view.
    require_capability(&auth.claims, permissions::SEARCH_VIEW)?;

    use nanosiem_core::db::repository::SavedSearchRepository;

    let repo = SavedSearchRepository::new(state.dual_pool.postgres().clone());
    // NAN-2145 + NAN-6425: API keys see only public searches created by other principals;
    // human sessions see public + group-shared searches owned by others.
    let searches = repo
        .list_shared_with_principal(saved_search_principal(&auth))
        .await
        .map_err(|e| repo_error(e, None, "Access denied"))?;
    let accounts = readable_accounts(&state, &auth).await?;
    let searches: Vec<_> =
        searches.into_iter().filter(|s| owner_in_reach(&accounts, s)).collect();

    // Demo isolation: hide saved searches created by other demo users
    let searches = if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let exclude = nanosiem_core::demo::get_other_demo_resource_ids_standalone(
            state.dual_pool.postgres(),
            auth.claims.sub,
            "saved_search",
        )
        .await;
        if exclude.is_empty() {
            searches
        } else {
            let exclude_set: std::collections::HashSet<uuid::Uuid> =
                exclude.into_iter().collect();
            searches
                .into_iter()
                .filter(|s| !exclude_set.contains(&s.id))
                .collect()
        }
    } else {
        searches
    };

    Ok(Json(searches))
}

/// List user's own saved searches
#[utoipa::path(
    get,
    path = "/api/search/saved/mine",
    tag = "search",
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "List of user's own saved searches", body = Vec<SavedSearchWithContext>),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing search:view permission", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse),
    )
)]
pub async fn list_my_saved_searches(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
) -> Result<Json<Vec<SavedSearchWithContext>>, SearchError> {
    // NAN-2033: reading saved searches requires search:view.
    require_capability(&auth.claims, permissions::SEARCH_VIEW)?;

    use nanosiem_core::db::repository::SavedSearchRepository;

    let repo = SavedSearchRepository::new(state.dual_pool.postgres().clone());
    // NAN-2145 + NAN-6425: API keys see searches created by this key; users see all theirs.
    let searches = repo
        .list_owned_by_principal(saved_search_principal(&auth))
        .await
        .map_err(|e| repo_error(e, None, "Access denied"))?;
    Ok(Json(searches))
}

/// Get a saved search by ID
#[utoipa::path(
    get,
    path = "/api/search/saved/{id}",
    tag = "search",
    params(
        ("id" = String, Path, description = "Saved search ID")
    ),
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Saved search details", body = SavedSearchWithContext),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Access denied", body = ErrorResponse),
        (status = 404, description = "Saved search not found", body = ErrorResponse),
    )
)]
pub async fn get_saved_search(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<SavedSearchWithContext>, SearchError> {
    // NAN-2033: reading a saved search requires search:view, on top of the
    // repository's per-record ownership/visibility check below.
    require_capability(&auth.claims, permissions::SEARCH_VIEW)?;
    ensure_saved_search_in_reach(&state, &auth, *id).await?;

    use nanosiem_core::db::repository::SavedSearchRepository;

    let repo = SavedSearchRepository::new(state.dual_pool.postgres().clone());
    // NAN-2145 + NAN-6425: API keys own only saved searches they created and never
    // inherit their owner's private or group-shared UI searches.
    let search = repo
        .find_by_id_for_principal(*id, saved_search_principal(&auth))
        .await
        .map_err(|e| repo_error(e, Some(*id), "You don't have access to this saved search"))?;
    Ok(Json(search))
}

/// Create a new saved search
#[utoipa::path(
    post,
    path = "/api/search/saved",
    tag = "search",
    request_body = NewSavedSearch,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Created saved search", body = SavedSearch),
        (status = 400, description = "Invalid visibility, unknown group_ids, or a description longer than 2000 characters", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing permission: search:save, or search:share when visibility is not private", body = ErrorResponse),
        (status = 500, description = "Internal server error", body = ErrorResponse),
    )
)]
pub async fn create_saved_search(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
    client: Option<Extension<ClientContext>>,
    Json(request): Json<NewSavedSearch>,
) -> Result<Json<SavedSearch>, SearchError> {
    require_create_capability(&auth.claims, request.visibility.as_deref())?;
    // NAN-2145: own the record under the OWNER user id. For an API key,
    // `claims.sub` is the KEY id, which violates the `saved_searches.user_id`
    // FK to `users(id)` (this path returned 500). A JWT session is unchanged.
    let user_id = ownership_user_id(&auth)?;
    ensure_groups_in_reach(&state, &auth.claims, request.group_ids.as_deref()).await?;

    use nanosiem_core::db::repository::SavedSearchRepository;

    let repo = SavedSearchRepository::new(state.dual_pool.postgres().clone());
    let search = repo
        .create_with_api_key(&request, user_id, auth.api_key_id)
        .await
        .map_err(|e| repo_error(e, None, "Access denied"))?;

    // NAN-5571: audited as the owner (the key named when one was used), with
    // the client context, so a save applied through pivt reads "via pivt".
    let client = client.map(|Extension(c)| c).unwrap_or_default();
    state.emit_audit(
        AuditEvent::builder(AuditSource::Search, SAVED_SEARCH_CREATED)
            .actor(Some(user_id), None)
            .api_key(auth.api_key_id, None)
            .resource("saved_search", Some(search.id), Some(search.name.clone()))
            .client_context(&client)
            .build(),
    );

    // Track for demo session cleanup
    if auth.claims.roles.contains(&"demo_analyst".to_string()) {
        let pool = state.dual_pool.postgres().clone();
        let search_id = search.id;
        tokio::spawn(async move {
            nanosiem_core::demo::track_demo_resource_standalone(
                &pool, user_id, "saved_search", search_id,
            )
            .await;
        });
    }

    Ok(Json(search))
}

/// Update a saved search (owner only)
#[utoipa::path(
    put,
    path = "/api/search/saved/{id}",
    tag = "search",
    params(
        ("id" = String, Path, description = "Saved search ID")
    ),
    request_body = UpdateSavedSearch,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Updated saved search", body = SavedSearch),
        (status = 400, description = "Description longer than 2000 characters", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Only the owner can update: the caller can see this saved search but does not own it", body = ErrorResponse),
        (status = 404, description = "Saved search not found, or not visible to the caller (existence is not disclosed)", body = ErrorResponse),
    )
)]
pub async fn update_saved_search(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateSavedSearch>,
) -> Result<Json<SavedSearch>, SearchError> {
    // NAN-2033: mutating a saved search requires search:save, on top of the
    // repository's owner-only enforcement below.
    require_capability(&auth.claims, permissions::SEARCH_SAVE)?;
    ensure_saved_search_in_reach(&state, &auth, *id).await?;

    use nanosiem_core::db::repository::SavedSearchRepository;

    let repo = SavedSearchRepository::new(state.dual_pool.postgres().clone());
    // NAN-2145 + NAN-6425: API keys may update saved searches they created,
    // never their owner's UI-created searches or another key's searches.
    let search = repo
        .update_for_principal(*id, &request, saved_search_principal(&auth))
        .await
        .map_err(|e| repo_error(e, Some(*id), "Only the owner can update this saved search"))?;
    Ok(Json(search))
}

/// Delete a saved search (owner only)
#[utoipa::path(
    delete,
    path = "/api/search/saved/{id}",
    tag = "search",
    params(
        ("id" = String, Path, description = "Saved search ID")
    ),
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Deletion confirmation", body = serde_json::Value),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Only the owner can delete: the caller can see this saved search but does not own it", body = ErrorResponse),
        (status = 404, description = "Saved search not found, or not visible to the caller (existence is not disclosed)", body = ErrorResponse),
    )
)]
pub async fn delete_saved_search(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<serde_json::Value>, SearchError> {
    // NAN-2033: deleting a saved search requires search:save, on top of the
    // repository's owner-only enforcement below.
    require_capability(&auth.claims, permissions::SEARCH_SAVE)?;
    ensure_saved_search_in_reach(&state, &auth, *id).await?;

    use nanosiem_core::db::repository::SavedSearchRepository;

    let repo = SavedSearchRepository::new(state.dual_pool.postgres().clone());
    // NAN-2145 + NAN-6425: API keys may delete saved searches they created,
    // never their owner's UI-created searches or another key's searches.
    repo.delete_for_principal(*id, saved_search_principal(&auth))
        .await
        .map_err(|e| repo_error(e, Some(*id), "Only the owner can delete this saved search"))?;
    Ok(Json(serde_json::json!({"deleted": true})))
}

/// Share a saved search (change visibility and groups)
#[utoipa::path(
    post,
    path = "/api/search/saved/{id}/share",
    tag = "search",
    params(
        ("id" = String, Path, description = "Saved search ID")
    ),
    request_body = ShareSavedSearchRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Updated saved search with sharing context", body = SavedSearchWithContext),
        (status = 400, description = "Invalid visibility or unknown group_ids", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Only the owner can share: the caller can see this saved search but does not own it", body = ErrorResponse),
        (status = 404, description = "Saved search not found, or not visible to the caller (existence is not disclosed)", body = ErrorResponse),
    )
)]
pub async fn share_saved_search(
    State(state): State<SearchState>,
    Extension(auth): Extension<crate::AuthContext>,
    client: Option<Extension<ClientContext>>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<ShareSavedSearchRequest>,
) -> Result<Json<SavedSearchWithContext>, SearchError> {
    // NAN-2033: sharing a saved search requires search:share, on top of the
    // repository's owner-only enforcement below.
    require_capability(&auth.claims, permissions::SEARCH_SHARE)?;
    ensure_groups_in_reach(&state, &auth.claims, request.group_ids.as_deref()).await?;
    ensure_saved_search_in_reach(&state, &auth, *id).await?;

    use nanosiem_core::db::repository::{NotificationRepository, SavedSearchRepository};

    let repo = SavedSearchRepository::new(state.dual_pool.postgres().clone());
    // NAN-2145 + NAN-6425: API keys may share saved searches they created,
    // never their owner's UI-created searches or another key's searches.
    let share_result = repo
        .share_for_principal(*id, &request, saved_search_principal(&auth))
        .await
        .map_err(|e| repo_error(e, Some(*id), "Only the owner can share this saved search"))?;

    let actor_user_id = auth.ownership_user_id();
    let client = client.map(|Extension(c)| c).unwrap_or_default();

    // Emit audit event (actor name omitted - JWT no longer contains PII)
    state.emit_audit(
        AuditEvent::builder(AuditSource::Search, SAVED_SEARCH_SHARED)
            .actor(actor_user_id, None)
            .api_key(auth.api_key_id, None)
            .resource(
                "saved_search",
                Some(*id),
                Some(share_result.search.name.clone()),
            )
            .client_context(&client)
            .details(serde_json::json!({
                "visibility": request.visibility,
                "group_ids": request.group_ids,
                "users_affected": share_result.users_who_lost_access.len(),
            }))
            .build(),
    );

    // Send notifications to users who lost access
    if !share_result.users_who_lost_access.is_empty() {
        let notification_repo = NotificationRepository::new(state.dual_pool.postgres().clone());
        let search_name = share_result.search.name.clone();
        // Fetch user name from database (JWT no longer contains PII)
        let owner_name = if let Some(uid) = actor_user_id {
            let user_repo =
                nanosiem_core::auth::UserRepository::new(state.dual_pool.postgres().clone());
            user_repo
                .get_user_by_id(uid)
                .await
                .map(|u| u.name)
                .unwrap_or_else(|_| "Unknown User".to_string())
        } else {
            "API Key".to_string()
        };

        for affected_user in &share_result.users_who_lost_access {
            let notification = NewNotification {
                user_id: affected_user.user_id,
                notification_type: ModelNotificationType::SearchAccessRemoved,
                title: format!("Access removed: {}", search_name),
                message: Some(format!(
                    "{} has changed sharing settings for the saved search '{}'. You no longer have access to this search.",
                    owner_name, search_name
                )),
                link: None,
                metadata: serde_json::json!({
                    "search_id": *id,
                    "search_name": search_name,
                    "changed_by": actor_user_id,
                    "changed_by_name": owner_name,
                }),
            };

            // Fire and forget - don't fail the share if notification fails
            if let Err(e) = notification_repo.create(&notification).await {
                tracing::warn!(
                    user_id = %affected_user.user_id,
                    error = %e,
                    "Failed to create access removal notification"
                );
            }
        }
    }

    Ok(Json(share_result.search))
}

#[cfg(test)]
#[path = "saved_searches_error_tests.rs"]
mod error_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::typeid;
    use std::str::FromStr;
    use uuid::Uuid;

    /// Regression: SavedSearch responses serialize `id` as `search_<base32>`.
    /// The four detail/update/delete/share extractors must accept that exact
    /// form so callers can reuse the list/create response ID without manually
    /// decoding the base32 suffix to a raw UUID.
    #[test]
    fn typeid_param_accepts_saved_search_prefixed_id() {
        let id = Uuid::now_v7();
        let encoded = typeid::encode(typeid::saved_search::PREFIX, &id);
        assert!(encoded.starts_with("search_"));

        let extracted = TypeIdParam::from_str(&encoded).expect("search_ id should parse");
        assert_eq!(*extracted, id);
    }

    /// Backwards-compat: bare UUIDs still work for any internal callers.
    #[test]
    fn typeid_param_still_accepts_bare_uuid() {
        let id = Uuid::now_v7();
        let extracted = TypeIdParam::from_str(&id.to_string()).expect("bare uuid should parse");
        assert_eq!(*extracted, id);
    }

    fn claims_with(perms: &[&str]) -> TokenClaims {
        TokenClaims {
            sid: None,
            iss: "test".to_string(),
            aud: "test".to_string(),
            sub: Uuid::nil(),
            roles: Vec::new(),
            permissions: perms.iter().map(|s| s.to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::nil(),
            purpose: "access".to_string(),
        }
    }

    /// NAN-2033: the saved-search capability gate refuses under-scoped callers
    /// (zero-permission and wrong-permission) and admits only the exact
    /// capability — this is what stops an owner whose role lost the capability,
    /// and any zero-permission key, from reading/mutating saved searches.
    #[test]
    fn require_capability_enforces_exact_permission() {
        // Zero permissions → refused.
        assert!(matches!(
            require_capability(&claims_with(&[]), permissions::SEARCH_VIEW),
            Err(SearchError::Forbidden(_))
        ));
        // Holds an unrelated saved-search capability (save) but not the one
        // required for reads (view) → still refused.
        assert!(matches!(
            require_capability(&claims_with(&[permissions::SEARCH_SAVE]), permissions::SEARCH_VIEW),
            Err(SearchError::Forbidden(_))
        ));
        // Exact capability → allowed.
        assert!(
            require_capability(&claims_with(&[permissions::SEARCH_VIEW]), permissions::SEARCH_VIEW)
                .is_ok()
        );
    }

    /// NAN-6312: who may create a saved search, by role and visibility.
    #[test]
    fn creating_a_shared_search_needs_the_share_permission() {
        use nanosiem_core::auth::mssp_session::mssp_soc_analyst_permissions;
        let editor = vec![permissions::SEARCH_SAVE, permissions::SEARCH_SHARE];
        let save_only = vec![permissions::SEARCH_VIEW, permissions::SEARCH_SAVE];
        let share_only = vec![permissions::SEARCH_SHARE];
        let viewer = vec![permissions::SEARCH_VIEW, permissions::SEARCH_EXECUTE];
        let mssp = mssp_soc_analyst_permissions();
        let mssp: Vec<&str> = mssp.iter().map(String::as_str).collect();
        let demo = permissions::DEMO_PERMISSIONS.to_vec();
        // (caller, may save privately, may save shared)
        for (perms, private, shared) in [
            (&editor, true, true),
            (&save_only, true, false),
            (&mssp, true, false),
            (&demo, true, false),
            (&share_only, false, false),
            (&viewer, false, false),
        ] {
            let claims = claims_with(perms);
            for (visibility, allowed) in [
                (None, private),
                (Some("private"), private),
                (Some("public"), shared),
                (Some("group"), shared),
                (Some("PUBLIC"), shared),
                (Some(""), shared),
            ] {
                let got = require_create_capability(&claims, visibility);
                assert_eq!(got.is_ok(), allowed, "{perms:?} {visibility:?}: {got:?}");
                if !allowed {
                    assert!(matches!(got, Err(SearchError::Forbidden(_))));
                }
            }
        }
    }
}
