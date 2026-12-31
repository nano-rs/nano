// SPDX-License-Identifier: AGPL-3.0-or-later

//! Query Library API Handlers

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use tracing::error;
use utoipa::{IntoParams, ToSchema};

use super::AuditExt;
use crate::middleware::{check_permission, AuthContext};
use crate::state::AppState;
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext, QUERY_CREATED, QUERY_DELETED};
use nanosiem_core::auth::permissions;
use nanosiem_core::{CategoryCount, LibraryFilter, LibraryQuery, NewLibraryQuery};

/// Query parameters for listing queries
#[derive(Debug, Deserialize, IntoParams)]
pub struct ListQueriesParams {
    pub category: Option<String>,
    pub difficulty: Option<String>,
    pub use_case: Option<String>,
    pub tag: Option<String>,
    pub search: Option<String>,
    pub builtin_only: Option<bool>,
}

/// Response for listing queries
#[derive(Debug, Serialize, ToSchema)]
pub struct ListQueriesResponse {
    pub queries: Vec<LibraryQuery>,
    pub total: usize,
}

/// Response for categories
#[derive(Debug, Serialize, ToSchema)]
pub struct CategoriesResponse {
    pub categories: Vec<CategoryCount>,
}

/// Response for tags
#[derive(Debug, Serialize, ToSchema)]
pub struct TagsResponse {
    pub tags: Vec<String>,
}

/// List all queries with optional filtering
#[utoipa::path(
    get,
    path = "/api/query-library",
    tag = "query_library",
    params(ListQueriesParams),
    responses(
        (status = 200, description = "Queries retrieved successfully", body = ListQueriesResponse),
        (status = 403, description = "Forbidden"),
        (status = 500, description = "Internal server error"),
    ),
    security(("api_key" = []))
)]
pub async fn list_queries(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<ListQueriesParams>,
) -> Result<Json<ListQueriesResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::SEARCH_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: search:view".to_string(),
        )
    })?;

    let filter = LibraryFilter {
        category: params.category,
        difficulty: params.difficulty.and_then(|d| d.parse().ok()),
        use_case: params.use_case,
        tag: params.tag,
        search: params.search,
        // NAN-6308: an entry added here carries no tenant and can quote another
        // tenant's hosts and users, so a tenant caller sees only what nano ships.
        builtin_only: if auth.is_limited_to_one_tenant() { Some(true) } else { params.builtin_only },
    };

    match state.query_library.list(&filter).await {
        Ok(queries) => {
            let total = queries.len();
            Ok(Json(ListQueriesResponse { queries, total }))
        }
        Err(e) => {
            error!("Failed to list queries: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// Get a query by ID
#[utoipa::path(
    get,
    path = "/api/query-library/{id}",
    tag = "query_library",
    params(
        ("id" = i32, Path, description = "Query ID")
    ),
    responses(
        (status = 200, description = "Query retrieved successfully", body = LibraryQuery),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 500, description = "Internal server error"),
    ),
    security(("api_key" = []))
)]
pub async fn get_query(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<i32>,
) -> Result<Json<LibraryQuery>, (StatusCode, String)> {
    check_permission(&auth, permissions::SEARCH_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: search:view".to_string(),
        )
    })?;

    match state.query_library.get(id).await {
        Ok(Some(query)) if query.is_builtin || !auth.is_limited_to_one_tenant() => Ok(Json(query)),
        Ok(_) => Err((StatusCode::NOT_FOUND, "Query not found".to_string())),
        Err(e) => {
            error!("Failed to get query: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// Every library query is visible to the whole organization, so changing the library needs what
/// creating a shared saved search needs (NAN-6312).
fn require_library_edit(auth: &AuthContext) -> Result<(), (StatusCode, String)> {
    for permission in [permissions::SEARCH_SAVE, permissions::SEARCH_SHARE] {
        check_permission(auth, permission).map_err(|_| {
            (
                StatusCode::FORBIDDEN,
                format!("Missing permission: {permission}"),
            )
        })?;
    }
    Ok(())
}

/// Create a new query
#[utoipa::path(
    post,
    path = "/api/query-library",
    tag = "query_library",
    request_body = NewLibraryQuery,
    responses(
        (status = 200, description = "Query created successfully", body = LibraryQuery),
        (status = 403, description = "Forbidden - needs search:save and search:share"),
        (status = 409, description = "Conflict - query name already exists"),
        (status = 500, description = "Internal server error"),
    ),
    security(("api_key" = []))
)]
pub async fn create_query(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<NewLibraryQuery>,
) -> Result<Json<LibraryQuery>, (StatusCode, String)> {
    require_library_edit(&auth)?;

    // Validate the query name is unique
    if let Ok(Some(_)) = state.query_library.get_by_name(&request.name).await {
        return Err((
            StatusCode::CONFLICT,
            "Query with this name already exists".to_string(),
        ));
    }

    match state.query_library.create(&request).await {
        Ok(query) => {
            state.emit_audit(
                AuditEvent::builder(AuditSource::QueryLibrary, QUERY_CREATED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("library_query", None, Some(query.name.clone()))
                    .client_context(&client)
                    .build(),
            );
            Ok(Json(query))
        }
        Err(e) => {
            error!("Failed to create query: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// Delete a query (only non-builtin)
#[utoipa::path(
    delete,
    path = "/api/query-library/{id}",
    tag = "query_library",
    params(
        ("id" = i32, Path, description = "Query ID")
    ),
    responses(
        (status = 204, description = "Query deleted successfully"),
        (status = 403, description = "Forbidden - needs search:save and search:share; built-in queries cannot be deleted"),
        (status = 404, description = "Not found"),
        (status = 500, description = "Internal server error"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_query(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<i32>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_library_edit(&auth)?;

    // Check if query exists and is not builtin
    let query_name = match state.query_library.get(id).await {
        Ok(Some(query)) => {
            if query.is_builtin {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Cannot delete built-in queries".to_string(),
                ));
            }
            query.name
        }
        Ok(None) => return Err((StatusCode::NOT_FOUND, "Query not found".to_string())),
        Err(e) => {
            error!("Failed to get query: {}", e);
            return Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()));
        }
    };

    match state.query_library.delete(id).await {
        Ok(true) => {
            state.emit_audit(
                AuditEvent::builder(AuditSource::QueryLibrary, QUERY_DELETED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("library_query", None, Some(query_name))
                    .client_context(&client)
                    .build(),
            );
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err((StatusCode::NOT_FOUND, "Query not found".to_string())),
        Err(e) => {
            error!("Failed to delete query: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// Get all categories
#[utoipa::path(
    get,
    path = "/api/query-library/categories",
    tag = "query_library",
    responses(
        (status = 200, description = "Categories retrieved successfully", body = CategoriesResponse),
        (status = 403, description = "Forbidden"),
        (status = 500, description = "Internal server error"),
    ),
    security(("api_key" = []))
)]
pub async fn get_categories(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<CategoriesResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::SEARCH_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: search:view".to_string(),
        )
    })?;

    match state.query_library.get_categories(auth.is_limited_to_one_tenant()).await {
        Ok(categories) => Ok(Json(CategoriesResponse { categories })),
        Err(e) => {
            error!("Failed to get categories: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// Get all tags
#[utoipa::path(
    get,
    path = "/api/query-library/tags",
    tag = "query_library",
    responses(
        (status = 200, description = "Tags retrieved successfully", body = TagsResponse),
        (status = 403, description = "Forbidden"),
        (status = 500, description = "Internal server error"),
    ),
    security(("api_key" = []))
)]
pub async fn get_tags(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<TagsResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::SEARCH_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: search:view".to_string(),
        )
    })?;

    match state.query_library.get_tags(auth.is_limited_to_one_tenant()).await {
        Ok(tags) => Ok(Json(TagsResponse { tags })),
        Err(e) => {
            error!("Failed to get tags: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// OpenAPI documentation for query library endpoints
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_queries,
        get_query,
        create_query,
        delete_query,
        get_categories,
        get_tags
    ),
    components(schemas(ListQueriesResponse, CategoriesResponse, TagsResponse))
)]
pub struct QueryLibraryApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::{api_key::ApiKeyInfo, mssp_session::mssp_soc_analyst_permissions};
    use uuid::Uuid;

    /// NAN-6312: a library query reaches everyone, so editing the library needs both permissions.
    #[test]
    fn only_people_who_may_share_can_edit_the_library() {
        let mssp = mssp_soc_analyst_permissions();
        let mssp: Vec<&str> = mssp.iter().map(String::as_str).collect();
        for (who, granted, allowed) in [
            ("save and share (Admin, Editor)", &["search:save", "search:share"][..], true),
            ("save only", &["search:save"], false),
            ("share only", &["search:share"], false),
            ("view only", &["search:view", "search:execute"], false),
            ("nothing", &[], false),
            ("demo", permissions::DEMO_PERMISSIONS, false),
            ("MSSP analyst session", &mssp, false),
        ] {
            let auth = AuthContext::from_api_key(&ApiKeyInfo {
                id: Uuid::now_v7(),
                user_id: Some(Uuid::now_v7()),
                name: who.into(),
                permissions: granted.iter().map(ToString::to_string).collect(),
                agent_lane: false,
            });
            let got = require_library_edit(&auth);
            assert_eq!(got.is_ok(), allowed, "{who}: {got:?}");
            if let Err((status, _)) = got {
                assert_eq!(status, StatusCode::FORBIDDEN, "{who}");
            }
        }
    }
}
