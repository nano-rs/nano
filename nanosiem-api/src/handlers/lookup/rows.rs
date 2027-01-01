// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lookup table row management handlers (list, add, update, delete).

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};

use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, LOOKUP_ROWS_ADDED, LOOKUP_ROWS_DELETED,
    LOOKUP_ROW_UPDATED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::lookup::{
    extract_row_expires_at, resolve_allowlist_expiry, LookupAllowlistTtlRepository, RowTtlUpdate,
};
use nanosiem_core::lookup::row_id::{parse_row_id, row_id_to_wire};
use nanosiem_core::LookupRowsPage;

use super::lookup_error_to_api;
use super::types::{
    AddRowsRequest, AddRowsResponse, DeleteRowsRequest, DeleteRowsResponse, RowListParams,
    UpdateRowRequest,
};
use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// List rows from a lookup table with pagination
#[utoipa::path(
    get,
    path = "/api/lookup-tables/{name}/rows",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name"),
        RowListParams
    ),
    responses(
        (status = 200, description = "Paginated rows", body = LookupRowsPage),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn list_lookup_rows(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
    Query(params): Query<RowListParams>,
) -> Result<Json<LookupRowsPage>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_VIEW)?;

    let lookup_service = state.lookup_service.clone();

    let page = params.page.unwrap_or(1);
    let page_size = params.page_size.unwrap_or(50);

    let rows_page = lookup_service
        .list_rows(&name, page, page_size)
        .await
        .map_err(lookup_error_to_api)?;

    Ok(Json(rows_page))
}

/// Add one or more rows to a lookup table
#[utoipa::path(
    post,
    path = "/api/lookup-tables/{name}/rows",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    request_body = AddRowsRequest,
    responses(
        (status = 200, description = "Rows added successfully", body = AddRowsResponse),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn add_lookup_rows(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(name): Path<String>,
    Json(req): Json<AddRowsRequest>,
) -> Result<Json<AddRowsResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;

    if req.rows.is_empty() {
        return Err(ApiError::BadRequest(
            "At least one row is required".to_string(),
        ));
    }
    if req.rows.len() > 1000 {
        return Err(ApiError::BadRequest(
            "Maximum 1000 rows per request".to_string(),
        ));
    }

    let batch_expires_at =
        resolve_allowlist_expiry(req.ttl_days, req.expires_at, chrono::Utc::now())
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let per_row_expires: Vec<Option<chrono::DateTime<chrono::Utc>>> = req
        .rows
        .iter()
        .map(|row| batch_expires_at.or_else(|| extract_row_expires_at(row)))
        .collect();

    let lookup_service = state.lookup_service.clone();
    let ttl_repo = LookupAllowlistTtlRepository::new(state.pool.clone());

    let (row_ids, ttl_rows_recorded) = lookup_service
        .insert_rows_with_expirations(
            &name,
            req.rows,
            per_row_expires,
            Some(auth.user_id()),
            &ttl_repo,
        )
        .await
        .map_err(lookup_error_to_api)?;

    if let Some(provider) = state
        .nano_ocsf
        .as_ref()
        .and_then(|nano| nano.lookup_provider())
    {
        provider.invalidate_table(&name);
    }

    let inserted = row_ids.len();

    state.emit_audit(
        AuditEvent::builder(AuditSource::Lookup, LOOKUP_ROWS_ADDED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("lookup_table", None, Some(name))
            .client_context(&client)
            .details(serde_json::json!({
                "rows_added": inserted,
                "ttl_rows_recorded": ttl_rows_recorded,
                "expires_at": batch_expires_at,
            }))
            .build(),
    );

    Ok(Json(AddRowsResponse { inserted, row_ids }))
}

/// Update a single row in a lookup table
#[utoipa::path(
    put,
    path = "/api/lookup-tables/{name}/rows/{row_id}",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name"),
        ("row_id" = String, Path, description = "Row ID to update (the `_row_id` string from `GET …/rows`)")
    ),
    request_body = UpdateRowRequest,
    responses(
        (status = 200, description = "Row updated successfully"),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn update_lookup_row(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path((name, row_id)): Path<(String, String)>,
    Json(req): Json<UpdateRowRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;
    let row_id = parse_path_row_id(&row_id)?;
    let explicit_expires =
        resolve_allowlist_expiry(req.ttl_days, req.expires_at, chrono::Utc::now())
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let clears_expires_field = explicit_expires.is_none()
        && req.fields.get("expires_at").is_some_and(|v| {
            v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty())
        });
    let row_expires = explicit_expires.or_else(|| extract_row_expires_at(&req.fields));

    let ttl_update = if let Some(exp) = row_expires {
        RowTtlUpdate::Set(exp)
    } else if clears_expires_field {
        RowTtlUpdate::Clear
    } else {
        RowTtlUpdate::Unchanged
    };

    let lookup_service = state.lookup_service.clone();
    let ttl_repo = LookupAllowlistTtlRepository::new(state.pool.clone());

    let ttl_rows_updated = lookup_service
        .update_row_with_expiration(
            &name,
            row_id,
            req.fields,
            ttl_update,
            Some(auth.user_id()),
            &ttl_repo,
        )
        .await
        .map_err(lookup_error_to_api)?;

    if let Some(provider) = state
        .nano_ocsf
        .as_ref()
        .and_then(|nano| nano.lookup_provider())
    {
        provider.invalidate_table(&name);
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Lookup, LOOKUP_ROW_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("lookup_table", None, Some(name))
            .client_context(&client)
            .details(serde_json::json!({
                "row_id": row_id_to_wire(row_id),
                "ttl_rows_updated": ttl_rows_updated,
                "expires_at": row_expires,
            }))
            .build(),
    );

    Ok(Json(serde_json::json!({"success": true})))
}

/// Delete a single row from a lookup table
#[utoipa::path(
    delete,
    path = "/api/lookup-tables/{name}/rows/{row_id}",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name"),
        ("row_id" = String, Path, description = "Row ID to delete (the `_row_id` string from `GET …/rows`)")
    ),
    responses(
        (status = 200, description = "Row deleted successfully"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_lookup_row(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path((name, row_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;
    let row_id = parse_path_row_id(&row_id)?;

    let lookup_service = state.lookup_service.clone();

    lookup_service
        .delete_row(&name, row_id)
        .await
        .map_err(lookup_error_to_api)?;

    let ttl_repo = LookupAllowlistTtlRepository::new(state.pool.clone());
    let _ = ttl_repo.delete_row_expirations(&name, &[row_id]).await;
    if let Some(provider) = state
        .nano_ocsf
        .as_ref()
        .and_then(|nano| nano.lookup_provider())
    {
        provider.invalidate_table(&name);
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Lookup, LOOKUP_ROWS_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("lookup_table", None, Some(name))
            .client_context(&client)
            .details(serde_json::json!({ "row_id": row_id_to_wire(row_id) }))
            .build(),
    );

    Ok(Json(serde_json::json!({"success": true})))
}

/// Bulk delete rows from a lookup table
#[utoipa::path(
    delete,
    path = "/api/lookup-tables/{name}/rows",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    request_body = DeleteRowsRequest,
    responses(
        (status = 200, description = "Rows deleted successfully", body = DeleteRowsResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_lookup_rows(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(name): Path<String>,
    Json(req): Json<DeleteRowsRequest>,
) -> Result<Json<DeleteRowsResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;

    let lookup_service = state.lookup_service.clone();

    let deleted = lookup_service
        .delete_rows(&name, &req.row_ids)
        .await
        .map_err(lookup_error_to_api)?;

    let ttl_repo = LookupAllowlistTtlRepository::new(state.pool.clone());
    let _ = ttl_repo.delete_row_expirations(&name, &req.row_ids).await;
    if let Some(provider) = state
        .nano_ocsf
        .as_ref()
        .and_then(|nano| nano.lookup_provider())
    {
        provider.invalidate_table(&name);
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Lookup, LOOKUP_ROWS_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("lookup_table", None, Some(name))
            .client_context(&client)
            .details(serde_json::json!({ "rows_deleted": deleted }))
            .build(),
    );

    Ok(Json(DeleteRowsResponse { deleted }))
}

/// A `{row_id}` path segment (NAN-5715): the `_row_id` wire string. A
/// malformed id is a 400, never a write under some other id.
fn parse_path_row_id(raw: &str) -> Result<i64, ApiError> {
    parse_row_id(raw).ok_or_else(|| ApiError::BadRequest(format!("Invalid row id '{raw}'")))
}
