// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-source RBAC scope admin API handlers (NAN-1799 / epic NAN-1789).
//!
//! Admin CRUD over the two PostgreSQL tables introduced in migration 244:
//!
//! - `restricted_source_types` — the deny-by-omission registry. Listing a
//!   `source_type` string value here makes it invisible-by-default; an empty
//!   registry is today's allow-all behaviour exactly.
//! - `source_type_grants` — which groups may see a restricted `source_type`.
//!   Granting a restricted value to the "Everyone" system group un-restricts it
//!   without deleting the registry row.
//!
//! The enforceable unit is the event-borne `source_type` STRING value (not a
//! `log_sources` UUID — events never carry that). Values are normalized to
//! `trim().to_lowercase()` on write so they match the resolver's lowercase
//! comparison and the ingest-lowercased `source_type` column.
//!
//! Every mutation (a) invalidates the [`SourceScopeResolver`] cache so the next
//! request re-derives each user's deny-set, and (b) emits a durable audit event
//! (the actions are registered in `SECURITY_CRITICAL_ACTIONS`) — losing an audit
//! write for a data-visibility change is not acceptable.
//!
//! Reads require `source_scopes:view`; mutations require `source_scopes:manage`
//! (both admin-only, granted to the Admin role in migration 244).

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
    Extension, Json, Router,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, SOURCE_SCOPE_GRANTED, SOURCE_SCOPE_RESTRICTED,
    SOURCE_SCOPE_REVOKED, SOURCE_SCOPE_UNRESTRICTED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::db::repository::{
    RestrictedSourceType, SourceScopeError as RepoSourceScopeError, SourceTypeGrant,
};

use crate::handlers::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Max length of a `source_type` value (mirrors `VARCHAR(100)` in migration 244).
/// Rejected as a 400 up front rather than surfacing a truncation/DB error.
const MAX_SOURCE_TYPE_LEN: usize = 100;

/// Map the repository error onto an [`ApiError`]: a missing-row delete is a 404,
/// everything else (including a grant on an unregistered `source_type`, which
/// surfaces as an FK violation) is a 500.
fn map_scope_err(e: RepoSourceScopeError) -> ApiError {
    match e {
        RepoSourceScopeError::NotFound(s) => {
            ApiError::NotFound(format!("Restricted source type not found: {s}"))
        }
        RepoSourceScopeError::GrantAuthorityChanged => ApiError::Conflict(
            "Authorization changed while the request was being validated; retry.".to_string(),
        ),
        RepoSourceScopeError::Database(e) => {
            ApiError::InternalError(format!("Database error: {e}"))
        }
    }
}

fn map_grant_err(e: crate::handlers::grant_authz::GrantErr) -> ApiError {
    match e.status {
        StatusCode::BAD_REQUEST => ApiError::BadRequest(e.message),
        StatusCode::FORBIDDEN => ApiError::Forbidden(e.message),
        _ => ApiError::InternalError(e.message),
    }
}

/// Normalize a caller-supplied `source_type` for CREATE/ADD registrations
/// (`trim().to_lowercase()`), validating raw input BEFORE trimming to reject
/// empty values, commas, control characters, and raw lengths over `MAX_SOURCE_TYPE_LEN`
/// (aligned 1:1 with `nanosiem_behavior::canonicalize_strict_source_name`).
fn normalize_source_type(raw: &str) -> Result<String, ApiError> {
    if raw.contains(',') {
        return Err(ApiError::BadRequest(
            "source_type must not contain commas".to_string(),
        ));
    }
    normalize_source_type_for_lookup_or_revoke(raw)
}

/// Normalize a caller-supplied `source_type` for read/revoke operations on
/// already-persisted restrictions and grants (`Fable P0-2`).
///
/// Keeps strict raw length, control-character, empty, and reserved-sentinel
/// validation while permitting legacy comma-containing identifiers so operators
/// can inspect and revoke restrictions/grants created prior to strict comma rejection.
fn normalize_source_type_for_lookup_or_revoke(raw: &str) -> Result<String, ApiError> {
    if raw.len() > MAX_SOURCE_TYPE_LEN {
        return Err(ApiError::BadRequest(format!(
            "source_type must be at most {MAX_SOURCE_TYPE_LEN} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(
            "source_type must not contain control characters".to_string(),
        ));
    }
    let normalized = raw.trim().to_lowercase();
    if normalized.is_empty() {
        return Err(ApiError::BadRequest(
            "source_type must not be empty".to_string(),
        ));
    }
    if normalized.len() > MAX_SOURCE_TYPE_LEN {
        return Err(ApiError::BadRequest(format!(
            "source_type must be at most {MAX_SOURCE_TYPE_LEN} bytes"
        )));
    }
    // NAN-2155: the unresolved-provenance sentinel is an internal marker, never
    // a real source. Registering it would make every non-bypass principal
    // "restricted" (the registry would be non-empty on a deployment that
    // configured nothing), and granting it to a group would hand that group
    // visibility of every row the engine could not attribute.
    if nanosiem_core::auth::is_reserved_source_type(&normalized) {
        return Err(ApiError::BadRequest(format!(
            "'{normalized}' is a reserved internal marker and cannot be used as a source_type"
        )));
    }
    Ok(normalized)
}

/// Decode a caller-supplied group identifier, accepting both canonical `group_…`
/// TypeIDs (as returned by `GET /api/groups`) and raw UUIDs as a fallback.
fn parse_group_id(raw: &str) -> Result<Uuid, ApiError> {
    nanosiem_core::typeid::decode(nanosiem_core::typeid::group::PREFIX, raw.trim())
        .map_err(|e| ApiError::BadRequest(format!("Invalid group_id: {e}")))
}

// =============================================================================
// Request / response DTOs
// =============================================================================

/// Request body for registering a `source_type` as restricted.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AddRestrictedRequest {
    /// The event-borne `source_type` string value to restrict. Normalized to
    /// `trim().to_lowercase()` before storage.
    pub source_type: String,
    /// Optional admin-authored note (e.g. "insider-threat feed").
    #[serde(default)]
    pub description: Option<String>,
}

/// Request body for granting a group visibility of a restricted `source_type`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct AddGrantRequest {
    /// The restricted `source_type` to unlock. Must already be registered
    /// (restricted) — a grant on an unregistered value is rejected. Normalized
    /// to `trim().to_lowercase()`.
    pub source_type: String,
    /// The group to grant. Accepts a `group_…` TypeID (as returned by
    /// `GET /api/groups`) or a raw UUID string fallback. Granting the "Everyone"
    /// system group (`group_00000000000000000000000001` /
    /// `00000000-0000-0000-0000-000000000001`) un-restricts the value for all
    /// users without deleting the registry row.
    pub group_id: String,
}

/// Response listing the restricted-source registry.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RestrictedSourceListResponse {
    pub restricted: Vec<RestrictedSourceType>,
    pub total: i64,
}

/// Response listing the group grants for a restricted `source_type`.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SourceTypeGrantListResponse {
    pub grants: Vec<SourceTypeGrant>,
    pub total: i64,
}

// =============================================================================
// Restricted source registry
// =============================================================================

/// List every restricted `source_type` in the registry.
///
/// GET /api/source-scopes/restricted
#[utoipa::path(
    get,
    path = "/api/source-scopes/restricted",
    tag = "source_scopes",
    responses(
        (status = 200, description = "Restricted source registry", body = RestrictedSourceListResponse),
        (status = 403, description = "Forbidden - missing source_scopes:view"),
    ),
    security(("api_key" = []))
)]
pub async fn list_restricted(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<RestrictedSourceListResponse>, ApiError> {
    ensure_permission(&auth, permissions::SOURCE_SCOPES_VIEW)?;

    let restricted = state
        .source_scope_repo
        .list_restricted()
        .await
        .map_err(map_scope_err)?;
    let total = restricted.len() as i64;

    Ok(Json(RestrictedSourceListResponse { restricted, total }))
}

/// Register a `source_type` as restricted (idempotent upsert — re-adding
/// refreshes the description).
///
/// POST /api/source-scopes/restricted
#[utoipa::path(
    post,
    path = "/api/source-scopes/restricted",
    tag = "source_scopes",
    request_body = AddRestrictedRequest,
    responses(
        (status = 200, description = "Source type registered as restricted", body = RestrictedSourceType),
        (status = 400, description = "Invalid source_type"),
        (status = 403, description = "Forbidden - missing source_scopes:manage"),
        (status = 409, description = "Grant authority changed; retry the request"),
    ),
    security(("api_key" = []))
)]
pub async fn add_restricted(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<AddRestrictedRequest>,
) -> Result<Json<RestrictedSourceType>, ApiError> {
    ensure_permission(&auth, permissions::SOURCE_SCOPES_MANAGE)?;

    let source_type = normalize_source_type(&req.source_type)?;
    let description = req
        .description
        .as_deref()
        .map(str::trim)
        .filter(|d| !d.is_empty());
    let grant_stamp = crate::handlers::grant_authz::ensure_can_grant_permissions(
        &auth,
        &state.pool,
        permissions::SOURCE_SCOPES_MANAGE,
        &[],
    )
    .await
    .map_err(map_grant_err)?;

    let created = state
        .source_scope_repo
        .add_restricted_authorized(&source_type, description, Some(auth.user_id()), grant_stamp)
        .await
        .map_err(map_scope_err)?;

    // Registry changed — force every user's deny-set to be re-derived.
    state.source_scope_resolver.invalidate();

    state.emit_audit_durable(
        AuditEvent::builder(AuditSource::SourceScope, SOURCE_SCOPE_RESTRICTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("source_scope", None, Some(source_type.clone()))
            .details(serde_json::json!({ "source_type": source_type }))
            .client_context(&client)
            .build(),
    ).await;

    Ok(Json(created))
}

/// Un-restrict a `source_type` (removes it from the registry; cascades its
/// grants).
///
/// DELETE /api/source-scopes/restricted/{source_type}
#[utoipa::path(
    delete,
    path = "/api/source-scopes/restricted/{source_type}",
    tag = "source_scopes",
    params(
        ("source_type" = String, Path, description = "The restricted source_type value to remove")
    ),
    responses(
        (status = 204, description = "Source type un-restricted"),
        (status = 403, description = "Forbidden - missing source_scopes:manage"),
        (status = 404, description = "Source type was not restricted"),
        (status = 409, description = "Grant authority changed; retry the request"),
    ),
    security(("api_key" = []))
)]
pub async fn remove_restricted(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(source_type): Path<String>,
) -> Result<StatusCode, ApiError> {
    ensure_permission(&auth, permissions::SOURCE_SCOPES_MANAGE)?;

    let source_type = normalize_source_type_for_lookup_or_revoke(&source_type)?;
    let grant_stamp =
        crate::handlers::grant_authz::ensure_can_mutate_source(&auth, &state.pool, &source_type)
            .await
            .map_err(map_grant_err)?;

    state
        .source_scope_repo
        .remove_restricted_authorized(&source_type, grant_stamp)
        .await
        .map_err(map_scope_err)?;

    state.source_scope_resolver.invalidate();

    state.emit_audit_durable(
        AuditEvent::builder(AuditSource::SourceScope, SOURCE_SCOPE_UNRESTRICTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("source_scope", None, Some(source_type.clone()))
            .details(serde_json::json!({ "source_type": source_type }))
            .client_context(&client)
            .build(),
    ).await;

    Ok(StatusCode::NO_CONTENT)
}

// =============================================================================
// Grants
// =============================================================================

/// List the groups granted visibility of a restricted `source_type`.
///
/// GET /api/source-scopes/restricted/{source_type}/grants
#[utoipa::path(
    get,
    path = "/api/source-scopes/restricted/{source_type}/grants",
    tag = "source_scopes",
    params(
        ("source_type" = String, Path, description = "The restricted source_type value")
    ),
    responses(
        (status = 200, description = "Group grants for the source type", body = SourceTypeGrantListResponse),
        (status = 403, description = "Forbidden - missing source_scopes:view"),
    ),
    security(("api_key" = []))
)]
pub async fn list_grants(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(source_type): Path<String>,
) -> Result<Json<SourceTypeGrantListResponse>, ApiError> {
    ensure_permission(&auth, permissions::SOURCE_SCOPES_VIEW)?;

    let source_type = normalize_source_type_for_lookup_or_revoke(&source_type)?;

    let grants = state
        .source_scope_repo
        .list_grants(&source_type)
        .await
        .map_err(map_scope_err)?;
    let total = grants.len() as i64;

    Ok(Json(SourceTypeGrantListResponse { grants, total }))
}

/// Grant a group visibility of a restricted `source_type` (idempotent).
///
/// POST /api/source-scopes/grants
#[utoipa::path(
    post,
    path = "/api/source-scopes/grants",
    tag = "source_scopes",
    request_body = AddGrantRequest,
    responses(
        (status = 200, description = "Grant created", body = SourceTypeGrant),
        (status = 400, description = "Invalid source_type or group_id"),
        (status = 403, description = "Forbidden - missing source_scopes:manage"),
        (status = 409, description = "Grant authority changed; retry the request"),
        (status = 500, description = "source_type is not registered as restricted"),
    ),
    security(("api_key" = []))
)]
pub async fn add_grant(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(req): Json<AddGrantRequest>,
) -> Result<Json<SourceTypeGrant>, ApiError> {
    ensure_permission(&auth, permissions::SOURCE_SCOPES_MANAGE)?;

    let source_type = normalize_source_type(&req.source_type)?;
    let group_id = parse_group_id(&req.group_id)?;
    let grant_stamp =
        crate::handlers::grant_authz::ensure_can_mutate_source(&auth, &state.pool, &source_type)
            .await
            .map_err(map_grant_err)?;

    let grant = state
        .source_scope_repo
        .add_grant_authorized(
            &source_type,
            group_id,
            Some(auth.user_id()),
            grant_stamp,
        )
        .await
        .map_err(map_scope_err)?;

    state.source_scope_resolver.invalidate();

    state.emit_audit_durable(
        AuditEvent::builder(AuditSource::SourceScope, SOURCE_SCOPE_GRANTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "source_scope",
                Some(group_id),
                Some(source_type.clone()),
            )
            .details(serde_json::json!({
                "source_type": source_type,
                "group_id": group_id,
            }))
            .client_context(&client)
            .build(),
    ).await;

    Ok(Json(grant))
}

/// Revoke a group's grant on a restricted `source_type`.
///
/// DELETE /api/source-scopes/grants/{source_type}/{group_id}
#[utoipa::path(
    delete,
    path = "/api/source-scopes/grants/{source_type}/{group_id}",
    tag = "source_scopes",
    params(
        ("source_type" = String, Path, description = "The restricted source_type value"),
        ("group_id" = String, Path, description = "The group whose grant is revoked")
    ),
    responses(
        (status = 204, description = "Grant revoked"),
        (status = 400, description = "Invalid source_type or group_id"),
        (status = 403, description = "Forbidden - missing source_scopes:manage"),
        (status = 404, description = "No such grant"),
        (status = 409, description = "Grant authority changed; retry the request"),
    ),
    security(("api_key" = []))
)]
pub async fn remove_grant(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path((source_type, group_id_raw)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    ensure_permission(&auth, permissions::SOURCE_SCOPES_MANAGE)?;

    let source_type = normalize_source_type_for_lookup_or_revoke(&source_type)?;
    let group_id = parse_group_id(&group_id_raw)?;
    // Carbon-22 P1-2: match `add_grant` / `set_grants` — caller must be permitted to mutate
    // this source_type (prevents strip-then-takeover chain).
    crate::handlers::grant_authz::ensure_can_mutate_source(&auth, &state.pool, &source_type)
        .await
        .map_err(map_grant_err)?;
    let grant_stamp = crate::handlers::grant_authz::ensure_can_grant_permissions(
        &auth,
        &state.pool,
        permissions::SOURCE_SCOPES_MANAGE,
        &[],
    )
    .await
    .map_err(map_grant_err)?;

    state
        .source_scope_repo
        .remove_grant_authorized(&source_type, group_id, grant_stamp)
        .await
        .map_err(map_scope_err)?;

    // F-35 (ACCEPTED LIMITATION): the `remove_grant` write above already bumped
    // the `source_scope_version` counter; this call drops the caches on the LOCAL
    // (api) process synchronously. Other processes (notably the search service)
    // converge on their next `sync_version` poll — bounded to `VERSION_CHECK_SECS`
    // (~3s), NOT an unbounded TTL leak. During that window a just-denied user may
    // still see the revoked source on those remote processes. This bounded
    // staleness is knowingly accepted; a synchronous cross-process invalidation
    // (PG LISTEN/NOTIFY on the version bump, or an authenticated api→search push)
    // is deferred. See `SourceScopeResolver::VERSION_CHECK_SECS`.
    state.source_scope_resolver.invalidate();

    state.emit_audit_durable(
        AuditEvent::builder(AuditSource::SourceScope, SOURCE_SCOPE_REVOKED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("source_scope", Some(group_id), Some(source_type.clone()))
            .details(serde_json::json!({
                "source_type": source_type,
                "group_id": group_id,
            }))
            .client_context(&client)
            .build(),
    ).await;

    Ok(StatusCode::NO_CONTENT)
}

/// Router for the per-source RBAC scope admin endpoints. Merged into the main
/// app router before `.with_state`, so it shares [`AppState`].
pub fn source_scopes_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/source-scopes/restricted",
            get(list_restricted).post(add_restricted),
        )
        .route(
            "/api/source-scopes/restricted/{source_type}",
            delete(remove_restricted),
        )
        .route(
            "/api/source-scopes/restricted/{source_type}/grants",
            get(list_grants),
        )
        .route("/api/source-scopes/grants", post(add_grant))
        .route(
            "/api/source-scopes/grants/{source_type}/{group_id}",
            delete(remove_grant),
        )
}

/// OpenAPI documentation for per-source RBAC scope admin endpoints.
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_restricted,
        add_restricted,
        remove_restricted,
        list_grants,
        add_grant,
        remove_grant,
    ),
    components(schemas(
        RestrictedSourceType,
        SourceTypeGrant,
        AddRestrictedRequest,
        AddGrantRequest,
        RestrictedSourceListResponse,
        SourceTypeGrantListResponse,
    )),
    tags(
        (name = "source_scopes", description = "Per-source RBAC scope registry and group grants")
    )
)]
pub struct SourceScopesApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    const EVERYONE_UUID_STR: &str = "00000000-0000-0000-0000-000000000001";
    const EVERYONE_TYPEID: &str = "group_00000000000000000000000001";

    #[test]
    fn add_grant_request_accepts_group_typeid_and_raw_uuid() {
        let everyone = Uuid::parse_str(EVERYONE_UUID_STR).unwrap();

        let from_typeid: AddGrantRequest = serde_json::from_value(serde_json::json!({
            "source_type": "aws_cloudtrail",
            "group_id": EVERYONE_TYPEID,
        }))
        .expect("AddGrantRequest must deserialize group_ TypeID");
        assert_eq!(parse_group_id(&from_typeid.group_id).unwrap(), everyone);

        let from_uuid: AddGrantRequest = serde_json::from_value(serde_json::json!({
            "source_type": "aws_cloudtrail",
            "group_id": EVERYONE_UUID_STR,
        }))
        .expect("AddGrantRequest must deserialize raw UUID fallback");
        assert_eq!(parse_group_id(&from_uuid.group_id).unwrap(), everyone);

        let random = Uuid::now_v7();
        let random_typeid = nanosiem_core::typeid::encode(nanosiem_core::typeid::group::PREFIX, &random);
        let from_random: AddGrantRequest = serde_json::from_value(serde_json::json!({
            "source_type": "okta",
            "group_id": random_typeid,
        }))
        .expect("AddGrantRequest must deserialize arbitrary group_ TypeID");
        assert_eq!(parse_group_id(&from_random.group_id).unwrap(), random);
    }

    #[test]
    fn add_grant_request_rejects_wrong_prefix_and_garbage() {
        let user_id = nanosiem_core::typeid::encode(nanosiem_core::typeid::user::PREFIX, &Uuid::now_v7());
        let bad_prefix: AddGrantRequest = serde_json::from_value(serde_json::json!({
            "source_type": "aws_cloudtrail",
            "group_id": user_id,
        }))
        .unwrap();
        assert!(
            matches!(parse_group_id(&bad_prefix.group_id), Err(ApiError::BadRequest(_))),
            "user_ TypeID must be rejected as 400 BadRequest"
        );

        let garbage: AddGrantRequest = serde_json::from_value(serde_json::json!({
            "source_type": "aws_cloudtrail",
            "group_id": "not-an-id",
        }))
        .unwrap();
        assert!(matches!(parse_group_id(&garbage.group_id), Err(ApiError::BadRequest(_))));
    }

    #[test]
    fn parse_group_id_accepts_typeid_and_raw_uuid_and_rejects_wrong_prefix() {
        let everyone = Uuid::parse_str(EVERYONE_UUID_STR).unwrap();
        assert_eq!(parse_group_id(EVERYONE_TYPEID).unwrap(), everyone);
        assert_eq!(parse_group_id(EVERYONE_UUID_STR).unwrap(), everyone);
        assert_eq!(parse_group_id(&format!("  {EVERYONE_TYPEID}  ")).unwrap(), everyone);

        let user_id = nanosiem_core::typeid::encode(nanosiem_core::typeid::user::PREFIX, &Uuid::now_v7());
        assert!(matches!(parse_group_id(&user_id), Err(ApiError::BadRequest(_))));
        assert!(matches!(parse_group_id("garbage"), Err(ApiError::BadRequest(_))));
    }

    #[tokio::test]
    async fn delete_grant_path_extractor_accepts_group_typeid_and_raw_uuid() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let everyone = Uuid::parse_str(EVERYONE_UUID_STR).unwrap();
        let router = Router::new().route(
            "/api/source-scopes/grants/{source_type}/{group_id}",
            delete(
                |Path((source_type, group_id_raw)): Path<(String, String)>| async move {
                    let st = normalize_source_type(&source_type)?;
                    let gid = parse_group_id(&group_id_raw)?;
                    Ok::<_, ApiError>((StatusCode::OK, format!("{st}:{gid}")))
                },
            ),
        );

        for (seg, expected_status) in [
            (EVERYONE_TYPEID, StatusCode::OK),
            (EVERYONE_UUID_STR, StatusCode::OK),
            ("user_00000000000000000000000001", StatusCode::BAD_REQUEST),
            ("not-a-group", StatusCode::BAD_REQUEST),
        ] {
            let req = Request::builder()
                .method("DELETE")
                .uri(format!("/api/source-scopes/grants/aws_cloudtrail/{seg}"))
                .body(Body::empty())
                .unwrap();
            let resp = router.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), expected_status, "segment={seg}");
            if expected_status == StatusCode::OK {
                let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
                assert_eq!(body.as_ref(), format!("aws_cloudtrail:{everyone}").as_bytes());
            }
        }
    }

    #[test]
    fn source_type_grant_serializes_group_id_as_group_typeid() {
        let everyone = Uuid::parse_str(EVERYONE_UUID_STR).unwrap();
        let grant = SourceTypeGrant {
            source_type: "aws_cloudtrail".to_string(),
            group_id: everyone,
            group_name: Some("Everyone".to_string()),
            created_by: None,
            created_at: Utc::now(),
        };
        let val = serde_json::to_value(&grant).unwrap();
        assert_eq!(val["group_id"], EVERYONE_TYPEID);
        let roundtrip: SourceTypeGrant = serde_json::from_value(val).unwrap();
        assert_eq!(roundtrip.group_id, everyone);
    }

    #[test]
    fn fable_r3_p0_2_normalize_source_type_matches_strict_canonicalizer() {
        // Unicode case folding matches `canonicalize_strict_source_name` 1:1.
        assert_eq!(normalize_source_type("HR_ÜBER").unwrap(), "hr_über");
        assert_eq!(
            normalize_source_type("HR_ÜBER").unwrap(),
            nanosiem_behavior::canonicalize_strict_source_name("HR_ÜBER").unwrap()
        );
        // Leading/trailing/embedded control chars MUST be rejected BEFORE trimming!
        for bad in [
            "\taws_cloudtrail",
            "aws_cloudtrail\n",
            "aws_cloudtrail\r",
            "aws\0cloudtrail",
            "aws,cloudtrail",
        ] {
            assert!(
                matches!(normalize_source_type(bad), Err(ApiError::BadRequest(_))),
                "control-char source {bad:?} must be rejected"
            );
            assert!(nanosiem_behavior::canonicalize_strict_source_name(bad).is_none());
        }
        // Raw length > 100 bytes MUST be rejected even when trimmed length is <= 100!
        let padded_overlong = format!(" {} ", "a".repeat(99));
        assert!(matches!(
            normalize_source_type(&padded_overlong),
            Err(ApiError::BadRequest(_))
        ));
        assert!(
            nanosiem_behavior::canonicalize_strict_source_name(&padded_overlong).is_none()
        );
    }

    #[test]
    fn fable_r5_p0_2_legacy_comma_source_rejected_on_create_allowed_on_revoke() {
        // Strict registration validator still blocks creating new comma-containing sources.
        assert!(matches!(
            normalize_source_type("HR,Legacy"),
            Err(ApiError::BadRequest(_))
        ));
        // Lookup/revoke path MUST allow revoking already-persisted legacy comma-containing
        // restrictions and grants, while still rejecting control chars & >100-byte raw values!
        assert_eq!(
            normalize_source_type_for_lookup_or_revoke("HR,Legacy").unwrap(),
            "hr,legacy"
        );
        assert_eq!(
            normalize_source_type_for_lookup_or_revoke("HR_ÜBER,Payroll").unwrap(),
            "hr_über,payroll"
        );
        for bad in [
            "\thr,legacy".to_string(),
            "hr,legacy\n".to_string(),
            "a".repeat(101),
            nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL.to_string(),
        ] {
            assert!(
                matches!(
                    normalize_source_type_for_lookup_or_revoke(&bad),
                    Err(ApiError::BadRequest(_))
                ),
                "lookup/revoke validator must still reject {bad:?}"
            );
        }
    }
}
