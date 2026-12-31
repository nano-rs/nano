// SPDX-License-Identifier: AGPL-3.0-or-later

//! GDPR Data Subject Anonymization API handlers
//!
//! Four endpoints for submitting, listing, viewing, and executing anonymization requests.
//! All gated by the `gdpr:anonymize` permission.

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, OpenApi, ToSchema};

use nanosiem_core::typeid::TypeIdParam;

use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext};
use nanosiem_core::auth::permissions;
use nanosiem_core::gdpr::{
    AnonymizationError, AnonymizationPreview, AnonymizationRequest, AnonymizationService,
    AnonymizationStatus, IdentifierType,
};
use nanosiem_core::{
    GDPR_ANONYMIZATION_COMPLETED, GDPR_ANONYMIZATION_FAILED, GDPR_ANONYMIZATION_STARTED,
    GDPR_ANONYMIZATION_SUBMITTED,
};

use crate::handlers::AuditExt;
use crate::middleware::{check_permission, AuthContext};
use crate::state::AppState;

// =========================================================================
// Request / Response types
// =========================================================================

#[derive(Debug, Serialize, ToSchema)]
pub struct GdprApiError {
    pub error: String,
    pub message: String,
}

impl GdprApiError {
    pub fn new(error: &str, message: &str) -> Self {
        Self {
            error: error.to_string(),
            message: message.to_string(),
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct SubmitAnonymizationRequest {
    /// Type of identifier to anonymize
    pub identifier_type: IdentifierType,
    /// The plaintext identifier value (hashed immediately, never persisted)
    pub identifier_value: String,
    /// Justification for the anonymization request
    pub justification: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct AnonymizationListResponse {
    pub requests: Vec<AnonymizationRequest>,
    pub total: i64,
}

#[derive(Debug, Deserialize, IntoParams)]
pub struct ListAnonymizationParams {
    #[param(default = 50, minimum = 1, maximum = 100)]
    pub limit: Option<i64>,
    #[param(default = 0, minimum = 0)]
    pub offset: Option<i64>,
}

type GdprResult<T> = Result<T, (StatusCode, Json<GdprApiError>)>;

fn map_err(err: AnonymizationError) -> (StatusCode, Json<GdprApiError>) {
    let (status, error_type) = match &err {
        AnonymizationError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        AnonymizationError::NotPending => (StatusCode::CONFLICT, "not_pending"),
        AnonymizationError::SaltNotConfigured => {
            (StatusCode::INTERNAL_SERVER_ERROR, "salt_not_configured")
        }
        AnonymizationError::InvalidIdentifier(_) => (StatusCode::BAD_REQUEST, "invalid_identifier"),
        AnonymizationError::Database(_) | AnonymizationError::ClickHouse(_) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
        }
    };
    (
        status,
        Json(GdprApiError::new(error_type, &err.to_string())),
    )
}

// =========================================================================
// Handlers
// =========================================================================

/// Submit a GDPR anonymization request
///
/// Validates the identifier, computes its salted hash, estimates affected row
/// counts, and creates a pending job. The plaintext identifier is discarded
/// after hashing — only the irreversible hash is stored.
#[utoipa::path(
    post,
    path = "/api/gdpr/anonymize",
    tag = "gdpr",
    request_body = SubmitAnonymizationRequest,
    responses(
        (status = 201, description = "Anonymization request created", body = AnonymizationPreview),
        (status = 400, description = "Invalid identifier", body = GdprApiError),
        (status = 403, description = "Forbidden — missing gdpr:anonymize permission", body = GdprApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn submit_anonymization(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Json(request): Json<SubmitAnonymizationRequest>,
) -> GdprResult<(StatusCode, Json<AnonymizationPreview>)> {
    check_permission(&auth, permissions::GDPR_ANONYMIZE)
        .map_err(|(s, j)| (s, Json(GdprApiError::new(&j.error, &j.message))))?;

    let service = build_service(&state, &auth)?;

    let preview = service
        .submit_request(
            auth.user_id(),
            request.identifier_type,
            &request.identifier_value,
            request.justification.as_deref(),
        )
        .await
        .map_err(map_err)?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Gdpr, GDPR_ANONYMIZATION_SUBMITTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("gdpr_request", Some(preview.request_id), None)
            .client_context(&client)
            .details(json!({
                "identifier_type": request.identifier_type,
                "estimated_logs": preview.estimated_logs,
            }))
            .build(),
    );

    Ok((StatusCode::CREATED, Json(preview)))
}

/// List all GDPR anonymization requests
#[utoipa::path(
    get,
    path = "/api/gdpr/anonymize",
    tag = "gdpr",
    params(ListAnonymizationParams),
    responses(
        (status = 200, description = "List of anonymization requests", body = AnonymizationListResponse),
        (status = 403, description = "Forbidden", body = GdprApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_anonymization_requests(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    Query(params): Query<ListAnonymizationParams>,
) -> GdprResult<Json<AnonymizationListResponse>> {
    check_permission(&auth, permissions::GDPR_ANONYMIZE)
        .map_err(|(s, j)| (s, Json(GdprApiError::new(&j.error, &j.message))))?;

    let service = build_service(&state, &auth)?;
    let (limit, offset) =
        nanosiem_api_lib::Pagination::new(params.limit, params.offset).resolved(50, 100);

    // Mythos f016: list ONLY the caller tenant's requests (the service's
    // `list_requests` reads the whole table across tenants).
    let scope = TenantScope::for_service(&service).await?;
    let (ids, total) = scope
        .owned_request_page(&state.pool, limit, offset)
        .await
        .map_err(internal_err)?;
    let mut requests = Vec::with_capacity(ids.len());
    for id in ids {
        match service.get_request(id).await {
            Ok(r) => requests.push(r),
            // Deleted between the page read and the row read — skip it.
            Err(AnonymizationError::NotFound(_)) => {}
            Err(e) => return Err(map_err(e)),
        }
    }

    Ok(Json(AnonymizationListResponse { requests, total }))
}

/// Get a specific GDPR anonymization request
#[utoipa::path(
    get,
    path = "/api/gdpr/anonymize/{id}",
    tag = "gdpr",
    params(("id" = String, Path, description = "Request ID")),
    responses(
        (status = 200, description = "Anonymization request details", body = AnonymizationRequest),
        (status = 403, description = "Forbidden", body = GdprApiError),
        (status = 404, description = "Request not found", body = GdprApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_anonymization_request(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> GdprResult<Json<AnonymizationRequest>> {
    check_permission(&auth, permissions::GDPR_ANONYMIZE)
        .map_err(|(s, j)| (s, Json(GdprApiError::new(&j.error, &j.message))))?;

    let service = build_service(&state, &auth)?;
    // Mythos f016: another tenant's request is indistinguishable from a missing one.
    TenantScope::for_service(&service)
        .await?
        .ensure_owned(&state.pool, *id)
        .await?;
    let request = service.get_request(*id).await.map_err(map_err)?;

    Ok(Json(request))
}

/// Execute a pending GDPR anonymization request
///
/// Validates the request is pending, then spawns the mutation work as a
/// background task. Returns 202 Accepted immediately — poll
/// `GET /api/gdpr/anonymize/{id}` for status updates.
#[utoipa::path(
    post,
    path = "/api/gdpr/anonymize/{id}/execute",
    tag = "gdpr",
    params(("id" = String, Path, description = "Request ID")),
    responses(
        (status = 202, description = "Anonymization started in background", body = AnonymizationRequest),
        (status = 403, description = "Forbidden", body = GdprApiError),
        (status = 404, description = "Request not found", body = GdprApiError),
        (status = 409, description = "Request not in pending status", body = GdprApiError),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn execute_anonymization(
    State(state): State<AppState>,
    auth: axum::Extension<AuthContext>,
    client: axum::Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> GdprResult<(StatusCode, Json<AnonymizationRequest>)> {
    check_permission(&auth, permissions::GDPR_ANONYMIZE)
        .map_err(|(s, j)| (s, Json(GdprApiError::new(&j.error, &j.message))))?;

    let service = build_service(&state, &auth)?;

    // Mythos f016: the pre-read and execution are refused (404) for a request
    // owned by another tenant — before any audit event or background mutation.
    TenantScope::for_service(&service)
        .await?
        .ensure_owned(&state.pool, *id)
        .await?;

    // Verify the request exists and is still pending BEFORE emitting
    // GDPR_ANONYMIZATION_STARTED or returning 202 (the service also atomically
    // claims it via UPDATE ... WHERE status = 'pending', preventing races).
    let request = service.get_request(*id).await.map_err(map_err)?;
    ensure_request_pending(&request)?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Gdpr, GDPR_ANONYMIZATION_STARTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("gdpr_request", Some(*id), None)
            .client_context(&client)
            .build(),
    );

    // Capture values for the background task
    let user_id = auth.user_id();
    let api_key_id = auth.api_key_id;
    let api_key_name = auth.api_key_name.clone();
    let bg_state = state.clone();
    let id = *id;

    tokio::spawn(async move {
        match service.execute_request(id).await {
            Ok(result) => {
                bg_state.emit_audit(
                    AuditEvent::builder(AuditSource::Gdpr, GDPR_ANONYMIZATION_COMPLETED)
                        .actor(Some(user_id), None)
                        .api_key(api_key_id, api_key_name.clone())
                        .resource("gdpr_request", Some(id), None)
                        .details(json!({
                            "mutation_ids": result.mutation_ids,
                        }))
                        .build(),
                );
            }
            Err(e) => {
                tracing::error!(request_id = %id, error = %e, "GDPR anonymization execution failed");
                // Carbon-17 P2-12: never copy raw error text (which may echo PII/subject values)
                // into permanent audit logs.
                let err_kind = match e {
                    AnonymizationError::NotFound(_) => "not_found",
                    AnonymizationError::NotPending => "not_pending",
                    AnonymizationError::SaltNotConfigured => "salt_not_configured",
                    AnonymizationError::InvalidIdentifier(_) => "invalid_identifier",
                    AnonymizationError::Database(_) => "database_error",
                    AnonymizationError::ClickHouse(_) => "storage_error",
                };
                bg_state.emit_audit(
                    AuditEvent::builder(AuditSource::Gdpr, GDPR_ANONYMIZATION_FAILED)
                        .actor(Some(user_id), None)
                        .api_key(api_key_id, api_key_name.clone())
                        .resource("gdpr_request", Some(id), None)
                        .success(false)
                        .details(json!({ "error_kind": err_kind }))
                        .build(),
                );
            }
        }
    });

    Ok((StatusCode::ACCEPTED, Json(request)))
}

// =========================================================================
// Helpers
// =========================================================================

fn build_service(
    state: &AppState,
    auth: &AuthContext,
) -> Result<AnonymizationService, (StatusCode, Json<GdprApiError>)> {
    // Carbon-17 P0-1: derive authoritative tenant scope from server-verified AuthContext
    // so multi-tenant GDPR submissions, listings, and executions never cross tenant boundaries,
    // failing closed with 403 Forbidden on malformed or conflicting `tenant:*` claims.
    let tenant_id = crate::handlers::parsers_forge::try_derive_tenant_id(auth).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            Json(GdprApiError::new(
                "invalid_tenant_scope",
                "Invalid or conflicting tenant scope claim in authentication token",
            )),
        )
    })?;
    Ok(
        AnonymizationService::new(state.pool.clone(), state.dual_pool.clone())
            .with_tenant_id(tenant_id)
            .with_tenant_claimed(crate::handlers::parsers_forge::caller_has_tenant_scope(auth)),
    )
}

fn internal_err(e: sqlx::Error) -> (StatusCode, Json<GdprApiError>) {
    tracing::error!(error = %e, "GDPR tenant-scope lookup failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(GdprApiError::new("internal_error", "Internal error")),
    )
}

/// Mythos f016: tenant ownership of GDPR anonymization requests.
///
/// `gdpr_anonymization_requests` carries no tenant column; the owning tenant
/// is recorded on the request's `gdpr_erasure_tombstones` row(s), staged at
/// submit time under the submitter's tenant. A request with NO tombstone (the
/// ClickHouse path, or rows that predate tombstones) belongs to the
/// deployment's own tenant. Visibility fails closed: a request with ANY
/// tombstone under another tenant is never visible.
struct TenantScope {
    /// Every name of the caller's tenant: older requests can be recorded
    /// under another name of the deployment.
    caller: Vec<String>,
    caller_is_deployment: bool,
}

impl TenantScope {
    async fn for_service(service: &AnonymizationService) -> GdprResult<Self> {
        let scope = service.erasure_scope().await.map_err(map_err)?;
        Ok(Self {
            caller_is_deployment: scope.owns_deployment_data(),
            caller: scope.names().to_vec(),
        })
    }

    async fn tombstones_present(pool: &sqlx::PgPool) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar("SELECT to_regclass('public.gdpr_erasure_tombstones') IS NOT NULL")
            .fetch_one(pool)
            .await
    }

    /// One page of request ids owned by the caller's tenant, newest first, and
    /// the caller-visible total.
    async fn owned_request_page(
        &self,
        pool: &sqlx::PgPool,
        limit: i64,
        offset: i64,
    ) -> Result<(Vec<uuid::Uuid>, i64), sqlx::Error> {
        if !Self::tombstones_present(pool).await? {
            // No tombstones anywhere: every request is the deployment tenant's.
            if !self.caller_is_deployment {
                return Ok((Vec::new(), 0));
            }
            let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM gdpr_anonymization_requests")
                .fetch_one(pool)
                .await?;
            let ids = sqlx::query_scalar(
                "SELECT id FROM gdpr_anonymization_requests \
                 ORDER BY created_at DESC LIMIT $1 OFFSET $2",
            )
            .bind(limit)
            .bind(offset)
            .fetch_all(pool)
            .await?;
            return Ok((ids, total));
        }
        const OWNED: &str = r#"
            FROM gdpr_anonymization_requests r
            WHERE CASE
                WHEN EXISTS (SELECT 1 FROM gdpr_erasure_tombstones t WHERE t.request_id = r.id)
                THEN NOT EXISTS (
                    SELECT 1 FROM gdpr_erasure_tombstones t
                     WHERE t.request_id = r.id AND lower(btrim(t.tenant_id)) <> ALL($1))
                ELSE $2
            END
        "#;
        // Assembled only from the `OWNED` literal; every value is bound.
        let count_sql = format!("SELECT COUNT(*) {OWNED}");
        let page_sql = format!("SELECT r.id {OWNED} ORDER BY r.created_at DESC LIMIT $3 OFFSET $4");
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_sql.as_str()))
            .bind(&self.caller)
            .bind(self.caller_is_deployment)
            .fetch_one(pool)
            .await?;
        let ids = sqlx::query_scalar(sqlx::AssertSqlSafe(page_sql.as_str()))
        .bind(&self.caller)
        .bind(self.caller_is_deployment)
        .bind(limit)
        .bind(offset)
        .fetch_all(pool)
        .await?;
        Ok((ids, total))
    }

    /// 404 unless request `id` belongs to the caller's tenant.
    async fn ensure_owned(&self, pool: &sqlx::PgPool, id: uuid::Uuid) -> GdprResult<()> {
        let tombstone_tenants: Vec<String> = if Self::tombstones_present(pool)
            .await
            .map_err(internal_err)?
        {
            sqlx::query_scalar("SELECT tenant_id FROM gdpr_erasure_tombstones WHERE request_id = $1")
                .bind(id)
                .fetch_all(pool)
                .await
                .map_err(internal_err)?
        } else {
            Vec::new()
        };
        if request_visible_to(&self.caller, self.caller_is_deployment, &tombstone_tenants) {
            Ok(())
        } else {
            Err(map_err(AnonymizationError::NotFound(id)))
        }
    }
}

fn ensure_request_pending(request: &AnonymizationRequest) -> GdprResult<()> {
    if request.status != AnonymizationStatus::Pending {
        return Err(map_err(AnonymizationError::NotPending));
    }
    Ok(())
}

/// Pure ownership rule behind [`TenantScope`].
fn request_visible_to(
    caller: &[String],
    caller_is_deployment: bool,
    tombstone_tenants: &[String],
) -> bool {
    if tombstone_tenants.is_empty() {
        return caller_is_deployment;
    }
    let normalize = nanosiem_core::search::external_executor::normalize_gdpr_tenant_id;
    tombstone_tenants
        .iter()
        .all(|t| caller.iter().any(|name| normalize(name) == normalize(t)))
}

#[cfg(test)]
mod tenant_scope_tests {
    use super::*;

    #[test]
    fn f016_foreign_tenant_request_is_not_visible() {
        assert!(!request_visible_to(&["acme".into()], false, &["globex".into()]));
        assert!(!request_visible_to(&["default".into()], true, &["globex".into()]));
    }

    #[test]
    fn f016_mixed_tombstones_fail_closed() {
        assert!(!request_visible_to(&["acme".into()], false, &["acme".into(), "globex".into()]));
    }

    #[test]
    fn f016_own_tenant_request_is_visible() {
        assert!(request_visible_to(&["acme".into()], false, &[" acme ".into()]));
    }

    #[test]
    fn rc3_ws3_mixed_case_tombstone_and_caller_tenant_match() {
        assert!(request_visible_to(&["acme".into()], false, &[" Acme ".into()]));
        assert!(request_visible_to(&["Acme".into()], false, &["acme".into()]));
        assert!(!request_visible_to(&["Acme".into()], false, &["Globex".into()]));
    }

    #[test]
    fn f016_untombstoned_request_belongs_to_deployment_tenant_only() {
        // Single-tenant / ClickHouse path: the deployment tenant keeps seeing its requests.
        assert!(request_visible_to(&["default".into()], true, &[]));
        // A tenant-scoped caller from another tenant does not.
        assert!(!request_visible_to(&["acme".into()], false, &[]));
    }

    #[test]
    fn f016_not_owned_maps_to_404_not_403() {
        let (status, _) = map_err(AnonymizationError::NotFound(uuid::Uuid::nil()));
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[test]
    fn rc16_execute_rejects_non_pending_requests_with_409_conflict() {
        let make_req = |status| AnonymizationRequest {
            id: uuid::Uuid::nil(),
            identifier_type: IdentifierType::Email,
            identifier_hash: "deadbeef".to_string(),
            status,
            logs_affected: 0,
            identity_observations_affected: 0,
            cloud_activity_affected: 0,
            user_registry_affected: 0,
            mutation_ids: serde_json::json!([]),
            justification: None,
            error_message: None,
            requested_by: None,
            created_at: chrono::Utc::now(),
            started_at: None,
            completed_at: None,
        };

        assert!(ensure_request_pending(&make_req(AnonymizationStatus::Pending)).is_ok());

        for status in [
            AnonymizationStatus::Running,
            AnonymizationStatus::Completed,
            AnonymizationStatus::Failed,
        ] {
            let (code, Json(err)) = ensure_request_pending(&make_req(status))
                .expect_err("non-pending status must return 409 Conflict");
            assert_eq!(code, StatusCode::CONFLICT);
            assert_eq!(err.error, "not_pending");
        }
    }
}

// =========================================================================
// OpenAPI
// =========================================================================

#[derive(OpenApi)]
#[openapi(
    paths(
        submit_anonymization,
        list_anonymization_requests,
        get_anonymization_request,
        execute_anonymization,
    ),
    components(schemas(
        GdprApiError,
        SubmitAnonymizationRequest,
        AnonymizationPreview,
        AnonymizationRequest,
        AnonymizationListResponse,
        IdentifierType,
        AnonymizationStatus,
    )),
    tags((name = "gdpr", description = "GDPR data subject anonymization"))
)]
pub struct GdprApiDoc;
