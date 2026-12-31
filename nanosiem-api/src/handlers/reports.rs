// SPDX-License-Identifier: AGPL-3.0-or-later

//! Scheduled report handlers (NAN-1793).
//!
//! Report definitions schedule a saved search or a dashboard to produce
//! downloadable artifacts on a cron recurrence. Definitions/runs/artifacts are
//! owner-scoped: a user manages their own reports; an admin (`settings:system`)
//! sees all. Execution runs under the report OWNER's per-source scope,
//! resolved fail-closed at run time (NAN-1809) — see
//! `nanosiem_core::reports::service`. Because rendered artifacts carry no
//! per-row source attribution, a source-restricted viewer whose deny set
//! intersects the stored provenance manifest cannot be row-filtered and is
//! refused the download; ownership is not an exemption.

use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, REPORT_CREATED, REPORT_DELETED, REPORT_RUN_TRIGGERED,
    REPORT_UPDATED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::reports::{
    npl_query_requires_enrichments_view, report_definition_requires_enrichments_view,
    report_run_requires_enrichments_view, report_run_requires_search_sql,
    required_report_permissions, NewReportDefinition, ReportArtifactMeta,
    ReportAuthorizationError, ReportAuthorizationIntent, ReportAuthorizer, ReportDefinition,
    ReportError, ReportRun, ReportService, ReportSourceType, UpdateReportDefinition,
};
use nanosiem_core::typeid::TypeIdParam;

use super::AuditExt;
use crate::error::ApiError;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Lower bound on the relative report window (1 minute).
const MIN_TIME_RANGE_SECONDS: i64 = 60;
/// Upper bound on the relative report window (90 days).
const MAX_TIME_RANGE_SECONDS: i64 = 90 * 86_400;
/// Default relative window when unspecified (24 hours).
const DEFAULT_TIME_RANGE_SECONDS: i64 = 86_400;
/// Retention bounds (runs kept per definition).
const MIN_RETENTION_RUNS: i32 = 1;
const MAX_RETENTION_RUNS: i32 = 100;
const DEFAULT_RETENTION_RUNS: i32 = 20;
/// Max name length.
const MAX_NAME_LENGTH: usize = 200;

// ============================================================================
// Request / response types
// ============================================================================

/// Create a report definition.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateReportRequest {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// "search" or "dashboard".
    pub source_type: String,
    /// nPL query (required for search reports).
    #[serde(default)]
    pub source_query: Option<String>,
    /// Optional query_library provenance id (search reports).
    #[serde(default)]
    pub saved_query_id: Option<i32>,
    /// Dashboard id (required for dashboard reports), as a `dash_…` typeid.
    #[serde(default, with = "nanosiem_core::typeid::dashboard::opt")]
    #[schema(value_type = Option<String>)]
    pub source_dashboard_id: Option<Uuid>,
    /// Relative lookback window in seconds (default 86400 = 24h).
    #[serde(default)]
    pub time_range_seconds: Option<i64>,
    pub cron_expression: String,
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Runs kept per definition (default 20, max 100).
    #[serde(default)]
    pub retention_runs: Option<i32>,
}

/// Update a report definition (only provided fields change).
#[derive(Debug, Deserialize, ToSchema)]
pub struct UpdateReportRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub description: Option<Option<String>>,
    /// Replacement nPL query (search reports only; must be non-empty when
    /// provided — a search report's query cannot be blanked).
    #[serde(default)]
    pub source_query: Option<String>,
    #[serde(default)]
    pub time_range_seconds: Option<i64>,
    #[serde(default)]
    pub cron_expression: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub retention_runs: Option<i32>,
}

/// Distinguish an absent field (`None`) from an explicit JSON `null`
/// (`Some(None)`) for tri-state description updates.
fn double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

/// Query params for listing report definitions.
#[derive(Debug, Deserialize, IntoParams)]
pub struct ListReportsQuery {
    /// "mine" (default) or "all" (admin only — falls back to "mine" otherwise).
    #[serde(default)]
    pub filter: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReportDefinitionResponse {
    pub report: ReportDefinition,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReportListResponse {
    pub reports: Vec<ReportDefinition>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReportRunListResponse {
    pub runs: Vec<ReportRun>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ReportRunResponse {
    pub run: ReportRun,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TriggerReportResponse {
    /// The newly-started run id (`reprun_…`).
    pub run_id: String,
}

// ============================================================================
// Helpers
// ============================================================================

fn report_service(state: &AppState) -> ReportService {
    // In nanostore mode, reports execute through the trusted internal search
    // service so `priority: Some("analytics")` enters `QueryLane::Background` /
    // `SearchLane::HeavyLongHaul` (supporting REPORT_RESULT_ROW_CAP = 50,000
    // rows cleanly). ClickHouse mode keeps `user_search_service`.
    let search = if state.nano_ocsf.is_some() {
        state.search_service.clone()
    } else {
        state.user_search_service.clone()
    };
    ReportService::with_node_id(state.pool.clone(), search, state.node_id.clone())
        .with_denied_source_audit(
            nanosiem_core::search::denied_source_audit::EmitterDeniedSourceAuditSink::new(
                state.audit_emitter.clone(),
            ),
        )
}

fn is_admin(auth: &AuthContext) -> bool {
    auth.claims.has_permission(permissions::SETTINGS_SYSTEM)
}

fn map_report_err(e: ReportError) -> ApiError {
    match e {
        ReportError::NotFound(_) => ApiError::NotFound("report not found".to_string()),
        ReportError::InvalidCron(m) | ReportError::InvalidDefinition(m) => {
            ApiError::ValidationError(m)
        }
        ReportError::Timeout => ApiError::Timeout("report execution timed out".to_string()),
        // Execution pool saturated — shed rather than queue (see ReportService's
        // process-global run semaphore). Tells the client to retry shortly.
        ReportError::Busy => ApiError::TooManyRequests(
            "too many report runs in flight; try again shortly".to_string(),
        ),
        ReportError::AuthorizationDenied(message) => ApiError::Forbidden(message),
        ReportError::AuthorizationResolution(message) => ApiError::InternalError(message),
        other => ApiError::InternalError(other.to_string()),
    }
}

fn map_report_auth_err(error: ReportAuthorizationError) -> ApiError {
    match error {
        ReportAuthorizationError::Denied(message) => ApiError::Forbidden(message),
        ReportAuthorizationError::Resolution(message) => ApiError::InternalError(message),
    }
}

/// Apply source-aware capabilities to the CURRENT request credential. Because
/// API-key permissions live in the key itself while JWT permissions come from
/// the user's roles, this must use `AuthContext` for credential parity.
fn ensure_report_permissions(
    auth: &AuthContext,
    source_type: ReportSourceType,
    intent: ReportAuthorizationIntent,
) -> Result<(), ApiError> {
    for permission in required_report_permissions(source_type, intent) {
        ensure_permission(auth, permission)?;
    }
    Ok(())
}

fn ensure_report_search_sql_permission(
    auth: &AuthContext,
    requires_search_sql: bool,
) -> Result<(), ApiError> {
    if requires_search_sql {
        ensure_permission(auth, permissions::SEARCH_SQL)?;
    }
    Ok(())
}

/// R2-14: enforce `enrichments:view` whenever a report template (search query or
/// dashboard panels) uses identity enrichment (`| resolve_identity`, `| asset`,
/// `resolve_identity(...)`, or `entity_directory_*` SQL views) or fails to parse.
fn ensure_report_enrichments_view_permission(
    auth: &AuthContext,
    requires_enrichments_view: bool,
) -> Result<(), ApiError> {
    if requires_enrichments_view {
        ensure_permission(auth, permissions::ENRICHMENTS_VIEW)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default)]
struct ReportDashboardRequirements {
    requires_search_sql: bool,
    requires_enrichments_view: bool,
}

/// Apply the CURRENT requester's dashboard object ACL. This is separate from
/// the owner execution check because admins may operate a report they do not
/// own, but must not use it to read a dashboard they cannot access directly.
async fn ensure_report_dashboard_access(
    state: &AppState,
    auth: &AuthContext,
    definition: &ReportDefinition,
) -> Result<ReportDashboardRequirements, ApiError> {
    if definition.source_type != ReportSourceType::Dashboard {
        return Ok(ReportDashboardRequirements::default());
    }
    let dashboard_id = definition.source_dashboard_id.ok_or_else(|| {
        ApiError::Forbidden("the report no longer identifies a dashboard".to_string())
    })?;
    crate::handlers::dashboards::ensure_dashboard_in_reach(state, auth, dashboard_id).await?;
    let sql_dialect = if state.nano_ocsf.is_some() {
        nanosiem_core::reports::service::SqlDialect::DuckDb
    } else {
        nanosiem_core::reports::service::SqlDialect::ClickHouse
    };
    let authorization = ReportAuthorizer::new(state.pool.clone())
        .with_sql_dialect(sql_dialect)
        .authorize_dashboard_access(auth.user_id(), dashboard_id)
        .await
        .map_err(map_report_auth_err)?;
    Ok(ReportDashboardRequirements {
        requires_search_sql: authorization.requires_search_sql(),
        requires_enrichments_view: authorization.requires_enrichments_view(),
    })
}

/// Check whether a report definition belongs to the caller's tenant boundary (fail-closed).
///
/// - When `report_tenant` is explicitly stored (post-migration-422), it must match the caller's
///   effective tenant (`caller_tenant`, or `default_tenant` for unscoped callers) exactly — even
///   for admins or an owner whose tenant claim was later changed or revoked!
/// - For legacy pre-migration-422 definitions (`report_tenant == None`):
///   - Unscoped single-tenant callers (`caller_tenant == None`) retain access.
///   - Multi-tenant callers (`caller_tenant == Some(_)`) retain access only for the report owner
///     (execution re-verifies their live tenant claims from PostgreSQL), while cross-user admin
///     access fails closed.
fn report_tenant_allows_caller_with_default(
    caller_tenant: Option<&str>,
    default_tenant: &str,
    caller_user_id: Uuid,
    report_owner_id: Uuid,
    report_tenant: Option<&str>,
) -> bool {
    let explicit = caller_tenant.map(str::trim).filter(|s| !s.is_empty());
    let effective_caller = explicit.unwrap_or_else(|| {
        let trimmed = default_tenant.trim();
        if trimmed.is_empty() {
            "default"
        } else {
            trimmed
        }
    });
    match report_tenant.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tid) => effective_caller.eq_ignore_ascii_case(tid),
        None => explicit.is_none() || caller_user_id == report_owner_id,
    }
}

fn report_tenant_allows_caller(
    caller_tenant: Option<&str>,
    caller_user_id: Uuid,
    report_owner_id: Uuid,
    report_tenant: Option<&str>,
) -> bool {
    let default_tenant =
        nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id();
    report_tenant_allows_caller_with_default(
        caller_tenant,
        &default_tenant,
        caller_user_id,
        report_owner_id,
        report_tenant,
    )
}

/// Load a definition and enforce owner-or-admin + tenant-boundary access.
async fn load_owned_definition(
    service: &ReportService,
    auth: &AuthContext,
    def_id: Uuid,
) -> Result<ReportDefinition, ApiError> {
    let def = service.get_definition(def_id).await.map_err(map_report_err)?;
    if !report_tenant_allows_caller(
        auth.explicit_tenant_id().as_deref(),
        auth.user_id(),
        def.owner_id,
        def.tenant_id.as_deref(),
    ) {
        return Err(ApiError::Forbidden(
            "you do not have access to this report".to_string(),
        ));
    }
    if def.owner_id != auth.user_id() && !is_admin(auth) {
        return Err(ApiError::Forbidden(
            "you do not own this report".to_string(),
        ));
    }
    Ok(def)
}

// ============================================================================
// Handlers
// ============================================================================

/// NAN-5039: the caller as a report query editor — `Some` only when its
/// per-source scope (the artifact half: registry restrictions, not the audit
/// gate) is non-empty. An unrestricted caller's edit narrows nothing.
fn restricted_editor(auth: &AuthContext) -> Option<uuid::Uuid> {
    auth.effective_viewer_scope()
        .is_artifact_restricted()
        .then(|| auth.user_id())
}

/// Create a scheduled report.
#[utoipa::path(
    post,
    path = "/api/reports",
    tag = "reports",
    request_body = CreateReportRequest,
    responses(
        (status = 200, description = "Report created", body = ReportDefinitionResponse),
        (status = 400, description = "Invalid request"),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn create_report(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<CreateReportRequest>,
) -> Result<Json<ReportDefinitionResponse>, ApiError> {
    // Reports run searches — require the search-execute permission to create one.
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;

    let name = request.name.trim().to_string();
    if name.is_empty() || name.len() > MAX_NAME_LENGTH {
        return Err(ApiError::ValidationError(format!(
            "name must be 1..={MAX_NAME_LENGTH} characters"
        )));
    }

    let source_type = ReportSourceType::from_str(&request.source_type).ok_or_else(|| {
        ApiError::ValidationError("source_type must be 'search' or 'dashboard'".to_string())
    })?;

    ensure_report_permissions(
        &auth,
        source_type,
        ReportAuthorizationIntent::Execute,
    )?;

    // Dashboard reports need access to THAT dashboard. There is no admin
    // bypass: this mirrors direct dashboard reads and the run-time recheck.
    let (requires_search_sql, requires_enrichments_view) =
        if source_type == ReportSourceType::Dashboard {
            let dashboard_id = request.source_dashboard_id.ok_or_else(|| {
                ApiError::ValidationError(
                    "dashboard report requires source_dashboard_id".to_string(),
                )
            })?;
            crate::handlers::dashboards::ensure_dashboard_in_reach(&state, &auth, dashboard_id).await?;
            let sql_dialect = if state.nano_ocsf.is_some() {
                nanosiem_core::reports::service::SqlDialect::DuckDb
            } else {
                nanosiem_core::reports::service::SqlDialect::ClickHouse
            };
            let authorization = ReportAuthorizer::new(state.pool.clone())
                .with_sql_dialect(sql_dialect)
                .authorize_dashboard_access(auth.user_id(), dashboard_id)
                .await
                .map_err(map_report_auth_err)?;
            (
                authorization.requires_search_sql(),
                authorization.requires_enrichments_view(),
            )
        } else {
            let requires_enr = request
                .source_query
                .as_deref()
                .map(str::trim)
                .filter(|q| !q.is_empty())
                .is_some_and(npl_query_requires_enrichments_view);
            (false, requires_enr)
        };
    ensure_report_search_sql_permission(&auth, requires_search_sql)?;
    ensure_report_enrichments_view_permission(&auth, requires_enrichments_view)?;

    let time_range_seconds = request
        .time_range_seconds
        .unwrap_or(DEFAULT_TIME_RANGE_SECONDS)
        .clamp(MIN_TIME_RANGE_SECONDS, MAX_TIME_RANGE_SECONDS);
    let retention_runs = request
        .retention_runs
        .unwrap_or(DEFAULT_RETENTION_RUNS)
        .clamp(MIN_RETENTION_RUNS, MAX_RETENTION_RUNS);

    let new = NewReportDefinition {
        name: name.clone(),
        description: request.description.filter(|d| !d.is_empty()),
        source_type,
        source_query: request.source_query.filter(|q| !q.trim().is_empty()),
        saved_query_id: request.saved_query_id,
        source_dashboard_id: request.source_dashboard_id,
        time_range_seconds,
        cron_expression: request.cron_expression.trim().to_string(),
        owner_id: auth.user_id(),
        tenant_id: Some(
            auth.explicit_tenant_id()
                .unwrap_or_else(nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id),
        ),
        enabled: request.enabled.unwrap_or(true),
        retention_runs,
    };

    let service = report_service(&state);
    let report = service.create_definition(new).await.map_err(map_report_err)?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Report, REPORT_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("report", Some(report.id), Some(report.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(ReportDefinitionResponse { report }))
}

/// List report definitions (own reports; admins may pass `filter=all`).
#[utoipa::path(
    get,
    path = "/api/reports",
    tag = "reports",
    params(ListReportsQuery),
    responses(
        (status = 200, description = "Reports listed", body = ReportListResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn list_reports(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<ListReportsQuery>,
) -> Result<Json<ReportListResponse>, ApiError> {
    ensure_permission(&auth, permissions::SEARCH_VIEW)?;

    // Only an admin may see every owner's reports; everyone else sees their own.
    let want_all = query.filter.as_deref() == Some("all");
    let owner_scope = if want_all && is_admin(&auth) {
        None
    } else {
        Some(auth.user_id())
    };

    let service = report_service(&state);
    let mut reports = service
        .list_definitions(owner_scope)
        .await
        .map_err(map_report_err)?;
    let caller_tenant = auth.explicit_tenant_id();
    let caller_id = auth.user_id();
    reports.retain(|def| {
        report_tenant_allows_caller(
            caller_tenant.as_deref(),
            caller_id,
            def.owner_id,
            def.tenant_id.as_deref(),
        )
    });
    Ok(Json(ReportListResponse { reports }))
}

/// Get a report definition.
#[utoipa::path(
    get,
    path = "/api/reports/{id}",
    tag = "reports",
    params(("id" = String, Path, description = "Report ID")),
    responses(
        (status = 200, description = "Report", body = ReportDefinitionResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_report(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<ReportDefinitionResponse>, ApiError> {
    ensure_permission(&auth, permissions::SEARCH_VIEW)?;
    let service = report_service(&state);
    let report = load_owned_definition(&service, &auth, *id).await?;
    Ok(Json(ReportDefinitionResponse { report }))
}

/// Update a report definition.
#[utoipa::path(
    put,
    path = "/api/reports/{id}",
    tag = "reports",
    params(("id" = String, Path, description = "Report ID")),
    request_body = UpdateReportRequest,
    responses(
        (status = 200, description = "Report updated", body = ReportDefinitionResponse),
        (status = 400, description = "Invalid request"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn update_report(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateReportRequest>,
) -> Result<Json<ReportDefinitionResponse>, ApiError> {
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;
    let service = report_service(&state);
    // Ownership check before mutating.
    let existing = load_owned_definition(&service, &auth, *id).await?;
    ensure_report_permissions(
        &auth,
        existing.source_type,
        ReportAuthorizationIntent::Execute,
    )?;
    let dashboard_reqs = ensure_report_dashboard_access(&state, &auth, &existing).await?;
    ensure_report_search_sql_permission(&auth, dashboard_reqs.requires_search_sql)?;
    let requires_enrichments_view = report_definition_requires_enrichments_view(
        &existing,
        dashboard_reqs.requires_enrichments_view,
    ) || request
        .source_query
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .is_some_and(npl_query_requires_enrichments_view);
    ensure_report_enrichments_view_permission(&auth, requires_enrichments_view)?;

    if let Some(ref name) = request.name {
        if name.trim().is_empty() || name.len() > MAX_NAME_LENGTH {
            return Err(ApiError::ValidationError(format!(
                "name must be 1..={MAX_NAME_LENGTH} characters"
            )));
        }
    }

    let update = UpdateReportDefinition {
        name: request.name.map(|n| n.trim().to_string()),
        description: request.description,
        // Passed through untrimmed (create stores the query as provided); the
        // service rejects empty/whitespace and dashboard-report query edits.
        source_query: request.source_query,
        time_range_seconds: request
            .time_range_seconds
            .map(|s| s.clamp(MIN_TIME_RANGE_SECONDS, MAX_TIME_RANGE_SECONDS)),
        cron_expression: request.cron_expression.map(|c| c.trim().to_string()),
        enabled: request.enabled,
        retention_runs: request
            .retention_runs
            .map(|r| r.clamp(MIN_RETENTION_RUNS, MAX_RETENTION_RUNS)),
    };

    let report = service
        // NAN-5039: a source-restricted editor narrows future runs of this
        // query to what both they and the owner may see.
        .update_definition(*id, update, restricted_editor(&auth))
        .await
        .map_err(map_report_err)?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Report, REPORT_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("report", Some(existing.id), Some(report.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(Json(ReportDefinitionResponse { report }))
}

/// Delete a report definition (and its runs/artifacts via cascade).
#[utoipa::path(
    delete,
    path = "/api/reports/{id}",
    tag = "reports",
    params(("id" = String, Path, description = "Report ID")),
    responses(
        (status = 204, description = "Report deleted"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_report(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<StatusCode, ApiError> {
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;
    let service = report_service(&state);
    let existing = load_owned_definition(&service, &auth, *id).await?;

    let deleted = service.delete_definition(*id).await.map_err(map_report_err)?;
    if !deleted {
        return Err(ApiError::NotFound("report not found".to_string()));
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Report, REPORT_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("report", Some(existing.id), Some(existing.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok(StatusCode::NO_CONTENT)
}

/// Manually trigger a report run now.
#[utoipa::path(
    post,
    path = "/api/reports/{id}/run",
    tag = "reports",
    params(("id" = String, Path, description = "Report ID")),
    responses(
        (status = 202, description = "Run started", body = TriggerReportResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn trigger_report(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<(StatusCode, Json<TriggerReportResponse>), ApiError> {
    ensure_permission(&auth, permissions::SEARCH_EXECUTE)?;
    let service = report_service(&state);
    let def = load_owned_definition(&service, &auth, *id).await?;

    // Current caller (JWT or API key), current source object, and current owner
    // are all checked before spawning. The execution repeats the owner check to
    // close the trigger-to-run TOCTOU window.
    ensure_report_permissions(
        &auth,
        def.source_type,
        ReportAuthorizationIntent::Execute,
    )?;
    let dashboard_reqs = ensure_report_dashboard_access(&state, &auth, &def).await?;
    ensure_report_search_sql_permission(&auth, dashboard_reqs.requires_search_sql)?;
    let requires_enrichments_view =
        report_definition_requires_enrichments_view(&def, dashboard_reqs.requires_enrichments_view);
    ensure_report_enrichments_view_permission(&auth, requires_enrichments_view)?;
    service
        .authorize_execution(&def)
        .await
        .map_err(map_report_err)?;

    let run_id = service
        .trigger_now(
            *id,
            auth.has_permission(permissions::SEARCH_SQL),
            auth.has_permission(permissions::ENRICHMENTS_VIEW),
        )
        .await
        .map_err(map_report_err)?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Report, REPORT_RUN_TRIGGERED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("report", Some(def.id), Some(def.name.clone()))
            .client_context(&client)
            .build(),
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(TriggerReportResponse {
            run_id: nanosiem_core::typeid::encode(nanosiem_core::typeid::report_run::PREFIX, &run_id),
        }),
    ))
}

/// List a report's runs (newest first).
#[utoipa::path(
    get,
    path = "/api/reports/{id}/runs",
    tag = "reports",
    params(("id" = String, Path, description = "Report ID")),
    responses(
        (status = 200, description = "Runs listed", body = ReportRunListResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn list_report_runs(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<ReportRunListResponse>, ApiError> {
    ensure_permission(&auth, permissions::SEARCH_VIEW)?;
    let service = report_service(&state);
    let definition = load_owned_definition(&service, &auth, *id).await?;
    ensure_report_permissions(
        &auth,
        definition.source_type,
        ReportAuthorizationIntent::Read,
    )?;
    let dashboard_reqs = ensure_report_dashboard_access(&state, &auth, &definition).await?;
    let mut runs = service.list_runs(*id, 100).await.map_err(map_report_err)?;
    if runs.iter().any(|run| {
        run.status == "success"
            && report_run_requires_search_sql(
                definition.source_type,
                run.requires_search_sql,
                run.search_sql_requirement_complete,
            )
    }) {
        ensure_report_search_sql_permission(&auth, true)?;
    }
    let live_requires_enrichments_view = report_definition_requires_enrichments_view(
        &definition,
        dashboard_reqs.requires_enrichments_view,
    );
    if runs.iter().any(|run| {
        run.status == "success"
            && report_run_requires_enrichments_view(
                run.requires_enrichments_view,
                live_requires_enrichments_view,
            )
    }) {
        ensure_report_enrichments_view_permission(&auth, true)?;
    }
    // F-31: redact (rather than 403) artifact metadata of runs the requester is
    // source-denied, so a restricted viewer cannot obtain the artifact ids to
    // download. Ownership is not an exemption. (List rows never populate
    // `artifacts` today, so this is also a forward guard.)
    let deny = auth.denied_sources.deny_set();
    if !deny.is_empty() {
        for run in runs.iter_mut() {
            if !nanosiem_core::reports::report_artifact_download_allowed(
                deny,
                &run.source_types,
                run.source_types_complete,
            ) {
                run.artifacts.clear();
            }
        }
    }
    Ok(Json(ReportRunListResponse { runs }))
}

/// Get a single run with its artifact metadata.
#[utoipa::path(
    get,
    path = "/api/reports/runs/{run_id}",
    tag = "reports",
    params(("run_id" = String, Path, description = "Run ID")),
    responses(
        (status = 200, description = "Run", body = ReportRunResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_report_run(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(run_id): Path<TypeIdParam>,
) -> Result<Json<ReportRunResponse>, ApiError> {
    ensure_permission(&auth, permissions::SEARCH_VIEW)?;
    let service = report_service(&state);
    // Resolve ownership without artifact metadata, authorize, then load the
    // protected metadata.
    let run_scope = service
        .get_run_authorization_scope(*run_id)
        .await
        .map_err(map_report_err)?;
    let definition = load_owned_definition(&service, &auth, run_scope.definition_id).await?;
    ensure_report_permissions(
        &auth,
        definition.source_type,
        ReportAuthorizationIntent::Read,
    )?;
    let dashboard_reqs = ensure_report_dashboard_access(&state, &auth, &definition).await?;
    if run_scope.has_artifacts
        && report_run_requires_search_sql(
            definition.source_type,
            run_scope.requires_search_sql,
            run_scope.search_sql_requirement_complete,
        )
    {
        ensure_report_search_sql_permission(&auth, true)?;
    }
    let live_requires_enrichments_view = report_definition_requires_enrichments_view(
        &definition,
        dashboard_reqs.requires_enrichments_view,
    );
    if run_scope.has_artifacts
        && report_run_requires_enrichments_view(
            run_scope.requires_enrichments_view,
            live_requires_enrichments_view,
        )
    {
        ensure_report_enrichments_view_permission(&auth, true)?;
    }
    let run = service.get_run(*run_id).await.map_err(map_report_err)?;
    // F-31: apply the same source-scope predicate as download — ownership is not
    // an exemption. A restricted requester whose deny set intersects (or cannot
    // be cleared against) the run's manifest is refused the run detail (which
    // carries the downloadable artifact ids). Runs with NO artifacts
    // (failed/running) carry nothing to protect, so a scoped user can still see
    // their status.
    if !run.artifacts.is_empty()
        && !nanosiem_core::reports::report_artifact_download_allowed(
            auth.denied_sources.deny_set(),
            &run.source_types,
            run.source_types_complete,
        )
    {
        return Err(ApiError::Forbidden(
            "this report run draws on a source your account may not access".to_string(),
        ));
    }
    Ok(Json(ReportRunResponse { run }))
}

/// Download an artifact's bytes.
#[utoipa::path(
    get,
    path = "/api/reports/artifacts/{artifact_id}/download",
    tag = "reports",
    params(("artifact_id" = String, Path, description = "Artifact ID")),
    responses(
        (status = 200, description = "Artifact bytes", content_type = "application/octet-stream"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn download_report_artifact(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(artifact_id): Path<TypeIdParam>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_permission(&auth, permissions::SEARCH_VIEW)?;
    let service = report_service(&state);
    // Fetch authorization facts without BYTEA, then load bytes only after all
    // current capability, object ACL, ownership, and source-scope gates pass.
    let scope = service
        .get_artifact_scope(*artifact_id)
        .await
        .map_err(map_report_err)?;
    // Ownership via the owning definition (owner-or-admin).
    let definition = load_owned_definition(&service, &auth, scope.definition_id).await?;
    ensure_report_permissions(
        &auth,
        definition.source_type,
        ReportAuthorizationIntent::Read,
    )?;
    let dashboard_reqs = ensure_report_dashboard_access(&state, &auth, &definition).await?;
    if report_run_requires_search_sql(
        definition.source_type,
        scope.requires_search_sql,
        scope.search_sql_requirement_complete,
    ) {
        ensure_report_search_sql_permission(&auth, true)?;
    }
    let live_requires_enrichments_view = report_definition_requires_enrichments_view(
        &definition,
        dashboard_reqs.requires_enrichments_view,
    );
    let requires_enrichments_view = report_run_requires_enrichments_view(
        scope.requires_enrichments_view,
        live_requires_enrichments_view,
    );
    ensure_report_enrichments_view_permission(&auth, requires_enrichments_view)?;

    // F-31: OWNERSHIP IS NOT AN EXEMPTION. Stored artifacts are frozen bytes
    // with no per-row source attribution, so a source-restricted requester
    // (including the owner, or a source-scoped admin) cannot be row-filtered
    // here — gate the whole download on the run's stored source_type manifest.
    // Every pre-feature run has an incomplete manifest, which denies any
    // restricted requester (fail-closed).
    if !nanosiem_core::reports::report_artifact_download_allowed(
        auth.denied_sources.deny_set(),
        &scope.source_types,
        scope.source_types_complete,
    ) {
        return Err(ApiError::Forbidden(
            "this report artifact draws on a source your account may not access"
                .to_string(),
        ));
    }

    let artifact = service
        .get_artifact_content(*artifact_id)
        .await
        .map_err(map_report_err)?;

    // Filenames are server-generated (slug + timestamp), but strip any control
    // chars defensively before placing in the Content-Disposition header.
    let safe_name: String = artifact
        .filename
        .chars()
        .filter(|c| !c.is_control() && *c != '"')
        .collect();

    Ok((
        [
            (header::CONTENT_TYPE, artifact.content_type),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{safe_name}\""),
            ),
        ],
        artifact.content,
    ))
}

// ============================================================================
// OpenAPI
// ============================================================================

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        create_report,
        list_reports,
        get_report,
        update_report,
        delete_report,
        trigger_report,
        list_report_runs,
        get_report_run,
        download_report_artifact,
    ),
    components(schemas(
        CreateReportRequest,
        UpdateReportRequest,
        ReportDefinitionResponse,
        ReportListResponse,
        ReportRunListResponse,
        ReportRunResponse,
        TriggerReportResponse,
        ReportDefinition,
        ReportRun,
        ReportArtifactMeta,
        ReportSourceType,
    ))
)]
pub struct ReportsApiDoc;

#[cfg(test)]
mod authorization_tests {
    use super::*;
    use nanosiem_core::auth::{ApiKeyInfo, TokenClaims};

    fn jwt(permissions: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "test".to_string(),
            aud: "test".to_string(),
            sub: Uuid::now_v7(),
            roles: Vec::new(),
            permissions: permissions.iter().map(|permission| permission.to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    fn api_key(permissions: &[&str]) -> AuthContext {
        AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "report-test".to_string(),
            permissions: permissions.iter().map(|permission| permission.to_string()).collect(),
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        })
    }

    #[test]
    fn jwt_and_api_key_share_the_same_zero_unrelated_revoked_and_allowed_matrix() {
        for context in [jwt(&[]), api_key(&[])] {
            assert!(ensure_report_permissions(
                &context,
                ReportSourceType::Dashboard,
                ReportAuthorizationIntent::Execute
            )
            .is_err());
        }
        for context in [
            jwt(&[permissions::DASHBOARDS_CREATE]),
            api_key(&[permissions::DASHBOARDS_CREATE]),
        ] {
            assert!(ensure_report_permissions(
                &context,
                ReportSourceType::Dashboard,
                ReportAuthorizationIntent::Execute
            )
            .is_err());
        }
        for context in [
            jwt(&[permissions::SEARCH_EXECUTE]),
            api_key(&[permissions::SEARCH_EXECUTE]),
        ] {
            assert!(ensure_report_permissions(
                &context,
                ReportSourceType::Dashboard,
                ReportAuthorizationIntent::Execute
            )
            .is_err());
        }
        for context in [
            jwt(&[
                permissions::SEARCH_EXECUTE,
                permissions::DASHBOARDS_VIEW,
            ]),
            api_key(&[
                permissions::SEARCH_EXECUTE,
                permissions::DASHBOARDS_VIEW,
            ]),
        ] {
            ensure_report_permissions(
                &context,
                ReportSourceType::Dashboard,
                ReportAuthorizationIntent::Execute,
            )
            .expect("complete capability set");
        }
        for context in [
            jwt(&[permissions::SEARCH_VIEW]),
            api_key(&[permissions::SEARCH_VIEW]),
        ] {
            assert!(ensure_report_permissions(
                &context,
                ReportSourceType::Dashboard,
                ReportAuthorizationIntent::Read
            )
            .is_err());
        }
        for context in [
            jwt(&[permissions::SEARCH_VIEW, permissions::DASHBOARDS_VIEW]),
            api_key(&[permissions::SEARCH_VIEW, permissions::DASHBOARDS_VIEW]),
        ] {
            ensure_report_permissions(
                &context,
                ReportSourceType::Dashboard,
                ReportAuthorizationIntent::Read,
            )
            .expect("complete read capability set");
        }
    }

    #[test]
    fn jwt_and_api_key_share_the_same_search_sql_gate() {
        for context in [jwt(&[]), api_key(&[])] {
            ensure_report_search_sql_permission(&context, false)
                .expect("nPL dashboard does not require search:sql");
            assert!(
                ensure_report_search_sql_permission(&context, true).is_err(),
                "raw-SQL dashboard must reject a credential without search:sql"
            );
        }
        for context in [
            jwt(&[permissions::SEARCH_SQL]),
            api_key(&[permissions::SEARCH_SQL]),
        ] {
            ensure_report_search_sql_permission(&context, true)
                .expect("search:sql permits raw-SQL dashboard access");
        }
    }

    fn handler_body<'a>(source: &'a str, signature: &str, next_marker: &str) -> &'a str {
        let start = source.find(signature).expect("handler signature");
        let end = source[start..]
            .find(next_marker)
            .map(|offset| start + offset)
            .expect("next handler marker");
        &source[start..end]
    }

    fn position(source: &str, needle: &str) -> usize {
        source
            .find(needle)
            .unwrap_or_else(|| panic!("expected production-path marker {needle:?}"))
    }

    #[test]
    fn protected_data_is_loaded_only_after_current_authorization() {
        let source = include_str!("reports.rs");
        let create = handler_body(
            source,
            "pub async fn create_report(",
            "\n/// List report definitions",
        );
        assert!(
            position(create, "ensure_report_search_sql_permission(")
                < position(create, "ensure_report_enrichments_view_permission(")
                && position(create, "ensure_report_enrichments_view_permission(")
                    < position(create, "create_definition(new)"),
            "SQL-panel and enrichments:view capabilities must precede report creation"
        );

        let update = handler_body(
            source,
            "pub async fn update_report(",
            "\n/// Delete a report definition",
        );
        assert!(
            position(update, "ensure_report_search_sql_permission(")
                < position(update, "ensure_report_enrichments_view_permission(")
                && position(update, "ensure_report_enrichments_view_permission(")
                    < position(update, "update_definition(*id, update, restricted_editor(&auth))"),
            "SQL-panel and enrichments:view capabilities must precede report update"
        );

        let trigger = handler_body(
            source,
            "pub async fn trigger_report(",
            "\n/// List a report's runs",
        );
        assert!(
            position(trigger, "ensure_report_search_sql_permission(")
                < position(trigger, "ensure_report_enrichments_view_permission(")
                && position(trigger, "ensure_report_enrichments_view_permission(")
                    < position(trigger, "authorize_execution(&def)")
                && position(trigger, "authorize_execution(&def)")
                    < position(
                        trigger,
                        "auth.has_permission(permissions::ENRICHMENTS_VIEW)",
                    ),
            "current caller and owner SQL + enrichments:view authorization must happen before spawning"
        );

        let run = handler_body(
            source,
            "pub async fn get_report_run(",
            "\n/// Download an artifact's bytes",
        );
        assert!(
            position(run, "get_run_authorization_scope(*run_id)")
                < position(run, "ensure_report_permissions(")
                && position(run, "ensure_report_permissions(")
                    < position(run, "ensure_report_search_sql_permission(")
                && position(run, "ensure_report_search_sql_permission(")
                    < position(run, "ensure_report_enrichments_view_permission(")
                && position(run, "ensure_report_enrichments_view_permission(")
                    < position(run, "get_run(*run_id)"),
            "run ownership/capabilities, SQL gate, and enrichments:view gate must precede artifact metadata"
        );

        let artifact = handler_body(
            source,
            "pub async fn download_report_artifact(",
            "\n// ============================================================================\n// OpenAPI",
        );
        assert!(
            position(artifact, "get_artifact_scope(*artifact_id)")
                < position(artifact, "ensure_report_permissions(")
                && position(artifact, "ensure_report_permissions(")
                    < position(artifact, "ensure_report_search_sql_permission(")
                && position(artifact, "ensure_report_search_sql_permission(")
                    < position(artifact, "ensure_report_enrichments_view_permission(")
                && position(artifact, "ensure_report_enrichments_view_permission(")
                    < position(artifact, "get_artifact_content(*artifact_id)"),
            "artifact authorization facts, capabilities, SQL gate, and enrichments:view gate must precede BYTEA loading"
        );
    }

    #[test]
    fn r2_14_jwt_and_api_key_share_the_same_enrichments_view_gate() {
        for context in [jwt(&[]), api_key(&[]), jwt(&[permissions::SEARCH_VIEW]), api_key(&[permissions::SEARCH_VIEW])] {
            ensure_report_enrichments_view_permission(&context, false)
                .expect("plain report without identity enrichment does not require enrichments:view");
            let err = ensure_report_enrichments_view_permission(&context, true)
                .expect_err("identity-enriched report must reject callers lacking enrichments:view");
            assert!(
                matches!(err, ApiError::Forbidden(ref m) if m.contains(permissions::ENRICHMENTS_VIEW)),
                "expected 403 mentioning enrichments:view, got {err:?}"
            );
        }
        for context in [
            jwt(&[permissions::ENRICHMENTS_VIEW]),
            api_key(&[permissions::ENRICHMENTS_VIEW]),
        ] {
            ensure_report_enrichments_view_permission(&context, true)
                .expect("enrichments:view permits identity-enriched report access");
        }
    }

    #[test]
    fn r2_14_artifact_download_gate_denies_identity_enrichment_and_parse_error_templates_without_permission() {
        let make_search_def = |query: Option<&str>| ReportDefinition {
            id: Uuid::now_v7(),
            name: "r2-14-test".to_string(),
            description: None,
            source_type: ReportSourceType::Search,
            source_query: query.map(str::to_string),
            saved_query_id: None,
            source_dashboard_id: None,
            time_range_seconds: 3600,
            cron_expression: "0 * * * *".to_string(),
            owner_id: Uuid::now_v7(),
            owner_name: None,
            tenant_id: None,
            enabled: true,
            retention_runs: 10,
            last_run_at: None,
            last_run_status: None,
            last_run_error: None,
            next_run_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };

        let unprivileged = [
            jwt(&[permissions::SEARCH_VIEW, permissions::SEARCH_EXECUTE]),
            api_key(&[permissions::SEARCH_VIEW, permissions::SEARCH_EXECUTE]),
        ];
        let privileged = [
            jwt(&[
                permissions::SEARCH_VIEW,
                permissions::SEARCH_EXECUTE,
                permissions::ENRICHMENTS_VIEW,
            ]),
            api_key(&[
                permissions::SEARCH_VIEW,
                permissions::SEARCH_EXECUTE,
                permissions::ENRICHMENTS_VIEW,
            ]),
        ];

        for query in [
            Some("class_uid=4001 | resolve_identity"),
            Some("src_endpoint.ip=\"10.1.2.3\" | asset"),
            Some("class_uid=4001 | where ((( unparseable"),
            None,
        ] {
            let def = make_search_def(query);
            let req = report_definition_requires_enrichments_view(&def, false);
            assert!(req, "template {query:?} must require enrichments:view");
            for auth in &unprivileged {
                assert!(ensure_report_enrichments_view_permission(auth, req).is_err());
            }
            for auth in &privileged {
                assert!(ensure_report_enrichments_view_permission(auth, req).is_ok());
            }
        }

        let plain_def = make_search_def(Some("class_uid=3002 | stats count by user.name"));
        let plain_req = report_definition_requires_enrichments_view(&plain_def, false);
        assert!(!plain_req);
        for auth in &unprivileged {
            assert!(ensure_report_enrichments_view_permission(auth, plain_req).is_ok());
        }
    }

    #[test]
    fn p2_4_frozen_run_enrichments_flag_blocks_post_run_template_strip_and_fails_closed_on_legacy_null()
    {
        let edited_plain_def = ReportDefinition {
            id: Uuid::now_v7(),
            name: "p2-4-edited-plain".to_string(),
            description: None,
            source_type: ReportSourceType::Search,
            // Template was edited AFTER the run to remove `| resolve_identity`.
            source_query: Some("class_uid=4001 | stats count by src_endpoint.ip".to_string()),
            saved_query_id: None,
            source_dashboard_id: None,
            time_range_seconds: 3600,
            cron_expression: "0 * * * *".to_string(),
            owner_id: Uuid::now_v7(),
            owner_name: None,
            tenant_id: None,
            enabled: true,
            retention_runs: 10,
            last_run_at: None,
            last_run_status: None,
            last_run_error: None,
            next_run_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let live_requires = report_definition_requires_enrichments_view(&edited_plain_def, false);
        assert!(
            !live_requires,
            "edited live template no longer uses identity enrichment"
        );

        let unprivileged = [
            jwt(&[permissions::SEARCH_VIEW, permissions::SEARCH_EXECUTE]),
            api_key(&[permissions::SEARCH_VIEW, permissions::SEARCH_EXECUTE]),
        ];
        let privileged = [
            jwt(&[
                permissions::SEARCH_VIEW,
                permissions::SEARCH_EXECUTE,
                permissions::ENRICHMENTS_VIEW,
            ]),
            api_key(&[
                permissions::SEARCH_VIEW,
                permissions::SEARCH_EXECUTE,
                permissions::ENRICHMENTS_VIEW,
            ]),
        ];

        // 1. Run stamped `Some(true)` before the edit STILL denies download without `enrichments:view`.
        let frozen_true_requires = report_run_requires_enrichments_view(Some(true), live_requires);
        assert!(frozen_true_requires);
        for auth in &unprivileged {
            let err = ensure_report_enrichments_view_permission(auth, frozen_true_requires)
                .expect_err("frozen true run must deny download after template edit");
            assert!(matches!(err, ApiError::Forbidden(ref m) if m.contains(permissions::ENRICHMENTS_VIEW)));
        }
        for auth in &privileged {
            ensure_report_enrichments_view_permission(auth, frozen_true_requires)
                .expect("caller with enrichments:view may still download frozen true run");
        }

        // 2. Legacy pre-431 run (`None`) STILL fails closed even when live template is plain.
        let legacy_null_requires = report_run_requires_enrichments_view(None, live_requires);
        assert!(legacy_null_requires);
        for auth in &unprivileged {
            let err = ensure_report_enrichments_view_permission(auth, legacy_null_requires)
                .expect_err("legacy NULL run must fail closed without enrichments:view");
            assert!(matches!(err, ApiError::Forbidden(ref m) if m.contains(permissions::ENRICHMENTS_VIEW)));
        }
        for auth in &privileged {
            ensure_report_enrichments_view_permission(auth, legacy_null_requires)
                .expect("caller with enrichments:view may download legacy NULL run");
        }

        // 3. Run explicitly stamped `Some(false)` with plain live template allows unprivileged download.
        let frozen_false_requires =
            report_run_requires_enrichments_view(Some(false), live_requires);
        assert!(!frozen_false_requires);
        for auth in &unprivileged {
            ensure_report_enrichments_view_permission(auth, frozen_false_requires)
                .expect("plain run stamped Some(false) must remain downloadable");
        }

        // 4. Verify all three read endpoints gate through `report_run_requires_enrichments_view`.
        let source = include_str!("reports.rs");
        for (sig, next_marker) in [
            ("pub async fn list_report_runs(", "\n/// Get a single run with its artifact metadata"),
            ("pub async fn get_report_run(", "\n/// Download an artifact's bytes"),
            ("pub async fn download_report_artifact(", "\n// ============================================================================\n// OpenAPI"),
        ] {
            let body = handler_body(source, sig, next_marker);
            assert!(
                body.contains("report_run_requires_enrichments_view("),
                "handler {sig} must gate on frozen report_run_requires_enrichments_view"
            );
        }
    }

    #[test]
    fn report_tenant_boundary_isolates_cross_tenant_and_preserves_legacy_owner_access() {
        let alice = Uuid::now_v7();
        let bob = Uuid::now_v7();

        // Matching tenant allowed; foreign tenant denied (even for owner/admin).
        assert!(report_tenant_allows_caller(Some("acme"), alice, bob, Some("acme")));
        assert!(!report_tenant_allows_caller(Some("acme"), bob, bob, Some("globex")));
        assert!(!report_tenant_allows_caller(Some("acme"), alice, bob, Some("globex")));

        // Legacy pre-422 row (`tenant_id: None`): owner keeps access; cross-user admin denied fail-closed.
        assert!(report_tenant_allows_caller(Some("acme"), alice, alice, None));
        assert!(!report_tenant_allows_caller(Some("acme"), alice, bob, None));

        // Unscoped single-tenant caller sees reports belonging to the deployment default tenant
        // (or legacy unscoped reports), and fails closed on foreign tenant-scoped reports (e.g.
        // when an owner's `tenant:acme` role is revoked or a default-tenant admin lists reports).
        assert!(report_tenant_allows_caller_with_default(
            None,
            "default",
            alice,
            bob,
            Some("default")
        ));
        assert!(report_tenant_allows_caller_with_default(
            None,
            "default",
            alice,
            bob,
            None
        ));
        assert!(report_tenant_allows_caller_with_default(
            None,
            "acme",
            alice,
            bob,
            Some("acme")
        ));
        assert!(!report_tenant_allows_caller_with_default(
            None,
            "default",
            bob,
            bob,
            Some("acme")
        ));
        assert!(!report_tenant_allows_caller_with_default(
            None,
            "default",
            alice,
            bob,
            Some("globex")
        ));
    }
}
