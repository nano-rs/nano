// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dynamic Baseline Definitions & `baselines.main` Content Pack Sync REST API (`2.7.3 GA`).
//!
//! All endpoints live under `/api/baselines/definitions*` and match `nanosiem-web/src/lib/api/baselines.ts`
//! field-for-field (`camelCase` on DTO wrappers, `snake_case` inside `spec`):
//! 1. `GET    /api/baselines/definitions`        (`prevalence:view`)
//! 2. `POST   /api/baselines/definitions`        (`prevalence:view` + `detections:create`)
//! 3. `PATCH  /api/baselines/definitions/{slug}` (`prevalence:view` + `detections:edit`)
//! 4. `DELETE /api/baselines/definitions/{slug}` (`prevalence:view` + `detections:delete`)
//! 5. `POST   /api/baselines/definitions/sync`   (`prevalence:view` + `detections:edit`)
//!
//! # Security & Storage Invariants
//! - **ClickHouse Fail-Closed Guard:** If `!supports_deviations_dataset()`, EVERY endpoint
//!   returns `501 Not Implemented` (`DEVIATIONS_UNSUPPORTED_BACKEND`) via
//!   [`super::baselines::ensure_deviations_supported`].
//! - **Authoritative Spool Convergence:** Every mutation (`POST`, `PATCH`, `DELETE`, `POST /sync`)
//!   publishes the updated definitions to `nanostore_control_state` (`baseline_definitions`)
//!   and fans out `PUT /internal/baseline/definitions` to live `nano-spool` replicas.

use axum::{
    extract::{Path, Query, State},
    http::{HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, OpenApi, ToSchema};

use nanosiem_api_lib::AuditExt;
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext};
use nanosiem_core::auth::permissions;
use nanosiem_behavior::{
    is_yaml_pack_path, BaselineDefinitionError, BaselineDefinitionMode, BaselineDefinitionOrigin,
    BaselineDefinitionRecord, BaselineDefinitionRepository, BaselineDefinitionSpec,
    BaselineDefinitionsFilter, BaselineLimitsSpec, BaselineMatchSpec, BaselineMetricSpec,
    BaselineNormalizer, BaselineObjectSpec, BaselineRatioSpec, BaselineSubjectSpec,
    BaselineThresholdsSpec, BaselineWhereClause, BaselineWhereOp, CreateBaselineDefinitionInput,
    UpdateBaselineDefinitionInput, BASELINES_CONTENT_CHANNEL_ID, BUNDLED_STARTER_PACK_FILES,
};
use nanosiem_core::content_bundle::consumer::{ChannelError, ChannelOutcome};
use nanosiem_core::content_bundle::store::ContentStore;

use crate::error::ErrorResponse;
use crate::handlers::baselines::{caller_tenant, ensure_deviations_supported};
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Audit action emitted when a custom baseline definition is created.
pub const BASELINE_DEFINITION_CREATED: &str = "baseline_definition_created";
/// Audit action emitted when a baseline definition is toggled or edited.
pub const BASELINE_DEFINITION_UPDATED: &str = "baseline_definition_updated";
/// Audit action emitted when a custom baseline definition is deleted.
pub const BASELINE_DEFINITION_DELETED: &str = "baseline_definition_deleted";
/// Audit action emitted when `baselines.main` packs are synced and pushed to `nano-spool`.
pub const BASELINE_DEFINITIONS_SYNCED: &str = "baseline_definitions_synced";

/// Typed error envelope matching [`BaselinesApiError`] (`{ "error": { "code", "message" } }`).
#[derive(Debug)]
pub struct BaselineDefinitionsApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl BaselineDefinitionsApiError {
    fn forbidden(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "FORBIDDEN",
            message: msg.into(),
        }
    }

    fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "VALIDATION_ERROR",
            message: msg.into(),
        }
    }

    fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "CONFLICT",
            message: msg.into(),
        }
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "NOT_FOUND",
            message: msg.into(),
        }
    }

    fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "INTERNAL_ERROR",
            message: msg.into(),
        }
    }
}

/// ClickHouse fail-closed guard delegating to [`ensure_deviations_supported`].
pub(crate) fn ensure_definitions_supported(
    supports: bool,
) -> Result<(), BaselineDefinitionsApiError> {
    ensure_deviations_supported(supports).map_err(|_| BaselineDefinitionsApiError {
        status: StatusCode::NOT_IMPLEMENTED,
        code: crate::handlers::baselines::DEVIATIONS_UNSUPPORTED_BACKEND_CODE,
        message: crate::handlers::baselines::DEVIATIONS_UNSUPPORTED_BACKEND_MESSAGE.to_string(),
    })
}

impl From<BaselineDefinitionError> for BaselineDefinitionsApiError {
    fn from(err: BaselineDefinitionError) -> Self {
        match err {
            BaselineDefinitionError::Validation(msg) => Self::bad_request(msg),
            BaselineDefinitionError::Conflict(msg) => Self::conflict(msg),
            BaselineDefinitionError::NotFound(msg) => Self::not_found(msg),
            BaselineDefinitionError::Database(e) => {
                tracing::error!(error = %e, "baseline_definitions database error");
                Self::internal("Failed to persist baseline definition")
            }
        }
    }
}

impl IntoResponse for BaselineDefinitionsApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({
                "error": {
                    "code": self.code,
                    "message": self.message,
                }
            })),
        )
            .into_response()
    }
}

fn state_supports_deviations(state: &AppState) -> bool {
    state.nano_ocsf.is_some() || state.event_search_service().supports_deviations_dataset()
}

pub(crate) fn check_list_permissions(auth: &AuthContext) -> Result<(), BaselineDefinitionsApiError> {
    ensure_permission(auth, permissions::PREVALENCE_VIEW)
        .map_err(|_| BaselineDefinitionsApiError::forbidden("Missing permission: prevalence:view"))
}

pub(crate) fn check_create_permissions(
    auth: &AuthContext,
) -> Result<(), BaselineDefinitionsApiError> {
    ensure_permission(auth, permissions::PREVALENCE_VIEW)
        .map_err(|_| BaselineDefinitionsApiError::forbidden("Missing permission: prevalence:view"))?;
    ensure_permission(auth, permissions::DETECTIONS_CREATE).map_err(|_| {
        BaselineDefinitionsApiError::forbidden("Missing permission: detections:create")
    })
}

pub(crate) fn check_edit_permissions(auth: &AuthContext) -> Result<(), BaselineDefinitionsApiError> {
    ensure_permission(auth, permissions::PREVALENCE_VIEW)
        .map_err(|_| BaselineDefinitionsApiError::forbidden("Missing permission: prevalence:view"))?;
    ensure_permission(auth, permissions::DETECTIONS_EDIT)
        .map_err(|_| BaselineDefinitionsApiError::forbidden("Missing permission: detections:edit"))
}

pub(crate) fn check_delete_permissions(
    auth: &AuthContext,
) -> Result<(), BaselineDefinitionsApiError> {
    ensure_permission(auth, permissions::PREVALENCE_VIEW)
        .map_err(|_| BaselineDefinitionsApiError::forbidden("Missing permission: prevalence:view"))?;
    ensure_permission(auth, permissions::DETECTIONS_DELETE).map_err(|_| {
        BaselineDefinitionsApiError::forbidden("Missing permission: detections:delete")
    })
}

// =============================================================================
// Wire DTOs (1:1 match with `nanosiem-web/src/lib/api/baselines.ts`)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BaselineDefinitionItem {
    pub slug: String,
    pub version: i32,
    pub origin: BaselineDefinitionOrigin,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    pub name: String,
    pub description: String,
    pub family: String,
    pub mode: BaselineDefinitionMode,
    pub privileged: bool,
    pub enabled: bool,
    pub shadow: bool,
    pub default_enabled: bool,
    pub default_shadow: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec: Option<BaselineDefinitionSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<BaselineDefinitionRecord> for BaselineDefinitionItem {
    fn from(r: BaselineDefinitionRecord) -> Self {
        Self {
            slug: r.slug,
            version: r.version,
            origin: r.origin,
            channel_id: r.channel_id,
            name: r.name,
            description: r.description,
            family: r.family,
            mode: r.mode,
            privileged: r.privileged,
            enabled: r.enabled,
            shadow: r.shadow,
            default_enabled: r.default_enabled,
            default_shadow: r.default_shadow,
            spec: r.spec,
            updated_by: r.updated_by,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BaselineChannelSyncStatus {
    pub channel_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_sequence: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_applied_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BaselineDefinitionsListResponse {
    pub items: Vec<BaselineDefinitionItem>,
    pub total: usize,
    pub enabled_count: usize,
    pub shadow_count: usize,
    pub builtin_count: usize,
    pub channel_count: usize,
    pub custom_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_status: Option<BaselineChannelSyncStatus>,
}

#[derive(Debug, Deserialize, Default, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct BaselineDefinitionsQuery {
    pub origin: Option<BaselineDefinitionOrigin>,
    pub family: Option<String>,
    pub enabled: Option<bool>,
    pub search: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CreateBaselineDefinitionRequest {
    pub slug: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub family: String,
    pub mode: BaselineDefinitionMode,
    #[serde(default)]
    pub privileged: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub shadow: Option<bool>,
    pub spec: BaselineDefinitionSpec,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateBaselineDefinitionRequest {
    pub enabled: Option<bool>,
    pub shadow: Option<bool>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub family: Option<String>,
    pub mode: Option<BaselineDefinitionMode>,
    pub privileged: Option<bool>,
    pub spec: Option<BaselineDefinitionSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SyncBaselineDefinitionsResponse {
    pub channel_id: String,
    pub outcome: String,
    pub added: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub pushed_endpoints: usize,
    pub push_errors: Vec<String>,
}

async fn resolve_actor_label(state: &AppState, auth: &AuthContext) -> String {
    if let Some(name) = state.audit_actor_name(auth.user_id()).await {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(ref key_name) = auth.api_key_name {
        let trimmed = key_name.trim();
        if !trimmed.is_empty() {
            return format!("api_key:{trimmed}");
        }
    }
    auth.user_id().to_string()
}

/// Response header attached to `POST`/`PATCH`/`DELETE /api/baselines/definitions*`
/// whenever PostgreSQL saved the mutation but one or more `nano-spool` endpoints failed
/// the immediate push (e.g., `413 Payload Too Large` or unreachable replica).
pub const SPOOL_PUSH_WARNING_HEADER: &str = "x-nano-spool-push-warning";

/// Format one or more spool push warning strings into a safe single-line ASCII header value.
pub(crate) fn format_push_warning_header(warnings: &[String]) -> Option<HeaderValue> {
    if warnings.is_empty() {
        return None;
    }
    let clean: String = warnings
        .join("; ")
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c
            } else {
                ' '
            }
        })
        .take(240)
        .collect();
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return None;
    }
    HeaderValue::from_str(trimmed).ok()
}

fn attach_push_warning_header(mut response: Response, warnings: &[String]) -> Response {
    if let Some(val) = format_push_warning_header(warnings) {
        response
            .headers_mut()
            .insert(HeaderName::from_static(SPOOL_PUSH_WARNING_HEADER), val);
    }
    response
}

fn audit_definition_snapshot(rec: &BaselineDefinitionRecord) -> serde_json::Value {
    serde_json::json!({
        "id": rec.id,
        "slug": rec.slug,
        "origin": rec.origin,
        "version": rec.version,
        "name": rec.name,
        "description": rec.description,
        "family": rec.family,
        "mode": rec.mode,
        "privileged": rec.privileged,
        "enabled": rec.enabled,
        "shadow": rec.shadow,
        "spec": rec.spec,
    })
}

async fn best_effort_push_definitions(state: &AppState, context: &str) -> Vec<String> {
    match state.sync_nano_baseline_definitions_now().await {
        Ok((pushed, errors)) if !errors.is_empty() => {
            metrics::counter!("nanosiem_baseline_definitions_push_errors_total")
                .increment(errors.len() as u64);
            tracing::error!(
                context,
                pushed_endpoints = pushed,
                error_count = errors.len(),
                errors = %errors.join("; "),
                "Baseline definitions mutation saved to PostgreSQL, but one or more nano-spool endpoints rejected or failed the push"
            );
            errors
        }
        Ok(_) => Vec::new(),
        Err(err) => {
            metrics::counter!("nanosiem_baseline_definitions_push_errors_total").increment(1);
            tracing::error!(
                context,
                error = %err,
                "Baseline definitions mutation saved to PostgreSQL, but immediate nano-spool push failed"
            );
            vec![err]
        }
    }
}

// =============================================================================
// 1. GET /api/baselines/definitions
// =============================================================================

#[utoipa::path(
    get,
    path = "/api/baselines/definitions",
    tag = "baselines",
    params(BaselineDefinitionsQuery),
    responses(
        (status = 200, description = "List of built-in, signed pack, and custom continuous baseline definitions", body = BaselineDefinitionsListResponse),
        (status = 403, description = "Missing prevalence:view permission", body = ErrorResponse),
        (status = 501, description = "Continuous baselines require nano/spool", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_baseline_definitions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<BaselineDefinitionsQuery>,
) -> Result<Json<BaselineDefinitionsListResponse>, BaselineDefinitionsApiError> {
    check_list_permissions(&auth)?;
    ensure_definitions_supported(state_supports_deviations(&state))?;

    let tenant = caller_tenant(&auth);
    let repo = BaselineDefinitionRepository::new(state.pool.clone());
    let filter = BaselineDefinitionsFilter {
        origin: query.origin,
        family: query.family,
        enabled: query.enabled,
        search: query.search,
    };
    let listed = repo.list_for_tenant(&tenant, &filter).await?;

    let channel_status = match ContentStore::new(state.pool.clone())
        .get(BASELINES_CONTENT_CHANNEL_ID)
        .await
    {
        Ok(Some(row)) => Some(BaselineChannelSyncStatus {
            channel_id: row.channel,
            installed_sequence: row.sequence,
            installed_commit: row.upstream_commit,
            last_checked_at: row.last_check_at,
            last_applied_at: row.applied_at,
            last_error: row.apply_error.or(row.last_error),
        }),
        Ok(None) => Some(BaselineChannelSyncStatus {
            channel_id: BASELINES_CONTENT_CHANNEL_ID.to_string(),
            installed_sequence: None,
            installed_commit: None,
            last_checked_at: None,
            last_applied_at: None,
            last_error: None,
        }),
        Err(err) => {
            tracing::debug!(error = %err, "Could not query content_channel_state for baselines.main");
            None
        }
    };

    Ok(Json(BaselineDefinitionsListResponse {
        items: listed.items.into_iter().map(Into::into).collect(),
        total: listed.total,
        enabled_count: listed.enabled_count,
        shadow_count: listed.shadow_count,
        builtin_count: listed.builtin_count,
        channel_count: listed.channel_count,
        custom_count: listed.custom_count,
        channel_status,
    }))
}

// =============================================================================
// 2. POST /api/baselines/definitions
// =============================================================================

#[utoipa::path(
    post,
    path = "/api/baselines/definitions",
    tag = "baselines",
    request_body = CreateBaselineDefinitionRequest,
    responses(
        (status = 201, description = "Custom baseline definition created and pushed to nano/spool", body = BaselineDefinitionItem),
        (status = 400, description = "Validation error (invalid slug, forbidden class UID 2004/2099, invalid spec, or tenant limit reached)", body = ErrorResponse),
        (status = 403, description = "Missing prevalence:view or detections:create permission", body = ErrorResponse),
        (status = 409, description = "Baseline definition with this slug already exists", body = ErrorResponse),
        (status = 501, description = "Continuous baselines require nano/spool", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn create_baseline_definition(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(body): Json<CreateBaselineDefinitionRequest>,
) -> Result<Response, BaselineDefinitionsApiError> {
    check_create_permissions(&auth)?;
    ensure_definitions_supported(state_supports_deviations(&state))?;

    let tenant = caller_tenant(&auth);
    let actor = resolve_actor_label(&state, &auth).await;
    let repo = BaselineDefinitionRepository::new(state.pool.clone());

    let input = CreateBaselineDefinitionInput {
        slug: body.slug,
        name: body.name,
        description: body.description.unwrap_or_default(),
        family: body.family,
        mode: body.mode,
        privileged: body.privileged.unwrap_or(false),
        enabled: body.enabled.unwrap_or(true),
        shadow: body.shadow.unwrap_or(false),
        spec: body.spec,
    };

    let created = repo.create_custom(&tenant, &input, Some(&actor)).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, BASELINE_DEFINITION_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("baseline_definition", Some(created.id), Some(created.slug.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "tenant_id": created.tenant_id,
                "slug": created.slug,
                "version": created.version,
                "family": created.family,
                "mode": created.mode,
                "privileged": created.privileged,
                "enabled": created.enabled,
                "shadow": created.shadow,
                "after": audit_definition_snapshot(&created),
            }))
            .build(),
    );

    let push_warnings =
        shown_push_errors(&auth, best_effort_push_definitions(&state, "create_baseline_definition").await);
    let item: BaselineDefinitionItem = created.into();
    Ok(attach_push_warning_header(
        (StatusCode::CREATED, Json(item)).into_response(),
        &push_warnings,
    ))
}

// =============================================================================
// 3. PATCH /api/baselines/definitions/{slug}
// =============================================================================

#[utoipa::path(
    patch,
    path = "/api/baselines/definitions/{slug}",
    tag = "baselines",
    params(("slug" = String, Path, description = "Baseline definition slug (e.g. network.host_destination or snowflake_schema_fanout)")),
    request_body = UpdateBaselineDefinitionRequest,
    responses(
        (status = 200, description = "Baseline definition updated and pushed to nano/spool", body = BaselineDefinitionItem),
        (status = 400, description = "Invalid update (attempting to mutate spec/metadata on built-in or channel definition, or invalid spec)", body = ErrorResponse),
        (status = 403, description = "Missing prevalence:view or detections:edit permission", body = ErrorResponse),
        (status = 404, description = "Baseline definition not found", body = ErrorResponse),
        (status = 501, description = "Continuous baselines require nano/spool", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn update_baseline_definition(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(slug): Path<String>,
    Json(body): Json<UpdateBaselineDefinitionRequest>,
) -> Result<Response, BaselineDefinitionsApiError> {
    check_edit_permissions(&auth)?;
    ensure_definitions_supported(state_supports_deviations(&state))?;

    let tenant = caller_tenant(&auth);
    let actor = resolve_actor_label(&state, &auth).await;
    let repo = BaselineDefinitionRepository::new(state.pool.clone());

    let input = UpdateBaselineDefinitionInput {
        enabled: body.enabled,
        shadow: body.shadow,
        name: body.name,
        description: body.description,
        family: body.family,
        mode: body.mode,
        privileged: body.privileged,
        spec: body.spec,
    };

    let (before, updated) = repo
        .update_by_slug_with_previous(&tenant, &slug, &input, Some(&actor))
        .await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, BASELINE_DEFINITION_UPDATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("baseline_definition", Some(updated.id), Some(updated.slug.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "tenant_id": updated.tenant_id,
                "slug": updated.slug,
                "origin": updated.origin,
                "version": updated.version,
                "enabled": updated.enabled,
                "shadow": updated.shadow,
                "before": audit_definition_snapshot(&before),
                "after": audit_definition_snapshot(&updated),
            }))
            .build(),
    );

    let push_warnings =
        shown_push_errors(&auth, best_effort_push_definitions(&state, "update_baseline_definition").await);
    let item: BaselineDefinitionItem = updated.into();
    Ok(attach_push_warning_header(
        (StatusCode::OK, Json(item)).into_response(),
        &push_warnings,
    ))
}

// =============================================================================
// 4. DELETE /api/baselines/definitions/{slug}
// =============================================================================

#[utoipa::path(
    delete,
    path = "/api/baselines/definitions/{slug}",
    tag = "baselines",
    params(("slug" = String, Path, description = "Custom baseline definition slug")),
    responses(
        (status = 204, description = "Custom baseline definition deleted and removed from nano/spool"),
        (status = 400, description = "Built-in and signed channel definitions cannot be deleted", body = ErrorResponse),
        (status = 403, description = "Missing prevalence:view or detections:delete permission", body = ErrorResponse),
        (status = 404, description = "Baseline definition not found", body = ErrorResponse),
        (status = 501, description = "Continuous baselines require nano/spool", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn delete_baseline_definition(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(slug): Path<String>,
) -> Result<Response, BaselineDefinitionsApiError> {
    check_delete_permissions(&auth)?;
    ensure_definitions_supported(state_supports_deviations(&state))?;

    let tenant = caller_tenant(&auth);
    let repo = BaselineDefinitionRepository::new(state.pool.clone());
    let deleted = repo.delete_custom_returning(&tenant, &slug).await?;

    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, BASELINE_DEFINITION_DELETED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "baseline_definition",
                Some(deleted.id),
                Some(deleted.slug.clone()),
            )
            .client_context(&client)
            .details(serde_json::json!({
                "tenant_id": deleted.tenant_id,
                "slug": deleted.slug,
                "version": deleted.version,
                "before": audit_definition_snapshot(&deleted),
            }))
            .build(),
    );

    let push_warnings =
        shown_push_errors(&auth, best_effort_push_definitions(&state, "delete_baseline_definition").await);
    Ok(attach_push_warning_header(
        StatusCode::NO_CONTENT.into_response(),
        &push_warnings,
    ))
}

// =============================================================================
// 5. POST /api/baselines/definitions/sync
// =============================================================================

#[utoipa::path(
    post,
    path = "/api/baselines/definitions/sync",
    tag = "baselines",
    responses(
        (status = 200, description = "Synced signed baselines.main pack (or bundled starter fallback) and pushed to nano/spool", body = SyncBaselineDefinitionsResponse),
        (status = 400, description = "Signed content bundle was cryptographically refused", body = ErrorResponse),
        (status = 403, description = "Missing prevalence:view or detections:edit permission", body = ErrorResponse),
        (status = 501, description = "Continuous baselines require nano/spool", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn sync_baseline_definitions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
) -> Result<Json<SyncBaselineDefinitionsResponse>, BaselineDefinitionsApiError> {
    check_edit_permissions(&auth)?;
    ensure_definitions_supported(state_supports_deviations(&state))?;

    let tenant = caller_tenant(&auth);
    let repo = BaselineDefinitionRepository::new(state.pool.clone());
    let content_store = ContentStore::new(state.pool.clone());

    // NAN-6308: the channel is shared, so a caller limited to one tenant applies
    // the content already installed and leaves the channel itself alone.
    let one_tenant = auth.is_limited_to_one_tenant();
    let refresh_result = if one_tenant {
        Ok(ChannelOutcome::Skipped { reason: "shared channel".into() })
    } else {
        crate::handlers::content_channels::consumer(&state)
            .refresh_channel_snapshot(BASELINES_CONTENT_CHANNEL_ID)
            .await
    };

    let refreshed_outcome: Option<&'static str> = match &refresh_result {
        Ok(ChannelOutcome::Installed { .. }) => Some("installed"),
        Ok(ChannelOutcome::Current { .. }) => Some("current"),
        Ok(ChannelOutcome::Reapplied { .. }) => Some("reapplied"),
        Ok(ChannelOutcome::Unpublished) => {
            tracing::info!(
                channel = BASELINES_CONTENT_CHANNEL_ID,
                "baselines.main channel is unpublished upstream; checking local snapshot or bundled starter pack"
            );
            None
        }
        Ok(ChannelOutcome::Skipped { reason }) => {
            tracing::info!(
                channel = BASELINES_CONTENT_CHANNEL_ID,
                reason = %reason,
                "baselines.main online check skipped; checking local snapshot or bundled starter pack"
            );
            None
        }
        Err(ChannelError::Refused(msg)) => {
            return Err(BaselineDefinitionsApiError::bad_request(format!(
                "Content bundle refused: {msg}"
            )));
        }
        Err(err) => {
            tracing::warn!(
                channel = BASELINES_CONTENT_CHANNEL_ID,
                error = %err,
                "baselines.main online refresh unavailable; falling back to installed snapshot or bundled starter pack"
            );
            None
        }
    };

    let installed_files: Vec<(String, Vec<u8>)> = match content_store
        .read_tree(BASELINES_CONTENT_CHANNEL_ID, &[])
        .await
    {
        Ok(tree) => tree.into_iter().collect(),
        Err(err) => {
            tracing::debug!(
                channel = BASELINES_CONTENT_CHANNEL_ID,
                error = %err,
                "Could not read installed baselines.main tree from ContentStore"
            );
            Vec::new()
        }
    };

    let has_installed_yaml = installed_files.iter().any(|(p, _)| is_yaml_pack_path(p));

    let (outcome, stats) = if has_installed_yaml {
        let stats = repo
            .apply_channel_yaml_files(&tenant, BASELINES_CONTENT_CHANNEL_ID, &installed_files)
            .await?;
        let summary = format!(
            "+{} added, ~{} updated, {} unchanged",
            stats.added, stats.updated, stats.unchanged
        );
        if !one_tenant {
            if let Err(err) = content_store
                .record_apply(BASELINES_CONTENT_CHANNEL_ID, Ok(&summary))
                .await
            {
                tracing::debug!(
                    channel = BASELINES_CONTENT_CHANNEL_ID,
                    error = %err,
                    "Could not record apply timestamp on content_channel_state"
                );
            }
        }
        let outcome = refreshed_outcome.unwrap_or("applied").to_string();
        (outcome, stats)
    } else {
        let bundled: Vec<(String, Vec<u8>)> = BUNDLED_STARTER_PACK_FILES
            .iter()
            .map(|(name, body)| ((*name).to_string(), body.as_bytes().to_vec()))
            .collect();
        let stats = repo
            .apply_channel_yaml_files(&tenant, BASELINES_CONTENT_CHANNEL_ID, &bundled)
            .await?;
        ("bundled_fallback".to_string(), stats)
    };

    let (pushed_endpoints, push_errors) = match state.sync_nano_baseline_definitions_now().await {
        Ok(res) => res,
        Err(err) => (0, vec![err]),
    };
    if !push_errors.is_empty() {
        metrics::counter!("nanosiem_baseline_definitions_push_errors_total")
            .increment(push_errors.len() as u64);
        tracing::error!(
            tenant = %tenant,
            pushed_endpoints,
            error_count = push_errors.len(),
            errors = %push_errors.join("; "),
            "Baseline definitions sync saved to PostgreSQL, but nano-spool push returned errors"
        );
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::Detection, BASELINE_DEFINITIONS_SYNCED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "content_channel",
                None,
                Some(BASELINES_CONTENT_CHANNEL_ID.to_string()),
            )
            .client_context(&client)
            .details(serde_json::json!({
                "tenant_id": tenant,
                "channel_id": BASELINES_CONTENT_CHANNEL_ID,
                "outcome": outcome,
                "added": stats.added,
                "updated": stats.updated,
                "unchanged": stats.unchanged,
                "pushed_endpoints": pushed_endpoints,
                "push_errors": push_errors,
            }))
            .build(),
    );

    Ok(Json(SyncBaselineDefinitionsResponse {
        channel_id: BASELINES_CONTENT_CHANNEL_ID.to_string(),
        outcome,
        added: stats.added,
        updated: stats.updated,
        unchanged: stats.unchanged,
        pushed_endpoints,
        push_errors: shown_push_errors(&auth, push_errors),
    }))
}

/// The errors name internal hosts, so a tenant-limited caller learns only that
/// there were some.
fn shown_push_errors(auth: &AuthContext, errors: Vec<String>) -> Vec<String> {
    if errors.is_empty() || !auth.is_limited_to_one_tenant() {
        return errors;
    }
    vec!["Saved, but not every search node has the change yet".to_string()]
}

#[derive(OpenApi)]
#[openapi(
    paths(
        list_baseline_definitions,
        create_baseline_definition,
        update_baseline_definition,
        delete_baseline_definition,
        sync_baseline_definitions,
    ),
    components(schemas(
        BaselineDefinitionOrigin,
        BaselineDefinitionMode,
        BaselineWhereOp,
        BaselineNormalizer,
        BaselineWhereClause,
        BaselineMatchSpec,
        BaselineSubjectSpec,
        BaselineObjectSpec,
        BaselineMetricSpec,
        BaselineRatioSpec,
        BaselineThresholdsSpec,
        BaselineLimitsSpec,
        BaselineDefinitionSpec,
        BaselineDefinitionItem,
        BaselineChannelSyncStatus,
        BaselineDefinitionsListResponse,
        CreateBaselineDefinitionRequest,
        UpdateBaselineDefinitionRequest,
        SyncBaselineDefinitionsResponse,
    ))
)]
pub struct BaselineDefinitionsApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use nanosiem_behavior::{
        SpoolBaselineDefinitionsPayload, SpoolBuiltinOverride, SpoolCustomBaselineDefinition,
        SpoolTenantBaselineDefinitions,
    };
    use uuid::Uuid;

    fn mk_auth(perms: &[&str]) -> AuthContext {
        AuthContext::from_jwt(nanosiem_core::auth::TokenClaims {
            iss: "nanosiem".into(),
            aud: "nanosiem-api".into(),
            sub: Uuid::new_v4(),
            roles: vec!["analyst".into()],
            permissions: perms.iter().map(|s| (*s).to_string()).collect(),
            exp: 9_999_999_999,
            iat: 1,
            jti: Uuid::new_v4(),
            purpose: "access".into(),
            sid: None,
        })
    }

    #[tokio::test]
    async fn clickhouse_fail_closed_guard_returns_501_for_definitions_endpoints() {
        assert!(ensure_definitions_supported(true).is_ok());
        let err = ensure_definitions_supported(false).expect_err("ClickHouse must fail closed");
        let resp = err.into_response();
        assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
        let bytes = to_bytes(resp.into_body(), 8192).await.unwrap();
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            val["error"]["code"],
            crate::handlers::baselines::DEVIATIONS_UNSUPPORTED_BACKEND_CODE
        );
        assert_eq!(
            val["error"]["message"],
            crate::handlers::baselines::DEVIATIONS_UNSUPPORTED_BACKEND_MESSAGE
        );
    }

    #[test]
    fn rbac_permissions_enforced_for_all_5_definitions_endpoints() {
        let none = mk_auth(&[]);
        let view_only = mk_auth(&[permissions::PREVALENCE_VIEW]);
        let create_only = mk_auth(&[permissions::DETECTIONS_CREATE]);
        let create_ok = mk_auth(&[permissions::PREVALENCE_VIEW, permissions::DETECTIONS_CREATE]);
        let edit_ok = mk_auth(&[permissions::PREVALENCE_VIEW, permissions::DETECTIONS_EDIT]);
        let delete_ok = mk_auth(&[permissions::PREVALENCE_VIEW, permissions::DETECTIONS_DELETE]);

        assert!(check_list_permissions(&none).is_err());
        assert!(check_list_permissions(&view_only).is_ok());

        assert!(check_create_permissions(&view_only).is_err());
        assert!(check_create_permissions(&create_only).is_err());
        assert!(check_create_permissions(&create_ok).is_ok());

        assert!(check_edit_permissions(&view_only).is_err());
        assert!(check_edit_permissions(&create_ok).is_err());
        assert!(check_edit_permissions(&edit_ok).is_ok());

        assert!(check_delete_permissions(&view_only).is_err());
        assert!(check_delete_permissions(&edit_ok).is_err());
        assert!(check_delete_permissions(&delete_ok).is_ok());
    }

    #[test]
    fn wire_dtos_match_typescript_camel_case_wrapper_and_snake_case_spec() {
        let now = Utc::now();
        let item = BaselineDefinitionItem {
            slug: "snowflake_schema_fanout".into(),
            version: 1,
            origin: BaselineDefinitionOrigin::Channel,
            channel_id: Some(BASELINES_CONTENT_CHANNEL_ID.into()),
            name: "Snowflake schema fan-out".into(),
            description: "Detects schema fan-out".into(),
            family: "cloud_iam".into(),
            mode: BaselineDefinitionMode::Cardinality,
            privileged: false,
            enabled: true,
            shadow: false,
            default_enabled: true,
            default_shadow: false,
            spec: Some(BaselineDefinitionSpec {
                match_spec: BaselineMatchSpec {
                    class_uids: vec![6003],
                    source_types: vec!["snowflake".into()],
                    where_clauses: vec![BaselineWhereClause {
                        field: "api.operation".into(),
                        op: BaselineWhereOp::In,
                        value: None,
                        values: vec!["SELECT".into()],
                        case_sensitive: false,
                        normalizer: None,
                        any_of: Vec::new(),
                    }],
                    any_of: Vec::new(),
                },
                subject: BaselineSubjectSpec {
                    fields: vec!["actor.user.name".into()],
                    kind: "user".into(),
                    normalizer: BaselineNormalizer::Lower,
                    join: None,
                    normalizers: Vec::new(),
                },
                object: Some(BaselineObjectSpec {
                    fields: vec!["unmapped.schema_name".into()],
                    join: None,
                    normalizer: BaselineNormalizer::Lower,
                    fan_out: false,
                    max_fan_out: None,
                }),
                schema_version: 1,
                engine_min_version: None,
                metric: None,
                ratio: None,
                thresholds: BaselineThresholdsSpec::default(),
                limits: BaselineLimitsSpec::default(),
            }),
            updated_by: Some("channel-sync".into()),
            created_at: now,
            updated_at: now,
        };

        let list = BaselineDefinitionsListResponse {
            items: vec![item],
            total: 1,
            enabled_count: 1,
            shadow_count: 0,
            builtin_count: 0,
            channel_count: 1,
            custom_count: 0,
            channel_status: Some(BaselineChannelSyncStatus {
                channel_id: BASELINES_CONTENT_CHANNEL_ID.into(),
                installed_sequence: Some(42),
                installed_commit: Some("abc1234".into()),
                last_checked_at: Some(now),
                last_applied_at: Some(now),
                last_error: None,
            }),
        };
        let list_json = serde_json::to_value(&list).unwrap();
        assert_eq!(list_json["enabledCount"], 1);
        assert_eq!(list_json["shadowCount"], 0);
        assert_eq!(list_json["builtinCount"], 0);
        assert_eq!(list_json["channelCount"], 1);
        assert_eq!(list_json["customCount"], 0);
        assert_eq!(list_json["channelStatus"]["channelId"], "baselines.main");
        assert_eq!(list_json["channelStatus"]["installedSequence"], 42);
        assert_eq!(list_json["items"][0]["channelId"], "baselines.main");
        assert_eq!(list_json["items"][0]["defaultEnabled"], true);
        assert_eq!(list_json["items"][0]["defaultShadow"], false);
        assert_eq!(list_json["items"][0]["updatedBy"], "channel-sync");
        assert_eq!(
            list_json["items"][0]["spec"]["match"]["class_uids"],
            serde_json::json!([6003])
        );
        assert_eq!(
            list_json["items"][0]["spec"]["match"]["where"][0]["op"],
            "in"
        );
        assert_eq!(
            list_json["items"][0]["spec"]["thresholds"]["min_active_days"],
            3
        );
        assert_eq!(
            list_json["items"][0]["spec"]["limits"]["max_edges_per_tenant"],
            50_000
        );

        let sync = SyncBaselineDefinitionsResponse {
            channel_id: BASELINES_CONTENT_CHANNEL_ID.into(),
            outcome: "bundled_fallback".into(),
            added: 8,
            updated: 0,
            unchanged: 0,
            pushed_endpoints: 2,
            push_errors: vec![],
        };
        let sync_json = serde_json::to_value(&sync).unwrap();
        assert_eq!(sync_json["channelId"], "baselines.main");
        assert_eq!(sync_json["outcome"], "bundled_fallback");
        assert_eq!(sync_json["pushedEndpoints"], 2);
        assert_eq!(sync_json["pushErrors"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn fanout_pushes_exact_put_payload_and_internal_token_to_spool_endpoints() {
        use axum::{http::HeaderMap, routing::put, Router};
        use std::sync::{Arc, Mutex};

        let captured: Arc<Mutex<Option<(Option<String>, serde_json::Value)>>> =
            Arc::new(Mutex::new(None));
        let cap_clone = Arc::clone(&captured);

        let app = Router::new().route(
            "/internal/baseline/definitions",
            put(move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                let cap = Arc::clone(&cap_clone);
                async move {
                    let tok = headers
                        .get(crate::handlers::parsers_forge::INTERNAL_CONTROL_TOKEN_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    *cap.lock().unwrap() = Some((tok, body));
                    StatusCode::OK
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let payload = SpoolBaselineDefinitionsPayload {
            revision: 99,
            tenants: vec![SpoolTenantBaselineDefinitions {
                tenant_id: "default".into(),
                tier0_subjects: vec!["dc-01.corp.local".into()],
                builtin_overrides: vec![SpoolBuiltinOverride {
                    relation: "network.host_destination".into(),
                    enabled: true,
                    shadow: Some(true),
                }],
                definitions: vec![SpoolCustomBaselineDefinition {
                    slug: "snowflake_schema_fanout".into(),
                    version: 1,
                    name: "Snowflake schema fan-out".into(),
                    family: "cloud_iam".into(),
                    mode: BaselineDefinitionMode::Cardinality,
                    privileged: false,
                    enabled: true,
                    shadow: false,
                    spec: BaselineDefinitionSpec {
                        schema_version: 1,
                        engine_min_version: None,
                        match_spec: BaselineMatchSpec {
                            class_uids: vec![6003],
                            source_types: vec!["snowflake".into()],
                            where_clauses: vec![],
                            any_of: Vec::new(),
                        },
                        subject: BaselineSubjectSpec {
                            fields: vec!["actor.user.name".into()],
                            kind: "user".into(),
                            normalizer: BaselineNormalizer::Lower,
                            join: None,
                            normalizers: Vec::new(),
                        },
                        object: Some(BaselineObjectSpec {
                            fields: vec!["unmapped.schema_name".into()],
                            join: None,
                            normalizer: BaselineNormalizer::Lower,
                            fan_out: false,
                            max_fan_out: None,
                        }),
                        metric: None,
                        ratio: None,
                        thresholds: BaselineThresholdsSpec::default(),
                        limits: BaselineLimitsSpec::default(),
                    },
                }],
            }],
        };

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let outcomes = crate::state::schedulers::fanout_baseline_definitions_sync(
            &client,
            &[format!("http://{addr}")],
            &payload,
            Some("secret-internal-token"),
        )
        .await;
        assert_eq!(outcomes.len(), 1);
        assert!(outcomes[0].1.is_ok(), "push failed: {:?}", outcomes[0].1);

        let (tok, body) = captured
            .lock()
            .unwrap()
            .clone()
            .expect("spool endpoint should have received PUT");
        assert_eq!(tok.as_deref(), Some("secret-internal-token"));
        assert_eq!(body["revision"], 99);
        assert_eq!(body["tenants"][0]["tenant_id"], "default");
        assert_eq!(
            body["tenants"][0]["builtin_overrides"][0]["relation"],
            "network.host_destination"
        );
        assert_eq!(
            body["tenants"][0]["definitions"][0]["slug"],
            "snowflake_schema_fanout"
        );
    }

    #[test]
    fn all_builtins_and_bundled_starter_packs_compile_cleanly_in_nano_spool() {
        use nanosiem_behavior::{
            build_spool_push_payload_from_records, parse_baseline_definition_yaml,
            BUILTIN_BASELINE_CATALOG, BUNDLED_STARTER_PACK_FILES,
        };

        let expected_total_packs = BUNDLED_STARTER_PACK_FILES.len();
        assert_eq!(
            expected_total_packs, 17,
            "expected 17 bundled starter packs (12 default-enabled, 5 opt-in), found {expected_total_packs}"
        );

        let now = Utc::now();
        let mut records: Vec<BaselineDefinitionRecord> = BUILTIN_BASELINE_CATALOG
            .iter()
            .map(|entry| BaselineDefinitionRecord {
                id: Uuid::new_v4(),
                tenant_id: "default".into(),
                slug: entry.slug.into(),
                version: 1,
                origin: BaselineDefinitionOrigin::Builtin,
                channel_id: None,
                upstream_sha: None,
                name: entry.name.into(),
                description: entry.description.into(),
                family: entry.family.into(),
                mode: entry.mode,
                privileged: entry.privileged,
                enabled: entry.default_enabled,
                shadow: entry.default_shadow,
                default_enabled: entry.default_enabled,
                default_shadow: entry.default_shadow,
                spec: None,
                updated_by: None,
                created_at: now,
                updated_at: now,
            })
            .collect();

        let mut expected_default_enabled = 0usize;
        for (_, yaml_text) in BUNDLED_STARTER_PACK_FILES {
            let parsed = parse_baseline_definition_yaml(yaml_text.as_bytes()).unwrap();
            if parsed.default_enabled {
                expected_default_enabled += 1;
            }
            records.push(BaselineDefinitionRecord {
                id: Uuid::new_v4(),
                tenant_id: "default".into(),
                slug: parsed.slug,
                version: 1,
                origin: BaselineDefinitionOrigin::Channel,
                channel_id: Some(BASELINES_CONTENT_CHANNEL_ID.into()),
                upstream_sha: Some("deadbeef".into()),
                name: parsed.name,
                description: parsed.description,
                family: parsed.family,
                mode: parsed.mode,
                privileged: parsed.privileged,
                enabled: parsed.default_enabled,
                shadow: parsed.default_shadow,
                default_enabled: parsed.default_enabled,
                default_shadow: parsed.default_shadow,
                spec: Some(parsed.spec),
                updated_by: Some("channel-sync".into()),
                created_at: now,
                updated_at: now,
            });
        }

        let core_payload = build_spool_push_payload_from_records(12345, &records);
        let wire_json = serde_json::to_value(&core_payload).unwrap();
        let spool_payload: nano_spool::storage::behavior_definitions::SpoolBaselineDefinitionsPayload =
            serde_json::from_value(wire_json)
                .expect("core push payload must deserialize cleanly into nano-spool wire type");
        let (_, report) =
            nano_spool::storage::behavior_definitions::CompiledBaselineDefinitions::compile(
                spool_payload,
            )
            .expect("all builtins + default-enabled starter packs must compile in nano-spool");
        assert_eq!(report.revision, 12345);
        // P0-1: Untouched built-ins MUST send ZERO overrides so spool's warmup/bare-IP/quarantine
        // guards are never clobbered!
        assert_eq!(report.builtin_overrides, 0);
        assert_eq!(expected_default_enabled, 12);
        assert_eq!(report.active_definitions, 12);

        // Toggle 1 built-in's `enabled` only (leaving `shadow` at default) -> shadow omitted (`None`),
        // and toggle 1 built-in's `shadow` -> `shadow: Some(...)` emitted.
        records[0].enabled = !records[0].default_enabled;
        records[1].shadow = !records[1].default_shadow;
        let toggled_payload = build_spool_push_payload_from_records(12346, &records);
        let toggled_json = serde_json::to_value(&toggled_payload).unwrap();
        let ovs = toggled_json["tenants"][0]["builtin_overrides"].as_array().unwrap();
        assert_eq!(ovs.len(), 2);
        let ov0 = ovs.iter().find(|o| o["relation"] == records[0].slug).unwrap();
        assert!(ov0.get("shadow").is_none(), "unchanged shadow must be omitted");
        let ov1 = ovs.iter().find(|o| o["relation"] == records[1].slug).unwrap();
        assert_eq!(ov1["shadow"], serde_json::json!(records[1].shadow));
        let toggled_spool: nano_spool::storage::behavior_definitions::SpoolBaselineDefinitionsPayload =
            serde_json::from_value(toggled_json).unwrap();
        let (_, toggled_report) =
            nano_spool::storage::behavior_definitions::CompiledBaselineDefinitions::compile(
                toggled_spool,
            )
            .expect("toggled overrides must compile in nano-spool");
        assert_eq!(toggled_report.builtin_overrides, 2);

        // Also enable ALL bundled starter packs (including opt-in packs) and verify every pack compiles!
        for rec in &mut records {
            rec.enabled = true;
            rec.shadow = rec.default_shadow;
        }
        let all_enabled_json =
            serde_json::to_value(build_spool_push_payload_from_records(12347, &records)).unwrap();
        let all_enabled_spool: nano_spool::storage::behavior_definitions::SpoolBaselineDefinitionsPayload =
            serde_json::from_value(all_enabled_json).unwrap();
        let (_, all_report) =
            nano_spool::storage::behavior_definitions::CompiledBaselineDefinitions::compile(
                all_enabled_spool,
            )
            .expect("all bundled starter packs enabled must compile in nano-spool");
        assert_eq!(all_report.active_definitions, 17);
    }

    #[test]
    fn push_warning_header_sanitizes_crlf_and_truncates_safely() {
        assert!(format_push_warning_header(&[]).is_none());
        let hv = format_push_warning_header(&[
            "http://spool:18080: HTTP 413\r\nX-Injected: bad".into(),
            "x".repeat(300),
        ])
        .expect("non-empty warnings should format header");
        let s = hv.to_str().unwrap();
        assert!(s.len() <= 240);
        assert!(!s.contains('\r') && !s.contains('\n'));
    }

    #[tokio::test]
    async fn sync_coordinator_enforces_monotonic_wire_revisions_and_retries_after_push_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let coord = crate::state::schedulers::BaselineDefinitionsSyncCoordinator::default();
        let runs = Arc::new(AtomicUsize::new(0));

        // First sync returns a push warning -> must NOT advance synced_rev so retry executes.
        let r1 = coord.bump_requested_revision();
        let runs1 = Arc::clone(&runs);
        let (p1, e1) = coord
            .sync_to_revision(r1, move |wire_rev| async move {
                runs1.fetch_add(1, Ordering::SeqCst);
                assert!(wire_rev >= 1);
                Ok((0, vec!["http://spool:18080: connection refused".into()]))
            })
            .await
            .unwrap();
        assert_eq!(p1, 0);
        assert_eq!(e1.len(), 1);
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        // Second sync for the same r1 MUST still execute because r1 had push errors!
        let r2 = coord.bump_requested_revision();
        let runs2 = Arc::clone(&runs);
        let (p2, e2) = coord
            .sync_to_revision(r1, move |wire_rev| async move {
                runs2.fetch_add(1, Ordering::SeqCst);
                Ok((wire_rev as usize, Vec::new()))
            })
            .await
            .unwrap();
        assert!(e2.is_empty());
        let rev_a = p2 as u64;
        assert_eq!(runs.load(Ordering::SeqCst), 2);

        // Because r2 was already requested before sync #2 ran, snap_rev covered r2 -> coalesced!
        let runs3 = Arc::clone(&runs);
        let (p3, e3) = coord
            .sync_to_revision(r2, move |_| async move {
                runs3.fetch_add(1, Ordering::SeqCst);
                Ok((1, Vec::new()))
            })
            .await
            .unwrap();
        assert_eq!(p3, 0);
        assert!(e3.is_empty());
        assert_eq!(runs.load(Ordering::SeqCst), 2, "covered r2 should coalesce");

        // Fresh r3 allocates strictly higher wire_rev > rev_a!
        let r3 = coord.bump_requested_revision();
        let (p4, e4) = coord
            .sync_to_revision(r3, move |wire_rev| async move {
                assert!(wire_rev > rev_a, "wire_rev must be strictly monotonic");
                Ok((1, Vec::new()))
            })
            .await
            .unwrap();
        assert_eq!(p4, 1);
        assert!(e4.is_empty());
    }
}
