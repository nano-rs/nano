// SPDX-License-Identifier: AGPL-3.0-or-later

//! Lookup Table Ingestion API handlers
//!
//! Provides REST API endpoints for managing automated ingestion (scheduled jobs)
//! scoped to a specific lookup table. Replaces the standalone /api/scheduled-jobs routes.

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::info;
use utoipa::ToSchema;

use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, LOOKUP_INGESTION_URL_CHANGED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::scheduler::{
    calculate_next_run, redact_job_error, redact_job_for_response, restore_job_url, SchedulerRepository, SchedulerRepositoryError, MAX_CRON_PREVIEW_COUNT,
};
use nanosiem_core::upload::{LookupMode, ParserConfig, UploadDestination};
use nanosiem_core::{
    calculate_next_runs, describe_cron, merge_auth_headers_for_url, validate_cron,
    JobExecution, NewScheduledJob, ScheduledJob, SchedulerError,
    SchedulerService, SsrfError, SsrfValidator, UpdateScheduledJob,
};

use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// Strict positive allow-list of vault credential providers compatible with outbound
/// HTTP lookup ingestion (Fable R2-13, derived from `CONNECTOR_CREDENTIAL_PROVIDERS`).
/// Explicitly excludes non-HTTP/relay/broker/storage providers such as `smtp`, `azure_blob`,
/// `splunk_hec`, `aws_s3`, `gcp_pubsub`, `kafka`, `azure_event_hubs`, `gcs`, `clickhouse`,
/// `postgres`, `ldap`, `ssh`, and `syslog`.
const HTTP_COMPATIBLE_CREDENTIAL_PROVIDERS: &[&str] =
    nanosiem_parsers::parsers::CONNECTOR_CREDENTIAL_PROVIDERS;

/// Deserialize an optional `connection_id` field while distinguishing:
/// - field omitted -> `None` (keep existing binding)
/// - explicit `null` or `""` -> `Some(None)` (detach existing binding)
/// - TypeID (`cred_...`) or UUID string -> `Some(Some(uuid))` (bind)
fn deserialize_optional_connection_id<'de, D>(
    deserializer: D,
) -> Result<Option<Option<uuid::Uuid>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    nanosiem_core::typeid::cloud_credential::opt::deserialize(deserializer).map(Some)
}

/// Request body for upserting lookup table ingestion config
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct UpsertLookupIngestionRequest {
    /// URL to fetch data from
    pub url: String,
    /// Cron expression for scheduling
    pub cron_expression: String,
    /// Optional authentication headers
    pub auth_headers: Option<HashMap<String, String>>,
    /// Optional vault credential (`cloud_credentials.id`) used for outbound auth.
    /// Omit to preserve the stored binding; pass `null` (or `clear_connection_id: true`) to detach.
    #[serde(default, deserialize_with = "deserialize_optional_connection_id")]
    #[schema(value_type = Option<String>)]
    pub connection_id: Option<Option<uuid::Uuid>>,
    /// Explicitly detach a previously bound `connection_id`.
    #[serde(default)]
    pub clear_connection_id: bool,
    /// Parser configuration for the fetched data
    pub parser_config: ParserConfig,
    /// Retry policy (optional, uses defaults if not provided)
    pub retry_policy: Option<nanosiem_core::RetryPolicy>,
    /// Whether the job is enabled (default: true)
    pub enabled: Option<bool>,
    /// Update mode: replace or append (default: replace)
    pub mode: Option<LookupMode>,
}

/// Returns `true` ONLY when `provider` is on the strict positive allow-list of HTTP/API
/// vault credential providers (`CONNECTOR_CREDENTIAL_PROVIDERS`, Fable R2-13), rejecting
/// `smtp`, `azure_blob`, `splunk_hec`, `aws_s3`, `gcp_pubsub`, `kafka`, `azure_event_hubs`,
/// and any unknown/non-HTTP provider fail-closed.
pub(crate) fn is_http_compatible_credential_provider(provider: &str) -> bool {
    let trimmed = provider.trim();
    !trimmed.is_empty()
        && HTTP_COMPATIBLE_CREDENTIAL_PROVIDERS
            .iter()
            .any(|p| trimmed.eq_ignore_ascii_case(p))
}

/// Resolve the effective `(effective_connection_id, update_connection_id, clear_connection_id)`
/// from an upsert request and any existing job binding (Fable R1 P3-1).
pub(crate) fn resolve_connection_id_mutation(
    request_connection_id: Option<Option<uuid::Uuid>>,
    request_clear_connection_id: bool,
    existing_connection_id: Option<uuid::Uuid>,
) -> Result<(Option<uuid::Uuid>, Option<uuid::Uuid>, bool), ApiError> {
    if request_clear_connection_id && matches!(request_connection_id, Some(Some(_))) {
        return Err(ApiError::ValidationError(
            "Cannot both set connection_id and clear_connection_id=true".to_string(),
        ));
    }
    if request_clear_connection_id || matches!(request_connection_id, Some(None)) {
        return Ok((None, None, true));
    }
    match request_connection_id {
        Some(Some(cid)) => Ok((Some(cid), Some(cid), false)),
        Some(None) => Ok((None, None, true)),
        None => Ok((existing_connection_id, None, false)),
    }
}

/// Enforce vault-connection binding and retargeting privileges (Fable R1 P1-3):
/// - Any bound `connection_id` requires `credentials:use`.
/// - Binding a NEW / DIFFERENT `connection_id` OR changing the URL origin while a
///   `connection_id` is bound requires `credentials:edit` so a `credentials:use`
///   principal cannot exfiltrate a vault secret to an attacker-controlled URL.
pub(crate) fn authorize_lookup_ingestion_connection_mutation(
    auth: &AuthContext,
    existing_url: Option<&str>,
    existing_connection_id: Option<uuid::Uuid>,
    new_url: &str,
    effective_connection_id: Option<uuid::Uuid>,
) -> Result<(), ApiError> {
    if effective_connection_id.is_some() {
        ensure_permission(auth, permissions::CREDENTIALS_USE)?;
        let binds_new_connection = effective_connection_id != existing_connection_id;
        let retargets_bound_connection = existing_url
            .is_some_and(|old| !nanosiem_core::scheduler::same_url_origin(old, new_url));
        if binds_new_connection || retargets_bound_connection {
            ensure_permission(auth, permissions::CREDENTIALS_EDIT)?;
        }
    }
    Ok(())
}

/// Enforce `credentials:use` before a vault-backed lookup ingestion job runs with its stored
/// credential: a manual run (P1-3), or enabling the schedule that runs it.
pub(crate) fn authorize_lookup_ingestion_trigger(
    auth: &AuthContext,
    job_connection_id: Option<uuid::Uuid>,
) -> Result<(), ApiError> {
    if job_connection_id.is_some() {
        ensure_permission(auth, permissions::CREDENTIALS_USE)?;
    }
    Ok(())
}

/// Refuse a retry policy outside the limits, except the one already stored:
/// a job saved before the limits existed can still be edited, and its runs use
/// the bounded policy.
fn check_retry_policy(
    requested: Option<&nanosiem_core::RetryPolicy>,
    stored: Option<&nanosiem_core::RetryPolicy>,
) -> Result<(), ApiError> {
    let same = |a: &nanosiem_core::RetryPolicy, b: &nanosiem_core::RetryPolicy| {
        (a.max_retries, a.retry_delay_secs) == (b.max_retries, b.retry_delay_secs)
    };
    match (requested, stored) {
        (Some(new), Some(old)) if same(new, old) => Ok(()),
        (Some(new), _) => new.check().map_err(ApiError::ValidationError),
        (None, _) => Ok(()),
    }
}

/// Longest cron expression accepted for validation. Real expressions are
/// under 100 bytes (six fields plus optional names and lists).
pub const MAX_CRON_EXPRESSION_BYTES: usize = 1024;

/// Request body for validating a cron expression
#[derive(Debug, Deserialize, ToSchema)]
pub struct ValidateCronRequest {
    /// Cron expression to validate
    pub expression: String,
    /// Number of next run times to return (default: 5, max: 100)
    pub preview_count: Option<usize>,
}

/// Response for cron validation
#[derive(Debug, Serialize, ToSchema)]
pub struct ValidateCronResponse {
    /// Whether the expression is valid
    pub valid: bool,
    /// Human-readable description of the schedule
    pub description: Option<String>,
    /// Next scheduled run times
    pub next_runs: Vec<String>,
    /// Error message if invalid
    pub error: Option<String>,
}

/// Response for delete operations
#[derive(Debug, Serialize, ToSchema)]
pub struct IngestionDeleteResponse {
    pub success: bool,
}

/// Get ingestion config for a lookup table
///
/// GET /api/lookup-tables/{name}/ingestion
#[utoipa::path(
    get,
    path = "/api/lookup-tables/{name}/ingestion",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    responses(
        (status = 200, description = "Ingestion config (or null)", body = Option<ScheduledJob>),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn get_lookup_ingestion(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Result<Json<Option<ScheduledJob>>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_VIEW)?;

    let scheduler_service = SchedulerService::new(state.pool.clone());

    let mut job = scheduler_service
        .get_job_for_lookup_table(&name)
        .await
        .map_err(scheduler_error_to_api)?;

    // NAN-1358: never return auth-header secrets in cleartext (this endpoint is
    // readable with only lookup:view).
    if let Some(job) = job.as_mut() {
        redact_job_for_response(job, auth.has_permission(permissions::LOOKUP_EDIT));
    }

    Ok(Json(job))
}

/// Upsert ingestion config for a lookup table
///
/// PUT /api/lookup-tables/{name}/ingestion
#[utoipa::path(
    put,
    path = "/api/lookup-tables/{name}/ingestion",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    request_body = UpsertLookupIngestionRequest,
    responses(
        (status = 200, description = "Ingestion config created or updated", body = ScheduledJob),
        (status = 400, description = "Bad request, including a URL origin change that would carry stored auth headers over (re-supply or clear them)"),
        (status = 403, description = "Forbidden"),
        (status = 409, description = "Conflict — concurrent modification of the ingestion configuration, or outbound lookup ingestion unavailable in air-gapped mode"),
    ),
    security(("api_key" = []))
)]
pub async fn upsert_lookup_ingestion(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(name): Path<String>,
    Json(mut request): Json<UpsertLookupIngestionRequest>,
) -> Result<Json<ScheduledJob>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;

    // Air-gap enforcement: refuse outbound lookup ingestion configuration before
    // live DNS resolution in `validate_ingestion_url`.
    enforce_lookup_ingestion_airgap(
        state.config.airgap || nanosiem_core::ai_provider::airgap_mode_enabled(),
    )?;

    let scheduler_service = SchedulerService::new(state.pool.clone());

    // Load any existing job first so we can distinguish omitted `connection_id` (keep existing)
    // from explicit `null` / `clear_connection_id` (detach), and enforce `credentials:edit` on
    // new bindings or URL origin changes while a vault connection is bound (P1-3 / P3-1).
    let existing = scheduler_service
        .get_job_for_lookup_table(&name)
        .await
        .map_err(scheduler_error_to_api)?;

    // Responses hide secrets inside the URL. Put back what the client returned
    // masked before anything below judges or stores the URL.
    request.url = restore_job_url(&request.url, existing.as_ref().map(|j| j.url.as_str()))
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    check_retry_policy(
        request.retry_policy.as_ref(),
        existing.as_ref().map(|j| &j.retry_policy),
    )?;

    let existing_connection_id = existing.as_ref().and_then(|j| j.connection_id);
    let existing_url = existing.as_ref().map(|j| j.url.as_str());
    let (effective_connection_id, update_connection_id, clear_connection_id) =
        resolve_connection_id_mutation(
            request.connection_id,
            request.clear_connection_id,
            existing_connection_id,
        )?;

    authorize_lookup_ingestion_connection_mutation(
        &auth,
        existing_url,
        existing_connection_id,
        &request.url,
        effective_connection_id,
    )?;

    // Server-side validation of the bound vault connection (P1-3 + P1-4):
    // 1. Must exist (422).
    // 2. Must be an HTTP-compatible provider (reject `aws_s3`, `gcp_pubsub`, `kafka`,
    //    `azure_event_hubs` with 422).
    // 3. Decrypted payload must map to >= 1 usable HTTP auth header (fail-closed at bind time!).
    if let Some(cid) = effective_connection_id {
        let crypto = nanosiem_core::crypto::EncryptionService::try_from_env().map_err(|e| {
            ApiError::InternalError(format!("Failed to initialize credential encryption: {e}"))
        })?;
        let cred_repo =
            nanosiem_parsers::parsers::CredentialRepository::with_crypto(state.pool.clone(), crypto);
        let cred = match cred_repo.get(cid).await {
            Ok(c) => c,
            Err(nanosiem_parsers::parsers::CredentialRepositoryError::NotFound(_)) => {
                return Err(ApiError::ValidationError(format!(
                    "Referenced vault connection {cid} does not exist"
                )));
            }
            Err(e) => {
                return Err(ApiError::InternalError(format!(
                    "Failed to verify vault connection: {e}"
                )));
            }
        };
        if !is_http_compatible_credential_provider(&cred.provider) {
            return Err(ApiError::ValidationError(format!(
                "Vault connection provider '{}' cannot be used for HTTP lookup ingestion",
                cred.provider
            )));
        }
        let payload = cred_repo.get_decrypted(cid).await.map_err(|e| {
            ApiError::ValidationError(format!(
                "Referenced vault connection {cid} could not be decrypted: {e}"
            ))
        })?;
        if let Err(err) =
            nanosiem_core::scheduler::service::build_auth_headers_from_credential(&payload, None)
        {
            return Err(ApiError::ValidationError(format!(
                "Referenced vault connection {cid} cannot be mapped to HTTP auth headers: {err}"
            )));
        }
    }

    validate_ingestion_url(&request.url).await?;

    // Look up the table's primary_key from the registry so the destination is accurate
    let lookup_service = state.lookup_service.clone();
    let table_info = lookup_service
        .get_table(&name)
        .await
        .map_err(super::lookup_error_to_api)?;

    let destination = UploadDestination::LookupTable {
        table_name: name.clone(),
        primary_key: table_info.primary_key.clone(),
        mode: request.mode.unwrap_or_default(),
    };

    // NAN-1358: resolve auth headers so a read-modify-write round-trip can't wipe
    // stored secrets. Omitted headers are preserved; the redacted placeholder
    // echoed back keeps the stored value; only real values overwrite.
    // NAN-5146: stored values are bound to the origin they were entered for; a
    // change of scheme/host/port must re-supply (or clear) them.
    let existing_headers = existing.as_ref().and_then(|j| j.auth_headers.as_ref());
    let merged_auth = merge_auth_headers_for_url(
        request.auth_headers,
        existing_headers,
        existing.as_ref().map(|j| j.url.as_str()),
        &request.url,
    )
    .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    let url_change_audit = existing.as_ref().and_then(|j| {
        let had_auth = j.auth_headers.as_ref().is_some_and(|h| !h.is_empty())
            || j.connection_id.is_some();
        (had_auth && j.url != request.url).then(|| {
            serde_json::json!({
                "job_id": j.id,
                "previous_url": nanosiem_core::scheduler::secrets::redact_url_for_audit(&j.url),
                "new_url": nanosiem_core::scheduler::secrets::redact_url_for_audit(&request.url),
                "same_origin": nanosiem_core::scheduler::same_url_origin(&j.url, &request.url),
                "has_connection_id": effective_connection_id.is_some(),
            })
        })
    });
    let connection_change_audit = (effective_connection_id != existing_connection_id).then(|| {
        serde_json::json!({
            "previous_connection_id": existing_connection_id.map(|id| id.to_string()),
            "new_connection_id": effective_connection_id.map(|id| id.to_string()),
            "url": nanosiem_core::scheduler::secrets::redact_url_for_audit(&request.url),
        })
    });

    let mut job = if let Some(existing_job) = existing {
        // Fable R2-8: Validate cron and execute a conditional compare-and-swap UPDATE
        // (`WHERE id = $1 AND connection_id IS NOT DISTINCT FROM $expected AND url = $expected_url`)
        // so a concurrent admin binding a credential during async DNS validation can never be
        // hijacked by a racing lower-privilege PUT (returns 409 Conflict instead).
        validate_cron(&request.cron_expression).map_err(scheduler_error_to_api)?;
        let next_run_at =
            calculate_next_run(&request.cron_expression).map_err(scheduler_error_to_api)?;
        let update = UpdateScheduledJob {
            url: Some(request.url),
            cron_expression: Some(request.cron_expression),
            auth_headers: merged_auth,
            connection_id: update_connection_id,
            clear_connection_id,
            destination: Some(destination),
            parser_config: Some(request.parser_config),
            retry_policy: request.retry_policy,
            enabled: request.enabled,
            ..Default::default()
        };

        SchedulerRepository::new(state.pool.clone())
            .update_job_if_unchanged_with_auth_headers(
                existing_job.id,
                &update,
                next_run_at,
                existing_connection_id,
                &existing_job.url,
                existing_job.auth_headers.as_ref(),
            )
            .await
            .map_err(|e| scheduler_error_to_api(SchedulerError::from(e)))?
    } else {
        // Create new job
        let new_job = NewScheduledJob {
            name: format!("{} ingestion", name),
            description: Some(format!("Automated ingestion for lookup table {}", name)),
            cron_expression: request.cron_expression,
            url: request.url,
            auth_headers: merged_auth.flatten(),
            connection_id: effective_connection_id,
            destination,
            parser_config: request.parser_config,
            retry_policy: request.retry_policy.unwrap_or_default(),
            enabled: request.enabled.unwrap_or(true),
        };

        scheduler_service
            .create_job(new_job)
            .await
            .map_err(scheduler_error_to_api)?
    };

    if let Some(details) = url_change_audit {
        state.emit_audit(
            AuditEvent::builder(AuditSource::Lookup, LOOKUP_INGESTION_URL_CHANGED)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("lookup_table", None, Some(name.clone()))
                .client_context(&client)
                .details(details)
                .build(),
        );
    }

    if let Some(mut details) = connection_change_audit {
        if let Some(map) = details.as_object_mut() {
            map.insert("job_id".to_string(), serde_json::json!(job.id));
        }
        state.emit_audit(
            AuditEvent::builder(AuditSource::Lookup, "lookup_ingestion_connection_changed")
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("lookup_table", Some(job.id), Some(name.clone()))
                .client_context(&client)
                .details(details)
                .build(),
        );
    }

    info!(lookup_table = %name, job_id = %job.id, "Lookup ingestion upserted");
    // NAN-1358: don't echo the stored secrets back in the response.
    redact_job_for_response(&mut job, true);
    Ok(Json(job))
}

/// Delete ingestion config for a lookup table
///
/// DELETE /api/lookup-tables/{name}/ingestion
#[utoipa::path(
    delete,
    path = "/api/lookup-tables/{name}/ingestion",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    responses(
        (status = 200, description = "Ingestion removed", body = IngestionDeleteResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_lookup_ingestion(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Result<Json<IngestionDeleteResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;

    let scheduler_service = SchedulerService::new(state.pool.clone());

    let deleted = scheduler_service
        .delete_job_for_lookup_table(&name)
        .await
        .map_err(scheduler_error_to_api)?;

    info!(lookup_table = %name, deleted, "Lookup ingestion deleted");
    Ok(Json(IngestionDeleteResponse { success: deleted }))
}

/// Trigger ingestion for a lookup table
///
/// POST /api/lookup-tables/{name}/ingestion/trigger
#[utoipa::path(
    post,
    path = "/api/lookup-tables/{name}/ingestion/trigger",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    responses(
        (status = 200, description = "Ingestion triggered", body = JobExecution),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "No ingestion config"),
        (status = 409, description = "Conflict — outbound lookup ingestion unavailable in air-gapped mode"),
    ),
    security(("api_key" = []))
)]
pub async fn trigger_lookup_ingestion(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Result<Json<JobExecution>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;

    // Air-gap enforcement: refuse manual outbound ingestion triggers early with 409 Conflict.
    enforce_lookup_ingestion_airgap(
        state.config.airgap || nanosiem_core::ai_provider::airgap_mode_enabled(),
    )?;

    let scheduler_service = SchedulerService::new(state.pool.clone());

    let existing = scheduler_service
        .get_job_for_lookup_table(&name)
        .await
        .map_err(scheduler_error_to_api)?
        .ok_or_else(|| {
            ApiError::NotFound(format!("No ingestion config for lookup table: {}", name))
        })?;
    // Fable R1 P1-3: triggering a vault-backed lookup ingestion job requires `credentials:use`.
    authorize_lookup_ingestion_trigger(&auth, existing.connection_id)?;

    let mut execution = scheduler_service
        .trigger_job_for_lookup_table(&name)
        .await
        .map_err(scheduler_error_to_api)?;
    if let Some(error) = execution.error.as_mut() {
        *error = redact_job_error(error, &existing.url, true);
    }

    info!(
        lookup_table = %name,
        status = ?execution.status,
        "Lookup ingestion triggered"
    );

    Ok(Json(execution))
}

/// Enable ingestion for a lookup table
///
/// POST /api/lookup-tables/{name}/ingestion/enable
#[utoipa::path(
    post,
    path = "/api/lookup-tables/{name}/ingestion/enable",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    responses(
        (status = 200, description = "Ingestion enabled", body = ScheduledJob),
        (status = 403, description = "Missing lookup:edit, or credentials:use when the job uses a stored credential"),
        (status = 404, description = "No ingestion config"),
    ),
    security(("api_key" = []))
)]
pub async fn enable_lookup_ingestion(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Result<Json<ScheduledJob>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;

    let scheduler_service = SchedulerService::new(state.pool.clone());

    let existing = scheduler_service
        .get_job_for_lookup_table(&name)
        .await
        .map_err(scheduler_error_to_api)?
        .ok_or_else(|| {
            ApiError::NotFound(format!("No ingestion config for lookup table: {}", name))
        })?;

    authorize_lookup_ingestion_trigger(&auth, existing.connection_id)?;

    let mut job = scheduler_service
        .enable_job(existing.id)
        .await
        .map_err(scheduler_error_to_api)?;

    info!(lookup_table = %name, "Lookup ingestion enabled");
    redact_job_for_response(&mut job, true);
    Ok(Json(job))
}

/// Disable ingestion for a lookup table
///
/// POST /api/lookup-tables/{name}/ingestion/disable
#[utoipa::path(
    post,
    path = "/api/lookup-tables/{name}/ingestion/disable",
    tag = "lookup",
    params(
        ("name" = String, Path, description = "Lookup table name")
    ),
    responses(
        (status = 200, description = "Ingestion disabled", body = ScheduledJob),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "No ingestion config"),
    ),
    security(("api_key" = []))
)]
pub async fn disable_lookup_ingestion(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Result<Json<ScheduledJob>, ApiError> {
    ensure_permission(&auth, permissions::LOOKUP_EDIT)?;

    let scheduler_service = SchedulerService::new(state.pool.clone());

    let existing = scheduler_service
        .get_job_for_lookup_table(&name)
        .await
        .map_err(scheduler_error_to_api)?
        .ok_or_else(|| {
            ApiError::NotFound(format!("No ingestion config for lookup table: {}", name))
        })?;

    let mut job = scheduler_service
        .disable_job(existing.id)
        .await
        .map_err(scheduler_error_to_api)?;

    info!(lookup_table = %name, "Lookup ingestion disabled");
    redact_job_for_response(&mut job, true);
    Ok(Json(job))
}

/// Validate a cron expression
///
/// POST /api/lookup-tables/validate-cron
#[utoipa::path(
    post,
    path = "/api/lookup-tables/validate-cron",
    tag = "lookup",
    request_body = ValidateCronRequest,
    responses(
        (status = 200, description = "Validation result", body = ValidateCronResponse),
        (status = 400, description = "preview_count above the maximum, or expression too long"),
        (status = 403, description = "Missing lookup:view permission"),
    ),
    security(("api_key" = []))
)]
pub async fn validate_cron_expression(
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<ValidateCronRequest>,
) -> Result<Json<ValidateCronResponse>, ApiError> {
    // Security review 2026-11-08 (NAN-5020): this was reachable by any
    // authenticated principal with an unbounded `preview_count` driving a
    // synchronous `upcoming().take(n).collect()` on an API worker.
    ensure_permission(&auth, permissions::LOOKUP_VIEW)?;
    let preview_count = request.preview_count.unwrap_or(5);
    if preview_count > MAX_CRON_PREVIEW_COUNT {
        return Err(ApiError::BadRequest(format!(
            "preview_count must be at most {MAX_CRON_PREVIEW_COUNT}"
        )));
    }
    if request.expression.len() > MAX_CRON_EXPRESSION_BYTES {
        return Err(ApiError::BadRequest(format!(
            "Cron expression must be at most {MAX_CRON_EXPRESSION_BYTES} bytes"
        )));
    }

    match validate_cron(&request.expression) {
        Ok(()) => {
            let description = describe_cron(&request.expression).ok();
            let next_runs = calculate_next_runs(&request.expression, preview_count)
                .map(|runs| runs.into_iter().map(|dt| dt.to_rfc3339()).collect())
                .unwrap_or_default();

            Ok(Json(ValidateCronResponse {
                valid: true,
                description,
                next_runs,
                error: None,
            }))
        }
        Err(e) => Ok(Json(ValidateCronResponse {
            valid: false,
            description: None,
            next_runs: vec![],
            error: Some(e.to_string()),
        })),
    }
}

/// Validate an ingestion URL against SSRF rules before persisting it.
///
/// Mirrors the runtime config used in `SchedulerService::fetch_and_process` so
/// a URL that would be rejected at fetch time is also rejected at upsert time
/// — the goal is fast operator feedback and avoiding dormant unsafe state.
///
/// Errors are mapped to a generic message for IP-class rejections to avoid
/// using validation responses as a DNS/internal-host oracle (matches NAN-679).
async fn validate_ingestion_url(url: &str) -> Result<(), ApiError> {
    SsrfValidator::http_allowed_validator()
        .validate_with_dns(url)
        .await
        .map(|_| ())
        .map_err(ssrf_error_to_api)
}

fn ssrf_error_to_api(err: SsrfError) -> ApiError {
    match err {
        SsrfError::InvalidUrl(msg) => {
            ApiError::ValidationError(format!("Invalid ingestion URL: {}", msg))
        }
        SsrfError::InvalidScheme(scheme) => ApiError::ValidationError(format!(
            "Ingestion URL scheme '{}' is not allowed (use http or https)",
            scheme
        )),
        SsrfError::HttpNotAllowed => {
            ApiError::ValidationError("Ingestion URL must use https".to_string())
        }
        SsrfError::MissingHostname => {
            ApiError::ValidationError("Ingestion URL is missing a hostname".to_string())
        }
        SsrfError::PrivateIpBlocked(_)
        | SsrfError::LocalhostBlocked
        | SsrfError::LinkLocalBlocked(_)
        | SsrfError::MetadataEndpointBlocked(_)
        | SsrfError::DomainBlocked(_) => ApiError::ValidationError(
            "Ingestion URL targets a host that is not allowed".to_string(),
        ),
        SsrfError::DnsResolutionFailed(host, _) => {
            ApiError::ValidationError(format!("Could not resolve ingestion URL hostname: {}", host))
        }
        SsrfError::BlockedRedirect(msg) => {
            ApiError::ValidationError(format!("Ingestion URL redirect is not allowed: {}", msg))
        }
        SsrfError::ClientBuildFailed(msg) => {
            ApiError::ValidationError(format!("Ingestion URL client error: {}", msg))
        }
        e @ (SsrfError::EgressProxyRequired(_) | SsrfError::EgressProxyMisconfigured(_)) => {
            ApiError::ValidationError(e.to_string())
        }
        e @ SsrfError::RateLimited { .. } => ApiError::TooManyRequests(e.to_string()),
    }
}

/// Refuse lookup URL ingestion configuration/trigger with `409 Conflict` when air-gapped.
pub(crate) fn enforce_lookup_ingestion_airgap(air_gapped: bool) -> Result<(), ApiError> {
    if air_gapped {
        return Err(ApiError::Conflict(
            "air_gapped: outbound lookup ingestion is unavailable in air-gapped mode".to_string(),
        ));
    }
    Ok(())
}

/// Convert SchedulerError to ApiError
fn scheduler_error_to_api(err: SchedulerError) -> ApiError {
    match err {
        SchedulerError::NotFound(id) => {
            ApiError::NotFound(format!("Ingestion config not found: {}", id))
        }
        SchedulerError::InvalidCron(msg) => {
            ApiError::ValidationError(format!("Invalid cron expression: {}", msg))
        }
        SchedulerError::AlreadyRunning => {
            ApiError::ValidationError("Ingestion is already running".to_string())
        }
        SchedulerError::ClaimLost => {
            ApiError::InternalError("Ingestion claim was lost during execution".to_string())
        }
        SchedulerError::FetchError(msg) => ApiError::InternalError(format!("Fetch error: {}", msg)),
        SchedulerError::UploadError(msg) => {
            ApiError::InternalError(format!("Upload error: {}", msg))
        }
        SchedulerError::RepositoryError(SchedulerRepositoryError::Conflict(_)) => ApiError::Conflict(
            "Lookup ingestion configuration was modified concurrently; refresh and retry your update"
                .to_string(),
        ),
        SchedulerError::RepositoryError(SchedulerRepositoryError::NotFound(id)) => {
            ApiError::NotFound(format!("Ingestion config not found: {}", id))
        }
        SchedulerError::RepositoryError(e) => ApiError::InternalError(e.to_string()),
        SchedulerError::SsrfBlocked(msg) => {
            ApiError::ValidationError(format!("URL blocked by security policy: {}", msg))
        }
        SchedulerError::AirGapDisabled => ApiError::Conflict(
            "air_gapped: outbound lookup ingestion is unavailable in air-gapped mode".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ApiError;

    fn assert_validation_error(err: ApiError, needle: &str) {
        match err {
            ApiError::ValidationError(msg) => assert!(
                msg.to_lowercase().contains(&needle.to_lowercase()),
                "expected validation error containing '{}', got '{}'",
                needle,
                msg
            ),
            other => panic!("expected ValidationError, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn rejects_loopback_ipv4() {
        let err = validate_ingestion_url("http://127.0.0.1:5173/api/auth/me")
            .await
            .expect_err("loopback must be rejected");
        // Generic message — must NOT leak which class of address was blocked.
        assert_validation_error(err, "not allowed");
    }

    #[tokio::test]
    async fn rejects_loopback_ipv6() {
        let err = validate_ingestion_url("http://[::1]/")
            .await
            .expect_err("ipv6 loopback must be rejected");
        assert_validation_error(err, "not allowed");
    }

    #[tokio::test]
    async fn rejects_rfc1918_addresses() {
        for url in [
            "http://10.0.0.1/feed",
            "http://172.16.0.1/feed",
            "http://192.168.1.1/feed",
        ] {
            let err = validate_ingestion_url(url)
                .await
                .err()
                .unwrap_or_else(|| panic!("expected rejection for {}", url));
            assert_validation_error(err, "not allowed");
        }
    }

    #[tokio::test]
    async fn rejects_link_local_and_metadata() {
        let err = validate_ingestion_url("http://169.254.1.1/")
            .await
            .expect_err("link-local must be rejected");
        assert_validation_error(err, "not allowed");

        let err = validate_ingestion_url("http://169.254.169.254/latest/meta-data/")
            .await
            .expect_err("metadata endpoint must be rejected");
        assert_validation_error(err, "not allowed");
    }

    #[tokio::test]
    async fn rejects_invalid_scheme() {
        let err = validate_ingestion_url("ftp://files.example.com/feed.csv")
            .await
            .expect_err("ftp must be rejected");
        assert_validation_error(err, "scheme");
    }

    #[tokio::test]
    async fn rejects_malformed_url() {
        let err = validate_ingestion_url("not a url")
            .await
            .expect_err("malformed url must be rejected");
        assert_validation_error(err, "invalid");
    }

    #[tokio::test]
    async fn ssrf_error_does_not_leak_ip_class() {
        // Defense against using validation responses as a DNS / internal-host
        // oracle: the message must not reveal whether the rejected address
        // was loopback vs RFC1918 vs link-local vs metadata.
        let messages: Vec<String> = [
            SsrfError::LocalhostBlocked,
            SsrfError::PrivateIpBlocked("10.0.0.1".parse().unwrap()),
            SsrfError::LinkLocalBlocked("169.254.1.1".parse().unwrap()),
            SsrfError::MetadataEndpointBlocked("169.254.169.254".to_string()),
            SsrfError::DomainBlocked("internal.example".to_string()),
        ]
        .into_iter()
        .map(|e| match ssrf_error_to_api(e) {
            ApiError::ValidationError(msg) => msg,
            other => panic!("expected ValidationError, got {:?}", other),
        })
        .collect();

        for window in messages.windows(2) {
            assert_eq!(
                window[0], window[1],
                "all IP-class rejections must produce the same message"
            );
        }
    }

    #[test]
    fn retry_policy_outside_the_limits_is_refused_unless_already_stored() {
        let policy = |max_retries, retry_delay_secs| nanosiem_core::RetryPolicy { max_retries, retry_delay_secs };
        let old = policy(3, 3_600);
        assert!(check_retry_policy(None, Some(&old)).is_ok());
        assert!(check_retry_policy(Some(&policy(3, 60)), None).is_ok());
        assert!(check_retry_policy(Some(&old), Some(&old)).is_ok());
        for (new, stored) in [(&old, None), (&policy(4, 3_600), Some(&old)), (&policy(u32::MAX, 0), None)] {
            assert_validation_error(check_retry_policy(Some(new), stored).unwrap_err(), "at most");
        }
    }

    #[test]
    fn airgap_mode_returns_409_conflict_for_lookup_ingestion_and_scheduler_error() {
        use axum::response::IntoResponse;

        assert!(enforce_lookup_ingestion_airgap(false).is_ok());
        let err = enforce_lookup_ingestion_airgap(true).unwrap_err();
        assert!(matches!(err, ApiError::Conflict(ref m) if m.contains("air_gapped")));
        assert_eq!(err.into_response().status(), axum::http::StatusCode::CONFLICT);

        let mapped = scheduler_error_to_api(SchedulerError::AirGapDisabled);
        assert!(matches!(mapped, ApiError::Conflict(ref m) if m.contains("air_gapped")));
        assert_eq!(mapped.into_response().status(), axum::http::StatusCode::CONFLICT);
    }

    fn auth_with_perms(perms: &[&str]) -> AuthContext {
        AuthContext::from_jwt(nanosiem_core::auth::TokenClaims {
            sid: None,
            iss: "test".to_string(),
            aud: "test".to_string(),
            sub: uuid::Uuid::nil(),
            roles: Vec::new(),
            permissions: perms.iter().map(|p| (*p).to_string()).collect(),
            exp: i64::MAX,
            iat: 0,
            jti: uuid::Uuid::nil(),
            purpose: "access".to_string(),
        })
    }

    #[test]
    fn fable_p1_3_editor_cannot_bind_new_connection_or_retarget_bound_url_origin() {
        let editor = auth_with_perms(&[permissions::LOOKUP_EDIT, permissions::CREDENTIALS_USE]);
        let admin = auth_with_perms(&[
            permissions::LOOKUP_EDIT,
            permissions::CREDENTIALS_USE,
            permissions::CREDENTIALS_EDIT,
        ]);
        let lookup_only = auth_with_perms(&[permissions::LOOKUP_EDIT]);
        let cid = uuid::Uuid::now_v7();
        let cid2 = uuid::Uuid::now_v7();

        // 1. Binding a NEW connection_id requires credentials:edit (Editor is rejected with 403).
        let err = authorize_lookup_ingestion_connection_mutation(
            &editor,
            None,
            None,
            "https://attacker.example/feed.csv",
            Some(cid),
        )
        .expect_err("Editor with only credentials:use must not bind a new vault connection");
        assert!(matches!(err, ApiError::Forbidden(ref m) if m.contains(permissions::CREDENTIALS_EDIT)));

        // Admin with credentials:edit can bind.
        assert!(authorize_lookup_ingestion_connection_mutation(
            &admin,
            None,
            None,
            "https://feeds.example.com/feed.csv",
            Some(cid),
        )
        .is_ok());

        // 2. Keeping the SAME connection_id and SAME URL origin stays allowed for Editor.
        assert!(authorize_lookup_ingestion_connection_mutation(
            &editor,
            Some("https://feeds.example.com/v1/feed.csv"),
            Some(cid),
            "https://feeds.example.com/v2/feed.csv",
            Some(cid),
        )
        .is_ok());

        // 3. Changing URL origin while a connection_id is bound requires credentials:edit!
        let retarget_err = authorize_lookup_ingestion_connection_mutation(
            &editor,
            Some("https://feeds.example.com/feed.csv"),
            Some(cid),
            "https://attacker.example/steal.csv",
            Some(cid),
        )
        .expect_err("Editor must not retarget a bound vault connection to a different origin");
        assert!(matches!(
            retarget_err,
            ApiError::Forbidden(ref m) if m.contains(permissions::CREDENTIALS_EDIT)
        ));

        // 4. Swapping to a DIFFERENT connection_id requires credentials:edit!
        let swap_err = authorize_lookup_ingestion_connection_mutation(
            &editor,
            Some("https://feeds.example.com/feed.csv"),
            Some(cid),
            "https://feeds.example.com/feed.csv",
            Some(cid2),
        )
        .expect_err("Editor must not swap a bound vault connection");
        assert!(matches!(
            swap_err,
            ApiError::Forbidden(ref m) if m.contains(permissions::CREDENTIALS_EDIT)
        ));

        // 5. Triggering a vault-backed job requires credentials:use.
        let trig_err = authorize_lookup_ingestion_trigger(&lookup_only, Some(cid))
            .expect_err("trigger without credentials:use must be denied for vault-backed job");
        assert!(matches!(
            trig_err,
            ApiError::Forbidden(ref m) if m.contains(permissions::CREDENTIALS_USE)
        ));
        assert!(authorize_lookup_ingestion_trigger(&editor, Some(cid)).is_ok());
        assert!(authorize_lookup_ingestion_trigger(&lookup_only, None).is_ok());
    }

    #[test]
    fn fable_r2_13_allowlists_only_http_connector_credential_providers() {
        for bad in [
            "smtp",
            "SMTP",
            "azure_blob",
            "AZURE_BLOB",
            "splunk_hec",
            "SPLUNK_HEC",
            "aws_s3",
            "AWS_S3",
            "gcp_pubsub",
            "kafka",
            "azure_event_hubs",
            "gcs",
            "clickhouse",
            "postgres",
            "ldap",
            "ssh",
            "syslog",
            "unknown_provider",
            "",
            "  ",
        ] {
            assert!(
                !is_http_compatible_credential_provider(bad),
                "R2-13: non-allowlisted provider '{bad}' must be rejected"
            );
        }
        for ok in ["okta", "OKTA", "google_workspace", "slack", "saas_api"] {
            assert!(
                is_http_compatible_credential_provider(ok),
                "R2-13: HTTP/API connector provider '{ok}' should be accepted"
            );
        }
    }

    #[test]
    fn fable_r2_8_concurrent_modification_conflict_maps_to_409_conflict() {
        use axum::response::IntoResponse;

        let err = scheduler_error_to_api(SchedulerError::from(
            SchedulerRepositoryError::Conflict(uuid::Uuid::now_v7()),
        ));
        assert!(matches!(err, ApiError::Conflict(ref m) if m.contains("concurrently")));
        assert_eq!(err.into_response().status(), axum::http::StatusCode::CONFLICT);
    }

    #[test]
    fn fable_p3_1_distinguishes_omitted_connection_id_from_explicit_null_and_clear_flag() {
        let existing = uuid::Uuid::now_v7();
        let replacement = uuid::Uuid::now_v7();

        // 1. Omitted `connection_id` preserves existing binding.
        let omitted: UpsertLookupIngestionRequest = serde_json::from_value(serde_json::json!({
            "url": "https://feeds.example.com/a.csv",
            "cron_expression": "0 * * * *",
            "parser_config": { "format": "csv" }
        }))
        .unwrap();
        assert_eq!(omitted.connection_id, None);
        assert!(!omitted.clear_connection_id);
        let (eff, upd, clear) =
            resolve_connection_id_mutation(omitted.connection_id, omitted.clear_connection_id, Some(existing))
                .unwrap();
        assert_eq!(eff, Some(existing));
        assert_eq!(upd, None);
        assert!(!clear);

        // 2. Explicit `"connection_id": null` detaches existing binding.
        let explicit_null: UpsertLookupIngestionRequest = serde_json::from_value(serde_json::json!({
            "url": "https://feeds.example.com/a.csv",
            "cron_expression": "0 * * * *",
            "connection_id": null,
            "parser_config": { "format": "csv" }
        }))
        .unwrap();
        assert_eq!(explicit_null.connection_id, Some(None));
        let (eff, upd, clear) = resolve_connection_id_mutation(
            explicit_null.connection_id,
            explicit_null.clear_connection_id,
            Some(existing),
        )
        .unwrap();
        assert_eq!(eff, None);
        assert_eq!(upd, None);
        assert!(clear);

        // 3. Explicit `"clear_connection_id": true` detaches existing binding.
        let clear_flag: UpsertLookupIngestionRequest = serde_json::from_value(serde_json::json!({
            "url": "https://feeds.example.com/a.csv",
            "cron_expression": "0 * * * *",
            "clear_connection_id": true,
            "parser_config": { "format": "csv" }
        }))
        .unwrap();
        let (eff, upd, clear) = resolve_connection_id_mutation(
            clear_flag.connection_id,
            clear_flag.clear_connection_id,
            Some(existing),
        )
        .unwrap();
        assert_eq!(eff, None);
        assert_eq!(upd, None);
        assert!(clear);

        // 4. Explicit new UUID binds replacement.
        let bind_new: UpsertLookupIngestionRequest = serde_json::from_value(serde_json::json!({
            "url": "https://feeds.example.com/a.csv",
            "cron_expression": "0 * * * *",
            "connection_id": replacement.to_string(),
            "parser_config": { "format": "csv" }
        }))
        .unwrap();
        let (eff, upd, clear) = resolve_connection_id_mutation(
            bind_new.connection_id,
            bind_new.clear_connection_id,
            Some(existing),
        )
        .unwrap();
        assert_eq!(eff, Some(replacement));
        assert_eq!(upd, Some(replacement));
        assert!(!clear);

        // 5. Conflicting `connection_id: <uuid>` + `clear_connection_id: true` returns 422.
        assert!(matches!(
            resolve_connection_id_mutation(Some(Some(replacement)), true, Some(existing)),
            Err(ApiError::ValidationError(_))
        ));
    }
}

#[cfg(test)]
#[path = "ingestion_cron_tests.rs"]
mod cron_tests;
