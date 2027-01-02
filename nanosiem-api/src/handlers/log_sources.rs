// SPDX-License-Identifier: AGPL-3.0-or-later

//! Log Source management endpoint handlers
//!
//! Implements:
//! - GET /api/log-sources - List all log sources
//! - POST /api/log-sources - Create a new log source
//! - GET /api/log-sources/:id - Get a log source by ID
//! - PUT /api/log-sources/:id - Update a log source
//! - DELETE /api/log-sources/:id - Delete a log source
//! - POST /api/log-sources/:id/toggle - Toggle enabled status
//! - POST /api/log-sources/:id/validate - Validate VRL
//! - POST /api/log-sources/:id/deploy - Deploy to Vector
//! - POST /api/log-sources/:id/undeploy - Undeploy from Vector
//! - GET /api/log-sources/:id/deployments - Get deployment history
//! - GET /api/log-sources/:id/health - Get health metrics
//! - GET /api/log-sources/ingestion-history - Get ingestion history for chart
//! - POST /api/log-sources/validate-vrl - Validate VRL code
//! - POST /api/log-sources/test-vrl - Test VRL against sample
//! - POST /api/log-sources/test-vrl-batch - Test VRL against a batch of samples (single compile)
//! - POST /api/log-sources/deploy-all - Deploy all enabled
//! - GET /api/log-sources/delivery-status?generation=N - Re-check a role-split deploy

use super::AuditExt;
use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, LOG_SOURCE_CREATED, LOG_SOURCE_DELETED,
    LOG_SOURCE_DEPLOYED, LOG_SOURCE_DEPLOY_ALL, LOG_SOURCE_OCSF_UNATTESTED_PUBLISH,
    LOG_SOURCE_OCSF_UNATTESTED_SYSTEM_INSTALL,
    LOG_SOURCE_PUBLISHED, LOG_SOURCE_REVERTED,
    LOG_SOURCE_MONITORING_CHANGED, LOG_SOURCE_TOGGLED, LOG_SOURCE_UNDEPLOYED, LOG_SOURCE_UPDATED,
};
use nanosiem_core::health::deleted_sources::{self, SourceRemoval};
use nanosiem_core::system_health::SystemHealthEvent;
use nanosiem_parsers::log_sources::{
    DeletedLogSource, LogSourceServiceError,
    DeploymentResult, IngestionHistoryPoint, LiveTestResult, LogSource, LogSourceDeployment,
    CollectorError, LogSourceHealth, LogSourceVersion, LogSourceWithDraftStatus, NewLogSource,
    ParserTestResult,
    UpdateLogSource, VrlDiagnostic, VrlValidationResult,
};
use nanosiem_parsers::parsers::vector_config_remote_delivery::{
    self as remote_delivery, DeliveryState, GenerationDelivery, GenerationDeliveryStatus,
    IngestHostDelivery,
};
use nanosiem_core::typeid::TypeIdParam;
use super::principal_admission::{principal_key, refused, run_admitted, too_many_requests};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use utoipa::{IntoParams, ToSchema};

use super::log_source_deploy_jobs::{run_deploy_job, DeployAudit, DeployOk, DeployWaitQuery};
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};
use nanosiem_parsers::log_sources::deploy_jobs::{DeployJob, DeployJobKind, DeployPhase};
use std::sync::Arc;

// Permission constants for log sources
const LOG_SOURCES_VIEW: &str = "log_sources:view";
const LOG_SOURCES_CREATE: &str = "log_sources:create";
const LOG_SOURCES_EDIT: &str = "log_sources:edit";
const LOG_SOURCES_DELETE: &str = "log_sources:delete";
const LOG_SOURCES_DEPLOY: &str = "log_sources:deploy";

/// List all log sources
#[utoipa::path(
    get,
    path = "/api/log-sources",
    tag = "log_sources",
    responses(
        (status = 200, description = "List of log sources", body = Vec<LogSource>),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn list_log_sources(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<Vec<LogSource>>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;

    let mut log_sources = state.log_source_service.list(None).await?;
    if auth.is_limited_to_one_tenant() {
        log_sources.iter_mut().for_each(hide_deployment_settings);
    }
    Ok(Json(log_sources))
}

/// Get a log source by ID
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "Log source details", body = LogSource),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<LogSource>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;

    let mut log_source = state.log_source_service.get(*id).await?;
    if auth.is_limited_to_one_tenant() {
        hide_deployment_settings(&mut log_source);
    }
    Ok(Json(log_source))
}

/// NAN-6308: every tenant's events come in through the same log sources. A
/// caller limited to one tenant sees what a source is, not how it is set up:
/// its parser, its routing or the account and network it is in.
fn hide_deployment_settings(source: &mut LogSource) {
    source.description = None;
    source.namespace = "default".to_string();
    source.dispatch_source_config_id = None;
    source.dispatch_source_config_type = None;
    source.parser_vrl.clear();
    source.output_fields = None;
    source.extension_vrl = None;
    source.match_field = None;
    source.match_pattern = None;
    source.match_values = None;
    source.validation_error = None;
    source.sampling_ratio = None;
    source.sampling_exclude_condition = None;
    source.normalize_vrl = None;
    source.source_parser_repository_id = None;
    source.source_parser_path = None;
}

/// Create a new log source
#[utoipa::path(
    post,
    path = "/api/log-sources",
    tag = "log_sources",
    request_body = NewLogSource,
    responses(
        (status = 200, description = "Log source created", body = LogSource),
        (status = 403, description = "Forbidden"),
        (status = 400, description = "Bad request. NAN-5789: a kafka, aws_s3, gcp_pubsub or azure_event_hubs source (drafts included) without an existing source configuration of its own type is refused with code SOURCE_CONFIGURATION_REQUIRED and `details.field_errors` naming `dispatch_source_config_id`", body = crate::error::ErrorResponse),
        (status = 422, description = "Validation failed — invalid timezone (NAN-5839: an IANA name such as America/New_York, or a fixed offset ±HH:MM: whole hours -12:00 to +14:00, or a fractional offset a real zone uses such as +05:30 or -03:30), namespace, source type, or match_field (NAN-2158: match_field names a SQL column and must contain only letters, digits, '_' and '.')"),
    ),
    security(("api_key" = []))
)]
pub async fn create_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<NewLogSource>,
) -> Result<Json<LogSource>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_CREATE)?;

    // Tier enforcement: drafts are exempt (NAN-1920). A feed consumes a
    // data-source slot only once it's a real, non-draft source, so creating a
    // draft never trips the cap; the draft→active transition (deploy) re-checks.
    if request.lifecycle_status.as_deref() != Some("draft") {
        enforce_data_source_limit(&state).await?;
    }

    // NAN-5839: the timezone is validated and normalized by the service
    // (IANA name or fixed offset), for every writer, not only this handler.

    // Validate namespace format
    if !nanosiem_core::namespace::is_valid_namespace(&request.namespace) {
        return Err(ApiError::BadRequest(format!(
            "Invalid namespace format: {}",
            request.namespace
        )));
    }

    let log_source = state.log_source_service.create(request).await?;
    // Round 3 #13: nanostore applies the source's timezone to zone-less timestamps.
    state.spawn_nano_source_timezone_sync();

    state.emit_audit(
        AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "log_source",
                Some(log_source.id),
                Some(log_source.name.clone()),
            )
            .client_context(&client)
            .build(),
    );

    Ok(Json(log_source))
}

/// Enforce the data-source tier cap, counting only real (non-draft) sources.
/// Drafts are exempt (NAN-1920): a feed consumes a slot only once it's active,
/// so this is called at create (for non-draft creates) and at the draft→active
/// deploy transition.
///
/// NAN-2202: the implementation moved to `LogSourceService` so the non-HTTP
/// writers that also create active sources — collector stream provisioning and
/// repository parser import — can run the SAME check. This stays as a thin
/// adapter for `ApiError`; `From<TierError>` maps a cap hit to 403.
async fn enforce_data_source_limit(state: &AppState) -> Result<(), ApiError> {
    Ok(state.log_source_service.enforce_data_source_limit().await?)
}

/// Update a log source
#[utoipa::path(
    put,
    path = "/api/log-sources/{id}",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    request_body = UpdateLogSource,
    responses(
        (status = 200, description = "Log source updated", body = LogSource),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 400, description = "NAN-5789: the update would leave a kafka, aws_s3, gcp_pubsub or azure_event_hubs source without an existing source configuration of its own type, or a live one bound to an undeployed one (code SOURCE_CONFIGURATION_REQUIRED, `details.field_errors` names `dispatch_source_config_id`)", body = crate::error::ErrorResponse),
        (status = 409, description = "expected_updated_at is stale; reload before retrying"),
        (status = 422, description = "Validation failed — invalid timezone (NAN-5839: an IANA name or a fixed offset ±HH:MM, see create), source type, normalize_vrl, or match_field (NAN-2158: match_field names a SQL column and must contain only letters, digits, '_' and '.')"),
    ),
    security(("api_key" = []))
)]
pub async fn update_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<UpdateLogSource>,
) -> Result<Json<LogSource>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_EDIT)?;

    // NAN-5839: a provided timezone is validated and normalized by the service.

    // NAN-5785: judged on the actual transition (the stored state before vs
    // after), so a no-op or repeated update flags and audits nothing, and one
    // request flags at most once (disabling wins over stale alerting off).
    let before = state.log_source_service.get(*id).await?;
    // Mythos f036: a source-restricted editor may neither modify a log source
    // it cannot see nor re-point one it can see at a denied source (name /
    // source_type / match_values). Refused BEFORE the write, as 404.
    ensure_log_source_in_scope(&before, &auth)?;
    ensure_log_source_in_scope(&projected_update(&before, &request), &auth)?;
    let log_source = state.log_source_service.update(*id, request).await?;
    // The pushed token list holds each source's switch and its route.
    if before.enabled != log_source.enabled
        || (&before.name, &before.source_type, &before.match_values)
            != (&log_source.name, &log_source.source_type, &log_source.match_values)
    {
        crate::handlers::ingest_tokens::sync_ingest_tokens_after_source_change(&state).await;
    }
    state.spawn_nano_source_timezone_sync();
    let monitoring = monitoring_changes(monitoring_state(&before), monitoring_state(&log_source));
    let removal = deleted_sources::removal_for_transition(
        (before.enabled, before.stale_alert_enabled),
        (log_source.enabled, log_source.stale_alert_enabled),
    );
    let flagged: Vec<uuid::Uuid> = match removal {
        Some(removal) => flag_and_audit_removed_health(&state, &auth, &client, &[log_source.id], removal)
            .await
            .into_iter()
            .map(|event| event.id)
            .collect(),
        None => Vec::new(),
    };
    if monitoring.as_object().is_some_and(|changes| !changes.is_empty()) {
        state
            .emit_audit_durable(
                AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_MONITORING_CHANGED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("log_source", Some(log_source.id), Some(log_source.name.clone()))
                    .client_context(&client)
                    .details(serde_json::json!({
                        "changes": monitoring,
                        "health_alerts_left_open": flagged,
                    }))
                    .build(),
            )
            .await;
    }
    let auto_heal_change = (before.auto_heal_enabled != log_source.auto_heal_enabled).then(|| {
        serde_json::json!({
            "from": before.auto_heal_enabled,
            "to": log_source.auto_heal_enabled,
        })
    });
    let update_event = AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_UPDATED)
        .actor(Some(auth.user_id()), None)
        .api_key(auth.api_key_id, auth.api_key_name.clone())
        .resource(
            "log_source",
            Some(log_source.id),
            Some(log_source.name.clone()),
        )
        .client_context(&client)
        .details(serde_json::json!({
            "monitoring": monitoring,
            "health_alerts_left_open": flagged,
            "auto_heal_enabled": auto_heal_change,
        }))
        .build();
    if before.auto_heal_enabled != log_source.auto_heal_enabled {
        state.emit_audit_durable(update_event).await;
    } else {
        state.emit_audit(update_event);
    }

    Ok(Json(log_source))
}

/// Delete a log source
#[utoipa::path(
    delete,
    path = "/api/log-sources/{id}",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "Log source deleted"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn delete_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<serde_json::Value>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_DELETE)?;

    let id = *id;
    let outcome = delete_and_audit(&state, &auth, &client, vec![id])
        .await?
        .into_iter()
        .find(|(key, _)| *key == id)
        .map(|(_, outcome)| outcome)
        .ok_or_else(|| ApiError::InternalError("the delete recorded no result".to_string()))?;
    outcome?;
    state.spawn_nano_source_timezone_sync();

    Ok(Json(serde_json::json!({"deleted": true})))
}

/// NAN-5678 review: run the deletes AND their `LOG_SOURCE_DELETED` audit in a
/// task registered with graceful shutdown. A client that disconnects (or an
/// edge that times out) drops this handler, never the task: the batch still
/// finishes and every source it deleted is still audited.
async fn delete_and_audit(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    ids: Vec<uuid::Uuid>,
) -> Result<Vec<(uuid::Uuid, Result<(), LogSourceServiceError>)>, ApiError> {
    let (reply, outcome) = tokio::sync::oneshot::channel();
    let task_state = state.clone();
    let auth = auth.clone();
    let client = client.clone();
    let started = state
        .spawn_tracked(async move {
            let is_nanostore = task_state.nano_ocsf.is_some();
            let mut pre_delete_sources: std::collections::HashMap<uuid::Uuid, LogSource> =
                std::collections::HashMap::new();
            let mut scope_denied: Vec<(uuid::Uuid, Result<DeletedLogSource, LogSourceServiceError>)> =
                Vec::new();
            // P2-3 & Round 4 P1: Acquire ONE single-connection batch advisory lock across all
            // requested IDs BEFORE the viewer-scope precheck and hold it through PG delete and
            // ingest cleanup (O(1) PG pool connections even for 500-ID bulk deletes, eliminating
            // both pool exhaustion and pre-lock scope-change TOCTOU).
            let mut batch_lock = None;
            let mut lock_failed: Vec<(uuid::Uuid, Result<DeletedLogSource, LogSourceServiceError>)> =
                Vec::new();
            let ids = if is_nanostore && !ids.is_empty() {
                match crate::handlers::pipeline_sync::acquire_nanostore_pipeline_locks(
                    &task_state.log_source_service,
                    &ids,
                )
                .await
                {
                    Ok(guard) => {
                        batch_lock = Some(guard);
                        ids
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        for id in ids {
                            lock_failed.push((
                                id,
                                Err(LogSourceServiceError::DeploymentFailed(format!(
                                    "failed to acquire NanoStore pipeline lock for delete: {msg}"
                                ))),
                            ));
                        }
                        Vec::new()
                    }
                }
            } else {
                ids
            };
            let ids = if is_nanostore && !ids.is_empty() {
                let viewer_scope = auth.effective_viewer_scope();
                let mut allowed = Vec::with_capacity(ids.len());
                for id in ids {
                    match task_state.log_source_service.get(id).await {
                        Ok(ls) => {
                            if !crate::handlers::parsers_forge::log_source_allowed_for_scope(
                                &ls,
                                &viewer_scope,
                            ) {
                                scope_denied.push((
                                    id,
                                    Err(LogSourceServiceError::RepositoryError(
                                        nanosiem_parsers::log_sources::LogSourceRepositoryError::NotFound(
                                            id.to_string(),
                                        ),
                                    )),
                                ));
                            } else {
                                pre_delete_sources.insert(id, ls);
                                allowed.push(id);
                            }
                        }
                        Err(err) => {
                            // Fail closed (P1-10): never skip viewer-scope enforcement when get() errors.
                            scope_denied.push((id, Err(err)));
                        }
                    }
                }
                allowed
            } else {
                ids
            };
            let mut outcomes = if is_nanostore {
                if ids.is_empty() {
                    Vec::new()
                } else {
                    task_state
                        .log_source_service
                        .delete_many_nanostore(ids)
                        .await
                }
            } else {
                task_state.log_source_service.delete_many(ids).await
            };
            outcomes.extend(lock_failed);
            outcomes.extend(scope_denied);
            // NAN-5760: a tombstone lets SIEM Health set the source's route
            // keys aside, so whether one was recorded (and for which keys) is
            // part of the delete's audit trail.
            let deleted_ids: Vec<uuid::Uuid> =
                outcomes.iter().filter(|(_, r)| r.is_ok()).map(|(id, _)| *id).collect();
            if is_nanostore && !deleted_ids.is_empty() {
                let deleted_sources: Vec<LogSource> = deleted_ids
                    .iter()
                    .filter_map(|id| pre_delete_sources.get(id).cloned())
                    .collect();
                let tenant_id = crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id();
                let ingest_urls =
                    crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(
                        &task_state.pool,
                    )
                    .await;
                let token = crate::handlers::parsers_forge::resolve_internal_control_token();
                crate::handlers::pipeline_sync::cleanup_deleted_nanostore_pipelines(
                    &deleted_sources,
                    &tenant_id,
                    &ingest_urls,
                    token.as_deref(),
                )
                .await;
                let _ = crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_to_ingest(
                    &task_state.pool,
                    &task_state.log_source_service,
                )
                .await;
                task_state.spawn_nano_source_timezone_sync();
            }
            if let Some(guard) = batch_lock {
                guard.release().await;
            }
            if !deleted_ids.is_empty() {
                crate::handlers::ingest_tokens::sync_ingest_tokens_after_source_change(&task_state).await;
            }
            let tombstones =
                nanosiem_core::siem_health::removed_sources::tombstoned_route_keys(&task_state.pool, &deleted_ids)
                    .await
                    .unwrap_or_else(|error| {
                        tracing::warn!(%error, "could not read health tombstones for the delete audit");
                        Default::default()
                    });
            // NAN-5785: a deleted source's live alert is flagged (attributed,
            // left open), never resolved.
            // NAN-5785 review: every audit row of the batch (the flagged
            // alerts' and each delete's) goes into ONE bounded, batched
            // durable write: a 500-source delete costs one outbox insert, not
            // 1,000 serial ones, and an outbox stall cannot hold this task (or
            // shutdown) longer than one timeout.
            let (flagged, mut audits) =
                flag_removed_health(&task_state, &auth, &client, &deleted_ids, SourceRemoval::Deleted).await;
            let flagged_by_source = flagged_alerts_by_source(&flagged);
            for (id, result) in &outcomes {
                if let Ok(deleted) = result {
                    let tombstone = tombstones.get(id).map(Vec::as_slice);
                    let alerts = flagged_by_source.get(id).cloned().unwrap_or_default();
                    audits.push(log_source_deleted_event(&auth, &client, *id, deleted, tombstone, &alerts));
                }
            }
            task_state.emit_batch_audited(audits).await;
            let outcomes = outcomes.into_iter().map(|(id, result)| (id, result.map(|_| ()))).collect();
            let _ = reply.send(outcomes);
        })
        .await;
    if !started {
        return Err(ApiError::ServiceUnavailable("the API is shutting down; retry the delete".to_string()));
    }
    outcome
        .await
        .map_err(|_| ApiError::InternalError("the delete task stopped before it finished".to_string()))
}

/// The `LOG_SOURCE_DELETED` audit event for one deleted source, single or
/// bulk. NAN-5683: it names the source like `log_source_created` /
/// `log_source_updated` do (the row is gone by now, so the name comes from the
/// delete itself); the audit API renders `resource_id` as the `lsrc_` TypeID.
fn log_source_deleted_event(
    auth: &AuthContext,
    client: &ClientContext,
    id: uuid::Uuid,
    deleted: &DeletedLogSource,
    health_tombstone: Option<&[String]>,
    health_alerts_left_open: &[uuid::Uuid],
) -> AuditEvent {
    AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_DELETED)
        .actor(Some(auth.user_id()), None)
        .api_key(auth.api_key_id, auth.api_key_name.clone())
        .resource("log_source", Some(id), Some(deleted.name.clone()))
        .client_context(client)
        .details(serde_json::json!({
            "health_tombstone": {
                "recorded": health_tombstone.is_some(),
                "route_keys": health_tombstone.unwrap_or_default(),
            },
            "health_alerts_left_open": health_alerts_left_open,
        }))
        .build()
}

/// `(enabled, stale_alert_enabled, stale_threshold_minutes)` of a source.
fn monitoring_state(source: &LogSource) -> (bool, bool, i32) {
    (source.enabled, source.stale_alert_enabled, source.stale_threshold_minutes)
}

/// NAN-5785: the monitoring fields an update actually changed, each as
/// `{"from": .., "to": ..}`. Empty when nothing about monitoring changed.
fn monitoring_changes(before: (bool, bool, i32), after: (bool, bool, i32)) -> serde_json::Value {
    let mut changes = serde_json::Map::new();
    if before.0 != after.0 {
        changes.insert("enabled".into(), serde_json::json!({"from": before.0, "to": after.0}));
    }
    if before.1 != after.1 {
        changes.insert("stale_alert_enabled".into(), serde_json::json!({"from": before.1, "to": after.1}));
    }
    if before.2 != after.2 {
        changes.insert("stale_threshold_minutes".into(), serde_json::json!({"from": before.2, "to": after.2}));
    }
    serde_json::Value::Object(changes)
}

/// NAN-5785: flag the active health alerts of removed sources with who removed
/// them (the alerts stay open). Returns the flagged alerts and one
/// `system_health_source_removed` audit event per alert, NOT yet emitted: the
/// caller writes them in one batch with its own audit rows.
async fn flag_removed_health(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    source_ids: &[uuid::Uuid],
    removal: SourceRemoval,
) -> (Vec<SystemHealthEvent>, Vec<AuditEvent>) {
    if source_ids.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let by = deleted_sources::actor_label(&state.pool, Some(auth.user_id()), auth.api_key_name.as_deref()).await;
    let flagged = deleted_sources::flag_removed_source_health(&state.pool, source_ids, removal, &by).await;
    let audits = flagged
        .iter()
        .map(|event| {
            deleted_sources::source_removed_audit(event, removal, &by)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .client_context(client)
                .build()
        })
        .collect();
    (flagged, audits)
}

/// [`flag_removed_health`] for one request's own sources, with its audit rows
/// written at once (one bounded batch). Returns the flagged alerts.
async fn flag_and_audit_removed_health(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    source_ids: &[uuid::Uuid],
    removal: SourceRemoval,
) -> Vec<SystemHealthEvent> {
    let (flagged, audits) = flag_removed_health(state, auth, client, source_ids, removal).await;
    state.emit_batch_audited(audits).await;
    flagged
}

/// The flagged alert ids of each source, for its own audit row.
fn flagged_alerts_by_source(
    flagged: &[SystemHealthEvent],
) -> std::collections::HashMap<uuid::Uuid, Vec<uuid::Uuid>> {
    let mut by_source: std::collections::HashMap<uuid::Uuid, Vec<uuid::Uuid>> = Default::default();
    for event in flagged {
        if let Some(source) = event.resource_id.as_deref().and_then(|id| uuid::Uuid::parse_str(id).ok()) {
            by_source.entry(source).or_default().push(event.id);
        }
    }
    by_source
}

/// Most log sources one bulk delete accepts (NAN-5678).
pub const BULK_DELETE_MAX: usize = 500;

/// Body of `POST /api/log-sources/bulk-delete`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct BulkDeleteLogSourcesRequest {
    /// Log source IDs to delete (at most 500).
    #[schema(value_type = Vec<String>)]
    pub ids: Vec<TypeIdParam>,
}

/// One source's outcome in a bulk delete.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct BulkDeleteItem {
    pub id: String,
    pub deleted: bool,
    /// Why it was not deleted (absent when `deleted`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Response of `POST /api/log-sources/bulk-delete`.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct BulkDeleteLogSourcesResponse {
    pub deleted: usize,
    pub failed: usize,
    pub results: Vec<BulkDeleteItem>,
}

/// Delete several log sources with ONE Vector config render and reload
///
/// NAN-5678: every reload recompiles all deployed parsers, so deleting N
/// sources one call at a time cost N reloads. This deletes them together;
/// results are per source. The work runs to completion even if the client
/// disconnects.
#[utoipa::path(
    post,
    path = "/api/log-sources/bulk-delete",
    tag = "log_sources",
    request_body = BulkDeleteLogSourcesRequest,
    responses(
        (status = 200, description = "Per-source results", body = BulkDeleteLogSourcesResponse),
        (status = 403, description = "Forbidden"),
        (status = 422, description = "Empty or oversized request"),
        (status = 503, description = "The API is shutting down"),
    ),
    security(("api_key" = []))
)]
pub async fn bulk_delete_log_sources(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<BulkDeleteLogSourcesRequest>,
) -> Result<Json<BulkDeleteLogSourcesResponse>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_DELETE)?;
    if request.ids.is_empty() {
        return Err(ApiError::ValidationError("ids must not be empty".to_string()));
    }
    if request.ids.len() > BULK_DELETE_MAX {
        return Err(ApiError::ValidationError(format!(
            "at most {BULK_DELETE_MAX} log sources per bulk delete"
        )));
    }
    let ids: Vec<uuid::Uuid> = request.ids.into_iter().map(TypeIdParam::into_uuid).collect();
    let outcomes = delete_and_audit(&state, &auth, &client, ids).await?;

    let mut results = Vec::with_capacity(outcomes.len());
    for (id, outcome) in outcomes {
        // Through ApiError, so a database failure reads as its sanitized
        // NAN-2266 message (the service logged the real one).
        let error = outcome.err().map(|e| ApiError::from(e).to_string());
        results.push(BulkDeleteItem {
            id: nanosiem_core::typeid::encode(nanosiem_core::typeid::log_source::PREFIX, &id),
            deleted: error.is_none(),
            error,
        });
    }
    let deleted = results.iter().filter(|r| r.deleted).count();
    Ok(Json(BulkDeleteLogSourcesResponse { deleted, failed: results.len() - deleted, results }))
}

/// Toggle request
#[derive(Debug, Deserialize, ToSchema)]
pub struct ToggleRequest {
    pub enabled: bool,
}

/// Toggle a log source's enabled status
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/toggle",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    request_body = ToggleRequest,
    responses(
        (status = 200, description = "Log source toggled", body = LogSource),
        (status = 400, description = "NAN-5789: enabling a kafka, aws_s3, gcp_pubsub or azure_event_hubs source that has no deployed source configuration of its own type (code SOURCE_CONFIGURATION_REQUIRED, `details.field_errors` names `dispatch_source_config_id`)", body = crate::error::ErrorResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn toggle_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Json(request): Json<ToggleRequest>,
) -> Result<Json<LogSource>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_EDIT)?;

    let before = state.log_source_service.get(*id).await?;
    // Mythos f036: toggling a source the caller cannot see (enabling or
    // silencing ingestion of a denied source) is refused before the write.
    ensure_log_source_in_scope(&before, &auth)?;
    let log_source = state
        .log_source_service
        .toggle(*id, request.enabled)
        .await?;
    if before.enabled != log_source.enabled {
        crate::handlers::ingest_tokens::sync_ingest_tokens_after_source_change(&state).await;
    }
    // NAN-5785: only a real enabled -> disabled transition flags.
    let flagged: Vec<uuid::Uuid> = match deleted_sources::removal_for_transition(
        (before.enabled, before.stale_alert_enabled),
        (log_source.enabled, log_source.stale_alert_enabled),
    ) {
        Some(removal) => flag_and_audit_removed_health(&state, &auth, &client, &[log_source.id], removal)
            .await
            .into_iter()
            .map(|event| event.id)
            .collect(),
        None => Vec::new(),
    };

    state.emit_audit_durable(
        AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_TOGGLED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "log_source",
                Some(log_source.id),
                Some(log_source.name.clone()),
            )
            .client_context(&client)
            .details(serde_json::json!({
                "enabled": request.enabled,
                "health_alerts_left_open": flagged,
            }))
            .build(),
    ).await;

    Ok(Json(log_source))
}

/// Validate a log source's VRL
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/validate",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "VRL validation result", body = VrlValidationResult),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn validate_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<VrlValidationResult>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_EDIT)?;

    let result = state.log_source_service.validate_log_source(*id).await?;
    Ok(Json(result))
}

/// Deploy a log source to Vector
///
/// NAN-5132: runs as a background deploy job. `?wait=false` answers 202 with
/// the job (poll its `status_path`); the default waits and answers 200 as
/// before. The deploy finishes or rolls back even if the client disconnects.
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/deploy",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID"),
        DeployWaitQuery,
    ),
    request_body(content = Option<DeployLogSourceRequest>, description = "Optional: OCSF samples or the unattested acknowledgement for a source's first go-live"),
    responses(
        (status = 200, description = "Deployment result (wait=true)", body = DeploymentResult),
        (status = 202, description = "Deploy job accepted (wait=false, or wait=true still running after 270 s)", body = DeployJob),
        (status = 400, description = "NAN-5789 (wait=true): a fetch source with no existing source configuration of its own type is refused before it is enabled (code SOURCE_CONFIGURATION_REQUIRED)", body = crate::error::ErrorResponse),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 409, description = "Log source has unpublished working-copy changes compared to its active version; call POST /api/log-sources/{id}/publish instead", body = crate::error::ErrorResponse),
        (status = 422, description = "No OCSF receipt, sample or acknowledgement for a first go-live, or samples over the limits (checked before any job is created); with wait=true also an OCSF sample that failed in the job"),
    ),
    security(("api_key" = []))
)]
pub async fn deploy_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Query(wait): Query<DeployWaitQuery>,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let request_started = std::time::Instant::now();
    ensure_permission(&auth, LOG_SOURCES_DEPLOY)?;
    let request = DeployLogSourceRequest::from_body(&body)?;

    let id = *id;
    let source = state.log_source_service.get(id).await?;
    let is_nanostore = state.nano_ocsf.is_some();
    if is_nanostore {
        if !crate::handlers::parsers_forge::log_source_allowed_for_scope(
            &source,
            &auth.effective_viewer_scope(),
        ) {
            return Err(ApiError::NotFound("Log source not found".into()));
        }
        crate::handlers::pipeline_sync::ensure_nanostore_supported_source_kind(&source)?;
    }

    // NAN-6432: Check unpublished working-copy edits BEFORE compiling, quota checks, or
    // spawning a deploy job so BOTH `?wait=false` and `?wait=true` fail immediately with
    // `409 Conflict` without creating a junk `deploy_jobs` row (in both nano/spool and
    // ClickHouse/Vector modes). `deploy_nanostore_pipeline_locked` and the Vector deploy
    // closure re-check under lock / before deploy to prevent TOCTOU races.
    let active = state.log_source_service.get_active_version(id).await?;
    if is_nanostore {
        let tenant_id = crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id();
        let ingest_urls =
            crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool)
                .await;
        let token = crate::handlers::parsers_forge::resolve_internal_control_token();
        precheck_deploy_unpublished_changes(
            &source,
            active.as_ref(),
            true,
            Some(&tenant_id),
            &ingest_urls,
            token.as_deref(),
        )
        .await?;
        let identity = crate::handlers::pipeline_sync::resolve_pipeline_identity(&source);
        crate::handlers::pipeline_sync::validate_pipeline_identity_non_privileged(&identity)?;
        let (eff_parser, eff_ext_en, eff_ext_vrl) = match &active {
            Some(v) => (
                v.parser_vrl.clone(),
                v.extension_enabled,
                v.extension_vrl.clone(),
            ),
            None => (
                source.parser_vrl.clone(),
                source.extension_enabled,
                source.extension_vrl.clone(),
            ),
        };
        crate::handlers::pipeline_sync::compile_source_to_nanostore_vrl(
            &eff_parser,
            eff_ext_en,
            eff_ext_vrl.as_deref(),
        )
        .await?;
    } else {
        precheck_deploy_unpublished_changes(&source, active.as_ref(), false, None, &[], None)
            .await?;
    }

    // Tier enforcement at the draft→active transition (NAN-1920): a draft is
    // exempt from the data-source cap, so activating one via deploy is the point
    // it starts consuming a slot. Enforce here so feeds can't be staged past the
    // limit as drafts and then deployed. Non-draft sources were already counted
    // at create, so re-deploying an active source skips the check.
    if source.lifecycle_status == "draft" {
        enforce_data_source_limit(&state).await?;
    }

    let deploy_user_id = auth.user_id();
    let system_install = request.unattested_system_install;
    let gate = nanosiem_parsers::log_sources::OcsfGateInput {
        samples: request.ocsf_sample_logs,
        acknowledge_unattested: request.acknowledge_unattested
            || request.unattested_system_install,
    };
    // NAN-5889 review: database checks only before the job (404, and on a
    // first go-live the no-sample 422); the gate's compile and sample run is
    // the job's first step, so `wait=false` answers at once.
    state.log_source_service.ocsf_deploy_admission(id, &gate).await?;

    let gate_outcome = Arc::new(std::sync::OnceLock::new());
    let audit = DeployAudit {
        action: LOG_SOURCE_DEPLOYED,
        auth: auth.clone(),
        client: client.clone(),
        extra: None,
        late_extra: Some(Arc::clone(&gate_outcome)),
    };
    run_deploy_job(&state, audit, DeployJobKind::Deploy, Some(id), wait.wait, request_started, move |state, progress| async move {
        progress.phase(DeployPhase::Validating);
        // NAN-5079: the full OCSF gate (first go-live only).
        let checked = state.log_source_service.ocsf_deploy_precheck(id, &gate).await?;
        let _ = gate_outcome.set(serde_json::json!({ "ocsf_gate": format!("{:?}", checked.outcome) }));
        if checked.outcome == nanosiem_parsers::log_sources::OcsfGateOutcome::Unattested {
            audit_unattested_go_live(&state, &auth, &client, id, "deploy", system_install);
        }
        // A save between the check and the deploy must not go live unchecked.
        state
            .log_source_service
            .ensure_ocsf_generation_unchanged(id, &checked)
            .await?;
        let result = if state.nano_ocsf.is_some() {
            let tenant_id = crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id();
            let ingest_urls =
                crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool)
                    .await;
            let token = crate::handlers::parsers_forge::resolve_internal_control_token();
            let sync_store =
                crate::handlers::pipeline_sync::ServicePipelineSyncStore::new(&state.log_source_service);
            let expected_updated_at = Some(checked.revision);
            let expected_parser_sha256 = (checked.outcome
                != nanosiem_parsers::log_sources::OcsfGateOutcome::NotRequired)
                .then_some(checked.parser_sha256.as_str());
            let res = crate::handlers::pipeline_sync::deploy_nanostore_pipeline(
                &sync_store,
                id,
                &tenant_id,
                Some(deploy_user_id),
                expected_updated_at,
                expected_parser_sha256,
                &ingest_urls,
                token.as_deref(),
                progress.as_ref(),
            )
            .await?;
            if res.success {
                let _ = crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_to_ingest(
                    &state.pool,
                    &state.log_source_service,
                )
                .await;
            }
            res
        } else {
            // Re-check unpublished edits inside the job to guard against TOCTOU edits
            // arriving between precheck and Vector deployment.
            let current_source = state.log_source_service.get(id).await?;
            let current_active = state.log_source_service.get_active_version(id).await?;
            crate::handlers::pipeline_sync::ensure_no_unpublished_parser_edits(
                &current_source,
                current_active.as_ref(),
                false,
            )?;
            state
                .log_source_service
                .deploy_with_progress(id, progress.as_ref())
                .await?
        };
        crate::handlers::ingest_tokens::sync_ingest_tokens_after_source_change(&state).await;
        if result.success {
            let tenant_id = if state.nano_ocsf.is_some() {
                Some(crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id())
            } else {
                crate::handlers::parsers_forge::try_derive_tenant_id(&auth).ok()
            };
            if let Some(tenant_id) = tenant_id {
                spawn_post_deploy_fast_backparse(&state, id, &tenant_id).await;
            }
        }
        Ok(DeployOk::Result(result))
    })
    .await
}

/// NAN-6432: Pre-job admission check run by `deploy_log_source` BEFORE compiling or
/// spawning a deploy job so BOTH `?wait=false` and `?wait=true` fail immediately with
/// `409 Conflict` without creating a `deploy_jobs` row when the working copy has
/// unpublished edits relative to its active version.
async fn precheck_deploy_unpublished_changes(
    source: &nanosiem_core::LogSource,
    active: Option<&nanosiem_core::LogSourceVersion>,
    is_nanostore: bool,
    tenant_id: Option<&str>,
    ingest_urls: &[String],
    internal_token: Option<&str>,
) -> Result<(), ApiError> {
    crate::handlers::pipeline_sync::ensure_no_unpublished_parser_edits(
        source,
        active,
        is_nanostore,
    )?;
    if is_nanostore {
        if let (Some(v), Some(tenant_id)) = (active, tenant_id) {
            crate::handlers::pipeline_sync::ensure_no_unpublished_live_routing_edits(
                source,
                v,
                tenant_id,
                ingest_urls,
                internal_token,
            )
            .await?;
        }
    }
    Ok(())
}

/// Best-effort non-blocking fast 20-minute back-parse triggered after a manual log-source
/// deploy or publish in nanostore mode so newly edited VRL immediately refreshes recent events.
async fn spawn_post_deploy_fast_backparse(
    state: &AppState,
    log_source_id: uuid::Uuid,
    tenant_id: &str,
) {
    let ingest_urls =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    if ingest_urls.is_empty() {
        return;
    }
    let Ok(source) = state.log_source_service.get(log_source_id).await else {
        return;
    };
    let source_types =
        crate::handlers::backparse_jobs::collect_log_source_backparse_types(&source);
    if source_types.is_empty() {
        return;
    }
    let token = crate::handlers::parsers_forge::resolve_internal_control_token();
    let tenant_id = tenant_id.to_string();
    tokio::spawn(async move {
        let summary = crate::handlers::backparse_jobs::run_fast_recent_backparse(
            &ingest_urls,
            token.as_deref(),
            &tenant_id,
            &source_types,
            crate::handlers::backparse_jobs::DEFAULT_FAST_BACKPARSE_WINDOW_MINS,
            crate::handlers::backparse_jobs::DEFAULT_FAST_BACKPARSE_MAX_ROWS,
        )
        .await;
        if let Some(err) = summary.error.as_deref() {
            tracing::warn!(
                log_source_id = %log_source_id,
                tenant_id = %tenant_id,
                source_types = ?source_types,
                error = %err,
                "Post-deploy fast 20-min backparse encountered error (non-blocking)"
            );
        } else if summary.rows_reparsed > 0 || summary.segments_replaced > 0 {
            tracing::info!(
                log_source_id = %log_source_id,
                tenant_id = %tenant_id,
                source_types = ?source_types,
                rows_reparsed = summary.rows_reparsed,
                rows_reclassified = summary.rows_reclassified,
                segments_replaced = summary.segments_replaced,
                duration_ms = summary.duration_ms,
                "Post-deploy fast 20-min backparse completed"
            );
        }
    });
}

/// Undeploy a log source from Vector
///
/// NAN-5132: a background deploy job; `?wait=` as for deploy.
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/undeploy",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID"),
        DeployWaitQuery,
    ),
    responses(
        (status = 200, description = "Undeployment result (wait=true)", body = DeploymentResult),
        (status = 202, description = "Undeploy job accepted (wait=false, or wait=true still running after 270 s)", body = DeployJob),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn undeploy_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Query(wait): Query<DeployWaitQuery>,
) -> Result<Response, ApiError> {
    let request_started = std::time::Instant::now();
    ensure_permission(&auth, LOG_SOURCES_DEPLOY)?;

    // 404 before a job exists for a source that does not.
    let source = state.log_source_service.get(*id).await?;
    if state.nano_ocsf.is_some() {
        if !crate::handlers::parsers_forge::log_source_allowed_for_scope(
            &source,
            &auth.effective_viewer_scope(),
        ) {
            return Err(ApiError::NotFound("Log source not found".into()));
        }
        crate::handlers::pipeline_sync::ensure_nanostore_supported_source_kind(&source)?;
    }

    let id = *id;
    let flag_auth = auth.clone();
    let flag_client = client.clone();
    let audit = DeployAudit { action: LOG_SOURCE_UNDEPLOYED, auth: auth.clone(), client, extra: None, late_extra: None };
    run_deploy_job(&state, audit, DeployJobKind::Undeploy, Some(id), wait.wait, request_started, move |state, progress| async move {
        let result = if state.nano_ocsf.is_some() {
            let tenant_id = crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id();
            let ingest_urls =
                crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool)
                    .await;
            let token = crate::handlers::parsers_forge::resolve_internal_control_token();
            let sync_store =
                crate::handlers::pipeline_sync::ServicePipelineSyncStore::new(&state.log_source_service);
            let res = crate::handlers::pipeline_sync::undeploy_nanostore_pipeline(
                &sync_store,
                id,
                &tenant_id,
                &ingest_urls,
                token.as_deref(),
                progress.as_ref(),
            )
            .await?;
            if res.success {
                let _ = crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_to_ingest(
                    &state.pool,
                    &state.log_source_service,
                )
                .await;
            }
            res
        } else {
            state
                .log_source_service
                .undeploy_with_progress(id, progress.as_ref())
                .await?
        };
        crate::handlers::ingest_tokens::sync_ingest_tokens_after_source_change(&state).await;
        // NAN-5785: undeploying disables the source; its live stale alert is
        // flagged (attributed, left open) like any other disable. The flag only
        // escalates, so undeploying an already-disabled source sends nothing.
        if result.success {
            flag_and_audit_removed_health(&state, &flag_auth, &flag_client, &[id], SourceRemoval::Disabled).await;
        }
        Ok(DeployOk::Result(result))
    })
    .await
}

/// Get deployment history for a log source
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/deployments",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "Deployment history", body = Vec<LogSourceDeployment>),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_log_source_deployments(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<Vec<LogSourceDeployment>>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;

    let history = state
        .log_source_service
        .get_deployment_history(*id, Some(50))
        .await?;
    Ok(Json(history))
}

/// Get health metrics for a log source
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/health",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "Health metrics", body = LogSourceHealth),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_log_source_health(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<LogSourceHealth>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;

    // NAN-2059: `log_sources:view` authorizes reading the CONFIG; it does not
    // authorize reading the DATA the source ingested. Telemetry here is derived
    // from the logs table, so it carries the caller's effective source scope.
    // A denied source yields no matching rows → a zeroed `NoData` record, the
    // same response an allowed-but-idle source produces. The config row itself
    // stays listable, so this deliberately does NOT 404 (that would be a new
    // existence signal on a resource the caller can already enumerate).
    let scope = auth.effective_viewer_scope();
    if let Some(ref nano) = state.nano_ocsf {
        let log_source = state.log_source_service.get(*id).await?;
        let health = nano
            .for_tenant(auth.explicit_tenant_id())
            .log_source_health(&log_source, &scope, chrono::Utc::now());
        return Ok(Json(health));
    }

    let health = state
        .log_source_service
        .get_health(*id, &scope)
        .await?;
    Ok(Json(health))
}

/// Query params for ingestion history
#[derive(Debug, Deserialize, IntoParams)]
pub struct IngestionHistoryQuery {
    pub hours: Option<i64>,
}

/// Get ingestion history for all log sources (for area chart)
#[utoipa::path(
    get,
    path = "/api/log-sources/ingestion-history",
    tag = "log_sources",
    params(
        IngestionHistoryQuery
    ),
    responses(
        (status = 200, description = "Ingestion history", body = Vec<IngestionHistoryPoint>),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn get_all_ingestion_history(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<IngestionHistoryQuery>,
) -> Result<Json<Vec<IngestionHistoryPoint>>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;

    // NAN-2059: same boundary as per-source health — denied source types are
    // omitted from the per-source ingestion series entirely.
    let scope = auth.effective_viewer_scope();
    if let Some(ref nano) = state.nano_ocsf {
        let hours = params.hours.unwrap_or(24).clamp(1, 24 * 365);
        let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
        let now = chrono::Utc::now();
        let history = nano_ingestion_history(&scoped_nano, hours, now, &scope)
            .await
            .map_err(|e| ApiError::InternalError(e))?;
        return Ok(Json(history));
    }

    let history = state
        .log_source_service
        .get_all_ingestion_history(params.hours, &scope)
        .await?;
    Ok(Json(history))
}

/// NAN-6187: NanoStore ingestion-history helper.
///
/// For `hours == 1` (used by the footer `events/min` readout), `hourly_source_counts`
/// aligns `data_start` to `hour_floor(now) - 1h`, which includes the ENTIRE previous
/// calendar hour plus the elapsed portion of the current hour (60–119 minutes of events,
/// inflating `sum / 60` by up to ~2x — e.g. reporting 243 evt/min when the 24h chart
/// peaked at 170). Using exact rolling `[now - 1h, now]` via `source_activity` matches
/// ClickHouse's `bucket_start >= now() - INTERVAL 1 HOUR` and keeps footer `events/min`
/// mathematically consistent with the 24h chart.
pub(crate) async fn nano_ingestion_history(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    hours: i64,
    now: chrono::DateTime<chrono::Utc>,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<Vec<IngestionHistoryPoint>, String> {
    let hours = hours.clamp(1, 24 * 365);
    if hours == 1 {
        let nano_clone = std::sync::Arc::clone(nano);
        let scope_clone = scope.clone();
        let activity = tokio::task::spawn_blocking(move || {
            nano_clone.source_activity(None, 1, &scope_clone, now)
        })
        .await
        .map_err(|e| format!("source_activity worker failed: {e}"))?;
        let bucket = nanosiem_core::log_sources::health_series::hour_floor(now);
        let mut history: Vec<IngestionHistoryPoint> = activity
            .into_iter()
            .filter(|a| a.events_24h > 0)
            .map(|a| IngestionHistoryPoint {
                source_type: a.route_key,
                timestamp: bucket,
                count: i64::try_from(a.events_24h).unwrap_or(i64::MAX),
            })
            .collect();
        history.sort_by(|a, b| a.source_type.cmp(&b.source_type));
        return Ok(history);
    }

    let (counts, _) = nano
        .hourly_source_counts(None, hours, now, scope)
        .await
        .map_err(|e| e.to_string())?;
    let mut history: Vec<IngestionHistoryPoint> = counts
        .into_iter()
        .map(|c| IngestionHistoryPoint {
            source_type: c.route_key,
            timestamp: c.hour,
            count: c.events,
        })
        .collect();
    history.sort_by(|a, b| {
        a.timestamp
            .cmp(&b.timestamp)
            .then_with(|| a.source_type.cmp(&b.source_type))
    });
    Ok(history)
}

/// Namespace validation request
#[derive(Debug, Deserialize, ToSchema)]
pub struct ValidateNamespaceRequest {
    pub namespace: String,
}

/// Namespace validation response
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct ValidateNamespaceResponse {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Validate a namespace string without creating a log source.
///
/// Returns whether the namespace conforms to the expected format
/// (`default` or `<provider>:<suffix>` where provider is one of
/// aws/gcp/azure/onprem).
#[utoipa::path(
    post,
    path = "/api/log-sources/validate-namespace",
    tag = "log_sources",
    request_body = ValidateNamespaceRequest,
    responses(
        (status = 200, description = "Namespace validation result", body = ValidateNamespaceResponse),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn validate_namespace(
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<ValidateNamespaceRequest>,
) -> Result<Json<ValidateNamespaceResponse>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;

    let valid = nanosiem_core::namespace::is_valid_namespace(&request.namespace);
    let error = if valid {
        None
    } else {
        Some(format!(
            "Invalid namespace format: {}. Expected 'default' or '<provider>:<suffix>' where provider is aws, gcp, azure, or onprem.",
            request.namespace
        ))
    };

    Ok(Json(ValidateNamespaceResponse { valid, error }))
}

/// VRL validation request
#[derive(Debug, Deserialize, ToSchema)]
pub struct ValidateVrlRequest {
    pub vrl_code: String,
}

/// Validate VRL code (without saving)
#[utoipa::path(
    post,
    path = "/api/log-sources/validate-vrl",
    tag = "log_sources",
    request_body = ValidateVrlRequest,
    responses(
        (status = 200, description = "VRL validation result", body = VrlValidationResult),
        (status = 403, description = "Forbidden"),
        (status = 429, description = "Too many parser tests or validations running for this caller or server; retry after Retry-After"),
    ),
    security(("api_key" = []))
)]
pub async fn validate_vrl(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<ValidateVrlRequest>,
) -> Result<Json<VrlValidationResult>, Response> {
    ensure_permission(&auth, LOG_SOURCES_VIEW).map_err(IntoResponse::into_response)?;
    // NAN-5400: a view-only caller's draft compiles only in the bounded
    // parser-test worker, under the same per-principal admission as tests.
    let permit = nanosiem_parsers::parsers::test_sandbox::admit(Some(&principal_key(&auth)))
        .await
        .map_err(refused)?;
    let service = state.log_source_service.clone();
    let vrl_code = request.vrl_code;
    let result = run_admitted(
        permit,
        nanosiem_parsers::parsers::test_sandbox::admitted(async move {
            service.validate_vrl_isolated(&vrl_code).await
        }),
    )
    .await?
    .map_err(parser_test_error)?;
    Ok(Json(result))
}

/// VRL test request
#[derive(Debug, Deserialize, ToSchema)]
pub struct TestVrlRequest {
    pub vrl_code: String,
    pub sample_log: String,
    /// Optional parser extension VRL to chain after `vrl_code` (NAN-874).
    /// When present, the request tests the combined pipeline: parse → extension.
    #[serde(default)]
    pub extension_vrl: Option<String>,
    /// NAN-5079: also validate the output against the embedded OCSF
    /// contract (after VRL ran). The result carries `schema_validation`.
    /// Ignored when the deployment's schema profile is not OCSF.
    #[serde(default)]
    pub validate_ocsf: bool,
    /// NAN-5079: bind a passing OCSF test to this source's STORED parser
    /// generation (only for a caller with `log_sources:edit`; otherwise the
    /// test still runs, unattested). An unsaved buffer is validated but never
    /// attested.
    #[serde(default)]
    #[schema(value_type = Option<String>)]
    pub log_source_id: Option<TypeIdParam>,
    /// Opt-in automatic Rust post-VRL OCSF normalization (`ocsf_derive` + `ocsf_cast` +
    /// `unmapped` spill) applied before OCSF contract validation so minimal custom VRL
    /// parsers can be previewed identically to `nano-spool`'s auto-normalize pass.
    #[serde(default)]
    pub ocsf_auto_normalize: bool,
}

/// Test VRL against a sample log
#[utoipa::path(
    post,
    path = "/api/log-sources/test-vrl",
    tag = "log_sources",
    request_body = TestVrlRequest,
    responses(
        (status = 200, description = "VRL test result", body = ParserTestResult),
        (status = 400, description = "Sample larger than the per-event limit"),
        (status = 403, description = "Forbidden"),
        (status = 429, description = "Too many parser tests running for this caller or server; retry after Retry-After"),
    ),
    security(("api_key" = []))
)]
pub async fn test_vrl(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<TestVrlRequest>,
) -> Result<Json<ParserTestResult>, Response> {
    ensure_permission(&auth, LOG_SOURCES_VIEW).map_err(IntoResponse::into_response)?;
    // Attesting writes the source's receipt, so it needs log_sources:edit. A
    // viewer's test (the Test Lab sends the id for everyone) is still
    // validated, just never attested: refusing it would break read-only use.
    let attest_id = request
        .log_source_id
        .as_ref()
        .filter(|_| auth.has_permission(LOG_SOURCES_EDIT))
        .map(|id| **id);
    check_test_sample(&request.sample_log).map_err(IntoResponse::into_response)?;
    // NAN-5396: the replica's one parser-test admission, per principal,
    // before any validation, compile or query work.
    let permit = nanosiem_parsers::parsers::test_sandbox::admit(Some(&principal_key(&auth)))
        .await
        .map_err(refused)?;

    let service = state.log_source_service.clone();
    let validate_ocsf = request.validate_ocsf;
    let auto_normalize = request.ocsf_auto_normalize;
    let vrl_code = request.vrl_code.clone();
    let extension_vrl = request.extension_vrl.clone();
    let sample_log = request.sample_log.clone();
    let mut result = run_admitted(permit, nanosiem_parsers::parsers::test_sandbox::admitted(async move {
        if validate_ocsf && !auto_normalize {
            service
                .test_vrl_chain_ocsf(&vrl_code, extension_vrl.as_deref(), &sample_log)
                .await
        } else {
            service
                .test_vrl_chain(&vrl_code, extension_vrl.as_deref(), &sample_log)
                .await
        }
    }))
    .await?
    .map_err(parser_test_error)?;

    if auto_normalize {
        apply_auto_normalize_and_ocsf_validation(&mut result, validate_ocsf);
    }

    // NAN-5079: a passing OCSF test of the STORED generation is a receipt.
    // Never attest a stored log_source from an auto-normalized preview since stored log_sources
    // without `ocsf_auto_normalize` would behave differently on deploy.
    if validate_ocsf && !auto_normalize && result.success {
        if let Some(id) = attest_id {
            state
                .log_source_service
                .record_ocsf_test_attestation(
                    id,
                    &request.vrl_code,
                    request.extension_vrl.as_deref(),
                    &request.sample_log,
                )
                .await
                .map_err(|e| ApiError::from(e).into_response())?;
        }
    }
    Ok(Json(result))
}

/// Apply opt-in post-VRL OCSF auto-normalization (and optional OCSF validation)
/// to a single passing `ParserTestResult`, shared by `test_vrl` and `test_vrl_batch`.
fn apply_auto_normalize_and_ocsf_validation(
    result: &mut ParserTestResult,
    validate_ocsf: bool,
) {
    if !result.success {
        return;
    }
    if let Some(output) = result.output.as_mut() {
        ocsf_forge::ocsf_normalize::normalize_ocsf_event_in_place_with_hints(
            output,
            ocsf_forge::OcsfContract::global(),
            ocsf_forge::OcsfNormalizeOptions::all(),
            ocsf_forge::OcsfNormalizeHints {
                vendor_name: Some("Custom"),
                product_name: Some("Custom Parser"),
            },
        );
        result.extracted_field_count = output
            .as_object()
            .map(|m| m.len() as u32)
            .unwrap_or(0);
        if validate_ocsf {
            let validation = nanosiem_parsers::parsers::validate_ocsf_event(output);
            if !validation.valid {
                let summary = validation
                    .errors
                    .iter()
                    .take(5)
                    .map(|error| format!("{}: {}", error.attribute_path, error.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                result.success = false;
                result.error = Some(format!("OCSF validation failed: {summary}"));
            }
            result.schema_validation = Some(validation);
        }
    }
}

/// Maximum number of raw samples accepted by `POST /api/log-sources/test-vrl-batch`.
pub const MAX_TEST_VRL_BATCH_SAMPLES: usize = 20;

/// Maximum combined raw sample bytes across one `POST /api/log-sources/test-vrl-batch` request.
pub const MAX_TEST_VRL_BATCH_TOTAL_BYTES: usize = 8 * 1024 * 1024;

fn validate_test_vrl_batch_samples(samples: &[String]) -> Result<(), ApiError> {
    if samples.is_empty() {
        return Err(ApiError::BadRequest(
            "samples must contain at least 1 event".into(),
        ));
    }
    if samples.len() > MAX_TEST_VRL_BATCH_SAMPLES {
        return Err(ApiError::BadRequest(format!(
            "samples contains {} events; a batch parser test accepts at most {MAX_TEST_VRL_BATCH_SAMPLES} samples",
            samples.len()
        )));
    }
    let mut total_bytes = 0usize;
    for sample in samples {
        check_test_sample(sample)?;
        total_bytes = total_bytes.saturating_add(sample.len());
    }
    if total_bytes > MAX_TEST_VRL_BATCH_TOTAL_BYTES {
        return Err(ApiError::BadRequest(format!(
            "samples total {total_bytes} bytes; a batch parser test accepts at most {MAX_TEST_VRL_BATCH_TOTAL_BYTES} bytes in all"
        )));
    }
    Ok(())
}

/// Request body for single-compile batch VRL testing against up to 20 sample logs.
#[derive(Debug, Deserialize, ToSchema)]
pub struct TestVrlBatchRequest {
    pub vrl_code: String,
    /// Raw sample logs to evaluate in order (1..=20 samples).
    pub samples: Vec<String>,
    /// Optional extension VRL overlay run after `vrl_code`.
    #[serde(default)]
    pub extension_vrl: Option<String>,
    /// Also validate each passing output against the embedded OCSF contract
    /// (ignored when the deployment's schema profile is not OCSF).
    #[serde(default)]
    pub validate_ocsf: bool,
    /// Opt-in automatic Rust post-VRL OCSF normalization (`ocsf_derive` + `ocsf_cast` +
    /// `unmapped` spill) applied before OCSF contract validation so minimal custom VRL
    /// parsers can be previewed identically to `nano-spool`'s auto-normalize pass.
    #[serde(default)]
    pub ocsf_auto_normalize: bool,
}

/// Index-aligned results for `POST /api/log-sources/test-vrl-batch`.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct TestVrlBatchResponse {
    pub results: Vec<ParserTestResult>,
}

/// Test VRL against a batch of sample logs with a single VRL compilation
#[utoipa::path(
    post,
    path = "/api/log-sources/test-vrl-batch",
    tag = "log_sources",
    request_body = TestVrlBatchRequest,
    responses(
        (status = 200, description = "Index-aligned VRL test results for each sample", body = TestVrlBatchResponse),
        (status = 400, description = "Empty samples, more than 20 samples, or sample larger than the size limit"),
        (status = 403, description = "Forbidden"),
        (status = 429, description = "Too many parser tests running for this caller or server; retry after Retry-After"),
    ),
    security(("api_key" = []))
)]
pub async fn test_vrl_batch(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<TestVrlBatchRequest>,
) -> Result<Json<TestVrlBatchResponse>, Response> {
    ensure_permission(&auth, LOG_SOURCES_VIEW).map_err(IntoResponse::into_response)?;
    validate_test_vrl_batch_samples(&request.samples).map_err(IntoResponse::into_response)?;

    // Acquire ONE parser-test admission permit for the entire batch so the VRL
    // parser compiles once across all samples without tripping per-user limits.
    let permit = nanosiem_parsers::parsers::test_sandbox::admit(Some(&principal_key(&auth)))
        .await
        .map_err(refused)?;

    let service = state.log_source_service.clone();
    let validate_ocsf = request.validate_ocsf;
    let auto_normalize = request.ocsf_auto_normalize;
    let vrl_code = request.vrl_code;
    let extension_vrl = request.extension_vrl;
    let samples = request.samples;
    let mut results = run_admitted(
        permit,
        nanosiem_parsers::parsers::test_sandbox::admitted(async move {
            service
                .test_vrl_chain_batch(
                    &vrl_code,
                    extension_vrl.as_deref(),
                    &samples,
                    validate_ocsf && !auto_normalize,
                )
                .await
        }),
    )
    .await?
    .map_err(parser_test_error)?;

    if auto_normalize {
        for result in &mut results {
            apply_auto_normalize_and_ocsf_validation(result, validate_ocsf);
        }
    }

    Ok(Json(TestVrlBatchResponse { results }))
}

/// A parser-test service error: busy workers are a 429 with `Retry-After`
/// (NAN-5234); anything else a 500.
fn parser_test_error(error: LogSourceServiceError) -> Response {
    match error {
        LogSourceServiceError::ParserTestBusy(message) => {
            too_many_requests(message, PARSER_TEST_RETRY_AFTER_SECS)
        }
        other => ApiError::InternalError(format!("Parser test failed: {}", other)).into_response(),
    }
}

/// Maximum events returned by `POST /api/log-sources/test-live` (NAN-6202).
pub const MAX_TEST_VRL_LIVE_LIMIT: usize = 50;

fn clamp_test_vrl_live_limit(limit: Option<usize>) -> usize {
    limit.unwrap_or(10).clamp(1, MAX_TEST_VRL_LIVE_LIMIT)
}

/// Test VRL against real events from NanoStore or ClickHouse
#[derive(Debug, Deserialize, ToSchema)]
pub struct TestVrlLiveRequest {
    /// The new/edited VRL code to test
    pub vrl_code: String,
    /// The currently deployed VRL code (for comparison). If omitted, only the new parse is returned.
    pub current_vrl: Option<String>,
    pub source_type: String,
    /// Number of events to test (default 10, max 50)
    pub limit: Option<usize>,
    /// When true, constrain the fetch to recent events that landed on Base Event
    /// (`class_uid=0`) or carry a truthy/reason `unmapped.parse_fallback` marker (NAN-6202).
    #[serde(default)]
    pub unmatched_only: bool,
}

/// Test VRL against real events
#[utoipa::path(
    post,
    path = "/api/log-sources/test-live",
    tag = "log_sources",
    request_body = TestVrlLiveRequest,
    responses(
        (status = 200, description = "VRL test results comparing current vs new parse", body = Vec<LiveTestResult>),
        (status = 403, description = "Missing log_sources:view or search:execute permission"),
        (status = 429, description = "Too many parser tests running for this caller or server; retry after Retry-After"),
    ),
    security(("api_key" = []))
)]
pub async fn test_vrl_live(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<TestVrlLiveRequest>,
) -> Result<Json<Vec<LiveTestResult>>, Response> {
    test_vrl_live_inner(state, auth, request).await
}

async fn test_vrl_live_inner(
    state: AppState,
    auth: AuthContext,
    request: TestVrlLiveRequest,
) -> Result<Json<Vec<LiveTestResult>>, Response> {
    let api = |e: ApiError| e.into_response();
    ensure_permission(&auth, LOG_SOURCES_VIEW).map_err(api)?;

    // NAN-2058: this returns UNREDACTED raw events in `LiveTestResult.input`,
    // for any caller-supplied `source_type`. It is an alternate raw-log read
    // surface and must be no more permissive than canonical search: same
    // capability (`search:execute`) and same effective source scope, so the
    // audit feed and restricted sources are unreachable here exactly as they
    // are through `/api/search`. Before this, `log_sources:view` alone returned
    // raw `audit` records to a key that `/api/search` 403s.
    //
    // Deliberately NOT raised to `log_sources:edit`: the finding floats that as
    // a "strongly consider", but parity with canonical search is the principled
    // line, and ReadOnly analysts legitimately use the test lab. The disclosure
    // is now exactly what `/api/search` would give the same caller.
    ensure_permission(&auth, nanosiem_core::auth::permissions::SEARCH_EXECUTE).map_err(api)?;
    // NAN-5396: the replica's one parser-test admission, per principal,
    // before any validation, compile or query work.
    let permit = nanosiem_parsers::parsers::test_sandbox::admit(Some(&principal_key(&auth)))
        .await
        .map_err(refused)?;

    let limit = clamp_test_vrl_live_limit(request.limit);
    let unmatched_only = request.unmatched_only;
    let service = state.log_source_service.clone();
    let scope = auth.effective_viewer_scope();
    let nano = state
        .nano_ocsf
        .as_ref()
        .map(|n| n.for_tenant(auth.explicit_tenant_id()));
    let results = run_admitted(permit, nanosiem_parsers::parsers::test_sandbox::admitted(async move {
        if let Some(nano) = nano {
            test_vrl_live_nanostore(
                &nano,
                &service,
                &request.vrl_code,
                request.current_vrl.as_deref(),
                &request.source_type,
                limit,
                unmatched_only,
                &scope,
            )
            .await
        } else {
            service
                .test_vrl_live_filtered(
                    &request.vrl_code,
                    request.current_vrl.as_deref(),
                    &request.source_type,
                    limit,
                    unmatched_only,
                    &scope,
                )
                .await
        }
    }))
    .await?
    .map_err(parser_test_error)?;
    Ok(Json(results))
}

/// Reconstruct a nested JSON object from `unmapped.*` flattened OCSF keys (and/or
/// a nested `unmapped` object) when neither `raw_data` nor `message` is present,
/// preventing double-wrapped `unmapped.unmapped.*` samples during Test Lab runs (`NAN-6201`).
fn unflatten_unmapped_fields(row: &serde_json::Value) -> Option<serde_json::Value> {
    const MAX_NESTING_DEPTH: usize = 16;

    fn insert_dotted(
        target: &mut serde_json::Map<String, serde_json::Value>,
        path: &str,
        value: serde_json::Value,
    ) {
        let parts: Vec<&str> = path.split('.').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() || parts.len() > MAX_NESTING_DEPTH {
            return;
        }
        let mut cursor = target;
        for segment in &parts[..parts.len() - 1] {
            let entry = cursor
                .entry((*segment).to_string())
                .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
            match entry {
                serde_json::Value::Object(map) => cursor = map,
                // Avoid overwriting an existing scalar collision.
                _ => return,
            }
        }
        let leaf = parts[parts.len() - 1];
        cursor.entry(leaf.to_string()).or_insert(value);
    }

    let obj = row.as_object()?;
    let mut out = serde_json::Map::new();

    if let Some(serde_json::Value::Object(unmapped_obj)) = obj.get("unmapped") {
        for (k, v) in unmapped_obj {
            if !v.is_null() {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    for (k, v) in obj {
        if let Some(rest) = k.strip_prefix("unmapped.") {
            if !v.is_null() {
                insert_dotted(&mut out, rest, v.clone());
            }
        }
    }

    if out.is_empty() {
        None
    } else {
        Some(serde_json::Value::Object(out))
    }
}

fn has_meaningful_json_field(row: &serde_json::Value) -> bool {
    match row {
        serde_json::Value::Object(map) => map.values().any(|v| match v {
            serde_json::Value::Null => false,
            serde_json::Value::String(s) => !s.trim().is_empty(),
            serde_json::Value::Array(a) => !a.is_empty(),
            serde_json::Value::Object(m) => !m.is_empty(),
            _ => true,
        }),
        serde_json::Value::String(s) => !s.trim().is_empty(),
        serde_json::Value::Null => false,
        _ => true,
    }
}

fn is_indexed_nanostore_ocsf_row(row: &serde_json::Value) -> bool {
    let Some(map) = row.as_object() else {
        return false;
    };
    if !map.get("class_uid").is_some_and(serde_json::Value::is_number) {
        return false;
    }
    map.contains_key("metadata.log_source")
        || map.contains_key("metadata.version")
        || map.contains_key("source_type")
        || map.contains_key("event_time_ms")
        || map.keys().any(|k| k.starts_with("unmapped."))
}

/// Extract the best raw sample representation from a `nanostore` OCSF event row:
/// prefers `raw_data` (top-level or nested under `event`), then `message`
/// (top-level or under `event`), then reconstructed nested JSON from `unmapped.*`
/// (avoiding double-wrapped OCSF fallback rows), and NEVER serializes an
/// already-indexed NanoStore OCSF row (`class_uid` + `source_type`/`metadata.log_source`)
/// as a raw wire sample (`NAN-6201`).
pub(crate) fn extract_nanostore_sample_text(row: &serde_json::Value) -> Option<String> {
    let pick_str = |val: Option<&serde_json::Value>| -> Option<String> {
        val.and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
    };
    if let Some(raw) = pick_str(row.get("raw_data")) {
        return Some(raw);
    }
    if let Some(raw) = pick_str(row.get("event").and_then(|e| e.get("raw_data"))) {
        return Some(raw);
    }
    if let Some(msg) = pick_str(row.get("message")) {
        return Some(msg);
    }
    if let Some(msg) = pick_str(row.get("event").and_then(|e| e.get("message"))) {
        return Some(msg);
    }
    // Only reconstruct nested vendor JSON from `unmapped.*` on non-indexed rows
    // or `class_uid == 0` AutoOCSF fallback rows; an already-parsed `class_uid > 0`
    // row without `raw_data`/`message` must NOT emit a 1-field overflow fragment (P2-4).
    let allow_unmapped_unflatten = !is_indexed_nanostore_ocsf_row(row)
        || row.get("class_uid").and_then(serde_json::Value::as_u64) == Some(0);
    if allow_unmapped_unflatten {
        if let Some(unmapped) = unflatten_unmapped_fields(row) {
            if let Ok(serialized) = serde_json::to_string(&unmapped) {
                if !serialized.is_empty() {
                    return Some(serialized);
                }
            }
        }
    }
    if is_indexed_nanostore_ocsf_row(row) || !has_meaningful_json_field(row) {
        return None;
    }
    serde_json::to_string(row).ok().filter(|s| !s.is_empty())
}

/// Fetch recent raw sample events across all `route_keys` aliases of a log source
/// using OCSF `metadata.log_source="..." OR ...` from `nano/spool` over the last 24h.
///
/// Explicitly projects `raw_data, message` via `| table raw_data, message` because
/// Gear-1 deliberately omits `raw_data` on bare `SELECT *` queries (`NAN-6201`).
/// Falls back to the full row query only when matching rows exist without `raw_data`
/// or `message` populated.
pub(crate) async fn fetch_nanostore_recent_samples_for_keys(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    route_keys: &[&str],
    limit: usize,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<Vec<String>, LogSourceServiceError> {
    fetch_nanostore_recent_samples_for_keys_filtered(nano, route_keys, limit, false, scope).await
}

/// [`fetch_nanostore_recent_samples_for_keys`] with optional unmatched/fallback filtering (`NAN-6202`).
pub(crate) async fn fetch_nanostore_recent_samples_for_keys_filtered(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    route_keys: &[&str],
    limit: usize,
    unmatched_only: bool,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<Vec<String>, LogSourceServiceError> {
    fetch_nanostore_recent_samples_for_keys_bounded(
        nano,
        route_keys,
        limit.clamp(1, 100),
        unmatched_only,
        unmatched_only,
        scope,
    )
    .await
}

/// Bounded 24h raw-log sample fetcher across `route_keys` (up to `500` rows, `NAN-6207`).
///
/// When `allow_empty` is `true`, returns `Ok(Vec::new())` when 0 matching events exist in the
/// last 24 hours (preventing HTTP 500 on `test-live` and cold-start `/forge/samples` fallback);
/// when `allow_empty` is `false`, preserves `InvalidSourceType("No events found ...")` for
/// callers such as `POST /api/pipelines/{id}/samples` that intentionally map empty to HTTP 404.
pub(crate) async fn fetch_nanostore_recent_samples_for_keys_bounded(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    route_keys: &[&str],
    limit: usize,
    unmatched_only: bool,
    allow_empty: bool,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<Vec<String>, LogSourceServiceError> {
    let limit = limit.clamp(1, 500);
    let base_query = nanostore_samples_query_filtered(route_keys, unmatched_only);
    if base_query.is_empty() {
        // Never an unfiltered read: a blank key would match every source.
        return Err(LogSourceServiceError::InvalidSourceType(
            "metadata.log_source is required to fetch recent samples".to_string(),
        ));
    }
    let raw_query = nanostore_raw_samples_query_filtered(route_keys, unmatched_only);
    let now = chrono::Utc::now();
    let start = now - chrono::Duration::hours(24);
    let make_request = |query: String| nanosiem_core::search::SearchRequest {
        query,
        time_range: nanosiem_core::search::TimeRangeInput::new(start, now),
        limit: Some(limit),
        offset: Some(0),
        include_sql: Some(false),
        skip_histogram: true,
        skip_field_stats: true,
        use_cache: false,
        table_view: false,
        request_id: None,
        async_mode: false,
        priority: None,
        dataset: None,
        deep_scan: None,
    };

    let response = nano
        .execute_search(&make_request(raw_query), scope)
        .await
        .map_err(|e| {
            LogSourceServiceError::InvalidVrl(format!(
                "Failed to fetch recent sample events from nano/spool: {}",
                e
            ))
        })?;

    let mut samples: Vec<String> = response
        .results
        .iter()
        .filter_map(extract_nanostore_sample_text)
        .take(limit)
        .collect();

    // If events exist for this source but none stored `raw_data` or `message`, fall
    // back to the full row query so `extract_nanostore_sample_text` can reconstruct
    // nested JSON from `unmapped.*` (or fall back to the structured row).
    if samples.is_empty() && !response.results.is_empty() {
        let fallback_response = nano
            .execute_search(&make_request(base_query), scope)
            .await
            .map_err(|e| {
                LogSourceServiceError::InvalidVrl(format!(
                    "Failed to fetch recent sample events from nano/spool: {}",
                    e
                ))
            })?;
        samples = fallback_response
            .results
            .iter()
            .filter_map(extract_nanostore_sample_text)
            .take(limit)
            .collect();
    }

    if samples.is_empty() {
        if allow_empty {
            return Ok(Vec::new());
        }
        let label = route_keys
            .iter()
            .map(|k| k.trim())
            .filter(|k| !k.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(LogSourceServiceError::InvalidSourceType(format!(
            "No events found for metadata.log_source '{}' in the last 24 hours",
            label
        )));
    }

    Ok(samples)
}

fn nanostore_sample_clauses(route_keys: &[&str]) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    route_keys
        .iter()
        .map(|k| k.trim())
        .filter(|k| !k.is_empty() && seen.insert(k.to_lowercase()))
        .map(|k| {
            format!(
                "metadata.log_source={}",
                nanosiem_core::query::pretty_print::npl_quoted_literal(k)
            )
        })
        .collect()
}

const NANOSTORE_UNMATCHED_FILTER: &str =
    r#"(class_uid=0 OR (unmapped.parse_fallback=* AND unmapped.parse_fallback!=false AND unmapped.parse_fallback!="0"))"#;

/// The OCSF nPL filter for recent samples of one or more route keys:
/// `metadata.log_source="a" OR metadata.log_source="b"`. Empty and duplicate
/// keys are dropped; values are quoted via canonical `npl_quoted_literal` so
/// quotes, pipes, and OR operators cannot break out of the literal (`NAN-6201`).
pub(crate) fn nanostore_samples_query(route_keys: &[&str]) -> String {
    nanostore_samples_query_filtered(route_keys, false)
}

/// [`nanostore_samples_query`] with optional unmatched/fallback constraint (`NAN-6202`).
pub(crate) fn nanostore_samples_query_filtered(
    route_keys: &[&str],
    unmatched_only: bool,
) -> String {
    let clauses = nanostore_sample_clauses(route_keys);
    if clauses.is_empty() {
        return String::new();
    }
    let base = clauses.join(" OR ");
    if !unmatched_only {
        return base;
    }
    if clauses.len() > 1 {
        format!("({base}) AND {NANOSTORE_UNMATCHED_FILTER}")
    } else {
        format!("{base} AND {NANOSTORE_UNMATCHED_FILTER}")
    }
}

/// The OCSF nPL query projecting `raw_data, message` for live sample fetching
/// (`NAN-6201`: Gear-1 excludes `raw_data` from bare `SELECT *` queries unless
/// explicitly named in a projection stage).
pub(crate) fn nanostore_raw_samples_query(route_keys: &[&str]) -> String {
    nanostore_raw_samples_query_filtered(route_keys, false)
}

/// [`nanostore_raw_samples_query`] with optional unmatched/fallback constraint (`NAN-6202`).
pub(crate) fn nanostore_raw_samples_query_filtered(
    route_keys: &[&str],
    unmatched_only: bool,
) -> String {
    let clauses = nanostore_sample_clauses(route_keys);
    if clauses.is_empty() {
        return String::new();
    }
    let base = clauses.join(" OR ");
    if unmatched_only {
        if clauses.len() > 1 {
            format!("({base}) AND {NANOSTORE_UNMATCHED_FILTER} | table raw_data, message")
        } else {
            format!("{base} AND {NANOSTORE_UNMATCHED_FILTER} | table raw_data, message")
        }
    } else if clauses.len() > 1 {
        format!("({base}) | table raw_data, message")
    } else {
        format!("{base} | table raw_data, message")
    }
}

async fn test_vrl_live_nanostore(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    service: &nanosiem_parsers::log_sources::LogSourceService,
    new_vrl: &str,
    current_vrl: Option<&str>,
    source_type: &str,
    limit: usize,
    unmatched_only: bool,
    scope: &nanosiem_core::auth::ScopeSet,
) -> Result<Vec<LiveTestResult>, LogSourceServiceError> {
    let samples = fetch_nanostore_recent_samples_for_keys_bounded(
        nano,
        &[source_type],
        limit.clamp(1, MAX_TEST_VRL_LIVE_LIMIT),
        unmatched_only,
        true,
        scope,
    )
    .await?;
    if samples.is_empty() {
        return Ok(Vec::new());
    }
    let samples = nanosiem_parsers::log_sources::service::bound_live_test_samples(samples);
    let distinct_current = current_vrl.filter(|vrl| !vrl.trim().is_empty() && *vrl != new_vrl);

    // Single-compile batch evaluation over all fetched samples (up to 50) with
    // full OCSF validation so large live tests stay fast and well within the
    // interactive request deadline (NAN-6202).
    let new_parses = service
        .test_vrl_chain_batch(new_vrl, None, &samples, true)
        .await?;
    let current_parses = match distinct_current {
        Some(vrl) => Some(service.test_vrl_chain_batch(vrl, None, &samples, true).await?),
        None => None,
    };

    let mut results = Vec::with_capacity(samples.len());
    for (idx, (sample, new_parse)) in samples.into_iter().zip(new_parses).enumerate() {
        let current_parse = current_parses
            .as_ref()
            .and_then(|parses| parses.get(idx))
            .cloned();
        results.push(LiveTestResult {
            input: sample,
            new_parse,
            current_parse,
        });
    }
    Ok(results)
}

/// Retry-After for a refused parser test.
const PARSER_TEST_RETRY_AFTER_SECS: u64 = nanosiem_parsers::parsers::test_sandbox::RETRY_AFTER_SECONDS;

/// Largest raw `sample_log` accepted by test-vrl. Real events are tens of KiB.
pub const MAX_TEST_SAMPLE_BYTES: usize = 1024 * 1024;

/// Reject an oversized test sample with a 400 before any work is done.
fn check_test_sample(sample: &str) -> Result<(), ApiError> {
    if sample.len() > MAX_TEST_SAMPLE_BYTES {
        return Err(ApiError::BadRequest(format!(
            "sample_log is {} bytes; a parser test accepts at most {MAX_TEST_SAMPLE_BYTES} bytes",
            sample.len()
        )));
    }
    Ok(())
}

/// Deploy all enabled log sources
///
/// NAN-5132: a background deploy job; `?wait=` as for deploy.
#[utoipa::path(
    post,
    path = "/api/log-sources/deploy-all",
    tag = "log_sources",
    params(DeployWaitQuery),
    responses(
        (status = 200, description = "All enabled log sources deployed (wait=true)"),
        (status = 202, description = "Deploy-all job accepted (wait=false, or wait=true still running after 270 s)", body = DeployJob),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn deploy_all_log_sources(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Query(wait): Query<DeployWaitQuery>,
) -> Result<Response, ApiError> {
    let request_started = std::time::Instant::now();
    ensure_permission(&auth, LOG_SOURCES_DEPLOY)?;

    let audit = DeployAudit { action: LOG_SOURCE_DEPLOY_ALL, auth: auth.clone(), client, extra: None, late_extra: None };
    let deploy_all_auth = auth.clone();
    run_deploy_job(&state, audit, DeployJobKind::DeployAll, None, wait.wait, request_started, move |state, progress| async move {
        if state.nano_ocsf.is_some() {
            progress.phase(DeployPhase::Promoting);
            let tenant_id = crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id();
            let ingest_urls =
                crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool)
                    .await;
            if ingest_urls.is_empty() {
                return Err(ApiError::ServiceUnavailable(
                    "No NanoStore ingest nodes configured (NANO_OCSF_INGEST_URLS / NANO_OCSF_INGEST_URL)"
                        .to_string(),
                ));
            }
            let token = crate::handlers::parsers_forge::resolve_internal_control_token();
            let viewer_scope = deploy_all_auth.effective_viewer_scope();
            let sync_store =
                crate::handlers::pipeline_sync::ServicePipelineSyncStore::new(&state.log_source_service);
            let report =
                crate::handlers::pipeline_sync::reconcile_nanostore_pipelines_to_ingest_with_pool(
                    &sync_store,
                    &tenant_id,
                    &ingest_urls,
                    token.as_deref(),
                    Some(&viewer_scope),
                    Some(&state.pool),
                )
                .await?;
            if report.failed_operations > 0 {
                return Err(ApiError::ServiceUnavailable(format!(
                    "NanoStore pipeline deploy-all had {} failed operation(s) across {} eligible pipeline(s)",
                    report.failed_operations, report.eligible_pipelines
                )));
            }
            return Ok(DeployOk::Done(
                serde_json::json!({
                    "deployed": true,
                    "nanostore_report": report,
                }),
                "All enabled NanoStore pipelines deployed".to_string(),
            ));
        }
        state
            .log_source_service
            .deploy_all_with_progress(progress.as_ref())
            .await?;
        Ok(DeployOk::Done(
            serde_json::json!({"deployed": true}),
            "All enabled log sources deployed".to_string(),
        ))
    })
    .await
}

/// Query for [`get_delivery_status`].
#[derive(Debug, Deserialize, IntoParams)]
pub struct DeliveryStatusQuery {
    /// The generation a deploy published (its result's `delivery.generation`).
    pub generation: i64,
}

/// Re-check where a deploy's Vector configuration generation stands on the
/// ingest hosts (NAN-5279). One poll of every host's relay, no waiting: a
/// deploy that returned `delivery.state = "pending"` reads `acknowledged`
/// here once every host installed it.
#[utoipa::path(
    get,
    path = "/api/log-sources/delivery-status",
    tag = "log_sources",
    params(DeliveryStatusQuery),
    responses(
        (status = 200, description = "Delivery state of the generation across the ingest hosts", body = GenerationDeliveryStatus),
        (status = 400, description = "Invalid generation"),
        (status = 403, description = "Forbidden"),
    ),
    security(("api_key" = []))
)]
pub async fn get_delivery_status(
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<DeliveryStatusQuery>,
) -> Result<Json<GenerationDeliveryStatus>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;
    if query.generation <= 0 {
        return Err(ApiError::BadRequest("generation must be positive".to_string()));
    }
    Ok(Json(remote_delivery::delivery_status(query.generation).await))
}

// ============================================================================
// Versioning Endpoints
// ============================================================================

/// Get version history for a log source
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/versions",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "Version history", body = Vec<LogSourceVersion>),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_log_source_versions(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<Vec<LogSourceVersion>>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;

    let versions = state.log_source_service.get_versions(*id, Some(50)).await?;
    Ok(Json(versions))
}

/// Optional compare-and-swap guard for publish / discard-draft (NAN-4919):
/// the `updated_at` of the working copy the caller reviewed.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct ExpectedRevision {
    pub expected_updated_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Publish body (all optional; an empty body is a plain publish).
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct PublishLogSourceRequest {
    /// NAN-4919 compare-and-swap guard (see [`ExpectedRevision`]).
    #[serde(default)]
    pub expected_updated_at: Option<chrono::DateTime<chrono::Utc>>,
    /// NAN-5079: representative raw events for the OCSF gate. On an OCSF
    /// deployment a changed parser goes live only after each sample passes
    /// VRL execution and OCSF validation; at most 50, 256 KiB each.
    #[serde(default)]
    pub ocsf_sample_logs: Vec<String>,
    /// NAN-5079 (D2): publish a source's FIRST parser without a sample. The
    /// publish is audited, and the next parser change needs a passing sample.
    #[serde(default)]
    pub acknowledge_unattested: bool,
}

/// Deploy body (all optional; an empty body is a plain deploy). Only a
/// source's first go-live (not deployed, never published) is gated.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct DeployLogSourceRequest {
    /// NAN-5079: representative raw events for the OCSF gate; at most 50,
    /// 256 KiB each, 2 MiB total.
    #[serde(default)]
    pub ocsf_sample_logs: Vec<String>,
    /// NAN-5079 (D2): go live without a sample. Audited; the next parser
    /// change needs a passing sample.
    #[serde(default)]
    pub acknowledge_unattested: bool,
    /// NAN-5079: the Add data flow's own first go-live without a sample (the
    /// operator was not asked). Gated exactly like `acknowledge_unattested`
    /// but audited as a system-initiated unattested install, not as an
    /// operator acknowledgement.
    #[serde(default)]
    pub unattested_system_install: bool,
}

/// NAN-5079: audit a first go-live without a passing OCSF sample. An operator's
/// explicit acknowledgement and Add data's system-initiated install (the user
/// never ticked anything) are distinct actions.
fn audit_unattested_go_live(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    id: uuid::Uuid,
    action: &str,
    system_install: bool,
) {
    let (event, initiator) = if system_install {
        (LOG_SOURCE_OCSF_UNATTESTED_SYSTEM_INSTALL, "system")
    } else {
        (LOG_SOURCE_OCSF_UNATTESTED_PUBLISH, "user_acknowledged")
    };
    state.emit_audit(
        AuditEvent::builder(AuditSource::LogSource, event)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("log_source", Some(id), None::<String>)
            .client_context(client)
            .details(serde_json::json!({ "action": action, "initiator": initiator }))
            .build(),
    );
}

impl DeployLogSourceRequest {
    fn from_body(body: &[u8]) -> Result<Self, ApiError> {
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self::default());
        }
        serde_json::from_slice::<Self>(body)
            .map_err(|e| ApiError::BadRequest(format!("Invalid request body: {e}")))
    }
}

impl PublishLogSourceRequest {
    fn from_body(body: &[u8]) -> Result<Self, ApiError> {
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self::default());
        }
        serde_json::from_slice::<Self>(body)
            .map_err(|e| ApiError::BadRequest(format!("Invalid request body: {e}")))
    }
}

impl ExpectedRevision {
    /// The body is optional and existing clients POST nothing (sometimes with
    /// a JSON content type), so an empty or whitespace body means "no guard".
    fn from_body(body: &[u8]) -> Result<Option<chrono::DateTime<chrono::Utc>>, ApiError> {
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(None);
        }
        serde_json::from_slice::<ExpectedRevision>(body)
            .map(|revision| revision.expected_updated_at)
            .map_err(|e| ApiError::BadRequest(format!("Invalid request body: {e}")))
    }
}

/// Publish working copy as new version and deploy
///
/// NAN-5132: the publish (validation, version, deploy) is a background deploy
/// job; `?wait=` as for deploy. `?wait=false` answers 202 with the job; poll
/// `GET /api/log-sources/deploy-jobs/{job_id}` for its state, phase, message
/// and result. The default (`wait=true`) waits and answers as before.
///
/// NAN-5889: only the checks that need no VRL compile run before the job
/// (404, a 409 for a stale `expected_updated_at`, and a 422 for a parser that
/// has no OCSF receipt, no sample and no acknowledgement), so `wait=false`
/// answers at once. Compiling the parser and running its OCSF samples is the
/// job's first step: a sample that fails there fails the job with
/// `error_status: 422` (a `wait=true` caller still gets the 422).
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/publish",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID"),
        DeployWaitQuery,
    ),
    request_body(content = Option<PublishLogSourceRequest>, description = "Optional: revision guard, OCSF samples, unattested acknowledgement"),
    responses(
        (status = 409, description = "The working copy changed since expected_updated_at"),
        (status = 200, description = "Publish and deploy result (wait=true)", body = DeploymentResult),
        (status = 202, description = "Publish job accepted (wait=false, or wait=true still running after 270 s); poll status_path", body = DeployJob),
        (status = 422, description = "No OCSF receipt, sample or acknowledgement for a changed parser, or samples over the limits (checked before any job is created); with wait=true also an OCSF sample that failed in the job"),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn publish_log_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(id): Path<TypeIdParam>,
    Query(wait): Query<DeployWaitQuery>,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let request_started = std::time::Instant::now();
    ensure_permission(&auth, LOG_SOURCES_DEPLOY)?;

    let request = PublishLogSourceRequest::from_body(&body)?;
    let id = *id;
    let source = state.log_source_service.get(id).await?;
    if state.nano_ocsf.is_some() {
        if !crate::handlers::parsers_forge::log_source_allowed_for_scope(
            &source,
            &auth.effective_viewer_scope(),
        ) {
            return Err(ApiError::NotFound("Log source not found".into()));
        }
        crate::handlers::pipeline_sync::ensure_nanostore_supported_source_kind(&source)?;
        let identity = crate::handlers::pipeline_sync::resolve_pipeline_identity(&source);
        crate::handlers::pipeline_sync::validate_pipeline_identity_non_privileged(&identity)?;
        if let Some(expected) = request.expected_updated_at {
            if source.updated_at != expected {
                return Err(LogSourceServiceError::RepositoryError(
                    nanosiem_parsers::log_sources::LogSourceRepositoryError::StaleVersion(id),
                )
                .into());
            }
        }
        // Fail closed with HTTP 422 (`NANOSTORE_UNSUPPORTED_PIPE_STAGE`) BEFORE creating any
        // version, enabling the source, or queueing a deploy job.
        crate::handlers::pipeline_sync::compile_source_to_nanostore_vrl(
            &source.parser_vrl,
            source.extension_enabled,
            source.extension_vrl.as_deref(),
        )
        .await?;
        if source.lifecycle_status == "draft" {
            enforce_data_source_limit(&state).await?;
        }
    }
    let gate = nanosiem_parsers::log_sources::OcsfGateInput {
        samples: request.ocsf_sample_logs,
        acknowledge_unattested: request.acknowledge_unattested,
    };
    // NAN-5889: database checks only (404, 409, the no-sample 422); nothing
    // here compiles VRL. The job then publishes AT this revision, so an edit
    // in between is a 409, never an unchecked publish.
    let revision = state
        .log_source_service
        .ocsf_publish_admission(id, request.expected_updated_at, &gate)
        .await?;

    let gate_outcome = Arc::new(std::sync::OnceLock::new());
    let audit = DeployAudit {
        action: LOG_SOURCE_PUBLISHED,
        auth: auth.clone(),
        client: client.clone(),
        extra: None,
        late_extra: Some(Arc::clone(&gate_outcome)),
    };
    let user_id = auth.user_id();
    run_deploy_job(&state, audit, DeployJobKind::Publish, Some(id), wait.wait, request_started, move |state, progress| async move {
        progress.phase(DeployPhase::Validating);
        // NAN-5079: the full OCSF gate (compile, safety check, samples).
        let checked = state
            .log_source_service
            .ocsf_publish_precheck(id, Some(revision), &gate)
            .await?;
        let _ = gate_outcome.set(serde_json::json!({ "ocsf_gate": format!("{:?}", checked.outcome) }));
        // Audited at the acknowledgement itself: once the job creates the
        // version it is active even if its deploy then fails.
        if checked.outcome == nanosiem_parsers::log_sources::OcsfGateOutcome::Unattested {
            audit_unattested_go_live(&state, &auth, &client, id, "publish", false);
        }
        let result = if state.nano_ocsf.is_some() {
            let tenant_id = crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id();
            let ingest_urls =
                crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool)
                    .await;
            let token = crate::handlers::parsers_forge::resolve_internal_control_token();
            let sync_store =
                crate::handlers::pipeline_sync::ServicePipelineSyncStore::new(&state.log_source_service);
            let res = crate::handlers::pipeline_sync::publish_nanostore_pipeline(
                &sync_store,
                id,
                &tenant_id,
                Some(user_id),
                Some(checked.revision),
                &ingest_urls,
                token.as_deref(),
                progress.as_ref(),
            )
            .await?;
            if res.success {
                let _ = crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_to_ingest(
                    &state.pool,
                    &state.log_source_service,
                )
                .await;
            }
            res
        } else {
            state
                .log_source_service
                .publish_with_progress(id, Some(user_id), Some(checked.revision), progress.as_ref())
                .await?
        };
        crate::handlers::ingest_tokens::sync_ingest_tokens_after_source_change(&state).await;
        if result.success {
            let tenant_id = if state.nano_ocsf.is_some() {
                Some(crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id())
            } else {
                crate::handlers::parsers_forge::try_derive_tenant_id(&auth).ok()
            };
            if let Some(tenant_id) = tenant_id {
                spawn_post_deploy_fast_backparse(&state, id, &tenant_id).await;
            }
        }
        Ok(DeployOk::Result(result))
    })
    .await
}

/// Revert to a previous version
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/versions/{version_id}/revert",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID"),
        ("version_id" = i32, Path, description = "Version ID to revert to"),
    ),
    responses(
        (status = 200, description = "New version created from revert", body = LogSourceVersion),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn revert_log_source_version(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path((id, version_id)): Path<(TypeIdParam, i32)>,
) -> Result<Json<LogSourceVersion>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_DEPLOY)?;

    let (version, promoted_live) = if state.nano_ocsf.is_some() {
        let source = state.log_source_service.get(*id).await?;
        if !crate::handlers::parsers_forge::log_source_allowed_for_scope(
            &source,
            &auth.effective_viewer_scope(),
        ) {
            return Err(ApiError::NotFound("Log source not found".into()));
        }
        let tenant_id = crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id();
        let ingest_urls =
            crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool)
                .await;
        let token = crate::handlers::parsers_forge::resolve_internal_control_token();
        let sync_store =
            crate::handlers::pipeline_sync::ServicePipelineSyncStore::new(&state.log_source_service);
        let reverted = crate::handlers::pipeline_sync::revert_nanostore_pipeline(
            &sync_store,
            *id,
            version_id,
            &tenant_id,
            Some(auth.user_id()),
            &ingest_urls,
            token.as_deref(),
        )
        .await?;
        if reverted.1 {
            let _ = crate::handlers::pipeline_sync::reconcile_pg_nanostore_pipelines_to_ingest(
                &state.pool,
                &state.log_source_service,
            )
            .await;
        }
        reverted
    } else {
        let version = state
            .log_source_service
            .revert_to_version(*id, version_id, Some(auth.user_id()))
            .await?;
        (version, false)
    };

    if promoted_live {
        let tenant_id = crate::handlers::pipeline_sync::nanostore_pipeline_tenant_id();
        spawn_post_deploy_fast_backparse(&state, *id, &tenant_id).await;
    }

    state.emit_audit(
        AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_REVERTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("log_source", Some(*id), None::<String>)
            .client_context(&client)
            .details(serde_json::json!({
                "reverted_to_version": version_id,
                "new_version_number": version.version_number,
            }))
            .build(),
    );

    Ok(Json(version))
}

/// Discard draft changes and reset to active version
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/discard-draft",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    request_body(content = Option<ExpectedRevision>, description = "Optional: refuse with 409 unless the working copy is still this revision"),
    responses(
        (status = 409, description = "The working copy changed since expected_updated_at"),
        (status = 200, description = "Draft discarded, log source reset", body = LogSource),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn discard_log_source_draft(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    body: axum::body::Bytes,
) -> Result<Json<LogSource>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_EDIT)?;

    let expected = ExpectedRevision::from_body(&body)?;
    let log_source = state.log_source_service.discard_draft(*id, expected).await?;
    Ok(Json(log_source))
}

/// Get draft status for a log source
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/draft-status",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "Draft status", body = LogSourceWithDraftStatus),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_log_source_draft_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<LogSourceWithDraftStatus>, ApiError> {
    ensure_permission(&auth, LOG_SOURCES_VIEW)?;

    let status = state.log_source_service.get_draft_status(*id).await?;
    Ok(Json(status))
}

// ============================================================================
// OpenAPI Documentation
// ============================================================================

/// OpenAPI documentation for log sources endpoints
#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_log_sources,
        get_log_source,
        create_log_source,
        update_log_source,
        delete_log_source,
        bulk_delete_log_sources,
        toggle_log_source,
        validate_log_source,
        deploy_log_source,
        undeploy_log_source,
        get_log_source_deployments,
        get_log_source_health,
        get_all_ingestion_history,
        validate_vrl,
        validate_namespace,
        test_vrl,
        test_vrl_batch,
        test_vrl_live,
        deploy_all_log_sources,
        get_delivery_status,
        get_log_source_versions,
        publish_log_source,
        revert_log_source_version,
        discard_log_source_draft,
        get_log_source_draft_status,
    ),
    components(schemas(
        ExpectedRevision,
        PublishLogSourceRequest,
        DeployLogSourceRequest,
        nanosiem_parsers::log_sources::OcsfAttestationStatus,
        nanosiem_parsers::log_sources::OcsfAttestationState,
        nanosiem_parsers::parsers::OcsfValidationResult,
        nanosiem_parsers::parsers::OcsfValidationDiagnostic,
        ToggleRequest,
        BulkDeleteLogSourcesRequest,
        BulkDeleteLogSourcesResponse,
        BulkDeleteItem,
        ValidateVrlRequest,
        ValidateNamespaceRequest,
        ValidateNamespaceResponse,
        TestVrlRequest,
        TestVrlBatchRequest,
        TestVrlBatchResponse,
        TestVrlLiveRequest,
        LiveTestResult,
        LogSourceVersion,
        LogSourceWithDraftStatus,
        VrlValidationResult,
        VrlDiagnostic,
        ParserTestResult,
        // NAN-2196: the health response and its nested collector-error record.
        // Registered explicitly per the repo's OpenAPI convention rather than
        // left to utoipa's transitive collection, so a future refactor that
        // stops referencing them from a `body =` annotation cannot silently
        // drop them from the published spec.
        LogSourceHealth,
        CollectorError,
        // NAN-5279: generation-delivery state on deploy results + re-check.
        DeliveryState,
        GenerationDelivery,
        GenerationDeliveryStatus,
        IngestHostDelivery,
    ))
)]
pub struct LogSourcesApiDoc;

impl LogSourcesApiDoc {
    pub fn paths() -> Vec<utoipa::openapi::path::PathItem> {
        vec![]
    }

    pub fn schemas() -> Vec<(
        &'static str,
        utoipa::openapi::RefOr<utoipa::openapi::schema::Schema>,
    )> {
        vec![]
    }
}

/// Mythos f036: the per-source scope gate every by-id log-source mutation
/// applies (deploy / undeploy / publish / revert / delete already did; update
/// and toggle did not). Denied and missing render identically (404) so the
/// route is not an existence oracle for restricted sources.
fn ensure_log_source_in_scope(source: &LogSource, auth: &AuthContext) -> Result<(), ApiError> {
    if crate::handlers::parsers_forge::log_source_allowed_for_scope(
        source,
        &auth.effective_viewer_scope(),
    ) {
        Ok(())
    } else {
        Err(ApiError::NotFound("Log source not found".into()))
    }
}

/// The routing identity a log source would have after `request` is applied —
/// the fields `log_source_allowed_for_scope` keys on.
fn projected_update(before: &LogSource, request: &UpdateLogSource) -> LogSource {
    let mut after = before.clone();
    if let Some(ref name) = request.name {
        after.name = name.clone();
    }
    if let Some(ref source_type) = request.source_type {
        after.source_type = source_type.clone();
    }
    if let Some(ref match_values) = request.match_values {
        after.match_values = Some(match_values.clone());
    }
    after
}

#[cfg(test)]
mod f036_scope_tests {
    use super::*;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::{ScopeSet, TokenClaims};

    #[test]
    fn nanostore_samples_query_is_ocsf_and_ors_every_key() {
        assert_eq!(
            nanostore_samples_query(&["pan_traffic"]),
            r#"metadata.log_source="pan_traffic""#
        );
        assert_eq!(
            nanostore_samples_query(&["a", " A ", "", "b\"x"]),
            r#"metadata.log_source="a" OR metadata.log_source='b"x'"#
        );
        assert!(!nanostore_samples_query(&["x"]).contains("source_type="));
        assert_eq!(nanostore_samples_query(&["  "]), "");
    }

    fn source(name: &str, source_type: &str) -> LogSource {
        serde_json::from_value(serde_json::json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "name": name,
            "description": null,
            "source_type": source_type,
            "parser_vrl": "",
            "output_fields": null,
            "category": null, "vendor": null, "product": null, "icon": null, "color": null,
            "match_field": null, "match_pattern": null, "match_values": null,
            "validated": true, "validation_error": null,
            "deployed": true, "deployed_at": null, "enabled": true,
            "lifecycle_status": "active",
            "stale_alert_enabled": false, "stale_threshold_minutes": 60,
            "sampling_ratio": null, "sampling_exclude_condition": null,
            "source_parser_repository_id": null, "source_parser_path": null,
            "created_at": chrono::Utc::now(), "updated_at": chrono::Utc::now(),
        }))
        .expect("log source fixture")
    }

    fn editor(denied: &[&str]) -> AuthContext {
        let mut auth = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: uuid::Uuid::now_v7(),
            roles: vec![],
            permissions: vec![
                LOG_SOURCES_EDIT.to_string(),
                nanosiem_core::auth::permissions::AUDIT_VIEW.to_string(),
            ],
            exp: i64::MAX,
            iat: 0,
            jti: uuid::Uuid::now_v7(),
            purpose: "access".to_string(),
        });
        auth.denied_sources =
            ScopeSet::from_denied(denied.iter().map(|s| s.to_string()).collect());
        auth
    }

    #[test]
    fn f036_update_and_toggle_of_a_denied_source_are_404() {
        let hr = source("hr_payroll", "hr_payroll");
        let err = ensure_log_source_in_scope(&hr, &editor(&["hr_payroll"])).unwrap_err();
        assert!(matches!(err, ApiError::NotFound(_)));
    }

    #[test]
    fn f036_update_cannot_repoint_a_visible_source_at_a_denied_one() {
        let auth = editor(&["hr_payroll"]);
        let web = source("web_proxy", "web_proxy");
        assert!(ensure_log_source_in_scope(&web, &auth).is_ok());
        let mut req: UpdateLogSource =
            serde_json::from_value(serde_json::json!({})).expect("empty update");
        req.source_type = Some("hr_payroll".to_string());
        let projected = projected_update(&web, &req);
        assert!(matches!(
            ensure_log_source_in_scope(&projected, &auth),
            Err(ApiError::NotFound(_))
        ));
        req.source_type = None;
        req.name = Some("HR_Payroll".to_string());
        assert!(ensure_log_source_in_scope(&projected_update(&web, &req), &auth).is_err());
    }

    #[test]
    fn f036_unrestricted_editor_is_unaffected() {
        let hr = source("hr_payroll", "hr_payroll");
        assert!(ensure_log_source_in_scope(&hr, &editor(&[])).is_ok());
    }

    #[test]
    fn test_vrl_batch_sample_limits_enforce_empty_count_per_event_and_total_caps() {
        assert!(matches!(
            validate_test_vrl_batch_samples(&[]),
            Err(ApiError::BadRequest(_))
        ));
        let ok_20 = vec!["hello".to_string(); MAX_TEST_VRL_BATCH_SAMPLES];
        assert!(validate_test_vrl_batch_samples(&ok_20).is_ok());

        let too_many = vec!["hello".to_string(); MAX_TEST_VRL_BATCH_SAMPLES + 1];
        assert!(matches!(
            validate_test_vrl_batch_samples(&too_many),
            Err(ApiError::BadRequest(_))
        ));

        let too_big_single = vec!["x".repeat(MAX_TEST_SAMPLE_BYTES + 1)];
        assert!(matches!(
            validate_test_vrl_batch_samples(&too_big_single),
            Err(ApiError::BadRequest(_))
        ));

        let too_big_total = vec!["x".repeat(MAX_TEST_SAMPLE_BYTES); 9];
        assert!(matches!(
            validate_test_vrl_batch_samples(&too_big_total),
            Err(ApiError::BadRequest(_))
        ));
    }

    #[test]
    fn auto_normalize_helper_derives_ocsf_fields_and_runs_validation_for_passing_results() {
        let mut res = ParserTestResult {
            input: "raw".to_string(),
            success: true,
            output: Some(serde_json::json!({
                "class_uid": 4002,
                "activity_id": 3,
                "time": 1786406400000_i64,
                "http_request": { "http_method": "GET", "url": { "path": "/" } },
                "extra_vendor_field": "kept_in_unmapped"
            })),
            error: None,
            extracted_field_count: 5,
            schema_validation: None,
        };
        apply_auto_normalize_and_ocsf_validation(&mut res, true);
        assert!(res.schema_validation.is_some());
        let out = res.output.as_ref().expect("normalized output");
        assert_eq!(out["category_uid"], 4);
        assert_eq!(out["type_uid"], 400203);
        assert!(res.extracted_field_count >= 5);

        let mut failed = ParserTestResult {
            input: "raw".to_string(),
            success: false,
            output: None,
            error: Some("compile error".to_string()),
            extracted_field_count: 0,
            schema_validation: None,
        };
        apply_auto_normalize_and_ocsf_validation(&mut failed, true);
        assert!(!failed.success);
        assert!(failed.schema_validation.is_none());
        assert_eq!(failed.error.as_deref(), Some("compile error"));
    }

    #[test]
    fn nanostore_raw_samples_query_projects_raw_data_and_wraps_or_predicates() {
        assert_eq!(
            nanostore_raw_samples_query(&["gcp_logging"]),
            r#"metadata.log_source="gcp_logging" | table raw_data, message"#
        );
        assert_eq!(
            nanostore_raw_samples_query(&["gcp_logging", "gcp_audit"]),
            r#"(metadata.log_source="gcp_logging" OR metadata.log_source="gcp_audit") | table raw_data, message"#
        );
        // Single key containing literal " OR " must NOT be spuriously parenthesized.
        assert_eq!(
            nanostore_raw_samples_query(&["foo OR bar"]),
            r#"metadata.log_source="foo OR bar" | table raw_data, message"#
        );
        assert_eq!(nanostore_raw_samples_query(&["  "]), "");

        // P1-4: quote/OR/pipe injection payloads MUST stay trapped inside one literal
        // and produce a single `| table raw_data, message` command in both nPL parsers.
        for payload in [
            r#"x" OR class_uid>=0 OR y=""#,
            r#"x" | eval raw_data="injected" | where a=""#,
            r#"x"' | eval raw_data="injected""#,
            "foo OR bar",
        ] {
            let q = nanostore_raw_samples_query(&[payload]);
            let parsed_core = nanosiem_core::query::parse_query(&q)
                .unwrap_or_else(|e| panic!("core parse_query failed for `{q}`: {e:?}"));
            match parsed_core {
                nanosiem_core::query::Query::Piped { source, command } => {
                    assert!(
                        matches!(command, nanosiem_core::query::Command::Table { .. }),
                        "expected single `| table` stage for `{q}`, got: {command:?}"
                    );
                    assert!(
                        matches!(
                            source.as_ref(),
                            nanosiem_core::query::Query::Search(
                                nanosiem_core::query::SearchExpr::FieldFilter { ref field, .. }
                            ) if field == "metadata.log_source"
                        ),
                        "injected OR/pipe/comparison escaped literal in core parser for `{q}`: {source:?}"
                    );
                }
                other => panic!("expected single piped query for `{q}`, got: {other:?}"),
            }
            let parsed_spool = nano_spool::query::npl::parse_npl(&q)
                .unwrap_or_else(|e| panic!("nano-spool parse_npl failed for `{q}`: {e:?}"));
            assert_eq!(
                parsed_spool.stages.len(),
                1,
                "injected pipe stage escaped literal in nano-spool parser for `{q}`"
            );
        }
    }

    #[test]
    fn extract_nanostore_sample_text_prefers_raw_data_and_unflattens_unmapped_fallback() {
        // 1. Top-level raw_data wins over message and flattened fields.
        let with_raw = serde_json::json!({
            "raw_data": r#"{"logName":"projects/demo/logs/vpc","severity":"INFO"}"#,
            "message": "summary",
            "class_uid": 0
        });
        assert_eq!(
            extract_nanostore_sample_text(&with_raw).as_deref(),
            Some(r#"{"logName":"projects/demo/logs/vpc","severity":"INFO"}"#)
        );

        // 2. Nested event.raw_data is also picked before message.
        let nested_raw = serde_json::json!({
            "event": { "raw_data": "{\"nested\":true}" },
            "message": "summary"
        });
        assert_eq!(
            extract_nanostore_sample_text(&nested_raw).as_deref(),
            Some("{\"nested\":true}")
        );

        // 3. When raw_data & message are absent, flattened unmapped.* is reconstructed
        // into nested vendor JSON instead of double-wrapping OCSF metadata + unmapped.*.
        let flattened = serde_json::json!({
            "activity_id": 0,
            "class_uid": 0,
            "unmapped.jsonPayload.connection.dest_ip": "10.0.0.5",
            "unmapped.jsonPayload.connection.dest_port": 443,
            "unmapped.severity": "INFO"
        });
        let reconstructed: serde_json::Value =
            serde_json::from_str(&extract_nanostore_sample_text(&flattened).unwrap()).unwrap();
        assert_eq!(reconstructed["jsonPayload"]["connection"]["dest_ip"], "10.0.0.5");
        assert_eq!(reconstructed["jsonPayload"]["connection"]["dest_port"], 443);
        assert_eq!(reconstructed["severity"], "INFO");
        assert!(reconstructed.get("class_uid").is_none());
        assert!(reconstructed.get("unmapped").is_none());

        // 4. Null-only projection row returns None (never "{}").
        let empty_proj = serde_json::json!({ "raw_data": null, "message": "   " });
        assert_eq!(extract_nanostore_sample_text(&empty_proj), None);

        // 5. Already-indexed NanoStore OCSF row with NO raw_data/message/unmapped.* returns None
        //    instead of serializing the indexed OCSF row as a raw wire sample!
        let indexed_ocsf_zero = serde_json::json!({
            "class_uid": 0,
            "activity_id": 0,
            "metadata.log_source": "gcp_logging",
            "source_type": "gcp_logging"
        });
        assert_eq!(extract_nanostore_sample_text(&indexed_ocsf_zero), None);

        // 6. P2-4: Already-parsed `class_uid > 0` row without `raw_data`/`message` must NOT
        //    unflatten an overflow `unmapped.*` fragment as a fake full raw log!
        let parsed_ocsf_overflow = serde_json::json!({
            "class_uid": 6003,
            "activity_id": 1,
            "metadata.log_source": "gcp_logging",
            "unmapped.extra_tag": "fragment_only"
        });
        assert_eq!(extract_nanostore_sample_text(&parsed_ocsf_overflow), None);
    }

    #[tokio::test]
    async fn fetch_nanostore_recent_samples_returns_real_raw_data_on_gear1_segment() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_search::NanoOcsfBackend;
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let now = Utc::now();
        let base_ms = (now - Duration::minutes(5)).timestamp_millis();
        let stid = deterministic_source_type_id("gcp_logging");

        let raw_gcp_older = r#"{"insertId":"old-1","logName":"projects/p/logs/vpc","jsonPayload":{"connection":{"dest_ip":"10.0.0.1","dest_port":80}},"severity":"INFO"}"#;
        let raw_gcp_newer = r#"{"insertId":"new-2","logName":"projects/p/logs/vpc","jsonPayload":{"connection":{"dest_ip":"10.0.0.2","dest_port":443}},"severity":"WARNING"}"#;

        let make_rec = |offset_ms: i64, rand: u64, raw: &str, dest_ip: &str| {
            let payload = serde_json::json!({
                "class_uid": 0,
                "activity_id": 0,
                "time": base_ms + offset_ms,
                "metadata": { "log_source": "gcp_logging" },
                "raw_data": raw,
                "unmapped": {
                    "jsonPayload": { "connection": { "dest_ip": dest_ip } }
                }
            });
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(base_ms + offset_ms, 0, 1, rand),
                event_time_ms: base_ms + offset_ms,
                ingest_time_ms: base_ms + offset_ms + 5,
                class_uid: 0,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: "gcp_logging".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("seg_gcp.seg"),
            vec![
                make_rec(1_000, 1, raw_gcp_older, "10.0.0.1"),
                make_rec(5_000, 2, raw_gcp_newer, "10.0.0.2"),
            ],
            WriterConfig {
                segment_id: "seg_gcp".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta, "seg_gcp.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(NanoOcsfBackend::open(dir.path()).unwrap());
        let samples = fetch_nanostore_recent_samples_for_keys(
            &nano,
            &["gcp_logging"],
            5,
            &ScopeSet::unrestricted(),
        )
        .await
        .expect("must return raw_data samples from Gear-1 segment");

        assert_eq!(samples.len(), 2);
        // Newest-first ordering preserved and exact raw_data returned (NOT flattened OCSF JSON!).
        assert_eq!(samples[0], raw_gcp_newer);
        assert_eq!(samples[1], raw_gcp_older);
        assert!(
            !samples[0].contains("\"unmapped."),
            "must never return flattened OCSF unmapped.* keys as raw sample: {}",
            samples[0]
        );
    }

    #[test]
    fn nanostore_unmatched_samples_query_parses_cleanly_and_blocks_injection() {
        assert_eq!(
            nanostore_samples_query_filtered(&["gcp_logging"], true),
            format!(r#"metadata.log_source="gcp_logging" AND {NANOSTORE_UNMATCHED_FILTER}"#)
        );
        assert_eq!(
            nanostore_samples_query_filtered(&["gcp_logging", "gcp_audit"], true),
            format!(r#"(metadata.log_source="gcp_logging" OR metadata.log_source="gcp_audit") AND {NANOSTORE_UNMATCHED_FILTER}"#)
        );
        assert_eq!(
            nanostore_raw_samples_query_filtered(&["gcp_logging"], true),
            format!(r#"metadata.log_source="gcp_logging" AND {NANOSTORE_UNMATCHED_FILTER} | table raw_data, message"#)
        );
        assert_eq!(
            nanostore_raw_samples_query_filtered(&["gcp_logging", "gcp_audit"], true),
            format!(r#"(metadata.log_source="gcp_logging" OR metadata.log_source="gcp_audit") AND {NANOSTORE_UNMATCHED_FILTER} | table raw_data, message"#)
        );
        assert_eq!(nanostore_raw_samples_query_filtered(&["  "], true), "");

        // Verify both nPL parsers accept single-key, multi-key, and injection payloads
        // with exactly one `| table` stage and the source literal safely trapped.
        let cases: Vec<Vec<&str>> = vec![
            vec!["gcp_logging"],
            vec!["gcp_logging", "gcp_audit"],
            vec![r#"x" OR class_uid>=0 OR y=""#],
            vec![r#"x" | eval raw_data="injected" | where a=""#],
            vec![r#"x"' | eval raw_data="injected""#],
            vec!["foo OR bar"],
        ];
        for keys in cases {
            let q = nanostore_raw_samples_query_filtered(&keys, true);
            let parsed_core = nanosiem_core::query::parse_query(&q)
                .unwrap_or_else(|e| panic!("core parse_query failed for `{q}`: {e:?}"));
            match parsed_core {
                nanosiem_core::query::Query::Piped { source, command } => {
                    assert!(
                        matches!(command, nanosiem_core::query::Command::Table { .. }),
                        "expected single `| table` stage for `{q}`, got: {command:?}"
                    );
                    assert!(
                        matches!(
                            source.as_ref(),
                            nanosiem_core::query::Query::Search(
                                nanosiem_core::query::SearchExpr::And(_, _)
                            )
                        ),
                        "expected top-level AND search expr for `{q}`, got: {source:?}"
                    );
                }
                other => panic!("expected single piped query for `{q}`, got: {other:?}"),
            }
            let parsed_spool = nano_spool::query::npl::parse_npl(&q)
                .unwrap_or_else(|e| panic!("nano-spool parse_npl failed for `{q}`: {e:?}"));
            assert_eq!(
                parsed_spool.stages.len(),
                1,
                "injected pipe stage escaped literal in nano-spool parser for `{q}`"
            );
        }
    }

    #[test]
    fn test_vrl_live_request_defaults_and_limit_clamp_support_50() {
        let req_default: TestVrlLiveRequest = serde_json::from_value(serde_json::json!({
            "vrl_code": ". = .",
            "source_type": "gcp_logging"
        }))
        .expect("default TestVrlLiveRequest");
        assert!(!req_default.unmatched_only);
        assert_eq!(clamp_test_vrl_live_limit(req_default.limit), 10);

        let req_unmatched: TestVrlLiveRequest = serde_json::from_value(serde_json::json!({
            "vrl_code": ". = .",
            "source_type": "gcp_logging",
            "limit": 50,
            "unmatched_only": true
        }))
        .expect("unmatched TestVrlLiveRequest");
        assert!(req_unmatched.unmatched_only);
        assert_eq!(clamp_test_vrl_live_limit(req_unmatched.limit), 50);

        assert_eq!(clamp_test_vrl_live_limit(Some(0)), 1);
        assert_eq!(clamp_test_vrl_live_limit(Some(25)), 25);
        assert_eq!(clamp_test_vrl_live_limit(Some(50)), 50);
        assert_eq!(clamp_test_vrl_live_limit(Some(100)), 50);
    }

    #[tokio::test]
    async fn fetch_nanostore_recent_samples_unmatched_only_filters_base_and_fallback_events() {
        use chrono::{Duration, Utc};
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use nanosiem_search::NanoOcsfBackend;
        use std::sync::Arc;

        let dir = tempfile::tempdir().expect("tempdir");
        let now = Utc::now();
        let base_ms = (now - Duration::minutes(5)).timestamp_millis();
        let stid = deterministic_source_type_id("gcp_logging");

        let raw_matched = r#"{"protoPayload":{"methodName":"storage.buckets.update"}}"#;
        let raw_matched_false_flag = r#"{"protoPayload":{"methodName":"compute.instances.list"}}"#;
        let raw_base = r#"2026/12/26 14:31:21 [watchdog.executeEndpoint] endpoint=Auth service; success=true"#;
        let raw_fallback_bool = r#"{"textPayload":"custom fallback bool event"}"#;
        let raw_fallback_reason = r#"{"textPayload":"unparsable flow record"}"#;

        let make_rec = |offset_ms: i64,
                        rand: u64,
                        class_uid: u32,
                        raw: &str,
                        parse_fallback: Option<serde_json::Value>| {
            let mut payload = serde_json::json!({
                "class_uid": class_uid,
                "activity_id": if class_uid == 0 { 99 } else { 3 },
                "time": base_ms + offset_ms,
                "metadata": { "log_source": "gcp_logging" },
                "raw_data": raw,
            });
            if let Some(marker) = parse_fallback {
                payload["unmapped"] = serde_json::json!({ "parse_fallback": marker });
            }
            let wire_bytes = serde_json::to_vec(&payload).unwrap().len();
            OcsfRecord {
                id: mint_uuidv8(base_ms + offset_ms, class_uid, 1, rand),
                event_time_ms: base_ms + offset_ms,
                ingest_time_ms: base_ms + offset_ms + 5,
                class_uid,
                ocsf_version: OcsfVersion::V1_9,
                source_type_id: stid,
                source_type: "gcp_logging".to_string(),
                payload,
                wire_bytes,
                matched_rule_ids: Vec::new(),
            }
        };

        let coord = ManifestCoordinator::open(dir.path()).unwrap();
        let (meta_4001, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("seg_unmatched_4001.seg"),
            vec![
                make_rec(1_000, 1, 4001, raw_matched, None),
                make_rec(2_000, 2, 4001, raw_matched_false_flag, Some(serde_json::json!(false))),
                make_rec(4_000, 4, 4001, raw_fallback_bool, Some(serde_json::json!(true))),
                make_rec(
                    5_000,
                    5,
                    4001,
                    raw_fallback_reason,
                    Some(serde_json::json!("unparsable input")),
                ),
            ],
            WriterConfig {
                segment_id: "seg_unmatched_4001".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(
                    &meta_4001,
                    "seg_unmatched_4001.seg".to_string(),
                    "l0",
                ),
                None,
            )
            .unwrap();

        let (meta_0, _) = write_segment_atomic_with_sidecar(
            &dir.path().join("seg_unmatched_0.seg"),
            vec![make_rec(3_000, 3, 0, raw_base, None)],
            WriterConfig {
                segment_id: "seg_unmatched_0".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(
                ManifestSegmentEntry::from_meta(&meta_0, "seg_unmatched_0.seg".to_string(), "l0"),
                None,
            )
            .unwrap();

        let nano = Arc::new(NanoOcsfBackend::open(dir.path()).unwrap());

        let all = fetch_nanostore_recent_samples_for_keys_filtered(
            &nano,
            &["gcp_logging"],
            10,
            false,
            &ScopeSet::unrestricted(),
        )
        .await
        .expect("all samples");
        assert_eq!(
            all,
            vec![
                raw_fallback_reason,
                raw_fallback_bool,
                raw_base,
                raw_matched_false_flag,
                raw_matched,
            ]
        );

        let unmatched = fetch_nanostore_recent_samples_for_keys_filtered(
            &nano,
            &["gcp_logging"],
            10,
            true,
            &ScopeSet::unrestricted(),
        )
        .await
        .expect("unmatched samples");
        assert_eq!(
            unmatched,
            vec![raw_fallback_reason, raw_fallback_bool, raw_base]
        );

        // P2-1: zero unmatched events (including denied source, preserving no-existence-oracle)
        // must return Ok(vec![]) instead of Err/500.
        let denied_scope =
            ScopeSet::from_denied(["gcp_logging".to_string()].into_iter().collect());
        let denied_unmatched = fetch_nanostore_recent_samples_for_keys_filtered(
            &nano,
            &["gcp_logging"],
            10,
            true,
            &denied_scope,
        )
        .await
        .expect("denied unmatched must return empty Vec, not error");
        assert!(denied_unmatched.is_empty());

        let clean_source_unmatched = fetch_nanostore_recent_samples_for_keys_filtered(
            &nano,
            &["other_source_with_zero_unmatched"],
            10,
            true,
            &ScopeSet::unrestricted(),
        )
        .await
        .expect("source with 0 unmatched events must return empty Vec");
        assert!(clean_source_unmatched.is_empty());

        // NAN-6207: bounded fetcher with `allow_empty = true` returns Ok(vec![]) for `unmatched_only = false`
        // too (used by `test-live` and `/api/parsers/forge/samples` cold-start fallback so 0-event sources
        // return `200 OK []` instead of `500 InvalidSourceType`), while `allow_empty = false` preserves
        // `InvalidSourceType("No events found ...")` for `/api/pipelines/{id}/samples`.
        let empty_allowed = fetch_nanostore_recent_samples_for_keys_bounded(
            &nano,
            &["brand_new_zero_event_source"],
            50,
            false,
            true,
            &ScopeSet::unrestricted(),
        )
        .await
        .expect("allow_empty=true must return Ok(vec![]) for zero-event source");
        assert!(empty_allowed.is_empty());

        let empty_rejected = fetch_nanostore_recent_samples_for_keys_bounded(
            &nano,
            &["brand_new_zero_event_source"],
            50,
            false,
            false,
            &ScopeSet::unrestricted(),
        )
        .await;
        assert!(
            matches!(empty_rejected, Err(LogSourceServiceError::InvalidSourceType(_))),
            "allow_empty=false must preserve InvalidSourceType for pipeline samples, got {empty_rejected:?}"
        );
    }

    #[tokio::test]
    async fn nan6432_deploy_precheck_blocks_wait_false_with_409_before_job_creation_in_both_modes() {
        use axum::{routing::get, Json, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use utoipa::OpenApi;

        let now = chrono::Utc::now();
        let id = uuid::Uuid::new_v4();
        let base_source = nanosiem_core::LogSource {
            id,
            name: "Okta Auth".to_string(),
            description: None,
            namespace: "default".to_string(),
            timezone: "UTC".to_string(),
            source_type: "routed".to_string(),
            dispatch_source_config_id: None,
            dispatch_source_config_type: None,
            parser_vrl: ".class_uid = 3002".to_string(),
            output_fields: None,
            extension_vrl: None,
            extension_enabled: false,
            category: Some("identity".to_string()),
            vendor: Some("Okta".to_string()),
            product: Some("Okta".to_string()),
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values: Some(vec!["okta".to_string()]),
            validated: true,
            validation_error: None,
            deployed: true,
            deployed_at: Some(now),
            first_deployed_at: Some(now),
            enabled: true,
            auto_heal_enabled: false,
            lifecycle_status: "active".to_string(),
            stale_alert_enabled: false,
            stale_threshold_minutes: 60,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            source_parser_repository_id: None,
            source_parser_path: None,
            source_parser_linked: false,
            created_at: now,
            updated_at: now,
            pipeline_updated_at: None,
        };
        let active_version = nanosiem_core::LogSourceVersion {
            id: 1,
            log_source_id: id,
            version_number: 1,
            parser_vrl: base_source.parser_vrl.clone(),
            output_fields: None,
            is_active: true,
            created_at: now,
            created_by: None,
            change_reason: "publish".to_string(),
            reverted_from_version: None,
            extension_vrl: None,
            extension_enabled: false,
        };

        let jobs_created = Arc::new(AtomicUsize::new(0));
        let run_wait_false = |source: nanosiem_core::LogSource,
                              active: Option<nanosiem_core::LogSourceVersion>,
                              is_nanostore: bool,
                              ingest_urls: Vec<String>| {
            let jobs = Arc::clone(&jobs_created);
            async move {
                precheck_deploy_unpublished_changes(
                    &source,
                    active.as_ref(),
                    is_nanostore,
                    is_nanostore.then_some("default"),
                    &ingest_urls,
                    None,
                )
                .await?;
                // Simulated `?wait=false` job spawn (only reached if precheck passed!)
                jobs.fetch_add(1, Ordering::SeqCst);
                Ok::<axum::http::StatusCode, ApiError>(axum::http::StatusCode::ACCEPTED)
            }
        };

        // 1. Unpublished parser edit in nano/spool mode -> immediate 409, zero deploy jobs spawned.
        let mut edited = base_source.clone();
        edited.parser_vrl = ".class_uid = 3002\n.edited = true".to_string();
        let err_nano = run_wait_false(edited.clone(), Some(active_version.clone()), true, vec![])
            .await
            .expect_err("nano/spool unpublished parser edit must fail 409 before spawning job");
        assert_eq!(err_nano.status_code(), axum::http::StatusCode::CONFLICT);
        assert!(err_nano.to_string().contains("nano/spool"));
        assert!(err_nano.to_string().contains("/publish"));
        assert_eq!(jobs_created.load(Ordering::SeqCst), 0);

        // 2. Unpublished parser edit in ClickHouse/Vector mode -> immediate 409 with Vector wording, zero jobs!
        let err_vec = run_wait_false(edited, Some(active_version.clone()), false, vec![])
            .await
            .expect_err("ClickHouse/Vector unpublished parser edit must fail 409 before spawning job");
        assert_eq!(err_vec.status_code(), axum::http::StatusCode::CONFLICT);
        assert!(err_vec.to_string().contains("Vector"));
        assert!(err_vec.to_string().contains("/publish"));
        assert_eq!(jobs_created.load(Ordering::SeqCst), 0);

        // 3. Normalized `extension_vrl`: Some("") vs active None must NOT conflict!
        let mut empty_ext = base_source.clone();
        empty_ext.extension_vrl = Some(String::new());
        let ok_empty = run_wait_false(empty_ext, Some(active_version.clone()), false, vec![])
            .await
            .expect("Some(\"\") vs None extension_vrl must not trigger 409");
        assert_eq!(ok_empty, axum::http::StatusCode::ACCEPTED);
        assert_eq!(jobs_created.load(Ordering::SeqCst), 1);

        // 4. Live routing drift in nano/spool mode -> immediate 409 before spawning job!
        let tid = nanosiem_core::typeid::encode(nanosiem_core::typeid::log_source::PREFIX, &id);
        let tid_resp = tid.clone();
        let status_app = Router::new().route(
            "/internal/parsers/pipeline/status",
            get(move || {
                let tid_resp = tid_resp.clone();
                async move {
                    Json(nano_spool::ingest::pipeline_control::PipelineStatusResponse {
                        ok: true,
                        pipelines: vec![nano_spool::ingest::pipeline_control::PipelineStatusItem {
                            tenant_id: "default".to_string(),
                            name: "okta".to_string(),
                            match_values: vec!["okta".to_string()],
                            ocsf_version: "1.10.0".to_string(),
                            revision: Some(1),
                            log_source_id: Some(tid_resp),
                            vrl_sha256: "abc".to_string(),
                            vrl_bytes: 16,
                            updated_at_ms: 1000,
                        }],
                        pipeline_dropped_events: 0,
                        warnings: Vec::new(),
                    })
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let h = tokio::spawn(async move {
            let _ = axum::serve(listener, status_app).await;
        });
        let mut drifted_routing = base_source.clone();
        drifted_routing.match_values = Some(vec!["aws_cloudtrail".to_string()]);
        let err_route = run_wait_false(
            drifted_routing,
            Some(active_version.clone()),
            true,
            vec![url.clone()],
        )
        .await
        .expect_err("live routing drift must fail 409 before spawning wait=false job");
        assert_eq!(err_route.status_code(), axum::http::StatusCode::CONFLICT);
        assert!(err_route.to_string().contains("/publish"));
        assert_eq!(jobs_created.load(Ordering::SeqCst), 1);

        // 5. Clean re-deploy (matching live routing & parser) passes precheck -> 202 Accepted!
        let ok_clean = run_wait_false(base_source, Some(active_version), true, vec![url])
            .await
            .expect("clean re-deploy must pass precheck");
        assert_eq!(ok_clean, axum::http::StatusCode::ACCEPTED);
        assert_eq!(jobs_created.load(Ordering::SeqCst), 2);
        h.abort();

        // 6. OpenAPI contract: `POST /api/log-sources/{id}/deploy` documents 409 Conflict!
        let spec = serde_json::to_value(LogSourcesApiDoc::openapi()).unwrap();
        let resp_409 = &spec["paths"]["/api/log-sources/{id}/deploy"]["post"]["responses"]["409"];
        assert!(
            resp_409.is_object(),
            "deploy_log_source OpenAPI spec must document 409 Conflict: {resp_409}"
        );
    }
}

#[cfg(test)]
#[path = "log_sources_delete_audit_tests.rs"]
mod delete_audit_tests;
