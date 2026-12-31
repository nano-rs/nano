// SPDX-License-Identifier: AGPL-3.0-or-later

//! Connect-first onboarding endpoints (NAN-4912 phase 2, open core).
//!
//! * `GET  /api/log-sources/connect-status`: per-source state ("awaiting data",
//!   "receiving, not parsed", "receiving", ...) for the list and Getting started.
//! * `GET  /api/log-sources/{id}/connect-status`: one source, plus the tokens
//!   bound to it (the Add data Connect step and the detail page).
//! * `GET  /api/log-sources/unassigned`: route keys that arrive with no log
//!   source, and unbound ingest tokens.
//! * `POST /api/log-sources/unassigned/convert`: turn an unassigned key into a
//!   draft source (and bind an unbound token) without changing any token.
//!
//! The state is read from the per-source rollup with the caller's source scope
//! (NAN-2059): `log_sources:view` authorizes a source's configuration, not the
//! data it ingested, so a denied source reads as idle and a denied key is never
//! listed as unassigned.

use std::collections::HashMap;

use axum::{
    extract::{Path, State},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, INGEST_TOKEN_BOUND, LOG_SOURCE_CREATED,
};
use nanosiem_core::auth::{permissions, ScopeSet};
use nanosiem_core::ingest_tokens::{IngestToken, InstallTokenMode};
use nanosiem_parsers::log_sources::connect::{
    claimed_route_keys_for_log_sources, connect_statuses_enriched_with_post_publish,
    convert_unassigned, removed_unassigned_keys, scope_denies_log_source, set_aside_removed,
    unassigned_sources,
    ConnectState, ConvertError, ConvertUnassignedRequest, ConvertUnassignedResponse,
    LogSourceConnectStatus, RemovedUnassignedSource, SourceActivity, SourceActivityReader,
    UnassignedSource, ACTIVITY_WINDOW_HOURS,
};
use nanosiem_parsers::log_sources::health_series::{
    active_parser_published_at, hour_floor, read_hours, source_route_keys, HealthPolicy,
    HealthSeriesReader, HourlyCount, SmartSourceHealthState, SourceHistoricalSummary,
    SourceHourlyBucket, DEFAULT_SERIES_HOURS,
};
use nanosiem_core::typeid::TypeIdParam;
use nanosiem_parsers::log_sources::LogSource;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::ingest_tokens::service_error;
use super::log_source_health_series::{
    bound_source_cache_keys, overview_parse_and_history, SourceHealthCacheKey,
};
use super::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

/// `GET /api/log-sources/{id}/connect-status`.
#[derive(Debug, Serialize, ToSchema)]
pub struct LogSourceConnectDetail {
    #[serde(flatten)]
    pub status: LogSourceConnectStatus,
    /// Tokens bound to this source that are not revoked. A caller who may not
    /// read the source's events sees no usage (`request_count`, `last_used_at`).
    pub tokens: Vec<IngestToken>,
}

/// How often and when a token was used is live telemetry of its source, like
/// the activity in [`LogSourceConnectStatus`] (NAN-6317).
fn blank_denied_usage(scope: &ScopeSet, source: &LogSource, tokens: &mut [IngestToken]) {
    if !scope_denies_log_source(scope, source) {
        return;
    }
    for token in tokens {
        token.request_count = 0;
        token.last_used_at = None;
    }
}

/// `GET /api/log-sources/unassigned`.
#[derive(Debug, Serialize, ToSchema)]
pub struct UnassignedSourcesResponse {
    /// The window `sources` covers.
    pub window_hours: i64,
    /// Route keys that arrived with no log source claiming them, busiest first.
    pub sources: Vec<UnassignedSource>,
    /// Route keys of recently deleted log sources whose events stopped by the
    /// delete (NAN-5770): the deleted source's stream winding down, not a new
    /// sender. Same rules as SIEM Health's removed sources (NAN-5760): only a
    /// deployed or token-bound source's literal, non-reserved key, and a key
    /// that keeps arriving after the delete stays in `sources`.
    pub removed_sources: Vec<RemovedUnassignedSource>,
    /// Tokens whose source was deleted: Vector refuses them until they are
    /// bound (convert one into a source, or bind it on Ingest tokens).
    pub unbound_tokens: Vec<IngestToken>,
    /// `legacy_multiplex` explains most unassigned keys: the install token is
    /// routed by what each sender declares.
    pub install_token_mode: InstallTokenMode,
}

fn reader(state: &AppState) -> SourceActivityReader {
    let pool = state.dual_pool();
    SourceActivityReader::new(pool.clickhouse().clone(), pool.table_names())
}

fn activity_unavailable(error: String) -> ApiError {
    tracing::warn!(%error, "log source activity scan failed");
    ApiError::ServiceUnavailable("Source activity is unavailable (ClickHouse)".into())
}

/// The unassigned inventory: every key arriving, busiest first (capped).
async fn inventory_activity(state: &AppState, auth: &AuthContext) -> Result<Vec<SourceActivity>, ApiError> {
    if let Some(ref nano) = state.nano_ocsf {
        return Ok(nano.for_tenant(auth.explicit_tenant_id()).source_activity(
            None,
            ACTIVITY_WINDOW_HOURS,
            &auth.effective_viewer_scope(),
            chrono::Utc::now(),
        ));
    }
    reader(state)
        .activity(ACTIVITY_WINDOW_HOURS, &auth.effective_viewer_scope())
        .await
        .map_err(activity_unavailable)
}

/// Activity for known sources only: exactly their claimed keys, uncapped, so a
/// quiet source among many noisy unassigned keys still reads as receiving.
async fn known_activity(
    state: &AppState,
    auth: &AuthContext,
    sources: &[nanosiem_parsers::log_sources::LogSource],
) -> Result<Vec<SourceActivity>, ApiError> {
    let keys: Vec<String> = claimed_route_keys_for_log_sources(sources)
        .into_iter()
        .collect();
    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
        let scope = auth.effective_viewer_scope();
        return tokio::task::spawn_blocking(move || {
            scoped_nano.source_activity(Some(&keys), ACTIVITY_WINDOW_HOURS, &scope, Utc::now())
        })
        .await
        .map_err(|e| activity_unavailable(format!("source_activity worker failed: {e}")));
    }
    reader(state)
        .activity_for(&keys, ACTIVITY_WINDOW_HOURS, &auth.effective_viewer_scope())
        .await
        .map_err(activity_unavailable)
}

/// Admission for the unassigned inventory (codex P1-1). Unassigned keys are
/// sender-chosen `source_type` values with no registered source, so the deny
/// set cannot hide them (nothing restricted them yet): naming them with their
/// volumes is the live source inventory, gated like `/api/source-types`
/// (`ensure_source_inventory_access`) on top of `log_sources:view`.
///
/// The connect-status endpoints stay on `log_sources:view` alone: they report
/// only REGISTERED sources the caller can already list, scope-filtered like
/// `/api/log-sources/{id}/health` and `/ingestion-history` (NAN-2059).
pub(crate) fn ensure_unassigned_access(auth: &AuthContext) -> Result<(), ApiError> {
    ensure_permission(auth, permissions::LOG_SOURCES_VIEW)?;
    nanosiem_api_lib::ensure_source_inventory_access(auth)
}

fn health_series_reader(state: &AppState) -> HealthSeriesReader {
    let pool = state.dual_pool();
    HealthSeriesReader::new(pool.clickhouse().clone(), pool.table_names())
}

/// Load 7-day hourly counts, 24h parse rates, and historical summaries for `sources`
/// under the caller's source scope, powering 24h sparklines, normal volume bands,
/// and smart health states on `connect-status` (NAN-6187).
///
/// NAN-6187 P1-4: surfaces core rollup/overview read failures as `503` instead
/// of falling back to empty counts (which would render false all-clear / zeroed
/// sparklines). Optional parse-rate telemetry (`parser_health_5m`) still fails
/// open to empty so pre-rollup schemas keep working.
async fn load_volume_enrichment(
    state: &AppState,
    auth: &AuthContext,
    sources: &[nanosiem_parsers::log_sources::LogSource],
    now: DateTime<Utc>,
) -> Result<
    (
        Vec<HourlyCount>,
        DateTime<Utc>,
        HashMap<Uuid, f64>,
        HashMap<Uuid, (f64, u64)>,
        HashMap<String, SourceHistoricalSummary>,
        bool,
    ),
    ApiError,
> {
    let scope = auth.effective_viewer_scope();
    let hours = read_hours(DEFAULT_SERIES_HOURS);
    let default_start = hour_floor(now) - Duration::hours(hours);
    let keys: Vec<String> = claimed_route_keys_for_log_sources(sources)
        .into_iter()
        .collect();
    if keys.is_empty() {
        return Ok((
            Vec::new(),
            default_start,
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            state.nano_ocsf.is_none(),
        ));
    }

    // NAN-6222: Collect per-source post-publish cutoffs `max(now - 24h, parser_published_at)`
    // for every live non-passthrough parser deployed within the last 24h.
    let window_floor = now - Duration::hours(ACTIVITY_WINDOW_HOURS);
    let recent_cutoffs_by_source: HashMap<Uuid, DateTime<Utc>> = sources
        .iter()
        .filter(|s| s.kind != "enrichment")
        .filter_map(|s| {
            let published_at = active_parser_published_at(s)?;
            if now.signed_duration_since(published_at) <= Duration::hours(ACTIVITY_WINDOW_HOURS) {
                Some((s.id, published_at.max(window_floor)))
            } else {
                None
            }
        })
        .collect();

    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
        let (counts, data_start) = scoped_nano
            .hourly_source_counts(Some(keys), hours, now, &scope)
            .await
            .map_err(|e| activity_unavailable(format!("nano hourly_source_counts failed: {e:#}")))?;

        let mut cutoffs_by_key_ms: HashMap<String, i64> = HashMap::new();
        for s in sources.iter().filter(|s| s.kind != "enrichment") {
            if let Some(cutoff) = recent_cutoffs_by_source.get(&s.id) {
                let ms = cutoff.timestamp_millis();
                for key in source_route_keys(s) {
                    cutoffs_by_key_ms
                        .entry(key)
                        .and_modify(|cur| *cur = (*cur).max(ms))
                        .or_insert(ms);
                }
            }
        }

        let nano_ov = std::sync::Arc::clone(&scoped_nano);
        let scope_ov = scope.clone();
        let (overview, post_publish_by_key) = tokio::task::spawn_blocking(move || {
            let ov = nano_ov.telemetry_overview(&scope_ov, now);
            let post_pub = if cutoffs_by_key_ms.is_empty() {
                HashMap::new()
            } else {
                nano_ov.post_publish_parse_counts(&cutoffs_by_key_ms, &scope_ov, now)
            };
            (ov, post_pub)
        })
        .await
        .map_err(|e| {
            activity_unavailable(format!("nano telemetry_overview join failed: {e:#}"))
        })?;
        let (parse_rates, historical) = overview_parse_and_history(&overview, sources);
        let mut post_publish_parse_rates: HashMap<Uuid, (f64, u64)> = HashMap::new();
        for s in sources.iter().filter(|s| s.kind != "enrichment") {
            if !recent_cutoffs_by_source.contains_key(&s.id) {
                continue;
            }
            let mut typed = 0u64;
            let mut unclassified = 0u64;
            for key in source_route_keys(s) {
                if let Some(&(t, u)) = post_publish_by_key.get(&key) {
                    typed = typed.saturating_add(t);
                    unclassified = unclassified.saturating_add(u);
                }
            }
            let attempts = typed.saturating_add(unclassified);
            if attempts > 0 {
                let pct = ((typed as f64 / attempts as f64) * 100.0).clamp(0.0, 100.0);
                post_publish_parse_rates.insert(s.id, (pct, attempts));
            }
        }
        return Ok((
            counts,
            data_start,
            parse_rates,
            post_publish_parse_rates,
            historical,
            false,
        ));
    }

    let reader = health_series_reader(state);
    let counts = reader
        .read_counts(&keys, hours, &scope)
        .await
        .map_err(activity_unavailable)?;
    let source_ids: Vec<Uuid> = sources
        .iter()
        .filter(|s| s.kind != "enrichment" && s.deployed)
        .map(|s| s.id)
        .collect();
    let parse_rates = reader.read_parse_rates_24h(&source_ids, &scope).await;
    let post_publish_parse_rates = reader
        .read_parse_rates_post_publish(&recent_cutoffs_by_source, &scope)
        .await;
    Ok((
        counts,
        default_start,
        parse_rates,
        post_publish_parse_rates,
        HashMap::new(),
        true,
    ))
}

#[derive(Clone)]
pub(crate) struct ConnectStatusTelemetry {
    activity: Vec<SourceActivity>,
    counts: Vec<HourlyCount>,
    data_start: DateTime<Utc>,
    parse_rates: HashMap<Uuid, f64>,
    post_publish_parse_rates: HashMap<Uuid, (f64, u64)>,
    historical: HashMap<String, SourceHistoricalSummary>,
    history_bounded_to_7d: bool,
}

fn api_error_to_cached_msg(err: ApiError) -> String {
    match err {
        ApiError::ServiceUnavailable(msg) => msg,
        other => format!("{other:?}"),
    }
}

/// Per-source connect state for every log source.
#[utoipa::path(
    get,
    path = "/api/log-sources/connect-status",
    tag = "log_sources",
    responses(
        (status = 200, description = "Connect state, 24h sparkline, 7-day normal volume band, and smart health state per log source", body = Vec<LogSourceConnectStatus>),
        (status = 403, description = "Forbidden"),
        (status = 503, description = "Source telemetry store unavailable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_connect_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<Vec<LogSourceConnectStatus>>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let sources = state.log_source_service.list(None).await?;
    let tokens = visible_tokens(&state, &auth).await?;
    let scope = auth.effective_viewer_scope();
    let now = Utc::now();
    let cache_key = SourceHealthCacheKey::from_auth_and_scope(
        &auth,
        &scope,
        read_hours(DEFAULT_SERIES_HOURS),
        hour_floor(now).timestamp(),
        bound_source_cache_keys(&sources, true),
    );
    let telemetry = state
        .connect_status_cache
        .get_or_try_compute(cache_key, || async {
            let activity = known_activity(&state, &auth, &sources)
                .await
                .map_err(api_error_to_cached_msg)?;
            let (
                counts,
                data_start,
                parse_rates,
                post_publish_parse_rates,
                historical,
                history_bounded_to_7d,
            ) = load_volume_enrichment(&state, &auth, &sources, now)
                .await
                .map_err(api_error_to_cached_msg)?;
            Ok::<_, String>(ConnectStatusTelemetry {
                activity,
                counts,
                data_start,
                parse_rates,
                post_publish_parse_rates,
                historical,
                history_bounded_to_7d,
            })
        })
        .await
        .map_err(ApiError::ServiceUnavailable)?;
    Ok(Json(connect_statuses_enriched_with_post_publish(
        &sources,
        &telemetry.activity,
        &tokens,
        &telemetry.counts,
        telemetry.data_start,
        &telemetry.parse_rates,
        &telemetry.post_publish_parse_rates,
        &telemetry.historical,
        &scope,
        now,
        &HealthPolicy::default(),
        telemetry.history_bounded_to_7d,
    )))
}

/// Ingest tokens carry no tenant, so a caller limited to one sees none of them,
/// nor what they were used for (NAN-6308).
pub(crate) async fn visible_tokens(
    state: &AppState,
    auth: &AuthContext,
) -> Result<Vec<IngestToken>, ApiError> {
    if auth.is_limited_to_one_tenant() {
        return Ok(Vec::new());
    }
    state.ingest_token_service.list().await.map_err(service_error)
}

/// One log source's connect state and the tokens bound to it.
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/connect-status",
    tag = "log_sources",
    params(("id" = String, Path, description = "Log source ID")),
    responses(
        (status = 200, description = "Connect state, 24h sparkline, 7-day normal volume band, smart health state, and bound tokens", body = LogSourceConnectDetail),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found"),
        (status = 503, description = "Source telemetry store unavailable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_connect_status(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<Json<LogSourceConnectDetail>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let source = state.log_source_service.get(*id).await?;
    let mut tokens: Vec<IngestToken> = visible_tokens(&state, &auth)
        .await?
        .into_iter()
        .filter(|t| t.source_id == Some(source.id) && t.state != "revoked")
        .collect();
    let slice = std::slice::from_ref(&source);
    let activity = known_activity(&state, &auth, slice).await?;
    let now = Utc::now();
    let (
        counts,
        data_start,
        parse_rates,
        post_publish_parse_rates,
        historical,
        history_bounded_to_7d,
    ) = load_volume_enrichment(&state, &auth, slice, now).await?;
    let scope = auth.effective_viewer_scope();
    let status = connect_statuses_enriched_with_post_publish(
        slice,
        &activity,
        &tokens,
        &counts,
        data_start,
        &parse_rates,
        &post_publish_parse_rates,
        &historical,
        &scope,
        now,
        &HealthPolicy::default(),
        history_bounded_to_7d,
    )
    .pop()
    .ok_or_else(|| ApiError::NotFound("Enrichment sources have no connect state".into()))?;
    blank_denied_usage(&scope, &source, &mut tokens);
    Ok(Json(LogSourceConnectDetail { status, tokens }))
}

/// Route keys that arrive with no log source, and unbound tokens.
#[utoipa::path(
    get,
    path = "/api/log-sources/unassigned",
    tag = "log_sources",
    responses(
        (status = 200, description = "Unassigned sources", body = UnassignedSourcesResponse),
        (status = 403, description = "Forbidden: needs log_sources:view and live source-inventory access (search:execute, log_sources:create, detections:view or source_scopes:view)"),
        (status = 503, description = "ClickHouse unavailable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_unassigned_sources(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<UnassignedSourcesResponse>, ApiError> {
    ensure_unassigned_access(&auth)?;
    let sources = state.log_source_service.list(None).await?;
    let activity = inventory_activity(&state, &auth).await?;
    let service = &state.ingest_token_service;
    let unbound_tokens = service
        .list()
        .await
        .map_err(service_error)?
        .into_iter()
        .filter(|t| t.state == "unbound")
        .collect();
    let settings = service.settings().await.map_err(service_error)?;
    let removed = removed_unassigned_keys(&state.pool, &activity).await;
    let (offered, removed_sources) = set_aside_removed(unassigned_sources(&sources, &activity), &removed);
    Ok(Json(UnassignedSourcesResponse {
        window_hours: ACTIVITY_WINDOW_HOURS,
        sources: offered,
        removed_sources,
        unbound_tokens,
        install_token_mode: settings.install_token_mode,
    }))
}

fn convert_error(error: ConvertError) -> ApiError {
    match error {
        ConvertError::InvalidKey(message) => ApiError::BadRequest(message),
        ConvertError::AlreadyClaimed(owner, key) => ApiError::Conflict(format!(
            "Log source {owner:?} already receives source key {key:?}"
        )),
        ConvertError::TokenNotUnbound(message) => ApiError::Conflict(message),
        ConvertError::Token(error) => service_error(error),
        ConvertError::Source(error) => error.into(),
        ConvertError::Database(error) => {
            tracing::error!(%error, "unassigned conversion lock failed");
            ApiError::ServiceUnavailable("Could not serialise the conversion; retry".into())
        }
    }
}

/// Converts an unassigned source key into a draft log source. No token value
/// changes: senders keep their configuration. Naming an unbound token binds it.
#[utoipa::path(
    post,
    path = "/api/log-sources/unassigned/convert",
    tag = "log_sources",
    request_body = ConvertUnassignedRequest,
    responses(
        (status = 200, description = "Draft source created (and token bound)", body = ConvertUnassignedResponse),
        (status = 400, description = "The key cannot name a source (unsafe characters or platform-assigned)"),
        (status = 403, description = "Forbidden: log_sources:create; binding a token also needs settings:system"),
        (status = 404, description = "Token not found"),
        (status = 409, description = "Another source already receives this key, the name is taken, or the token is not unbound"),
        (status = 503, description = "Token delivery to Vector is not configured"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn convert_unassigned_source(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<ConvertUnassignedRequest>,
) -> Result<Json<ConvertUnassignedResponse>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_CREATE)?;
    if request.credential_id.is_some() {
        // Binding a token is a token-management action (as on Ingest tokens).
        ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    }
    let route_key = request.route_key.trim().to_string();
    let response = convert_unassigned(
        &state.pool,
        &state.log_source_service,
        &state.ingest_token_service,
        request,
        Some(auth.user_id()),
    )
    .await
    .map_err(convert_error)?;

    let source = &response.log_source;
    state.emit_audit(
        AuditEvent::builder(AuditSource::LogSource, LOG_SOURCE_CREATED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("log_source", Some(source.id), Some(source.name.clone()))
            .details(serde_json::json!({
                "converted_from_unassigned": route_key,
                "lifecycle_status": source.lifecycle_status,
            }))
            .client_context(&client)
            .build(),
    );
    if let Some(token) = &response.bound_token {
        state.emit_audit_durable(
            AuditEvent::builder(AuditSource::Settings, INGEST_TOKEN_BOUND)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("ingest_token", Some(token.credential_id), Some(token.name.clone()))
                .details(serde_json::json!({
                    "source_id": source.id,
                    "via": "unassigned_convert",
                    "publication_pending": response.publication_pending,
                }))
                .client_context(&client)
                .build(),
        ).await;
    }
    Ok(Json(response))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        list_connect_status,
        get_connect_status,
        list_unassigned_sources,
        convert_unassigned_source
    ),
    components(schemas(
        LogSourceConnectStatus,
        LogSourceConnectDetail,
        ConnectState,
        SourceHourlyBucket,
        SmartSourceHealthState,
        UnassignedSource,
        RemovedUnassignedSource,
        UnassignedSourcesResponse,
        ConvertUnassignedRequest,
        ConvertUnassignedResponse
    )),
    tags((name = "log_sources", description = "Log source management"))
)]
pub struct LogSourceConnectApiDoc;

#[cfg(test)]
#[path = "log_source_connect_tests.rs"]
mod tests;
