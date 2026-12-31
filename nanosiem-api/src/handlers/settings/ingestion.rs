// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5217: the cluster-wide ingestion pause.
//!
//! - GET  /api/settings/ingestion/pause   - state (PostgreSQL) + ClickHouse guard
//! - POST /api/settings/ingestion/pause   - pause manually
//! - POST /api/settings/ingestion/resume  - resume (manual or automatic pause)
//! - GET  /api/internal/ingest-admission  - nginx auth_request: 204 admit, 423 paused
//!
//! The state lives in `system_settings`, so every app host reports the same
//! answer. See `nanosiem_core::settings::ingestion_pause` for how a pause is
//! enforced on every ingest path.

use axum::{
    extract::State,
    http::{header, HeaderValue, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, INGESTION_PAUSED, INGESTION_RESUMED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::enrichment::nano_feeds;
use nanosiem_core::settings::{
    IngestionGuardState, IngestionPauseError, IngestionPauseSource, IngestionPauseState,
    PAUSED_RETRY_AFTER_SECS,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::{ApiError, ErrorResponse};
use crate::handlers::AuditExt;
use crate::middleware::{ensure_any_permission, ensure_permission, AuthContext};
use crate::state::AppState;

/// Ingestion pause status.
#[derive(Debug, Serialize, ToSchema)]
pub struct IngestionPauseStatusResponse {
    /// Whether ingestion is paused, cluster-wide.
    pub paused: bool,
    /// `disk_pressure` (automatic, lifted when disk usage recovers) or
    /// `manual` (lifted only by an administrator).
    pub source: Option<IngestionPauseSource>,
    pub reason: Option<String>,
    pub paused_at: Option<chrono::DateTime<chrono::Utc>>,
    pub paused_by: Option<uuid::Uuid>,
    /// Whether ClickHouse currently refuses writes by the ingest users:
    /// `applied`, `absent` or `unknown`. While paused, `absent` means the
    /// guard is pending (the jobs leader re-applies it every check).
    pub clickhouse_guard: IngestionGuardState,
    /// The ClickHouse users the guard applies to.
    pub clickhouse_users: Vec<String>,
    /// Whether the disk-pressure monitor may pause automatically
    /// (`DISK_PRESSURE_PAUSE_INGESTION`).
    pub auto_pause_enabled: bool,
}

/// Body of `POST /api/settings/ingestion/pause`.
#[derive(Debug, Default, Deserialize, ToSchema)]
pub struct PauseIngestionRequest {
    /// Why ingestion is paused (shown in the UI and the audit log).
    #[serde(default)]
    pub reason: Option<String>,
}

fn unavailable(error: IngestionPauseError) -> ApiError {
    tracing::error!(%error, "ingestion pause");
    ApiError::ServiceUnavailable("Ingestion pause state is unavailable".to_string())
}

/// Request body pushed to `POST {NANO_OCSF_URL}/internal/ingest/pause` (NAN-6080).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NanostoreIngestPausePayload {
    pub paused: bool,
    pub reason: Option<String>,
}

/// Response body read from `GET {NANO_OCSF_URL}/internal/ingest/status` (NAN-6080).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NanostoreIngestStatus {
    pub paused: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub dynamic_tokens_loaded: usize,
    #[serde(default)]
    pub syslog_udp: Option<String>,
    #[serde(default)]
    pub syslog_tcp: Option<String>,
}

fn is_nano_ocsf(state: &AppState) -> bool {
    state.nano_ocsf.is_some() || nano_feeds::is_nano_ocsf_mode()
}

/// Push pause/resume state to every configured `nanostore` node via
/// `POST {base_url}/internal/ingest/pause` (`X-Nano-Internal-Token`).
pub async fn push_ingestion_pause_to_nanostore(
    http: &reqwest::Client,
    base_urls: &[String],
    internal_token: Option<&str>,
    paused: bool,
    reason: Option<String>,
) -> Result<usize, String> {
    if base_urls.is_empty() {
        return Ok(0);
    }
    let payload = NanostoreIngestPausePayload { paused, reason };
    let mut synced = 0usize;
    let mut errors = Vec::new();
    for base in base_urls {
        let url = format!("{}/internal/ingest/pause", base.trim_end_matches('/'));
        let mut req = http
            .post(&url)
            .timeout(std::time::Duration::from_secs(5))
            .json(&payload);
        if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
            req = req.header(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER, tok);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => synced += 1,
            Ok(resp) => errors.push(format!("{url}: HTTP {}", resp.status())),
            Err(err) => errors.push(format!("{url}: {err}")),
        }
    }
    if synced == 0 && !errors.is_empty() {
        Err(format!(
            "failed syncing ingestion pause state to nanostore: {}",
            errors.join("; ")
        ))
    } else {
        if !errors.is_empty() {
            tracing::warn!(
                synced,
                errors = %errors.join("; "),
                "Partial failure syncing ingestion pause state to nanostore"
            );
        }
        Ok(synced)
    }
}

/// Convenience wrapper reading `nanostore` URLs and internal control token from env.
pub async fn sync_ingestion_pause_to_nanostore(
    paused: bool,
    reason: Option<String>,
) -> Result<usize, String> {
    let base_urls = nano_feeds::resolve_nano_ocsf_base_urls();
    if base_urls.is_empty() {
        return Ok(0);
    }
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_default();
    push_ingestion_pause_to_nanostore(&http, &base_urls, token.as_deref(), paused, reason).await
}

async fn sync_ingestion_pause_to_nanostore_inner(
    pool: &sqlx::PgPool,
    paused: bool,
    reason: Option<String>,
    notify_pg: bool,
) -> Result<usize, String> {
    if notify_pg {
        nanosiem_core::nanostore_control_plane::notify_control_plane(
            pool,
            nanosiem_core::nanostore_control_plane::DOMAIN_PAUSE,
        )
        .await;
    }
    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(pool).await;
    if base_urls.is_empty() {
        return Ok(0);
    }
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_default();
    push_ingestion_pause_to_nanostore(&http, &base_urls, token.as_deref(), paused, reason).await
}

/// Dynamic PG-aware pause propagation: broadcasts `pg_notify('nanostore_control_plane', 'pause')`
/// and pushes directly to every active ingest replica discovered in `nanostore_ingest_nodes`
/// (falling back to static `NANO_OCSF_INGEST_URLS`).
pub async fn sync_ingestion_pause_to_nanostore_with_pool(
    pool: &sqlx::PgPool,
    paused: bool,
    reason: Option<String>,
) -> Result<usize, String> {
    sync_ingestion_pause_to_nanostore_inner(pool, paused, reason, true).await
}

/// Startup / periodic leader reconcile pushing the persisted PostgreSQL pause state to
/// `nanostore` without emitting redundant `pg_notify` wakeups on no-op 30s ticks.
pub async fn sync_initial_ingestion_pause_to_nanostore(state: &AppState) -> Result<usize, String> {
    let pause = state
        .ingestion_pause
        .state()
        .await
        .map_err(|e| format!("reading ingestion pause state: {e}"))?;
    sync_ingestion_pause_to_nanostore_inner(&state.pool, pause.paused, pause.reason, false).await
}

/// Fetch live ingest pause & dynamic-token status from `GET {base_url}/internal/ingest/status`.
pub async fn fetch_nanostore_ingest_status_from(
    http: &reqwest::Client,
    base_url: &str,
    internal_token: Option<&str>,
) -> Option<NanostoreIngestStatus> {
    let url = format!("{}/internal/ingest/status", base_url.trim_end_matches('/'));
    let mut req = http.get(&url).timeout(std::time::Duration::from_secs(3));
    if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
        req = req.header(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER, tok);
    }
    let resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<NanostoreIngestStatus>().await.ok()
}

/// Aggregated live ingest status across all configured `nanostore` nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggregatedNanostoreIngestStatus {
    pub total_nodes: usize,
    pub responding_nodes: usize,
    pub paused_nodes: usize,
    pub any_paused: bool,
    pub all_paused: bool,
    pub reason: Option<String>,
    pub dynamic_tokens_loaded: usize,
    pub syslog_udp: Option<String>,
    pub syslog_tcp: Option<String>,
}

/// Aggregate per-node `/internal/ingest/status` snapshots into cluster-wide pause & guard state.
pub fn aggregate_nanostore_ingest_statuses(
    total_nodes: usize,
    statuses: &[NanostoreIngestStatus],
) -> Option<AggregatedNanostoreIngestStatus> {
    if total_nodes == 0 || statuses.is_empty() {
        return None;
    }
    let responding_nodes = statuses.len();
    let paused_nodes = statuses.iter().filter(|s| s.paused).count();
    let any_paused = paused_nodes > 0;
    let all_paused = responding_nodes == total_nodes && paused_nodes == total_nodes;
    let reason = statuses
        .iter()
        .filter(|s| s.paused)
        .find_map(|s| s.reason.clone())
        .or_else(|| statuses.iter().find_map(|s| s.reason.clone()));
    let dynamic_tokens_loaded = statuses.iter().map(|s| s.dynamic_tokens_loaded).sum();
    let syslog_udp = statuses.iter().find_map(|s| s.syslog_udp.clone());
    let syslog_tcp = statuses.iter().find_map(|s| s.syslog_tcp.clone());
    Some(AggregatedNanostoreIngestStatus {
        total_nodes,
        responding_nodes,
        paused_nodes,
        any_paused,
        all_paused,
        reason,
        dynamic_tokens_loaded,
        syslog_udp,
        syslog_tcp,
    })
}

/// Fetch live ingest status across ALL configured `nanostore` nodes and aggregate.
pub async fn fetch_all_nanostore_ingest_statuses_from(
    http: &reqwest::Client,
    base_urls: &[String],
    internal_token: Option<&str>,
) -> Option<AggregatedNanostoreIngestStatus> {
    if base_urls.is_empty() {
        return None;
    }
    let futs = base_urls
        .iter()
        .map(|base| fetch_nanostore_ingest_status_from(http, base, internal_token));
    let results: Vec<NanostoreIngestStatus> = futures::future::join_all(futs)
        .await
        .into_iter()
        .flatten()
        .collect();
    aggregate_nanostore_ingest_statuses(base_urls.len(), &results)
}

/// Fetch live ingest status from all configured `nanostore` nodes (multi-node aware).
pub async fn fetch_nanostore_ingest_status() -> Option<NanostoreIngestStatus> {
    let agg = fetch_all_nanostore_ingest_statuses().await?;
    Some(NanostoreIngestStatus {
        paused: agg.any_paused,
        reason: agg.reason,
        dynamic_tokens_loaded: agg.dynamic_tokens_loaded,
        syslog_udp: agg.syslog_udp,
        syslog_tcp: agg.syslog_tcp,
    })
}

/// Fetch aggregated live ingest status across all active `nanostore` nodes (dynamic PG roster
/// with static fallback).
pub async fn fetch_all_nanostore_ingest_statuses_with_pool(
    pool: &sqlx::PgPool,
) -> Option<AggregatedNanostoreIngestStatus> {
    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(pool).await;
    if base_urls.is_empty() {
        return None;
    }
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap_or_default();
    fetch_all_nanostore_ingest_statuses_from(&http, &base_urls, token.as_deref()).await
}

/// Fetch aggregated live ingest status across all configured `nanostore` nodes.
pub async fn fetch_all_nanostore_ingest_statuses() -> Option<AggregatedNanostoreIngestStatus> {
    let base_urls = nano_feeds::resolve_nano_ocsf_base_urls();
    if base_urls.is_empty() {
        return None;
    }
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap_or_default();
    fetch_all_nanostore_ingest_statuses_from(&http, &base_urls, token.as_deref()).await
}

pub(crate) fn derive_nanostore_guard_state(
    pg_paused: bool,
    live: Option<&AggregatedNanostoreIngestStatus>,
) -> (bool, Option<String>, IngestionGuardState) {
    match live {
        Some(agg) => {
            let paused = pg_paused || agg.any_paused;
            let guard = if agg.all_paused {
                IngestionGuardState::Applied
            } else if agg.responding_nodes < agg.total_nodes {
                // Some nodes did not respond: guard cannot be confirmed cluster-wide.
                IngestionGuardState::Unknown
            } else if agg.any_paused {
                // Mixed cluster: some nodes are paused, others are still accepting writes.
                if pg_paused {
                    IngestionGuardState::Absent
                } else {
                    IngestionGuardState::Applied
                }
            } else {
                IngestionGuardState::Absent
            };
            (paused, agg.reason.clone(), guard)
        }
        None => (pg_paused, None, IngestionGuardState::Unknown),
    }
}

pub(crate) async fn build_status(
    state: &AppState,
    pause: IngestionPauseState,
) -> IngestionPauseStatusResponse {
    if is_nano_ocsf(state) {
        let live = fetch_all_nanostore_ingest_statuses_with_pool(&state.pool).await;
        let (paused, live_reason, clickhouse_guard) =
            derive_nanostore_guard_state(pause.paused, live.as_ref());
        let reason = pause.reason.or(live_reason);
        return IngestionPauseStatusResponse {
            paused,
            source: pause.source,
            reason,
            paused_at: pause.paused_at,
            paused_by: pause.paused_by,
            clickhouse_guard,
            clickhouse_users: Vec::new(),
            auto_pause_enabled: state.disk_pressure_service.auto_pause_enabled(),
        };
    }

    let clickhouse_guard = state.ingestion_pause.guard_state().await;
    IngestionPauseStatusResponse {
        paused: pause.paused,
        source: pause.source,
        reason: pause.reason,
        paused_at: pause.paused_at,
        paused_by: pause.paused_by,
        clickhouse_guard,
        clickhouse_users: state.ingestion_pause.guarded_users().to_vec(),
        auto_pause_enabled: state.disk_pressure_service.auto_pause_enabled(),
    }
}

fn clean_pause_reason(reason: &str) -> String {
    reason
        .chars()
        .filter(|c| !c.is_control())
        .take(500)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Get the ingestion pause state
#[utoipa::path(
    get,
    path = "/api/settings/ingestion/pause",
    tag = "settings",
    responses(
        (status = 200, description = "Ingestion pause state", body = IngestionPauseStatusResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 503, description = "State unavailable", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_ingestion_pause(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<IngestionPauseStatusResponse>, ApiError> {
    ensure_any_permission(&auth, &[permissions::SETTINGS_VIEW, permissions::SETTINGS_RETENTION])?;
    let pause = state.ingestion_pause.state().await.map_err(unavailable)?;
    Ok(Json(build_status(&state, pause).await))
}

/// Pause ingestion cluster-wide
///
/// Every ingest path refuses or back-pressures within seconds: the ingest edge
/// answers HTTP/HEC/OTLP with 503 + Retry-After, ClickHouse refuses writes by
/// the ingest users (Vector holds events in its disk buffer and retries), and
/// the connector runner stops claiming feed runs. Lifted only by resume.
#[utoipa::path(
    post,
    path = "/api/settings/ingestion/pause",
    tag = "settings",
    request_body = PauseIngestionRequest,
    responses(
        (status = 200, description = "Ingestion paused", body = IngestionPauseStatusResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 503, description = "State unavailable", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn pause_ingestion(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    body: Option<Json<PauseIngestionRequest>>,
) -> Result<Json<IngestionPauseStatusResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_RETENTION)?;
    super::ensure_not_tenant_limited(&auth)?;
    let request = body.map(|Json(b)| b).unwrap_or_default();
    let (pause, changed) = if is_nano_ocsf(&state) {
        let reason = request
            .reason
            .as_deref()
            .map(clean_pause_reason)
            .filter(|r| !r.is_empty());
        let rows = sqlx::query(
            "UPDATE system_settings SET \
                ingestion_paused = true, \
                ingestion_pause_source = 'manual', \
                ingestion_pause_reason = $1, \
                ingestion_paused_at = now(), \
                ingestion_paused_by = $2 \
             WHERE id = 'default' \
               AND (ingestion_paused = false \
                    OR ingestion_pause_source IS DISTINCT FROM 'manual')",
        )
        .bind(reason.as_deref())
        .bind(Some(auth.user_id()))
        .execute(&state.pool)
        .await
        .map_err(|e| unavailable(IngestionPauseError::Database(e)))?
        .rows_affected();
        // Refresh the in-memory admission cache via pure PG read (zero ClickHouse DDL).
        let current = state.ingestion_pause.state().await.map_err(unavailable)?;
        // NAN-6080: propagate pause state to live nanostore ingest node(s) + PG notify.
        if let Err(error) = sync_ingestion_pause_to_nanostore_with_pool(
            &state.pool,
            true,
            current.reason.clone(),
        )
        .await
        {
            tracing::warn!(%error, "Failed pushing ingestion pause to nanostore");
        }
        (current, rows > 0)
    } else {
        state
            .ingestion_pause
            .pause(
                IngestionPauseSource::Manual,
                request.reason.as_deref(),
                Some(auth.user_id()),
            )
            .await
            .map_err(unavailable)?
    };
    if changed {
        state
            .emit_audit_durable(
                AuditEvent::builder(AuditSource::Settings, INGESTION_PAUSED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("ingestion", None, Some("ingestion".to_string()))
                    .details(serde_json::json!({
                        "source": IngestionPauseSource::Manual.as_str(),
                        "reason": pause.reason,
                    }))
                    .client_context(&client)
                    .build(),
            )
            .await;
    }
    Ok(Json(build_status(&state, pause).await))
}

/// Resume ingestion
///
/// Lifts a manual or an automatic (disk-pressure) pause. If disk usage is
/// still at or above the pause threshold, the disk-pressure monitor pauses again on its
/// next check.
#[utoipa::path(
    post,
    path = "/api/settings/ingestion/resume",
    tag = "settings",
    responses(
        (status = 200, description = "Ingestion resumed", body = IngestionPauseStatusResponse),
        (status = 403, description = "Missing permission", body = ErrorResponse),
        (status = 503, description = "State unavailable", body = ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn resume_ingestion(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
) -> Result<Json<IngestionPauseStatusResponse>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_RETENTION)?;
    super::ensure_not_tenant_limited(&auth)?;
    let (before, changed) = if is_nano_ocsf(&state) {
        let before = state.ingestion_pause.state().await.map_err(unavailable)?;
        let rows = sqlx::query(
            "UPDATE system_settings SET \
                ingestion_paused = false, \
                ingestion_pause_source = NULL, \
                ingestion_pause_reason = NULL, \
                ingestion_paused_at = NULL, \
                ingestion_paused_by = NULL \
             WHERE id = 'default' AND ingestion_paused = true",
        )
        .execute(&state.pool)
        .await
        .map_err(|e| unavailable(IngestionPauseError::Database(e)))?
        .rows_affected();
        // NAN-6080: propagate resume state to live nanostore ingest node(s) + PG notify.
        if let Err(error) =
            sync_ingestion_pause_to_nanostore_with_pool(&state.pool, false, None).await
        {
            tracing::warn!(%error, "Failed pushing ingestion resume to nanostore");
        }
        (before, rows > 0)
    } else {
        state.ingestion_pause.resume(false).await.map_err(unavailable)?
    };
    if changed {
        state
            .emit_audit_durable(
                AuditEvent::builder(AuditSource::Settings, INGESTION_RESUMED)
                    .actor(Some(auth.user_id()), None)
                    .api_key(auth.api_key_id, auth.api_key_name.clone())
                    .resource("ingestion", None, Some("ingestion".to_string()))
                    .details(serde_json::json!({
                        "source": IngestionPauseSource::Manual.as_str(),
                        "lifted_pause_source": before.source.map(|s| s.as_str()),
                        "lifted_pause_reason": before.reason,
                    }))
                    .client_context(&client)
                    .build(),
            )
            .await;
    }
    let pause = state.ingestion_pause.state().await.map_err(unavailable)?;
    Ok(Json(build_status(&state, pause).await))
}

// nginx auth_request for every ingest location; no user session.
#[utoipa::path(
    get,
    path = "/api/internal/ingest-admission",
    tag = "settings",
    summary = "Ingest edge admission check",
    description = "Served to the nginx ingest edge's auth_request subrequest (nginx returns 404 for direct requests). 204 admits the ingest request; 423 (a status no older API answers this path with) means ingestion is paused, which the edge turns into 503 with Retry-After so senders keep the data and retry. The edge admits on any other status, so an older API during a rolling upgrade or rollback (404), an IP allowlist (403) or an outage never refuses ingestion.",
    responses(
        (status = 204, description = "Ingestion active: admit"),
        (status = 423, description = "Ingestion paused: the edge refuses with 503 + Retry-After")
    )
)]
pub async fn ingest_admission(State(state): State<AppState>) -> axum::response::Response {
    admission_response(state.ingestion_pause.admission_paused().await)
}

/// The admission answer. Paused is 423, never 403/404: the edge treats every
/// status except 2xx and 423 as "admit" (fail open), so only this explicit
/// answer can refuse ingestion.
pub fn admission_response(paused: bool) -> axum::response::Response {
    paused_response(paused, StatusCode::LOCKED)
}

/// The OTLP credential check's answer for a valid credential while paused.
/// nginx `auth_request` only distinguishes 2xx/401/403, so it is 403 there
/// (the edge maps it to 503); a pre-NAN-5217 otlp-auth never answers 403.
pub fn otlp_paused_response() -> axum::response::Response {
    paused_response(true, StatusCode::FORBIDDEN)
}

fn paused_response(paused: bool, paused_status: StatusCode) -> axum::response::Response {
    let mut response = if paused {
        paused_status.into_response()
    } else {
        StatusCode::NO_CONTENT.into_response()
    };
    let headers = response.headers_mut();
    if paused {
        headers.insert("x-nano-ingestion-paused", HeaderValue::from_static("1"));
        headers.insert(
            header::RETRY_AFTER,
            HeaderValue::from_str(&PAUSED_RETRY_AFTER_SECS.to_string()).expect("digits"),
        );
    }
    // The edge caches this answer itself (a second or two); intermediaries
    // must not.
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod nanostore_ingestion_tests {
    use super::*;
    use axum::{routing::{get, post}, Router};
    use std::sync::{Arc, Mutex};

    #[test]
    fn clean_pause_reason_strips_control_chars_and_truncates() {
        assert_eq!(clean_pause_reason("  disk\nfull\tnow  "), "diskfullnow");
        let long = "a".repeat(600);
        assert_eq!(clean_pause_reason(&long).len(), 500);
    }

    #[tokio::test]
    async fn push_pause_and_fetch_status_round_trip_with_nanostore() {
        let state = Arc::new(Mutex::new((false, None::<String>)));
        let st_post = Arc::clone(&state);
        let st_get = Arc::clone(&state);

        let app = Router::new()
            .route(
                "/internal/ingest/pause",
                post(move |headers: axum::http::HeaderMap, Json(req): Json<NanostoreIngestPausePayload>| {
                    let st = Arc::clone(&st_post);
                    async move {
                        assert_eq!(
                            headers
                                .get(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER)
                                .and_then(|v| v.to_str().ok()),
                            Some("ctrl-pause-tok")
                        );
                        *st.lock().unwrap() = (req.paused, req.reason.clone());
                        Json(req)
                    }
                }),
            )
            .route(
                "/internal/ingest/status",
                get(move |headers: axum::http::HeaderMap| {
                    let st = Arc::clone(&st_get);
                    async move {
                        assert_eq!(
                            headers
                                .get(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER)
                                .and_then(|v| v.to_str().ok()),
                            Some("ctrl-pause-tok")
                        );
                        let (paused, reason) = st.lock().unwrap().clone();
                        Json(NanostoreIngestStatus {
                            paused,
                            reason,
                            dynamic_tokens_loaded: 3,
                            syslog_udp: None,
                            syslog_tcp: None,
                        })
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = format!("http://{addr}");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let http = reqwest::Client::new();
        let synced = push_ingestion_pause_to_nanostore(
            &http,
            &[base.clone()],
            Some("ctrl-pause-tok"),
            true,
            Some("maintenance window".into()),
        )
        .await
        .unwrap();
        assert_eq!(synced, 1);

        let status = fetch_nanostore_ingest_status_from(&http, &base, Some("ctrl-pause-tok"))
            .await
            .unwrap();
        assert!(status.paused);
        assert_eq!(status.reason.as_deref(), Some("maintenance window"));
        assert_eq!(status.dynamic_tokens_loaded, 3);

        // Resume and verify status flips back.
        push_ingestion_pause_to_nanostore(&http, &[base.clone()], Some("ctrl-pause-tok"), false, None)
            .await
            .unwrap();
        let resumed = fetch_nanostore_ingest_status_from(&http, &base, Some("ctrl-pause-tok"))
            .await
            .unwrap();
        assert!(!resumed.paused);
        assert_eq!(resumed.reason, None);
    }

    #[test]
    fn multi_node_nanostore_ingest_status_aggregation_handles_all_partial_and_unreachable() {
        let paused_node = NanostoreIngestStatus {
            paused: true,
            reason: Some("disk full".into()),
            dynamic_tokens_loaded: 2,
            syslog_udp: Some("0.0.0.0:5514".into()),
            syslog_tcp: None,
        };
        let active_node = NanostoreIngestStatus {
            paused: false,
            reason: None,
            dynamic_tokens_loaded: 3,
            syslog_udp: None,
            syslog_tcp: Some("0.0.0.0:5515".into()),
        };

        // All 2 nodes paused -> Applied
        let all_p = aggregate_nanostore_ingest_statuses(2, &[paused_node.clone(), paused_node.clone()]).unwrap();
        assert_eq!(all_p.dynamic_tokens_loaded, 4);
        assert_eq!(derive_nanostore_guard_state(true, Some(&all_p)).2, IngestionGuardState::Applied);

        // 1 paused + 1 active while PG says paused -> guard still Absent (pending on node 2)
        let mixed = aggregate_nanostore_ingest_statuses(2, &[paused_node.clone(), active_node.clone()]).unwrap();
        assert!(mixed.any_paused);
        assert!(!mixed.all_paused);
        assert_eq!(mixed.dynamic_tokens_loaded, 5);
        assert_eq!(derive_nanostore_guard_state(true, Some(&mixed)).2, IngestionGuardState::Absent);

        // 1 of 2 nodes unreachable -> guard Unknown
        let partial = aggregate_nanostore_ingest_statuses(2, &[paused_node]).unwrap();
        assert_eq!(derive_nanostore_guard_state(true, Some(&partial)).2, IngestionGuardState::Unknown);

        // All nodes active -> Absent
        let all_a = aggregate_nanostore_ingest_statuses(2, &[active_node.clone(), active_node]).unwrap();
        assert_eq!(derive_nanostore_guard_state(false, Some(&all_a)).2, IngestionGuardState::Absent);
    }
}
