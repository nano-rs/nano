// SPDX-License-Identifier: AGPL-3.0-or-later

//! Internal service-to-service OTel observability evaluation endpoints on `nanosiem-search`.
//!
//! In Multi-VM `nano/spool` deployments, `nanosiem-api` and `nanosiem-jobs` set
//! `NANO_OTEL_REMOTE_SYNC=false` (D30-14) so their small cache PVCs never mirror
//! remote OTel segment history from ObjectStore. Meanwhile `nanosiem-search` owns
//! the live remote OTel cache (`NANO_OTEL_REMOTE_SYNC=true`).
//!
//! These `/internal/observability/*` routes let `nanosiem-api` and `nanosiem-jobs`
//! delegate Metric Monitor evaluation, SLO evaluation, and Service Security Signals
//! correlation to `nanosiem-search` with ZERO duplicate disk sync.
//!
//! Security boundary:
//! - Edge nginx blocks `/internal` and `/internal/*` with `404` across every Compose
//!   and Helm topology.
//! - Every route requires a single `X-Nano-Internal-Token` header matching
//!   `NANO_INTERNAL_CONTROL_TOKEN` via constant-time comparison (fail-closed `401`
//!   when unset, empty, missing, duplicated, or mismatched).

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use nanosiem_core::auth::service_credential::constant_time_eq;
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::observability::evaluation_state::{
    MetricMonitorEvaluation, MetricMonitorEvaluationSummary,
};
use nanosiem_core::observability::{MetricMonitor, SloSliKind};
use nanosiem_core::query::TimeRange;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::SearchError;
use crate::nano_ocsf::stragglers::NanoSloComputation;
use crate::nano_ocsf::NanoOcsfBackend;

/// Header name carrying the shared `NANO_INTERNAL_CONTROL_TOKEN`.
pub const INTERNAL_CONTROL_TOKEN_HEADER: &str = "x-nano-internal-token";

/// Wire representation of [`ScopeSet`] preserving all RBAC boundaries losslessly.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InternalScopePayload {
    #[serde(default)]
    pub artifact_denied: BTreeSet<String>,
    #[serde(default)]
    pub row_filter_only: BTreeSet<String>,
    #[serde(default)]
    pub signals_denied: bool,
    #[serde(default)]
    pub watch_tenant: Option<String>,
}

impl From<&ScopeSet> for InternalScopePayload {
    fn from(scope: &ScopeSet) -> Self {
        let artifact_denied = scope.artifact_deny_set().clone();
        let row_filter_only = scope
            .deny_set()
            .difference(&artifact_denied)
            .cloned()
            .collect();
        Self {
            artifact_denied,
            row_filter_only,
            signals_denied: scope.signals_denied(),
            watch_tenant: scope.watch_tenant().map(str::to_string),
        }
    }
}

impl InternalScopePayload {
    pub fn into_scope_set(self) -> ScopeSet {
        ScopeSet::with_row_filter_only(self.artifact_denied, self.row_filter_only)
            .with_signals_denied(self.signals_denied)
            .with_watch_tenant(self.watch_tenant)
    }
}

/// Request body for `POST /internal/observability/evaluate-metric-monitor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalEvaluateMetricMonitorRequest {
    pub tenant_id: Option<String>,
    pub monitor: MetricMonitor,
    pub now: DateTime<Utc>,
    /// When `true` (scheduler lifecycle path), evaluates up to `MONITOR_LIFECYCLE_SERIES_CAP`
    /// (100,000 series) instead of truncating to the 100-series UI preview sample.
    #[serde(default)]
    pub full_series: bool,
}

/// Response body for `POST /internal/observability/evaluate-metric-monitor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalEvaluateMetricMonitorResponse {
    pub summary: MetricMonitorEvaluationSummary,
    pub evaluations: Vec<MetricMonitorEvaluation>,
}

/// Request body for `POST /internal/observability/evaluate-slo`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalEvaluateSloRequest {
    pub tenant_id: Option<String>,
    pub service: String,
    pub sli_kind: SloSliKind,
    pub latency_threshold_ms: Option<f64>,
    pub window_days: i32,
    pub now: DateTime<Utc>,
    #[serde(default)]
    pub scope: InternalScopePayload,
}

/// Request body for `POST /internal/observability/service-security-signals`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalServiceSecuritySignalsRequest {
    pub tenant_id: Option<String>,
    pub service: String,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub limit: Option<u32>,
    #[serde(default)]
    pub scope: InternalScopePayload,
}

/// Response body for `POST /internal/observability/service-security-signals`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InternalServiceSecuritySignalsResponse {
    pub host_count: usize,
    pub signal_count: usize,
    pub signal_total: u64,
    pub signals: Vec<Value>,
}

#[derive(Clone)]
struct InternalObservabilityState {
    nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    expected_token: Option<Arc<str>>,
}

/// Build the internal observability RPC router using `NANO_INTERNAL_CONTROL_TOKEN` from env.
pub fn router(nano_ocsf: Option<Arc<NanoOcsfBackend>>) -> Router {
    let expected = std::env::var("NANO_INTERNAL_CONTROL_TOKEN")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    router_with_token(nano_ocsf, expected)
}

/// Build the internal observability RPC router with an explicit token (tests).
pub fn router_with_token(
    nano_ocsf: Option<Arc<NanoOcsfBackend>>,
    expected_token: Option<String>,
) -> Router {
    let state = InternalObservabilityState {
        nano_ocsf,
        expected_token: expected_token
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(Arc::from),
    };
    Router::new()
        .route(
            "/internal/observability/evaluate-metric-monitor",
            post(handle_evaluate_metric_monitor),
        )
        .route(
            "/internal/observability/evaluate-slo",
            post(handle_evaluate_slo),
        )
        .route(
            "/internal/observability/service-security-signals",
            post(handle_service_security_signals),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            internal_token_auth_middleware,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
        .layer(nanosiem_api_lib::panic_isolation::catch_panic_layer())
        .layer(axum::middleware::from_fn(
            nanosiem_api_lib::api_cache_control::api_default_cache_control,
        ))
        .with_state(state)
}

/// Fail-closed constant-time internal control token guard that runs BEFORE JSON
/// deserialization so unauthenticated callers never reach body parsing.
async fn internal_token_auth_middleware(
    State(state): State<InternalObservabilityState>,
    request: Request,
    next: Next,
) -> Response {
    if let Err(status) = verify_internal_token(request.headers(), state.expected_token.as_deref()) {
        return (status, "unauthorized").into_response();
    }
    next.run(request).await
}

fn verify_internal_token(headers: &HeaderMap, expected: Option<&str>) -> Result<(), StatusCode> {
    let Some(expected) = expected.filter(|s| !s.is_empty()) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let mut values = headers.get_all(INTERNAL_CONTROL_TOKEN_HEADER).iter();
    let presented = match (values.next(), values.next()) {
        (Some(v), None) => v.to_str().ok().map(str::trim).filter(|s| !s.is_empty()),
        _ => None,
    };
    match presented {
        Some(tok) if constant_time_eq(tok.as_bytes(), expected.as_bytes()) => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

fn require_nano_backend(
    state: &InternalObservabilityState,
) -> Result<&Arc<NanoOcsfBackend>, StatusCode> {
    state
        .nano_ocsf
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

async fn handle_evaluate_metric_monitor(
    State(state): State<InternalObservabilityState>,
    Json(req): Json<InternalEvaluateMetricMonitorRequest>,
) -> Result<Json<InternalEvaluateMetricMonitorResponse>, (StatusCode, String)> {
    let nano = require_nano_backend(&state)
        .map_err(|s| (s, "nanostore backend unavailable".to_string()))?;

    let (summary, evaluations) = if req.full_series {
        nano.otel_evaluate_metric_monitor_lifecycle_for_tenant(
            req.tenant_id.as_deref(),
            &req.monitor,
            req.now,
        )
        .await
    } else {
        nano.otel_evaluate_metric_monitor_for_tenant(
            req.tenant_id.as_deref(),
            &req.monitor,
            req.now,
        )
        .await
    }
    .map_err(map_search_err)?;

    Ok(Json(InternalEvaluateMetricMonitorResponse {
        summary,
        evaluations,
    }))
}

async fn handle_evaluate_slo(
    State(state): State<InternalObservabilityState>,
    Json(req): Json<InternalEvaluateSloRequest>,
) -> Result<Json<NanoSloComputation>, (StatusCode, String)> {
    let nano = require_nano_backend(&state)
        .map_err(|s| (s, "nanostore backend unavailable".to_string()))?;

    let service = req.service.trim();
    if service.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "service must not be empty".to_string()));
    }
    if !(1..=365).contains(&req.window_days) {
        return Err((
            StatusCode::BAD_REQUEST,
            "window_days must be between 1 and 365".to_string(),
        ));
    }

    let scope = req.scope.into_scope_set();
    let comp = nano
        .evaluate_slo_nano_for_tenant(
            req.tenant_id.as_deref(),
            service,
            req.sli_kind,
            req.latency_threshold_ms,
            req.window_days,
            &scope,
            req.now,
        )
        .await
        .map_err(map_search_err)?;

    Ok(Json(comp))
}

async fn handle_service_security_signals(
    State(state): State<InternalObservabilityState>,
    Json(req): Json<InternalServiceSecuritySignalsRequest>,
) -> Result<Json<InternalServiceSecuritySignalsResponse>, (StatusCode, String)> {
    let nano = require_nano_backend(&state)
        .map_err(|s| (s, "nanostore backend unavailable".to_string()))?;

    if req.start >= req.end {
        return Err((
            StatusCode::BAD_REQUEST,
            "start must be before end".to_string(),
        ));
    }
    let time_range = TimeRange::new(req.start, req.end);
    let scope = req.scope.into_scope_set();
    let (host_count, signal_count, signal_total, signals) = nano
        .otel_service_security_signals_for_tenant(
            req.tenant_id.as_deref(),
            &req.service,
            &time_range,
            req.limit,
            &scope,
        )
        .await
        .map_err(map_search_err)?;

    Ok(Json(InternalServiceSecuritySignalsResponse {
        host_count,
        signal_count,
        signal_total,
        signals,
    }))
}

fn map_search_err(err: SearchError) -> (StatusCode, String) {
    match err {
        SearchError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
        SearchError::Forbidden(msg) => (StatusCode::FORBIDDEN, msg),
        other => {
            tracing::warn!(error = %other, "internal observability evaluation failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal evaluation error".to_string(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use chrono::Duration;
    use nano_spool::storage::otel_store::{OtelMetricPoint, OtelSpanRecord};
    use nanosiem_core::observability::MonitorComparator;
    use serde_json::{json, Map};
    use tower::ServiceExt;
    use uuid::Uuid;

    fn sample_monitor(group_by: Option<&str>) -> MetricMonitor {
        let now = Utc::now();
        MetricMonitor {
            id: Uuid::now_v7(),
            name: "high cpu".into(),
            metric_name: "system.cpu.utilization".into(),
            agg: "avg".into(),
            service_name: None,
            group_by: group_by.map(str::to_string),
            filters: Vec::new(),
            comparator: MonitorComparator::Gt,
            threshold: 0.8,
            window_secs: 300,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn internal_observability_enforces_fail_closed_token_and_evaluates_otel() {
        let tmp = std::env::temp_dir().join(format!("rc16_int_obs_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&tmp).unwrap();
        let nano = Arc::new(NanoOcsfBackend::open(&tmp).unwrap());
        let now = Utc::now();
        let now_ms = now.timestamp_millis();

        // Seed 120 distinct host series (> 100 UI cap!) to verify both sample & full_series.
        let mut pts = Vec::new();
        for i in 0..120usize {
            let mut attrs = Map::new();
            attrs.insert("host.name".into(), json!(format!("host-{i:03}")));
            pts.push(OtelMetricPoint {
                metric_name: "system.cpu.utilization".into(),
                metric_type: "gauge".into(),
                service_name: "billing".into(),
                host_name: Some(format!("host-{i:03}")),
                timestamp_ms: now_ms - 10_000,
                value_f64: if i >= 105 { 0.95 } else { 0.25 },
                count: 1,
                sum: if i >= 105 { 0.95 } else { 0.25 },
                unit: "1".into(),
                attributes: Map::new(),
                resource_attributes: attrs,
                aggregation_temporality: 2,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                tenant_id: "default".into(),
            });
        }
        nano.otel_store().append_metrics(pts).unwrap();

        // Seed spans covering a 1-day SLO window for service "billing" (9 good, 1 error).
        let mut spans = Vec::new();
        let pre_ns = (now - Duration::hours(25)).timestamp_nanos_opt().unwrap();
        spans.push(OtelSpanRecord {
            tenant_id: "default".into(),
            trace_id: "00000000000000000000000000000001".into(),
            span_id: "0000000000000001".into(),
            parent_span_id: String::new(),
            service_name: "billing".into(),
            span_name: "POST /charge".into(),
            span_kind: "SERVER".into(),
            start_time_ns: pre_ns,
            end_time_ns: pre_ns + 10_000_000,
            duration_ns: 10_000_000,
            status_code: "OK".into(),
            status_message: String::new(),
            http_method: Some("POST".into()),
            http_status_code: Some(200),
            http_route: Some("/charge".into()),
            host_name: Some("billing-host-1".into()),
            peer_ip: None,
            attributes: Map::new(),
            resource_attributes: Map::new(),
            events: Vec::new(),
        });
        for i in 0..10i64 {
            let ts_ns = (now - Duration::hours(22) + Duration::hours(i * 2))
                .timestamp_nanos_opt()
                .unwrap();
            spans.push(OtelSpanRecord {
                tenant_id: "default".into(),
                trace_id: format!("{:032x}", i + 10),
                span_id: format!("{:016x}", i + 10),
                parent_span_id: String::new(),
                service_name: "billing".into(),
                span_name: "POST /charge".into(),
                span_kind: "SERVER".into(),
                start_time_ns: ts_ns,
                end_time_ns: ts_ns + 50_000_000,
                duration_ns: 50_000_000,
                status_code: if i == 9 { "ERROR".into() } else { "OK".into() },
                status_message: String::new(),
                http_method: Some("POST".into()),
                http_status_code: Some(if i == 9 { 500 } else { 200 }),
                http_route: Some("/charge".into()),
                host_name: Some("billing-host-1".into()),
                peer_ip: None,
                attributes: Map::new(),
                resource_attributes: Map::new(),
                events: Vec::new(),
            });
        }
        nano.otel_store().append_spans(spans).unwrap();

        // 1. Fail-closed when expected token is unset.
        let unconfigured = router_with_token(Some(Arc::clone(&nano)), None);
        let mon_req = InternalEvaluateMetricMonitorRequest {
            tenant_id: Some("default".into()),
            monitor: sample_monitor(Some("host.name")),
            now,
            full_series: true,
        };
        let resp = unconfigured
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/observability/evaluate-metric-monitor")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-token")
                    .body(Body::from(serde_json::to_vec(&mon_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Wrong token rejected with 401 (even on malformed JSON — auth runs before parsing).
        let app = router_with_token(Some(Arc::clone(&nano)), Some("secret-token".into()));
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/observability/evaluate-metric-monitor")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "wrong-token")
                    .body(Body::from("{not-json"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Valid token + full_series=true returns all 120 series without truncating at 100.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/observability/evaluate-metric-monitor")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-token")
                    .body(Body::from(serde_json::to_vec(&mon_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let parsed: InternalEvaluateMetricMonitorResponse =
            serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.summary.series, 120);
        assert_eq!(parsed.summary.breaching, 15);
        assert!(!parsed.summary.truncated);
        assert_eq!(parsed.evaluations.len(), 120);

        // 4. Valid token + SLO endpoint evaluates real OTel spans.
        let slo_req = InternalEvaluateSloRequest {
            tenant_id: Some("default".into()),
            service: "billing".into(),
            sli_kind: SloSliKind::Availability,
            latency_threshold_ms: None,
            window_days: 1,
            now,
            scope: InternalScopePayload::from(&ScopeSet::unrestricted()),
        };
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/observability/evaluate-slo")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-token")
                    .body(Body::from(serde_json::to_vec(&slo_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let slo: NanoSloComputation = serde_json::from_slice(&body).unwrap();
        assert!(!slo.no_data);
        assert!(slo.complete);
        assert_eq!(slo.total, 10);
        assert_eq!(slo.good, 9);
        assert!((slo.current - 0.9).abs() < 1e-6);

        // 5. Valid token + service-security-signals resolves service host from OtelStore.
        let sig_req = InternalServiceSecuritySignalsRequest {
            tenant_id: Some("default".into()),
            service: "billing".into(),
            start: now - Duration::days(2),
            end: now,
            limit: Some(50),
            scope: InternalScopePayload::from(&ScopeSet::unrestricted()),
        };
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/internal/observability/service-security-signals")
                    .header("content-type", "application/json")
                    .header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-token")
                    .body(Body::from(serde_json::to_vec(&sig_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let sigs: InternalServiceSecuritySignalsResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(sigs.host_count, 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
