// SPDX-License-Identifier: AGPL-3.0-or-later

//! Internal HTTP proxy from `nanosiem-api` / `nanosiem-jobs` to `nanosiem-search`
//! `/internal/observability/*` for Multi-VM `nano/spool` OTel evaluation.
//!
//! In Multi-VM `nano/spool` topologies, `nanosiem-api` and `nanosiem-jobs` set
//! `NANO_OTEL_REMOTE_SYNC=false` (D30-14) to keep their cache PVCs small while
//! `nanosiem-search` owns the live remote OTel cache (`NANO_OTEL_REMOTE_SYNC=true`).
//! Whenever `nano.is_multi_vm() && !nano.otel_remote_sync_enabled() && !nano.has_local_otel_dirs()`,
//! Metric Monitor evaluation, SLO evaluation, and Service Security Signals delegate
//! cleanly to `nanosiem-search` over the internal cluster network using
//! `X-Nano-Internal-Token` (`NANO_INTERNAL_CONTROL_TOKEN`) with zero duplicate disk sync.

use std::sync::OnceLock;
use std::time::Duration;

use chrono::{DateTime, Utc};
use nanosiem_core::auth::ScopeSet;
use nanosiem_core::observability::evaluation_state::{
    MetricMonitorEvaluation, MetricMonitorEvaluationSummary,
};
use nanosiem_core::observability::{MetricMonitor, SloSliKind};
use nanosiem_core::query::TimeRange;
use nanosiem_search::internal_observability::{
    InternalEvaluateMetricMonitorRequest, InternalEvaluateMetricMonitorResponse,
    InternalEvaluateSloRequest, InternalScopePayload, InternalServiceSecuritySignalsRequest,
    InternalServiceSecuritySignalsResponse, INTERNAL_CONTROL_TOKEN_HEADER,
};
use nanosiem_search::nano_ocsf::stragglers::NanoSloComputation;
use nanosiem_search::NanoOcsfBackend;
use serde_json::Value;

use crate::handlers::parsers_forge::{nanostore_client_builder, resolve_internal_control_token};

const PROXY_TIMEOUT_SECS: u64 = 30;

fn shared_http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        nanostore_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(PROXY_TIMEOUT_SECS))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

/// Normalize a search service URL (`NANO_OCSF_SEARCH_URL` / `SEARCH_SERVICE_URL` /
/// `NANO_HEALTH_SEARCH_URL`) by trimming whitespace, stripping a trailing `/health`
/// probe suffix, and stripping trailing slashes.
pub(crate) fn normalize_search_base_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed
        .strip_suffix("/health")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    if base.starts_with("http://") || base.starts_with("https://") {
        Some(base.to_string())
    } else {
        None
    }
}

/// Resolve the internal `nanosiem-search` base URL from environment variables.
pub(crate) fn resolve_search_base_url() -> Option<String> {
    ["NANO_OCSF_SEARCH_URL", "SEARCH_SERVICE_URL", "NANO_HEALTH_SEARCH_URL"]
        .into_iter()
        .find_map(|key| std::env::var(key).ok().and_then(|v| normalize_search_base_url(&v)))
}

/// Returns `(search_base_url, internal_token)` when this process should delegate
/// OTel observability evaluations to `nanosiem-search` instead of reading an empty
/// local/remote OTel store.
///
/// Conditions:
/// 1. `nano.is_multi_vm()` is true (Multi-VM / Single-VM split-process topology).
/// 2. `!nano.otel_remote_sync_enabled()` (`NANO_OTEL_REMOTE_SYNC=false`, D30-14).
/// 3. `!nano.has_local_otel_dirs()` (no live `<data_dir>/otel/{spans,metrics}` on disk).
/// 4. Both `search_base_url` and `NANO_INTERNAL_CONTROL_TOKEN` are configured.
pub(crate) fn resolve_otel_search_proxy(nano: &NanoOcsfBackend) -> Option<(String, String)> {
    if !nano.is_multi_vm() || nano.otel_remote_sync_enabled() || nano.has_local_otel_dirs() {
        return None;
    }
    let base = resolve_search_base_url()?;
    let token = resolve_internal_control_token()?;
    Some((base, token))
}

/// Proxy a Metric Monitor evaluation to `nanosiem-search`.
pub(crate) async fn proxy_evaluate_metric_monitor(
    base_url: &str,
    internal_token: &str,
    tenant_id: Option<&str>,
    monitor: MetricMonitor,
    now: DateTime<Utc>,
    full_series: bool,
) -> anyhow::Result<(MetricMonitorEvaluationSummary, Vec<MetricMonitorEvaluation>)> {
    let url = format!(
        "{}/internal/observability/evaluate-metric-monitor",
        base_url.trim_end_matches('/')
    );
    let body = InternalEvaluateMetricMonitorRequest {
        tenant_id: tenant_id.map(str::to_string),
        monitor,
        now,
        full_series,
    };
    let resp = shared_http_client()
        .post(&url)
        .header(INTERNAL_CONTROL_TOKEN_HEADER, internal_token)
        .json(&body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("search OTel monitor proxy request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!(
            "search OTel monitor proxy returned HTTP {}: {}",
            status.as_u16(),
            text.chars().take(256).collect::<String>()
        );
    }
    let parsed: InternalEvaluateMetricMonitorResponse = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("search OTel monitor proxy JSON decode failed: {e}"))?;
    Ok((parsed.summary, parsed.evaluations))
}

/// Proxy an SLO evaluation to `nanosiem-search`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn proxy_evaluate_slo(
    base_url: &str,
    internal_token: &str,
    tenant_id: Option<&str>,
    service: &str,
    sli_kind: SloSliKind,
    latency_threshold_ms: Option<f64>,
    window_days: i32,
    scope: &ScopeSet,
    now: DateTime<Utc>,
) -> anyhow::Result<NanoSloComputation> {
    let url = format!(
        "{}/internal/observability/evaluate-slo",
        base_url.trim_end_matches('/')
    );
    let body = InternalEvaluateSloRequest {
        tenant_id: tenant_id.map(str::to_string),
        service: service.to_string(),
        sli_kind,
        latency_threshold_ms,
        window_days,
        now,
        scope: InternalScopePayload::from(scope),
    };
    let resp = shared_http_client()
        .post(&url)
        .header(INTERNAL_CONTROL_TOKEN_HEADER, internal_token)
        .json(&body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("search OTel SLO proxy request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!(
            "search OTel SLO proxy returned HTTP {}: {}",
            status.as_u16(),
            text.chars().take(256).collect::<String>()
        );
    }
    resp.json::<NanoSloComputation>()
        .await
        .map_err(|e| anyhow::anyhow!("search OTel SLO proxy JSON decode failed: {e}"))
}

/// Proxy a Service Security Signals correlation query to `nanosiem-search`.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
pub(crate) async fn proxy_service_security_signals(
    base_url: &str,
    internal_token: &str,
    tenant_id: Option<&str>,
    service: &str,
    time_range: &TimeRange,
    limit: Option<u32>,
    scope: &ScopeSet,
) -> anyhow::Result<(usize, usize, u64, Vec<Value>)> {
    let url = format!(
        "{}/internal/observability/service-security-signals",
        base_url.trim_end_matches('/')
    );
    let body = InternalServiceSecuritySignalsRequest {
        tenant_id: tenant_id.map(str::to_string),
        service: service.to_string(),
        start: time_range.start,
        end: time_range.end,
        limit,
        scope: InternalScopePayload::from(scope),
    };
    let resp = shared_http_client()
        .post(&url)
        .header(INTERNAL_CONTROL_TOKEN_HEADER, internal_token)
        .json(&body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("search OTel signals proxy request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        anyhow::bail!(
            "search OTel signals proxy returned HTTP {}: {}",
            status.as_u16(),
            text.chars().take(256).collect::<String>()
        );
    }
    let parsed: InternalServiceSecuritySignalsResponse = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("search OTel signals proxy JSON decode failed: {e}"))?;
    Ok((
        parsed.host_count,
        parsed.signal_count,
        parsed.signal_total,
        parsed.signals,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use nano_spool::storage::otel_store::{OtelMetricPoint, OtelSpanRecord, OtelStore};
    use nanosiem_core::observability::MonitorComparator;
    use serde_json::Map;
    use std::sync::Arc;
    use uuid::Uuid;

    #[test]
    fn normalize_search_base_url_strips_health_and_slashes() {
        assert_eq!(
            normalize_search_base_url("http://nanosiem-search:3002/health"),
            Some("http://nanosiem-search:3002".to_string())
        );
        assert_eq!(
            normalize_search_base_url("  https://nano-search.ns.svc:3002/health/  "),
            Some("https://nano-search.ns.svc:3002".to_string())
        );
        assert_eq!(
            normalize_search_base_url("http://nanosiem-search:3002/"),
            Some("http://nanosiem-search:3002".to_string())
        );
        assert_eq!(normalize_search_base_url("   "), None);
        assert_eq!(normalize_search_base_url("ftp://bad"), None);
    }

    #[tokio::test]
    async fn rc16_proxy_evaluates_metric_monitor_slo_and_signals_over_internal_http() {
        let dir = std::env::temp_dir().join(format!("nano_rc16_proxy_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = OtelStore::open_under_data_dir(&dir).unwrap();
        let now = Utc::now();
        let now_ms = now.timestamp_millis() - 5_000;

        // Seed 120 distinct metric series (exceeds UI sample cap of 100) + spans for SLO & signals.
        let mut pts = Vec::new();
        for idx in 0..120usize {
            let mut attrs = Map::new();
            attrs.insert("host".into(), serde_json::json!(format!("worker-{idx:03}")));
            pts.push(OtelMetricPoint {
                tenant_id: "default".to_string(),
                metric_name: "http.error_ratio".to_string(),
                metric_type: "gauge".to_string(),
                unit: "1".to_string(),
                timestamp_ms: now_ms,
                value_f64: 0.42,
                count: 1,
                sum: 0.42,
                aggregation_temporality: 2,
                bucket_counts: Vec::new(),
                explicit_bounds: Vec::new(),
                service_name: "checkout".to_string(),
                host_name: Some(format!("worker-{idx:03}")),
                attributes: attrs,
                resource_attributes: Map::new(),
            });
        }
        store.append_metrics(pts).unwrap();

        let mut spans = Vec::new();
        let pre_ms = (now - Duration::hours(25)).timestamp_millis();
        spans.push(OtelSpanRecord {
            tenant_id: "default".to_string(),
            trace_id: format!("{:032x}", 999),
            span_id: format!("{:016x}", 999),
            parent_span_id: String::new(),
            service_name: "checkout".to_string(),
            span_name: "POST /pay".to_string(),
            span_kind: "SERVER".to_string(),
            start_time_ns: pre_ms * 1_000_000,
            end_time_ns: (pre_ms + 20) * 1_000_000,
            duration_ns: 20_000_000,
            status_code: "OK".to_string(),
            status_message: String::new(),
            http_method: Some("POST".to_string()),
            http_status_code: Some(200),
            http_route: Some("/pay".to_string()),
            host_name: Some("checkout-host-1".to_string()),
            peer_ip: None,
            attributes: Map::new(),
            resource_attributes: Map::new(),
            events: Vec::new(),
        });
        for i in 0..10i64 {
            let ts_ms = (now - Duration::hours(24) + Duration::minutes(i * 150 + 10))
                .timestamp_millis();
            spans.push(OtelSpanRecord {
                tenant_id: "default".to_string(),
                trace_id: format!("{:032x}", i + 1),
                span_id: format!("{:016x}", i + 1),
                parent_span_id: String::new(),
                service_name: "checkout".to_string(),
                span_name: "POST /pay".to_string(),
                span_kind: "SERVER".to_string(),
                start_time_ns: ts_ms * 1_000_000,
                end_time_ns: (ts_ms + 50) * 1_000_000,
                duration_ns: 50_000_000,
                status_code: if i == 0 { "ERROR" } else { "OK" }.to_string(),
                status_message: String::new(),
                http_method: Some("POST".to_string()),
                http_status_code: Some(if i == 0 { 500 } else { 200 }),
                http_route: Some("/pay".to_string()),
                host_name: Some("checkout-host-1".to_string()),
                peer_ip: None,
                attributes: Map::new(),
                resource_attributes: Map::new(),
                events: Vec::new(),
            });
        }
        store.append_spans(spans).unwrap();
        drop(store);

        let backend = Arc::new(NanoOcsfBackend::open(&dir).unwrap());
        let token = "rc16-internal-proxy-secret-token";
        let app = nanosiem_search::internal_observability::router_with_token(
            Some(backend),
            Some(token.to_string()),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base_url = format!("http://{addr}");

        let monitor = MetricMonitor {
            id: Uuid::now_v7(),
            name: "checkout-errors".to_string(),
            metric_name: "http.error_ratio".to_string(),
            service_name: Some("checkout".to_string()),
            agg: "avg".to_string(),
            group_by: Some("host".to_string()),
            filters: vec![],
            comparator: MonitorComparator::Gt,
            threshold: 0.2,
            window_secs: 300,
            eval_interval_secs: 60,
            enabled: true,
            created_by: None,
            created_at: now,
            updated_at: now,
        };

        // 1. Wrong token fails closed with an error (401).
        assert!(proxy_evaluate_metric_monitor(
            &base_url,
            "wrong-token",
            Some("default"),
            monitor.clone(),
            now,
            true,
        )
        .await
        .is_err());

        // 2. Lifecycle proxy (`full_series = true`) returns ALL 120 series without truncation.
        let (summary, rows) = proxy_evaluate_metric_monitor(
            &base_url,
            token,
            Some("default"),
            monitor,
            now,
            true,
        )
        .await
        .unwrap();
        assert_eq!(summary.series, 120);
        assert_eq!(summary.breaching, 120);
        assert!(!summary.truncated);
        assert_eq!(rows.len(), 120);

        // 3. SLO proxy returns exact OTel span attainment (9/10 = 0.90).
        let slo = proxy_evaluate_slo(
            &base_url,
            token,
            Some("default"),
            "checkout",
            SloSliKind::Availability,
            None,
            1,
            &ScopeSet::unrestricted(),
            now,
        )
        .await
        .unwrap();
        assert!(!slo.no_data);
        assert!(slo.complete);
        assert_eq!(slo.total, 10);
        assert_eq!(slo.good, 9);
        assert!((slo.current - 0.9).abs() < 1e-6);

        // 4. Service security signals proxy resolves service hosts cleanly.
        let tr = TimeRange::new(now - Duration::hours(24), now + Duration::minutes(1));
        let (host_count, signal_count, signal_total, signals) = proxy_service_security_signals(
            &base_url,
            token,
            Some("default"),
            "checkout",
            &tr,
            Some(50),
            &ScopeSet::unrestricted(),
        )
        .await
        .unwrap();
        assert_eq!(host_count, 1);
        assert_eq!(signal_count, 0);
        assert_eq!(signal_total, 0);
        assert!(signals.is_empty());

        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
