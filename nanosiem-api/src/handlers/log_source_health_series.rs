// SPDX-License-Identifier: AGPL-3.0-or-later

//! Log Sources "how do I send data" and per-source health (NAN-4922, open core).
//!
//! The ClickHouse product's replacements for main's hosted-only
//! (`enterprise_shared_sources.rs`) endpoints the unified Add source flow and
//! the Log Source detail read:
//!
//! * `GET /api/log-sources/ingest-endpoint`: the URLs a sender posts to: HTTP
//!   JSON and OTLP through the authenticated web edge, HEC on Vector's listener.
//! * `GET /api/log-sources/health-series` and `GET /api/log-sources/{id}/health-series`:
//!   hourly volume against a seasonal expected band, from the per-source
//!   rollup, under the caller's source scope (NAN-2059).

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use nanosiem_core::auth::permissions;
use nanosiem_core::ingest_tokens::TokenDelivery;
use nanosiem_core::log_sources::health_series::MAX_SERIES_HOURS;
use nanosiem_parsers::log_sources::connect::{
    claimed_route_keys_for_log_sources, scope_denies_log_source,
};
use nanosiem_parsers::log_sources::health_series::{
    build_all_series_enriched, hour_floor, read_hours, source_route_keys, BucketAssessment,
    HealthPolicy, HealthSeriesPoint, HealthSeriesReader, LogSourceHealthSeries, ParseRateSample,
    SegmentDimension, SegmentHealthSeries, SmartSourceHealthState, SourceHealthState,
    SourceHistoricalSummary, SourceHourlyBucket, DEFAULT_SERIES_HOURS,
};
use nanosiem_core::typeid::TypeIdParam;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::middleware::{ensure_permission, AuthContext};
use crate::{error::ApiError, state::AppState};

// ---------------------------------------------------------------------------
// Ingest endpoint
// ---------------------------------------------------------------------------

/// The public origin users and senders reach (`https://siem.example[:port]`).
pub const ENV_PUBLIC_BASE_URL: &str = "NANO_INGEST_PUBLIC_BASE_URL";
/// install.sh / compose's public URL; used when the NANO_ variable is unset.
pub const ENV_BASE_URL: &str = "BASE_URL";
/// Vector's HEC listener port (install.sh advertises `http://<host>:8088`).
pub const ENV_HEC_PORT: &str = "NANO_INGEST_HEC_PORT";
/// `http` (default) or `https` when TLS is terminated in front of the HEC listener.
pub const ENV_HEC_SCHEME: &str = "NANO_INGEST_HEC_SCHEME";

/// `GET /api/log-sources/ingest-endpoint`.
///
/// HTTP JSON and OTLP go through the deployment's web edge (nginx), which
/// terminates TLS like the UI: `<base>/ingest` is proxied to Vector's HTTP
/// source (which checks the token), and `<base>/otlp/v1/*` is authenticated by
/// nginx `auth_request` against the token before it reaches Vector. Vector's
/// raw HTTP (8080) and OTLP (4318) listeners are never returned: 4318 does not
/// authenticate and is loopback-only, and neither terminates TLS.
///
/// HEC has no edge path: senders reach Vector's HEC listener directly
/// (install.sh's `http://<host>:8088/services/collector/event`), and Vector
/// authenticates the token itself. Those URLs are the `hec_*` fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct IngestEndpoint {
    /// The public web origin the edge URLs are built on (scheme, host, port).
    pub base_url: String,
    /// The host part of `base_url`.
    pub hostname: String,
    /// `http` or `https`: the scheme of `base_url`.
    pub scheme: String,
    /// HTTP JSON through the edge: `{base_url}/ingest` (`Authorization: Bearer <token>`).
    pub nano_https_url: String,
    /// Direct OCSF 1.x ingestion through the edge: `{base_url}/v1/direct-ocsf`
    /// (`Authorization: Bearer <direct_ocsf_token>`).
    pub direct_ocsf_url: String,
    /// OTLP/HTTP through the edge's `auth_request`: `{base_url}/otlp/v1/logs`.
    pub otlp_logs_url: String,
    pub otlp_traces_url: String,
    pub otlp_metrics_url: String,
    /// Vector's HEC listener (direct, not through the edge): `{hec_scheme}://{hostname}:{hec_port}`.
    /// What a HEC client's endpoint setting takes.
    pub hec_url: String,
    /// `{hec_url}/services/collector/event`.
    pub hec_event_url: String,
    /// `{hec_url}/services/collector/health`.
    pub hec_health_url: String,
    /// True when the origin came from configuration (`NANO_INGEST_PUBLIC_BASE_URL`
    /// or `BASE_URL`); false when it was inferred from the request.
    pub configured: bool,
    /// How ingest tokens reach Vector; `none` = tokens cannot be issued here.
    pub token_delivery: TokenDelivery,
}

/// The ingest settings, as read from the environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IngestEndpointConfig {
    pub public_base_url: Option<String>,
    pub base_url: Option<String>,
    pub hec_port: Option<String>,
    pub hec_scheme: Option<String>,
    /// True on `nano/spool` (`nanostore`), where the HEC listener defaults to `:18080`
    /// instead of ClickHouse/Vector's `:8088`.
    pub nano_ocsf_mode: bool,
}

impl IngestEndpointConfig {
    pub fn from_env() -> Self {
        let var = |k: &str| std::env::var(k).ok();
        Self {
            public_base_url: var(ENV_PUBLIC_BASE_URL),
            base_url: var(ENV_BASE_URL),
            hec_port: var(ENV_HEC_PORT),
            hec_scheme: var(ENV_HEC_SCHEME),
            nano_ocsf_mode: nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode(),
        }
    }
}

/// What the request says about the origin the browser used.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestOrigin<'a> {
    pub host: Option<&'a str>,
    pub forwarded_host: Option<&'a str>,
    pub forwarded_proto: Option<&'a str>,
}

/// A bare hostname, IPv4 or bracketed IPv6 address: no scheme, path, port,
/// credentials or whitespace. Anything else is refused (never echoed into a URL).
pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !host.starts_with(['-', '.'])
        && !host.ends_with('-')
}

/// `host[:port]` / `[v6][:port]`, validated and lowercased: `(host, port)`.
pub fn parse_authority(value: &str) -> Option<(String, Option<u16>)> {
    let value = value.trim();
    let (host, port) = if value.starts_with('[') {
        let end = value.find(']')?;
        let rest = &value[end + 1..];
        let port = match rest.strip_prefix(':') {
            Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p > 0)?),
            None if rest.is_empty() => None,
            None => return None,
        };
        (&value[..=end], port)
    } else {
        match value.rsplit_once(':') {
            Some((h, p)) => (h, Some(p.parse::<u16>().ok().filter(|p| *p > 0)?)),
            None => (value, None),
        }
    };
    let host = host.to_ascii_lowercase();
    valid_host(&host).then_some((host, port))
}

/// The hostname of a Host header value (`host[:port]`, `[v6][:port]`), validated.
pub fn host_from_header(value: &str) -> Option<String> {
    parse_authority(value).map(|(h, _)| h)
}

/// An origin `scheme://authority` (a trailing `/` is allowed; any other path,
/// query or credentials is refused): `(scheme, host, port)`.
pub fn parse_origin(value: &str) -> Option<(String, String, Option<u16>)> {
    let value = value.trim().trim_end_matches('/');
    let (scheme, rest) = value.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    if rest.contains(['/', '?', '#', '@']) {
        return None;
    }
    let (host, port) = parse_authority(rest)?;
    Some((scheme, host, port))
}

fn origin(scheme: &str, host: &str, port: Option<u16>) -> String {
    let default = if scheme == "https" { 443 } else { 80 };
    match port {
        Some(p) if p != default => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    }
}

fn port(value: Option<&str>, default: u16) -> u16 {
    value
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .unwrap_or(default)
}

/// Pure: the endpoint for this config and request.
pub fn derive_ingest_endpoint(
    config: &IngestEndpointConfig,
    request: &RequestOrigin<'_>,
    token_delivery: TokenDelivery,
) -> IngestEndpoint {
    let configured_origin = [config.public_base_url.as_deref(), config.base_url.as_deref()]
        .into_iter()
        .flatten()
        .find_map(parse_origin);
    let configured = configured_origin.is_some();
    let (scheme, hostname, base_port) = configured_origin.unwrap_or_else(|| {
        // nginx sets X-Forwarded-Proto; Host carries the port the browser used.
        let scheme = match request.forwarded_proto.map(|p| p.trim().to_ascii_lowercase()) {
            Some(p) if p == "https" => "https",
            _ => "http",
        };
        let authority = request
            .forwarded_host
            .and_then(parse_authority)
            .or_else(|| request.host.and_then(parse_authority))
            .unwrap_or_else(|| ("localhost".to_string(), None));
        (scheme.to_string(), authority.0, authority.1)
    });
    let base_url = origin(&scheme, &hostname, base_port);
    let hec_scheme = match config.hec_scheme.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
        Some(s) if s == "https" => "https",
        _ => "http",
    };
    let default_hec_port = if config.nano_ocsf_mode
        || nanosiem_core::enrichment::nano_feeds::is_nano_ocsf_mode()
    {
        18080
    } else {
        8088
    };
    let hec_url = format!("{hec_scheme}://{hostname}:{}", port(config.hec_port.as_deref(), default_hec_port));
    IngestEndpoint {
        nano_https_url: format!("{base_url}/ingest"),
        direct_ocsf_url: format!("{base_url}/v1/direct-ocsf"),
        otlp_logs_url: format!("{base_url}/otlp/v1/logs"),
        otlp_traces_url: format!("{base_url}/otlp/v1/traces"),
        otlp_metrics_url: format!("{base_url}/otlp/v1/metrics"),
        hec_event_url: format!("{hec_url}/services/collector/event"),
        hec_health_url: format!("{hec_url}/services/collector/health"),
        hec_url,
        base_url,
        hostname,
        scheme,
        configured,
        token_delivery,
    }
}

/// Where senders post events on this deployment.
#[utoipa::path(
    get,
    path = "/api/log-sources/ingest-endpoint",
    tag = "log_sources",
    responses(
        (status = 200, description = "Edge URLs for HTTP JSON and OTLP/HTTP, and the HEC listener", body = IngestEndpoint),
        (status = 403, description = "Forbidden"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_ingest_endpoint(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    headers: HeaderMap,
) -> Result<Json<IngestEndpoint>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let request = RequestOrigin {
        host: header("host"),
        forwarded_host: header("x-forwarded-host"),
        forwarded_proto: header("x-forwarded-proto"),
    };
    let mut config = IngestEndpointConfig::from_env();
    if state.nano_ocsf.is_some() {
        config.nano_ocsf_mode = true;
    }
    Ok(Json(derive_ingest_endpoint(
        &config,
        &request,
        state.ingest_token_service.delivery(),
    )))
}

// ---------------------------------------------------------------------------
// Health series
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HealthSeriesQuery {
    /// Window in hours (1..=168, default 24).
    pub hours: Option<i64>,
}

fn reader(state: &AppState) -> HealthSeriesReader {
    let pool = state.dual_pool();
    HealthSeriesReader::new(pool.clickhouse().clone(), pool.table_names())
}

fn series_unavailable(error: String) -> ApiError {
    tracing::warn!(%error, "log source health series read failed");
    ApiError::ServiceUnavailable("Source health is unavailable (ClickHouse)".into())
}

/// Extract per-source 24h OCSF parse percentages (`class_uid > 0 / total_24h`)
/// and per-route-key all-time historical summaries from a single RBAC-filtered
/// NanoStore [`TelemetryOverview`].
pub(crate) fn overview_parse_and_history(
    overview: &nanosiem_search::nano_ocsf::TelemetryOverview,
    sources: &[nanosiem_parsers::log_sources::LogSource],
) -> (HashMap<Uuid, f64>, HashMap<String, SourceHistoricalSummary>) {
    let mut historical_by_key: HashMap<String, SourceHistoricalSummary> = HashMap::new();
    let mut parse_by_key: HashMap<String, (u64, u64)> = HashMap::new();
    for src in &overview.sources {
        let key = src.source_type.trim().to_lowercase();
        let entry = historical_by_key.entry(key.clone()).or_default();
        entry.total_events = entry.total_events.saturating_add(src.total_events);
        if let Some(ms) = src.max_event_time_ms {
            let ts = DateTime::<Utc>::from_timestamp_millis(ms);
            entry.last_seen = entry.last_seen.max(ts);
        }
        let p = parse_by_key.entry(key).or_default();
        p.0 = p.0.saturating_add(src.typed_ocsf_events_last_24h);
        p.1 = p.1.saturating_add(src.unclassified_events_last_24h);
    }

    let mut parse_rates = HashMap::new();
    for source in sources.iter().filter(|s| s.kind != "enrichment") {
        let mut typed = 0u64;
        let mut unclassified = 0u64;
        for key in source_route_keys(source) {
            if let Some(&(t, u)) = parse_by_key.get(&key) {
                typed = typed.saturating_add(t);
                unclassified = unclassified.saturating_add(u);
            }
        }
        let attempts = typed.saturating_add(unclassified);
        if attempts > 0 {
            let pct = ((typed as f64 / attempts as f64) * 100.0).clamp(0.0, 100.0);
            parse_rates.insert(source.id, pct);
        }
    }
    (parse_rates, historical_by_key)
}

/// Extract recent 1-hour OCSF parse samples (`attempts`, `failed`, `parsed_pct`)
/// per log source from a NanoStore [`TelemetryOverview`] for parse-failure alert
/// evaluation (NAN-6187 P2-7).
pub(crate) fn overview_recent_parse_samples(
    overview: &nanosiem_search::nano_ocsf::TelemetryOverview,
    sources: &[nanosiem_parsers::log_sources::LogSource],
) -> HashMap<Uuid, ParseRateSample> {
    let mut recent_by_key: HashMap<String, (u64, u64)> = HashMap::new();
    for src in &overview.sources {
        let key = src.source_type.trim().to_lowercase();
        let p = recent_by_key.entry(key).or_default();
        p.0 = p.0.saturating_add(src.typed_ocsf_events_last_hour);
        p.1 = p.1.saturating_add(src.unclassified_events_last_hour);
    }

    let mut out = HashMap::new();
    for source in sources.iter().filter(|s| s.kind != "enrichment") {
        let mut typed = 0u64;
        let mut unclassified = 0u64;
        for key in source_route_keys(source) {
            if let Some(&(t, u)) = recent_by_key.get(&key) {
                typed = typed.saturating_add(t);
                unclassified = unclassified.saturating_add(u);
            }
        }
        let attempts = typed.saturating_add(unclassified);
        if attempts > 0 {
            let parsed_pct = ((typed as f64 / attempts as f64) * 100.0).clamp(0.0, 100.0);
            out.insert(
                source.id,
                ParseRateSample {
                    parsed_pct,
                    attempts,
                    failed: unclassified,
                    window_hours: 1,
                },
            );
        }
    }
    out
}

/// Summarize active bound token usage per source, masking any source denied by `scope`.
pub(crate) fn scoped_token_usage(
    sources: &[nanosiem_parsers::log_sources::LogSource],
    tokens: &[nanosiem_core::ingest_tokens::IngestToken],
    scope: &nanosiem_core::auth::ScopeSet,
) -> HashMap<Uuid, (Option<DateTime<Utc>>, u64)> {
    let mut out = HashMap::new();
    for source in sources.iter().filter(|s| s.kind != "enrichment") {
        if scope_denies_log_source(scope, source) {
            continue;
        }
        let mut last_used: Option<DateTime<Utc>> = None;
        let mut requests = 0u64;
        for t in tokens
            .iter()
            .filter(|t| t.state == "active" && t.source_id == Some(source.id))
        {
            last_used = last_used.max(t.last_used_at);
            requests = requests.saturating_add(t.request_count.max(0) as u64);
        }
        if last_used.is_some() || requests > 0 {
            out.insert(source.id, (last_used, requests));
        }
    }
    out
}

/// Short TTL for bounded singleflight caches protecting `/api/log-sources/connect-status`
/// and `/api/log-sources/health-series` from concurrent tab / poll stampedes (`NAN-6193`).
pub(crate) const SOURCE_HEALTH_CACHE_TTL: StdDuration = StdDuration::from_secs(15);
pub(crate) const SOURCE_HEALTH_CACHE_CAPACITY: usize = 64;

/// Clamp user-supplied `hours` query parameter to `1..=MAX_SERIES_HOURS` before building any
/// cache key so arbitrary query values (`?hours=1000001..1000064`) cannot evict the bounded cache.
#[inline]
pub(crate) fn clamp_series_hours(hours: Option<i64>) -> i64 {
    hours.unwrap_or(DEFAULT_SERIES_HOURS).clamp(1, MAX_SERIES_HOURS)
}

/// Build collision-free per-source cache key entries binding each non-enrichment `source.id` and
/// `source.deployed` directly to its own sorted `source_route_keys(s)` using `\0` separators
/// (avoiding unescaped `:` delimiter ambiguity and catching route swaps between two sources!).
/// Intentionally excludes metadata rendered outside the cache (`stale_threshold_minutes`,
/// `first_live_at()`, source ordering, and live ingest token counters).
pub(crate) fn bound_source_cache_keys(
    sources: &[nanosiem_parsers::log_sources::LogSource],
    include_claimed: bool,
) -> Vec<String> {
    let mut keys = Vec::with_capacity(sources.len());
    for s in sources.iter().filter(|s| s.kind != "enrichment") {
        let mut rks = source_route_keys(s);
        rks.sort();
        rks.dedup();
        let deployed_ts = nanosiem_parsers::log_sources::health_series::active_parser_published_at(s)
            .map(|t| t.timestamp())
            .unwrap_or(0);
        keys.push(format!(
            "src\0{}\0{}\0{}\0{}",
            s.id,
            s.deployed,
            deployed_ts,
            rks.join("\0")
        ));
    }
    if include_claimed {
        for k in claimed_route_keys_for_log_sources(sources) {
            keys.push(format!("claimed\0{k}"));
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

/// Exact fail-closed cache key isolating `(explicit_tenant_id, ScopeSet, window_hours,
/// hour_bucket_secs, bound_sources)` on per-`AppState` caches — uses exact struct equality
/// (zero hash-collision risk across tenants or RBAC scopes).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SourceHealthCacheKey {
    explicit_tenant_id: Option<String>,
    denied_sources: Vec<String>,
    artifact_denied_sources: Vec<String>,
    signals_denied: bool,
    watch_tenant: Option<String>,
    hours: i64,
    /// UTC hour bucket (`hour_floor(now).timestamp()`) so the cache automatically rotates cleanly
    /// at UTC hour boundaries with zero stale-hour bucket skew.
    hour_bucket_secs: i64,
    route_keys: Vec<String>,
}

impl SourceHealthCacheKey {
    pub(crate) fn from_auth_and_scope(
        auth: &AuthContext,
        scope: &nanosiem_core::auth::ScopeSet,
        hours: i64,
        hour_bucket_secs: i64,
        mut route_keys: Vec<String>,
    ) -> Self {
        route_keys.sort();
        route_keys.dedup();
        Self::from_parts(
            auth.explicit_tenant_id(),
            scope,
            hours,
            hour_bucket_secs,
            route_keys,
        )
    }

    pub(crate) fn from_parts(
        explicit_tenant_id: Option<String>,
        scope: &nanosiem_core::auth::ScopeSet,
        hours: i64,
        hour_bucket_secs: i64,
        mut route_keys: Vec<String>,
    ) -> Self {
        route_keys.sort();
        route_keys.dedup();
        Self {
            explicit_tenant_id,
            denied_sources: scope.deny_set().iter().cloned().collect(),
            artifact_denied_sources: scope.artifact_deny_set().iter().cloned().collect(),
            signals_denied: scope.signals_denied(),
            watch_tenant: scope.watch_tenant().map(str::to_string),
            hours,
            hour_bucket_secs,
            route_keys,
        }
    }
}

#[derive(Clone)]
enum InflightOutcome<V, E> {
    Pending,
    Ok(V),
    Err(E),
    Cancelled,
}

struct TtlSingleflightInner<K, V, E> {
    tick: u64,
    entries: HashMap<K, (Instant, u64, V)>,
    inflight: HashMap<K, Arc<tokio::sync::watch::Sender<InflightOutcome<V, E>>>>,
}

/// Bounded short-TTL cache with level-triggered singleflight coalescing (`tokio::sync::watch`)
/// and RAII drop cleanup:
/// - Coalesced concurrent followers share BOTH `Ok(val)` and `Err(err)` from the single in-flight
///   leader (preventing an N-way sequential retry storm during an outage).
/// - Errors are NEVER stored in the TTL map, so subsequent requests after completion retry fresh.
/// - Cancelled or panicked leaders send `InflightOutcome::Cancelled` via `Drop`, waking waiters to
///   elect a new leader immediately with zero deadlock.
pub(crate) struct ScopedTtlSingleflightCache<K, V, E = String> {
    ttl: StdDuration,
    capacity: usize,
    inner: Mutex<TtlSingleflightInner<K, V, E>>,
}

struct InflightCleanupGuard<'a, K: Eq + Hash + Clone, V, E> {
    cache: &'a ScopedTtlSingleflightCache<K, V, E>,
    key: K,
    tx: Arc<tokio::sync::watch::Sender<InflightOutcome<V, E>>>,
    armed: bool,
}

impl<K: Eq + Hash + Clone, V, E> Drop for InflightCleanupGuard<'_, K, V, E> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        {
            let mut guard = self
                .cache
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard
                .inflight
                .get(&self.key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.tx))
            {
                guard.inflight.remove(&self.key);
            }
        }
        let _ = self.tx.send(InflightOutcome::Cancelled);
    }
}

impl<K: Eq + Hash + Clone, V: Clone, E: Clone> ScopedTtlSingleflightCache<K, V, E> {
    pub(crate) fn new(ttl: StdDuration, capacity: usize) -> Self {
        Self {
            ttl,
            capacity: capacity.max(1),
            inner: Mutex::new(TtlSingleflightInner {
                tick: 0,
                entries: HashMap::new(),
                inflight: HashMap::new(),
            }),
        }
    }

    pub(crate) async fn get_or_try_compute<F, Fut>(&self, key: K, compute: F) -> Result<V, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<V, E>>,
    {
        // Fast path + singleflight leader election.
        let leader_tx = loop {
            let follower_rx = {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let now = Instant::now();
                if let Some((expires_at, _, _)) = guard.entries.get(&key) {
                    if now >= *expires_at {
                        guard.entries.remove(&key);
                    }
                }
                let next_tick = guard.tick.wrapping_add(1);
                if let Some((_, entry_tick, val)) = guard.entries.get_mut(&key) {
                    let cloned = val.clone();
                    *entry_tick = next_tick;
                    guard.tick = next_tick;
                    return Ok(cloned);
                }
                if let Some(existing_tx) = guard.inflight.get(&key) {
                    Some(existing_tx.subscribe())
                } else {
                    let (tx, _rx) = tokio::sync::watch::channel(InflightOutcome::Pending);
                    let tx = Arc::new(tx);
                    guard.inflight.insert(key.clone(), Arc::clone(&tx));
                    break tx;
                }
            };
            if let Some(mut rx) = follower_rx {
                if rx
                    .wait_for(|o| !matches!(o, InflightOutcome::Pending))
                    .await
                    .is_ok()
                {
                    let outcome = rx.borrow().clone();
                    match outcome {
                        InflightOutcome::Ok(val) => return Ok(val),
                        InflightOutcome::Err(err) => return Err(err),
                        InflightOutcome::Cancelled | InflightOutcome::Pending => {}
                    }
                }
            }
        };

        let mut cleanup = InflightCleanupGuard {
            cache: self,
            key: key.clone(),
            tx: Arc::clone(&leader_tx),
            armed: true,
        };

        let result = compute().await;
        match result {
            Ok(val) => {
                {
                    let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    let now = Instant::now();
                    guard.entries.retain(|_, (exp, _, _)| now < *exp);
                    while guard.entries.len() >= self.capacity {
                        if let Some(oldest_key) = guard
                            .entries
                            .iter()
                            .min_by_key(|(_, (_, tick, _))| *tick)
                            .map(|(k, _)| k.clone())
                        {
                            guard.entries.remove(&oldest_key);
                        } else {
                            break;
                        }
                    }
                    guard.tick = guard.tick.wrapping_add(1);
                    let tick = guard.tick;
                    guard
                        .entries
                        .insert(key.clone(), (now + self.ttl, tick, val.clone()));
                    if guard
                        .inflight
                        .get(&key)
                        .is_some_and(|existing| Arc::ptr_eq(existing, &leader_tx))
                    {
                        guard.inflight.remove(&key);
                    }
                }
                cleanup.armed = false;
                let _ = leader_tx.send(InflightOutcome::Ok(val.clone()));
                Ok(val)
            }
            Err(err) => {
                {
                    let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if guard
                        .inflight
                        .get(&key)
                        .is_some_and(|existing| Arc::ptr_eq(existing, &leader_tx))
                    {
                        guard.inflight.remove(&key);
                    }
                }
                // Disarm cleanup and share error with already-waiting coalesced followers WITHOUT
                // storing `err` in `entries` so subsequent requests retry fresh.
                cleanup.armed = false;
                let _ = leader_tx.send(InflightOutcome::Err(err.clone()));
                Err(err)
            }
        }
    }
}

/// Raw hourly telemetry cached on `AppState` for `GET /api/log-sources/health-series` (both
/// NanoStore and ClickHouse). Final `LogSourceHealthSeries` assembly runs outside the cache with
/// fresh `sources` and `token_usage` so policy edits (`stale_threshold_minutes`, `first_live_at`,
/// source ordering) and live ingest token counters stay immediately fresh without busting cache!
#[derive(Clone)]
pub(crate) struct HealthSeriesTelemetry {
    counts: Vec<nanosiem_parsers::log_sources::health_series::HourlyCount>,
    data_start: DateTime<Utc>,
    parse_rates: HashMap<Uuid, f64>,
    historical_by_key: HashMap<String, SourceHistoricalSummary>,
}

async fn health_series_nano_ocsf(
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    sources: &[nanosiem_parsers::log_sources::LogSource],
    window_hours: i64,
    scope: &nanosiem_core::auth::ScopeSet,
    now: chrono::DateTime<chrono::Utc>,
    token_usage_by_source: &HashMap<Uuid, (Option<DateTime<Utc>>, u64)>,
) -> Result<Vec<LogSourceHealthSeries>, ApiError> {
    let keys: Vec<String> = sources
        .iter()
        .filter(|s| s.kind != "enrichment")
        .flat_map(source_route_keys)
        .collect();
    let (counts, data_start) = if keys.is_empty() {
        (Vec::new(), now)
    } else {
        nano.hourly_source_counts(Some(keys), read_hours(window_hours), now, scope)
            .await
            .map_err(|e| ApiError::ServiceUnavailable(format!("Source health failed: {e}")))?
    };
    let nano_ov = std::sync::Arc::clone(nano);
    let scope_ov = scope.clone();
    let overview = tokio::task::spawn_blocking(move || nano_ov.telemetry_overview(&scope_ov, now))
        .await
        .map_err(|e| ApiError::ServiceUnavailable(format!("Source telemetry overview failed: {e}")))?;
    let (parse_rates, historical_by_key) = overview_parse_and_history(&overview, sources);
    Ok(build_all_series_enriched(
        sources,
        &counts,
        data_start,
        window_hours,
        now,
        &HealthPolicy::default(),
        &parse_rates,
        &historical_by_key,
        token_usage_by_source,
        false,
    ))
}

/// Health series for every log source.
#[utoipa::path(
    get,
    path = "/api/log-sources/health-series",
    tag = "log_sources",
    params(HealthSeriesQuery),
    responses(
        (status = 200, description = "Hourly volume against the seasonal expected band, per log source", body = Vec<LogSourceHealthSeries>),
        (status = 403, description = "Forbidden"),
        (status = 503, description = "ClickHouse unavailable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn list_health_series(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(query): Query<HealthSeriesQuery>,
) -> Result<Json<Vec<LogSourceHealthSeries>>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let sources = state.log_source_service.list(None).await?;
    let tokens = super::log_source_connect::visible_tokens(&state, &auth).await.unwrap_or_default();
    let window_hours = clamp_series_hours(query.hours);
    let scope = auth.effective_viewer_scope();
    let token_usage = scoped_token_usage(&sources, &tokens, &scope);
    let now = chrono::Utc::now();
    let hours = read_hours(window_hours);
    let cache_key = SourceHealthCacheKey::from_auth_and_scope(
        &auth,
        &scope,
        hours,
        hour_floor(now).timestamp(),
        bound_source_cache_keys(&sources, false),
    );
    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
        let keys: Vec<String> = sources
            .iter()
            .filter(|s| s.kind != "enrichment")
            .flat_map(source_route_keys)
            .collect();
        let telemetry = state
            .health_series_cache
            .get_or_try_compute(cache_key, || async {
                let (counts, data_start) = if keys.is_empty() {
                    (Vec::new(), now)
                } else {
                    scoped_nano
                        .hourly_source_counts(Some(keys.clone()), hours, now, &scope)
                        .await
                        .map_err(|e| format!("Source health failed: {e}"))?
                };
                let nano_ov = Arc::clone(&scoped_nano);
                let scope_ov = scope.clone();
                let overview = tokio::task::spawn_blocking(move || {
                    nano_ov.telemetry_overview(&scope_ov, now)
                })
                .await
                .map_err(|e| format!("Source telemetry overview failed: {e}"))?;
                let (parse_rates, historical_by_key) =
                    overview_parse_and_history(&overview, &sources);
                Ok::<_, String>(HealthSeriesTelemetry {
                    counts,
                    data_start,
                    parse_rates,
                    historical_by_key,
                })
            })
            .await
            .map_err(ApiError::ServiceUnavailable)?;
        let series = build_all_series_enriched(
            &sources,
            &telemetry.counts,
            telemetry.data_start,
            window_hours,
            now,
            &HealthPolicy::default(),
            &telemetry.parse_rates,
            &telemetry.historical_by_key,
            &token_usage,
            false,
        );
        return Ok(Json(series));
    }
    let telemetry = state
        .health_series_cache
        .get_or_try_compute(cache_key, || async {
            let mut keys: Vec<String> = sources
                .iter()
                .filter(|s| s.kind != "enrichment")
                .flat_map(source_route_keys)
                .collect();
            keys.sort();
            keys.dedup();
            let ch_reader = reader(&state);
            let counts = ch_reader
                .read_counts(&keys, hours, &scope)
                .await
                .map_err(|error| {
                    tracing::warn!(%error, "log source health series read failed");
                    "Source health is unavailable (ClickHouse)".to_string()
                })?;
            let source_ids: Vec<Uuid> = sources
                .iter()
                .filter(|s| s.kind != "enrichment" && s.deployed)
                .map(|s| s.id)
                .collect();
            let parse_rates = ch_reader.read_parse_rates_24h(&source_ids, &scope).await;
            let data_start = hour_floor(now) - Duration::hours(hours);
            Ok::<_, String>(HealthSeriesTelemetry {
                counts,
                data_start,
                parse_rates,
                historical_by_key: HashMap::new(),
            })
        })
        .await
        .map_err(ApiError::ServiceUnavailable)?;
    let series = build_all_series_enriched(
        &sources,
        &telemetry.counts,
        telemetry.data_start,
        window_hours,
        now,
        &HealthPolicy::default(),
        &telemetry.parse_rates,
        &telemetry.historical_by_key,
        &token_usage,
        true,
    );
    Ok(Json(series))
}

/// Health series for one log source (a one-element array).
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/health-series",
    tag = "log_sources",
    params(("id" = String, Path, description = "Log source ID"), HealthSeriesQuery),
    responses(
        (status = 200, description = "A one-element array", body = Vec<LogSourceHealthSeries>),
        (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found (or an enrichment source)"),
        (status = 503, description = "ClickHouse unavailable"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_health_series(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
    Query(query): Query<HealthSeriesQuery>,
) -> Result<Json<Vec<LogSourceHealthSeries>>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let source = state.log_source_service.get(*id).await?;
    let tokens = super::log_source_connect::visible_tokens(&state, &auth).await.unwrap_or_default();
    let window_hours = clamp_series_hours(query.hours);
    let scope = auth.effective_viewer_scope();
    let token_usage = scoped_token_usage(std::slice::from_ref(&source), &tokens, &scope);
    let series = if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
        health_series_nano_ocsf(
            &scoped_nano,
            std::slice::from_ref(&source),
            window_hours,
            &scope,
            chrono::Utc::now(),
            &token_usage,
        )
        .await?
    } else {
        reader(&state)
            .series_with_tokens(
                std::slice::from_ref(&source),
                window_hours,
                &scope,
                &token_usage,
            )
            .await
            .map_err(series_unavailable)?
    };
    if series.is_empty() {
        return Err(ApiError::NotFound("Enrichment sources have no health series".into()));
    }
    Ok(Json(series))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(get_ingest_endpoint, list_health_series, get_health_series),
    components(schemas(
        IngestEndpoint,
        TokenDelivery,
        LogSourceHealthSeries,
        SegmentHealthSeries,
        HealthSeriesPoint,
        SourceHourlyBucket,
        SmartSourceHealthState,
        SourceHealthState,
        BucketAssessment,
        SegmentDimension
    )),
    tags((name = "log_sources", description = "Log source management"))
)]
pub struct LogSourceHealthSeriesApiDoc;

#[cfg(test)]
#[path = "log_source_health_series_tests.rs"]
mod tests;
