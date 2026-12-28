// SPDX-License-Identifier: AGPL-3.0-or-later

//! Non-destructive pre-save live test & real-event peek for bundled first-party
//! pull connectors (NAN-6186).
//!
//! Safety invariants:
//! - Strictly executes ONLY bundled first-party specs from [`crate::first_party::SPECS`]
//!   (never accepts caller-supplied spec YAML or arbitrary hosts).
//! - Enforces the spec's full [`HostPolicy`] allowlist, DNS pinning, SSRF IP checks,
//!   and operator egress proxy settings (`CONNECTOR_EGRESS_PROXY_URL` /
//!   `NANO_EGRESS_PROXY_REQUIRED`) via [`crate::broker::Broker`].
//! - Runs at most 1 data page (2 HTTP steps for Entra's delta-baseline + first users
//!   page), caps returned events to at most [`MAX_LIVE_TEST_EVENTS`] (50), enforces a
//!   hard [`LIVE_TEST_TIMEOUT`] (15 s) wall-clock timeout, and disables 429/5xx retry
//!   sleeps so errors surface immediately.
//! - Uses [`MemorySink`] + [`MemoryStore`] exclusively: ZERO database writes, ZERO
//!   events ingested, ZERO checkpoints persisted.
//! - Scrubs every secret value and auth header from error messages before returning.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::auth::{AuthError, Credentials};
use crate::broker::{BodyCaps, Broker, BrokerError, InboundResponse, OutboundRequest};
use crate::cloud_pull::peek::sanitize_peek_error;
use crate::engine::{
    self, EngineConfig, EngineError, INGEST_ID_FIELD, MemorySink, MemoryStore, RequestPurpose,
    RunInput, Transport, event_time_ms, window_rewind_checkpoint,
};
use crate::first_party;
use crate::paging;
use crate::policy::{EgressDeny, HostPolicy, PolicyError};
use crate::secrets::SecretSet;
use crate::service::admin::{self, AdminError, FeedPlan};
use crate::spec::{ConnectorSpec, Discover, Kind, Limits};
use crate::template::{self, Scope};

/// Maximum number of raw events returned by a live connector test.
pub const MAX_LIVE_TEST_EVENTS: usize = 50;
/// Default number of raw events returned when caller omits `max_samples`.
pub const DEFAULT_LIVE_TEST_EVENTS: usize = 50;
/// Hard wall-clock timeout for a single live connector test.
pub const LIVE_TEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum wire response body size accepted during a live test (`32 MiB`).
/// Sized so busy vendor first pages (e.g. Netskope Data Export) reach in-memory
/// page truncation instead of failing in the broker, while staying strictly
/// bounded under the handler's concurrency cap and 15s wall-clock timeout.
pub const LIVE_TEST_MAX_RESPONSE_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum decompressed response size accepted during a live test (`64 MiB`).
pub const LIVE_TEST_MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum events accepted on the single fetched page before truncating to `max_events`.
const LIVE_TEST_PAGE_EVENT_CAP: u64 = 2_000;
/// Default lookback span (1 hour) for windowed collector live tests.
const LIVE_TEST_WINDOW_LOOKBACK_SECS: i64 = 3_600;
/// Default lookback span (24 hours) for newest-first watermark streams like Slack.
const LIVE_TEST_WATERMARK_LOOKBACK_SECS: i64 = 86_400;

/// Categorized failure class from [`peek_connector_feed`] so API handlers can
/// build structured checks and vendor-specific fix guidance without brittle regexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectorTestErrorKind {
    Config,
    Policy,
    Dns,
    Tls,
    Connect,
    Timeout,
    ResponseTooLarge,
    Auth,
    Upstream,
    Program,
    Sandbox,
    Other,
}

/// Request to dry-run a bundled first-party connector against its real vendor API.
/// Custom `Debug` strictly redacts credential values.
#[derive(Clone)]
pub struct ConnectorLiveTestRequest {
    /// Bundled connector slug from [`first_party::SPECS`] (e.g. `"okta_system_log"`).
    pub connector: String,
    /// Connector config map (e.g. `{"OKTA_DOMAIN": "acme.okta.com"}`).
    pub config: Map<String, Value>,
    /// Vendor credentials (never logged, stored, or echoed).
    pub credentials: Credentials,
    /// Maximum raw events to return (`1..=50`, default `50`).
    pub max_events: usize,
    /// Executable supporting the `vrl-worker` subcommand for VRL-based bundled specs.
    pub vrl_worker_exe: Option<PathBuf>,
    /// Optional explicit platform egress deny list (overrides
    /// `CONNECTOR_EGRESS_DENY_CIDRS` / `CONNECTOR_EGRESS_DENY_HOSTS` in tests).
    /// When `None`, the operator env vars are loaded with fail-closed parsing.
    pub platform_deny: Option<EgressDeny>,
    /// Optional extra egress deny rules on top of the spec allowlist and platform deny.
    pub egress_deny: EgressDeny,
    /// Optional clock override for deterministic tests.
    pub now: Option<DateTime<Utc>>,
}

impl fmt::Debug for ConnectorLiveTestRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectorLiveTestRequest")
            .field("connector", &self.connector)
            .field("config_keys", &self.config.keys().collect::<Vec<_>>())
            .field("credentials", &self.credentials)
            .field("max_events", &self.max_events)
            .finish()
    }
}

/// Result of [`peek_connector_feed`]. Never contains secret material.
#[derive(Debug, Clone)]
pub struct ConnectorLiveTestOutcome {
    pub ok: bool,
    pub connector: String,
    pub display_name: String,
    pub kind: String,
    pub source_type: String,
    pub latency_ms: u64,
    pub target_host: Option<String>,
    pub reached_host: bool,
    pub auth_accepted: bool,
    pub http_status: Option<u16>,
    /// Method + path of the vendor request (NEVER query strings or headers).
    pub request_summary: Option<String>,
    /// Up to `max_events` (<= 50) raw vendor events, newest-first when timestamps exist.
    pub raw_events: Vec<Value>,
    /// Total events returned on the fetched page before capping to `max_events`.
    pub total_fetched_on_page: usize,
    /// True if more pages existed beyond our 1-page cap.
    pub page_truncated: bool,
    /// Lookback window duration in seconds if this stream is time-windowed.
    pub window_secs: Option<u64>,
    pub newest_event_at: Option<DateTime<Utc>>,
    pub oldest_event_at: Option<DateTime<Utc>>,
    pub error_kind: Option<ConnectorTestErrorKind>,
    pub error: Option<String>,
}

/// Shared probe telemetry recorded by [`ProbeTransport`] without ever storing
/// headers, query values, or request/response bodies.
#[derive(Debug, Default)]
struct ProbeState {
    target_host: Option<String>,
    request_summary: Option<String>,
    first_latency_ms: Option<u64>,
    reached_host: bool,
    saw_data_2xx: bool,
    last_status: Option<u16>,
    last_data_status: Option<u16>,
}

struct ProbeTransport {
    inner: Arc<dyn Transport>,
    token_hosts: BTreeSet<String>,
    state: Mutex<ProbeState>,
}

impl ProbeTransport {
    fn new(inner: Arc<dyn Transport>, token_hosts: BTreeSet<String>) -> Self {
        Self {
            inner,
            token_hosts,
            state: Mutex::new(ProbeState::default()),
        }
    }

    fn is_token_exchange(&self, req: &OutboundRequest, purpose: RequestPurpose) -> bool {
        if purpose == RequestPurpose::Authentication {
            return true;
        }
        // OAuth token exchanges are always POST requests to token endpoints —
        // never GET data endpoints such as Google Workspace's `/applications/token`.
        if req.method != reqwest::Method::POST {
            return false;
        }
        let host = req.url.host_str().unwrap_or_default().to_ascii_lowercase();
        let path = req.url.path().to_ascii_lowercase();
        self.token_hosts.contains(&host)
            || path == "/token"
            || path.ends_with("/oauth/token")
            || path.ends_with("/oauth2/token")
            || path.contains("/oauth2/v2.0/token")
    }

    fn record_attempt(&self, req: &OutboundRequest, is_token: bool) -> Instant {
        let host = req.url.host_str().map(str::to_string);
        let summary = format!("{} {}", req.method, req.url.path());
        if let Ok(mut g) = self.state.lock() {
            if !is_token || g.target_host.is_none() {
                g.target_host = host;
            }
            if !is_token || g.request_summary.is_none() {
                g.request_summary = Some(summary);
            }
        }
        Instant::now()
    }

    fn record_response(&self, elapsed: Duration, resp: &InboundResponse, is_token: bool) {
        if let Ok(mut g) = self.state.lock() {
            g.reached_host = true;
            if g.first_latency_ms.is_none() {
                g.first_latency_ms = Some(elapsed.as_millis() as u64);
            }
            g.last_status = Some(resp.status);
            if !is_token {
                g.last_data_status = Some(resp.status);
                if (200..300).contains(&resp.status) {
                    g.saw_data_2xx = true;
                }
            }
        }
    }

    /// Record transport errors that only happen AFTER the vendor host answered
    /// (e.g., oversized response body or unsupported Content-Encoding) so the
    /// UI truthfully reports that the host was reached instead of "Could not connect".
    fn record_error(&self, elapsed: Duration, err: &BrokerError) {
        let host_answered = matches!(
            err,
            BrokerError::ResponseTooLarge(_)
                | BrokerError::DecompressedTooLarge(_)
                | BrokerError::Encoding(_)
                | BrokerError::Http(_)
        );
        if host_answered {
            if let Ok(mut g) = self.state.lock() {
                g.reached_host = true;
                if g.first_latency_ms.is_none() {
                    g.first_latency_ms = Some(elapsed.as_millis() as u64);
                }
            }
        }
    }

    fn snapshot(&self) -> ProbeState {
        match self.state.lock() {
            Ok(g) => ProbeState {
                target_host: g.target_host.clone(),
                request_summary: g.request_summary.clone(),
                first_latency_ms: g.first_latency_ms,
                reached_host: g.reached_host,
                saw_data_2xx: g.saw_data_2xx,
                last_status: g.last_status,
                last_data_status: g.last_data_status,
            },
            Err(poisoned) => {
                let g = poisoned.into_inner();
                ProbeState {
                    target_host: g.target_host.clone(),
                    request_summary: g.request_summary.clone(),
                    first_latency_ms: g.first_latency_ms,
                    reached_host: g.reached_host,
                    saw_data_2xx: g.saw_data_2xx,
                    last_status: g.last_status,
                    last_data_status: g.last_data_status,
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl Transport for ProbeTransport {
    async fn send_once(
        &self,
        req: &OutboundRequest,
        hosts: &HostPolicy,
        caps: BodyCaps,
    ) -> Result<InboundResponse, BrokerError> {
        let is_token = self.is_token_exchange(req, RequestPurpose::Read);
        let started = self.record_attempt(req, is_token);
        match self.inner.send_once(req, hosts, caps).await {
            Ok(resp) => {
                self.record_response(started.elapsed(), &resp, is_token);
                Ok(resp)
            }
            Err(err) => {
                self.record_error(started.elapsed(), &err);
                Err(err)
            }
        }
    }

    async fn send_once_without_client_auth(
        &self,
        req: &OutboundRequest,
        hosts: &HostPolicy,
        caps: BodyCaps,
    ) -> Result<InboundResponse, BrokerError> {
        let is_token = self.is_token_exchange(req, RequestPurpose::Read);
        let started = self.record_attempt(req, is_token);
        match self
            .inner
            .send_once_without_client_auth(req, hosts, caps)
            .await
        {
            Ok(resp) => {
                self.record_response(started.elapsed(), &resp, is_token);
                Ok(resp)
            }
            Err(err) => {
                self.record_error(started.elapsed(), &err);
                Err(err)
            }
        }
    }

    async fn send_once_with_purpose(
        &self,
        req: &OutboundRequest,
        hosts: &HostPolicy,
        caps: BodyCaps,
        purpose: RequestPurpose,
    ) -> Result<InboundResponse, BrokerError> {
        let is_token = self.is_token_exchange(req, purpose);
        let started = self.record_attempt(req, is_token);
        match self
            .inner
            .send_once_with_purpose(req, hosts, caps, purpose)
            .await
        {
            Ok(resp) => {
                self.record_response(started.elapsed(), &resp, is_token);
                Ok(resp)
            }
            Err(err) => {
                self.record_error(started.elapsed(), &err);
                Err(err)
            }
        }
    }
}

/// Validate config keys and credential presence against a bundled [`FeedPlan`].
pub fn validate_live_test_inputs(
    plan: &FeedPlan,
    config: &Map<String, Value>,
    credentials: &Credentials,
) -> Result<(), AdminError> {
    let wanted = admin::config_keys(&plan.spec_yaml)?;
    let optional = admin::optional_config_keys(&plan.spec_yaml)?;
    let given: BTreeSet<String> = config.keys().cloned().collect();
    let missing: Vec<_> = wanted
        .difference(&given)
        .filter(|k| !optional.contains(*k))
        .cloned()
        .collect();
    let extra: Vec<_> = given.difference(&wanted).cloned().collect();
    if !missing.is_empty() {
        return Err(AdminError::InvalidInput(format!(
            "config is missing {}",
            missing.join(", ")
        )));
    }
    if !extra.is_empty() {
        return Err(AdminError::InvalidInput(format!(
            "config has keys the spec never reads: {}",
            extra.join(", ")
        )));
    }
    if let Some((k, _)) = config.iter().find(|(k, v)| {
        v.is_null() || (!optional.contains(*k) && v.as_str().is_some_and(|s| s.trim().is_empty()))
    }) {
        return Err(AdminError::InvalidInput(format!("config `{k}` is empty")));
    }
    if let Some((k, _)) = config
        .iter()
        .find(|(_, v)| !(v.is_string() || v.is_number() || v.is_boolean()))
    {
        return Err(AdminError::InvalidInput(format!(
            "config `{k}` must be a string, number or boolean"
        )));
    }
    for field in admin::credential_fields(&plan.spec)? {
        if credentials.get(&field).is_err() {
            return Err(AdminError::InvalidInput(format!(
                "missing required credential field `{field}`"
            )));
        }
    }
    // Validate fan-out streams (e.g. `STREAMS=","` -> error) for collector specs so
    // an empty fan-out can never pass with zero HTTP requests.
    if plan.spec.kind == Kind::Collector {
        let lanes = admin::lanes(plan, config)?;
        if lanes.is_empty() {
            return Err(AdminError::InvalidInput(
                "connector configuration resolved zero active streams".to_string(),
            ));
        }
    }
    Ok(())
}

/// Execute a live, non-destructive 1-page test of a bundled first-party connector
/// using the real egress [`Broker`] (full `HostPolicy`, DNS pinning, SSRF protection,
/// and operator egress proxy configuration).
pub async fn peek_connector_feed(req: ConnectorLiveTestRequest) -> ConnectorLiveTestOutcome {
    peek_connector_feed_inner(req, None).await
}

/// Same as [`peek_connector_feed`], injecting a custom [`Transport`] (e.g.
/// [`crate::preview::ReplayTransport`]) for deterministic unit tests.
pub async fn peek_connector_feed_with_transport(
    req: ConnectorLiveTestRequest,
    transport: Arc<dyn Transport>,
) -> ConnectorLiveTestOutcome {
    peek_connector_feed_inner(req, Some(transport)).await
}

async fn peek_connector_feed_inner(
    req: ConnectorLiveTestRequest,
    injected_transport: Option<Arc<dyn Transport>>,
) -> ConnectorLiveTestOutcome {
    let started = Instant::now();
    let max_events = req.max_events.clamp(1, MAX_LIVE_TEST_EVENTS);
    let now = req.now.unwrap_or_else(Utc::now);

    let bundled = match first_party::get(&req.connector) {
        Ok(b) => b,
        Err(err) => {
            return error_outcome(
                req.connector,
                String::new(),
                "collector".to_string(),
                String::new(),
                started.elapsed().as_millis() as u64,
                ConnectorTestErrorKind::Config,
                err.to_string(),
                ProbeState::default(),
            );
        }
    };
    let plan = match first_party::plan(bundled.slug) {
        Ok(p) => p,
        Err(err) => {
            return error_outcome(
                bundled.slug.to_string(),
                bundled.display_name.to_string(),
                "collector".to_string(),
                String::new(),
                started.elapsed().as_millis() as u64,
                ConnectorTestErrorKind::Config,
                err.to_string(),
                ProbeState::default(),
            );
        }
    };

    let kind_label = match plan.spec.kind {
        Kind::Identity => "identity",
        _ => "collector",
    }
    .to_string();

    if let Err(err) = validate_live_test_inputs(&plan, &req.config, &req.credentials) {
        return error_outcome(
            bundled.slug.to_string(),
            bundled.display_name.to_string(),
            kind_label,
            plan.source_type,
            started.elapsed().as_millis() as u64,
            ConnectorTestErrorKind::Config,
            err.to_string(),
            ProbeState::default(),
        );
    }

    // Build an in-memory tuned clone of the bundled spec (NEVER mutates `allow` or `auth`).
    let mut test_spec = plan.spec.clone();
    let mut test_config = req.config.clone();

    // Disable retry sleeps so 429 / 5xx surface immediately inside our 15s test budget.
    test_spec.rate_limit.min_interval_ms = 0;
    test_spec.rate_limit.max_retries_429 = 0;
    test_spec.rate_limit.max_retries_5xx = 0;
    test_spec.rate_limit.max_wait_ms = 0;
    test_spec.rate_limit.remaining_floor = 0;

    // Narrow config-driven fan-out (e.g. `STREAMS` on Google Workspace / Netskope) to its
    // FIRST selected item so the pre-save check performs strictly 1 page against the vendor.
    let mut narrowed_source_type = plan.source_type.clone();
    if test_spec.kind == Kind::Collector {
        if let Some(stream) = test_spec.streams.first() {
            if let Some(fanout) = &stream.fanout {
                if let Discover::Config { key } = &fanout.discover {
                    let first_item = test_config
                        .get(key)
                        .map(template::value_to_string)
                        .unwrap_or_default()
                        .split(',')
                        .map(str::trim)
                        .find(|s| !s.is_empty())
                        .map(str::to_string);
                    if let Some(item) = first_item {
                        test_config.insert(key.clone(), Value::String(item.clone()));
                        if let Some(st_tpl) = &stream.source_type {
                            narrowed_source_type = st_tpl.replace("{{item}}", &item);
                        }
                    }
                }
            } else if let Some(st) = &stream.source_type {
                narrowed_source_type = st.clone();
            }
        }
    }

    // Netskope keeps a server-side iterator per `INDEX_NAME`: isolate dry-run tests with an
    // ephemeral test index name so we never reposition a live feed's iterator!
    if bundled.slug == "netskope" {
        let base_idx = test_config
            .get("INDEX_NAME")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("nano");
        let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
        test_config.insert(
            "INDEX_NAME".to_string(),
            Value::String(format!("{base_idx}_test_{suffix}")),
        );
    }

    // For identity specs (`okta_users`, `entra_directory`), test ONLY the `users` stream
    // so we verify connectivity, auth, and live user records without fan-outing over all groups.
    let enabled_streams = if test_spec.kind == Kind::Identity {
        Some(vec![crate::identity::USERS_SUBFEED.to_string()])
    } else {
        test_spec.streams.first().map(|s| vec![s.id.clone()])
    };

    // Entra's `users` stream takes 2 HTTP pages on a fresh run:
    // page 1 fetches `/users/delta?$deltatoken=latest` (baseline token, 0 rows),
    // page 2 fetches `/users?$top=100` (first page of real user rows).
    let max_pages: u32 = if bundled.slug == "entra_directory" { 2 } else { 1 };
    let test_limits = Limits {
        max_run_secs: LIVE_TEST_TIMEOUT.as_secs(),
        max_pages,
        max_requests: 6,
        max_events: LIVE_TEST_PAGE_EVENT_CAP,
        max_event_bytes: LIVE_TEST_MAX_DECOMPRESSED_BYTES,
        max_response_bytes: LIVE_TEST_MAX_RESPONSE_BYTES,
        max_decompressed_bytes: LIVE_TEST_MAX_DECOMPRESSED_BYTES,
        vrl_timeout_ms: 5_000,
        max_redirects: 4,
        max_checkpoint_bytes: 2 * 1024 * 1024,
        max_identity_memberships: 1_000,
    };
    test_spec.limits = test_limits.clone();

    // Seed read-only in-memory checkpoints so quiet orgs still surface recent real events
    // on the first page (1-hour lookback for windowed streams, 24-hour watermark for Slack).
    let mut checkpoints = HashMap::new();
    let mut window_secs: Option<u64> = None;
    let mut time_field_hint: Option<String> = None;
    if test_spec.kind == Kind::Collector {
        if let Some(stream) = test_spec.streams.first() {
            if let Some(w) = &stream.window {
                time_field_hint = Some(w.time_field.clone());
                let lookback = (w.max_span_secs as i64).min(LIVE_TEST_WINDOW_LOOKBACK_SECS);
                let since = now - chrono::Duration::seconds(lookback);
                let cp = window_rewind_checkpoint(since);
                window_secs = Some((lookback.saturating_sub(w.lag_secs as i64)).max(60) as u64);
                if let Some(fanout) = &stream.fanout {
                    if let Discover::Config { key } = &fanout.discover {
                        if let Some(item) = test_config.get(key).and_then(Value::as_str) {
                            checkpoints.insert(stream.id.clone(), json!({ "items": { item: cp } }));
                        }
                    }
                } else {
                    checkpoints.insert(stream.id.clone(), cp);
                }
            } else if bundled.slug == "slack" {
                let wm = (now - chrono::Duration::seconds(LIVE_TEST_WATERMARK_LOOKBACK_SECS))
                    .timestamp();
                checkpoints.insert(stream.id.clone(), json!({ "state": { "wm": wm } }));
                window_secs = Some(LIVE_TEST_WATERMARK_LOOKBACK_SECS as u64);
                time_field_hint = Some("date_last".to_string());
            } else if bundled.slug == "netskope" {
                let start_epoch = (now - chrono::Duration::seconds(LIVE_TEST_WINDOW_LOOKBACK_SECS))
                    .timestamp()
                    .to_string();
                if let Some(fanout) = &stream.fanout {
                    if let Discover::Config { key } = &fanout.discover {
                        if let Some(item) = test_config.get(key).and_then(Value::as_str) {
                            checkpoints.insert(
                                stream.id.clone(),
                                json!({ "items": { item: { "state": { "start": start_epoch } } } }),
                            );
                        }
                    }
                }
                window_secs = Some(LIVE_TEST_WINDOW_LOOKBACK_SECS as u64);
                time_field_hint = Some("timestamp".to_string());
            }
        }
    }

    // Build EngineConfig with strict egress proxy, operator deny list & sandbox settings.
    let platform_deny = match req.platform_deny {
        Some(deny) => deny,
        None => match crate::service::runner::platform_egress_deny_from_env() {
            Ok(deny) => deny,
            Err(err) => {
                // Never echo raw operator env var contents to API callers; log server-side only.
                tracing::error!(
                    connector = bundled.slug,
                    error = %err,
                    "CONNECTOR_EGRESS_DENY_* is misconfigured on the server; refusing live test fail-closed"
                );
                return error_outcome(
                    bundled.slug.to_string(),
                    bundled.display_name.to_string(),
                    kind_label,
                    narrowed_source_type,
                    started.elapsed().as_millis() as u64,
                    ConnectorTestErrorKind::Policy,
                    "Connector egress policy is misconfigured on the server".to_string(),
                    ProbeState::default(),
                );
            }
        },
    };
    let worker_exe = req.vrl_worker_exe.clone().unwrap_or_else(|| {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/nonexistent/vrl-worker"))
    });
    let mut cfg = match EngineConfig::try_new(worker_exe) {
        Ok(c) => c,
        Err(err) => {
            return error_outcome(
                bundled.slug.to_string(),
                bundled.display_name.to_string(),
                kind_label,
                narrowed_source_type,
                started.elapsed().as_millis() as u64,
                ConnectorTestErrorKind::Sandbox,
                scrub_error(&err, &req.credentials),
                ProbeState::default(),
            );
        }
    };
    // Tighten broker timeouts so connect/TLS/header hangs fit comfortably inside the 15s cap.
    cfg.broker.connect_timeout = Duration::from_secs(6);
    cfg.broker.header_timeout = Duration::from_secs(10);
    cfg.broker.response_timeout = Duration::from_secs(12);
    cfg.broker.body_idle_timeout = Duration::from_secs(8);
    cfg.platform_deny = platform_deny;
    // Match `nanosiem-parsers`'s `WORKER_ADDRESS_SPACE_BYTES` (1.5 GiB) so a VRL
    // worker re-exec'd from the full `nanosiem-api` binary has headroom under `RLIMIT_AS`.
    cfg.worker_address_space = 1536 * 1024 * 1024;
    cfg.truncate_oversized_page_to_cap = true;
    cfg.ceilings = test_limits;
    cfg.clock = Arc::new(move || now);

    // Pre-compile to extract token endpoint hosts and build the real Broker wrapped by ProbeTransport.
    let compiled = match engine::compile(&test_spec, &cfg.ceilings) {
        Ok(c) => c,
        Err(err) => {
            return error_outcome(
                bundled.slug.to_string(),
                bundled.display_name.to_string(),
                kind_label,
                narrowed_source_type,
                started.elapsed().as_millis() as u64,
                ConnectorTestErrorKind::Config,
                scrub_error(&err.to_string(), &req.credentials),
                ProbeState::default(),
            );
        }
    };
    let base_scope = Scope {
        config: Value::Object(test_config.clone()),
        ..Default::default()
    };
    let mut token_hosts = BTreeSet::new();
    for t in compiled.auth.token_endpoints() {
        if let Ok(rendered) = template::render_str(&t, &base_scope) {
            if let Ok(parsed) = url::Url::parse(&rendered) {
                if let Some(h) = parsed.host_str() {
                    token_hosts.insert(h.to_ascii_lowercase());
                }
            }
        }
    }

    let base_transport: Arc<dyn Transport> = match injected_transport {
        Some(t) => t,
        None => {
            let identity = match compiled.auth.client_identity(&req.credentials) {
                Ok(id) => id,
                Err(err) => {
                    return error_outcome(
                        bundled.slug.to_string(),
                        bundled.display_name.to_string(),
                        kind_label,
                        narrowed_source_type,
                        started.elapsed().as_millis() as u64,
                        ConnectorTestErrorKind::Auth,
                        scrub_error(&err.to_string(), &req.credentials),
                        ProbeState::default(),
                    );
                }
            };
            match Broker::new(cfg.broker.clone(), identity) {
                Ok(b) => Arc::new(b),
                Err(err) => {
                    return error_outcome(
                        bundled.slug.to_string(),
                        bundled.display_name.to_string(),
                        kind_label,
                        narrowed_source_type,
                        started.elapsed().as_millis() as u64,
                        ConnectorTestErrorKind::Tls,
                        scrub_error(&err.to_string(), &req.credentials),
                        ProbeState::default(),
                    );
                }
            }
        }
    };

    let probe = Arc::new(ProbeTransport::new(base_transport, token_hosts));
    cfg.transport = Some(probe.clone());

    let sink = Arc::new(MemorySink::default());
    let store = Arc::new(MemoryStore::default());
    let run_input = RunInput {
        config: test_config,
        credentials: req.credentials.clone(),
        checkpoints,
        enabled_streams,
        tenant: Some("connector_live_test".to_string()),
        egress_deny: req.egress_deny,
        ..Default::default()
    };

    let run_result = tokio::time::timeout(
        LIVE_TEST_TIMEOUT,
        engine::run(&cfg, &test_spec, run_input, sink.clone(), store),
    )
    .await;

    let snap = probe.snapshot();
    let elapsed_ms = snap
        .first_latency_ms
        .unwrap_or_else(|| started.elapsed().as_millis() as u64);

    match run_result {
        Err(_) => error_outcome(
            bundled.slug.to_string(),
            bundled.display_name.to_string(),
            kind_label,
            narrowed_source_type,
            started.elapsed().as_millis() as u64,
            ConnectorTestErrorKind::Timeout,
            format!(
                "Timed out after {} seconds waiting for vendor response",
                LIVE_TEST_TIMEOUT.as_secs()
            ),
            snap,
        ),
        Ok(Ok(_)) => build_success_outcome(
            bundled.slug,
            bundled.display_name,
            kind_label,
            narrowed_source_type,
            elapsed_ms,
            snap,
            sink.events(),
            max_events,
            false,
            window_secs,
            time_field_hint.as_deref(),
        ),
        Ok(Err(EngineError::Cap(ref msg)))
            if snap.saw_data_2xx && (msg.contains("pages") || msg.contains("events")) =>
        {
            // Expected clean stop: page 1 succeeded and was flushed to `MemorySink`,
            // and the engine stopped before walking page 2 (or hit our 1-page cap).
            build_success_outcome(
                bundled.slug,
                bundled.display_name,
                kind_label,
                narrowed_source_type,
                elapsed_ms,
                snap,
                sink.events(),
                max_events,
                true,
                window_secs,
                time_field_hint.as_deref(),
            )
        }
        Ok(Err(err)) => {
            let (kind, status_override) = classify_engine_error(&err, &snap);
            let mut snap = snap;
            if let Some(st) = status_override {
                snap.last_status = Some(st);
                if st >= 100 {
                    snap.reached_host = true;
                }
            }
            let raw_msg = scrub_error(&err.to_string(), &req.credentials);
            error_outcome(
                bundled.slug.to_string(),
                bundled.display_name.to_string(),
                kind_label,
                narrowed_source_type,
                elapsed_ms,
                kind,
                raw_msg,
                snap,
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_success_outcome(
    connector: &str,
    display_name: &str,
    kind: String,
    source_type: String,
    latency_ms: u64,
    snap: ProbeState,
    mut events: Vec<Value>,
    max_events: usize,
    page_truncated: bool,
    window_secs: Option<u64>,
    time_field_hint: Option<&str>,
) -> ConnectorLiveTestOutcome {
    // Strip the engine's internal `_nano_ingest_id` stamp before returning raw vendor events.
    for ev in &mut events {
        if let Some(obj) = ev.as_object_mut() {
            obj.remove(INGEST_ID_FIELD);
        }
    }
    let total_fetched_on_page = events.len();

    // Extract event timestamps across the entire fetched page for freshness + volume estimates.
    let mut indexed_ts: Vec<(usize, Option<i64>)> = events
        .iter()
        .enumerate()
        .map(|(i, ev)| (i, extract_event_timestamp_ms(ev, time_field_hint)))
        .collect();
    let newest_ms = indexed_ts.iter().filter_map(|(_, ts)| *ts).max();
    let oldest_ms = indexed_ts.iter().filter_map(|(_, ts)| *ts).min();

    // Return the most recent `max_events` first so callers see the freshest real event at index 0.
    let raw_events = if newest_ms.is_some() {
        indexed_ts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
        indexed_ts
            .into_iter()
            .take(max_events)
            .map(|(i, _)| events[i].clone())
            .collect()
    } else {
        events.into_iter().rev().take(max_events).collect()
    };

    let to_dt = |ms: i64| Utc.timestamp_millis_opt(ms).single();

    // Never report `ok: true` unless the vendor data endpoint actually answered with 2xx.
    if !snap.reached_host || !snap.saw_data_2xx {
        return error_outcome(
            connector.to_string(),
            display_name.to_string(),
            kind,
            source_type,
            latency_ms,
            ConnectorTestErrorKind::Config,
            "No vendor data request succeeded (verify connector stream configuration)".to_string(),
            snap,
        );
    }

    ConnectorLiveTestOutcome {
        ok: true,
        connector: connector.to_string(),
        display_name: display_name.to_string(),
        kind,
        source_type,
        latency_ms,
        target_host: snap.target_host,
        reached_host: snap.reached_host,
        auth_accepted: snap.saw_data_2xx,
        http_status: snap.last_data_status.or(snap.last_status),
        request_summary: snap.request_summary,
        raw_events,
        total_fetched_on_page,
        page_truncated,
        window_secs,
        newest_event_at: newest_ms.and_then(to_dt),
        oldest_event_at: oldest_ms.and_then(to_dt),
        error_kind: None,
        error: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn error_outcome(
    connector: String,
    display_name: String,
    kind: String,
    source_type: String,
    latency_ms: u64,
    error_kind: ConnectorTestErrorKind,
    error: String,
    snap: ProbeState,
) -> ConnectorLiveTestOutcome {
    let http_status = snap.last_data_status.or(snap.last_status);
    let auth_accepted = match error_kind {
        ConnectorTestErrorKind::Auth
        | ConnectorTestErrorKind::Config
        | ConnectorTestErrorKind::Policy
        | ConnectorTestErrorKind::Dns
        | ConnectorTestErrorKind::Tls
        | ConnectorTestErrorKind::Connect
        | ConnectorTestErrorKind::Timeout
        | ConnectorTestErrorKind::ResponseTooLarge
        | ConnectorTestErrorKind::Sandbox => false,
        ConnectorTestErrorKind::Upstream => {
            !matches!(http_status, Some(401 | 403)) && snap.saw_data_2xx
        }
        ConnectorTestErrorKind::Program => !program_error_indicates_auth_failure(&error),
        ConnectorTestErrorKind::Other => snap.saw_data_2xx,
    };

    ConnectorLiveTestOutcome {
        ok: false,
        connector,
        display_name,
        kind,
        source_type,
        latency_ms,
        target_host: snap.target_host,
        reached_host: snap.reached_host,
        auth_accepted,
        http_status,
        request_summary: snap.request_summary,
        raw_events: Vec::new(),
        total_fetched_on_page: 0,
        page_truncated: false,
        window_secs: None,
        newest_event_at: None,
        oldest_event_at: None,
        error_kind: Some(error_kind),
        error: Some(error),
    }
}

fn program_error_indicates_auth_failure(msg: &str) -> bool {
    if matches!(extract_http_status_from_text(msg), Some(401 | 403)) {
        return true;
    }
    let lower = msg.to_ascii_lowercase();
    [
        "unauthor",
        "forbidden",
        "missing_scope",
        "not_authed",
        "invalid_auth",
        "token_revoked",
        "token_expired",
        "account_inactive",
        "paid_only",
        "permission",
        "access denied",
        "authorization_requestdenied",
        "invalid_client",
        "invalid_grant",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn classify_engine_error(
    err: &EngineError,
    snap: &ProbeState,
) -> (ConnectorTestErrorKind, Option<u16>) {
    match err {
        EngineError::Spec(_) | EngineError::Template(_) => (ConnectorTestErrorKind::Config, None),
        EngineError::Policy(_) => (ConnectorTestErrorKind::Policy, None),
        EngineError::Broker(b) => match b {
            BrokerError::Policy(_) | BrokerError::DnsBlocked { .. } => {
                (ConnectorTestErrorKind::Policy, None)
            }
            BrokerError::Dns(..) => (ConnectorTestErrorKind::Dns, None),
            BrokerError::Tls(..) | BrokerError::ClientCert(_) => {
                (ConnectorTestErrorKind::Tls, None)
            }
            BrokerError::Connect(..) | BrokerError::EgressProxy(_) => {
                (ConnectorTestErrorKind::Connect, None)
            }
            BrokerError::Timeout(_) => (ConnectorTestErrorKind::Timeout, None),
            BrokerError::ResponseTooLarge(_) | BrokerError::DecompressedTooLarge(_) => {
                (ConnectorTestErrorKind::ResponseTooLarge, None)
            }
            _ => (ConnectorTestErrorKind::Other, None),
        },
        EngineError::Auth(a) => match a {
            AuthError::MissingCredential(_) | AuthError::Params(_) | AuthError::Unknown(_) => {
                (ConnectorTestErrorKind::Config, None)
            }
            AuthError::RateLimited => (ConnectorTestErrorKind::Upstream, Some(429)),
            AuthError::Token(msg) => {
                let status = extract_http_status_from_text(msg).or(snap.last_status);
                (ConnectorTestErrorKind::Auth, status)
            }
            AuthError::Signing(_) => (ConnectorTestErrorKind::Auth, None),
        },
        EngineError::Upstream { status, .. } => {
            if matches!(*status, 401 | 403) {
                (ConnectorTestErrorKind::Auth, Some(*status))
            } else {
                (ConnectorTestErrorKind::Upstream, Some(*status))
            }
        }
        EngineError::Program(msg) => {
            let status = extract_http_status_from_text(msg).or(snap.last_data_status);
            if matches!(status, Some(401 | 403)) || program_error_indicates_auth_failure(msg) {
                (ConnectorTestErrorKind::Auth, status)
            } else {
                (ConnectorTestErrorKind::Program, status)
            }
        }
        EngineError::WallClock(_) => (ConnectorTestErrorKind::Timeout, None),
        EngineError::Vrl(_) => (ConnectorTestErrorKind::Sandbox, None),
        _ => (ConnectorTestErrorKind::Other, None),
    }
}

/// Extract a 4xx/5xx HTTP status code only when preceded by explicit HTTP/status
/// context (`http 401`, `status 403`, `status=401`, `status: 403`, `returned 401`,
/// `code 403`), avoiding false positives on arbitrary 3-digit numbers in IDs or dates.
fn extract_http_status_from_text(text: &str) -> Option<u16> {
    let lower = text.to_ascii_lowercase();
    for prefix in [
        "http ",
        "http/",
        "status ",
        "status=",
        "status:",
        "returned ",
        "code ",
        "code=",
        "code:",
    ] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(prefix) {
            let start = search_from + rel + prefix.len();
            let rest = lower[start..].trim_start();
            // Skip optional HTTP version prefix like `1.1 ` after `http/`
            let rest = if prefix == "http/" {
                rest.split_once(char::is_whitespace)
                    .map(|(_, after)| after.trim_start())
                    .unwrap_or("")
            } else {
                rest
            };
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.len() == 3 {
                if let Ok(code) = digits.parse::<u16>() {
                    if (400..600).contains(&code) {
                        return Some(code);
                    }
                }
            }
            search_from = start;
        }
    }
    None
}

fn extract_event_timestamp_ms(ev: &Value, hint: Option<&str>) -> Option<i64> {
    if let Some(field) = hint {
        if let Some(ts) = paging::get_path(ev, field).and_then(event_time_ms) {
            if ts > 0 {
                return Some(ts);
            }
        }
    }
    for path in [
        "published",
        "id.time",
        "timestamp",
        "date_last",
        "date_first",
        "created_at",
        "createdDateTime",
        "last_sign_in_at",
        "created_in_directory_at",
        "time",
    ] {
        if let Some(ts) = paging::get_path(ev, path).and_then(event_time_ms) {
            if ts > 0 {
                return Some(ts);
            }
        }
    }
    None
}

/// Scrub all secret values and credential patterns from an error string.
fn scrub_error(raw: &str, creds: &Credentials) -> String {
    let set = SecretSet::with_derived(creds.values(), std::iter::empty());
    let scrubbed = if set.is_empty() {
        raw.to_string()
    } else {
        set.redact_str(raw)
    };
    sanitize_peek_error(&scrubbed)
}

/// Preview-safe helper returning the rendered host allowlist check against `config`
/// without making any network call (used by tests and pre-flight validation).
pub fn compile_connector_host_policy(
    spec: &ConnectorSpec,
    config: &Map<String, Value>,
) -> Result<HostPolicy, PolicyError> {
    let scope = Scope {
        config: Value::Object(config.clone()),
        ..Default::default()
    };
    HostPolicy::compile(&spec.allow, &scope)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::preview::{Recorded, ReplayTransport};

    fn okta_creds(token: &str) -> Credentials {
        Credentials::new(HashMap::from([("API_TOKEN".to_string(), token.to_string())]))
    }

    fn okta_config(domain: &str) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("OKTA_DOMAIN".to_string(), Value::String(domain.to_string()));
        m
    }

    #[tokio::test]
    async fn okta_live_test_stops_at_one_page_and_caps_to_50_newest_events() {
        let now = Utc.with_ymd_and_hms(2026, 12, 25, 18, 0, 0).unwrap();
        // Build 80 ascending Okta events on page 1 + a rel="next" Link header pointing to page 2.
        let mut page1 = Vec::new();
        for i in 0..80 {
            let ts = (now - chrono::Duration::seconds(500 - i * 5))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            page1.push(json!({
                "uuid": format!("evt-{i:03}"),
                "published": ts,
                "eventType": "user.authentication.sso",
                "actor": { "alternateId": "dana@acme.com" },
                "client": { "ipAddress": "203.0.113.42" },
                "outcome": { "result": "SUCCESS" }
            }));
        }
        let rec = Recorded {
            method: Some("GET".into()),
            host: "acme.okta.com".into(),
            path: "/api/v1/logs".into(),
            query: HashMap::new(),
            status: 200,
            headers: HashMap::from([(
                "Link".into(),
                "<https://acme.okta.com/api/v1/logs?after=cursor2>; rel=\"next\"".into(),
            )]),
            body: Value::Array(page1),
        };
        let replay = Arc::new(ReplayTransport::new(vec![rec]));
        let outcome = peek_connector_feed_with_transport(
            ConnectorLiveTestRequest {
                connector: "okta_system_log".into(),
                config: okta_config("acme.okta.com"),
                credentials: okta_creds("00secret_okta_token_value_123456"),
                max_events: 50,
                vrl_worker_exe: None,
                platform_deny: Some(EgressDeny::default()),
                egress_deny: EgressDeny::default(),
                now: Some(now),
            },
            replay.clone(),
        )
        .await;

        assert!(outcome.ok, "expected ok, got error: {:?}", outcome.error);
        assert!(outcome.reached_host);
        assert!(outcome.auth_accepted);
        assert_eq!(outcome.http_status, Some(200));
        assert_eq!(outcome.target_host.as_deref(), Some("acme.okta.com"));
        assert_eq!(outcome.source_type, "okta");
        assert_eq!(outcome.total_fetched_on_page, 80);
        assert_eq!(outcome.raw_events.len(), 50);
        assert!(outcome.page_truncated);
        // Newest event (evt-079) must come first, with `_nano_ingest_id` stripped.
        assert_eq!(outcome.raw_events[0]["uuid"], "evt-079");
        assert!(outcome.raw_events[0].get(INGEST_ID_FIELD).is_none());
        assert!(outcome.newest_event_at.is_some());
        assert!(outcome.oldest_event_at.is_some());
        // Must have executed strictly 1 HTTP request (never walked page 2).
        assert_eq!(replay.log.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn okta_403_marks_host_reached_auth_failed_and_scrubs_secrets() {
        let secret = "00SUPER_SECRET_SSWS_TOKEN_987654321";
        let rec = Recorded {
            method: Some("GET".into()),
            host: "acme.okta.com".into(),
            path: "/api/v1/logs".into(),
            query: HashMap::new(),
            status: 403,
            headers: HashMap::new(),
            body: json!({
                "errorCode": "E0000006",
                "errorSummary": format!("You do not have permission to perform the requested action (echo {secret})")
            }),
        };
        let replay = Arc::new(ReplayTransport::new(vec![rec]));
        let outcome = peek_connector_feed_with_transport(
            ConnectorLiveTestRequest {
                connector: "okta_system_log".into(),
                config: okta_config("acme.okta.com"),
                credentials: okta_creds(secret),
                max_events: 50,
                vrl_worker_exe: None,
                platform_deny: Some(EgressDeny::default()),
                egress_deny: EgressDeny::default(),
                now: None,
            },
            replay,
        )
        .await;

        assert!(!outcome.ok);
        assert!(outcome.reached_host);
        assert!(!outcome.auth_accepted);
        assert_eq!(outcome.http_status, Some(403));
        assert_eq!(outcome.error_kind, Some(ConnectorTestErrorKind::Auth));
        let err = outcome.error.as_deref().unwrap_or_default();
        assert!(!err.contains(secret), "secret leaked into error: {err}");
    }

    #[tokio::test]
    async fn okta_rejects_disallowed_ssrf_host_before_network() {
        for bad_host in ["127.0.0.1", "169.254.169.254", "evil.attacker.example"] {
            let replay = Arc::new(ReplayTransport::new(vec![]));
            let outcome = peek_connector_feed_with_transport(
                ConnectorLiveTestRequest {
                    connector: "okta_system_log".into(),
                    config: okta_config(bad_host),
                    credentials: okta_creds("00secret_okta_token_value_123456"),
                    max_events: 50,
                    vrl_worker_exe: None,
                    platform_deny: Some(EgressDeny::default()),
                    egress_deny: EgressDeny::default(),
                    now: None,
                },
                replay.clone(),
            )
            .await;

            assert!(!outcome.ok, "bad host {bad_host} must fail");
            assert!(!outcome.reached_host, "bad host {bad_host} must never be contacted");
            assert_eq!(outcome.error_kind, Some(ConnectorTestErrorKind::Policy));
            assert_eq!(replay.log.lock().unwrap().len(), 0);
        }
    }

    #[tokio::test]
    async fn unknown_connector_and_missing_config_are_rejected_cleanly() {
        let outcome = peek_connector_feed(ConnectorLiveTestRequest {
            connector: "untrusted_custom_yaml".into(),
            config: Map::new(),
            credentials: Credentials::default(),
            max_events: 10,
            vrl_worker_exe: None,
            platform_deny: Some(EgressDeny::default()),
            egress_deny: EgressDeny::default(),
            now: None,
        })
        .await;
        assert!(!outcome.ok);
        assert_eq!(outcome.error_kind, Some(ConnectorTestErrorKind::Config));
        assert!(!outcome.reached_host);
    }

    #[test]
    fn request_debug_redacts_credential_values() {
        let req = ConnectorLiveTestRequest {
            connector: "okta_system_log".into(),
            config: okta_config("acme.okta.com"),
            credentials: okta_creds("SUPER_SECRET_VALUE_999"),
            max_events: 50,
            vrl_worker_exe: None,
            platform_deny: Some(EgressDeny::default()),
            egress_deny: EgressDeny::default(),
            now: None,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("SUPER_SECRET_VALUE_999"));
        assert!(dbg.contains("API_TOKEN"));
    }

    #[tokio::test]
    async fn platform_egress_deny_blocks_host_before_network() {
        let replay = Arc::new(ReplayTransport::new(vec![]));
        let deny = crate::service::runner::platform_egress_deny(
            Some("198.51.100.0/24"),
            Some("acme.okta.com"),
        )
        .expect("valid deny list");
        let outcome = peek_connector_feed_with_transport(
            ConnectorLiveTestRequest {
                connector: "okta_system_log".into(),
                config: okta_config("acme.okta.com"),
                credentials: okta_creds("00secret_okta_token_value_123456"),
                max_events: 50,
                vrl_worker_exe: None,
                platform_deny: Some(deny),
                egress_deny: EgressDeny::default(),
                now: None,
            },
            replay.clone(),
        )
        .await;

        assert!(!outcome.ok);
        assert!(!outcome.reached_host);
        assert_eq!(outcome.error_kind, Some(ConnectorTestErrorKind::Policy));
        assert_eq!(replay.log.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn oversized_first_page_over_2000_events_flushes_and_returns_50_newest() {
        let now = Utc.with_ymd_and_hms(2026, 12, 25, 18, 0, 0).unwrap();
        let mut page1 = Vec::with_capacity(2_500);
        for i in 0..2_500 {
            let ts = (now - chrono::Duration::seconds(2_600 - i))
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            page1.push(json!({
                "uuid": format!("evt-{i:04}"),
                "published": ts,
                "eventType": "user.authentication.sso",
                "actor": { "alternateId": "dana@acme.com" },
                "client": { "ipAddress": "203.0.113.42" },
                "outcome": { "result": "SUCCESS" }
            }));
        }
        let rec = Recorded {
            method: Some("GET".into()),
            host: "acme.okta.com".into(),
            path: "/api/v1/logs".into(),
            query: HashMap::new(),
            status: 200,
            headers: HashMap::new(),
            body: Value::Array(page1),
        };
        let replay = Arc::new(ReplayTransport::new(vec![rec]));
        let outcome = peek_connector_feed_with_transport(
            ConnectorLiveTestRequest {
                connector: "okta_system_log".into(),
                config: okta_config("acme.okta.com"),
                credentials: okta_creds("00secret_okta_token_value_123456"),
                max_events: 50,
                vrl_worker_exe: None,
                platform_deny: Some(EgressDeny::default()),
                egress_deny: EgressDeny::default(),
                now: Some(now),
            },
            replay,
        )
        .await;

        assert!(outcome.ok, "expected ok on >2000-event page, got: {:?}", outcome.error);
        assert!(outcome.reached_host);
        assert!(outcome.auth_accepted);
        assert_eq!(outcome.http_status, Some(200));
        assert!(outcome.page_truncated);
        assert_eq!(outcome.raw_events.len(), 50);
        assert_eq!(outcome.raw_events[0]["uuid"], "evt-2499");
        assert!(outcome.newest_event_at.is_some());
        assert!(outcome.oldest_event_at.is_some());
    }

    #[tokio::test]
    async fn empty_fanout_streams_are_rejected_and_never_return_ok() {
        let replay = Arc::new(ReplayTransport::new(vec![]));
        let mut cfg = Map::new();
        cfg.insert("TENANT_HOST".into(), json!("acme.goskope.com"));
        cfg.insert("STREAMS".into(), json!(", ,"));
        let outcome = peek_connector_feed_with_transport(
            ConnectorLiveTestRequest {
                connector: "netskope".into(),
                config: cfg,
                credentials: okta_creds("netskope-token"),
                max_events: 50,
                vrl_worker_exe: None,
                platform_deny: Some(EgressDeny::default()),
                egress_deny: EgressDeny::default(),
                now: None,
            },
            replay.clone(),
        )
        .await;
        assert!(!outcome.ok);
        assert!(!outcome.reached_host);
        assert!(!outcome.auth_accepted);
        assert_eq!(outcome.error_kind, Some(ConnectorTestErrorKind::Config));
        assert_eq!(replay.log.lock().unwrap().len(), 0);
    }

    #[test]
    fn probe_token_exchange_heuristic_does_not_misfire_on_gws_token_stream() {
        let replay = Arc::new(ReplayTransport::new(vec![]));
        let token_hosts = BTreeSet::from(["oauth2.googleapis.com".to_string()]);
        let probe = ProbeTransport::new(replay, token_hosts);

        let gws_token_get = OutboundRequest {
            method: reqwest::Method::GET,
            url: url::Url::parse(
                "https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/token",
            )
            .unwrap(),
            headers: vec![],
            body: bytes::Bytes::new(),
        };
        assert!(!probe.is_token_exchange(&gws_token_get, RequestPurpose::Read));

        let oauth_post = OutboundRequest {
            method: reqwest::Method::POST,
            url: url::Url::parse("https://oauth2.googleapis.com/token").unwrap(),
            headers: vec![],
            body: bytes::Bytes::new(),
        };
        assert!(probe.is_token_exchange(&oauth_post, RequestPurpose::Read));
        assert!(probe.is_token_exchange(&gws_token_get, RequestPurpose::Authentication));
    }

    #[test]
    fn status_extraction_requires_explicit_http_context() {
        assert_eq!(extract_http_status_from_text("Slack returned 401"), Some(401));
        assert_eq!(extract_http_status_from_text("HTTP 403 Forbidden"), Some(403));
        assert_eq!(extract_http_status_from_text("status=409 conflict"), Some(409));
        // Arbitrary numbers in event IDs or dates must NOT trigger false matches.
        assert_eq!(extract_http_status_from_text("request id 401999 failed"), None);
        assert_eq!(extract_http_status_from_text("account 403 had unexpected payload"), None);
        assert!(!program_error_indicates_auth_failure("tenant id 401 parse failure"));
        assert!(program_error_indicates_auth_failure("Slack returned 401"));
    }

    #[tokio::test]
    async fn response_too_large_records_host_reached_and_classifies_cleanly() {
        struct OversizedTransport;
        #[async_trait::async_trait]
        impl Transport for OversizedTransport {
            async fn send_once(
                &self,
                _req: &OutboundRequest,
                _hosts: &HostPolicy,
                caps: BodyCaps,
            ) -> Result<InboundResponse, BrokerError> {
                assert_eq!(caps.max_response_bytes, LIVE_TEST_MAX_RESPONSE_BYTES);
                assert_eq!(caps.max_decompressed_bytes, LIVE_TEST_MAX_DECOMPRESSED_BYTES);
                Err(BrokerError::ResponseTooLarge(caps.max_response_bytes))
            }
            async fn send_once_without_client_auth(
                &self,
                req: &OutboundRequest,
                hosts: &HostPolicy,
                caps: BodyCaps,
            ) -> Result<InboundResponse, BrokerError> {
                self.send_once(req, hosts, caps).await
            }
        }

        let outcome = peek_connector_feed_with_transport(
            ConnectorLiveTestRequest {
                connector: "okta_system_log".into(),
                config: okta_config("acme.okta.com"),
                credentials: okta_creds("00secret_okta_token_value_123456"),
                max_events: 50,
                vrl_worker_exe: None,
                platform_deny: Some(EgressDeny::default()),
                egress_deny: EgressDeny::default(),
                now: None,
            },
            Arc::new(OversizedTransport),
        )
        .await;

        assert!(!outcome.ok);
        assert!(outcome.reached_host, "oversized body happened after host answered");
        assert_eq!(
            outcome.error_kind,
            Some(ConnectorTestErrorKind::ResponseTooLarge)
        );
    }
}
