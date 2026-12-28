// SPDX-License-Identifier: AGPL-3.0-or-later

//! Non-destructive pre-save live connection test & real-event check for bundled
//! 3rd-party connector pull feeds (`POST /api/connector-feeds/test`, NAN-6186).
//!
//! Security & safety invariants:
//! - Strictly executes ONLY bundled first-party connector specs from
//!   [`nano_connector::first_party::SPECS`] — never accepts untrusted spec YAML
//!   or arbitrary hosts (enforces the spec's `HostPolicy` allowlist + SSRF IP
//!   checks + DNS pinning + operator egress proxy).
//! - Requires `log_sources:create` for draft tests, or `log_sources:view` plus
//!   (`log_sources:edit` or `log_sources:create`) for saved-feed tests, plus
//!   `enrichments:configure` for identity connectors (`okta_users`,
//!   `entra_directory`), plus `credentials:use` whenever a stored `credential_id`
//!   is opened.
//! - Verifies caller's viewer source scope against the feed's resolved lanes.
//! - Hard caps: `16 KiB` config, `64 KiB` inline creds, at most 1 page / 50
//!   events, `10 req / 60s` per-principal rate limit, `8` concurrent tests
//!   process-wide (`2` per principal), `15s` inner / `18s` outer wall-clock
//!   timeout, ZERO DB writes, ZERO events ingested, ZERO secrets logged or echoed.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::{Extension, Json, extract::State};
use chrono::{DateTime, Utc};
use tokio::sync::Semaphore;
use nano_connector::auth::Credentials;
use nano_connector::cloud_pull::peek::sanitize_peek_error;
use nano_connector::first_party;
use nano_connector::live_test::{
    ConnectorLiveTestOutcome, ConnectorLiveTestRequest, ConnectorTestErrorKind,
    DEFAULT_LIVE_TEST_EVENTS, LIVE_TEST_TIMEOUT, MAX_LIVE_TEST_EVENTS, peek_connector_feed,
};
use nano_connector::policy::EgressDeny;
use nano_connector::service::admin::{self, AdminError};
use nano_connector::service::pg::PgFeedStore;
use nanosiem_core::audit::{AuditEvent, AuditSource, CONNECTOR_FEED_TESTED, ClientContext};
use nanosiem_core::auth::permissions;
use nanosiem_core::log_sources::ParserTestResult;
use nanosiem_core::typeid;
use nanosiem_parsers::parsers::{
    CredentialRepository, CredentialRepositoryError, normalize_credential_payload,
    validate_credential_payload,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sqlx::Row;
use utoipa::ToSchema;
use uuid::Uuid;

use super::AuditExt;
use super::connector_feeds::ensure_identity_permission;
use crate::error::{ApiError, ErrorResponse};
use crate::middleware::{AuthContext, ensure_permission};
use crate::state::AppState;

/// Inner live-test timeout (`15s` from `nano_connector::live_test::LIVE_TEST_TIMEOUT`).
const REQUEST_TIMEOUT: Duration = LIVE_TEST_TIMEOUT;
/// Outer handler failsafe timeout (`18s`, 3s above inner 15s timeout) so
/// `peek_connector_feed` always unwinds first and preserves its `ProbeTransport`
/// snapshot (e.g. `reached_host: true`) on real timeouts.
const OUTER_REQUEST_TIMEOUT: Duration = Duration::from_secs(18);
/// Process-wide cap on concurrent live connector tests to bound `VrlPool` and
/// outbound worker spawning across all callers.
const MAX_CONCURRENT_LIVE_TESTS: usize = 8;
/// Maximum concurrent live connector tests held by a single principal so one
/// caller cannot monopolize all process-wide slots.
const MAX_CONCURRENT_PER_PRINCIPAL: usize = 2;
/// Maximum serialized byte size of `config` (`16 KiB`).
const MAX_CONFIG_BYTES: usize = 16 * 1024;
/// Maximum serialized byte size of inline `credentials` (`64 KiB`).
const MAX_INLINE_CREDENTIALS_BYTES: usize = 64 * 1024;
/// Per-principal sliding-window rate limit: 10 requests per 60 seconds.
const RATE_LIMIT_MAX_REQUESTS: usize = 10;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_TRACKED_KEYS: usize = 2048;
/// Maximum display length for a single mapped preview value.
const MAX_MAPPING_VALUE_CHARS: usize = 180;
/// Maximum number of mapped fields shown per sample event.
const MAX_FIELD_MAPPINGS_PER_EVENT: usize = 12;

/// Authoritative SQL query for tier-2 `forged_parsers` lookup (migration 407: `yaml_body`).
pub(crate) const FORGED_PARSERS_LOOKUP_SQL: &str = r#"
SELECT yaml_body
FROM forged_parsers
WHERE tenant_id = $1
  AND status = 'active'
  AND (LOWER(name) = LOWER($2) OR LOWER(COALESCE(source_hint, '')) = LOWER($2))
ORDER BY updated_at DESC
LIMIT 1
"#;

struct LiveTestConcurrencyLimiter {
    global: Arc<Semaphore>,
    per_principal: Mutex<HashMap<Uuid, usize>>,
}

struct LiveTestConcurrencyPermit {
    _global: tokio::sync::OwnedSemaphorePermit,
    principal: Uuid,
    limiter: &'static LiveTestConcurrencyLimiter,
}

impl Drop for LiveTestConcurrencyPermit {
    fn drop(&mut self) {
        let mut map = self
            .limiter
            .per_principal
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(count) = map.get_mut(&self.principal) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.principal);
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConcurrencyReject {
    PerPrincipal,
    Global,
}

impl LiveTestConcurrencyLimiter {
    fn new(max_global: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(max_global)),
            per_principal: Mutex::new(HashMap::new()),
        }
    }

    fn try_acquire(
        &'static self,
        principal: Uuid,
        max_per_principal: usize,
    ) -> Result<LiveTestConcurrencyPermit, ConcurrencyReject> {
        let mut map = self
            .per_principal
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let active = map.get(&principal).copied().unwrap_or(0);
        if active >= max_per_principal {
            return Err(ConcurrencyReject::PerPrincipal);
        }
        let Ok(global_permit) = Arc::clone(&self.global).try_acquire_owned() else {
            return Err(ConcurrencyReject::Global);
        };
        *map.entry(principal).or_insert(0) = active + 1;
        Ok(LiveTestConcurrencyPermit {
            _global: global_permit,
            principal,
            limiter: self,
        })
    }
}

fn concurrency_limiter() -> &'static LiveTestConcurrencyLimiter {
    static LIMITER: OnceLock<LiveTestConcurrencyLimiter> = OnceLock::new();
    LIMITER.get_or_init(|| LiveTestConcurrencyLimiter::new(MAX_CONCURRENT_LIVE_TESTS))
}

struct SlidingRateLimiter {
    buckets: Mutex<HashMap<Uuid, VecDeque<Instant>>>,
}

impl SlidingRateLimiter {
    fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn check_and_record(&self, key: Uuid, now: Instant) -> bool {
        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if map.len() >= RATE_LIMIT_MAX_TRACKED_KEYS && !map.contains_key(&key) {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= RATE_LIMIT_WINDOW {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            // Keep memory strictly bounded even if all tracked keys are active inside the window.
            if map.len() >= RATE_LIMIT_MAX_TRACKED_KEYS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_key);
                }
            }
        }
        let q = map.entry(key).or_default();
        while let Some(&front) = q.front() {
            if now.duration_since(front) >= RATE_LIMIT_WINDOW {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= RATE_LIMIT_MAX_REQUESTS {
            return false;
        }
        q.push_back(now);
        true
    }
}

fn rate_limiter() -> &'static SlidingRateLimiter {
    static LIMITER: OnceLock<SlidingRateLimiter> = OnceLock::new();
    LIMITER.get_or_init(SlidingRateLimiter::new)
}

/// Request body for `POST /api/connector-feeds/test`.
///
/// Supports two modes:
/// 1. Saved-feed test: pass `feed_id` (`cfeed_...` or UUID). Loads `connector`,
///    `config`, and bound `credential_id` from PostgreSQL (or tests optional
///    unsaved replacement `credentials` against the saved config).
/// 2. Pre-save draft test: pass `connector` (bundled slug), `config`, and either
///    `credential_id` OR inline `credentials`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TestConnectorFeedRequest {
    /// Existing saved connector feed ID (`cfeed_...` or UUID).
    #[serde(default, with = "typeid::connector_feed::opt")]
    #[schema(value_type = Option<String>)]
    pub feed_id: Option<Uuid>,
    /// Bundled connector slug (e.g. `okta_system_log`, `google_workspace`, `slack`, `netskope`).
    #[serde(default)]
    pub connector: Option<String>,
    /// Connector config map (max 16 KiB; ignored/rejected when `feed_id` is set).
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub config: Option<Map<String, Value>>,
    /// Saved cloud credential ID (`cred_...` or UUID). Exclusive with `credentials`.
    #[serde(default, with = "typeid::cloud_credential::opt")]
    #[schema(value_type = Option<String>)]
    pub credential_id: Option<Uuid>,
    /// Unsaved inline vendor credentials (max 64 KiB; never stored, logged, or echoed).
    #[serde(default)]
    pub credentials: Option<HashMap<String, String>>,
    /// Maximum sample events to inspect and parse (`1..=50`, default `50`).
    #[serde(default)]
    pub max_samples: Option<usize>,
}

impl fmt::Debug for TestConnectorFeedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestConnectorFeedRequest")
            .field("feed_id", &self.feed_id)
            .field("connector", &self.connector)
            .field("has_config", &self.config.is_some())
            .field("credential_id", &self.credential_id)
            .field("has_inline_credentials", &self.credentials.is_some())
            .field("max_samples", &self.max_samples)
            .finish()
    }
}

/// One structured step in the live test check list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ConnectorTestCheck {
    /// Stable check identifier: `reached_host`, `auth_accepted`, `events_current`, `events_parsed`.
    pub id: String,
    /// `"passed"`, `"failed"`, or `"skipped"`.
    pub status: String,
    /// Short plain-English headline.
    pub title: String,
    /// Actionable detail line (e.g. `"Answered in 180 ms"` or `"Missing okta.logs.read"`).
    pub detail: String,
}

/// Preview of how one vendor field maps into a canonical OCSF field in nano.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct FieldMappingPreview {
    /// Dotted field path in the raw vendor event (e.g. `actor.alternateId`).
    pub source_field: String,
    /// Canonical OCSF field path in nano (e.g. `user.email_addr`, `src_endpoint.ip`).
    pub nano_field: String,
    /// Rendered sample value from this event.
    pub value: String,
}

/// One real fetched event plus its parsed OCSF preview and mapped fields.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ConnectorTestSampleEvent {
    pub raw: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parsed: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
    pub field_mappings: Vec<FieldMappingPreview>,
}

/// Actionable vendor-specific diagnosis returned when `ok == false`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ConnectorTestDiagnosis {
    pub headline: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_permission: Option<String>,
    pub fix_steps: Vec<String>,
    /// Sanitized vendor/transport error (never contains credentials or auth headers).
    pub raw_error: String,
}

/// Response returned by `POST /api/connector-feeds/test`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TestConnectorFeedResponse {
    pub ok: bool,
    pub connector: String,
    pub source_type: String,
    pub latency_ms: u64,
    pub checks: Vec<ConnectorTestCheck>,
    pub sample_events: Vec<ConnectorTestSampleEvent>,
    pub parsed_count: usize,
    pub total_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub newest_event_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_events_per_day: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_bytes_per_day: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnosis: Option<ConnectorTestDiagnosis>,
}

/// Enforce RBAC for `POST /api/connector-feeds/test` (aligned with `connector_feeds.rs`):
/// - Saved-feed mode (`feed_id` set): requires `log_sources:view` AND
///   (`log_sources:edit` OR `log_sources:create`), preventing a create-only
///   principal without `log_sources:view` from inspecting a saved feed's host or raw events.
/// - Draft mode (`feed_id` unset): requires `log_sources:create`.
/// - Whenever a stored `credential_id` is referenced: requires `credentials:use`.
pub(crate) fn authorize_connector_test(
    auth: &AuthContext,
    uses_saved_credential: bool,
    is_saved_feed: bool,
) -> Result<(), ApiError> {
    if is_saved_feed {
        ensure_permission(auth, permissions::LOG_SOURCES_VIEW)?;
        if !auth.has_any_permission(&[permissions::LOG_SOURCES_EDIT, permissions::LOG_SOURCES_CREATE]) {
            return Err(ApiError::Forbidden(
                "Requires log_sources:edit or log_sources:create permission".to_string(),
            ));
        }
    } else {
        ensure_permission(auth, permissions::LOG_SOURCES_CREATE)?;
    }
    if uses_saved_credential {
        ensure_permission(auth, permissions::CREDENTIALS_USE)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_test_audit(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    feed_id: Option<Uuid>,
    connector: Option<&str>,
    source_type: Option<&str>,
    mode: &'static str,
    credential_id: Option<Uuid>,
    target_host: Option<&str>,
    outcome: &'static str,
    reason: Option<&str>,
    latency_ms: Option<u64>,
    http_status: Option<u16>,
    total_count: Option<usize>,
    parsed_count: Option<usize>,
) {
    state.emit_audit(
        AuditEvent::builder(AuditSource::LogSource, CONNECTOR_FEED_TESTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource(
                "connector_feed",
                feed_id,
                connector.map(str::to_string),
            )
            .client_context(client)
            .details(json!({
                "connector": connector,
                "source_type": source_type,
                "mode": mode,
                "credential_id": credential_id.map(|id| id.to_string()),
                "uses_saved_credential": credential_id.is_some(),
                "target_host": target_host,
                "outcome": outcome,
                "ok": outcome == "ok",
                "reason": reason,
                "latency_ms": latency_ms,
                "http_status": http_status,
                "total_count": total_count,
                "parsed_count": parsed_count,
            }))
            .build(),
    );
}

fn lane_denied_by_scope(lane: &str, scope: &nanosiem_core::auth::ScopeSet) -> bool {
    if !scope.is_restricted() {
        return false;
    }
    let lc = lane.trim().to_ascii_lowercase();
    if lc.is_empty() {
        return false;
    }
    let base = lc.strip_suffix("_ocsf").unwrap_or(lc.as_str());
    scope.deny_set().iter().any(|d| {
        let d_lc = d.trim().to_ascii_lowercase();
        let d_base = d_lc.strip_suffix("_ocsf").unwrap_or(d_lc.as_str());
        !d_lc.is_empty() && (d_lc == lc || d_base == base)
    })
}

fn admin_error(error: AdminError) -> ApiError {
    match error {
        AdminError::Backend(e) => {
            tracing::error!(error = %e, "connector feed test storage error");
            ApiError::InternalError("Connector feed storage unavailable".into())
        }
        AdminError::FeedNotFound(_) => ApiError::NotFound("Connector feed not found".into()),
        AdminError::CatalogNotFound(name) => ApiError::NotFound(format!("Unknown connector `{name}`")),
        AdminError::DuplicateName => ApiError::Conflict("A pull feed with this name already exists".into()),
        AdminError::InvalidInput(m) => ApiError::BadRequest(m),
        AdminError::InvalidSpec(m) => {
            ApiError::InternalError(format!("Bundled connector spec is invalid: {m}"))
        }
    }
}

/// Test a 3rd-party pull connector feed non-destructively and inspect live parsed events.
///
/// Executes the bundled first-party connector spec for at most 1 page (capped at 50 events,
/// 15s hard timeout) into an in-memory sink with ZERO database writes and ZERO events
/// ingested, parses fetched events through the matched OCSF parser VRL, and returns
/// structured connectivity checks, field-mapping previews, volume estimates, and
/// vendor-specific fix guidance on failure.
#[utoipa::path(
    post,
    path = "/api/connector-feeds/test",
    tag = "connector_feeds",
    request_body = TestConnectorFeedRequest,
    responses(
        (status = 200, description = "Non-destructive live connector test & parsed event preview", body = TestConnectorFeedResponse),
        (status = 400, description = "Invalid connector config, streams, credentials, or size cap exceeded", body = ErrorResponse),
        (status = 403, description = "Missing log_sources:create (draft) or log_sources:view + log_sources:create/edit (saved feed), credentials:use, enrichments:configure (for identity feeds), or source scope denied", body = ErrorResponse),
        (status = 404, description = "Unknown connector slug, saved feed, or credential not found", body = ErrorResponse),
        (status = 429, description = "Rate limit (10/min) or process concurrency cap exceeded", body = ErrorResponse),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn test_connector_feed(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<TestConnectorFeedRequest>,
) -> Result<Json<TestConnectorFeedResponse>, ApiError> {
    let is_saved_feed = request.feed_id.is_some();
    let mode = if is_saved_feed { "saved" } else { "draft" };
    let initial_connector = request
        .connector
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // 1. Per-principal sliding-window rate limit before any DB or outbound I/O.
    let rate_key = auth.api_key_id.unwrap_or_else(|| auth.user_id());
    if !rate_limiter().check_and_record(rate_key, Instant::now()) {
        emit_test_audit(
            &state,
            &auth,
            &client,
            request.feed_id,
            initial_connector.as_deref(),
            None,
            mode,
            request.credential_id,
            None,
            "denied",
            Some("rate_limited"),
            None,
            None,
            None,
            None,
        );
        return Err(ApiError::TooManyRequests(
            "Too many connector tests — please wait a minute before testing again".to_string(),
        ));
    }

    // 2. Process-wide (8) and per-principal (2) concurrency caps so no caller can
    //    monopolize slots or spawn unbounded VrlPools.
    let _concurrency_permit =
        match concurrency_limiter().try_acquire(rate_key, MAX_CONCURRENT_PER_PRINCIPAL) {
            Ok(permit) => permit,
            Err(reject) => {
                let (reason, msg) = match reject {
                    ConcurrencyReject::PerPrincipal => (
                        "per_user_concurrency_limit",
                        "You already have 2 connector tests in flight — please wait for one to finish",
                    ),
                    ConcurrencyReject::Global => (
                        "concurrency_limit",
                        "Too many connector tests running concurrently — please retry in a few seconds",
                    ),
                };
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    request.feed_id,
                    initial_connector.as_deref(),
                    None,
                    mode,
                    request.credential_id,
                    None,
                    "denied",
                    Some(reason),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(ApiError::TooManyRequests(msg.to_string()));
            }
        };

    let max_samples = request
        .max_samples
        .unwrap_or(DEFAULT_LIVE_TEST_EVENTS)
        .clamp(1, MAX_LIVE_TEST_EVENTS);
    let viewer_scope = auth.effective_viewer_scope();

    // 3. Enforce inline payload size caps up front.
    if let Some(ref cfg) = request.config {
        if serde_json::to_vec(cfg)
            .map(|b| b.len() > MAX_CONFIG_BYTES)
            .unwrap_or(true)
        {
            emit_test_audit(
                &state,
                &auth,
                &client,
                request.feed_id,
                initial_connector.as_deref(),
                None,
                mode,
                request.credential_id,
                None,
                "failed",
                Some("config_too_large"),
                None,
                None,
                None,
                None,
            );
            return Err(ApiError::BadRequest(
                "config exceeds maximum size (16 KiB)".to_string(),
            ));
        }
    }
    if let Some(ref inline_creds) = request.credentials {
        if serde_json::to_vec(inline_creds)
            .map(|b| b.len() > MAX_INLINE_CREDENTIALS_BYTES)
            .unwrap_or(true)
        {
            emit_test_audit(
                &state,
                &auth,
                &client,
                request.feed_id,
                initial_connector.as_deref(),
                None,
                mode,
                request.credential_id,
                None,
                "failed",
                Some("credentials_too_large"),
                None,
                None,
                None,
                None,
            );
            return Err(ApiError::BadRequest(
                "credentials exceed maximum size (64 KiB)".to_string(),
            ));
        }
    }

    // 4. Resolve connector slug, config, and credential source (saved feed vs draft).
    let (connector_slug, config, credential_id, inline_creds) =
        if let Some(feed_id) = request.feed_id {
            if request.config.is_some()
                || request.connector.is_some()
                || request.credential_id.is_some()
            {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    Some(feed_id),
                    initial_connector.as_deref(),
                    None,
                    mode,
                    request.credential_id,
                    None,
                    "failed",
                    Some("conflicting_feed_id_fields"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(ApiError::BadRequest(
                    "When feed_id is set, omit connector, config, and credential_id (saved settings are loaded directly)"
                        .to_string(),
                ));
            }
            if let Err(err) = authorize_connector_test(&auth, false, true) {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    Some(feed_id),
                    None,
                    None,
                    mode,
                    None,
                    None,
                    "denied",
                    Some("missing_permission"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(err);
            }
            let store = PgFeedStore::new(state.pool.clone(), (*state.encryption_service).clone());
            let saved = match store.get_feed(feed_id).await {
                Ok(f) => f,
                Err(e) => {
                    emit_test_audit(
                        &state,
                        &auth,
                        &client,
                        Some(feed_id),
                        None,
                        None,
                        mode,
                        None,
                        None,
                        "failed",
                        Some("feed_lookup_failed"),
                        None,
                        None,
                        None,
                        None,
                    );
                    return Err(admin_error(e));
                }
            };
            let plan = first_party::plan(&saved.connector).map_err(admin_error)?;
            let target_host = infer_configured_host(&saved.connector, &saved.config);
            let lanes = admin::lanes(&plan, &saved.config);
            if viewer_scope.is_restricted() {
                let denied_base = !plan.source_type.contains("{{")
                    && lane_denied_by_scope(&plan.source_type, &viewer_scope);
                let denied_lanes = match &lanes {
                    Ok(ls) => ls.iter().any(|l| lane_denied_by_scope(l, &viewer_scope)),
                    Err(_) => true,
                };
                if denied_base || denied_lanes {
                    emit_test_audit(
                        &state,
                        &auth,
                        &client,
                        Some(feed_id),
                        Some(&saved.connector),
                        Some(&plan.source_type),
                        mode,
                        saved.credential_id,
                        target_host.as_deref(),
                        "denied",
                        Some("viewer_scope_denied"),
                        None,
                        None,
                        None,
                        None,
                    );
                    return Err(ApiError::NotFound("Connector feed not found".to_string()));
                }
            }
            if let Err(err) = ensure_identity_permission(&auth, &saved.connector) {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    Some(feed_id),
                    Some(&saved.connector),
                    Some(&plan.source_type),
                    mode,
                    saved.credential_id,
                    target_host.as_deref(),
                    "denied",
                    Some("missing_identity_permission"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(err);
            }
            let effective_cred_id = if request.credentials.is_some() {
                None
            } else {
                saved.credential_id
            };
            if let Err(err) = authorize_connector_test(&auth, effective_cred_id.is_some(), true) {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    Some(feed_id),
                    Some(&saved.connector),
                    Some(&plan.source_type),
                    mode,
                    effective_cred_id,
                    target_host.as_deref(),
                    "denied",
                    Some("missing_credentials_permission"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(err);
            }
            if let Err(e) = lanes {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    Some(feed_id),
                    Some(&saved.connector),
                    Some(&plan.source_type),
                    mode,
                    effective_cred_id,
                    target_host.as_deref(),
                    "failed",
                    Some("invalid_streams"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(admin_error(e));
            }
            (
                saved.connector,
                saved.config,
                effective_cred_id,
                request.credentials,
            )
        } else {
            if request.credential_id.is_some() && request.credentials.is_some() {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    None,
                    initial_connector.as_deref(),
                    None,
                    mode,
                    request.credential_id,
                    None,
                    "failed",
                    Some("conflicting_credentials"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(ApiError::BadRequest(
                    "Provide either credential_id or credentials, not both".to_string(),
                ));
            }
            let Some(connector) = initial_connector.clone() else {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    None,
                    None,
                    None,
                    mode,
                    request.credential_id,
                    None,
                    "failed",
                    Some("missing_connector"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(ApiError::BadRequest(
                    "connector is required when feed_id is not set".to_string(),
                ));
            };
            let spec = match first_party::get(&connector) {
                Ok(s) => s,
                Err(e) => {
                    emit_test_audit(
                        &state,
                        &auth,
                        &client,
                        None,
                        Some(&connector),
                        None,
                        mode,
                        request.credential_id,
                        None,
                        "failed",
                        Some("unknown_connector"),
                        None,
                        None,
                        None,
                        None,
                    );
                    return Err(admin_error(e));
                }
            };
            let config = request.config.unwrap_or_default();
            let target_host = infer_configured_host(spec.slug, &config);
            if let Err(err) = authorize_connector_test(&auth, request.credential_id.is_some(), false)
            {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    None,
                    Some(spec.slug),
                    None,
                    mode,
                    request.credential_id,
                    target_host.as_deref(),
                    "denied",
                    Some("missing_permission"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(err);
            }
            if let Err(err) = ensure_identity_permission(&auth, spec.slug) {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    None,
                    Some(spec.slug),
                    None,
                    mode,
                    request.credential_id,
                    target_host.as_deref(),
                    "denied",
                    Some("missing_identity_permission"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(err);
            }
            let plan = first_party::plan(spec.slug).map_err(admin_error)?;
            // Validate fan-out lanes (e.g. `STREAMS=","`) for ALL viewers so zero-stream
            // configs fail fast with 400 instead of silently executing zero vendor requests.
            let lanes = match admin::lanes(&plan, &config) {
                Ok(ls) => ls,
                Err(e) => {
                    emit_test_audit(
                        &state,
                        &auth,
                        &client,
                        None,
                        Some(spec.slug),
                        Some(&plan.source_type),
                        mode,
                        request.credential_id,
                        target_host.as_deref(),
                        "failed",
                        Some("invalid_streams"),
                        None,
                        None,
                        None,
                        None,
                    );
                    return Err(admin_error(e));
                }
            };
            if plan.spec.kind == nano_connector::spec::Kind::Collector && lanes.is_empty() {
                emit_test_audit(
                    &state,
                    &auth,
                    &client,
                    None,
                    Some(spec.slug),
                    Some(&plan.source_type),
                    mode,
                    request.credential_id,
                    target_host.as_deref(),
                    "failed",
                    Some("empty_streams"),
                    None,
                    None,
                    None,
                    None,
                );
                return Err(ApiError::BadRequest(
                    "Connector configuration resolved zero active streams".to_string(),
                ));
            }
            if viewer_scope.is_restricted() {
                let denied_base = !plan.source_type.contains("{{")
                    && lane_denied_by_scope(&plan.source_type, &viewer_scope);
                let denied_lanes = lanes.iter().any(|l| lane_denied_by_scope(l, &viewer_scope));
                if denied_base || denied_lanes {
                    emit_test_audit(
                        &state,
                        &auth,
                        &client,
                        None,
                        Some(spec.slug),
                        Some(&plan.source_type),
                        mode,
                        request.credential_id,
                        target_host.as_deref(),
                        "denied",
                        Some("viewer_scope_denied"),
                        None,
                        None,
                        None,
                        None,
                    );
                    return Err(ApiError::Forbidden(
                        "Access denied for one or more log source lanes of this connector"
                            .to_string(),
                    ));
                }
            }
            (
                spec.slug.to_string(),
                config,
                request.credential_id,
                request.credentials,
            )
        };

    let bundled = first_party::get(&connector_slug).map_err(admin_error)?;
    let plan = first_party::plan(bundled.slug).map_err(admin_error)?;
    let configured_host = infer_configured_host(bundled.slug, &config);

    // 5. Resolve vendor secrets (from vault OR inline map; never logged or stored).
    let vendor_creds = match resolve_vendor_credentials(
        &state,
        bundled,
        &plan,
        credential_id,
        inline_creds,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => {
            emit_test_audit(
                &state,
                &auth,
                &client,
                request.feed_id,
                Some(bundled.slug),
                Some(&plan.source_type),
                mode,
                credential_id,
                configured_host.as_deref(),
                "failed",
                Some("credential_resolution_failed"),
                None,
                None,
                None,
                None,
            );
            return Err(err);
        }
    };

    // 6. Run bounded, non-destructive live test (<= 1 page, <= 50 events, 15s inner / 18s outer failsafe, MemorySink).
    let started = Instant::now();
    let vrl_worker_exe = resolve_connector_vrl_worker_exe();
    let live_req = ConnectorLiveTestRequest {
        connector: bundled.slug.to_string(),
        config: config.clone(),
        credentials: vendor_creds,
        max_events: max_samples,
        vrl_worker_exe,
        platform_deny: None,
        egress_deny: EgressDeny::default(),
        now: None,
    };

    let outcome =
        match tokio::time::timeout(OUTER_REQUEST_TIMEOUT, peek_connector_feed(live_req)).await {
            Ok(o) => o,
            Err(_) => ConnectorLiveTestOutcome {
                ok: false,
                connector: bundled.slug.to_string(),
                display_name: bundled.display_name.to_string(),
                kind: match plan.spec.kind {
                    nano_connector::spec::Kind::Identity => "identity".to_string(),
                    _ => "collector".to_string(),
                },
                source_type: plan.source_type.clone(),
                latency_ms: started.elapsed().as_millis() as u64,
                target_host: configured_host.clone(),
                reached_host: false,
                auth_accepted: false,
                http_status: None,
                request_summary: None,
                raw_events: Vec::new(),
                total_fetched_on_page: 0,
                page_truncated: false,
                window_secs: None,
                newest_event_at: None,
                oldest_event_at: None,
                error_kind: Some(ConnectorTestErrorKind::Timeout),
                error: Some(format!(
                    "Timed out after {} seconds waiting for vendor response",
                    REQUEST_TIMEOUT.as_secs()
                )),
            },
        };

    // 7. Parse up to 50 fetched raw events through the matched OCSF parser VRL.
    let remaining_budget = OUTER_REQUEST_TIMEOUT
        .saturating_sub(started.elapsed())
        .max(Duration::from_secs(2));
    let (sample_events, parsed_count, parser_found) = if outcome.ok && !outcome.raw_events.is_empty()
    {
        parse_fetched_events(
            &state,
            &auth,
            bundled,
            &outcome.kind,
            &outcome.source_type,
            &outcome.raw_events,
            remaining_budget,
        )
        .await
    } else {
        (Vec::new(), 0, true)
    };

    let total_count = sample_events.len();
    let now = Utc::now();
    let (estimated_events_per_day, estimated_bytes_per_day) =
        estimate_daily_volume(&outcome);
    let checks = build_checks(
        &outcome,
        &config,
        parsed_count,
        total_count,
        parser_found,
        now,
    );
    let diagnosis = if outcome.ok {
        None
    } else {
        Some(build_diagnosis(
            bundled.slug,
            bundled.display_name,
            &outcome,
            &config,
        ))
    };

    let response = TestConnectorFeedResponse {
        ok: outcome.ok,
        connector: bundled.slug.to_string(),
        source_type: outcome.source_type.clone(),
        latency_ms: outcome.latency_ms,
        checks,
        sample_events,
        parsed_count,
        total_count,
        newest_event_at: outcome.newest_event_at,
        estimated_events_per_day,
        estimated_bytes_per_day,
        diagnosis,
    };

    // 8. Emit security audit event (strictly zero secrets and zero raw log payloads).
    let audit_host = outcome.target_host.as_deref().or(configured_host.as_deref());
    let audit_reason = if response.ok {
        None
    } else {
        outcome.error_kind.map(|k| format!("{k:?}").to_ascii_lowercase())
    };
    emit_test_audit(
        &state,
        &auth,
        &client,
        request.feed_id,
        Some(bundled.slug),
        Some(&response.source_type),
        mode,
        credential_id,
        audit_host,
        if response.ok { "ok" } else { "failed" },
        audit_reason.as_deref(),
        Some(response.latency_ms),
        outcome.http_status,
        Some(response.total_count),
        Some(response.parsed_count),
    );

    Ok(Json(response))
}

fn resolve_connector_vrl_worker_exe() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("CONNECTOR_VRL_WORKER_EXE") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    std::env::current_exe().ok()
}

async fn resolve_vendor_credentials(
    state: &AppState,
    bundled: &'static first_party::BundledSpec,
    plan: &admin::FeedPlan,
    credential_id: Option<Uuid>,
    inline_creds: Option<HashMap<String, String>>,
) -> Result<Credentials, ApiError> {
    let needed = admin::credential_fields(&plan.spec).map_err(admin_error)?;
    if needed.is_empty() {
        return Ok(Credentials::default());
    }
    let payload: Value = if let Some(cid) = credential_id {
        let repo = CredentialRepository::with_crypto(
            state.pool.clone(),
            (*state.encryption_service).clone(),
        );
        let meta = repo.get(cid).await.map_err(|e| match e {
            CredentialRepositoryError::NotFound(_) => {
                ApiError::NotFound("Cloud credential not found".to_string())
            }
            other => ApiError::DatabaseError(sanitize_peek_error(&other.to_string())),
        })?;
        if meta.provider != bundled.credential_provider {
            return Err(ApiError::BadRequest(format!(
                "{} feeds need a `{}` credential, not `{}`",
                bundled.display_name, bundled.credential_provider, meta.provider
            )));
        }
        repo.get_decrypted(cid).await.map_err(|e| match e {
            CredentialRepositoryError::NotFound(_) => {
                ApiError::NotFound("Cloud credential not found".to_string())
            }
            other => ApiError::InternalError(format!(
                "Failed to decrypt credential: {}",
                sanitize_peek_error(&other.to_string())
            )),
        })?
    } else if let Some(fields) = inline_creds {
        let mut payload = serde_json::to_value(fields).unwrap_or(Value::Null);
        normalize_credential_payload(bundled.credential_provider, &mut payload)
            .and_then(|()| validate_credential_payload(bundled.credential_provider, &payload))
            .map_err(ApiError::BadRequest)?;
        payload
    } else {
        return Err(ApiError::BadRequest(format!(
            "{} requires credentials ({})",
            bundled.display_name,
            needed.into_iter().collect::<Vec<_>>().join(", ")
        )));
    };

    let secrets = admin::vendor_secrets(&plan.spec, &payload)
        .map_err(|e| ApiError::BadRequest(e.replace("the bound credential", "the credential")))?;
    let map: HashMap<String, String> = secrets
        .into_iter()
        .map(|(k, s)| (k, s.expose().to_string()))
        .collect();
    Ok(Credentials::new(map))
}

struct ResolvedParserVrl {
    parser_vrl: String,
    extension_vrl: Option<String>,
}

/// Rank a PostgreSQL `log_sources` row against the target lane (`0` = exact route key
/// or `match_values` match, `1` = exact source name match, `2` = bundled sibling parser).
pub(crate) fn parser_candidate_match_rank(
    route_key_lc: &str,
    name: &str,
    source_type: &str,
    match_values: Option<&[String]>,
    target_lc: &str,
    bundled_parsers: &[&str],
) -> Option<u8> {
    if route_key_lc == target_lc
        || match_values.is_some_and(|vals| {
            vals.iter().any(|v| v.trim().eq_ignore_ascii_case(target_lc))
        })
    {
        return Some(0);
    }
    if name.eq_ignore_ascii_case(target_lc) {
        return Some(1);
    }
    if bundled_parsers
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p) || source_type.eq_ignore_ascii_case(p))
    {
        return Some(2);
    }
    None
}

fn is_pg_undefined_table(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "42P01")
}

/// Resolve the matched OCSF parser VRL for a collector lane:
/// 1. Active PostgreSQL `log_sources` row serving `source_type` (exact lane match first)
/// 2. Active PostgreSQL `forged_parsers` row (`yaml_body`) for `source_type` / `bundled.parsers`
/// 3. Built-in `deploy/parsers-ocsf/*/parser.yaml` matching `bundled.parsers` or `source_type`
async fn resolve_matched_ocsf_parser(
    state: &AppState,
    bundled: &'static first_party::BundledSpec,
    source_type: &str,
) -> Option<ResolvedParserVrl> {
    let target_lc = source_type.trim().to_ascii_lowercase();

    // 1. PostgreSQL `log_sources` (preferring exact lane match, then deployed + enabled).
    if let Ok(sources) = state.log_source_service.list(None).await {
        let mut candidates: Vec<(u8, _)> = sources
            .into_iter()
            .filter_map(|s| {
                if s.parser_vrl.trim().is_empty() {
                    return None;
                }
                let rk = nanosiem_parsers::log_sources::connect::source_route_key(&s)
                    .to_ascii_lowercase();
                let rank = parser_candidate_match_rank(
                    &rk,
                    &s.name,
                    &s.source_type,
                    s.match_values.as_deref(),
                    &target_lc,
                    bundled.parsers,
                )?;
                Some((rank, s))
            })
            .collect();
        candidates.sort_by_key(|(rank, s)| (*rank, !s.deployed, !s.enabled));
        if let Some((_, src)) = candidates.into_iter().next() {
            if let Ok(Some(ver)) = state.log_source_service.get_active_version(src.id).await {
                if !ver.parser_vrl.trim().is_empty() {
                    return Some(ResolvedParserVrl {
                        parser_vrl: ver.parser_vrl,
                        extension_vrl: ver.extension_enabled.then_some(ver.extension_vrl).flatten(),
                    });
                }
            }
            return Some(ResolvedParserVrl {
                parser_vrl: src.parser_vrl,
                extension_vrl: src.extension_enabled.then_some(src.extension_vrl).flatten(),
            });
        }
    }

    // 2. PostgreSQL `forged_parsers` (active tenant parser, column `yaml_body` per migration 407).
    let tenant_id = super::parsers_forge::resolve_deployment_tenant_id();
    let mut names_to_try: Vec<String> = bundled.parsers.iter().map(|s| (*s).to_string()).collect();
    if !target_lc.is_empty() && !names_to_try.iter().any(|n| n.eq_ignore_ascii_case(&target_lc)) {
        names_to_try.push(target_lc.clone());
    }
    for name in &names_to_try {
        match sqlx::query(FORGED_PARSERS_LOOKUP_SQL)
            .bind(&tenant_id)
            .bind(name)
            .fetch_optional(&state.pool)
            .await
        {
            Ok(Some(row)) => {
                if let Ok(yaml) = row.try_get::<String, _>("yaml_body") {
                    if let Some(vrl) = extract_parser_vrl_from_yaml(&yaml) {
                        return Some(ResolvedParserVrl {
                            parser_vrl: vrl,
                            extension_vrl: None,
                        });
                    }
                }
            }
            Ok(None) => {}
            Err(err) if is_pg_undefined_table(&err) => break,
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    parser_name = %name,
                    "forged_parsers lookup failed during connector live test; falling back to built-in catalog"
                );
            }
        }
    }

    // 3. Built-in `deploy/parsers-ocsf/` catalog directories (offload blocking fs I/O).
    let builtin_dirs = super::parsers_forge::resolve_builtin_parsers_dirs();
    let names_for_fs = names_to_try;
    let tenant_for_fs = tenant_id;
    let builtin_vrl = tokio::task::spawn_blocking(move || {
        for name in &names_for_fs {
            if let Some(yaml) = super::parsers_forge::resolve_existing_parser_yaml_in_dirs(
                name,
                &tenant_for_fs,
                &[],
                &builtin_dirs,
            ) {
                if let Some(vrl) = extract_parser_vrl_from_yaml(&yaml) {
                    return Some(vrl);
                }
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    if let Some(vrl) = builtin_vrl {
        return Some(ResolvedParserVrl {
            parser_vrl: vrl,
            extension_vrl: None,
        });
    }

    None
}

pub(crate) fn extract_parser_vrl_from_yaml(yaml: &str) -> Option<String> {
    let doc: serde_yaml::Value = serde_yaml::from_str(yaml).ok()?;
    let vrl = doc.get("parser_vrl")?.as_str()?.trim();
    (!vrl.is_empty()).then(|| vrl.to_string())
}

async fn parse_fetched_events(
    state: &AppState,
    auth: &AuthContext,
    bundled: &'static first_party::BundledSpec,
    kind: &str,
    source_type: &str,
    raw_events: &[Value],
    budget: Duration,
) -> (Vec<ConnectorTestSampleEvent>, usize, bool) {
    // Identity connectors emit structured directory records directly (no VRL parser lane).
    if kind == "identity" {
        let samples: Vec<ConnectorTestSampleEvent> = raw_events
            .iter()
            .map(|raw| {
                let mappings = extract_identity_field_mappings(raw);
                ConnectorTestSampleEvent {
                    raw: raw.clone(),
                    parsed: Some(raw.clone()),
                    parse_error: None,
                    field_mappings: mappings,
                }
            })
            .collect();
        let count = samples.len();
        return (samples, count, true);
    }

    let Some(resolved) = resolve_matched_ocsf_parser(state, bundled, source_type).await else {
        let samples = raw_events
            .iter()
            .map(|raw| ConnectorTestSampleEvent {
                raw: raw.clone(),
                parsed: None,
                parse_error: Some(format!(
                    "No OCSF parser found for source_type `{source_type}`"
                )),
                field_mappings: Vec::new(),
            })
            .collect();
        return (samples, 0, false);
    };

    // Pass raw vendor JSON strings directly: `test_vrl_chain_batch` wraps each sample
    // into `{"message": sample}` before executing `parser_vrl`.
    let raw_samples: Vec<String> = raw_events.iter().map(Value::to_string).collect();

    let principal = auth
        .api_key_id
        .map(|id| format!("key:{id}"))
        .unwrap_or_else(|| format!("user:{}", auth.user_id()));

    let service = state.log_source_service.clone();
    let parser_vrl = resolved.parser_vrl;
    let extension_vrl = resolved.extension_vrl;
    let run_batch = async move {
        let permit = nanosiem_parsers::parsers::test_sandbox::admit(Some(&principal))
            .await
            .map_err(|e| e.to_string())?;
        let _guard = permit;
        nanosiem_parsers::parsers::test_sandbox::admitted(async move {
            service
                .test_vrl_chain_batch(
                    &parser_vrl,
                    extension_vrl.as_deref(),
                    &raw_samples,
                    false,
                )
                .await
                .map_err(|e| e.to_string())
        })
        .await
    };

    let results: Vec<ParserTestResult> = match tokio::time::timeout(budget, run_batch).await {
        Ok(Ok(rows)) => rows,
        Ok(Err(err)) => {
            let safe = sanitize_peek_error(&err);
            let samples = raw_events
                .iter()
                .map(|raw| ConnectorTestSampleEvent {
                    raw: raw.clone(),
                    parsed: None,
                    parse_error: Some(format!("Parser test unavailable: {safe}")),
                    field_mappings: Vec::new(),
                })
                .collect();
            return (samples, 0, true);
        }
        Err(_) => {
            let samples = raw_events
                .iter()
                .map(|raw| ConnectorTestSampleEvent {
                    raw: raw.clone(),
                    parsed: None,
                    parse_error: Some("OCSF parser preview timed out".to_string()),
                    field_mappings: Vec::new(),
                })
                .collect();
            return (samples, 0, true);
        }
    };

    let mut samples = Vec::with_capacity(raw_events.len());
    let mut parsed_count = 0usize;
    for (idx, raw) in raw_events.iter().enumerate() {
        if let Some(res) = results.get(idx) {
            if res.success {
                if let Some(ref parsed_val) = res.output {
                    let base_parse_err = detect_ocsf_base_event_parse_error(parsed_val);
                    if let Some(err_msg) = base_parse_err {
                        samples.push(ConnectorTestSampleEvent {
                            raw: raw.clone(),
                            parsed: Some(parsed_val.clone()),
                            parse_error: Some(err_msg),
                            field_mappings: extract_ocsf_field_mappings(
                                bundled.slug,
                                raw,
                                parsed_val,
                            ),
                        });
                    } else {
                        parsed_count += 1;
                        samples.push(ConnectorTestSampleEvent {
                            raw: raw.clone(),
                            parsed: Some(parsed_val.clone()),
                            parse_error: None,
                            field_mappings: extract_ocsf_field_mappings(
                                bundled.slug,
                                raw,
                                parsed_val,
                            ),
                        });
                    }
                    continue;
                }
            }
            samples.push(ConnectorTestSampleEvent {
                raw: raw.clone(),
                parsed: None,
                parse_error: Some(
                    res.error
                        .as_deref()
                        .map(sanitize_peek_error)
                        .unwrap_or_else(|| "VRL parser returned no output".to_string()),
                ),
                field_mappings: Vec::new(),
            });
        } else {
            samples.push(ConnectorTestSampleEvent {
                raw: raw.clone(),
                parsed: None,
                parse_error: Some("Missing parser output for sample".to_string()),
                field_mappings: Vec::new(),
            });
        }
    }

    (samples, parsed_count, true)
}

fn detect_ocsf_base_event_parse_error(parsed: &Value) -> Option<String> {
    let class_uid = parsed.get("class_uid").and_then(Value::as_u64).unwrap_or(0);
    if class_uid == 0 {
        if let Some(err) = parsed
            .pointer("/unmapped/parse_error")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return Some(err.to_string());
        }
    }
    None
}

/// Curated canonical OCSF field paths highlighted first in `field_mappings` previews.
/// Strictly canonical OCSF 1.x paths (never legacy UDM field names).
const PRIORITY_OCSF_FIELDS: &[&str] = &[
    "user.email_addr",
    "user.name",
    "actor.user.email_addr",
    "actor.user.name",
    "src_endpoint.ip",
    "src_endpoint.hostname",
    "src_endpoint.location.country",
    "dst_endpoint.ip",
    "dst_endpoint.hostname",
    "api.operation",
    "activity_name",
    "class_name",
    "status",
    "severity",
    "http_request.user_agent",
    "http_request.url.url_string",
    "app_name",
    "file.name",
    "cloud.account.uid",
    "message",
];

/// Curated vendor-specific raw-path hints for transformed OCSF fields (where the OCSF
/// value is normalized, e.g. `"FAILURE"` -> `"Failure"` or `"user.authentication.sso"` -> `"Logon"`).
fn vendor_raw_field_hints(connector: &str, ocsf_path: &str) -> &'static [&'static str] {
    match (connector, ocsf_path) {
        ("okta_system_log", "user.email_addr") | ("okta_system_log", "user.name") => {
            &["actor.alternateId", "actor.displayName", "target.0.alternateId"]
        }
        ("okta_system_log", "actor.user.email_addr") | ("okta_system_log", "actor.user.name") => {
            &["actor.alternateId", "actor.displayName"]
        }
        ("okta_system_log", "src_endpoint.ip") => &["client.ipAddress"],
        ("okta_system_log", "src_endpoint.location.country") => {
            &["client.geographicalContext.country"]
        }
        ("okta_system_log", "api.operation") | ("okta_system_log", "activity_name") => {
            &["eventType"]
        }
        ("okta_system_log", "status") => &["outcome.result"],
        ("okta_system_log", "severity") => &["severity"],
        ("okta_system_log", "http_request.user_agent") => &["client.userAgent.rawUserAgent"],
        ("okta_system_log", "message") => &["displayMessage"],
        ("google_workspace", "actor.user.email_addr")
        | ("google_workspace", "actor.user.name")
        | ("google_workspace", "user.email_addr")
        | ("google_workspace", "user.name") => &["actor.email", "actor.profileId"],
        ("google_workspace", "src_endpoint.ip") => &["ipAddress"],
        ("google_workspace", "api.operation") | ("google_workspace", "activity_name") => {
            &["events.0.name", "events.0.type"]
        }
        ("slack", "user.name") | ("slack", "actor.user.name") => &["username", "user_id"],
        ("slack", "src_endpoint.ip") => &["ip"],
        ("slack", "src_endpoint.location.country") => &["country"],
        ("slack", "http_request.user_agent") => &["user_agent"],
        ("netskope", "actor.user.name") | ("netskope", "user.name") => &["user", "ur_normalized"],
        ("netskope", "src_endpoint.ip") => &["srcip"],
        ("netskope", "dst_endpoint.ip") => &["dstip"],
        ("netskope", "app_name") => &["app"],
        ("netskope", "activity_name") | ("netskope", "api.operation") => &["activity", "action"],
        _ => &[],
    }
}

/// Flatten a JSON object into `(dotted_path, scalar_string)` pairs up to bounded depth.
fn flatten_raw_scalars(value: &Value, prefix: &str, depth: usize, out: &mut Vec<(String, String)>) {
    if depth > 6 || out.len() >= 128 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let next = if prefix.is_empty() {
                    k.clone()
                } else {
                    format!("{prefix}.{k}")
                };
                flatten_raw_scalars(v, &next, depth + 1, out);
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().take(4).enumerate() {
                let next = if prefix.is_empty() {
                    idx.to_string()
                } else {
                    format!("{prefix}.{idx}")
                };
                flatten_raw_scalars(item, &next, depth + 1, out);
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push((prefix.to_string(), trimmed.to_string()));
            }
        }
        Value::Number(n) => out.push((prefix.to_string(), n.to_string())),
        Value::Bool(b) => out.push((prefix.to_string(), b.to_string())),
        Value::Null => {}
    }
}

fn json_get_dotted<'a>(value: &'a Value, dotted: &str) -> Option<&'a Value> {
    let mut cur = value;
    for seg in dotted.split('.') {
        cur = match cur {
            Value::Object(m) => m.get(seg)?,
            Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn scalar_to_display(v: &Value) -> Option<String> {
    let raw = match v {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return None;
            }
            t.to_string()
        }
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    if raw.chars().count() <= MAX_MAPPING_VALUE_CHARS {
        Some(raw)
    } else {
        let mut s: String = raw.chars().take(MAX_MAPPING_VALUE_CHARS).collect();
        s.push('…');
        Some(s)
    }
}

/// Extract key `(source_field -> nano_field -> value)` previews comparing raw vendor JSON
/// against the parsed canonical OCSF output.
pub(crate) fn extract_ocsf_field_mappings(
    connector: &str,
    raw: &Value,
    parsed: &Value,
) -> Vec<FieldMappingPreview> {
    let mut raw_scalars = Vec::new();
    flatten_raw_scalars(raw, "", 0, &mut raw_scalars);

    let mut out = Vec::new();
    let mut seen_nano = BTreeSet::new();
    let mut seen_pairs = BTreeSet::new();

    for &ocsf_path in PRIORITY_OCSF_FIELDS {
        if out.len() >= MAX_FIELD_MAPPINGS_PER_EVENT {
            break;
        }
        let Some(val) = json_get_dotted(parsed, ocsf_path).and_then(scalar_to_display) else {
            continue;
        };
        // Skip generic "Unknown" / empty placeholder values when richer fields exist.
        if val.eq_ignore_ascii_case("unknown") && ocsf_path != "status" {
            continue;
        }

        // 1. Prefer curated vendor raw-path hints that are populated in raw (avoids
        //    misattributing equal scalar values from unrelated raw fields).
        let hints = vendor_raw_field_hints(connector, ocsf_path);
        let matched_raw_path = hints
            .iter()
            .find(|hint| {
                json_get_dotted(raw, hint)
                    .and_then(scalar_to_display)
                    .is_some_and(|rv| rv.eq_ignore_ascii_case(&val))
            })
            .map(|hint| (*hint).to_string())
            // 2. Otherwise check any exact/case-insensitive raw scalar match.
            .or_else(|| {
                raw_scalars
                    .iter()
                    .find(|(_, rv)| rv.eq_ignore_ascii_case(&val))
                    .map(|(rp, _)| rp.clone())
            })
            // 3. Finally fall back to a populated curated hint for normalized values
            //    (e.g. `"FAILURE"` -> `"Failure"` or `"user.authentication.sso"` -> `"Logon"`).
            .or_else(|| {
                hints
                    .iter()
                    .find(|hint| {
                        json_get_dotted(raw, hint)
                            .and_then(scalar_to_display)
                            .is_some()
                    })
                    .map(|hint| (*hint).to_string())
            });

        if let Some(source_field) = matched_raw_path {
            if seen_nano.insert(ocsf_path.to_string())
                && seen_pairs.insert((source_field.clone(), val.to_ascii_lowercase()))
            {
                out.push(FieldMappingPreview {
                    source_field,
                    nano_field: ocsf_path.to_string(),
                    value: val,
                });
            }
        }
    }

    out
}

/// Map directory sync user records onto strictly canonical OCSF `user.*` fields.
fn extract_identity_field_mappings(raw: &Value) -> Vec<FieldMappingPreview> {
    let mut out = Vec::new();
    for (src_key, ocsf_field) in [
        ("username", "user.name"),
        ("email", "user.email_addr"),
        ("display_name", "user.full_name"),
        ("department", "user.org.ou_name"),
        ("title", "user.ldap_person.job_title"),
    ] {
        if let Some(val) = raw.get(src_key).and_then(scalar_to_display) {
            out.push(FieldMappingPreview {
                source_field: src_key.to_string(),
                nano_field: ocsf_field.to_string(),
                value: val,
            });
        }
    }
    out
}

/// Estimate daily event volume and bytes from the single sampled page.
pub(crate) fn estimate_daily_volume(outcome: &ConnectorLiveTestOutcome) -> (Option<u64>, Option<u64>) {
    if !outcome.ok || outcome.total_fetched_on_page == 0 || outcome.raw_events.is_empty() {
        return (None, None);
    }
    let avg_bytes: f64 = outcome
        .raw_events
        .iter()
        .map(|ev| ev.to_string().len() as f64)
        .sum::<f64>()
        / (outcome.raw_events.len() as f64);

    let span_secs: Option<f64> = match (outcome.oldest_event_at, outcome.newest_event_at) {
        (Some(oldest), Some(newest)) if newest > oldest => {
            let observed = (newest - oldest).num_seconds().max(1) as f64;
            if outcome.page_truncated || outcome.total_fetched_on_page >= 100 {
                // Page hit a limit before covering the full window: extrapolate from observed span (floor 60s).
                Some(observed.max(60.0))
            } else {
                // Full lookback window fit on 1 page: use the wider of observed span and window_secs.
                Some(outcome.window_secs.map(|w| (w as f64).max(observed)).unwrap_or_else(|| observed.max(300.0)))
            }
        }
        _ => outcome.window_secs.map(|w| (w as f64).max(60.0)),
    };

    let Some(secs) = span_secs else {
        return (None, None);
    };
    let rate_per_sec = (outcome.total_fetched_on_page as f64) / secs;
    let events_per_day = (rate_per_sec * 86_400.0).round().max(1.0) as u64;
    let bytes_per_day = ((events_per_day as f64) * avg_bytes).round().max(1.0) as u64;
    (Some(events_per_day), Some(bytes_per_day))
}

fn infer_configured_host(connector: &str, config: &Map<String, Value>) -> Option<String> {
    match connector {
        "okta_system_log" | "okta_users" => config
            .get("OKTA_DOMAIN")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        "google_workspace" => Some("admin.googleapis.com".to_string()),
        "slack" => Some("slack.com".to_string()),
        "netskope" => config
            .get("TENANT_HOST")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        "entra_directory" => Some("graph.microsoft.com".to_string()),
        _ => None,
    }
}

fn format_age_human(age_secs: i64) -> String {
    let secs = age_secs.max(0);
    if secs < 60 {
        format!("{secs} seconds old")
    } else if secs < 3600 {
        let mins = secs / 60;
        if mins == 1 {
            "1 minute old".to_string()
        } else {
            format!("{mins} minutes old")
        }
    } else if secs < 86_400 {
        let hrs = secs / 3600;
        if hrs == 1 {
            "1 hour old".to_string()
        } else {
            format!("{hrs} hours old")
        }
    } else {
        let days = secs / 86_400;
        if days == 1 {
            "1 day old".to_string()
        } else {
            format!("{days} days old")
        }
    }
}

/// Build the 4 structured checks (`reached_host`, `auth_accepted`, `events_current`, `events_parsed`).
pub(crate) fn build_checks(
    outcome: &ConnectorLiveTestOutcome,
    config: &Map<String, Value>,
    parsed_count: usize,
    total_count: usize,
    parser_found: bool,
    now: DateTime<Utc>,
) -> Vec<ConnectorTestCheck> {
    let host_label = outcome
        .target_host
        .clone()
        .or_else(|| infer_configured_host(&outcome.connector, config))
        .unwrap_or_else(|| "vendor API".to_string());

    // 1. reached_host
    let reached_check = if outcome.reached_host {
        ConnectorTestCheck {
            id: "reached_host".to_string(),
            status: "passed".to_string(),
            title: format!("Reached {host_label}"),
            detail: format!("Answered in {} ms", outcome.latency_ms),
        }
    } else {
        let detail = match outcome.error_kind {
            Some(ConnectorTestErrorKind::Policy) => "Host blocked by allowlist or egress policy".to_string(),
            Some(ConnectorTestErrorKind::Dns) => format!("Could not resolve DNS for {host_label}"),
            Some(ConnectorTestErrorKind::Tls) => format!("TLS handshake failed with {host_label}"),
            Some(ConnectorTestErrorKind::Timeout) => "Timed out waiting for host response".to_string(),
            Some(ConnectorTestErrorKind::Config) => "Invalid connector configuration".to_string(),
            _ => format!("Could not connect to {host_label}"),
        };
        ConnectorTestCheck {
            id: "reached_host".to_string(),
            status: "failed".to_string(),
            title: format!("Could not reach {host_label}"),
            detail,
        }
    };

    // 2. auth_accepted
    let auth_check = if !outcome.reached_host {
        ConnectorTestCheck {
            id: "auth_accepted".to_string(),
            status: "skipped".to_string(),
            title: "Authentication".to_string(),
            detail: "Waiting for host connection".to_string(),
        }
    } else if outcome.auth_accepted && outcome.ok {
        let scope_detail = match outcome.connector.as_str() {
            "okta_system_log" => "Okta System Log API token accepted".to_string(),
            "okta_users" => "Okta Directory API token accepted".to_string(),
            "google_workspace" => "admin.reports.audit.readonly".to_string(),
            "slack" => "Slack access logs token accepted".to_string(),
            "netskope" => "Netskope REST API v2 token accepted".to_string(),
            "entra_directory" => "Microsoft Graph app credentials accepted".to_string(),
            _ => "Credentials accepted".to_string(),
        };
        ConnectorTestCheck {
            id: "auth_accepted".to_string(),
            status: "passed".to_string(),
            title: "Signed in with read access".to_string(),
            detail: scope_detail,
        }
    } else if matches!(
        outcome.error_kind,
        Some(ConnectorTestErrorKind::ResponseTooLarge)
    ) {
        ConnectorTestCheck {
            id: "auth_accepted".to_string(),
            status: "failed".to_string(),
            title: "First page exceeded live-test size limit".to_string(),
            detail: "Host answered, but the response body exceeded the 32 MiB live-test cap"
                .to_string(),
        }
    } else if matches!(outcome.error_kind, Some(ConnectorTestErrorKind::Auth))
        || matches!(outcome.http_status, Some(401 | 403))
    {
        let detail = match outcome.http_status {
            Some(401) => "Credentials rejected (HTTP 401)".to_string(),
            Some(403) => "Missing required read permission (HTTP 403)".to_string(),
            _ => "Authentication or permission check failed".to_string(),
        };
        ConnectorTestCheck {
            id: "auth_accepted".to_string(),
            status: "failed".to_string(),
            title: "Can't read logs".to_string(),
            detail,
        }
    } else {
        ConnectorTestCheck {
            id: "auth_accepted".to_string(),
            status: if outcome.auth_accepted { "passed" } else { "failed" }.to_string(),
            title: if outcome.auth_accepted {
                "Credentials accepted".to_string()
            } else {
                "Vendor returned an error".to_string()
            },
            detail: outcome
                .http_status
                .map(|s| format!("Vendor answered HTTP {s}"))
                .unwrap_or_else(|| "Request did not succeed".to_string()),
        }
    };

    // 3. events_current
    let events_current_check = if !outcome.ok {
        ConnectorTestCheck {
            id: "events_current".to_string(),
            status: "skipped".to_string(),
            title: "Events are current".to_string(),
            detail: "Waiting for access".to_string(),
        }
    } else if total_count == 0 {
        ConnectorTestCheck {
            id: "events_current".to_string(),
            status: "passed".to_string(),
            title: "Connected, no recent events yet".to_string(),
            detail: "API answered with 0 events in the test window".to_string(),
        }
    } else if let Some(newest) = outcome.newest_event_at {
        let age = (now - newest).num_seconds();
        ConnectorTestCheck {
            id: "events_current".to_string(),
            status: "passed".to_string(),
            title: "Events are current".to_string(),
            detail: format!("Newest is {}", format_age_human(age)),
        }
    } else {
        ConnectorTestCheck {
            id: "events_current".to_string(),
            status: "passed".to_string(),
            title: format!("Read {total_count} live records"),
            detail: "Connection returned live data".to_string(),
        }
    };

    // 4. events_parsed
    let events_parsed_check = if !outcome.ok {
        ConnectorTestCheck {
            id: "events_parsed".to_string(),
            status: "skipped".to_string(),
            title: "Events parse".to_string(),
            detail: "Waiting for access".to_string(),
        }
    } else if total_count == 0 {
        ConnectorTestCheck {
            id: "events_parsed".to_string(),
            status: "skipped".to_string(),
            title: "Events parse".to_string(),
            detail: "No events in test window to parse yet".to_string(),
        }
    } else if !parser_found {
        ConnectorTestCheck {
            id: "events_parsed".to_string(),
            status: "failed".to_string(),
            title: "No OCSF parser matched".to_string(),
            detail: format!("No parser found for `{}`", outcome.source_type),
        }
    } else if parsed_count == total_count {
        ConnectorTestCheck {
            id: "events_parsed".to_string(),
            status: "passed".to_string(),
            title: format!("All {total_count} events parsed"),
            detail: "Mapped cleanly to OCSF".to_string(),
        }
    } else if parsed_count > 0 {
        ConnectorTestCheck {
            id: "events_parsed".to_string(),
            status: "failed".to_string(),
            title: format!("{parsed_count} of {total_count} events parsed"),
            detail: format!("{} events had parse errors", total_count - parsed_count),
        }
    } else {
        ConnectorTestCheck {
            id: "events_parsed".to_string(),
            status: "failed".to_string(),
            title: format!("0 of {total_count} events parsed"),
            detail: "Parser returned errors for all sampled events".to_string(),
        }
    };

    vec![
        reached_check,
        auth_check,
        events_current_check,
        events_parsed_check,
    ]
}

/// Produce a vendor-aware, actionable diagnosis for failed live tests.
///
/// Covers HTTP 401/403/404/409/429/5xx, DNS, TLS, policy/SSRF, and timeouts across
/// Okta, Google Workspace, Slack, Netskope, Microsoft Entra / Graph, GitHub,
/// Cloudflare, and CrowdStrike.
pub(crate) fn build_diagnosis(
    connector: &str,
    display_name: &str,
    outcome: &ConnectorLiveTestOutcome,
    config: &Map<String, Value>,
) -> ConnectorTestDiagnosis {
    let raw_err = outcome
        .error
        .as_deref()
        .unwrap_or("Unknown connection error");
    let raw_error = match (outcome.http_status, outcome.request_summary.as_deref()) {
        (Some(status), Some(req)) => format!("HTTP {status} {req}\n{raw_err}"),
        (Some(status), None) => format!("HTTP {status}\n{raw_err}"),
        _ => raw_err.to_string(),
    };
    let lower = raw_err.to_ascii_lowercase();
    let host = outcome
        .target_host
        .clone()
        .or_else(|| infer_configured_host(connector, config))
        .unwrap_or_else(|| "the vendor host".to_string());

    // Transport / Policy / DNS / TLS / Timeout / Size errors first.
    match outcome.error_kind {
        Some(ConnectorTestErrorKind::Policy) if lower.contains("misconfigured on the server") => {
            return ConnectorTestDiagnosis {
                headline: "Server egress policy is misconfigured".to_string(),
                summary: "An operator-configured CONNECTOR_EGRESS_DENY_* environment variable on the nano API server is invalid, so outbound live tests are blocked fail-closed.".to_string(),
                missing_permission: None,
                fix_steps: vec![
                    "Check the nano API server logs for the invalid CONNECTOR_EGRESS_DENY_CIDRS or CONNECTOR_EGRESS_DENY_HOSTS entry.".to_string(),
                    "Fix the environment variable and restart the nano API service.".to_string(),
                ],
                raw_error,
            };
        }
        Some(ConnectorTestErrorKind::Policy) => {
            return ConnectorTestDiagnosis {
                headline: format!("Blocked connection to {host}"),
                summary: "The configured host is not on this connector's official vendor allowlist, matched the operator egress deny list, or resolved to a private/internal IP address.".to_string(),
                missing_permission: None,
                fix_steps: vec![
                    format!("Verify the domain matches an official {display_name} hostname (without https:// or a path)."),
                    "Remove any private, loopback, or internal metadata IP addresses.".to_string(),
                ],
                raw_error,
            };
        }
        Some(ConnectorTestErrorKind::ResponseTooLarge) => {
            return ConnectorTestDiagnosis {
                headline: format!("{host} responded, but the first page exceeded the 32 MiB live-test size cap"),
                summary: "The vendor API answered and likely accepted your credentials, but returned a single page larger than the live-test safety limit (32 MiB compressed / 64 MiB decompressed).".to_string(),
                missing_permission: None,
                fix_steps: vec![
                    "Try selecting a lower-volume stream first (for example `audit` or `alert` instead of `page` or `network`) to verify field parsing.".to_string(),
                    "Once saved, the background connector runner streams full pages under its normal production limits.".to_string(),
                ],
                raw_error,
            };
        }
        Some(ConnectorTestErrorKind::Dns) => {
            return ConnectorTestDiagnosis {
                headline: format!("Could not find {host}"),
                summary: "DNS lookup failed for the configured vendor host.".to_string(),
                missing_permission: None,
                fix_steps: vec![
                    format!("Double-check the spelling of `{host}` (omit https:// and trailing slashes)."),
                    "Verify outbound DNS resolution from the nano API host or configured egress proxy.".to_string(),
                ],
                raw_error,
            };
        }
        Some(ConnectorTestErrorKind::Tls) => {
            return ConnectorTestDiagnosis {
                headline: format!("TLS verification failed for {host}"),
                summary: "nano could not verify the HTTPS certificate presented by the vendor endpoint.".to_string(),
                missing_permission: None,
                fix_steps: vec![
                    format!("Confirm `{host}` is your exact tenant hostname with a valid public TLS certificate."),
                    "If traffic passes through a corporate TLS-intercepting proxy, ensure the proxy configuration allows end-to-end TLS.".to_string(),
                ],
                raw_error,
            };
        }
        Some(ConnectorTestErrorKind::Connect) => {
            return ConnectorTestDiagnosis {
                headline: format!("Could not connect to {host}"),
                summary: "The TCP connection or egress proxy tunnel to the vendor failed.".to_string(),
                missing_permission: None,
                fix_steps: vec![
                    format!("Allow outbound HTTPS (TCP 443) from nano to `{host}`."),
                    "If using CONNECTOR_EGRESS_PROXY_URL, verify the proxy allows CONNECT to this domain.".to_string(),
                ],
                raw_error,
            };
        }
        Some(ConnectorTestErrorKind::Timeout) => {
            return ConnectorTestDiagnosis {
                headline: format!("{host} did not answer in time"),
                summary: "The live test timed out after 15 seconds.".to_string(),
                missing_permission: None,
                fix_steps: vec![
                    format!("Verify firewall rules and outbound routing to `{host}` on TCP 443."),
                    "Retry in a few moments in case the vendor API is experiencing elevated latency.".to_string(),
                ],
                raw_error,
            };
        }
        Some(ConnectorTestErrorKind::Config) => {
            return ConnectorTestDiagnosis {
                headline: "Check the connector settings".to_string(),
                summary: "One or more required configuration or credential fields are missing or invalid.".to_string(),
                missing_permission: None,
                fix_steps: vec![
                    "Review the required configuration fields and credential fields for this connector.".to_string(),
                    "Ensure secret tokens are pasted completely without extra spaces or quotes.".to_string(),
                ],
                raw_error,
            };
        }
        _ => {}
    }

    // HTTP 429 rate limit (cross-vendor).
    if outcome.http_status == Some(429) || lower.contains("rate limit") {
        return ConnectorTestDiagnosis {
            headline: format!("{display_name} rate-limited this test"),
            summary: "The vendor API asked nano to slow down (HTTP 429). Your credentials may already be valid.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Wait 30–60 seconds and click Test again.".to_string(),
                "Check if another integration is sharing the same API token or hitting the vendor's rate ceiling.".to_string(),
            ],
            raw_error,
        };
    }

    // Vendor-specific smart diagnoses (401, 403, 404, 409, vendor error codes).
    let slug = connector.to_ascii_lowercase();
    if slug.starts_with("okta") {
        return diagnose_okta(&slug, outcome.http_status, &lower, &host, raw_error);
    }
    if slug.contains("google_workspace") || slug.contains("gws") {
        return diagnose_google_workspace(outcome.http_status, &lower, raw_error);
    }
    if slug.contains("slack") {
        return diagnose_slack(outcome.http_status, &lower, raw_error);
    }
    if slug.contains("netskope") {
        return diagnose_netskope(outcome.http_status, &lower, raw_error);
    }
    if slug.contains("entra") || slug.contains("azure") || slug.contains("graph") {
        return diagnose_entra(outcome.http_status, &lower, raw_error);
    }
    if slug.contains("github") {
        return diagnose_github(outcome.http_status, &lower, raw_error);
    }
    if slug.contains("cloudflare") {
        return diagnose_cloudflare(outcome.http_status, &lower, raw_error);
    }
    if slug.contains("crowdstrike") {
        return diagnose_crowdstrike(outcome.http_status, &lower, raw_error);
    }

    // Generic fallback by HTTP status.
    match outcome.http_status {
        Some(401) => ConnectorTestDiagnosis {
            headline: format!("{display_name} rejected the credentials"),
            summary: "The API token or client secret was not accepted (HTTP 401).".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Verify the token or secret was copied in full and has not expired or been revoked.".to_string(),
                "Confirm the credential belongs to the configured tenant/domain.".to_string(),
            ],
            raw_error,
        },
        Some(403) => ConnectorTestDiagnosis {
            headline: format!("{display_name} let us in, but denied access to the logs"),
            summary: "The credentials authenticated, but lack read permission for this log endpoint (HTTP 403).".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Grant read-only log access to the API token or service application in the vendor admin console.".to_string(),
                "Click Test again once the permission is granted.".to_string(),
            ],
            raw_error,
        },
        Some(404) => ConnectorTestDiagnosis {
            headline: format!("{display_name} returned Not Found (HTTP 404)"),
            summary: "The host answered, but the expected log endpoint or tenant identifier was not found.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                format!("Verify the tenant host `{host}` and any workspace/stream identifiers."),
            ],
            raw_error,
        },
        _ => ConnectorTestDiagnosis {
            headline: format!("{display_name} returned an error"),
            summary: "The vendor API did not return a successful response.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Inspect the raw error below and confirm your tenant settings and credentials.".to_string(),
            ],
            raw_error,
        },
    }
}

fn diagnose_okta(
    slug: &str,
    status: Option<u16>,
    lower: &str,
    host: &str,
    raw_error: String,
) -> ConnectorTestDiagnosis {
    let is_dir = slug == "okta_users";
    match status {
        Some(401) => ConnectorTestDiagnosis {
            headline: "Okta rejected the API token".to_string(),
            summary: "The SSWS API token is invalid, expired, or was created for a different Okta org.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "In the Okta Admin Console, go to Security -> API -> Tokens.".to_string(),
                "Create a new token from a Read-Only Administrator account (tokens expire after 30 days of inactivity).".to_string(),
                "Paste the raw token value (without the `SSWS ` prefix) and test again.".to_string(),
            ],
            raw_error,
        },
        Some(403) => {
            let perm = if is_dir {
                "okta.users.read"
            } else {
                "okta.logs.read"
            };
            ConnectorTestDiagnosis {
                headline: if is_dir {
                    "Okta let us in, but not to the user directory".to_string()
                } else {
                    "Okta let us in, but not to the logs".to_string()
                },
                summary: format!(
                    "The Okta account or token lacks permission (`{perm}` / Read-Only Administrator)."
                ),
                missing_permission: Some(perm.to_string()),
                fix_steps: vec![
                    "Confirm the Okta user who created the API token has the Read-Only Administrator role (or a custom role with View System Logs / View Users).".to_string(),
                    format!("If using an OAuth service app, open Okta API Scopes and grant `{perm}`."),
                    "Check Okta Network Zones / IP allowlists if the token is restricted by source IP.".to_string(),
                ],
                raw_error,
            }
        }
        Some(404) => ConnectorTestDiagnosis {
            headline: format!("Could not find the Okta org at {host}"),
            summary: "Okta returned HTTP 404 — the Okta domain may be misspelled or pointed at the admin subdomain.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Use your org domain (for example `acme.okta.com`), NOT `acme-admin.okta.com`.".to_string(),
                "Check whether your org uses `.oktapreview.com` or `.okta-emea.com`.".to_string(),
            ],
            raw_error,
        },
        _ if lower.contains("e0000011") || lower.contains("invalid token") => ConnectorTestDiagnosis {
            headline: "Okta rejected the API token".to_string(),
            summary: "Okta reported invalid credentials (E0000011).".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Verify the API token under Security -> API -> Tokens in Okta Admin Console.".to_string(),
                "Paste only the token value without `SSWS `.".to_string(),
            ],
            raw_error,
        },
        _ => ConnectorTestDiagnosis {
            headline: "Okta returned an error".to_string(),
            summary: "Okta did not return logs for this request.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                format!("Verify `{host}` is your Okta org domain (without `-admin` or `https://`)."),
                "Check the raw Okta response below for details.".to_string(),
            ],
            raw_error,
        },
    }
}

fn diagnose_google_workspace(
    status: Option<u16>,
    lower: &str,
    raw_error: String,
) -> ConnectorTestDiagnosis {
    const SCOPE: &str = "https://www.googleapis.com/auth/admin.reports.audit.readonly";
    if lower.contains("unauthorized_client") || status == Some(403) || lower.contains("access_denied") {
        return ConnectorTestDiagnosis {
            headline: "Google Workspace denied domain-wide delegation or audit scope".to_string(),
            summary: "Google authenticated the service account, but domain-wide delegation or the Reports Audit scope is missing.".to_string(),
            missing_permission: Some(SCOPE.to_string()),
            fix_steps: vec![
                "In Google Admin Console, open Security -> Access and data control -> API controls -> Domain-wide Delegation.".to_string(),
                format!("Authorize the service account Client ID with OAuth scope `{SCOPE}`."),
                "Confirm the `Admin email to act as` belongs to an active Workspace admin with Reports read privileges.".to_string(),
                "Verify the Admin SDK API is enabled in your Google Cloud project.".to_string(),
            ],
            raw_error,
        };
    }
    if lower.contains("invalid_grant") || lower.contains("invalid_jwt") || status == Some(401) {
        return ConnectorTestDiagnosis {
            headline: "Google rejected the service account key or delegated admin email".to_string(),
            summary: "The OAuth JWT assertion was refused by Google (`invalid_grant` / HTTP 401).".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Confirm `CLIENT_EMAIL` and `PRIVATE_KEY` come from the same active service account JSON key.".to_string(),
                "Verify `ADMIN_EMAIL` is a real Workspace administrator email in your domain.".to_string(),
                "Ensure the private key includes the `-----BEGIN PRIVATE KEY-----` and `-----END PRIVATE KEY-----` lines.".to_string(),
            ],
            raw_error,
        };
    }
    ConnectorTestDiagnosis {
        headline: "Google Workspace returned an error".to_string(),
        summary: "Could not read Google Workspace Reports API activities.".to_string(),
        missing_permission: Some(SCOPE.to_string()),
        fix_steps: vec![
            "Verify the Admin SDK API is enabled in GCP and at least one valid Workspace app is selected in STREAMS.".to_string(),
            "Check the raw Google error below for details.".to_string(),
        ],
        raw_error,
    }
}

fn diagnose_slack(
    status: Option<u16>,
    lower: &str,
    raw_error: String,
) -> ConnectorTestDiagnosis {
    if lower.contains("missing_scope") || status == Some(403) {
        return ConnectorTestDiagnosis {
            headline: "Slack let us in, but the token is missing the admin scope".to_string(),
            summary: "Slack's `team.accessLogs` endpoint requires a user token (`xoxp-`) with the `admin` scope.".to_string(),
            missing_permission: Some("admin".to_string()),
            fix_steps: vec![
                "Open your Slack app settings -> OAuth & Permissions -> User Token Scopes.".to_string(),
                "Add the `admin` user scope and reinstall the app to your workspace as a Workspace Admin.".to_string(),
                "Copy the updated User OAuth Token (`xoxp-...`) and test again.".to_string(),
            ],
            raw_error,
        };
    }
    if lower.contains("paid_only") {
        return ConnectorTestDiagnosis {
            headline: "Slack Access Logs require a paid Slack plan".to_string(),
            summary: "Slack returned `paid_only` — `team.accessLogs` is only available on paid Slack workspaces (Pro, Business+, or Enterprise Grid).".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Confirm you selected the paid Slack workspace (and set `TEAM_ID` if on Enterprise Grid).".to_string(),
            ],
            raw_error,
        };
    }
    if lower.contains("invalid_auth") || lower.contains("not_authed") || lower.contains("token_revoked") || status == Some(401) {
        return ConnectorTestDiagnosis {
            headline: "Slack rejected the user token".to_string(),
            summary: "The Slack token is invalid, revoked, or not a user token (`xoxp-`).".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Use a User OAuth Token (`xoxp-...`), not a Bot Token (`xoxb-...`).".to_string(),
                "Reinstall the app under OAuth & Permissions if the token was revoked.".to_string(),
            ],
            raw_error,
        };
    }
    ConnectorTestDiagnosis {
        headline: "Slack returned an error".to_string(),
        summary: "Could not read `team.accessLogs` from Slack.".to_string(),
        missing_permission: None,
        fix_steps: vec![
            "For Enterprise Grid, specify the target Workspace `TEAM_ID` (e.g. `T0123456789`).".to_string(),
            "Inspect the raw Slack response below.".to_string(),
        ],
        raw_error,
    }
}

fn text_mentions_http_status(lower: &str, code: u16) -> bool {
    let needle = code.to_string();
    for prefix in [
        "http ",
        "status ",
        "status=",
        "status:",
        "returned ",
        "code ",
        "code=",
        "code:",
    ] {
        let pat = format!("{prefix}{needle}");
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(&pat) {
            let end = search_from + rel + pat.len();
            // Enforce a non-digit boundary after the 3-digit status code so
            // e.g. `"status 4031"` never matches `403`.
            let next_is_digit = lower[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_digit());
            if !next_is_digit {
                return true;
            }
            search_from = end;
        }
    }
    false
}

fn diagnose_netskope(
    status: Option<u16>,
    lower: &str,
    raw_error: String,
) -> ConnectorTestDiagnosis {
    if status == Some(403)
        || text_mentions_http_status(lower, 403)
        || lower.contains("forbidden")
    {
        return ConnectorTestDiagnosis {
            headline: "Netskope denied access to Data Export events".to_string(),
            summary: "The REST API v2 token does not have Read privilege for the selected Data Export event endpoint.".to_string(),
            missing_permission: Some("/api/v2/events/dataexport/events/* (Read)".to_string()),
            fix_steps: vec![
                "In Netskope, go to Settings -> Tools -> REST API v2 and edit the token.".to_string(),
                "Grant Read access to `/api/v2/events/dataexport/events/<type>` for every stream you selected.".to_string(),
            ],
            raw_error,
        };
    }
    if status == Some(401)
        || text_mentions_http_status(lower, 401)
        || lower.contains("unauthorized")
    {
        return ConnectorTestDiagnosis {
            headline: "Netskope rejected the API token".to_string(),
            summary: "The Netskope REST API v2 token is invalid or expired.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Verify the token under Settings -> Tools -> REST API v2 in your Netskope tenant.".to_string(),
                "Confirm the token belongs to the configured `.goskope.com` tenant host.".to_string(),
            ],
            raw_error,
        };
    }
    if status == Some(409)
        || text_mentions_http_status(lower, 409)
        || lower.contains("conflict")
    {
        return ConnectorTestDiagnosis {
            headline: "Netskope iterator index is in use".to_string(),
            summary: "Another consumer is concurrently reading this Netskope Data Export iterator index.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Pick a distinct `INDEX_NAME` (for example `nano_siem`) so it does not collide with another tool.".to_string(),
            ],
            raw_error,
        };
    }
    ConnectorTestDiagnosis {
        headline: "Netskope returned an error".to_string(),
        summary: "Could not read events from the Netskope Data Export API.".to_string(),
        missing_permission: None,
        fix_steps: vec![
            "Confirm your `TENANT_HOST` ends in `.goskope.com` (without `https://`).".to_string(),
        ],
        raw_error,
    }
}

fn diagnose_entra(
    status: Option<u16>,
    lower: &str,
    raw_error: String,
) -> ConnectorTestDiagnosis {
    const PERMS: &str = "User.Read.All, GroupMember.Read.All, RoleManagement.Read.Directory";
    if status == Some(403) || lower.contains("authorization_requestdenied") || lower.contains("insufficient privileges") {
        return ConnectorTestDiagnosis {
            headline: "Microsoft Entra let us in, but Microsoft Graph denied directory access".to_string(),
            summary: "The app registration is missing application permissions or admin consent.".to_string(),
            missing_permission: Some(PERMS.to_string()),
            fix_steps: vec![
                "In Microsoft Entra admin center, open App registrations -> your app -> API permissions.".to_string(),
                format!("Add Microsoft Graph Application permissions: `{PERMS}`."),
                "Click 'Grant admin consent' for your tenant and test again.".to_string(),
            ],
            raw_error,
        };
    }
    if status == Some(401) || lower.contains("aadsts7000215") || lower.contains("invalid_client") || lower.contains("aadsts700016") {
        return ConnectorTestDiagnosis {
            headline: "Microsoft Entra rejected the app credentials".to_string(),
            summary: "The Client ID, Client Secret, or Directory (tenant) ID was not accepted by login.microsoftonline.com.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Verify `DIRECTORY_ID` and `CLIENT_ID` on the app registration Overview page.".to_string(),
                "Ensure you pasted the Client Secret **Value** (not the Secret ID) and that it has not expired.".to_string(),
            ],
            raw_error,
        };
    }
    ConnectorTestDiagnosis {
        headline: "Microsoft Entra / Graph returned an error".to_string(),
        summary: "Could not read directory data from Microsoft Graph.".to_string(),
        missing_permission: Some(PERMS.to_string()),
        fix_steps: vec![
            "Confirm the app registration has Application (not Delegated) Graph permissions with admin consent granted.".to_string(),
        ],
        raw_error,
    }
}

fn diagnose_github(status: Option<u16>, _lower: &str, raw_error: String) -> ConnectorTestDiagnosis {
    match status {
        Some(403) => ConnectorTestDiagnosis {
            headline: "GitHub let us in, but denied audit log access".to_string(),
            summary: "The GitHub token lacks the required organization/enterprise audit log read scope.".to_string(),
            missing_permission: Some("read:audit_log".to_string()),
            fix_steps: vec![
                "Grant the `read:audit_log` (or `admin:org`) scope to your GitHub token or GitHub App.".to_string(),
                "If your organization enforces SAML SSO, authorize the token for SSO in GitHub settings.".to_string(),
            ],
            raw_error,
        },
        _ => ConnectorTestDiagnosis {
            headline: "GitHub rejected the credentials".to_string(),
            summary: "Verify your GitHub token has not expired and targets the right organization.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Check token expiration and SSO authorization under GitHub Developer Settings.".to_string(),
            ],
            raw_error,
        },
    }
}

fn diagnose_cloudflare(status: Option<u16>, _lower: &str, raw_error: String) -> ConnectorTestDiagnosis {
    match status {
        Some(403) => ConnectorTestDiagnosis {
            headline: "Cloudflare denied access to logs".to_string(),
            summary: "The Cloudflare API token lacks Account Audit Logs or Zone Logs read permission.".to_string(),
            missing_permission: Some("Account.Audit Logs:Read".to_string()),
            fix_steps: vec![
                "In Cloudflare Dashboard -> My Profile -> API Tokens, edit the token.".to_string(),
                "Add `Account -> Audit Logs -> Read` (and `Zone -> Logs -> Read` if reading zone logs).".to_string(),
            ],
            raw_error,
        },
        _ => ConnectorTestDiagnosis {
            headline: "Cloudflare rejected the API token".to_string(),
            summary: "Verify the Cloudflare API token and Account/Zone ID.".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Confirm the API token is active and not restricted by client IP filtering.".to_string(),
            ],
            raw_error,
        },
    }
}

fn diagnose_crowdstrike(status: Option<u16>, _lower: &str, raw_error: String) -> ConnectorTestDiagnosis {
    match status {
        Some(403) => ConnectorTestDiagnosis {
            headline: "CrowdStrike denied access to event streams".to_string(),
            summary: "The Falcon API client is missing the required read scope.".to_string(),
            missing_permission: Some("Event streams:Read".to_string()),
            fix_steps: vec![
                "In Falcon Console -> Support and resources -> API clients and keys, edit the client.".to_string(),
                "Enable `Event streams: Read` (and `Detections: Read` if collecting alerts).".to_string(),
            ],
            raw_error,
        },
        _ => ConnectorTestDiagnosis {
            headline: "CrowdStrike rejected the API credentials".to_string(),
            summary: "Verify the Falcon Client ID, Client Secret, and regional cloud base URL (US-1, US-2, EU-1, US-GOV-1).".to_string(),
            missing_permission: None,
            fix_steps: vec![
                "Confirm the Falcon API Client ID and Secret match your CrowdStrike cloud region.".to_string(),
            ],
            raw_error,
        },
    }
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(test_connector_feed),
    components(schemas(
        TestConnectorFeedRequest,
        TestConnectorFeedResponse,
        ConnectorTestCheck,
        ConnectorTestSampleEvent,
        FieldMappingPreview,
        ConnectorTestDiagnosis
    ))
)]
pub struct ConnectorFeedsTestApiDoc;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use nanosiem_core::auth::TokenClaims;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};

    fn auth_with(perms: &[&str]) -> AuthContext {
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: Vec::new(),
            permissions: perms.iter().map(ToString::to_string).collect(),
            exp: chrono::Utc::now().timestamp() + 60,
            iat: chrono::Utc::now().timestamp(),
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    #[test]
    fn authorize_connector_test_enforces_saved_view_draft_create_and_credentials_use() {
        let viewer = auth_with(&["log_sources:view", "credentials:use"]);
        assert!(matches!(
            authorize_connector_test(&viewer, false, false),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize_connector_test(&viewer, false, true),
            Err(ApiError::Forbidden(_))
        ));

        // Draft mode requires `log_sources:create` (edit-only cannot test arbitrary drafts).
        let editor_only = auth_with(&["log_sources:edit", "log_sources:view", "credentials:use"]);
        assert!(matches!(
            authorize_connector_test(&editor_only, false, false),
            Err(ApiError::Forbidden(_))
        ));
        // Saved feed allows `log_sources:view` + `log_sources:edit` (+ `credentials:use`).
        assert!(authorize_connector_test(&editor_only, true, true).is_ok());

        // Create-only principal without `log_sources:view` can test drafts, NOT saved feeds!
        let create_only = auth_with(&["log_sources:create"]);
        assert!(authorize_connector_test(&create_only, false, false).is_ok());
        assert!(matches!(
            authorize_connector_test(&create_only, false, true),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize_connector_test(&create_only, true, false),
            Err(ApiError::Forbidden(_))
        ));

        let creator_with_use = auth_with(&["log_sources:create", "credentials:use"]);
        assert!(authorize_connector_test(&creator_with_use, true, false).is_ok());
        assert!(matches!(
            authorize_connector_test(&creator_with_use, true, true),
            Err(ApiError::Forbidden(_))
        ));

        let creator_with_view =
            auth_with(&["log_sources:view", "log_sources:create", "credentials:use"]);
        assert!(authorize_connector_test(&creator_with_view, true, true).is_ok());
    }

    #[test]
    fn forged_parsers_lookup_sql_selects_yaml_body_not_parser_yaml() {
        assert!(
            FORGED_PARSERS_LOOKUP_SQL.contains("SELECT yaml_body"),
            "query must select `yaml_body` per migration 407: {FORGED_PARSERS_LOOKUP_SQL}"
        );
        assert!(
            !FORGED_PARSERS_LOOKUP_SQL.contains("parser_yaml"),
            "query must never reference nonexistent column `parser_yaml`"
        );
    }

    #[test]
    fn concurrency_limiter_caps_per_principal_and_process_wide() {
        let limiter: &'static LiveTestConcurrencyLimiter =
            Box::leak(Box::new(LiveTestConcurrencyLimiter::new(MAX_CONCURRENT_LIVE_TESTS)));
        let user_a = Uuid::new_v4();
        let p1 = limiter
            .try_acquire(user_a, MAX_CONCURRENT_PER_PRINCIPAL)
            .expect("slot 1");
        let p2 = limiter
            .try_acquire(user_a, MAX_CONCURRENT_PER_PRINCIPAL)
            .expect("slot 2");
        assert_eq!(
            limiter.try_acquire(user_a, MAX_CONCURRENT_PER_PRINCIPAL).err(),
            Some(ConcurrencyReject::PerPrincipal)
        );
        // Fill remaining 6 global slots across 3 other users.
        let mut others = Vec::new();
        for _ in 0..3 {
            let u = Uuid::new_v4();
            others.push(limiter.try_acquire(u, MAX_CONCURRENT_PER_PRINCIPAL).unwrap());
            others.push(limiter.try_acquire(u, MAX_CONCURRENT_PER_PRINCIPAL).unwrap());
        }
        // 5th distinct user hits global 8-slot cap.
        assert_eq!(
            limiter
                .try_acquire(Uuid::new_v4(), MAX_CONCURRENT_PER_PRINCIPAL)
                .err(),
            Some(ConcurrencyReject::Global)
        );
        drop(p1);
        drop(p2);
        // Dropping user_a's permits releases both per-principal and global slots.
        assert!(limiter.try_acquire(user_a, MAX_CONCURRENT_PER_PRINCIPAL).is_ok());
    }

    #[test]
    fn parser_candidate_ranking_prefers_exact_lane_over_sibling_source() {
        let bundled = &["google_workspace_ocsf", "google_workspace"];
        let exact = parser_candidate_match_rank(
            "gws_login",
            "gws_login_custom",
            "routed",
            Some(&["gws_login".to_string()]),
            "gws_login",
            bundled,
        );
        let sibling = parser_candidate_match_rank(
            "gws_drive",
            "google_workspace_ocsf",
            "google_workspace_ocsf",
            Some(&["gws_drive".to_string()]),
            "gws_login",
            bundled,
        );
        assert_eq!(exact, Some(0));
        assert_eq!(sibling, Some(2));
        assert!(exact < sibling);
    }

    #[test]
    fn identity_field_mappings_emit_canonical_ocsf_user_paths_only() {
        let rec = json!({
            "username": "dana",
            "email": "dana@acme.com",
            "display_name": "Dana Example",
            "department": "Security",
            "title": "Engineer",
            "account_status": "ACTIVE"
        });
        let mappings = extract_identity_field_mappings(&rec);
        assert!(!mappings.is_empty());
        assert!(mappings.iter().all(|m| m.nano_field.starts_with("user.")));
        assert!(mappings.iter().any(|m| m.nano_field == "user.ldap_person.job_title"));
        assert!(mappings.iter().all(|m| {
            m.nano_field != "user.title"
                && m.nano_field != "user.account.type"
                && !m.nano_field.starts_with("identity.")
        }));
    }

    #[test]
    fn diagnose_netskope_does_not_false_match_bare_digit_substrings() {
        let diag = diagnose_netskope(
            None,
            "tenant id 40312 failed decoding response",
            "tenant id 40312 failed decoding response".to_string(),
        );
        assert_eq!(diag.headline, "Netskope returned an error");
        assert!(diag.missing_permission.is_none());

        // Non-digit boundary after status code must reject `"status 4031"`.
        assert!(!text_mentions_http_status("status 4031 occurred", 403));
        assert!(text_mentions_http_status("status 403 forbidden", 403));
        assert!(text_mentions_http_status("http 403", 403));

        let diag_403 = diagnose_netskope(
            Some(403),
            "forbidden",
            "HTTP 403".to_string(),
        );
        assert!(diag_403.missing_permission.is_some());
    }

    #[test]
    fn response_too_large_diagnosis_reports_host_answered_and_size_cap() {
        let outcome = ConnectorLiveTestOutcome {
            ok: false,
            connector: "netskope".into(),
            display_name: "Netskope".into(),
            kind: "collector".into(),
            source_type: "netskope_page".into(),
            latency_ms: 420,
            target_host: Some("acme.goskope.com".into()),
            reached_host: true,
            auth_accepted: false,
            http_status: None,
            request_summary: Some("GET /api/v2/events/dataexport/events/page".into()),
            raw_events: Vec::new(),
            total_fetched_on_page: 0,
            page_truncated: false,
            window_secs: None,
            newest_event_at: None,
            oldest_event_at: None,
            error_kind: Some(ConnectorTestErrorKind::ResponseTooLarge),
            error: Some("response body exceeds 33554432 bytes".into()),
        };
        let checks = build_checks(&outcome, &Map::new(), 0, 0, true, Utc::now());
        assert_eq!(checks[0].status, "passed");
        assert_eq!(checks[1].status, "failed");
        assert!(checks[1].detail.contains("32 MiB"));

        let diag = build_diagnosis("netskope", "Netskope", &outcome, &Map::new());
        assert!(diag.headline.contains("32 MiB"));
        assert!(diag.headline.contains("acme.goskope.com"));
    }

    #[test]
    fn request_debug_redacts_inline_credentials() {
        let req = TestConnectorFeedRequest {
            feed_id: None,
            connector: Some("okta_system_log".into()),
            config: Some(Map::from_iter([("OKTA_DOMAIN".into(), json!("acme.okta.com"))])),
            credential_id: None,
            credentials: Some(HashMap::from([("API_TOKEN".into(), "SUPER_SECRET_SSWS_TOKEN".into())])),
            max_samples: Some(25),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("SUPER_SECRET_SSWS_TOKEN"));
        assert!(dbg.contains("has_inline_credentials: true"));
    }

    #[test]
    fn sliding_rate_limiter_enforces_ten_per_minute() {
        let limiter = SlidingRateLimiter::new();
        let key = Uuid::new_v4();
        let t0 = Instant::now();
        for _ in 0..RATE_LIMIT_MAX_REQUESTS {
            assert!(limiter.check_and_record(key, t0));
        }
        assert!(!limiter.check_and_record(key, t0));
        assert!(limiter.check_and_record(key, t0 + RATE_LIMIT_WINDOW + Duration::from_secs(1)));
    }

    #[test]
    fn extract_ocsf_field_mappings_uses_canonical_ocsf_paths_only() {
        let raw = json!({
            "eventType": "user.authentication.sso",
            "actor": { "alternateId": "dana@acme.com" },
            "client": {
                "ipAddress": "203.0.113.42",
                "geographicalContext": { "country": "Portugal" }
            },
            "outcome": { "result": "FAILURE" }
        });
        let parsed = json!({
            "class_uid": 3002,
            "class_name": "Authentication",
            "activity_name": "Logon",
            "status": "Failure",
            "user": { "email_addr": "dana@acme.com", "name": "dana@acme.com" },
            "src_endpoint": {
                "ip": "203.0.113.42",
                "location": { "country": "Portugal" }
            },
            "api": { "operation": "user.authentication.sso" }
        });

        let mappings = extract_ocsf_field_mappings("okta_system_log", &raw, &parsed);
        assert!(mappings.iter().any(|m| {
            m.source_field == "actor.alternateId"
                && m.nano_field == "user.email_addr"
                && m.value == "dana@acme.com"
        }));
        assert!(mappings.iter().any(|m| {
            m.source_field == "client.ipAddress"
                && m.nano_field == "src_endpoint.ip"
                && m.value == "203.0.113.42"
        }));
        assert!(mappings.iter().any(|m| {
            m.source_field == "outcome.result"
                && m.nano_field == "status"
                && m.value == "Failure"
        }));
        // Never emit legacy UDM paths.
        assert!(mappings.iter().all(|m| !matches!(m.nano_field.as_str(), "src_ip" | "dest_ip" | "event.action")));
    }

    #[test]
    fn vendor_diagnoses_cover_okta_gws_slack_entra_github_cloudflare_crowdstrike() {
        let base_outcome = |connector: &str, status: Option<u16>, kind: ConnectorTestErrorKind, err: &str| {
            ConnectorLiveTestOutcome {
                ok: false,
                connector: connector.to_string(),
                display_name: connector.to_string(),
                kind: "collector".to_string(),
                source_type: connector.to_string(),
                latency_ms: 180,
                target_host: Some("acme.okta.com".to_string()),
                reached_host: status.is_some(),
                auth_accepted: false,
                http_status: status,
                request_summary: Some("GET /api/v1/logs".to_string()),
                raw_events: Vec::new(),
                total_fetched_on_page: 0,
                page_truncated: false,
                window_secs: None,
                newest_event_at: None,
                oldest_event_at: None,
                error_kind: Some(kind),
                error: Some(err.to_string()),
            }
        };
        let cfg = Map::from_iter([("OKTA_DOMAIN".into(), json!("acme.okta.com"))]);

        let okta_403 = build_diagnosis(
            "okta_system_log",
            "Okta System Log",
            &base_outcome("okta_system_log", Some(403), ConnectorTestErrorKind::Auth, "missing scope"),
            &cfg,
        );
        assert_eq!(okta_403.missing_permission.as_deref(), Some("okta.logs.read"));
        assert!(!okta_403.fix_steps.is_empty());

        let gws_403 = build_diagnosis(
            "google_workspace",
            "Google Workspace",
            &base_outcome("google_workspace", Some(403), ConnectorTestErrorKind::Auth, "unauthorized_client"),
            &Map::new(),
        );
        assert_eq!(
            gws_403.missing_permission.as_deref(),
            Some("https://www.googleapis.com/auth/admin.reports.audit.readonly")
        );

        let slack_scope = build_diagnosis(
            "slack",
            "Slack",
            &base_outcome("slack", Some(200), ConnectorTestErrorKind::Auth, "Slack returned an error: missing_scope"),
            &Map::new(),
        );
        assert_eq!(slack_scope.missing_permission.as_deref(), Some("admin"));

        let entra_403 = build_diagnosis(
            "entra_directory",
            "Microsoft Entra ID",
            &base_outcome("entra_directory", Some(403), ConnectorTestErrorKind::Auth, "Authorization_RequestDenied"),
            &Map::new(),
        );
        assert!(entra_403.missing_permission.as_deref().unwrap_or_default().contains("User.Read.All"));

        let gh_403 = build_diagnosis(
            "github",
            "GitHub",
            &base_outcome("github", Some(403), ConnectorTestErrorKind::Auth, "forbidden"),
            &Map::new(),
        );
        assert_eq!(gh_403.missing_permission.as_deref(), Some("read:audit_log"));

        let cf_403 = build_diagnosis(
            "cloudflare",
            "Cloudflare",
            &base_outcome("cloudflare", Some(403), ConnectorTestErrorKind::Auth, "forbidden"),
            &Map::new(),
        );
        assert_eq!(cf_403.missing_permission.as_deref(), Some("Account.Audit Logs:Read"));

        let cs_403 = build_diagnosis(
            "crowdstrike",
            "CrowdStrike",
            &base_outcome("crowdstrike", Some(403), ConnectorTestErrorKind::Auth, "forbidden"),
            &Map::new(),
        );
        assert_eq!(cs_403.missing_permission.as_deref(), Some("Event streams:Read"));
    }

    #[test]
    fn build_checks_and_volume_estimate_produce_expected_summary() {
        let now = Utc.with_ymd_and_hms(2026, 12, 25, 18, 0, 0).unwrap();
        let outcome = ConnectorLiveTestOutcome {
            ok: true,
            connector: "okta_system_log".into(),
            display_name: "Okta System Log".into(),
            kind: "collector".into(),
            source_type: "okta".into(),
            latency_ms: 145,
            target_host: Some("acme.okta.com".into()),
            reached_host: true,
            auth_accepted: true,
            http_status: Some(200),
            request_summary: Some("GET /api/v1/logs".into()),
            raw_events: vec![json!({"eventType": "user.session.start", "actor": {"alternateId": "a@b.com"}}); 50],
            total_fetched_on_page: 175,
            page_truncated: false,
            window_secs: Some(3600),
            newest_event_at: Some(now - chrono::Duration::seconds(40)),
            oldest_event_at: Some(now - chrono::Duration::seconds(3500)),
            error_kind: None,
            error: None,
        };
        let checks = build_checks(&outcome, &Map::new(), 50, 50, true, now);
        assert_eq!(checks.len(), 4);
        assert!(checks.iter().all(|c| c.status == "passed"));
        assert_eq!(checks[2].detail, "Newest is 40 seconds old");
        assert_eq!(checks[3].title, "All 50 events parsed");

        // 175 events observed across 3460s (40s..3500s) -> round(175 / 3460 * 86400) = 4370/day.
        let (epd, bpd) = estimate_daily_volume(&outcome);
        assert_eq!(epd, Some(4370));
        assert!(bpd.unwrap_or(0) > 4370);

        // When fewer than 100 events fit in a full 1-hour window, extrapolate across the full window.
        let mut quiet = outcome.clone();
        quiet.total_fetched_on_page = 50;
        let (epd_quiet, _) = estimate_daily_volume(&quiet);
        assert_eq!(epd_quiet, Some(1200));
    }

    #[test]
    fn every_bundled_collector_resolves_builtin_ocsf_parser_vrl() {
        let builtin_dirs = super::super::parsers_forge::resolve_builtin_parsers_dirs();
        for spec in first_party::SPECS {
            if spec.parsers.is_empty() {
                continue;
            }
            let found = spec.parsers.iter().find_map(|name| {
                super::super::parsers_forge::resolve_existing_parser_yaml_in_dirs(
                    name,
                    "default",
                    &[],
                    &builtin_dirs,
                )
                .and_then(|yaml| extract_parser_vrl_from_yaml(&yaml))
            });
            assert!(
                found.is_some(),
                "bundled collector `{}` must resolve a built-in OCSF parser_vrl from deploy/parsers-ocsf/",
                spec.slug
            );
        }
    }

    #[tokio::test]
    async fn real_okta_ocsf_parser_parses_unwrapped_raw_event_into_ocsf_mappings() {
        let builtin_dirs = super::super::parsers_forge::resolve_builtin_parsers_dirs();
        let yaml = super::super::parsers_forge::resolve_existing_parser_yaml_in_dirs(
            "okta_ocsf",
            "default",
            &[],
            &builtin_dirs,
        )
        .expect("deploy/parsers-ocsf/okta/parser.yaml must exist");
        let vrl = extract_parser_vrl_from_yaml(&yaml).expect("okta_ocsf parser_vrl");

        let raw = json!({
            "uuid": "evt-001",
            "published": "2026-12-25T17:59:00Z",
            "eventType": "user.authentication.sso",
            "displayMessage": "User single sign on to app",
            "severity": "INFO",
            "actor": {
                "id": "00u123",
                "alternateId": "dana@acme.com",
                "displayName": "Dana Example"
            },
            "client": {
                "ipAddress": "203.0.113.42",
                "userAgent": { "rawUserAgent": "Mozilla/5.0" },
                "geographicalContext": { "country": "Portugal" }
            },
            "outcome": { "result": "FAILURE", "reason": "INVALID_CREDENTIALS" }
        });
        // Matches `run_vrl_chain_batch_inner`: one `{"message": raw_sample}` wrap, NEVER double-wrapped.
        nanosiem_parsers::parsers::test_sandbox::permit_in_process_for_test_harness();
        let validator = nanosiem_parsers::parsers::VrlValidator::new();
        let envelope = json!({ "message": raw.to_string() }).to_string();
        let results = validator
            .test_vrl_batch(&vrl, &[envelope])
            .await
            .expect("VRL batch execution");
        assert_eq!(results.len(), 1);
        assert!(
            results[0].success,
            "okta_ocsf parse failed: {:?}",
            results[0].error
        );
        let parsed = results[0].output.as_ref().expect("parsed OCSF JSON");
        assert_eq!(parsed["class_uid"], 3002);
        assert_eq!(parsed["status"], "Failure");
        assert!(detect_ocsf_base_event_parse_error(parsed).is_none());

        let mappings = extract_ocsf_field_mappings("okta_system_log", &raw, parsed);
        assert!(
            mappings.iter().any(|m| {
                m.source_field == "client.ipAddress"
                    && m.nano_field == "src_endpoint.ip"
                    && m.value == "203.0.113.42"
            }),
            "expected src_endpoint.ip mapping, got: {mappings:?}"
        );
        assert!(
            mappings.iter().any(|m| {
                m.source_field == "outcome.result"
                    && m.nano_field == "status"
                    && m.value == "Failure"
            }),
            "expected status mapping, got: {mappings:?}"
        );
    }
}
