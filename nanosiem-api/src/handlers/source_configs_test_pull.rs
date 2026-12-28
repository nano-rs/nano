// SPDX-License-Identifier: AGPL-3.0-or-later

//! Non-destructive connection test & live sample peek endpoint for Cloud Pull
//! source configurations (`POST /api/source-configurations/test-pull`).
//!
//! Hardened against SSRF, credential exfiltration, internal port scanning,
//! cross-provider credential abuse, and probe flooding:
//! - Requires `source_configs:create` or `source_configs:edit`.
//! - Any stored `credential_id` reference additionally requires `credentials:use`
//!   and verifies the credential's `provider` matches `config_type`.
//! - Saved-config tests (`source_config_id`) load connection settings directly
//!   from Postgres so callers cannot redirect a saved credential to another host.
//! - Ad-hoc draft tests using a saved `credential_id` lock AWS/GCP to official
//!   cloud hosts (unless `credentials:edit` is held) and require `credentials:edit`
//!   for arbitrary Kafka hosts so a stored credential can never be exfiltrated to
//!   an attacker-controlled server.
//! - Hard-caps payload sizes (`16 KiB` config, `64 KiB` inline creds), enforces
//!   per-principal rate limiting (`10 req / 60s`), `15s` timeout, and emits an
//!   audit trail on every test invocation (zero secrets logged).

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::{extract::State, Extension, Json};
use nano_connector::cloud_pull::peek::{
    CloudPullPeekOutcome, CloudPullPeekRequest, DEFAULT_PEEK_SAMPLES, MAX_PEEK_SAMPLES,
    peek_cloud_pull, sanitize_peek_error,
};
use nanosiem_core::audit::{AuditEvent, AuditSource, ClientContext};
use nanosiem_core::auth::permissions;
use nanosiem_parsers::parsers::CredentialRepository;
use nanosiem_parsers::source_configs::repository::{
    SourceConfigRepository, SourceConfigRepositoryError,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::{AuditExt, SOURCE_CONFIGS_CREATE, SOURCE_CONFIGS_EDIT};
use crate::error::ApiError;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Maximum wall-clock duration allowed for a single `test-pull` request.
const TEST_PULL_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum serialized byte size of `connection_config` (`16 KiB`).
const MAX_CONNECTION_CONFIG_BYTES: usize = 16 * 1024;
/// Maximum serialized byte size of `inline_credential` (`64 KiB`).
const MAX_INLINE_CREDENTIAL_BYTES: usize = 64 * 1024;
/// Per-principal sliding-window rate limit: 10 requests per 60 seconds.
const RATE_LIMIT_MAX_REQUESTS: usize = 10;
const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_TRACKED_KEYS: usize = 2048;

const SOURCE_CONFIG_PULL_TESTED: &str = "source_config.pull_tested";

/// Map a pull `config_type` to the expected `cloud_credentials.provider` value.
pub(crate) fn expected_credential_provider(config_type: &str) -> Option<&'static str> {
    match config_type.trim().to_ascii_lowercase().as_str() {
        "aws_sqs" | "aws_s3" | "crowdstrike_fdr" => Some("aws_s3"),
        "gcp_pubsub" => Some("gcp_pubsub"),
        "azure_event_hubs" => Some("azure_event_hubs"),
        "kafka" => Some("kafka"),
        _ => None,
    }
}

fn non_empty_str_field(creds: &serde_json::Value, key: &str) -> bool {
    creds
        .get(key)
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn non_empty_str_or_obj_field(creds: &serde_json::Value, key: &str) -> bool {
    match creds.get(key) {
        Some(serde_json::Value::String(s)) => !s.trim().is_empty(),
        Some(serde_json::Value::Object(map)) => !map.is_empty(),
        _ => false,
    }
}

fn is_aws_pull_config_type(config_type: &str) -> bool {
    matches!(
        config_type.trim().to_ascii_lowercase().as_str(),
        "aws_sqs" | "aws_s3" | "crowdstrike_fdr"
    )
}

/// Returns `true` iff `resolved_creds` carries actual explicit static credential secret material
/// for `config_type` (rather than merely being a non-empty JSON object like `{"external_id":"x"}`).
///
/// - AWS (`aws_sqs`, `aws_s3`, `crowdstrike_fdr`): requires BOTH non-empty `access_key_id` AND `secret_access_key`.
/// - GCP (`gcp_pubsub`): requires non-empty `service_account_json` / `credentials_json` or inline `private_key` / `refresh_token`.
/// - Azure (`azure_event_hubs`): requires non-empty `connection_string`, `client_secret`, `sasl_password`, or `password`.
/// - Kafka (`kafka`): no host ambient cloud IAM role exists; checks explicit SASL/TLS secret fields or returns `true`.
pub(crate) fn has_explicit_static_credentials(
    config_type: &str,
    resolved_creds: Option<&serde_json::Value>,
) -> bool {
    let Some(creds) = resolved_creds else {
        return false;
    };
    match config_type.trim().to_ascii_lowercase().as_str() {
        "aws_sqs" | "aws_s3" | "crowdstrike_fdr" => {
            non_empty_str_field(creds, "access_key_id")
                && non_empty_str_field(creds, "secret_access_key")
        }
        "gcp_pubsub" => {
            non_empty_str_or_obj_field(creds, "service_account_json")
                || non_empty_str_or_obj_field(creds, "credentials_json")
                || non_empty_str_field(creds, "private_key")
                || non_empty_str_field(creds, "refresh_token")
        }
        "azure_event_hubs" => {
            non_empty_str_field(creds, "connection_string")
                || non_empty_str_field(creds, "client_secret")
                || non_empty_str_field(creds, "sasl_password")
                || non_empty_str_field(creds, "password")
        }
        "kafka" => {
            non_empty_str_field(creds, "sasl_password")
                || non_empty_str_field(creds, "password")
                || non_empty_str_field(creds, "ssl_client_key")
                || non_empty_str_field(creds, "client_key")
        }
        _ => false,
    }
}

/// Returns `true` when `config_type` would fall back to the host's ambient cloud identity
/// (AWS IRSA/ECS/IMDS, GCP ADC/Metadata, Azure Managed Identity) because no explicit static
/// credential secret was supplied (C2/C3).
pub(crate) fn uses_ambient_cloud_identity(
    config_type: &str,
    resolved_creds: Option<&serde_json::Value>,
) -> bool {
    match config_type.trim().to_ascii_lowercase().as_str() {
        "aws_sqs" | "aws_s3" | "crowdstrike_fdr" | "gcp_pubsub" | "azure_event_hubs" => {
            !has_explicit_static_credentials(config_type, resolved_creds)
        }
        _ => false,
    }
}

/// Returns `true` only when the operator explicitly opted into ambient IAM for `test-pull`
/// via `NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true` (defaults to `false`).
fn allow_ambient_iam_for_test_pull() -> bool {
    std::env::var("NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM")
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Enforce C2/C3 ambient-IAM guardrails for `test-pull`:
/// - Returns `Ok(uses_ambient_identity)` so callers can force `restrict_to_official_endpoints = true`.
/// - For AWS pull types without explicit static keys (`uses_ambient_identity == true`), rejects
///   caller-supplied `assume_role_arn` (and host ambient IAM probes) unless `allow_ambient_iam == true`.
pub(crate) fn enforce_test_pull_ambient_policy(
    config_type: &str,
    resolved_creds: Option<&serde_json::Value>,
    allow_ambient_iam: bool,
) -> Result<bool, ApiError> {
    let uses_ambient = uses_ambient_cloud_identity(config_type, resolved_creds);
    if is_aws_pull_config_type(config_type) && uses_ambient && !allow_ambient_iam {
        let has_assume_role = resolved_creds
            .is_some_and(|c| non_empty_str_field(c, "assume_role_arn"));
        if has_assume_role {
            return Err(ApiError::Forbidden(
                "Caller-supplied assume_role_arn with host ambient AWS IAM identity is blocked for test-pull (provide explicit access_key_id and secret_access_key, or set NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true)"
                    .to_string(),
            ));
        }
    }
    Ok(uses_ambient)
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
            // Evict expired entries to keep memory strictly bounded.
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

/// Request body for `POST /api/source-configurations/test-pull`.
///
/// Supports two modes:
/// 1. Saved-config test: pass `source_config_id` (`srccfg_...` or UUID). The
///    handler loads `config_type`, `connection_config`, and `credential_id`
///    directly from PostgreSQL so callers cannot redirect a saved credential
///    to an arbitrary endpoint.
/// 2. Unsaved draft test (inline setup): pass `config_type`, `connection_config`,
///    and optionally either `credential_id` OR `inline_credential`.
#[derive(Deserialize, ToSchema)]
pub struct TestPullRequest {
    #[serde(default, with = "nanosiem_core::typeid::source_config::opt")]
    #[schema(value_type = Option<String>)]
    pub source_config_id: Option<Uuid>,
    #[serde(default)]
    pub config_type: Option<String>,
    #[serde(default)]
    pub connection_config: Option<serde_json::Value>,
    #[serde(default, with = "nanosiem_core::typeid::cloud_credential::opt")]
    #[schema(value_type = Option<String>)]
    pub credential_id: Option<Uuid>,
    /// Unsaved inline credentials JSON (never stored, logged, or echoed back).
    #[serde(default)]
    pub inline_credential: Option<serde_json::Value>,
    /// Maximum number of raw sample events to peek (1..=12, default 8).
    #[serde(default)]
    pub max_samples: Option<usize>,
}

impl fmt::Debug for TestPullRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestPullRequest")
            .field("source_config_id", &self.source_config_id)
            .field("config_type", &self.config_type)
            .field("has_connection_config", &self.connection_config.is_some())
            .field("credential_id", &self.credential_id)
            .field("has_inline_credential", &self.inline_credential.is_some())
            .field("max_samples", &self.max_samples)
            .finish()
    }
}

/// Response returned by `POST /api/source-configurations/test-pull`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TestPullResponse {
    pub ok: bool,
    pub latency_ms: u64,
    pub provider: String,
    pub summary: String,
    pub samples: Vec<String>,
    pub messages_inspected: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl From<CloudPullPeekOutcome> for TestPullResponse {
    fn from(o: CloudPullPeekOutcome) -> Self {
        Self {
            ok: o.ok,
            latency_ms: o.latency_ms,
            provider: o.provider,
            summary: o.summary,
            samples: o.samples,
            messages_inspected: o.messages_inspected,
            error: o.error,
            hint: o.hint,
        }
    }
}

/// Enforce RBAC for `POST /api/source-configurations/test-pull`.
///
/// - Caller MUST hold `source_configs:create` or `source_configs:edit`.
/// - Whenever a stored `credential_id` is referenced, caller MUST ALSO hold
///   `credentials:use`.
/// - In ad-hoc draft mode (`is_saved_config == false`), binding a stored
///   `credential_id` for arbitrary-host protocols (`kafka`) OR without
///   `source_configs:create` additionally requires `credentials:edit` so a
///   saved credential can never be redirected to an attacker-controlled server.
pub(crate) fn authorize_test_pull(
    auth: &AuthContext,
    uses_saved_credential: bool,
    is_saved_config: bool,
    config_type: Option<&str>,
) -> Result<(), ApiError> {
    if !auth.has_permission(SOURCE_CONFIGS_CREATE) && !auth.has_permission(SOURCE_CONFIGS_EDIT) {
        return Err(ApiError::Forbidden(
            "Requires source_configs:create or source_configs:edit permission".to_string(),
        ));
    }

    if uses_saved_credential {
        ensure_permission(auth, permissions::CREDENTIALS_USE)?;
        let is_arbitrary_host_kafka = config_type
            .map(|t| t.trim().eq_ignore_ascii_case("kafka"))
            .unwrap_or(false);
        if !is_saved_config
            && (!auth.has_permission(SOURCE_CONFIGS_CREATE) || is_arbitrary_host_kafka)
        {
            ensure_permission(auth, permissions::CREDENTIALS_EDIT)?;
        }
    }

    Ok(())
}

/// Test a Cloud Pull connection and non-destructively peek live sample events.
///
/// Connects directly using Nano's pure-Rust pull clients (AWS SQS, AWS S3 + SQS,
/// CrowdStrike FDR, GCP Pub/Sub, Azure Event Hubs, Kafka), enforces full egress
/// SSRF & credential-exfiltration protections, and NEVER deletes SQS/S3 messages,
/// acknowledges Pub/Sub messages, or commits Kafka/Event Hubs offsets.
#[utoipa::path(
    post,
    path = "/api/source-configurations/test-pull",
    tag = "source_configs",
    request_body = TestPullRequest,
    responses(
        (status = 200, description = "Connectivity test and live sample peek result", body = TestPullResponse),
        (status = 400, description = "Invalid request parameters"),
        (status = 403, description = "Requires source_configs:create or source_configs:edit (plus credentials:use when referencing a saved credential)"),
        (status = 404, description = "Saved source configuration or credential not found"),
        (status = 429, description = "Rate limit exceeded (max 10 tests per minute)"),
    ),
    security(("api_key" = []))
)]
pub async fn test_pull_source_config(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<TestPullRequest>,
) -> Result<Json<TestPullResponse>, ApiError> {
    // Rate-limit by principal (user ID or API key ID) before doing any DB or network work.
    let rate_key = auth.api_key_id.unwrap_or_else(|| auth.user_id());
    if !rate_limiter().check_and_record(rate_key, Instant::now()) {
        return Err(ApiError::TooManyRequests(
            "Too many connection tests — please wait a minute before testing again".to_string(),
        ));
    }

    let max_samples = request
        .max_samples
        .unwrap_or(DEFAULT_PEEK_SAMPLES)
        .clamp(1, MAX_PEEK_SAMPLES);

    let is_saved_config = request.source_config_id.is_some();
    let (config_type, connection_config, credential_id, inline_credential) =
        if let Some(saved_id) = request.source_config_id {
            authorize_test_pull(&auth, false, true, None)?;
            let repo = SourceConfigRepository::new(state.pool.clone());
            let saved = repo.get(saved_id).await.map_err(|err| match err {
                SourceConfigRepositoryError::NotFound(_) => {
                    ApiError::NotFound("Source configuration not found".to_string())
                }
                other => ApiError::DatabaseError(other.to_string()),
            })?;

            authorize_test_pull(
                &auth,
                saved.credential_id.is_some(),
                true,
                Some(&saved.config_type),
            )?;

            (
                saved.config_type,
                saved.connection_config,
                saved.credential_id,
                None,
            )
        } else {
            if request.credential_id.is_some() && request.inline_credential.is_some() {
                return Err(ApiError::BadRequest(
                    "Provide either credential_id or inline_credential, not both".to_string(),
                ));
            }

            let config_type = request
                .config_type
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ApiError::BadRequest(
                        "config_type is required when source_config_id is not set".to_string(),
                    )
                })?
                .to_string();

            if expected_credential_provider(&config_type).is_none() {
                return Err(ApiError::BadRequest(format!(
                    "Unsupported pull config_type `{config_type}`"
                )));
            }

            authorize_test_pull(
                &auth,
                request.credential_id.is_some(),
                false,
                Some(&config_type),
            )?;

            let connection_config = request.connection_config.ok_or_else(|| {
                ApiError::BadRequest(
                    "connection_config is required when source_config_id is not set".to_string(),
                )
            })?;
            if !connection_config.is_object() {
                return Err(ApiError::BadRequest(
                    "connection_config must be a JSON object".to_string(),
                ));
            }
            if serde_json::to_vec(&connection_config)
                .map(|b| b.len() > MAX_CONNECTION_CONFIG_BYTES)
                .unwrap_or(true)
            {
                return Err(ApiError::BadRequest(
                    "connection_config exceeds maximum size (16 KiB)".to_string(),
                ));
            }
            if let Some(ref ic) = request.inline_credential {
                if !ic.is_object() {
                    return Err(ApiError::BadRequest(
                        "inline_credential must be a JSON object".to_string(),
                    ));
                }
                if serde_json::to_vec(ic)
                    .map(|b| b.len() > MAX_INLINE_CREDENTIAL_BYTES)
                    .unwrap_or(true)
                {
                    return Err(ApiError::BadRequest(
                        "inline_credential exceeds maximum size (64 KiB)".to_string(),
                    ));
                }
            }

            (
                config_type,
                connection_config,
                request.credential_id,
                request.inline_credential,
            )
        };

    // Resolve credential material (vault decryption OR unsaved inline object).
    let expected_provider = expected_credential_provider(&config_type);
    let resolved_creds: Option<serde_json::Value> = if let Some(cid) = credential_id {
        let cred_repo = CredentialRepository::with_crypto(
            state.pool.clone(),
            (*state.encryption_service).clone(),
        );
        let meta = match cred_repo.get(cid).await {
            Ok(m) => m,
            Err(nanosiem_parsers::parsers::CredentialRepositoryError::NotFound(_)) => {
                return Err(ApiError::NotFound("Cloud credential not found".to_string()));
            }
            Err(err) => {
                return Err(ApiError::DatabaseError(sanitize_peek_error(
                    &err.to_string(),
                )));
            }
        };
        if let Some(exp) = expected_provider {
            if !meta.provider.eq_ignore_ascii_case(exp) {
                return Err(ApiError::BadRequest(format!(
                    "Credential provider `{}` does not match pull source `{}` (expected `{exp}`)",
                    meta.provider, config_type
                )));
            }
        }
        match cred_repo.get_decrypted(cid).await {
            Ok(v) => Some(v),
            Err(nanosiem_parsers::parsers::CredentialRepositoryError::NotFound(_)) => {
                return Err(ApiError::NotFound("Cloud credential not found".to_string()));
            }
            Err(err) => {
                let safe = sanitize_peek_error(&err.to_string());
                return Err(ApiError::InternalError(format!(
                    "Failed to decrypt credential: {safe}"
                )));
            }
        }
    } else {
        inline_credential.filter(|v| v.as_object().is_some_and(|m| !m.is_empty()))
    };

    let started = Instant::now();
    let provider_label = config_type.trim().to_ascii_lowercase();

    // C2/C3: Determine ambient cloud identity from actual explicit static secrets (NOT merely
    // `resolved_creds.is_some()`, which `{"external_id":"x"}` bypassed!). Force official cloud
    // endpoints whenever using a saved credential in ad-hoc mode (without `credentials:edit`) OR
    // whenever falling back to host ambient cloud identity, and forbid caller-supplied
    // `assume_role_arn` in ambient mode unless `NANO_CLOUD_PULL_ALLOW_AMBIENT_IAM=true`.
    let uses_ambient_identity = enforce_test_pull_ambient_policy(
        &config_type,
        resolved_creds.as_ref(),
        allow_ambient_iam_for_test_pull(),
    )?;
    let restrict_to_official_endpoints = (!is_saved_config
        && credential_id.is_some()
        && !auth.has_permission(permissions::CREDENTIALS_EDIT))
        || uses_ambient_identity;

    let peek_req = CloudPullPeekRequest {
        config_type,
        connection_config,
        credentials: resolved_creds,
        max_samples,
        restrict_to_official_endpoints,
        // Strictly disabled on the HTTP API so SSRF protections can never be bypassed.
        allow_loopback_for_tests: false,
    };

    let response = match tokio::time::timeout(TEST_PULL_TIMEOUT, peek_cloud_pull(peek_req)).await {
        Ok(outcome) => TestPullResponse::from(outcome),
        Err(_) => TestPullResponse {
            ok: false,
            latency_ms: started.elapsed().as_millis() as u64,
            provider: provider_label.clone(),
            summary: "Connection test timed out".to_string(),
            samples: Vec::new(),
            messages_inspected: 0,
            error: Some(format!(
                "Timed out after {} seconds waiting for response",
                TEST_PULL_TIMEOUT.as_secs()
            )),
            hint: Some(
                "Check outbound network access, security groups / firewall rules, VPC routing, and TLS settings."
                    .to_string(),
            ),
        },
    };

    // Emit structured security audit event (never records secrets or raw log payloads).
    state.emit_audit(
        AuditEvent::builder(AuditSource::SourceConfig, SOURCE_CONFIG_PULL_TESTED)
            .actor(Some(auth.user_id()), None)
            .api_key(auth.api_key_id, auth.api_key_name.clone())
            .resource("source_config", request.source_config_id, Some(provider_label.clone()))
            .client_context(&client)
            .details(serde_json::json!({
                "config_type": provider_label,
                "mode": if is_saved_config { "saved" } else { "draft" },
                "uses_saved_credential": credential_id.is_some(),
                "ok": response.ok,
                "latency_ms": response.latency_ms,
                "samples_count": response.samples.len(),
            }))
            .build(),
    );

    Ok(Json(response))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::TokenClaims;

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
    fn authorize_test_pull_rejects_viewer_without_create_or_edit() {
        let auth = auth_with(&["source_configs:view", "credentials:use"]);
        assert!(matches!(
            authorize_test_pull(&auth, false, true, Some("aws_sqs")),
            Err(ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn authorize_test_pull_requires_credentials_use_when_credential_referenced() {
        let auth = auth_with(&["source_configs:create"]);
        assert!(authorize_test_pull(&auth, false, false, Some("aws_sqs")).is_ok());
        assert!(matches!(
            authorize_test_pull(&auth, true, false, Some("aws_sqs")),
            Err(ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn authorize_test_pull_requires_credentials_edit_for_adhoc_saved_cred_on_kafka_or_without_create() {
        let create_and_use = auth_with(&["source_configs:create", "credentials:use"]);
        // Allowed for official-host-locked AWS SQS draft.
        assert!(authorize_test_pull(&create_and_use, true, false, Some("aws_sqs")).is_ok());
        // Denied for arbitrary-host Kafka draft with a saved credential unless caller holds credentials:edit.
        assert!(matches!(
            authorize_test_pull(&create_and_use, true, false, Some("kafka")),
            Err(ApiError::Forbidden(_))
        ));

        let edit_only = auth_with(&["source_configs:edit", "credentials:use"]);
        // Allowed for saved config (cannot redirect host).
        assert!(authorize_test_pull(&edit_only, true, true, Some("kafka")).is_ok());
        // Denied for ad-hoc draft with saved credential unless caller also has credentials:edit.
        assert!(matches!(
            authorize_test_pull(&edit_only, true, false, Some("aws_sqs")),
            Err(ApiError::Forbidden(_))
        ));

        let with_cred_edit =
            auth_with(&["source_configs:edit", "credentials:use", "credentials:edit"]);
        assert!(authorize_test_pull(&with_cred_edit, true, false, Some("kafka")).is_ok());
    }

    #[test]
    fn expected_credential_provider_maps_only_pull_types() {
        assert_eq!(expected_credential_provider("aws_sqs"), Some("aws_s3"));
        assert_eq!(expected_credential_provider("aws_s3"), Some("aws_s3"));
        assert_eq!(expected_credential_provider("crowdstrike_fdr"), Some("aws_s3"));
        assert_eq!(expected_credential_provider("gcp_pubsub"), Some("gcp_pubsub"));
        assert_eq!(expected_credential_provider("azure_event_hubs"), Some("azure_event_hubs"));
        assert_eq!(expected_credential_provider("kafka"), Some("kafka"));
        assert_eq!(expected_credential_provider("http"), None);
        assert_eq!(expected_credential_provider("vector"), None);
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
        // After window elapses, requests are permitted again.
        assert!(limiter.check_and_record(key, t0 + RATE_LIMIT_WINDOW + Duration::from_secs(1)));
    }

    #[test]
    fn debug_redacts_inline_credential() {
        let req = TestPullRequest {
            source_config_id: None,
            config_type: Some("aws_sqs".into()),
            connection_config: Some(serde_json::json!({"queue_url": "https://sqs.us-east-1.amazonaws.com/1/q"})),
            credential_id: None,
            inline_credential: Some(serde_json::json!({"secret_access_key": "SUPER_SECRET_VALUE"})),
            max_samples: Some(5),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("SUPER_SECRET_VALUE"));
        assert!(dbg.contains("has_inline_credential: true"));
    }

    #[test]
    fn c2_c3_uses_ambient_identity_detects_missing_static_secrets_and_blocks_assume_role() {
        // Non-empty inline credential without AWS static keys (`{"external_id":"x"}`) MUST
        // be classified as ambient identity -> forces `restrict_to_official_endpoints = true`!
        let ext_only = serde_json::json!({ "external_id": "x" });
        assert!(uses_ambient_cloud_identity("aws_s3", Some(&ext_only)));
        assert!(uses_ambient_cloud_identity("aws_sqs", Some(&ext_only)));
        assert!(uses_ambient_cloud_identity("crowdstrike_fdr", Some(&ext_only)));
        assert_eq!(
            enforce_test_pull_ambient_policy("aws_s3", Some(&ext_only), false).unwrap(),
            true
        );

        // Half-filled AWS static keys are still ambient.
        let half_aws = serde_json::json!({ "access_key_id": "AKIAEXAMPLE" });
        assert!(uses_ambient_cloud_identity("aws_s3", Some(&half_aws)));

        // Complete static AWS keys are NOT ambient.
        let full_aws = serde_json::json!({
            "access_key_id": "AKIAEXAMPLE",
            "secret_access_key": "secret-key"
        });
        assert!(!uses_ambient_cloud_identity("aws_s3", Some(&full_aws)));
        assert_eq!(
            enforce_test_pull_ambient_policy("aws_s3", Some(&full_aws), false).unwrap(),
            false
        );

        // Caller-supplied `assume_role_arn` without static keys is FORBIDDEN unless opted in!
        let ambient_role = serde_json::json!({
            "assume_role_arn": "arn:aws:iam::123456789012:role/Admin",
            "external_id": "x"
        });
        assert!(matches!(
            enforce_test_pull_ambient_policy("aws_s3", Some(&ambient_role), false),
            Err(ApiError::Forbidden(_))
        ));
        // Even with explicit opt-in (`allow_ambient_iam = true`), still returns `true` so
        // `restrict_to_official_endpoints = true` remains enforced!
        assert_eq!(
            enforce_test_pull_ambient_policy("aws_s3", Some(&ambient_role), true).unwrap(),
            true
        );

        // GCP & Azure explicit static secret detection
        assert!(uses_ambient_cloud_identity("gcp_pubsub", Some(&serde_json::json!({ "project": "p" }))));
        assert!(!uses_ambient_cloud_identity(
            "gcp_pubsub",
            Some(&serde_json::json!({ "service_account_json": "{\"type\":\"service_account\"}" }))
        ));
        assert!(uses_ambient_cloud_identity("azure_event_hubs", Some(&serde_json::json!({ "tenant_id": "t" }))));
        assert!(!uses_ambient_cloud_identity(
            "azure_event_hubs",
            Some(&serde_json::json!({ "connection_string": "Endpoint=sb://x/" }))
        ));
        assert!(!uses_ambient_cloud_identity(
            "azure_event_hubs",
            Some(&serde_json::json!({ "client_secret": "s" }))
        ));
    }
}
