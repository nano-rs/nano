// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-4907: named, revocable per-source ingest tokens (ported from main's
//! open-core NAN-3770 / NAN-3806 / NAN-3933 handlers, single-tenant).
//!
//! - GET  /api/internal/otlp-auth                     - nginx auth_request for OTLP (credential, not session)
//! - GET  /api/ingest-tokens                          - list tokens, install-token state, bindable sources
//! - POST /api/ingest-tokens                          - issue a token bound to a source (value returned once)
//! - POST /api/ingest-tokens/{credential_id}/bind     - bind an unbound token to a source
//! - POST /api/ingest-tokens/{credential_id}/rotate   - new value, same name + source; old value revoked
//! - POST /api/ingest-tokens/{credential_id}/revoke   - revoke a token
//! - PUT  /api/ingest-tokens/install-token            - enable/disable, bind, or leave legacy multiplex mode
//!
//! A token decides the source. Every token is bound to exactly one log source
//! at creation; every event sent with it is routed to that source whatever
//! `sourcetype` / `X-Source-Type` it declares. A token whose source was
//! deleted is unbound and refused by Vector until an admin binds it. A binding
//! never changes: rotate keeps it, revoke-and-reissue moves a sender.
//!
//! The token value appears only in the create / rotate response
//! (`Cache-Control: no-store`); it is never logged, audited or readable again.

use axum::{
    extract::{Path, State},
    http::{header, HeaderValue, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use nanosiem_core::audit::{
    AuditEvent, AuditSource, ClientContext, INGEST_TOKEN_BOUND, INGEST_TOKEN_CREATED,
    INGEST_TOKEN_REVOKED, INGEST_TOKEN_ROTATED, INGEST_TOKEN_SETTINGS_UPDATED,
};
use nanosiem_core::auth::permissions;
use nanosiem_core::enrichment::nano_feeds;
use nanosiem_core::ingest_tokens::{
    ready_wait_from, report_kept_install_token, BindableSource, IngestMode, IngestReadiness,
    IngestToken, IngestTokenPolicy, IngestTokenService, IngestTokenServiceError,
    IngestTokenSettings, InstallTokenMode, InstallTokenOnNanostore, TokenDelivery, TokenFileEntry,
    INSTALL_CREDENTIAL_ID, MULTIPLEX_ROUTE, READY_WAIT_ENV,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use crate::handlers::AuditExt;
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

// Credential-authenticated nginx subrequest; no user session required.
#[utoipa::path(get, path = "/api/internal/otlp-auth", tag = "ingest_tokens",
    summary = "Authenticate an OTLP ingestion credential",
    description = "Requires an active source-bound ingestion Bearer credential, not a user session. No positive cache.",
    responses((status = 204, description = "Active OTLP credential; identity in X-Nano-Credential-Id, X-Nano-Source-Route and a signed, short-lived X-Nano-Identity-Assertion. Served to the nginx edge's subrequest; nginx returns 404 for direct requests"),
              (status = 401, description = "Invalid or inactive credential"),
              (status = 403, description = "Ingestion is paused (NAN-5217); the edge answers 503 with Retry-After"),
              (status = 503, description = "Credential state unavailable")),
    security(("bearer_auth" = [])))]
pub async fn authenticate_otlp(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> axum::response::Response {
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|value| !value.is_empty() && !value.bytes().any(|b| b.is_ascii_whitespace()))
    else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    match state.ingest_token_service.authenticate_otlp(token).await {
        Ok(Some(credential)) => {
            // NAN-5217: a valid credential while ingestion is paused gets 403,
            // which the edge turns into 503 + Retry-After (an invalid one
            // still gets 401, so a paused install reveals nothing to it).
            if state.ingestion_pause.admission_paused().await {
                return crate::handlers::settings::otlp_paused_response();
            }
            let Ok(route) = HeaderValue::from_str(&credential.route) else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let mut response = StatusCode::NO_CONTENT.into_response();
            response.headers_mut().insert(
                "x-nano-credential-id",
                HeaderValue::from_str(&credential.id.to_string()).expect("UUID is a header value"),
            );
            response.headers_mut().insert("x-nano-source-route", route);
            // Vector trusts the identity only with this short-lived assertion
            // signed by the edge-only key, so a sender on the raw OTLP port
            // cannot forge it and a captured one expires.
            if let Some(assertion) = state.ingest_token_service.otlp_identity_assertion(&credential) {
                response.headers_mut().insert(
                    "x-nano-identity-assertion",
                    HeaderValue::from_str(&assertion).expect("digits and hex are a header value"),
                );
            }
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Ok(None) => StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

/// Display name of the install-wide `VECTOR_AUTH_TOKEN`.
pub const INSTALL_TOKEN_NAME: &str = "Install token (legacy)";

/// The install-wide token's state. Its value is never returned.
#[derive(Debug, Serialize, ToSchema)]
pub struct InstallTokenState {
    /// Always "Install token (legacy)".
    pub name: String,
    /// The admin switch. Disabled = refused in every mode.
    pub enabled: bool,
    /// `strict` (accepted only while bound) or `legacy_multiplex` (deprecated:
    /// routed by the sender's X-Source-Type / sourcetype).
    pub mode: InstallTokenMode,
    /// `legacy_multiplex` (accepted, routed by what the sender declares;
    /// deprecated), `active` (strict and bound), `unbound` (strict, refused
    /// until it is bound), `disabled`, `public_refused` (`VECTOR_AUTH_TOKEN`
    /// is a publicly known default, refused for ingest: NAN-5013), or
    /// `not_configured` (no `VECTOR_AUTH_TOKEN`).
    pub state: String,
    /// Whether the current state is deprecated (legacy multiplex).
    pub deprecated: bool,
    /// The log source every event sent with the install token lands in.
    pub source_id: Option<Uuid>,
    pub source_name: Option<String>,
    pub route_key: Option<String>,
    pub source_bound_at: Option<chrono::DateTime<chrono::Utc>>,
    pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
    pub updated_by: Option<Uuid>,
}

/// `GET /api/ingest-tokens`.
#[derive(Debug, Serialize, ToSchema)]
pub struct IngestTokenList {
    /// Active first, newest first. `state` = `unbound` marks a token Vector
    /// refuses until an admin binds it to a source.
    pub tokens: Vec<IngestToken>,
    pub install_token: InstallTokenState,
    /// Log sources a token can be bound to (token-authenticated push lanes:
    /// HTTP, HEC, OTLP; never a pulled source or the Vector-native listener).
    pub sources: Vec<BindableSource>,
    /// How the tokens file reaches Vector. `none`: issuing, rotating and
    /// binding are refused for this deployment.
    pub delivery: TokenDelivery,
}

/// `POST /api/ingest-tokens`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateIngestTokenRequest {
    /// Sender name, 1-100 characters, unique among active tokens.
    pub name: String,
    /// The log source every event sent with this token lands in (required;
    /// see `sources` in the list response). Never changes. A log source
    /// TypeID (`ls_…`, as `/api/log-sources` returns it) or a bare UUID.
    #[serde(deserialize_with = "nanosiem_core::typeid::log_source::deserialize")]
    #[schema(value_type = String, example = "ls_01h455vb4pex5vsknk084sn02q")]
    pub source_id: Uuid,
    /// `direct_ocsf` also opens `POST /v1/direct-ocsf` on the ingest host, for a
    /// sender that already emits OCSF events (Tenzir, Cribl Stream). Never changes.
    #[serde(default)]
    pub ingest_mode: IngestMode,
    /// `direct_ocsf` only: keep the sender's enrichments and add none. Default
    /// true for `direct_ocsf`; true on a `standard` token is refused (400).
    #[serde(default)]
    pub skip_enrichment: Option<bool>,
    /// `direct_ocsf` only: do not run the source's pipelines. Default true for
    /// `direct_ocsf`; true on a `standard` token is refused (400).
    #[serde(default)]
    pub skip_pipelines: Option<bool>,
}

impl CreateIngestTokenRequest {
    /// Refuses (400) a `standard` token that asks to skip processing.
    fn policy(&self) -> Result<IngestTokenPolicy, ApiError> {
        IngestTokenPolicy::new(self.ingest_mode, self.skip_enrichment, self.skip_pipelines)
            .map_err(ApiError::BadRequest)
    }
}

/// `POST /api/ingest-tokens/{credential_id}/bind`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct BindIngestTokenRequest {
    /// A log source TypeID or a bare UUID.
    #[serde(deserialize_with = "nanosiem_core::typeid::log_source::deserialize")]
    #[schema(value_type = String, example = "ls_01h455vb4pex5vsknk084sn02q")]
    pub source_id: Uuid,
}

/// The issued token. `token` is shown once and cannot be read again.
#[derive(Serialize, ToSchema)]
pub struct IssuedIngestToken {
    pub credential: IngestToken,
    /// The token value. Send it as `Authorization: Splunk <token>` (HEC) or
    /// `Authorization: Bearer <token>` (HTTP ingest, OTLP through `/otlp`).
    pub token: String,
    /// On a rotation: the replaced token, now revoked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replaced: Option<IngestToken>,
    /// NAN-5285 (F7): seconds until every ingest host accepts the new token
    /// (each host pulls the token list every 2 s; Vector re-reads it every
    /// 2 s). A sender that gets 401 inside this window should retry.
    pub active_within_secs: u64,
    /// NAN-5395: whether the token is confirmed live on HEC and HTTP ingest.
    /// `ready` = true only on single-host Compose, after nano-api wrote the
    /// tokens file Vector reads and one re-read interval passed (the call
    /// waits that, bounded by `NANO_INGEST_TOKEN_READY_WAIT_SECS`). On Helm and
    /// role-split installs it is never confirmed: retry a 401 for up to
    /// `retry_after_secs`. OTLP accepts the token at once.
    pub ingest_ready: IngestReadiness,
}

/// One dynamic ingest token entry pushed to `POST {NANO_OCSF_URL}/internal/ingest/tokens`
/// (NAN-6080; matches `nano-spool` dynamic token store contract).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NanostoreDynamicToken {
    pub id: String,
    pub token_hash: String,
    pub source_type: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub ingest_mode: IngestMode,
    #[serde(default)]
    pub skip_enrichment: bool,
    #[serde(default)]
    pub skip_pipelines: bool,
}

/// Request body for `POST {NANO_OCSF_URL}/internal/ingest/tokens`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NanostoreIngestTokensPayload {
    pub tokens: Vec<NanostoreDynamicToken>,
}

/// Build the `nanostore` dynamic token payload from active PostgreSQL token entries, binding every
/// synced token to the given authoritative tenant scope when present.
pub fn build_nanostore_tokens_payload_for_tenant(
    entries: &[TokenFileEntry],
    tenant_id: Option<&str>,
) -> NanostoreIngestTokensPayload {
    let normalized_tenant = tenant_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let tokens = entries
        .iter()
        .map(|entry| NanostoreDynamicToken {
            id: entry.id.to_string(),
            token_hash: entry.sha256.to_ascii_lowercase(),
            source_type: (entry.route != MULTIPLEX_ROUTE && !entry.route.trim().is_empty())
                .then(|| entry.route.clone()),
            tenant_id: normalized_tenant.clone(),
            enabled: true,
            ingest_mode: entry.policy.ingest_mode(),
            skip_enrichment: entry.policy.skip_enrichment(),
            skip_pipelines: entry.policy.skip_pipelines(),
        })
        .collect();
    NanostoreIngestTokensPayload { tokens }
}

/// Tells `nanostore` to refuse the install token, which an in-place install also configures there as
/// a static key. An older `nanostore` and the hosted edge ignore entries that are not enabled.
fn refused_install_token_entry(sha256: String) -> NanostoreDynamicToken {
    NanostoreDynamicToken {
        id: INSTALL_CREDENTIAL_ID.to_string(),
        token_hash: sha256,
        source_type: None,
        tenant_id: None,
        enabled: false,
        ingest_mode: IngestMode::Standard,
        skip_enrichment: false,
        skip_pipelines: false,
    }
}

/// Build the `nanostore` dynamic token payload from active PostgreSQL token entries using the
/// deployment's canonical tenant scope (`NANO_TENANT_ID`, defaulting to `"default"`).
pub fn build_nanostore_tokens_payload(entries: &[TokenFileEntry]) -> NanostoreIngestTokensPayload {
    let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();
    build_nanostore_tokens_payload_for_tenant(entries, Some(&tenant_id))
}

/// Push `payload` to every configured `nanostore` base URL via
/// `POST {base_url}/internal/ingest/tokens` with `X-Nano-Internal-Token`.
pub async fn push_ingest_tokens_to_nanostore(
    http: &reqwest::Client,
    base_urls: &[String],
    internal_token: Option<&str>,
    payload: &NanostoreIngestTokensPayload,
) -> Result<usize, String> {
    if base_urls.is_empty() {
        return Ok(0);
    }
    let mut errors = Vec::new();
    let mut synced_nodes = 0usize;
    let mut last_loaded = payload.tokens.len();

    for base in base_urls {
        let url = format!("{}/internal/ingest/tokens", base.trim_end_matches('/'));
        let mut req = http
            .post(&url)
            .timeout(std::time::Duration::from_secs(5))
            .json(payload);
        if let Some(tok) = internal_token.map(str::trim).filter(|t| !t.is_empty()) {
            req = req.header(nano_feeds::INTERNAL_CONTROL_TOKEN_HEADER, tok);
        }
        match req.send().await {
            Ok(resp) if resp.status().is_success() => {
                synced_nodes += 1;
                if let Ok(body) = resp.json::<serde_json::Value>().await {
                    if let Some(loaded) = body.get("loaded").and_then(|v| v.as_u64()) {
                        last_loaded = loaded as usize;
                    }
                }
            }
            Ok(resp) => {
                errors.push(format!("{url}: HTTP {}", resp.status()));
            }
            Err(err) => {
                errors.push(format!("{url}: {err}"));
            }
        }
    }

    if synced_nodes == 0 && !errors.is_empty() {
        Err(format!(
            "failed syncing dynamic ingest tokens to nanostore: {}",
            errors.join("; ")
        ))
    } else {
        if !errors.is_empty() {
            tracing::warn!(
                synced_nodes,
                errors = %errors.join("; "),
                "Partial failure syncing dynamic ingest tokens to nanostore"
            );
        }
        Ok(last_loaded)
    }
}

/// Advisory lock key serializing `dynamic_tokens` snapshot read-then-publish across HA API
/// replicas so concurrent token rotations/revocations can never publish a stale older read on top
/// of a newer mutation.
const DYNAMIC_TOKENS_PUBLISH_LOCK_KEY: i64 = 7_424_001;

/// Sync all active ingest token SHA-256 hashes from PostgreSQL to every
/// configured `nano-spool` node (`POST {NANO_OCSF_URL}/internal/ingest/tokens`
/// with `X-Nano-Internal-Token`), binding each token to `tenant_id` when present.
pub async fn sync_ingest_tokens_to_nanostore_for_tenant(
    state: &AppState,
    tenant_id: Option<&str>,
) -> Result<usize, String> {
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| format!("beginning dynamic_tokens sync tx: {e}"))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DYNAMIC_TOKENS_PUBLISH_LOCK_KEY)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("acquiring dynamic_tokens publish lock: {e}"))?;
    let entries = state
        .ingest_token_service
        .active_entries_for_sync_on_conn(&mut tx)
        .await
        .map_err(|e| format!("reading active ingest tokens: {e}"))?;
    let mut payload = build_nanostore_tokens_payload_for_tenant(&entries, tenant_id);
    let install_token = state
        .ingest_token_service
        .install_token_on_nanostore_on_conn(&mut tx, &entries)
        .await
        .map_err(|e| format!("reading the install token state: {e}"))?;
    if let InstallTokenOnNanostore::Refused(sha256) = &install_token {
        payload.tokens.push(refused_install_token_entry(sha256.clone()));
    }
    if let Ok(val) = serde_json::to_value(&payload) {
        if let Err(err) = nanosiem_core::nanostore_control_plane::publish_control_state_on_conn(
            &mut tx,
            nanosiem_core::nanostore_control_plane::DOMAIN_DYNAMIC_TOKENS,
            &val,
        )
        .await
        {
            tracing::warn!(
                error = %err,
                "Failed publishing dynamic_tokens to nanostore_control_state"
            );
        }
    }
    if let Err(err) = tx.commit().await {
        tracing::warn!(
            error = %err,
            "Failed committing dynamic_tokens control-state publish tx"
        );
    }
    let health = nanosiem_core::system_health::SystemHealthRepository::new(state.pool.clone());
    if let Err(error) = report_kept_install_token(&health, &install_token).await {
        tracing::warn!(%error, "Failed updating the install token health warning");
    }
    let base_urls =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls(&state.pool).await;
    if base_urls.is_empty() {
        return Ok(0);
    }
    let token = nano_feeds::resolve_nano_internal_control_token();
    let http = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_default();
    push_ingest_tokens_to_nanostore(&http, &base_urls, token.as_deref(), &payload).await
}

/// Sync all active ingest token SHA-256 hashes from PostgreSQL to every
/// configured `nano-spool` node (`POST {NANO_OCSF_URL}/internal/ingest/tokens`
/// with `X-Nano-Internal-Token`) using the deployment's canonical tenant scope.
/// Exposed publicly for startup/scheduler hookups.
pub async fn sync_ingest_tokens_to_nanostore(state: &AppState) -> Result<usize, String> {
    let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();
    sync_ingest_tokens_to_nanostore_for_tenant(state, Some(&tenant_id)).await
}

/// Push the token list right after a log source was deployed, published,
/// undeployed, deleted, renamed or switched on or off, so its token stops (or
/// starts) now and not at the next reconcile. A failure is
/// logged only: the reconcile loop repeats the push.
pub(crate) async fn sync_ingest_tokens_after_source_change(state: &AppState) {
    if !is_nano_ocsf(state) {
        return;
    }
    if let Err(error) = sync_ingest_tokens_to_nanostore(state).await {
        tracing::warn!(%error, "Failed pushing ingest tokens after a log source changed");
    }
}

fn is_nano_ocsf(state: &AppState) -> bool {
    state.nano_ocsf.is_some() || nano_feeds::is_nano_ocsf_mode()
}

/// NAN-5395: what the response says about the new token on ingest.
async fn ingest_readiness(state: &AppState, credential_id: Uuid) -> IngestReadiness {
    let budget = ready_wait_from(std::env::var(READY_WAIT_ENV).ok().as_deref());
    let readiness = state.ingest_token_service.ingest_readiness(budget).await;
    if !readiness.ready {
        tracing::debug!(
            %credential_id,
            delivery = ?readiness.delivery,
            retry_after_secs = ?readiness.retry_after_secs,
            "new ingest token not confirmed live on ingest; senders should retry a 401"
        );
    }
    readiness
}

/// Upper bound on a new token's propagation to every ingest host.
pub const TOKEN_ACTIVE_WITHIN_SECS: u64 = 10;

impl std::fmt::Debug for IssuedIngestToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedIngestToken")
            .field("credential", &self.credential)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// `PUT /api/ingest-tokens/install-token`. At least one field.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpdateInstallTokenRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Binds the install token to this log source (only while it is
    /// unbound). Binding also leaves legacy multiplex mode. A log source
    /// TypeID or a bare UUID.
    #[serde(default, deserialize_with = "nanosiem_core::typeid::log_source::opt::deserialize")]
    #[schema(value_type = Option<String>, example = "ls_01h455vb4pex5vsknk084sn02q")]
    pub source_id: Option<Uuid>,
    /// `strict` leaves the deprecated legacy multiplex mode (one-way; the
    /// unbound install token is then refused). `legacy_multiplex` is refused.
    #[serde(default)]
    pub mode: Option<InstallTokenMode>,
}

pub(crate) fn service_error(error: IngestTokenServiceError) -> ApiError {
    match error {
        IngestTokenServiceError::InvalidName(message) => ApiError::BadRequest(message),
        IngestTokenServiceError::NotFound => ApiError::NotFound("Ingest token not found".into()),
        IngestTokenServiceError::AlreadyRevoked => {
            ApiError::Conflict("Ingest token is already revoked".into())
        }
        IngestTokenServiceError::InvalidSource(message) => ApiError::BadRequest(message),
        IngestTokenServiceError::AlreadyBound => ApiError::Conflict(
            "This token is already bound to a source; a binding never changes. Revoke it and issue a new token instead"
                .into(),
        ),
        IngestTokenServiceError::NotRotatable => ApiError::Conflict(
            "Only an active, bound token with no rotation in progress can be rotated".into(),
        ),
        IngestTokenServiceError::DeliveryNotConfigured => ApiError::ServiceUnavailable(
            "Ingest token delivery to Vector is not configured for this deployment \
             (NANO_INGEST_TOKENS_DELIVERY); a token issued now would be refused, so none was issued"
                .into(),
        ),
        IngestTokenServiceError::Repository(
            nanosiem_core::ingest_tokens::IngestTokenRepositoryError::DuplicateName(name),
        ) => ApiError::Conflict(format!(
            "An active ingest token named {name:?} already exists"
        )),
        IngestTokenServiceError::Publish { .. } => {
            tracing::error!(error = %error, "ingest token publication failed");
            ApiError::ServiceUnavailable(
                "Could not update Vector's ingest tokens file; retrying in the background".into(),
            )
        }
        IngestTokenServiceError::Repository(error) => {
            tracing::error!(%error, "ingest token storage error");
            ApiError::InternalError("Ingest token storage unavailable".into())
        }
    }
}

/// Every ingest-token action is security-critical (NAN-4907), so the record
/// is durable before the handler responds (NAN-4954).
async fn audit(
    state: &AppState,
    auth: &AuthContext,
    client: &ClientContext,
    action: &str,
    id: Option<Uuid>,
    name: Option<String>,
    details: serde_json::Value,
) {
    state
        .emit_audit_durable(
            AuditEvent::builder(AuditSource::Settings, action)
                .actor(Some(auth.user_id()), None)
                .api_key(auth.api_key_id, auth.api_key_name.clone())
                .resource("ingest_token", id, name)
                .details(details)
                .client_context(client)
                .build(),
        )
        .await;
}

/// The install token's state label (see [`InstallTokenState::state`]).
pub(crate) fn install_state_label(
    configured: bool,
    public: bool,
    settings: &IngestTokenSettings,
    bound: bool,
) -> &'static str {
    if !configured {
        "not_configured"
    } else if public {
        "public_refused"
    } else if !settings.install_token_enabled {
        "disabled"
    } else if settings.install_token_mode == InstallTokenMode::LegacyMultiplex {
        "legacy_multiplex"
    } else if bound {
        "active"
    } else {
        "unbound"
    }
}

async fn install_token_state(
    service: &IngestTokenService,
    settings: IngestTokenSettings,
) -> Result<InstallTokenState, ApiError> {
    let source = service
        .install_token_source(&settings)
        .await
        .map_err(service_error)?;
    let state = install_state_label(
        service.install_token_configured(),
        service.install_token_is_public(),
        &settings,
        source.is_some(),
    );
    Ok(InstallTokenState {
        name: INSTALL_TOKEN_NAME.into(),
        enabled: settings.install_token_enabled,
        mode: settings.install_token_mode,
        deprecated: state == "legacy_multiplex",
        state: state.into(),
        source_id: settings.install_token_source_id,
        source_name: source.as_ref().map(|s| s.name.clone()),
        route_key: source.map(|s| s.route_key),
        source_bound_at: settings.install_token_source_bound_at,
        updated_at: settings.updated_at,
        updated_by: settings.updated_by,
    })
}

fn is_source_type_denied(
    value: Option<&str>,
    deny_set: &std::collections::BTreeSet<String>,
) -> bool {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|s| deny_set.contains(&s.to_ascii_lowercase()))
}

fn is_source_binding_denied(
    source_id: Option<Uuid>,
    route_key: Option<&str>,
    source_type: Option<&str>,
    source_denied_by_id: &std::collections::HashMap<Uuid, bool>,
    deny_set: &std::collections::BTreeSet<String>,
) -> bool {
    if deny_set.is_empty() {
        return false;
    }
    if is_source_type_denied(route_key, deny_set) || is_source_type_denied(source_type, deny_set) {
        return true;
    }
    if let Some(sid) = source_id {
        // Fail closed when the source record cannot be resolved or any of its aliases is denied.
        match source_denied_by_id.get(&sid) {
            Some(&denied) => return denied,
            None => return true,
        }
    }
    false
}

/// Filter `GET /api/ingest-tokens` output against the caller's per-source deny set:
/// - hides tokens bound to a denied (or unresolvable) source
/// - hides bindable sources whose `route_key`, `source_type`, or `match_values` alias is denied
/// - redacts `install_token` source binding metadata if it points to a denied source
fn filter_ingest_token_list_by_source_deny_set(
    tokens: Vec<IngestToken>,
    mut install_token: InstallTokenState,
    sources: Vec<BindableSource>,
    source_denied_by_id: &std::collections::HashMap<Uuid, bool>,
    deny_set: &std::collections::BTreeSet<String>,
) -> (Vec<IngestToken>, InstallTokenState, Vec<BindableSource>) {
    if deny_set.is_empty() {
        return (tokens, install_token, sources);
    }

    let tokens = tokens
        .into_iter()
        .filter(|tok| {
            !is_source_binding_denied(
                tok.source_id,
                tok.route_key.as_deref(),
                None,
                source_denied_by_id,
                deny_set,
            )
        })
        .collect();

    let sources = sources
        .into_iter()
        .filter(|src| {
            !is_source_binding_denied(
                Some(src.source_id),
                Some(src.route_key.as_str()),
                Some(src.source_type.as_str()),
                source_denied_by_id,
                deny_set,
            )
        })
        .collect();

    if is_source_binding_denied(
        install_token.source_id,
        install_token.route_key.as_deref(),
        None,
        source_denied_by_id,
        deny_set,
    ) {
        install_token.source_id = None;
        install_token.source_name = None;
        install_token.route_key = None;
        install_token.source_bound_at = None;
    }

    (tokens, install_token, sources)
}

#[utoipa::path(get, path = "/api/ingest-tokens", tag = "ingest_tokens",
    responses((status = 200, description = "Ingest tokens (values are never returned)", body = IngestTokenList), (status = 403, description = "Forbidden"),
        (status = 404, description = "Not found")),
    security(("bearer_auth" = []), ("api_key" = [])))]
pub async fn list_ingest_tokens(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<IngestTokenList>, ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let service = &state.ingest_token_service;
    let tokens = service.list().await.map_err(service_error)?;
    let settings = service.settings().await.map_err(service_error)?;
    let sources = service.bindable_sources().await.map_err(service_error)?;
    let install_token = install_token_state(service, settings).await?;
    let deny_set = auth.effective_source_deny_set();
    let (tokens, install_token, sources) = if deny_set.is_empty() {
        (tokens, install_token, sources)
    } else {
        let all_sources = state
            .log_source_service
            .list(None)
            .await
            .map_err(|e| ApiError::InternalError(e.to_string()))?;
        let source_denied_by_id: std::collections::HashMap<Uuid, bool> = all_sources
            .iter()
            .map(|src| {
                let mut denied = is_source_type_denied(Some(&src.source_type), &deny_set);
                if !denied {
                    denied = nanosiem_parsers::log_sources::pipe_route_keys(src)
                        .iter()
                        .any(|key| is_source_type_denied(Some(key), &deny_set));
                }
                (src.id, denied)
            })
            .collect();
        filter_ingest_token_list_by_source_deny_set(
            tokens,
            install_token,
            sources,
            &source_denied_by_id,
            &deny_set,
        )
    };
    let delivery = if is_nano_ocsf(&state) && service.delivery() == TokenDelivery::None {
        TokenDelivery::Http
    } else {
        service.delivery()
    };
    Ok(Json(IngestTokenList {
        tokens,
        install_token,
        sources,
        delivery,
    }))
}

#[utoipa::path(post, path = "/api/ingest-tokens", tag = "ingest_tokens",
    request_body = CreateIngestTokenRequest,
    responses((status = 201, body = IssuedIngestToken, description = "Issued; `token` is shown once. `ingest_ready` says whether HEC/HTTP ingest is confirmed to accept it (single-host Compose: after one 2 s re-read, which the call waits); otherwise retry a 401 for up to `ingest_ready.retry_after_secs`"),
        (status = 400, description = "Invalid name, the source does not exist / cannot receive pushed events, or a skip option on a `standard` token"),
        (status = 403, description = "Forbidden (admins only)"),
        (status = 409, description = "An active token has this name"),
        (status = 503, description = "Vector's tokens file could not be written, or token delivery is not configured for this deployment; nothing was issued")),
    security(("bearer_auth" = []), ("api_key" = [])))]
pub async fn create_ingest_token(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<CreateIngestTokenRequest>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let policy = request.policy()?;
    let (credential, token) = state
        .ingest_token_service
        .create_with_policy(&request.name, request.source_id, policy, Some(auth.user_id()))
        .await
        .map_err(service_error)?;
    let nanostore_synced = if is_nano_ocsf(&state) {
        match sync_ingest_tokens_to_nanostore(&state).await {
            Ok(_) => true,
            Err(error) => {
                tracing::warn!(%error, credential_id = %credential.credential_id, "Failed pushing created ingest token to nanostore");
                false
            }
        }
    } else {
        false
    };
    audit(
        &state,
        &auth,
        &client,
        INGEST_TOKEN_CREATED,
        Some(credential.credential_id),
        Some(credential.name.clone()),
        serde_json::json!({
            "token_prefix": credential.token_prefix,
            "source_id": credential.source_id,
            "route_key": credential.route_key,
            "ingest_mode": credential.ingest_mode,
            "skip_enrichment": credential.skip_enrichment,
            "skip_pipelines": credential.skip_pipelines,
        }),
    ).await;
    let ingest_ready = if nanostore_synced {
        IngestReadiness {
            ready: true,
            delivery: TokenDelivery::Http,
            waited_ms: 0,
            retry_after_secs: None,
        }
    } else {
        ingest_readiness(&state, credential.credential_id).await
    };
    let mut response = (
        StatusCode::CREATED,
        Json(IssuedIngestToken {
            credential,
            token,
            replaced: None,
            active_within_secs: TOKEN_ACTIVE_WITHIN_SECS,
            ingest_ready,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[utoipa::path(post, path = "/api/ingest-tokens/{credential_id}/bind", tag = "ingest_tokens",
    params(("credential_id" = Uuid, Path, description = "Credential id")),
    request_body = BindIngestTokenRequest,
    responses((status = 200, body = IngestToken, description = "Bound; Vector accepts the token within seconds"),
        (status = 400, description = "The source does not exist or cannot receive pushed events"),
        (status = 403, description = "Forbidden (admins only)"), (status = 404, description = "Not found"),
        (status = 409, description = "Already bound (bindings never change) or revoked"),
        (status = 503, description = "Bound, but Vector's tokens file update is still pending")),
    security(("bearer_auth" = []), ("api_key" = [])))]
pub async fn bind_ingest_token(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(credential_id): Path<Uuid>,
    Json(request): Json<BindIngestTokenRequest>,
) -> Result<Json<IngestToken>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let result = state
        .ingest_token_service
        .bind(credential_id, request.source_id, Some(auth.user_id()))
        .await;
    // A publish failure still bound the row (the reconcile retries): audit it.
    let bound = match &result {
        Ok(token) => Some((token.name.clone(), token.route_key.clone())),
        Err(IngestTokenServiceError::Publish { .. }) => Some((String::new(), None)),
        Err(_) => None,
    };
    if let Some((name, route_key)) = bound {
        if is_nano_ocsf(&state) {
            if let Err(error) = sync_ingest_tokens_to_nanostore(&state).await {
                tracing::warn!(%error, %credential_id, "Failed syncing bound ingest token to nanostore");
            }
        }
        audit(
            &state,
            &auth,
            &client,
            INGEST_TOKEN_BOUND,
            Some(credential_id),
            (!name.is_empty()).then_some(name),
            serde_json::json!({ "source_id": request.source_id, "route_key": route_key }),
        ).await;
    }
    result.map(Json).map_err(service_error)
}

#[utoipa::path(post, path = "/api/ingest-tokens/{credential_id}/rotate", tag = "ingest_tokens",
    params(("credential_id" = Uuid, Path, description = "Credential id")),
    responses((status = 201, body = IssuedIngestToken, description = "Rotated; the new `token` is shown once and the old value is revoked. `ingest_ready` says whether HEC/HTTP ingest is confirmed to accept it; otherwise retry a 401 for up to `ingest_ready.retry_after_secs`"),
        (status = 403, description = "Forbidden (admins only)"), (status = 404, description = "Not found"),
        (status = 409, description = "Revoked or unbound (bind it first)"),
        (status = 503, description = "Not rotated: the replacement could not be published (the old token keeps working), or token delivery is not configured")),
    security(("bearer_auth" = []), ("api_key" = [])))]
pub async fn rotate_ingest_token(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(credential_id): Path<Uuid>,
) -> Result<impl IntoResponse, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let (old, new, token) = state
        .ingest_token_service
        .rotate(credential_id, Some(auth.user_id()))
        .await
        // Two-phase rotation: any error leaves the old token active and
        // nothing rotated, so there is nothing to audit.
        .map_err(service_error)?;
    let nanostore_synced = if is_nano_ocsf(&state) {
        match sync_ingest_tokens_to_nanostore(&state).await {
            Ok(_) => true,
            Err(error) => {
                tracing::warn!(%error, credential_id = %new.credential_id, "Failed syncing rotated ingest token to nanostore");
                false
            }
        }
    } else {
        false
    };
    audit(
        &state,
        &auth,
        &client,
        INGEST_TOKEN_ROTATED,
        Some(new.credential_id),
        Some(new.name.clone()),
        serde_json::json!({
            "replaced_credential_id": old.credential_id,
            "replaced_token_prefix": old.token_prefix,
            "token_prefix": new.token_prefix,
            "source_id": new.source_id,
            "route_key": new.route_key,
            "ingest_mode": new.ingest_mode,
            "skip_enrichment": new.skip_enrichment,
            "skip_pipelines": new.skip_pipelines,
        }),
    ).await;
    let ingest_ready = if nanostore_synced {
        IngestReadiness {
            ready: true,
            delivery: TokenDelivery::Http,
            waited_ms: 0,
            retry_after_secs: None,
        }
    } else {
        ingest_readiness(&state, new.credential_id).await
    };
    let mut response = (
        StatusCode::CREATED,
        Json(IssuedIngestToken {
            credential: new,
            token,
            replaced: Some(old),
            active_within_secs: TOKEN_ACTIVE_WITHIN_SECS,
            ingest_ready,
        }),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

#[utoipa::path(post, path = "/api/ingest-tokens/{credential_id}/revoke", tag = "ingest_tokens",
    params(("credential_id" = Uuid, Path, description = "Credential id")),
    responses((status = 200, description = "Revoked", body = IngestToken), (status = 403, description = "Forbidden (admins only)"),
        (status = 404, description = "Not found"), (status = 409, description = "Already revoked"),
        (status = 503, description = "Revoked, but Vector's tokens file update is still pending")),
    security(("bearer_auth" = []), ("api_key" = [])))]
pub async fn revoke_ingest_token(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Path(credential_id): Path<Uuid>,
) -> Result<Json<IngestToken>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    let result = state
        .ingest_token_service
        .revoke(credential_id, Some(auth.user_id()))
        .await;
    // A publish failure still revoked the row: audit it, then report the error.
    let revoked = match &result {
        Ok(token) => Some((
            token.credential_id,
            token.name.clone(),
            token.token_prefix.clone(),
        )),
        Err(IngestTokenServiceError::Publish { .. }) => {
            Some((credential_id, String::new(), String::new()))
        }
        Err(_) => None,
    };
    if let Some((id, name, prefix)) = revoked {
        if is_nano_ocsf(&state) {
            if let Err(error) = sync_ingest_tokens_to_nanostore(&state).await {
                tracing::warn!(%error, %id, "Failed syncing revoked ingest token to nanostore");
            }
        }
        audit(
            &state,
            &auth,
            &client,
            INGEST_TOKEN_REVOKED,
            Some(id),
            (!name.is_empty()).then_some(name),
            serde_json::json!({ "token_prefix": prefix }),
        ).await;
    }
    result.map(Json).map_err(service_error)
}

#[utoipa::path(put, path = "/api/ingest-tokens/install-token", tag = "ingest_tokens",
    request_body = UpdateInstallTokenRequest,
    responses((status = 200, description = "Install token state", body = InstallTokenState),
        (status = 400, description = "Empty request, `mode: legacy_multiplex` (one-way), or the source does not exist / cannot receive pushed events"),
        (status = 403, description = "Forbidden (admins only)"),
        (status = 409, description = "The install token is already bound (bindings never change)"),
        (status = 503, description = "Saved, but Vector's tokens file update is still pending")),
    security(("bearer_auth" = []), ("api_key" = [])))]
pub async fn update_install_token(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Extension(client): Extension<ClientContext>,
    Json(request): Json<UpdateInstallTokenRequest>,
) -> Result<Json<InstallTokenState>, ApiError> {
    ensure_permission(&auth, permissions::SETTINGS_SYSTEM)?;
    if request.enabled.is_none() && request.source_id.is_none() && request.mode.is_none() {
        return Err(ApiError::BadRequest(
            "Set `enabled`, `source_id`, `mode`, or a combination".into(),
        ));
    }
    if request.mode == Some(InstallTokenMode::LegacyMultiplex) {
        return Err(ApiError::BadRequest(
            "Legacy multiplex mode is deprecated and cannot be re-enabled; bind the install token to a source or issue named tokens".into(),
        ));
    }
    let service = &state.ingest_token_service;
    // Bind first: enabling an unbound install token alone accepts nothing.
    if let Some(source_id) = request.source_id {
        let result = service
            .bind_install_token(source_id, Some(auth.user_id()))
            .await;
        if matches!(&result, Ok(_) | Err(IngestTokenServiceError::Publish { .. })) {
            audit(
                &state,
                &auth,
                &client,
                INGEST_TOKEN_SETTINGS_UPDATED,
                None,
                Some(INSTALL_TOKEN_NAME.into()),
                serde_json::json!({ "source_id": source_id, "mode": "strict" }),
            ).await;
        }
        result.map_err(service_error)?;
    }
    if request.mode == Some(InstallTokenMode::Strict) && request.source_id.is_none() {
        let result = service.set_install_token_strict(Some(auth.user_id())).await;
        if matches!(&result, Ok(_) | Err(IngestTokenServiceError::Publish { .. })) {
            audit(
                &state,
                &auth,
                &client,
                INGEST_TOKEN_SETTINGS_UPDATED,
                None,
                Some(INSTALL_TOKEN_NAME.into()),
                serde_json::json!({ "mode": "strict" }),
            ).await;
        }
        result.map_err(service_error)?;
    }
    if let Some(enabled) = request.enabled {
        let result = service
            .set_install_token_enabled(enabled, Some(auth.user_id()))
            .await;
        // Saved (a publish failure is retried by the reconcile): audit it.
        if matches!(&result, Ok(_) | Err(IngestTokenServiceError::Publish { .. })) {
            audit(
                &state,
                &auth,
                &client,
                INGEST_TOKEN_SETTINGS_UPDATED,
                None,
                Some(INSTALL_TOKEN_NAME.into()),
                serde_json::json!({ "enabled": enabled }),
            ).await;
        }
        result.map_err(service_error)?;
    }
    if is_nano_ocsf(&state) {
        if let Err(error) = sync_ingest_tokens_to_nanostore(&state).await {
            tracing::warn!(%error, "Failed syncing updated install token state to nanostore");
        }
    }
    let settings = service.settings().await.map_err(service_error)?;
    Ok(Json(install_token_state(service, settings).await?))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(
        authenticate_otlp,
        list_ingest_tokens,
        create_ingest_token,
        bind_ingest_token,
        rotate_ingest_token,
        revoke_ingest_token,
        update_install_token
    ),
    components(schemas(
        IngestToken,
        IngestTokenList,
        InstallTokenState,
        BindableSource,
        CreateIngestTokenRequest,
        BindIngestTokenRequest,
        IssuedIngestToken,
        IngestReadiness,
        IngestMode,
        UpdateInstallTokenRequest,
        InstallTokenMode,
        TokenDelivery
    )),
    tags((name = "ingest_tokens", description = "Named, revocable ingest tokens, each bound to one log source"))
)]
pub struct IngestTokensApiDoc;

#[cfg(test)]
#[path = "ingest_tokens_tests.rs"]
mod tests;

#[cfg(test)]
mod tenant_scope_tests {
    use super::*;

    #[test]
    fn nanostore_dynamic_token_deserializes_without_tenant_id_for_backwards_compat() {
        let legacy_json = serde_json::json!({
            "id": "tok-legacy",
            "token_hash": "a".repeat(64),
            "source_type": "okta",
            "enabled": true
        });
        let parsed: NanostoreDynamicToken =
            serde_json::from_value(legacy_json).expect("legacy JSON without tenant_id must parse");
        assert_eq!(parsed.tenant_id, None);
        assert_eq!(parsed.source_type.as_deref(), Some("okta"));
        assert!(parsed.enabled);
    }

    #[test]
    fn build_nanostore_tokens_payload_for_tenant_populates_and_normalizes_tenant_id() {
        let entries = vec![TokenFileEntry {
            id: Uuid::from_u128(99),
            sha256: "B".repeat(64),
            route: "aws_cloudtrail".to_string(),
            policy: Default::default(),
        }];

        let scoped = build_nanostore_tokens_payload_for_tenant(&entries, Some("  acme-prod  "));
        assert_eq!(scoped.tokens.len(), 1);
        assert_eq!(scoped.tokens[0].tenant_id.as_deref(), Some("acme-prod"));
        assert_eq!(scoped.tokens[0].source_type.as_deref(), Some("aws_cloudtrail"));

        let blank = build_nanostore_tokens_payload_for_tenant(&entries, Some("   "));
        assert_eq!(blank.tokens[0].tenant_id, None);

        let unscoped = build_nanostore_tokens_payload_for_tenant(&entries, None);
        assert_eq!(unscoped.tokens[0].tenant_id, None);

        let default_payload = build_nanostore_tokens_payload(&entries);
        assert_eq!(
            default_payload.tokens[0].tenant_id.as_deref(),
            Some(crate::handlers::parsers_forge::resolve_deployment_tenant_id().as_str())
        );
    }

    #[tokio::test]
    async fn push_ingest_tokens_to_nanostore_transmits_tenant_id_on_wire() {
        use axum::{routing::post, Router};
        use std::sync::{Arc, Mutex};

        let received = Arc::new(Mutex::new(None::<serde_json::Value>));
        let cap = Arc::clone(&received);
        let app = Router::new().route(
            "/internal/ingest/tokens",
            post(move |Json(body): Json<serde_json::Value>| {
                let cap = Arc::clone(&cap);
                async move {
                    *cap.lock().unwrap() = Some(body);
                    Json(serde_json::json!({ "loaded": 1 }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let payload = build_nanostore_tokens_payload_for_tenant(
            &[TokenFileEntry {
                id: Uuid::from_u128(101),
                sha256: "c".repeat(64),
                route: "okta".to_string(),
                policy: Default::default(),
            }],
            Some("tenant-alpha"),
        );
        let http = reqwest::Client::new();
        let loaded = push_ingest_tokens_to_nanostore(
            &http,
            &[format!("http://{addr}")],
            Some("ctrl-secret"),
            &payload,
        )
        .await
        .unwrap();
        assert_eq!(loaded, 1);

        let wire = received.lock().unwrap().clone().expect("wire payload received");
        assert_eq!(wire["tokens"][0]["tenant_id"], "tenant-alpha");
    }

    /// f031: the refused install token goes out as a disabled entry, which carries no rights.
    #[test]
    fn f031_refused_install_token_is_published_as_a_disabled_entry() {
        let wire = serde_json::to_value(refused_install_token_entry("d".repeat(64))).unwrap();
        assert_eq!(wire["enabled"], false);
        assert_eq!(wire["token_hash"], "d".repeat(64));
        assert_eq!(wire["id"], INSTALL_CREDENTIAL_ID.to_string());
        assert_eq!(wire["ingest_mode"], "standard");
    }
}
