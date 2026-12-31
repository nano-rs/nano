// SPDX-License-Identifier: AGPL-3.0-or-later

//! Middleware for the Search Service
//!
//! Provides request ID extraction/generation for distributed tracing
//! and authentication middleware for JWT/API key validation.
//!
//! Requirements: 7.3 - X-Request-ID header propagation
//! Requirements: 8.1, 8.3, 8.4, 8.6 - Authentication

use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use uuid::Uuid;

use nanosiem_core::auth::{
    has_mssp_role, mssp_enclave_admin_permissions, mssp_soc_analyst_permissions, permissions,
    ApiKeyInfo, ApiKeyService, ApiKeyServiceError, MsspSessionCheckError, MsspSessionVerifier,
    PermissionResolver, SourceScopeResolver, TokenClaims, TokenConfig, TokenService,
    UserStatusResolver, MSSP_ROLE_ENCLAVE_ADMIN, MSSP_ROLE_SOC_ANALYST,
};
use nanosiem_core::ip_allowlist::{AllowlistDecision, IpAllowlistScope, IpAllowlistService};

pub use crate::agentlane_gate::{
    is_agentlane_path, AgentLaneGateError, AgentLaneGateStore, AgentLaneSettingsState,
    AgentLaneTokenContext, AgentLaneTokenRecord, AgentLaneUsageDelta, InMemoryAgentLaneGate,
    PgAgentLaneGate,
};

// NAN-5102: shared with nanosiem-api (one implementation, one fix).
pub use nanosiem_api_lib::request_id::{RequestId, REQUEST_ID_HEADER, request_id_middleware};

/// Public endpoints that don't require authentication
const PUBLIC_ENDPOINTS: &[&str] = &["/health", "/ready", "/livez", "/metrics"];

/// Error response for authentication failures
#[derive(Debug, Serialize)]
pub struct AuthErrorResponse {
    pub error: String,
    pub message: String,
}

impl AuthErrorResponse {
    pub fn unauthorized(message: &str) -> Self {
        Self {
            error: "unauthorized".to_string(),
            message: message.to_string(),
        }
    }

    pub fn forbidden(message: &str) -> Self {
        Self {
            error: "forbidden".to_string(),
            message: message.to_string(),
        }
    }
}

/// Fail closed with HTTP 403 Forbidden whenever a caller carries malformed or
/// conflicting `tenant:` role claims (`INVALID_TENANT_SENTINEL`), rather than
/// letting search endpoints silently return HTTP 200 with 0 results.
fn reject_invalid_tenant_claim(auth_context: &AuthContext) -> Result<(), Response> {
    if auth_context.explicit_tenant_id().as_deref()
        == Some(nanosiem_core::auth::INVALID_TENANT_SENTINEL)
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(AuthErrorResponse::forbidden(
                "Invalid or conflicting tenant scope claim in authentication token",
            )),
        )
            .into_response());
    }
    Ok(())
}

/// Authentication context that can be extracted from requests
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Token claims (from JWT or API key)
    pub claims: TokenClaims,
    /// Whether authentication was via API key
    pub is_api_key: bool,
    /// API key ID if authenticated via API key
    pub api_key_id: Option<Uuid>,
    /// NAN-2145: the api key's OWNER user id (`created_by`), for API-key
    /// principals. `None` for JWT sessions (the owner IS `claims.sub`) and for
    /// keys with no recorded owner. This is DISTINCT from `claims.sub`, which is
    /// the KEY id for API keys (NAN-2043, so a key does not inherit owner group
    /// grants for source-scope). Use `ownership_user_id()` — never `claims.sub`
    /// — when writing/filtering a `users(id)` ownership FK (e.g. saved searches).
    pub api_key_owner: Option<Uuid>,
    /// Per-user SOURCE-scope deny set — the restricted `source_type`s this
    /// principal may NOT read. Populated fail-closed by `SourceScopeResolver`
    /// in `auth_middleware`; defaults to unrestricted (`ScopeSet::default()`)
    /// for the constructors. NOTE: the `audit` deny is NOT baked in here —
    /// handlers UNION it separately based on the `audit:view` permission.
    pub denied_sources: nanosiem_core::auth::ScopeSet,
    /// NAN-4703: the credential is an agent's (a desktop-minted agent key),
    /// so every search it runs admits in the agent class whatever its
    /// `x-nano-query-class` header says.
    pub agent_credential: bool,
}

impl AuthContext {
    /// Create from JWT token claims
    pub fn from_jwt(claims: TokenClaims) -> Self {
        Self {
            claims,
            is_api_key: false,
            api_key_id: None,
            api_key_owner: None,
            denied_sources: nanosiem_core::auth::ScopeSet::default(),
            agent_credential: false,
        }
    }

    /// Create from API key info
    pub fn from_api_key(info: &ApiKeyInfo) -> Self {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};

        Self {
            claims: TokenClaims {
                sid: None,
                iss: DEFAULT_TOKEN_ISSUER.to_string(),
                aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
                sub: info.id,
                roles: vec!["api_key".to_string()],
                permissions: info.permissions.clone(),
                exp: i64::MAX,
                iat: chrono::Utc::now().timestamp(),
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            },
            is_api_key: true,
            api_key_id: Some(info.id),
            api_key_owner: info.user_id,
            denied_sources: nanosiem_core::auth::ScopeSet::default(),
            agent_credential: info.agent_lane
                || nanosiem_core::search::admission::is_agent_api_key_name(&info.name),
        }
    }

    /// Whether the caller is limited to one tenant's data (NAN-6308). The
    /// operator of a single-customer enclave is not.
    pub fn is_limited_to_one_tenant(&self) -> bool {
        nanosiem_core::auth::RuleReadScope::for_caller(self.explicit_tenant_id().as_deref())
            .is_limited()
    }

    /// Whether the caller may act on search work it does not own. That work may
    /// be any tenant's, so an administrator limited to one tenant may not.
    pub fn administers_every_tenant(&self) -> bool {
        self.claims.has_permission(nanosiem_core::auth::permissions::SETTINGS_SYSTEM)
            && !self.is_limited_to_one_tenant()
    }

    /// NAN-2145: the real `users(id)` to use as the RESOURCE OWNER for this
    /// principal — the api key's owner for API keys, or `claims.sub` for JWT
    /// sessions. Returns `None` only for an API key with no recorded owner
    /// (callers must fail closed rather than write a key id into a user FK).
    ///
    /// Keep using `claims.sub` for authorization, source-scope, and audit —
    /// this is ONLY for the ownership relationship, and must not reintroduce
    /// owner group/source-scope inheritance (NAN-2043).
    pub fn ownership_user_id(&self) -> Option<Uuid> {
        if self.is_api_key {
            self.api_key_owner
        } else {
            Some(self.claims.sub)
        }
    }

    /// NAN-2100: the CREDENTIAL that is acting — the api-key id for api-key
    /// auth, the user id for an interactive session.
    ///
    /// This is the identity that query-ownership records (`QueryTracker` /
    /// the shared Redis owner registry) are keyed on, so `DELETE
    /// /api/search/{request_id}` can permit cancellation only by the exact
    /// credential that started the query. In THIS service `claims.sub` is
    /// already the key id for api keys (NAN-2043) — unlike `nanosiem-api-lib`'s
    /// `AuthContext`, where `claims.sub` is the key's human OWNER and several
    /// owner-subject-confusion findings originated. Reading the credential
    /// through a named accessor keeps the cancel boundary correct even if the
    /// two contexts' `sub` conventions ever converge: a key must never inherit
    /// the authority of its owner's session or of the owner's other keys.
    pub fn credential_principal_id(&self) -> Uuid {
        if self.is_api_key {
            // `api_key_id` is always `Some` on an api-key context; the fallback
            // is defensive and, today, identical (`claims.sub` == key id).
            self.api_key_id.unwrap_or(self.claims.sub)
        } else {
            self.claims.sub
        }
    }

    /// Derive an explicit tenant identifier from server-verified `tenant:<id>` role claims,
    /// returning `None` ONLY when the principal carries zero `tenant:` claims, and failing
    /// closed to [`nanosiem_core::auth::INVALID_TENANT_SENTINEL`] on malformed or conflicting
    /// claims (W10-P0-2).
    pub fn explicit_tenant_id(&self) -> Option<String> {
        nanosiem_core::auth::explicit_tenant_from_roles(&self.claims.roles)
    }

    /// Derive the authoritative fail-closed tenant identifier for this authenticated caller
    /// (`tenant:<id>` role claim -> `NANO_VECTOR_NATIVE_TENANT_ID` -> `NANO_TENANT_ID` ->
    /// `NANO_DEFAULT_TENANT_ID` -> `NANO_ORG_ID` -> `"default"`).
    /// NEVER reads untrusted client request parameters or headers, and NEVER falls back to
    /// the deployment default on malformed or conflicting `tenant:` claims (W10-P0-2).
    pub fn tenant_id(&self) -> String {
        if let Some(explicit) = self.explicit_tenant_id() {
            if explicit == nanosiem_core::auth::INVALID_TENANT_SENTINEL {
                return explicit;
            }
            return nano_spool::storage::otel_store::normalize_otel_tenant(&explicit);
        }
        resolve_default_tenant_id()
    }
}

/// Resolve the deployment's fail-closed default tenant identifier
/// (`NANO_VECTOR_NATIVE_TENANT_ID` -> `NANO_TENANT_ID` -> `NANO_DEFAULT_TENANT_ID` ->
/// `NANO_ORG_ID` -> `"default"`), aligned 1:1 with `nano-spool` Vector v2 ingest and
/// `nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id` (Fable rc17 P1 #6).
pub(crate) fn resolve_default_tenant_id() -> String {
    resolve_default_tenant_id_from_lookup(|var| std::env::var(var).ok())
}

pub(crate) fn resolve_default_tenant_id_from_lookup<F>(lookup: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let raw = nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id_from_lookup(
        lookup,
    );
    nano_spool::storage::otel_store::normalize_otel_tenant(&raw)
}

/// Check if a path is a public endpoint
fn is_public_endpoint(path: &str) -> bool {
    PUBLIC_ENDPOINTS.iter().any(|public| path == *public)
}

/// Extract Bearer token from Authorization header
fn extract_bearer_token(request: &Request) -> Option<String> {
    request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|auth| {
            if auth.starts_with("Bearer ") {
                Some(auth[7..].to_string())
            } else {
                None
            }
        })
}

/// Extract API key from X-API-Key header
fn extract_api_key(request: &Request) -> Option<String> {
    request
        .headers()
        .get("X-API-Key")
        .and_then(|value| value.to_str().ok())
        .map(|s| s.to_string())
}

/// Client IP for audit / API-key IP restrictions (NAN-5015).
///
/// Delegates to the ONE trusted-proxy-gated extractor shared with nanosiem-api
/// (`nanosiem_api_lib::extract_client_ip`): forwarded headers are believed only
/// from a `TRUSTED_PROXY_CIDRS` peer, and only the headers named in
/// `TRUSTED_CLIENT_IP_HEADERS` (default `X-Forwarded-For`, rightmost entry).
/// This used to trust `CF-Connecting-IP` / `True-Client-IP` / `X-Forwarded-For`
/// / `X-Real-IP` from ANY peer.
pub(crate) fn extract_ip_address(request: &Request, connect_info: Option<&SocketAddr>) -> Option<String> {
    nanosiem_api_lib::extract_client_ip(request.headers(), connect_info)
}

/// The client IP and user agent of `request`, for audit events.
pub(crate) fn client_context(request: &Request) -> nanosiem_core::audit::ClientContext {
    let connect_info = request
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|value| value.0);
    nanosiem_core::audit::ClientContext::new(
        extract_ip_address(request, connect_info.as_ref()),
        request
            .headers()
            .get(axum::http::header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.chars().take(512).collect()),
    )
    // NAN-5571: "via pivt" on search audit events too.
    .with_origin_header(
        request
            .headers()
            .get(nanosiem_core::audit::ORIGIN_HEADER)
            .and_then(|value| value.to_str().ok()),
    )
}

/// NAN-5456: who a search audit event (an AI-search refusal, a lookup fetch) in this request is attributed to: the
/// key owner when there is one (the key itself named on the event), else the
/// session user, and the client IP.
pub(crate) fn search_audit_caller(
    auth: &AuthContext,
    request: &Request,
) -> nanosiem_core::search::ai_command_policy::SearchAuditCaller {
    nanosiem_core::search::ai_command_policy::SearchAuditCaller {
        actor_id: Some(auth.ownership_user_id().unwrap_or(auth.claims.sub)),
        api_key_id: auth.api_key_id,
        api_key_name: None,
        client: client_context(request),
    }
}

/// Authentication state that holds the services needed for auth
#[derive(Clone)]
pub struct AuthState {
    pub token_service: Arc<TokenService>,
    pub api_key_service: Option<Arc<ApiKeyService>>,
    pub auth_enabled: bool,
    /// Resolves user permissions from PostgreSQL with caching.
    pub permission_resolver: Option<Arc<PermissionResolver>>,
    /// Resolves the per-user source-scope deny set (fail-closed). Mirrors
    /// `permission_resolver`; attached via `with_source_scope_resolver`.
    pub source_scope_resolver: Option<Arc<SourceScopeResolver>>,
    /// F-32: resolves the caller's `status` + `tokens_valid_from` watermark
    /// (fail-closed, short-TTL cache) so the JWT path rejects disabled/locked/
    /// deleted users and pre-revocation tokens. `None` disables the gate.
    pub user_status_resolver: Option<Arc<UserStatusResolver>>,
    /// P0-5: PostgreSQL-backed Agent Lane data-plane gate (`agentlane_settings`,
    /// `agentlane_tokens`, `agentlane_network`, usage accounting). `None` in
    /// standalone / minimal test setups.
    pub agentlane_gate: Option<Arc<dyn AgentLaneGateStore>>,
    /// Mythos f010: resolves an API key / Agent Lane token OWNER's
    /// `tenant:<id>` role claims so the credential runs in its owner's tenant
    /// instead of silently falling back to the deployment default tenant.
    /// `None` in standalone / minimal test setups (no tenant claims anywhere).
    pub owner_tenant_claims: Option<Arc<dyn OwnerTenantClaimStore>>,
    /// Opt-in MSSP enclave session verifier (`mssp_enclave_sessions` +
    /// `mssp_enclave_revoked_jtis`). `None` by default (100% dormant; any `mssp:*`
    /// token fails closed with `401`).
    pub mssp_session_verifier: Option<Arc<dyn MsspSessionVerifier>>,
}

/// Boxed future returned by [`OwnerTenantClaimStore`].
pub type BoxTenantClaimFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + 'a>,
>;

/// Mythos f010: source of a credential owner's `tenant:<id>` role names.
pub trait OwnerTenantClaimStore: Send + Sync {
    /// The owner's CURRENT role names that carry a `tenant:` prefix.
    fn owner_tenant_roles(&self, owner: Uuid) -> BoxTenantClaimFuture<'_>;
}

/// PostgreSQL-backed [`OwnerTenantClaimStore`] (owner → groups → roles).
#[derive(Clone)]
pub struct PgOwnerTenantClaims {
    pool: sqlx::PgPool,
}

impl PgOwnerTenantClaims {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

impl OwnerTenantClaimStore for PgOwnerTenantClaims {
    fn owner_tenant_roles(&self, owner: Uuid) -> BoxTenantClaimFuture<'_> {
        Box::pin(async move {
            sqlx::query_scalar::<_, String>(
                r#"
                SELECT DISTINCT r.name
                  FROM user_groups ug
                  JOIN group_roles gr ON gr.group_id = ug.group_id
                  JOIN roles r ON r.id = gr.role_id
                 WHERE ug.user_id = $1
                   AND lower(btrim(r.name)) LIKE 'tenant:%'
                "#,
            )
            .bind(owner)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| e.to_string())
        })
    }
}

/// In-memory [`OwnerTenantClaimStore`] for tests.
#[derive(Default)]
pub struct InMemoryOwnerTenantClaims {
    pub roles: std::collections::HashMap<Uuid, Vec<String>>,
    pub fail: bool,
}

impl OwnerTenantClaimStore for InMemoryOwnerTenantClaims {
    fn owner_tenant_roles(&self, owner: Uuid) -> BoxTenantClaimFuture<'_> {
        let result = if self.fail {
            Err("owner tenant store unavailable".to_string())
        } else {
            Ok(self.roles.get(&owner).cloned().unwrap_or_default())
        };
        Box::pin(async move { result })
    }
}

/// Sentinel role carried when a credential owner's tenant cannot be
/// determined unambiguously: it resolves to a tenant id no data is stored
/// under, so the request sees nothing rather than the default tenant.
#[cfg(test)]
const INVALID_TENANT_ROLE: &str = "tenant:__invalid_tenant__";

/// Mythos f010: append the credential OWNER's tenant claim to a synthetic
/// API-key / Agent Lane role list. Fails closed:
/// * store error → 503 (never proceed in the default tenant);
/// * owner holds conflicting tenant claims → unmatchable sentinel tenant.
///
/// No store configured, or an owner-less credential, leaves `roles` untouched
/// (single-tenant / minimal setups keep their behavior).
async fn attach_owner_tenant_claim(
    auth_state: &AuthState,
    owner: Option<Uuid>,
    roles: &mut Vec<String>,
) -> Result<(), Response> {
    let (Some(store), Some(owner)) = (auth_state.owner_tenant_claims.as_ref(), owner) else {
        return Ok(());
    };
    let owner_roles = match store.owner_tenant_roles(owner).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, owner = %owner, "credential owner tenant lookup failed — failing closed (503)");
            return Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AuthErrorResponse {
                    error: "tenant_scope_unavailable".to_string(),
                    message: "Tenant authorization is temporarily unavailable".to_string(),
                }),
            )
                .into_response());
        }
    };
    if let Some(role) = owner_tenant_role(&owner_roles) {
        roles.push(role);
    }
    Ok(())
}

/// An Agent Lane token acts for the person who created it, so it stops working with their
/// account: a disabled, locked or deleted owner means 401, an unreadable account status 503.
///
/// Deleting a user sets `agentlane_tokens.owner_id` to NULL. Tokens for people are always created
/// with an owner, so an owner-less one belongs to a deleted account. It must be refused rather
/// than run with no owner, because the owner is also where its tenant limit comes from. Only the
/// server's own hunt runner creates tokens without an owner.
async fn require_active_token_owner(
    auth_state: &AuthState,
    owner: Option<Uuid>,
    purpose: &str,
) -> Result<(), Response> {
    let owner_active = match (owner, auth_state.user_status_resolver.as_ref()) {
        (Some(owner), Some(resolver)) => Some(
            resolver
                .resolve(owner)
                .await
                .map(|status| status.is_active()),
        ),
        // No account store configured (minimal setups): nothing to check against.
        (Some(_), None) => Some(Ok(true)),
        (None, _) => None,
    };
    token_owner_verdict(owner_active, purpose)
}

/// Pure half of [`require_active_token_owner`]. `owner_active` is `None` for a token without an
/// owner, and an error when the account could not be read.
fn token_owner_verdict<E: std::fmt::Display>(
    owner_active: Option<Result<bool, E>>,
    purpose: &str,
) -> Result<(), Response> {
    let server_owned = ["hunts", "internal"]
        .iter()
        .any(|p| purpose.eq_ignore_ascii_case(p));
    match owner_active {
        Some(Ok(true)) => Ok(()),
        None if server_owned => Ok(()),
        Some(Ok(false)) | None => Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized(
                "The account that owns this Agent Lane token is not active",
            )),
        )
            .into_response()),
        Some(Err(e)) => {
            tracing::error!(error = %e, "Agent Lane token owner lookup failed — failing closed (503)");
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AuthErrorResponse {
                    error: "user_status_unavailable".to_string(),
                    message: "Account status is temporarily unavailable".to_string(),
                }),
            )
                .into_response())
        }
    }
}

/// Pure half of [`attach_owner_tenant_claim`]: the one tenant role to attach,
/// `None` when the owner is unscoped, the sentinel when claims conflict or
/// are malformed.
fn owner_tenant_role(owner_roles: &[String]) -> Option<String> {
    nanosiem_core::auth::explicit_tenant_from_roles(owner_roles).map(|t| format!("tenant:{t}"))
}

impl AuthState {
    /// Create a new auth state
    pub fn new(
        token_service: TokenService,
        api_key_service: Option<ApiKeyService>,
        auth_enabled: bool,
    ) -> Self {
        Self {
            token_service: Arc::new(token_service),
            api_key_service: api_key_service.map(Arc::new),
            auth_enabled,
            permission_resolver: None,
            source_scope_resolver: None,
            user_status_resolver: None,
            agentlane_gate: None,
            owner_tenant_claims: None,
            mssp_session_verifier: None,
        }
    }

    /// Create from JWT secret (minimal setup for microservices)
    pub fn from_jwt_secret(jwt_secret: &str) -> Self {
        let mut token_config = TokenConfig::new(jwt_secret.to_string());
        if let Ok(iss) = std::env::var("JWT_ISSUER") {
            if !iss.trim().is_empty() {
                token_config = token_config.with_issuer(iss);
            }
        }
        if let Ok(aud) = std::env::var("JWT_AUDIENCE") {
            if !aud.trim().is_empty() {
                token_config = token_config.with_audience(aud);
            }
        }
        let token_service = TokenService::new(token_config);

        Self {
            token_service: Arc::new(token_service),
            api_key_service: None,
            auth_enabled: true,
            permission_resolver: None,
            source_scope_resolver: None,
            user_status_resolver: None,
            agentlane_gate: None,
            owner_tenant_claims: None,
            mssp_session_verifier: None,
        }
    }

    /// Create with API key service
    pub fn with_api_key_service(mut self, api_key_service: ApiKeyService) -> Self {
        self.api_key_service = Some(Arc::new(api_key_service));
        self
    }

    /// Set the permission resolver for server-side permission resolution
    pub fn with_permission_resolver(mut self, resolver: PermissionResolver) -> Self {
        self.permission_resolver = Some(Arc::new(resolver));
        self
    }

    /// Set the source-scope resolver for fail-closed per-user source deny-set
    /// resolution (mirrors `with_permission_resolver`).
    pub fn with_source_scope_resolver(mut self, resolver: SourceScopeResolver) -> Self {
        self.source_scope_resolver = Some(Arc::new(resolver));
        self
    }

    /// F-32: set the user-status resolver so the JWT path rejects disabled/
    /// locked/deleted users and pre-revocation access tokens.
    pub fn with_user_status_resolver(mut self, resolver: UserStatusResolver) -> Self {
        self.user_status_resolver = Some(Arc::new(resolver));
        self
    }

    /// P0-5: attach the Agent Lane data-plane gate (`PgAgentLaneGate` in production
    /// or `InMemoryAgentLaneGate` in tests).
    pub fn with_agentlane_gate(mut self, gate: Arc<dyn AgentLaneGateStore>) -> Self {
        self.agentlane_gate = Some(gate);
        self
    }

    /// Mythos f010: attach the credential-owner tenant claim resolver.
    pub fn with_owner_tenant_claims(mut self, store: Arc<dyn OwnerTenantClaimStore>) -> Self {
        self.owner_tenant_claims = Some(store);
        self
    }

    /// Attach the opt-in MSSP enclave session verifier so exchanged MSSP analyst tokens
    /// validate live against `mssp_enclave_sessions` + `mssp_enclave_revoked_jtis`.
    pub fn with_mssp_session_verifier(
        mut self,
        verifier: Option<Arc<dyn MsspSessionVerifier>>,
    ) -> Self {
        self.mssp_session_verifier = verifier;
        self
    }

    /// Disable authentication (for development/testing)
    pub fn disabled() -> Self {
        let token_config = TokenConfig::new("disabled".to_string());
        let token_service = TokenService::new(token_config);

        Self {
            token_service: Arc::new(token_service),
            api_key_service: None,
            auth_enabled: false,
            permission_resolver: None,
            source_scope_resolver: None,
            user_status_resolver: None,
            agentlane_gate: None,
            owner_tenant_claims: None,
            mssp_session_verifier: None,
        }
    }
}

/// Validates an MSSP enclave-adapter JWT (`mssp:*`) against the live enclave session &
/// revocation registry and stamps its least-privilege permission set.
///
/// Fast-path returns `Ok(false)` immediately when no `mssp:*` role is present (zero overhead
/// on standard deployments). Fails closed (`401`) when dormant or revoked, `503` on PG errors.
async fn resolve_mssp_enclave_jwt(
    auth_state: &AuthState,
    claims: &mut TokenClaims,
) -> Result<bool, Response> {
    if !has_mssp_role(&claims.roles) {
        return Ok(false);
    }

    let Some(ref verifier) = auth_state.mssp_session_verifier else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized(
                "MSSP enclave session is not enabled on this deployment",
            )),
        )
            .into_response());
    };

    let has_analyst = claims.roles.iter().any(|r| r == MSSP_ROLE_SOC_ANALYST);
    let has_admin = claims.roles.iter().any(|r| r == MSSP_ROLE_ENCLAVE_ADMIN);
    if has_analyst == has_admin {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized(
                "Invalid or conflicting MSSP grant role claims",
            )),
        )
            .into_response());
    }
    let Some(grant_id) = claims.sid else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized(
                "MSSP enclave session token missing grant sid",
            )),
        )
            .into_response());
    };
    let expected_role = if has_admin {
        "enclave_admin"
    } else {
        "soc_analyst"
    };

    match verifier
        .verify_active_session(grant_id, claims.sub, expected_role)
        .await
    {
        Ok(verified_role) => {
            claims.roles.retain(|r| !r.eq_ignore_ascii_case("admin"));
            claims.permissions = if verified_role == "enclave_admin" {
                mssp_enclave_admin_permissions()
            } else {
                mssp_soc_analyst_permissions()
            };
            Ok(true)
        }
        Err(MsspSessionCheckError::Storage(_)) => Err(revocation_unavailable_response()),
        Err(MsspSessionCheckError::Unauthorized(_)) => Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized(
                "MSSP enclave session is invalid, expired, or revoked",
            )),
        )
            .into_response()),
    }
}

/// Resolve the per-user SOURCE-scope deny set, FAILING CLOSED on registry
/// unavailability.
///
/// On success returns the resolved [`ScopeSet`](nanosiem_core::auth::ScopeSet).
/// On failure returns the HTTP 503 [`Response`] the caller MUST return — the
/// request is never allowed to proceed unscoped (an empty/partial deny set is
/// never substituted on error).
///
/// When no resolver is attached (minimal/legacy `AuthState` that never wired
/// source-scoping) the deny set is empty (unrestricted). That is the
/// feature-not-configured path — distinct from the resolver erroring — and
/// preserves prior behavior for setups without a PG-backed resolver.
async fn resolve_denied_sources(
    auth_state: &AuthState,
    user_id: Uuid,
    roles: &[String],
    permissions: &[String],
    known_generation: Option<i64>,
) -> Result<nanosiem_core::auth::ScopeSet, Response> {
    let Some(resolver) = auth_state.source_scope_resolver.as_ref() else {
        return Ok(nanosiem_core::auth::ScopeSet::default());
    };
    match resolver
        .resolve_with_generation(user_id, roles, permissions, known_generation)
        .await
    {
        Ok(scope) => Ok(scope),
        Err(e) => {
            tracing::error!(
                error = %e,
                "Source-scope registry unavailable — failing closed (503)"
            );
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AuthErrorResponse {
                    error: "source_scope_unavailable".to_string(),
                    message: "Source-scope authorization is temporarily unavailable".to_string(),
                }),
            )
                .into_response())
        }
    }
}

/// NAN-6308: the same check refuses a token whose login session was ended and
/// replaces `claims.roles` (tenant claims included) with the roles the user
/// holds now, so neither outlives the change until the token expires.
///
/// F-32 + CP-10: enforce that the JWT principal is still `active` and that the
/// token was issued after any forced-revocation watermark, returning the
/// freshly-fetched `users.authz_generation` so downstream `PermissionResolver`
/// and `SourceScopeResolver` reuse it in 1 total PG round-trip while preserving
/// 100% of NAN-3904 instant revocation.
///
/// FAIL-CLOSED (mirrors [`resolve_denied_sources`]): a resolver error returns the
/// 503 [`Response`] the caller MUST return — never proceeds as if active. A
/// non-active status or pre-revocation token returns 401. No resolver configured
/// → gate skipped (back-compat, returns `Ok(None)`). ONLY the JWT path calls this;
/// the API-key path checks the owner's status inside `ApiKeyService::validate_key`.
async fn enforce_user_status(
    auth_state: &AuthState,
    claims: &mut nanosiem_core::auth::TokenClaims,
) -> Result<Option<i64>, Response> {
    let Some(resolver) = auth_state.user_status_resolver.as_ref() else {
        return Ok(None);
    };
    let user_id = claims.sub;
    match resolver.admit_token(claims).await {
        Ok(None) => Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized(
                "Account is not active or the session has been revoked",
            )),
        )
            .into_response()),
        Ok(Some(snapshot)) => Ok(snapshot.authz_generation),
        Err(e) => {
            tracing::error!(
                error = %e,
                user_id = %user_id,
                "user-status resolution failed — failing closed (503)"
            );
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AuthErrorResponse {
                    error: "user_status_unavailable".to_string(),
                    message: "Account status is temporarily unavailable".to_string(),
                }),
            )
                .into_response())
        }
    }
}

/// Main authentication middleware for the Search Service
///
/// Validates JWT tokens from Authorization header or API keys from X-API-Key header.
/// Allows public endpoints (health, ready, metrics) without authentication.

/// NAN-6032 (P0-5): structured Agent Lane gate error payload matching `/api/agentlane/*`.
#[derive(Serialize)]
struct AgentLaneGateErrorResponse {
    error: AgentLaneGateErrorBody,
}

#[derive(Serialize)]
struct AgentLaneGateErrorBody {
    code: &'static str,
    message: String,
}

fn agentlane_gate_error_response(
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> Response {
    let mut resp = (
        status,
        Json(AgentLaneGateErrorResponse {
            error: AgentLaneGateErrorBody {
                code,
                message: message.into(),
            },
        }),
    )
        .into_response();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        resp.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("5"),
        );
    }
    resp
}

/// NAN-6032 (P0-5) + NAN-6099: fail-closed Agent Lane license & settings loader.
///
/// Always enforces `settings.license_suspended_at.is_none()` immediately (even for internal
/// Hunts tokens). Returns `AgentLaneSettingsState` so `nal_*` token authentication can allow
/// `purpose = "hunts"` when `!settings.enabled` while still requiring `settings.enabled == true`
/// for external tokens and non-`nal_*` callers.
async fn load_agentlane_settings(
    gate: &dyn AgentLaneGateStore,
) -> Result<AgentLaneSettingsState, Response> {
    match gate.load_settings().await {
        Ok(Some(settings)) => {
            if settings.license_suspended_at.is_some() {
                return Err(agentlane_gate_error_response(
                    StatusCode::FORBIDDEN,
                    "AGENTLANE_LICENSE_SUSPENDED",
                    "Agent Lane access is suspended due to license status",
                ));
            }
            Ok(settings)
        }
        Ok(None) | Err(AgentLaneGateError::TableMissing) => Err(agentlane_gate_error_response(
            StatusCode::FORBIDDEN,
            "AGENTLANE_DISABLED",
            "Agent Lane is not enabled in this deployment",
        )),
        Err(AgentLaneGateError::Database(err)) => {
            tracing::error!(error = %err, "Agent Lane settings check failed — failing closed (503)");
            Err(agentlane_gate_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "AGENTLANE_UNAVAILABLE",
                "Agent Lane control plane is temporarily unavailable; retry shortly",
            ))
        }
    }
}

fn agentlane_disabled_response() -> Response {
    agentlane_gate_error_response(
        StatusCode::FORBIDDEN,
        "AGENTLANE_DISABLED",
        "Agent Lane is disabled by administrator settings",
    )
}

/// NAN-6032 (P0-5) + NAN-6099: constant-time `Authorization: Bearer nal_<id>_<secret>`
/// authentication, per-purpose enablement enforcement (`purpose = "hunts"` allowed when
/// `!settings.enabled` while license is active; external tokens require `settings.enabled`),
/// CIDR allowlist enforcement, per-token `QuotaTier` binding, and async login-failure accounting.
async fn authenticate_agentlane_nal_token(
    auth_state: &AuthState,
    gate: &Arc<dyn AgentLaneGateStore>,
    settings: &AgentLaneSettingsState,
    raw_token: &str,
    ip_address: Option<String>,
    request: &mut Request,
) -> Result<(), Response> {
    use crate::agentlane_gate::{
        ip_in_cidrs, parse_nal_token, quota_for_tier_name, verify_nal_secret,
    };
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};

    let Some((token_id, secret)) = parse_nal_token(raw_token) else {
        if !settings.enabled {
            return Err(agentlane_disabled_response());
        }
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized("Invalid Agent Lane token")),
        )
            .into_response());
    };

    let record = match gate.load_token(token_id).await {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            if !settings.enabled {
                return Err(agentlane_disabled_response());
            }
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(AuthErrorResponse::unauthorized("Invalid Agent Lane token")),
            )
                .into_response());
        }
        Err(AgentLaneGateError::TableMissing) => {
            return Err(agentlane_gate_error_response(
                StatusCode::FORBIDDEN,
                "AGENTLANE_DISABLED",
                "Agent Lane is not enabled in this deployment",
            ));
        }
        Err(AgentLaneGateError::Database(err)) => {
            tracing::error!(token_id = %token_id, error = %err, "Agent Lane token lookup failed — failing closed (503)");
            return Err(agentlane_gate_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "AGENTLANE_UNAVAILABLE",
                "Agent Lane authentication is temporarily unavailable; retry shortly",
            ));
        }
    };

    let is_hunts = record.purpose.eq_ignore_ascii_case("hunts");
    if !settings.enabled && !is_hunts {
        return Err(agentlane_disabled_response());
    }

    let now = chrono::Utc::now();
    let secret_ok = verify_nal_secret(secret, &record.secret_salt, &record.secret_hash);
    let not_revoked = record.revoked_at.is_none();
    let not_expired = record.expires_at.is_none_or(|exp| exp > now);

    if !secret_ok || !not_revoked || !not_expired {
        let gate_bg = Arc::clone(gate);
        let ip_bg = ip_address.clone();
        tokio::spawn(async move {
            gate_bg
                .record_token_usage(
                    token_id,
                    ip_bg,
                    now,
                    AgentLaneUsageDelta {
                        login_failures: 1,
                        ..Default::default()
                    },
                )
                .await;
        });
        if !settings.enabled && !secret_ok {
            return Err(agentlane_disabled_response());
        }
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized(
                "Invalid, revoked, or expired Agent Lane token",
            )),
        )
            .into_response());
    }

    require_active_token_owner(auth_state, record.owner_id, &record.purpose).await?;

    let net_cidrs = match gate.load_network_allow_cidrs().await {
        Ok(cidrs) => cidrs,
        Err(AgentLaneGateError::TableMissing) => Vec::new(),
        Err(AgentLaneGateError::Database(err)) => {
            tracing::error!(token_id = %token_id, error = %err, "Agent Lane network allowlist lookup failed — failing closed (503)");
            return Err(agentlane_gate_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "AGENTLANE_UNAVAILABLE",
                "Agent Lane network allowlist is temporarily unavailable; retry shortly",
            ));
        }
    };

    let effective_cidrs: &[String] = if !record.ip_allowlist.is_empty() {
        &record.ip_allowlist
    } else {
        &net_cidrs
    };

    let ip_allowed = if effective_cidrs.is_empty() {
        // Fail closed for external tokens when neither token nor install allowlist is configured.
        record.purpose.eq_ignore_ascii_case("internal") || is_hunts
    } else {
        ip_address
            .as_deref()
            .is_some_and(|ip| ip_in_cidrs(ip, effective_cidrs))
    };

    if !ip_allowed {
        let gate_bg = Arc::clone(gate);
        let ip_bg = ip_address.clone();
        tokio::spawn(async move {
            gate_bg
                .record_token_usage(
                    token_id,
                    ip_bg,
                    now,
                    AgentLaneUsageDelta {
                        refused: 1,
                        ..Default::default()
                    },
                )
                .await;
        });
        tracing::warn!(
            token_id = %token_id,
            client_ip = ?ip_address,
            "Agent Lane request denied by CIDR allowlist"
        );
        return Err(agentlane_gate_error_response(
            StatusCode::FORBIDDEN,
            "AGENTLANE_IP_DENIED",
            "Client IP address is not permitted by Agent Lane CIDR allowlist",
        ));
    }

    let mut roles = vec!["agentlane_token".to_string()];
    // Mythos f010: the token runs in its OWNER's tenant, not the default one.
    attach_owner_tenant_claim(auth_state, record.owner_id, &mut roles).await?;
    let mut perms = vec![permissions::SEARCH_EXECUTE.to_string()];
    if is_hunts {
        perms.push(permissions::DETECTIONS_VIEW.to_string());
    }
    let denied_sources =
        resolve_denied_sources(auth_state, record.id, &roles, &perms, None).await?;

    let claims = TokenClaims {
        sid: None,
        iss: DEFAULT_TOKEN_ISSUER.to_string(),
        aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
        sub: record.id,
        roles,
        permissions: perms,
        exp: record
            .expires_at
            .map(|e| e.timestamp())
            .unwrap_or(i64::MAX),
        iat: now.timestamp(),
        jti: Uuid::now_v7(),
        purpose: "agentlane".to_string(),
    };
    let auth_context = AuthContext {
        claims: claims.clone(),
        is_api_key: true,
        api_key_id: Some(record.id),
        api_key_owner: record.owner_id,
        denied_sources,
        agent_credential: true,
    };
    let token_ctx = AgentLaneTokenContext {
        token_id: record.id,
        token_name: record.name,
        quota: quota_for_tier_name(&record.quota_tier),
        quota_tier: record.quota_tier,
        client_ip: ip_address,
        purpose: record.purpose,
    };
    let client = client_context(request);
    request.extensions_mut().insert(client);
    request.extensions_mut().insert(auth_context);
    request.extensions_mut().insert(claims);
    request.extensions_mut().insert(token_ctx);
    Ok(())
}

/// NAN-5214: the JWT revocation denylist (Valkey) could not be read. Refuse
/// the request with 503 + Retry-After: never 200 for a token that may have
/// been revoked, and never 401 (the UI would treat a store outage as a
/// logout).
pub fn revocation_unavailable_response() -> Response {
    let mut response = (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(AuthErrorResponse {
            error: "revocation_status_unavailable".to_string(),
            message: "Session status is temporarily unavailable. Please retry shortly.".to_string(),
        }),
    )
        .into_response();
    response.headers_mut().insert(
        axum::http::header::RETRY_AFTER,
        axum::http::HeaderValue::from_static("2"),
    );
    response
}

pub async fn auth_middleware(
    State(auth_state): State<AuthState>,
    mut request: Request,
    next: Next,
) -> Result<Response, Response> {
    // Skip auth if not enabled
    if !auth_state.auth_enabled {
        return Ok(next.run(request).await);
    }

    // Skip auth for CORS preflight requests (OPTIONS method)
    // These are handled by the CORS layer and don't include auth headers
    if request.method() == axum::http::Method::OPTIONS {
        return Ok(next.run(request).await);
    }

    let path = request.uri().path().to_string();

    // Skip auth for public endpoints
    if is_public_endpoint(&path) {
        return Ok(next.run(request).await);
    }

    // Extract ConnectInfo from request extensions (set by into_make_service_with_connect_info)
    let connect_info = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let ip_address = extract_ip_address(&request, connect_info.as_ref());

    // P0-5 + NAN-6099: Dedicated Agent Lane data-plane gate on `/api/agentlane/{npl,sql,schema}`:
    // (a) always enforce fail-closed `license_suspended_at.is_none()`,
    // (b) authenticate `Bearer nal_<id>_<secret>` first so `purpose = "hunts"` succeeds even when
    //     external Agent Lane (`settings.enabled`) is off,
    // (c) `agent_lane = true` API keys (`X-API-Key` or `Authorization: Bearer`) work on
    //     `/api/agentlane/*` with zero gateway/CIDR/toggle ceremony (still license-gated!),
    //     while legacy external `nal_*` tokens, JWTs, and regular API keys still require
    //     `settings.enabled == true`.
    let agentlane_path = is_agentlane_path(&path);
    let mut agentlane_settings: Option<AgentLaneSettingsState> = None;
    if agentlane_path {
        if let Some(ref gate) = auth_state.agentlane_gate {
            let settings = match load_agentlane_settings(gate.as_ref()).await {
                Ok(s) => s,
                Err(response) => return Err(response),
            };
            if let Some(token) = extract_bearer_token(&request) {
                if token.starts_with(crate::agentlane_gate::NAL_TOKEN_PREFIX) {
                    authenticate_agentlane_nal_token(
                        &auth_state,
                        gate,
                        &settings,
                        &token,
                        ip_address,
                        &mut request,
                    )
                    .await?;
                    if let Some(auth_ctx) = request.extensions().get::<AuthContext>() {
                        reject_invalid_tenant_claim(auth_ctx)?;
                    }
                    let req_tenant = request
                        .extensions()
                        .get::<AuthContext>()
                        .and_then(AuthContext::explicit_tenant_id)
                        .unwrap_or_else(
                            nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id,
                        );
                    return Ok(
                        nanosiem_core::search::external_executor::with_gdpr_tenant(
                            req_tenant,
                            next.run(request),
                        )
                        .await,
                    );
                }
            }
            agentlane_settings = Some(settings);
        }
    }

    // Try JWT token first (Authorization: Bearer <token>)
    if let Some(token) = extract_bearer_token(&request) {
        match auth_state
            .token_service
            .validate_access_token_async(&token)
            .await
        {
            Ok(mut claims) => {
                if agentlane_settings.as_ref().is_some_and(|s| !s.enabled) {
                    return Err(agentlane_disabled_response());
                }
                if claims.purpose != "access" {
                    tracing::debug!("Rejected token with purpose={}", claims.purpose);
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        Json(AuthErrorResponse::unauthorized("Invalid token purpose")),
                    )
                        .into_response());
                }
                // Opt-in MSSP enclave sessions validate live against `mssp_enclave_sessions`
                // + `mssp_enclave_revoked_jtis` instead of the customer's local `users` table.
                let authz_generation = if resolve_mssp_enclave_jwt(&auth_state, &mut claims).await?
                {
                    None
                } else {
                    // F-32 + CP-10: reject disabled/locked/deleted users and pre-revocation
                    // tokens (fail-closed 503 on lookup error) and reuse the fetched
                    // `users.authz_generation` for downstream permission & source-scope checks.
                    let gen = enforce_user_status(&auth_state, &mut claims).await?;
                    // Resolve permissions server-side (not stored in JWT)
                    if let Some(ref resolver) = auth_state.permission_resolver {
                        claims.permissions = resolver
                            .resolve_with_roles_and_generation(claims.sub, &claims.roles, gen)
                            .await;
                    }
                    gen
                };
                // Resolve the per-user source-scope deny set (fail closed → 503).
                let denied_sources = resolve_denied_sources(
                    &auth_state,
                    claims.sub,
                    &claims.roles,
                    &claims.permissions,
                    authz_generation,
                )
                .await?;
                let mut auth_context = AuthContext::from_jwt(claims.clone());
                auth_context.denied_sources = denied_sources;
                reject_invalid_tenant_claim(&auth_context)?;
                let req_tenant = auth_context
                    .explicit_tenant_id()
                    .unwrap_or_else(
                        nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id,
                    );
                // NAN-5571: IP, user agent and X-Nano-Origin for handler audit events.
                let client = client_context(&request);
                request.extensions_mut().insert(client);
                request.extensions_mut().insert(auth_context);
                request.extensions_mut().insert(claims);
                return Ok(
                    nanosiem_core::search::external_executor::with_gdpr_tenant(
                        req_tenant,
                        next.run(request),
                    )
                    .await,
                );
            }
            Err(nanosiem_core::auth::TokenError::RevocationUnavailable) => {
                return Err(revocation_unavailable_response());
            }
            Err(e) => {
                tracing::warn!(error = %e, "JWT validation failed");
                // Fall through to try API key
            }
        }
    }

    // Try API key (X-API-Key header, or Authorization: Bearer fallback on /api/agentlane/*)
    let api_key_candidate = extract_api_key(&request).or_else(|| {
        agentlane_path
            .then(|| extract_bearer_token(&request))
            .flatten()
            .filter(|t| !t.starts_with(crate::agentlane_gate::NAL_TOKEN_PREFIX))
    });
    if let Some(api_key) = api_key_candidate {
        if let Some(ref api_key_service) = auth_state.api_key_service {
            match api_key_service
                .validate_key(&api_key, ip_address.as_deref())
                .await
            {
                Ok(info) => {
                    if !info.agent_lane && agentlane_settings.as_ref().is_some_and(|s| !s.enabled) {
                        return Err(agentlane_disabled_response());
                    }
                    let mut auth_context = AuthContext::from_api_key(&info);
                    // Mythos f010: carry the key OWNER's tenant claim; the
                    // synthetic `["api_key"]` role set otherwise resolves to
                    // the deployment default tenant for every key.
                    attach_owner_tenant_claim(
                        &auth_state,
                        info.user_id,
                        &mut auth_context.claims.roles,
                    )
                    .await?;
                    // Resolve the per-user source-scope deny set (fail closed → 503).
                    // NOTE: the API-key principal's `sub` is the KEY id (not the
                    // owner), so it resolves to empty groups => deny-all-restricted.
                    // That fail-closed default for API keys is intended — keep it.
                    // A key that itself carries `source_scopes:view_all` bypasses
                    // (NAN-1841): the bypass is a POSITIVE permission check on the
                    // key's own permission set, applied inside `resolve`.
                    let denied_sources = resolve_denied_sources(
                        &auth_state,
                        auth_context.claims.sub,
                        &auth_context.claims.roles,
                        &auth_context.claims.permissions,
                        None,
                    )
                    .await?;
                    auth_context.denied_sources = denied_sources;
                    reject_invalid_tenant_claim(&auth_context)?;
                    let req_tenant = auth_context
                        .explicit_tenant_id()
                        .unwrap_or_else(
                            nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id,
                        );
                    let claims = auth_context.claims.clone();
                    let client = client_context(&request);
                    request.extensions_mut().insert(client);
                    request.extensions_mut().insert(auth_context);
                    request.extensions_mut().insert(claims);
                    return Ok(
                        nanosiem_core::search::external_executor::with_gdpr_tenant(
                            req_tenant,
                            next.run(request),
                        )
                        .await,
                    );
                }
                Err(e) => {
                    tracing::warn!(error = %e, "API key validation failed");

                    let (status, message) = match e {
                        ApiKeyServiceError::Disabled => {
                            (StatusCode::UNAUTHORIZED, "API key is disabled")
                        }
                        ApiKeyServiceError::Expired => {
                            (StatusCode::UNAUTHORIZED, "API key has expired")
                        }
                        ApiKeyServiceError::RateLimitExceeded => {
                            (StatusCode::TOO_MANY_REQUESTS, "Rate limit exceeded")
                        }
                        // NAN-5044: owner permissions unknown → fail closed, retryable.
                        ApiKeyServiceError::OwnerPermissionsUnavailable => (
                            StatusCode::SERVICE_UNAVAILABLE,
                            "API key permissions are temporarily unavailable; retry shortly",
                        ),
                        _ => (StatusCode::UNAUTHORIZED, "Invalid API key"),
                    };

                    return Err(
                        (status, Json(AuthErrorResponse::unauthorized(message))).into_response()
                    );
                }
            }
        }
    }

    // No valid authentication found
    tracing::warn!(path = %path, "Unauthenticated request denied");

    Err((
        StatusCode::UNAUTHORIZED,
        Json(AuthErrorResponse::unauthorized("Authentication required")),
    )
        .into_response())
}

/// Middleware that intercepts plain-text error responses from axum extractor
/// rejections and replaces them with sanitized JSON error responses.
///
/// Axum's Path<T>, Query<T>, and Json<T> extractors return plain-text errors
/// that reflect raw user input verbatim — a reflected XSS vector.
/// This replaces them with safe JSON responses that omit the original input.
pub async fn sanitize_error_responses(request: Request, next: Next) -> Response {
    let response = next.run(request).await;

    let status = response.status();

    // Only intercept 400 and 422 responses with text/plain content type
    // (axum's default format for extractor rejections)
    if status != StatusCode::BAD_REQUEST && status != StatusCode::UNPROCESSABLE_ENTITY {
        return response;
    }

    let is_plain_text = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.starts_with("text/plain"))
        .unwrap_or(false);

    if !is_plain_text {
        return response;
    }

    // Discard the original body which contains unsanitized user input
    let (parts, _body) = response.into_parts();
    tracing::debug!(status = %status, "Sanitized plain-text extractor rejection");

    let message = if status == StatusCode::UNPROCESSABLE_ENTITY {
        "Invalid request body"
    } else {
        "Invalid request"
    };

    let error_body = crate::error::ErrorResponse {
        error: crate::error::ErrorDetail::Simple {
            code: "VALIDATION_ERROR".to_string(),
            message: message.to_string(),
        },
    };

    let mut sanitized = Json(error_body).into_response();
    *sanitized.status_mut() = parts.status;
    // Preserve request-id header if present
    if let Some(req_id) = parts.headers.get("x-request-id") {
        sanitized
            .headers_mut()
            .insert("x-request-id", req_id.clone());
    }

    sanitized
}

/// NAN-4664: every HTTP search runs with an admission wait budget: the
/// caller's `x-nano-admission-wait-ms` (agents and API callers opt into a
/// longer wait, `0` fails fast), else
/// [`nanosiem_core::search::admission::DEFAULT_ADMISSION_WAIT`]. Admission
/// caps it at the configured `queue_timeout_ms`. NAN-4703: it also sets the
/// request's query class from `x-nano-query-class` (an agent credential is
/// always the agent class).
pub async fn admission_wait_budget_middleware(request: Request, next: Next) -> Response {
    use nanosiem_core::search::admission;
    let headers = request.headers();
    let header = headers
        .get(admission::ADMISSION_WAIT_HEADER)
        .and_then(|value| value.to_str().ok());
    // An atomic caller (`x-nano-accept-async: 0`, e.g. shipped desktop
    // builds) can never be handed a job, so without its own budget it keeps
    // the full configured queue wait it always had instead of a 429 at 60 s.
    let atomic = headers
        .get("x-nano-accept-async")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim() == "0");
    let budget = if header.is_none() && atomic {
        std::time::Duration::MAX
    } else {
        admission::request_wait_budget(header)
    };
    // The header can only lower a caller's class, never raise an agent
    // credential (from auth, which runs first) to human.
    let agent_credential = request
        .extensions()
        .get::<AuthContext>()
        .is_some_and(|auth| auth.agent_credential);
    let class = admission::resolve_query_class(
        agent_credential,
        headers
            .get(admission::QUERY_CLASS_HEADER)
            .and_then(|value| value.to_str().ok()),
    );
    // NAN-5456: attribute AI-search refusals and lookup fetches in this request (the
    // handlers check before the engine sets the request actor).
    let caller = request
        .extensions()
        .get::<AuthContext>()
        .map(|auth| search_audit_caller(auth, &request));
    let run = admission::with_wait_budget(budget, admission::with_query_class(class, next.run(request)));
    match caller {
        Some(caller) => nanosiem_core::search::ai_command_policy::with_search_audit_caller(caller, run).await,
        None => run.await,
    }
}

// ============================================================================
// Product-view memory budget (NAN-3282)
// ============================================================================

/// Product views assembled in this process from ClickHouse answers, by route,
/// with the view name their memory ledger reports. Each request on one of
/// these routes runs under its own [`nanosiem_core::search::view_memory`]
/// ledger: every ClickHouse response it reads is charged (before decode)
/// against the per-request budget and reserved from the process-wide view
/// budget.
pub(crate) const PRODUCT_VIEW_MEMORY_ROUTES: &[(&str, &str)] = &[
    ("/api/search/asset-dossier", "asset-dossier"),
    ("/api/search/asset-events", "asset-events"),
    ("/api/search/asset-artifacts", "asset-artifacts"),
    ("/api/search/asset-true-time-range", "asset-time-range"),
    ("/api/search/cloud-overview", "cloud-overview"),
    ("/api/search/cloud-dossier", "cloud-dossier"),
    ("/api/search/cloud-events", "cloud-events"),
    ("/api/search/cloud-user-timeline", "cloud-user-timeline"),
    ("/api/search/cloud-entity-pivot", "cloud-entity-pivot"),
    ("/api/search/tree-page", "tree-page"),
];

pub(crate) fn product_view_memory_name(path: &str) -> Option<&'static str> {
    PRODUCT_VIEW_MEMORY_ROUTES
        .iter()
        .find(|(route, _)| *route == path)
        .map(|(_, view)| *view)
}

/// NAN-3282: run a product-view request under a fresh view-memory ledger.
/// The ledger (and its share of the process budget) is released when the
/// handler returns. Other routes pass through untouched.
pub async fn product_view_memory_middleware(request: Request, next: Next) -> Response {
    match product_view_memory_name(request.uri().path()) {
        Some(view) => nanosiem_core::search::view_memory::scoped(view, next.run(request)).await,
        None => next.run(request).await,
    }
}

// ============================================================================
// IP Allowlist Middleware
// ============================================================================

/// Endpoints that bypass IP allowlist checks (infrastructure probes)
const IP_BYPASS_ENDPOINTS: &[&str] = &["/health", "/ready", "/livez", "/metrics"];

/// State for the IP allowlist middleware
#[derive(Clone)]
pub struct IpAllowlistState {
    pub service: Arc<IpAllowlistService>,
    pub scope: IpAllowlistScope,
}

/// IP-denied response body
#[derive(Serialize)]
struct IpDeniedResponse {
    error: IpDeniedError,
}

#[derive(Serialize)]
struct IpDeniedError {
    code: &'static str,
    message: String,
}

/// IP allowlist middleware — blocks requests from IPs not on the allowlist.
/// Runs before auth middleware so denied IPs never reach authentication.
pub async fn ip_allowlist_middleware(
    State(state): State<IpAllowlistState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();

    for bypass in IP_BYPASS_ENDPOINTS {
        if path == *bypass {
            return next.run(request).await;
        }
    }

    let connect_info = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    // NAN-5015: the shared trusted-proxy gate, keeping where the address came
    // from so only a socket-derived loopback address gets the local pass.
    let client_ip =
        nanosiem_api_lib::extract_client_ip_origin(request.headers(), connect_info.as_ref());

    let (ip_str, from_socket) = match client_ip {
        Some(ref ip) => (ip.ip.as_str(), ip.from_socket),
        None => {
            tracing::warn!(
                "Could not extract client IP for allowlist check — denying request to {}",
                path
            );
            return ip_denied_response("unknown");
        }
    };

    match state
        .service
        .is_allowed_client(ip_str, from_socket, state.scope)
        .await
    {
        AllowlistDecision::Allowed => {}
        AllowlistDecision::Denied => {
            tracing::info!(ip = %ip_str, path = %path, scope = %state.scope, "IP denied by allowlist");
            return ip_denied_response(ip_str);
        }
        // NAN-5077: rules could not be loaded — fail closed (the service
        // logs the load error once per retry window, not per request).
        AllowlistDecision::Unavailable => {
            tracing::debug!(ip = %ip_str, path = %path, scope = %state.scope, "IP allowlist unavailable — refusing");
            return ip_allowlist_unavailable_response();
        }
    }

    next.run(request).await
}

fn ip_denied_response(ip: &str) -> Response {
    let body = IpDeniedResponse {
        error: IpDeniedError {
            code: "IP_DENIED",
            message: format!(
                "Your IP address ({}) is not authorized to access this service. Contact your administrator.",
                ip
            ),
        },
    };
    (StatusCode::FORBIDDEN, Json(body)).into_response()
}

/// NAN-5077: the allowlist rules could not be loaded, so the request is
/// refused without claiming the client is unlisted. 503 + Retry-After: the
/// condition clears by itself once PostgreSQL is reachable again.
fn ip_allowlist_unavailable_response() -> Response {
    let body = IpDeniedResponse {
        error: IpDeniedError {
            code: "IP_ALLOWLIST_UNAVAILABLE",
            message: "The IP allowlist could not be loaded, so access is refused until it can be. \
                      Retry shortly; if this persists, contact your administrator."
                .to_string(),
        },
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(axum::http::header::RETRY_AFTER, "5")],
        Json(body),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api_key_info(id: Uuid, owner: Option<Uuid>) -> ApiKeyInfo {
        ApiKeyInfo {
            id,
            name: "automation".to_string(),
            permissions: vec![],
            user_id: owner,
            agent_lane: false,
        }
    }

    /// NAN-2145: an API key's authorization principal (`claims.sub`) is the KEY
    /// id (NAN-2043), but the RESOURCE OWNER is the key's `user_id`. Using the
    /// key id as the `saved_searches.user_id` FK 500'd create; ownership must
    /// resolve to the owner while authz/source-scope stay key-scoped.
    #[test]
    fn ownership_user_id_uses_key_owner_not_key_id_for_api_keys() {
        let owner = Uuid::now_v7();
        let key_id = Uuid::now_v7();
        let ctx = AuthContext::from_api_key(&api_key_info(key_id, Some(owner)));
        assert_eq!(ctx.claims.sub, key_id, "authz principal stays the key id");
        assert_eq!(
            ctx.ownership_user_id(),
            Some(owner),
            "ownership resolves to the key owner"
        );
    }

    /// Fail closed rather than write a key id into a user FK.
    #[test]
    fn ownership_user_id_fails_closed_for_ownerless_key() {
        let ctx = AuthContext::from_api_key(&api_key_info(Uuid::now_v7(), None));
        assert_eq!(ctx.ownership_user_id(), None);
    }

    // ---- Mythos f010: credentials keep their owner's tenant scope ----

    fn state_with_owner_tenants(store: InMemoryOwnerTenantClaims) -> AuthState {
        AuthState::from_jwt_secret("f010-test-secret-f010-test-secret-0000")
            .with_owner_tenant_claims(Arc::new(store))
    }

    #[tokio::test]
    async fn f010_api_key_inherits_owner_tenant_claim() {
        let owner = Uuid::now_v7();
        let mut store = InMemoryOwnerTenantClaims::default();
        store.roles.insert(owner, vec!["tenant:acme".to_string()]);
        let state = state_with_owner_tenants(store);

        let mut ctx = AuthContext::from_api_key(&api_key_info(Uuid::now_v7(), Some(owner)));
        assert_eq!(ctx.explicit_tenant_id(), None, "pre-fix: key reads as unscoped");
        attach_owner_tenant_claim(&state, Some(owner), &mut ctx.claims.roles)
            .await
            .unwrap();
        assert_eq!(ctx.explicit_tenant_id().as_deref(), Some("acme"));
        assert_eq!(ctx.tenant_id(), "acme", "must not fall back to the default tenant");
    }

    #[tokio::test]
    async fn f010_agentlane_owner_tenant_is_attached_to_token_roles() {
        let owner = Uuid::now_v7();
        let mut store = InMemoryOwnerTenantClaims::default();
        store.roles.insert(owner, vec!["TENANT: globex".to_string()]);
        let state = state_with_owner_tenants(store);
        let mut roles = vec!["agentlane_token".to_string()];
        attach_owner_tenant_claim(&state, Some(owner), &mut roles)
            .await
            .unwrap();
        assert_eq!(roles, vec!["agentlane_token".to_string(), "tenant:globex".to_string()]);
    }

    #[tokio::test]
    async fn f010_owner_tenant_lookup_failure_fails_closed_503() {
        let state = state_with_owner_tenants(InMemoryOwnerTenantClaims {
            fail: true,
            ..Default::default()
        });
        let mut roles = vec!["api_key".to_string()];
        let resp = attach_owner_tenant_claim(&state, Some(Uuid::now_v7()), &mut roles)
            .await
            .unwrap_err();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// f110: a token without a living owner is refused; only the hunt runner's has none.
    #[tokio::test]
    async fn f110_agentlane_token_needs_an_active_owner() {
        let state = AuthState::from_jwt_secret("f110-test-secret-f110-test-secret-0000");
        let deleted_owner = require_active_token_owner(&state, None, "external").await;
        assert_eq!(deleted_owner.unwrap_err().status(), StatusCode::UNAUTHORIZED);
        assert!(require_active_token_owner(&state, None, "hunts").await.is_ok());

        // A disabled or locked owner, whatever the token is for.
        for purpose in ["external", "hunts"] {
            let disabled = token_owner_verdict(Some(Ok::<_, String>(false)), purpose);
            assert_eq!(disabled.unwrap_err().status(), StatusCode::UNAUTHORIZED);
            assert!(token_owner_verdict(Some(Ok::<_, String>(true)), purpose).is_ok());
        }

        // The owner's status cannot be read: refuse with 503, never let the token through.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://unused@127.0.0.1:1/nanosiem")
            .unwrap();
        let state = state.with_user_status_resolver(UserStatusResolver::new(pool));
        for purpose in ["external", "hunts"] {
            let unreadable = require_active_token_owner(&state, Some(Uuid::now_v7()), purpose).await;
            assert_eq!(unreadable.unwrap_err().status(), StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    #[test]
    fn f010_conflicting_owner_tenants_resolve_to_unmatchable_sentinel() {
        let role = owner_tenant_role(&["tenant:acme".into(), "tenant:globex".into()]);
        assert_eq!(role.as_deref(), Some(INVALID_TENANT_ROLE));
        assert_eq!(owner_tenant_role(&[]), None, "unscoped owner stays unscoped");
        // A malformed claim on the owner must not read as "unscoped".
        assert_eq!(
            owner_tenant_role(&["tenant:../etc".into()]).as_deref(),
            Some(INVALID_TENANT_ROLE)
        );
    }

    #[test]
    fn explicit_tenant_id_fails_closed_on_malformed_and_conflicting_claims() {
        use nanosiem_core::auth::INVALID_TENANT_SENTINEL;

        let make_ctx = |roles: &[&str]| {
            AuthContext::from_jwt(TokenClaims {
                sid: None,
                iss: "iss".to_string(),
                aud: "aud".to_string(),
                sub: Uuid::now_v7(),
                roles: roles.iter().map(|r| (*r).to_string()).collect(),
                permissions: vec![],
                exp: i64::MAX,
                iat: 0,
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            })
        };

        assert_eq!(make_ctx(&["analyst"]).explicit_tenant_id(), None);
        assert_eq!(
            make_ctx(&["analyst", "TENANT:acme-1"]).explicit_tenant_id().as_deref(),
            Some("acme-1")
        );
        assert_eq!(make_ctx(&["tenant:acme-1"]).tenant_id(), "acme-1");

        for bad_roles in [
            vec!["tenant:"],
            vec!["tenant:.."],
            vec!["tenant:../etc"],
            vec!["tenant:a:b"],
            vec!["tenant:a b"],
            vec!["tenant:acme", "tenant:globex"],
            vec!["tenant:acme", "tenant:../etc"],
        ] {
            let ctx = make_ctx(&bad_roles);
            assert_eq!(
                ctx.explicit_tenant_id().as_deref(),
                Some(INVALID_TENANT_SENTINEL),
                "malformed/conflicting {bad_roles:?} must fail closed"
            );
            assert_eq!(
                ctx.tenant_id(),
                INVALID_TENANT_SENTINEL,
                "malformed/conflicting {bad_roles:?} must never fall back to default tenant"
            );
        }
    }

    #[tokio::test]
    async fn f010_no_store_or_no_owner_keeps_single_tenant_behavior() {
        let state = AuthState::from_jwt_secret("f010-test-secret-f010-test-secret-0000");
        let mut roles = vec!["api_key".to_string()];
        attach_owner_tenant_claim(&state, Some(Uuid::now_v7()), &mut roles)
            .await
            .unwrap();
        assert_eq!(roles, vec!["api_key".to_string()]);
    }

    /// For a JWT session the owner IS `claims.sub` (behavior unchanged).
    #[test]
    fn ownership_user_id_is_sub_for_jwt_sessions() {
        let sub = Uuid::now_v7();
        let claims = TokenClaims {
            sid: None,
            iss: "iss".to_string(),
            aud: "aud".to_string(),
            sub,
            roles: vec![],
            permissions: vec![],
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        };
        let ctx = AuthContext::from_jwt(claims);
        assert_eq!(ctx.ownership_user_id(), Some(sub));
    }

    #[test]
    fn fable_p1_6_search_middleware_default_tenant_matches_vector_native_ingest_precedence() {
        assert_eq!(
            resolve_default_tenant_id_from_lookup(|k| match k {
                "NANO_VECTOR_NATIVE_TENANT_ID" => Some("acme".into()),
                "NANO_TENANT_ID" => Some("other".into()),
                _ => None,
            }),
            "acme"
        );
        assert_eq!(
            resolve_default_tenant_id_from_lookup(|k| match k {
                "NANO_VECTOR_NATIVE_TENANT_ID" => Some("".into()),
                "NANO_TENANT_ID" => Some("corp".into()),
                _ => None,
            }),
            "corp"
        );
        assert_eq!(
            resolve_default_tenant_id_from_lookup(|k| match k {
                "NANO_DEFAULT_TENANT_ID" => Some("staging".into()),
                "NANO_ORG_ID" => Some("org".into()),
                _ => None,
            }),
            "staging"
        );
        assert_eq!(
            resolve_default_tenant_id_from_lookup(|k| match k {
                "NANO_ORG_ID" => Some("org".into()),
                _ => None,
            }),
            "org"
        );
        assert_eq!(resolve_default_tenant_id_from_lookup(|_| None), "default");
    }

    #[tokio::test]
    async fn mssp_soc_analyst_session_works_on_search_and_honors_live_kill_switch() {
        use axum::{Extension, Router, body::Body, routing::get};
        use nanosiem_core::auth::mssp_session::BoxMsspSessionFuture;
        use std::collections::HashMap;
        use std::sync::Mutex;
        use tower::ServiceExt;

        struct MockMsspSessionStore {
            grants: Mutex<HashMap<Uuid, (Uuid, String, bool)>>,
        }

        impl MsspSessionVerifier for MockMsspSessionStore {
            fn verify_active_session(
                &self,
                grant_id: Uuid,
                actor_id: Uuid,
                expected_role: &str,
            ) -> BoxMsspSessionFuture<'_> {
                let res = {
                    let guard = self.grants.lock().unwrap();
                    match guard.get(&grant_id) {
                        Some((a, role, revoked))
                            if *a == actor_id && role == expected_role && !*revoked =>
                        {
                            Ok(role.clone())
                        }
                        _ => Err(MsspSessionCheckError::Unauthorized("revoked".into())),
                    }
                };
                Box::pin(async move { res })
            }
        }

        let secret = "mssp-search-test-secret-at-least-32-bytes!";
        let actor_id = Uuid::now_v7();
        let grant_id = Uuid::now_v7();
        let tokens = TokenService::new(TokenConfig::new(secret.to_string()));
        let (jwt, _, _) = tokens
            .create_bounded_access_token_for_session(
                actor_id,
                vec![MSSP_ROLE_SOC_ANALYST.to_string()],
                grant_id,
                300,
            )
            .unwrap();

        let store = Arc::new(MockMsspSessionStore {
            grants: Mutex::new(HashMap::from([(
                grant_id,
                (actor_id, "soc_analyst".to_string(), false),
            )])),
        });

        async fn search_probe(Extension(auth): Extension<AuthContext>) -> Json<serde_json::Value> {
            Json(serde_json::json!({
                "search_execute": auth.claims.has_permission(permissions::SEARCH_EXECUTE),
                "users_create": auth.claims.has_permission(permissions::USERS_CREATE),
                "settings_system": auth.claims.has_permission(permissions::SETTINGS_SYSTEM),
                "playbooks_run": auth.claims.has_permission(permissions::PLAYBOOKS_RUN),
            }))
        }

        // 1. Active soc_analyst token succeeds on nanosiem-search with least-privilege permissions.
        let active_state = AuthState::from_jwt_secret(secret)
            .with_mssp_session_verifier(Some(store.clone()));
        let app = Router::new()
            .route("/api/search", get(search_probe))
            .layer(axum::middleware::from_fn_with_state(
                active_state,
                auth_middleware,
            ));

        let resp = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/search")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["search_execute"], true);
        assert_eq!(body["users_create"], false);
        assert_eq!(body["settings_system"], false);
        assert_eq!(body["playbooks_run"], false);

        // 2. Customer kill-switch marks grant revoked -> nanosiem-search IMMEDIATELY returns 401!
        store.grants.lock().unwrap().get_mut(&grant_id).unwrap().2 = true;
        let resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/search")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Dormant deployment (mssp_session_verifier == None) rejects mssp:* token with 401!
        let dormant_app = Router::new()
            .route("/api/search", get(search_probe))
            .layer(axum::middleware::from_fn_with_state(
                AuthState::from_jwt_secret(secret),
                auth_middleware,
            ));
        let resp = dormant_app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/search")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn rc3_ws3_auth_middleware_rejects_invalid_tenant_sentinel_with_403() {
        use axum::{Router, body::Body, routing::get};
        use tower::ServiceExt;

        let secret = "invalid-tenant-403-test-secret-32-bytes!";
        let tokens = TokenService::new(TokenConfig::new(secret.to_string()));
        let app = Router::new()
            .route("/api/search", get(|| async { StatusCode::OK }))
            .layer(axum::middleware::from_fn_with_state(
                AuthState::from_jwt_secret(secret),
                auth_middleware,
            ));

        for bad_roles in [
            vec!["tenant:acme".to_string(), "tenant:globex".to_string()],
            vec!["tenant:../escape".to_string()],
            vec!["tenant:".to_string()],
        ] {
            let (jwt, _, _) = tokens
                .create_bounded_access_token_for_session(Uuid::now_v7(), bad_roles.clone(), Uuid::now_v7(), 300)
                .unwrap();
            let resp = app
                .clone()
                .oneshot(
                    axum::http::Request::builder()
                        .uri("/api/search")
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "malformed/conflicting tenant claims {bad_roles:?} MUST return HTTP 403 Forbidden instead of silent 200"
            );
        }

        // Mixed-case identical tenant roles normalize cleanly and succeed (HTTP 200).
        let (ok_jwt, _, _) = tokens
            .create_bounded_access_token_for_session(
                Uuid::now_v7(),
                vec!["Tenant: Acme".to_string(), "tenant:acme".to_string()],
                Uuid::now_v7(),
                300,
            )
            .unwrap();
        let ok_resp = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/api/search")
                    .header(header::AUTHORIZATION, format!("Bearer {ok_jwt}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
    }
}
