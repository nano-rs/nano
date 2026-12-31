// SPDX-License-Identifier: AGPL-3.0-or-later

//! Authentication and Authorization Middleware
//!
//! Requirements: 8.1, 8.3, 8.4, 8.6
//!
//! This module provides:
//! - JWT token validation from Authorization header
//! - API key validation from X-API-Key header
//! - Token claims injection into request extensions
//! - Public endpoint bypass
//! - Permission guard functions for route handlers

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{header, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use std::net::SocketAddr;
use std::sync::Arc;

use nanosiem_core::audit::ClientContext;
use nanosiem_core::auth::{
    ApiKeyService, ApiKeyServiceError, PermissionResolver, SourceScopeResolver, TokenConfig,
    TokenService, UserStatusResolver,
};

// AuthContext, AuthErrorResponse, and the check_*/require_* permission helpers
// were lifted to nanosiem-api-lib (NAN-751) so that handlers in
// nanosiem-enterprise can consume them without creating a circular crate
// dependency. Re-exported here so downstream `use crate::middleware::*`
// imports continue to resolve.
pub use nanosiem_api_lib::{
    check_all_permissions, check_any_permission, check_permission, ensure_any_permission,
    ensure_interactive_session, ensure_permission, require_session_auth, require_session_or_self,
    AuthContext, AuthErrorResponse,
};

/// Public endpoints that don't require authentication.
/// All entries are matched exactly (no prefix matching).
const PUBLIC_ENDPOINTS: &[&str] = &[
    // NAN-4907: nginx auth_request for the OTLP edge. Authenticates the
    // sender's source-bound ingest token itself, without a user session.
    "/api/internal/otlp-auth",
    // NAN-5217: the ingest edge's pause-admission auth_request. Its caller is
    // an ingest sender; the answer is only "paused or not".
    "/api/internal/ingest-admission",
    // NAN-5204: the nano-backup sidecar's status report. The handler gates on
    // its own NANO_BACKUP_STATUS_TOKEN bearer and 404s when none is set.
    "/api/internal/backup-status",
    // Automated ClickHouse -> nanostore cutover backfill & rollback handoff. The
    // handlers gate on X-Nano-Internal-Token against NANO_INTERNAL_CONTROL_TOKEN
    // in constant time and 404 when unset; every nginx edge also 404s /api/internal/*.
    "/api/internal/storage-migration/start",
    "/api/internal/storage-migration/pause",
    "/health",
    // Kubernetes readiness probe (HA8, NAN-1777). Probes are unauthenticated;
    // without this the auth middleware 401s /ready before the handler's
    // 200/503 control-plane check runs, so the pod never becomes Ready. The
    // IP-allowlist middleware already bypasses /ready — keep the two in sync.
    "/ready",
    // Shallow liveness probe (NAN-1786) — unauthenticated, like /health//ready.
    "/livez",
    "/api/auth/login",
    "/api/auth/refresh",
    "/api/auth/password/reset-request",
    "/api/auth/password/reset",
    "/api/auth/invite/preview",
    "/api/auth/invite/accept",
    "/api/auth/oidc/providers",
    // NAN-2181: the login page reads this pre-auth to decide whether to render
    // a password field. Requiring auth would 401 the boot fetch and leave the
    // page guessing — the failure mode being a password prompt on an SSO-only
    // tenant, which is exactly what the setting exists to remove. Discloses one
    // boolean of tenant config and nothing per-account.
    "/api/auth/methods",
    "/api/setup/status",
    "/api/setup/initialize",
    // The SPA fetches /api/capabilities pre-auth to decide which edition
    // features to surface. Requiring auth here would 401 the boot fetch
    // and pin the SPA on the FALLBACK_CAPABILITIES (which assume
    // enterprise), leaking Risk/Cases/Notebooks nav into open-core
    // deployments. NAN-807 bug #10.
    "/api/capabilities",
    "/api/auth/mfa/challenge",
    // Forced-MFA enrolment: a user bounced by the global `Require MFA`
    // policy holds only a 5-minute `mfa_challenge` token, not a session.
    // The handlers themselves authenticate via that token (or via Bearer
    // for voluntary enrolment), so the middleware lets the request
    // through unconditionally.
    "/api/auth/mfa/setup",
    "/api/auth/mfa/verify-setup",
];

/// Check if a path is a public endpoint.
/// Uses exact matching for all entries plus explicit pattern matching
/// for OIDC provider-specific routes (authorize and callback only).
fn is_public_endpoint(path: &str) -> bool {
    // Exact matches
    if PUBLIC_ENDPOINTS.iter().any(|public| path == *public) {
        return true;
    }

    // OIDC provider-specific public routes: /api/auth/oidc/{slug}/authorize and /api/auth/oidc/{slug}/callback
    // Matched explicitly to avoid accidentally exposing future routes under this prefix.
    if let Some(rest) = path.strip_prefix("/api/auth/oidc/") {
        let parts: Vec<&str> = rest.splitn(2, '/').collect();
        if parts.len() == 2 {
            let action = parts[1];
            return action == "authorize" || action == "callback";
        }
    }

    // NAN-1151 (3d): the AD /push endpoint (the only collector-token-auth'd
    // identity endpoint) is retired — AD identity now flows through the
    // nano_enrich lane. No identity-provider path is auth-exempt anymore.

    // NAN-1931: internal Vector config generation delivery. The caller is the
    // Vector pod's config-consumer sidecar, not a user; the handlers enforce
    // their own `Bearer <VECTOR_AUTH_TOKEN>` shared-secret check and are
    // disabled (404) when the token is not provisioned, so exempting the
    // prefix here never exposes an unauthenticated surface.
    if path.starts_with("/api/internal/vector-config/") {
        return true;
    }

    // Demo session public endpoints (only exist on DEPLOYMENT_MODE=demo deployments):
    // - POST /api/demo/session (create session)
    // - POST /api/demo/session/{token}/claim (claim one-time link)
    // These paths skip auth — the router returns 404 on non-demo deployments.
    if path == "/api/demo/session" {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/api/demo/session/") {
        if rest.ends_with("/claim") {
            return true;
        }
    }

    false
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

/// Extract JWT from access_token cookie
fn extract_jwt_cookie(request: &Request) -> Option<String> {
    request
        .headers()
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .map(|s| s.trim())
                .find(|s| s.starts_with("access_token="))
                .map(|s| s["access_token=".len()..].to_string())
                .filter(|s| !s.is_empty())
        })
}

/// Extract client IP address from request headers with socket fallback.
/// Delegates to the shared `crate::utils::extract_client_ip` implementation.
fn extract_ip_address(request: &Request, connect_info: Option<&SocketAddr>) -> Option<String> {
    crate::utils::extract_client_ip(request.headers(), connect_info)
}

/// NAN-5571: the `X-Nano-Origin` header, if any (allowlisted by `ClientContext`).
fn origin_header<B>(request: &axum::http::Request<B>) -> Option<&str> {
    request
        .headers()
        .get(nanosiem_core::audit::ORIGIN_HEADER)
        .and_then(|v| v.to_str().ok())
}

/// Extract user agent from request
fn extract_user_agent(request: &Request) -> Option<String> {
    request
        .headers()
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|s| s.to_string())
}

/// Authentication state that holds the services needed for auth
#[derive(Clone)]
pub struct AuthState {
    pub token_service: Arc<TokenService>,
    pub api_key_service: Option<Arc<ApiKeyService>>,
    pub auth_enabled: bool,
    /// Resolves user permissions from PostgreSQL with caching.
    /// Populated after JWT validation to keep permissions out of the token.
    pub permission_resolver: Option<Arc<PermissionResolver>>,
    /// Resolves the caller's SOURCE-scope deny set (per-source RBAC, NAN-1799)
    /// from PostgreSQL with caching. FAIL-CLOSED on PG unavailability. Populated
    /// into `AuthContext::denied_sources` after authentication succeeds. `None`
    /// in minimal setups (e.g. tests) — callers then resolve to unrestricted.
    /// Cheap to clone (Arc-backed internally), so it is stored by value.
    pub source_scope_resolver: Option<SourceScopeResolver>,
    /// F-32: resolves the caller's `status` + `tokens_valid_from` watermark
    /// (fail-closed, short-TTL cache) so the middleware can reject disabled/
    /// locked/deleted users and access tokens issued before a forced revocation.
    /// `None` in minimal setups (tests) — the gate is then skipped.
    pub user_status_resolver: Option<UserStatusResolver>,
    /// Mythos f010 review: resolves an API key OWNER's `tenant:<id>` role
    /// claims on `nanosiem-api` (mirroring `nanosiem-search`) so API keys run
    /// in their owner's tenant scope instead of falling back to the deployment default.
    /// `None` in minimal test setups.
    pub owner_tenant_claims: Option<Arc<dyn ApiOwnerTenantClaimStore>>,
    /// Opt-in MSSP enclave adapter runtime (`enterprise` feature only; `None` by default).
    #[cfg(feature = "enterprise")]
    pub mssp_enclave: Option<Arc<nanosiem_enterprise::mssp_enclave::MsspEnclaveRuntime>>,
}

/// Boxed future returned by [`ApiOwnerTenantClaimStore`].
pub type BoxApiTenantClaimFuture<'a> = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + 'a>,
>;

/// Mythos f010 review: source of an API key owner's `tenant:<id>` role names.
pub trait ApiOwnerTenantClaimStore: Send + Sync {
    fn owner_tenant_roles(&self, owner: uuid::Uuid) -> BoxApiTenantClaimFuture<'_>;
}

/// PostgreSQL-backed [`ApiOwnerTenantClaimStore`] (owner -> groups -> roles).
#[derive(Clone)]
pub struct PgApiOwnerTenantClaims {
    pool: sqlx::PgPool,
}

impl PgApiOwnerTenantClaims {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

impl ApiOwnerTenantClaimStore for PgApiOwnerTenantClaims {
    fn owner_tenant_roles(&self, owner: uuid::Uuid) -> BoxApiTenantClaimFuture<'_> {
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

#[cfg(test)]
const INVALID_API_TENANT_ROLE: &str = "tenant:__invalid_tenant__";

/// Pure tenant claim derivation for API key owners (fail-closed on conflicting
/// or malformed `tenant:<id>` claims; `None` when the owner is unscoped).
fn api_owner_tenant_role(owner_roles: &[String]) -> Option<String> {
    nanosiem_core::auth::explicit_tenant_from_roles(owner_roles).map(|t| format!("tenant:{t}"))
}

/// Mythos f010 review: attach the API-key owner's `tenant:<id>` role claim,
/// failing closed with 503 if the store errors.
async fn attach_api_owner_tenant_claim(
    auth_state: &AuthState,
    owner: Option<uuid::Uuid>,
    roles: &mut Vec<String>,
) -> Result<(), Response> {
    let (Some(store), Some(owner)) = (auth_state.owner_tenant_claims.as_ref(), owner) else {
        return Ok(());
    };
    let owner_roles = match store.owner_tenant_roles(owner).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(
                error = %e,
                owner = %owner,
                "API key owner tenant lookup failed — failing closed (503)"
            );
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
    if let Some(role) = api_owner_tenant_role(&owner_roles) {
        roles.push(role);
    }
    Ok(())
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
            owner_tenant_claims: None,
            #[cfg(feature = "enterprise")]
            mssp_enclave: None,
        }
    }

    /// Create from Arc-wrapped services (for use with AppState)
    pub fn from_arcs(
        token_service: Arc<TokenService>,
        api_key_service: Option<Arc<ApiKeyService>>,
        auth_enabled: bool,
    ) -> Self {
        Self {
            token_service,
            api_key_service,
            auth_enabled,
            permission_resolver: None,
            source_scope_resolver: None,
            user_status_resolver: None,
            owner_tenant_claims: None,
            #[cfg(feature = "enterprise")]
            mssp_enclave: None,
        }
    }

    /// Create from JWT secret (minimal setup)
    pub fn from_jwt_secret(jwt_secret: &str) -> Self {
        let token_config = TokenConfig::new(jwt_secret.to_string());
        let token_service = TokenService::new(token_config);

        Self {
            token_service: Arc::new(token_service),
            api_key_service: None,
            auth_enabled: true,
            permission_resolver: None,
            source_scope_resolver: None,
            user_status_resolver: None,
            owner_tenant_claims: None,
            #[cfg(feature = "enterprise")]
            mssp_enclave: None,
        }
    }

    /// Set the permission resolver for server-side permission resolution
    pub fn with_permission_resolver(mut self, resolver: PermissionResolver) -> Self {
        self.permission_resolver = Some(Arc::new(resolver));
        self
    }

    /// Set the source-scope resolver so the middleware populates each request's
    /// `AuthContext::denied_sources` (per-source RBAC, NAN-1799).
    pub fn with_source_scope_resolver(mut self, resolver: SourceScopeResolver) -> Self {
        self.source_scope_resolver = Some(resolver);
        self
    }

    /// F-32: set the user-status resolver so the middleware rejects disabled/
    /// locked/deleted users and pre-revocation access tokens.
    pub fn with_user_status_resolver(mut self, resolver: UserStatusResolver) -> Self {
        self.user_status_resolver = Some(resolver);
        self
    }

    /// Mythos f010 review: attach the API-key owner tenant claim resolver.
    pub fn with_owner_tenant_claims(mut self, store: Arc<dyn ApiOwnerTenantClaimStore>) -> Self {
        self.owner_tenant_claims = Some(store);
        self
    }

    /// Attach the opt-in MSSP enclave runtime so exchanged MSSP analyst tokens are validated
    /// against the PG-backed `mssp_enclave_sessions` / `mssp_enclave_revoked_jtis` tables.
    #[cfg(feature = "enterprise")]
    pub fn with_mssp_enclave(
        mut self,
        runtime: Option<Arc<nanosiem_enterprise::mssp_enclave::MsspEnclaveRuntime>>,
    ) -> Self {
        self.mssp_enclave = runtime;
        self
    }
}

/// Resolve the task-local NanoStore/GDPR tenant identifier for an authenticated request:
/// active MSSP enclave `enclave_id` (unconditional single-customer pinning) ->
/// explicit `tenant:<id>` role claim -> deployment default env.
fn resolve_request_gdpr_tenant(auth_state: &AuthState, explicit: Option<String>) -> String {
    #[cfg(feature = "enterprise")]
    if let Some(ref rt) = auth_state.mssp_enclave {
        return rt.config.enclave_id.to_string();
    }
    #[cfg(not(feature = "enterprise"))]
    let _ = auth_state;
    if let Some(tenant) = explicit {
        return tenant;
    }
    nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id()
}

/// Validates an MSSP enclave-adapter JWT (`mssp:soc_analyst` or `mssp:enclave_admin`) against
/// the live enclave session & revocation registry and stamps its least-privilege permissions.
///
/// Fast-path returns `Ok(false)` immediately when no `mssp:*` role is present (zero overhead
/// on standard Open and Enterprise deployments). Fails closed (`401`) when an `mssp:*` role is
/// presented on a deployment with the enclave adapter disabled or after revocation/expiry.
async fn resolve_mssp_enclave_jwt(
    auth_state: &AuthState,
    claims: &mut nanosiem_core::auth::TokenClaims,
) -> Result<bool, Response> {
    if !nanosiem_core::auth::has_mssp_role(&claims.roles) {
        return Ok(false);
    }

    #[cfg(not(feature = "enterprise"))]
    {
        let _ = auth_state;
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(AuthErrorResponse::unauthorized(
                "MSSP enclave session is not enabled on this deployment",
            )),
        )
            .into_response());
    }

    #[cfg(feature = "enterprise")]
    {
        let Some(ref rt) = auth_state.mssp_enclave else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(AuthErrorResponse::unauthorized(
                    "MSSP enclave session is not enabled on this deployment",
                )),
            )
                .into_response());
        };
        let has_analyst = claims
            .roles
            .iter()
            .any(|r| r == nanosiem_core::auth::MSSP_ROLE_SOC_ANALYST);
        let has_admin = claims
            .roles
            .iter()
            .any(|r| r == nanosiem_core::auth::MSSP_ROLE_ENCLAVE_ADMIN);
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
        match rt
            .sessions
            .validate_active_enclave_session(grant_id, claims.sub, expected_role, chrono::Utc::now())
            .await
        {
            Ok(sess) => {
                // Never allow an MSSP broker session to carry local `"admin"` role bypasses.
                claims.roles.retain(|r| !r.eq_ignore_ascii_case("admin"));
                claims.permissions = if sess.role_granted == "enclave_admin" {
                    nanosiem_enterprise::mssp_enclave::sessions::mssp_enclave_admin_enterprise_permissions()
                } else {
                    nanosiem_core::auth::mssp_soc_analyst_permissions()
                };
                Ok(true)
            }
            Err(nanosiem_enterprise::mssp_enclave::MsspEnclaveError::Storage(_)) => {
                Err(revocation_unavailable_response())
            }
            Err(_) => Err((
                StatusCode::UNAUTHORIZED,
                Json(AuthErrorResponse::unauthorized(
                    "MSSP enclave session is invalid, expired, or revoked",
                )),
            )
                .into_response()),
        }
    }
}

/// Resolve the caller's SOURCE-scope deny set to stamp onto `AuthContext`.
///
/// FAIL-CLOSED (NAN-1799): when a resolver is configured but cannot produce a
/// scope — PostgreSQL unreachable with no known restricted registry — the
/// request is rejected with 503 rather than proceeding with an empty
/// (fail-open) deny set. When no resolver is configured (minimal `AuthState`,
/// e.g. tests) the caller resolves to unrestricted for back-compat.
async fn resolve_source_scope(
    auth_state: &AuthState,
    user_id: uuid::Uuid,
    roles: &[String],
    permissions: &[String],
    known_generation: Option<i64>,
) -> Result<nanosiem_core::auth::ScopeSet, Response> {
    let Some(ref resolver) = auth_state.source_scope_resolver else {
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
                user_id = %user_id,
                "source-scope resolution failed — failing closed (503)"
            );
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(AuthErrorResponse {
                    error: "source_scope_unavailable".to_string(),
                    message: "Source access scope is temporarily unavailable. Please retry shortly."
                        .to_string(),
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
/// F-32 + CP-10: enforce that the JWT/cookie principal is still `active` and that
/// the token was issued after any forced-revocation watermark, returning the
/// freshly-fetched `users.authz_generation` so downstream `PermissionResolver`
/// and `SourceScopeResolver` reuse it in 1 total PG round-trip while preserving
/// 100% of NAN-3904 instant revocation.
///
/// FAIL-CLOSED (mirrors [`resolve_source_scope`]): a resolver error returns the
/// 503 [`Response`] the caller MUST return — the request is NEVER allowed to
/// proceed as if the user were active. A non-active status or a pre-revocation
/// token returns 401. When no resolver is configured (minimal `AuthState`, e.g.
/// tests) the gate is skipped for back-compat and returns `Ok(None)`.
///
/// ONLY the JWT/cookie paths call this (their `sub` is a real `users.id`). The
/// API-key path checks the OWNER's status inside `ApiKeyService::validate_key`
/// instead — an api-key principal's `sub` is the key owner but the check belongs
/// with key validation, and it must not be skipped when this resolver is absent.
async fn enforce_user_status(
    auth_state: &AuthState,
    claims: &mut nanosiem_core::auth::TokenClaims,
) -> Result<Option<i64>, Response> {
    let Some(ref resolver) = auth_state.user_status_resolver else {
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
                    message: "Account status is temporarily unavailable. Please retry shortly."
                        .to_string(),
                }),
            )
                .into_response())
        }
    }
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

/// Main authentication middleware
///
/// Requirements: 8.1, 8.3, 8.4, 8.6
/// - 8.1: Validate JWT tokens on every request except public endpoints
/// - 8.3: Return 401 Unauthorized when token is expired
/// - 8.4: Return 401 Unauthorized when token is invalid
/// - 8.6: Support API keys for service-to-service authentication
pub async fn auth_middleware(
    State(auth_state): State<AuthState>,
    mut request: Request,
    next: Next,
) -> Result<Response, Response> {
    // Skip auth if not enabled
    if !auth_state.auth_enabled {
        return Ok(next.run(request).await);
    }

    let path = request.uri().path().to_string();

    // Extract ConnectInfo and inject ClientContext BEFORE the public endpoint check.
    // SECURITY: Public endpoints (like /api/identity-providers/{id}/push) that use
    // Extension<ClientContext> for audit logging would crash with 500 if ClientContext
    // was only injected after the public check.
    let connect_info = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let ip_address = extract_ip_address(&request, connect_info.as_ref());
    let user_agent = extract_user_agent(&request);
    let client_context = ClientContext::new(ip_address.clone(), user_agent.clone())
        .with_origin_header(origin_header(&request));
    request.extensions_mut().insert(client_context);

    // Skip auth for public endpoints
    if is_public_endpoint(&path) {
        return Ok(next.run(request).await);
    }

    // Try JWT token first (Authorization: Bearer <token>)
    if let Some(token) = extract_bearer_token(&request) {
        match auth_state
            .token_service
            .validate_access_token_async(&token)
            .await
        {
            Ok(mut claims) => {
                // SECURITY: Reject non-access tokens (e.g. MFA challenge tokens)
                // to prevent them from being used to access protected endpoints.
                if claims.purpose != "access" {
                    tracing::debug!("Rejected token with purpose={}", claims.purpose);
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        Json(AuthErrorResponse::unauthorized("Invalid token purpose")),
                    )
                        .into_response());
                }
                // Opt-in MSSP enclave broker sessions validate against `mssp_enclave_sessions`
                // + `mssp_enclave_revoked_jtis` instead of the customer's local `users` table.
                let authz_generation = if resolve_mssp_enclave_jwt(&auth_state, &mut claims).await? {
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
                // Resolve the caller's source-scope deny set (fail-closed 503).
                let scope = resolve_source_scope(
                    &auth_state,
                    claims.sub,
                    &claims.roles,
                    &claims.permissions,
                    authz_generation,
                )
                .await?;
                let mut auth_context = AuthContext::from_jwt(claims.clone());
                auth_context.denied_sources = scope;
                let req_tenant =
                    resolve_request_gdpr_tenant(&auth_state, auth_context.explicit_tenant_id());
                let rule_scope = auth_context.rule_read_scope();
                request.extensions_mut().insert(auth_context);
                request.extensions_mut().insert(claims);
                return Ok(
                    nanosiem_core::search::external_executor::with_gdpr_tenant(
                        req_tenant,
                        rule_scope.bind(next.run(request)),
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

    // Try API key (X-API-Key header, or Bearer fallback on /api/agentlane/* for non-nal_ API keys)
    let is_agentlane_route = path == "/api/agentlane" || path.starts_with("/api/agentlane/");
    let api_key_candidate = extract_api_key(&request).or_else(|| {
        is_agentlane_route
            .then(|| extract_bearer_token(&request))
            .flatten()
            .filter(|t| !t.starts_with("nal_"))
    });
    if let Some(api_key) = api_key_candidate {
        if let Some(ref api_key_service) = auth_state.api_key_service {
            match api_key_service
                .validate_key(&api_key, ip_address.as_deref())
                .await
            {
                Ok(info) => {
                    let mut auth_context = AuthContext::from_api_key(&info);
                    // Mythos f010 review: preserve the key OWNER's `tenant:<id>` role
                    // claim on `nanosiem-api` (fail-closed 503 on store error).
                    attach_api_owner_tenant_claim(
                        &auth_state,
                        info.user_id,
                        &mut auth_context.claims.roles,
                    )
                    .await?;
                    let claims = auth_context.claims.clone();
                    // NAN-2043: resolve SOURCE-scope grants against the KEY's own
                    // identity, not the key owner. `claims.sub` is the owner's
                    // user_id (retained for FK / audit via `user_id()`); resolving
                    // groups against it would let a key WITHOUT
                    // `source_scopes:view_all` inherit the owner's group
                    // source-grants and read restricted sources that the search
                    // service correctly hides (search resolves against the key id
                    // → no groups → deny-all-restricted). The key's OWN permissions
                    // still drive the `source_scopes:view_all` positive bypass
                    // inside `resolve`. See `AuthContext::source_scope_principal`.
                    let scope_principal = auth_context.source_scope_principal();
                    let scope = resolve_source_scope(
                        &auth_state,
                        scope_principal,
                        &claims.roles,
                        &claims.permissions,
                        None,
                    )
                    .await?;
                    auth_context.denied_sources = scope;
                    let req_tenant =
                        resolve_request_gdpr_tenant(&auth_state, auth_context.explicit_tenant_id());
                    let rule_scope = auth_context.rule_read_scope();
                    request.extensions_mut().insert(auth_context);
                    request.extensions_mut().insert(claims);
                    return Ok(
                        nanosiem_core::search::external_executor::with_gdpr_tenant(
                            req_tenant,
                            rule_scope.bind(next.run(request)),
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

    // Try JWT from cookie (access_token cookie for browser-based Swagger UI access).
    // CSRF protection: cookie-only auth is restricted to safe (read-only) HTTP methods,
    // EXCEPT for auth-lifecycle endpoints (logout, refresh) which must work with cookies
    // because the access token may be expired when the user initiates logout.
    if let Some(token) = extract_jwt_cookie(&request) {
        let method = request.method().clone();
        let is_auth_lifecycle =
            path.starts_with("/api/auth/logout") || path.starts_with("/api/auth/refresh");
        if !method.is_safe() && !is_auth_lifecycle {
            tracing::debug!(
                "Rejecting cookie-only auth for non-safe method {} on {}",
                method,
                path
            );
            return Err((
                StatusCode::FORBIDDEN,
                Json(AuthErrorResponse::forbidden(
                    "Cookie authentication is not allowed for state-changing requests. \
                     Use Authorization: Bearer header.",
                )),
            )
                .into_response());
        }

        match auth_state
            .token_service
            .validate_access_token_async(&token)
            .await
        {
            Ok(mut claims) => {
                if claims.purpose != "access" {
                    tracing::debug!("Rejected cookie token with purpose={}", claims.purpose);
                    return Err((
                        StatusCode::UNAUTHORIZED,
                        Json(AuthErrorResponse::unauthorized("Invalid token purpose")),
                    )
                        .into_response());
                }
                // Opt-in MSSP enclave broker sessions validate against `mssp_enclave_sessions`
                // + `mssp_enclave_revoked_jtis` instead of the customer's local `users` table.
                let authz_generation = if resolve_mssp_enclave_jwt(&auth_state, &mut claims).await? {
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
                // Resolve the caller's source-scope deny set (fail-closed 503).
                let scope = resolve_source_scope(
                    &auth_state,
                    claims.sub,
                    &claims.roles,
                    &claims.permissions,
                    authz_generation,
                )
                .await?;
                let mut auth_context = AuthContext::from_jwt(claims.clone());
                auth_context.denied_sources = scope;
                let req_tenant =
                    resolve_request_gdpr_tenant(&auth_state, auth_context.explicit_tenant_id());
                let rule_scope = auth_context.rule_read_scope();
                request.extensions_mut().insert(auth_context);
                request.extensions_mut().insert(claims);
                return Ok(
                    nanosiem_core::search::external_executor::with_gdpr_tenant(
                        req_tenant,
                        rule_scope.bind(next.run(request)),
                    )
                    .await,
                );
            }
            Err(nanosiem_core::auth::TokenError::RevocationUnavailable) => {
                return Err(revocation_unavailable_response());
            }
            Err(e) => {
                tracing::warn!(error = %e, "Cookie JWT validation failed");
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

/// Optional authentication middleware
///
/// Similar to auth_middleware but doesn't fail if no auth is provided.
/// Useful for endpoints that have different behavior for authenticated vs anonymous users.
pub async fn optional_auth_middleware(
    State(auth_state): State<AuthState>,
    mut request: Request,
    next: Next,
) -> Response {
    // Extract ConnectInfo from request extensions (set by into_make_service_with_connect_info)
    let connect_info = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0);
    let ip_address = extract_ip_address(&request, connect_info.as_ref());
    let user_agent = extract_user_agent(&request);
    let client_context =
        ClientContext::new(ip_address, user_agent).with_origin_header(origin_header(&request));
    request.extensions_mut().insert(client_context);

    // Skip auth if not enabled
    if !auth_state.auth_enabled {
        return next.run(request).await;
    }

    // Try JWT token first
    if let Some(token) = extract_bearer_token(&request) {
        let validated = auth_state.token_service.validate_access_token_async(&token).await;
        // NAN-5214: in HA mode an unreadable denylist is 503, not anonymous.
        if matches!(validated, Err(nanosiem_core::auth::TokenError::RevocationUnavailable)) {
            return revocation_unavailable_response();
        }
        if let Ok(mut claims) = validated {
            match resolve_mssp_enclave_jwt(&auth_state, &mut claims).await {
                Ok(true) => {
                    let auth_context = AuthContext::from_jwt(claims.clone());
                    request.extensions_mut().insert(auth_context);
                    request.extensions_mut().insert(claims);
                }
                Ok(false) => {
                    // The same account, session and role check as the main
                    // middleware: a refused token leaves the caller anonymous,
                    // an unreadable status is 503.
                    let generation = match enforce_user_status(&auth_state, &mut claims).await {
                        Ok(generation) => generation,
                        Err(resp) if resp.status() == StatusCode::SERVICE_UNAVAILABLE => {
                            return resp;
                        }
                        Err(_) => return next.run(request).await,
                    };
                    // Resolve permissions server-side (not stored in JWT)
                    if let Some(ref resolver) = auth_state.permission_resolver {
                        claims.permissions = resolver
                            .resolve_with_roles_and_generation(
                                claims.sub,
                                &claims.roles,
                                generation,
                            )
                            .await;
                    }
                    let auth_context = AuthContext::from_jwt(claims.clone());
                    request.extensions_mut().insert(auth_context);
                    request.extensions_mut().insert(claims);
                }
                Err(resp) if resp.status() == StatusCode::SERVICE_UNAVAILABLE => {
                    return resp;
                }
                Err(_) => {
                    // Invalid or revoked MSSP session on an optional-auth endpoint: leave anonymous.
                }
            }
        }
    }
    // Try API key if JWT not present
    else if let Some(api_key) = extract_api_key(&request) {
        if let Some(ref api_key_service) = auth_state.api_key_service {
            // Reuse ip_address from ClientContext we already extracted
            let ctx_ip = request
                .extensions()
                .get::<ClientContext>()
                .and_then(|c| c.ip_address.clone());
            if let Ok(info) = api_key_service
                .validate_key(&api_key, ctx_ip.as_deref())
                .await
            {
                let mut auth_context = AuthContext::from_api_key(&info);
                // Mythos f010 review: preserve owner's tenant claim (fail closed:
                // if tenant lookup fails, do not attach an unscoped API-key context).
                if attach_api_owner_tenant_claim(
                    &auth_state,
                    info.user_id,
                    &mut auth_context.claims.roles,
                )
                .await
                .is_ok()
                {
                    let claims = auth_context.claims.clone();
                    request.extensions_mut().insert(auth_context);
                    request.extensions_mut().insert(claims);
                }
            }
        }
    }

    // Bind the authenticated caller's tenant task-locally (or deployment default)
    // so downstream SearchService / GDPR executors never drop to an unscoped scan.
    let explicit_tenant = request
        .extensions()
        .get::<AuthContext>()
        .and_then(|ctx| ctx.explicit_tenant_id());
    let req_tenant = resolve_request_gdpr_tenant(&auth_state, explicit_tenant.clone());
    let rule_scope = nanosiem_core::auth::RuleReadScope::for_caller(explicit_tenant.as_deref());
    nanosiem_core::search::external_executor::with_gdpr_tenant(
        req_tenant,
        rule_scope.bind(next.run(request)),
    )
    .await
}

// Authorization denials are audited centrally by the `audit_authz_failures`
// middleware (NAN-687), which captures every 403 from an authenticated caller
// and emits an `auth_denied` event to the ClickHouse audit store. The former
// `require_permission` guard and `PermissionGuard` struct wrote those denials
// to the now-retired PostgreSQL `audit_logs` table and were unused — removed in
// NAN-1622.

// `check_permission`, `require_session_auth`, `require_session_or_self`,
// `check_any_permission`, and `check_all_permissions` were lifted to
// nanosiem-api-lib (NAN-751). They are re-exported at the top of this
// module so existing `crate::middleware::*` import sites still resolve.

/// Macro to create a permission guard layer for a specific permission
///
/// Usage:
/// ```ignore
/// let app = Router::new()
///     .route("/api/rules", get(list_detections))
///     .layer(permission_layer!(permissions::DETECTIONS_VIEW));
/// ```
#[macro_export]
macro_rules! permission_layer {
    ($permission:expr) => {
        axum::middleware::from_fn(
            move |auth: Extension<AuthContext>, request, next| async move {
                if auth.has_permission($permission) {
                    next.run(request).await
                } else {
                    (
                        StatusCode::FORBIDDEN,
                        Json(AuthErrorResponse::forbidden(&format!(
                            "Missing required permission: {}",
                            $permission
                        ))),
                    )
                        .into_response()
                }
            },
        )
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_public_endpoint() {
        // Exact matches
        assert!(is_public_endpoint("/health"));
        assert!(is_public_endpoint("/ready"));
        assert!(is_public_endpoint("/livez"));
        assert!(is_public_endpoint("/api/auth/login"));
        assert!(is_public_endpoint("/api/auth/refresh"));
        assert!(is_public_endpoint("/api/auth/invite/preview"));
        assert!(is_public_endpoint("/api/auth/invite/accept"));
        assert!(is_public_endpoint("/api/auth/oidc/providers"));
        assert!(is_public_endpoint("/api/setup/status"));

        // OIDC provider-specific public routes
        assert!(is_public_endpoint("/api/auth/oidc/azure/callback"));
        assert!(is_public_endpoint("/api/auth/oidc/azure/authorize"));
        assert!(is_public_endpoint("/api/auth/oidc/google/callback"));

        // Must NOT match arbitrary sub-paths under /api/auth/oidc/
        assert!(!is_public_endpoint("/api/auth/oidc/settings"));
        assert!(!is_public_endpoint("/api/auth/oidc/azure/delete"));
        assert!(!is_public_endpoint("/api/auth/oidc/"));

        // NAN-1931: internal Vector config delivery is session-auth-exempt
        // (the handlers gate on VECTOR_AUTH_TOKEN themselves)...
        assert!(is_public_endpoint(
            "/api/internal/vector-config/current/manifest"
        ));
        assert!(is_public_endpoint(
            "/api/internal/vector-config/generations/47/files/configs/a.toml"
        ));
        // ...but nothing else under /api/internal/ inherits the exemption.
        assert!(!is_public_endpoint("/api/internal/vector-config"));
        assert!(!is_public_endpoint("/api/internal/other"));
        // NAN-5204: exact path only.
        assert!(is_public_endpoint("/api/internal/backup-status"));
        assert!(is_public_endpoint("/api/internal/ingest-admission"));
        assert!(!is_public_endpoint("/api/internal/ingest-admission/x"));
        assert!(!is_public_endpoint("/api/internal/backup-status/x"));
        // Cutover backfill auto-start & rollback pause: exact paths only.
        assert!(is_public_endpoint("/api/internal/storage-migration/start"));
        assert!(is_public_endpoint("/api/internal/storage-migration/pause"));
        assert!(!is_public_endpoint("/api/internal/storage-migration/start/x"));
        assert!(!is_public_endpoint("/api/internal/storage-migration/pause/x"));
        assert!(!is_public_endpoint("/api/internal/storage-migration/status"));
        assert!(!is_public_endpoint("/api/admin/storage-migration/start"));

        assert!(!is_public_endpoint("/api/search"));
        assert!(!is_public_endpoint("/api/rules"));
        assert!(!is_public_endpoint("/api/users"));
        assert!(!is_public_endpoint("/api/users/invite"));
        assert!(!is_public_endpoint("/api/users/user_01test/invite"));
        assert!(!is_public_endpoint("/api/auth/invite"));
        assert!(!is_public_endpoint("/swagger-ui/"));
        assert!(!is_public_endpoint("/api-docs/openapi.json"));
    }

    // AuthContext / permission-helper tests moved with the types to
    // nanosiem-api-lib (NAN-751) — see `nanosiem-api-lib/src/auth_context.rs`
    // for the test module.

    struct StubOwnerTenantClaims {
        roles: Vec<String>,
        fail: bool,
    }

    impl ApiOwnerTenantClaimStore for StubOwnerTenantClaims {
        fn owner_tenant_roles(&self, _owner: uuid::Uuid) -> BoxApiTenantClaimFuture<'_> {
            let res = if self.fail {
                Err("pg unavailable".to_string())
            } else {
                Ok(self.roles.clone())
            };
            Box::pin(async move { res })
        }
    }

    #[tokio::test]
    async fn f010_api_middleware_attaches_owner_tenant_and_fails_closed() {
        let owner = uuid::Uuid::now_v7();
        let state = AuthState::from_jwt_secret("f010-api-test-secret-f010-api-test-secret")
            .with_owner_tenant_claims(Arc::new(StubOwnerTenantClaims {
                roles: vec!["TENANT: acme".to_string()],
                fail: false,
            }));
        let mut roles = vec!["api_key".to_string()];
        attach_api_owner_tenant_claim(&state, Some(owner), &mut roles)
            .await
            .unwrap();
        assert_eq!(roles, vec!["api_key".to_string(), "tenant:acme".to_string()]);

        // Conflicting/malformed claims map to unmatchable sentinel, never default.
        assert_eq!(
            api_owner_tenant_role(&["tenant:acme".into(), "tenant:globex".into()]).as_deref(),
            Some(INVALID_API_TENANT_ROLE)
        );
        assert_eq!(
            api_owner_tenant_role(&["tenant:../etc".into()]).as_deref(),
            Some(INVALID_API_TENANT_ROLE)
        );

        // Store failure fails closed with 503.
        let failing = AuthState::from_jwt_secret("f010-api-test-secret-f010-api-test-secret")
            .with_owner_tenant_claims(Arc::new(StubOwnerTenantClaims {
                roles: vec![],
                fail: true,
            }));
        let mut roles2 = vec!["api_key".to_string()];
        let err = attach_api_owner_tenant_claim(&failing, Some(owner), &mut roles2)
            .await
            .unwrap_err();
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn auth_middleware_binds_gdpr_tenant_task_locally() {
        use axum::{body::Body, http::Request, routing::get, Router};
        use tower::ServiceExt;

        let secret = "ws4-auth-middleware-tenant-test-secret-32b";
        let state = AuthState::from_jwt_secret(secret);
        let token_service = state.token_service.clone();

        let app = Router::new()
            .route(
                "/api/probe-tenant",
                get(|| async {
                    nanosiem_core::search::external_executor::current_gdpr_tenant()
                        .unwrap_or_else(|| "NONE".to_string())
                }),
            )
            .layer(axum::middleware::from_fn_with_state(state, auth_middleware));

        let make_jwt = |roles: Vec<String>| {
            let user_id = uuid::Uuid::now_v7();
            token_service
                .create_access_token_for_session(user_id, roles, uuid::Uuid::now_v7())
                .expect("generate jwt")
        };

        // 1. Explicit tenant claim binds task-local tenant to "acme".
        let req_acme = Request::builder()
            .uri("/api/probe-tenant")
            .header("authorization", format!("Bearer {}", make_jwt(vec!["tenant:acme".into()])))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_acme).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(std::str::from_utf8(&body).unwrap(), "acme");

        // 2. Unscoped single-tenant JWT binds task-local to deployment default (never NONE).
        let req_default = Request::builder()
            .uri("/api/probe-tenant")
            .header("authorization", format!("Bearer {}", make_jwt(vec!["analyst".into()])))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_default).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id()
        );

        // 3. Malformed tenant claim fails closed to INVALID_TENANT_SENTINEL.
        let req_bad = Request::builder()
            .uri("/api/probe-tenant")
            .header("authorization", format!("Bearer {}", make_jwt(vec!["tenant:../etc".into()])))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req_bad).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            nanosiem_core::auth::INVALID_TENANT_SENTINEL
        );
    }
}

#[cfg(test)]
#[path = "auth_revocation_tests.rs"]
mod auth_revocation_tests;
