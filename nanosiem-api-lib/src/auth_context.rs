//! Authentication context extracted from incoming requests, plus the
//! permission-check helpers handlers use to enforce RBAC.
//!
//! These types are shared between `nanosiem-api` (where the auth middleware
//! constructs them) and `nanosiem-enterprise` (where lifted handlers consume
//! them). The data shape mirrors the JWT/api-key payloads issued by
//! `nanosiem-core::auth`.

use axum::{http::StatusCode, Json};
use serde::Serialize;
use uuid::Uuid;

use crate::api_error::ApiError;
use nanosiem_core::auth::{ApiKeyInfo, TokenClaims};

/// Error response for authentication/authorization failures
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

/// Authentication context that can be extracted from requests
#[derive(Debug, Clone)]
pub struct AuthContext {
    /// Token claims (from JWT or API key)
    pub claims: TokenClaims,
    /// Whether authentication was via API key
    pub is_api_key: bool,
    /// API key ID if authenticated via API key
    pub api_key_id: Option<Uuid>,
    /// API key display name if authenticated via API key
    pub api_key_name: Option<String>,
    /// Whether this API key automatically routes through the isolated Agent Lane pool
    pub api_key_agent_lane: bool,
    /// SOURCE-scope deny set for this caller (NAN-1799 / per-source RBAC).
    ///
    /// Populated by the auth middleware via `SourceScopeResolver::resolve`
    /// after authentication succeeds. Carries SOURCE scope ONLY — the `audit`
    /// source gate is NOT baked in here; handlers union it in from the
    /// `audit:view` permission when composing the effective deny set they pass
    /// to the search/detection services.
    ///
    /// NAN-2219: because this is per-source RBAC only, it is exactly the
    /// DERIVED-ARTIFACT deny set. `effective_viewer_scope()` carries it through
    /// as the scope's artifact half; read it from there rather than reaching
    /// into this field, so a caller cannot accidentally bypass the row-filter
    /// half at a live-data site.
    ///
    /// Defaults to unrestricted (empty deny set) in the constructors below; the
    /// middleware overwrites it with the resolved scope. An unrestricted scope
    /// means "sees everything", so callers built outside the middleware (tests,
    /// internal SYSTEM paths) stay back-compatible.
    pub denied_sources: nanosiem_core::auth::ScopeSet,
}

impl AuthContext {
    /// Create from JWT token claims
    pub fn from_jwt(claims: TokenClaims) -> Self {
        Self {
            claims,
            is_api_key: false,
            api_key_id: None,
            api_key_name: None,
            api_key_agent_lane: false,
            denied_sources: nanosiem_core::auth::ScopeSet::default(),
        }
    }

    /// Create from API key info
    pub fn from_api_key(info: &ApiKeyInfo) -> Self {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};

        // Use the key owner's user ID as subject so FK constraints work.
        // Fall back to the key's own ID for orphaned keys (owner deleted).
        let subject = info.user_id.unwrap_or(info.id);

        Self {
            claims: TokenClaims {
                sid: None,
                iss: DEFAULT_TOKEN_ISSUER.to_string(),
                aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
                sub: subject,
                roles: vec!["api_key".to_string()],
                permissions: info.permissions.clone(),
                exp: i64::MAX, // API keys don't expire via JWT
                iat: chrono::Utc::now().timestamp(),
                jti: Uuid::now_v7(),
                purpose: "access".to_string(),
            },
            is_api_key: true,
            api_key_id: Some(info.id),
            api_key_name: Some(info.name.clone()),
            api_key_agent_lane: info.agent_lane,
            denied_sources: nanosiem_core::auth::ScopeSet::default(),
        }
    }

    /// Check if the context has a specific permission
    pub fn has_permission(&self, permission: &str) -> bool {
        self.claims.has_permission(permission)
    }

    /// True when this request authenticates via an Agent Lane API key (`agent_lane = true`) or a
    /// Nano Desktop agent API key name. Agent credentials unconditionally exclude the `"audit"`
    /// source even if `audit:view` were ever present on the underlying key record.
    pub fn is_agent_credential(&self) -> bool {
        self.is_api_key
            && (self.api_key_agent_lane
                || self
                    .api_key_name
                    .as_deref()
                    .is_some_and(nanosiem_core::search::admission::is_agent_api_key_name))
    }

    /// Extract an explicit caller tenant from a `tenant:<id>` role claim
    /// (case-insensitive prefix, sanitized `[A-Za-z0-9._-]` up to 64 bytes, no `.`/`..`).
    /// Returns `None` for single-tenant / unscoped callers; fails closed to an
    /// unmatchable sentinel when a `tenant:` claim is present but malformed (C94).
    pub fn explicit_tenant_id(&self) -> Option<String> {
        nanosiem_core::auth::explicit_tenant_from_roles(&self.claims.roles)
    }

    /// Whether the caller's tenant claim limits it to a part of this deployment.
    /// The operator of a single-customer MSSP enclave (`tenant:<NANO_ENCLAVE_ID>`)
    /// owns the whole deployment, so its claim is not a limit.
    pub fn is_limited_to_one_tenant(&self) -> bool {
        self.explicit_tenant_id()
            .is_some_and(|tenant| !nanosiem_core::auth::is_local_enclave_tenant(&tenant))
    }

    /// Ids of the accounts this caller may read: `None` for every account,
    /// otherwise those in its own tenant, itself included (NAN-6308).
    pub async fn readable_accounts(
        &self,
        pool: &sqlx::PgPool,
    ) -> Result<Option<Vec<Uuid>>, sqlx::Error> {
        nanosiem_core::auth::readable_accounts(
            pool,
            self.user_id(),
            self.explicit_tenant_id().as_deref(),
        )
        .await
    }

    /// Refuse a request that names a group the caller may not see (NAN-6308).
    pub async fn ensure_groups_in_reach(
        &self,
        pool: &sqlx::PgPool,
        groups: &[uuid::Uuid],
    ) -> Result<(), crate::ApiError> {
        let tenant = self.explicit_tenant_id();
        if nanosiem_core::auth::groups_in_reach(pool, groups, tenant.as_deref()).await? {
            Ok(())
        } else {
            Err(crate::ApiError::NotFound("Group not found".to_string()))
        }
    }

    /// Whether a role with this name may be shown to the caller. A `tenant:<id>`
    /// role names a tenant, so a limited caller sees only its own (NAN-6308).
    pub fn may_see_role_name(&self, role_name: &str) -> bool {
        !self.is_limited_to_one_tenant()
            || crate::grant_authz::tenant_claim_of(role_name)
                .is_none_or(|tenant| Some(tenant) == self.explicit_tenant_id())
    }

    /// Whether this is the role of the tenant a limited caller belongs to. Never
    /// true for a malformed or conflicting claim.
    pub fn is_own_tenant_role(&self, role_name: &str) -> bool {
        self.is_limited_to_one_tenant()
            && crate::grant_authz::tenant_claim_of(role_name).is_some_and(|tenant| {
                tenant != nanosiem_core::auth::INVALID_TENANT_SENTINEL
                    && Some(tenant) == self.explicit_tenant_id()
            })
    }

    /// Which detection rules this caller may read: a tenant-scoped caller sees
    /// only rules pinned to its own tenant (NAN-6308).
    pub fn rule_read_scope(&self) -> nanosiem_core::auth::RuleReadScope {
        nanosiem_core::auth::RuleReadScope::for_caller(self.explicit_tenant_id().as_deref())
    }

    /// Resolve the authoritative effective tenant ID for this request (R4-01),
    /// shared across `/api/baselines/*` and Case Entity Graph baseline enrichment
    /// to match `middleware/auth.rs` (`with_gdpr_tenant`) in exact precedence:
    ///
    /// 1. Request-local GDPR/enclave tenant (`current_gdpr_tenant()` — pinned
    ///    unconditionally to `enclave_id` on Hosted MSSP Enclaves, overriding
    ///    any conflicting `tenant:<id>` role claim).
    /// 2. Explicit `tenant:<id>` role claim (`self.explicit_tenant_id()`).
    /// 3. Deployment default tenant (`resolve_default_gdpr_tenant_id()`, which
    ///    honors `NANO_ENCLAVE_ID` / `NANO_TENANT_ID` / `"default"`).
    ///
    /// Always trimmed and ASCII-lowercased.
    pub fn effective_tenant_id(&self) -> String {
        Self::resolve_effective_tenant_id_with(
            nanosiem_core::search::external_executor::current_gdpr_tenant(),
            self.explicit_tenant_id(),
            nanosiem_core::search::external_executor::resolve_default_gdpr_tenant_id,
        )
    }

    /// Deterministic lookup-driven variant of [`Self::effective_tenant_id`] for unit tests.
    pub fn resolve_effective_tenant_id_with<F>(
        request_tenant: Option<String>,
        explicit_claim: Option<String>,
        default_tenant: F,
    ) -> String
    where
        F: FnOnce() -> String,
    {
        request_tenant
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                explicit_claim
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| default_tenant().trim().to_ascii_lowercase())
    }

    /// NAN-1801: compose the caller's EFFECTIVE per-source ROW-FILTER deny set
    /// — the per-source RBAC deny set (NAN-1799, `denied_sources`) unioned with
    /// the `audit` source unless the caller holds `audit:view`. This is the same
    /// composition the gated handlers perform inline (alerts, fields,
    /// dashboard panel queries, detection stats, dry-resolve); side-door
    /// callers use this method so the audit gate cannot be forgotten.
    ///
    /// An unrestricted caller with `audit:view` yields an EMPTY deny set,
    /// keeping downstream SQL byte-identical to the pre-scoping form.
    ///
    /// The ADMIN / full-visibility bypass (NAN-1841, `source_scopes:view_all`) is
    /// applied UPSTREAM in `SourceScopeResolver::resolve`, so a bypass caller
    /// already arrives with an empty `denied_sources`. The `audit` gate here is
    /// intentionally SEPARATE: it stays keyed on `audit:view` (which the Admin
    /// role also holds), so it is not weakened by the source-scope bypass.
    ///
    /// NAN-2219: this is the LIVE-DATA deny set. It is the right input for log
    /// rows, `/api/source-types`, alerts, search and any hand-built scan over
    /// event data. It is the WRONG input for a derived-artifact provenance
    /// gate — use [`effective_viewer_scope`](Self::effective_viewer_scope) and
    /// let `ArtifactScope::from_scope` pick the artifact half.
    pub fn effective_source_deny_set(&self) -> std::collections::BTreeSet<String> {
        self.effective_viewer_scope().deny_set().clone()
    }

    /// The caller's effective source scope, carrying BOTH halves of the
    /// composition (NAN-2219) in the [`ScopeSet`](nanosiem_core::auth::ScopeSet)
    /// that the search / detection / log-source services take:
    ///
    /// * `deny_set()` — per-source RBAC ∪ the `audit` gate. Governs LIVE data.
    ///   Byte-identical to the pre-NAN-2219 composition.
    /// * `artifact_deny_set()` — per-source RBAC only. Governs persisted
    ///   provenance-stamped artifacts (prevalence, tuning, SIEM health).
    ///
    /// NAN-2055: this was hand-inlined identically in a growing number of
    /// handlers (alerts, detection testing, fields, log-source telemetry). One
    /// definition means a new log-reading surface cannot silently ship with the
    /// `audit` half of the composition forgotten — the failure mode that made
    /// `/api/source-types` return `audit` event counts to a caller without
    /// `audit:view`. Prefer this over rebuilding a `ScopeSet` from
    /// [`effective_source_deny_set`](Self::effective_source_deny_set): a
    /// rebuilt one loses the split and silently re-restricts the artifact half.
    ///
    /// An unrestricted caller holding `audit:view` yields an EMPTY deny set, so
    /// downstream SQL stays byte-identical to the pre-scoping form.
    pub fn effective_viewer_scope(&self) -> nanosiem_core::auth::ScopeSet {
        nanosiem_core::auth::compose_viewer_scope(
            &self.denied_sources,
            !self.is_agent_credential()
                && self.has_permission(nanosiem_core::auth::permissions::AUDIT_VIEW),
        )
        // NAN-5612: the detections dataset needs `detections:view`; the search
        // service refuses `dataset=signals` for a scope carrying this flag.
        .with_signals_denied(!self.has_permission(nanosiem_core::auth::permissions::DETECTIONS_VIEW))
        // Fable rc15 P2-1: the tenant the risk watchlist weights key on.
        .with_watch_tenant(self.explicit_tenant_id())
    }

    /// The caller as a typed case/notebook read principal (NAN-5019 / NAN-5028):
    /// the ACL user together with the live-data deny set, so a repository that
    /// gates on case visibility receives both halves or neither.
    ///
    /// The ACL principal is `user_id()` (the key OWNER for an API key, exactly
    /// what case ACLs have always been evaluated against); the scope is
    /// [`effective_viewer_scope`](Self::effective_viewer_scope), which an API
    /// key resolves against its own principal.
    pub fn viewer(&self) -> nanosiem_core::auth::ViewerScope {
        nanosiem_core::auth::ViewerScope::new(self.user_id(), self.effective_viewer_scope())
            .with_cases_view(self.has_permission(nanosiem_core::auth::permissions::CASES_VIEW))
    }

    /// Check if the context has any of the specified permissions
    pub fn has_any_permission(&self, permissions: &[&str]) -> bool {
        self.claims.has_any_permission(permissions)
    }

    /// Get the user ID (or API key ID for API key auth)
    pub fn user_id(&self) -> Uuid {
        self.claims.sub
    }

    /// The principal identity that SOURCE-scope grants (per-source RBAC,
    /// NAN-1799 / NAN-2043) must resolve against.
    ///
    /// For an interactive session this is the caller's `user_id`, so their
    /// group source-grants apply. For an API key it is the KEY id
    /// (`api_key_id`), NOT the key owner: an API key is its own authorization
    /// principal and must not silently inherit its owner's group source-grants.
    /// `claims.sub` on an api-key context is the OWNER's user_id (kept by
    /// [`user_id`](Self::user_id) for FK / audit attribution), so resolving
    /// scope against it would let a key WITHOUT `source_scopes:view_all` read
    /// restricted sources that the search service correctly hides — the search
    /// service resolves against the key id, which has no group memberships and
    /// therefore denies all restricted sources. This method makes the main API
    /// resolve the same principal. `source_scopes:view_all` on the key's OWN
    /// permission set still produces the positive unrestricted bypass inside
    /// `SourceScopeResolver::resolve`.
    pub fn source_scope_principal(&self) -> Uuid {
        if self.is_api_key {
            // `api_key_id` is always `Some` for an api-key context; the
            // `unwrap_or` is a defensive fallback, never taken in practice.
            self.api_key_id.unwrap_or(self.claims.sub)
        } else {
            self.claims.sub
        }
    }
}

/// Helper function to check if a single permission is present.
///
/// Usage:
/// ```ignore
/// pub async fn my_handler(
///     Extension(auth): Extension<AuthContext>,
/// ) -> Result<impl IntoResponse, StatusCode> {
///     check_permission(&auth, permissions::SEARCH_EXECUTE)?;
///     // ... handler logic
/// }
/// ```
pub fn check_permission(
    auth: &AuthContext,
    permission: &str,
) -> Result<(), (StatusCode, Json<AuthErrorResponse>)> {
    if auth.has_permission(permission) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(AuthErrorResponse::forbidden(&format!(
                "Missing required permission: {}",
                permission
            ))),
        ))
    }
}

/// Enforce a single permission, returning [`ApiError::Forbidden`] on failure.
///
/// This is the ergonomic, DRY counterpart to [`check_permission`] for the
/// pervasive handler shape that previously hand-rolled:
///
/// ```ignore
/// check_permission(&auth, permissions::SEARCH_VIEW)
///     .map_err(|_| ApiError::Forbidden("Missing permission: search:view".to_string()))?;
/// ```
///
/// The Forbidden message is derived from the permission string itself
/// (`format!("Missing permission: {permission}")`), so it stays in lock-step
/// with the permission constant and cannot drift from a hand-written literal.
/// For `permissions::*` constants this is byte-identical to the previous
/// per-site message, since each constant's value is exactly its
/// `"category:action"` string.
///
/// Named `ensure_permission` (not `require_permission`) to avoid colliding with
/// the pre-existing async axum guard middleware of that name in nanosiem-api.
///
/// Usage:
/// ```ignore
/// pub async fn my_handler(
///     Extension(auth): Extension<AuthContext>,
/// ) -> Result<impl IntoResponse, ApiError> {
///     ensure_permission(&auth, permissions::SEARCH_VIEW)?;
///     // ... handler logic
/// }
/// ```
pub fn ensure_permission(auth: &AuthContext, permission: &str) -> Result<(), ApiError> {
    check_permission(auth, permission)
        .map_err(|_| ApiError::Forbidden(format!("Missing permission: {}", permission)))
}

/// Check that the caller holds at least one of the listed permissions, returning `ApiError::Forbidden`.
pub fn ensure_any_permission(auth: &AuthContext, perms: &[&str]) -> Result<(), ApiError> {
    if auth.has_any_permission(perms) {
        Ok(())
    } else {
        Err(ApiError::Forbidden(format!(
            "Missing required permission: one of {}",
            perms.join(", ")
        )))
    }
}

/// Reject api-key-authenticated callers.
///
/// Used on endpoints that are session-only — i.e. a human admin must perform
/// them through a browser session, not via a long-lived machine credential.
/// Prevents an api-key from delegating, escalating, or persisting itself by
/// minting/mutating other keys.
pub fn require_session_auth(
    auth: &AuthContext,
) -> Result<(), (StatusCode, Json<AuthErrorResponse>)> {
    if auth.is_api_key {
        Err((
            StatusCode::FORBIDDEN,
            Json(AuthErrorResponse::forbidden(
                "This action requires an interactive session. API keys cannot perform key management.",
            )),
        ))
    } else {
        Ok(())
    }
}

/// Reject api-key-authenticated callers unless they target their own key.
///
/// Allows machine-to-machine self-management (an api-key disabling, deleting,
/// or updating its own non-secret metadata) while blocking lateral or vertical
/// moves against any other key. Session-authenticated users are unaffected.
/// Endpoints that mint or return secret material (create, reset) must use
/// `require_session_auth` instead — self-rotation would let a stolen key
/// launder its secret value past external scanners.
pub fn require_session_or_self(
    auth: &AuthContext,
    target: Uuid,
) -> Result<(), (StatusCode, Json<AuthErrorResponse>)> {
    if auth.is_api_key && auth.api_key_id != Some(target) {
        Err((
            StatusCode::FORBIDDEN,
            Json(AuthErrorResponse::forbidden(
                "API keys may only manage themselves. Use a session to manage other keys.",
            )),
        ))
    } else {
        Ok(())
    }
}

/// Helper function to check any of multiple permissions
pub fn check_any_permission(
    auth: &AuthContext,
    perms: &[&str],
) -> Result<(), (StatusCode, Json<AuthErrorResponse>)> {
    if auth.has_any_permission(perms) {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(AuthErrorResponse::forbidden(&format!(
                "Missing required permission: one of {:?}",
                perms
            ))),
        ))
    }
}

/// Helper function to check all of multiple permissions
pub fn check_all_permissions(
    auth: &AuthContext,
    perms: &[&str],
) -> Result<(), (StatusCode, Json<AuthErrorResponse>)> {
    for perm in perms {
        if !auth.has_permission(perm) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(AuthErrorResponse::forbidden(&format!(
                    "Missing required permission: {}",
                    perm
                ))),
            ));
        }
    }
    Ok(())
}

/// Reject API-key-authenticated callers from human, interactive-session-only
/// routes (NAN-2040 / NAN-2041). An API key's `sub` is its owner user id, so a
/// "self-service" ownership check would otherwise treat the key as the human
/// owner. Use this on notification / recent-activity / session self feeds and any
/// future human self-service endpoint so the owner-subject mistake can't recur.
pub fn ensure_interactive_session(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.is_api_key {
        Err(ApiError::Forbidden(
            "This endpoint requires an interactive session; API keys are not permitted."
                .to_string(),
        ))
    } else {
        Ok(())
    }
}

/// The synthetic role every anonymous demo session carries.
pub const DEMO_ROLE: &str = "demo_analyst";

/// Refuse anonymous demo visitors on deployment-wide settings that a
/// permission they hold would otherwise admit (NAN-5676). Demo sessions are
/// shared and unauthenticated, so a global toggle must never be theirs to flip,
/// whatever `demo_guard`'s path lists say.
pub fn ensure_not_demo_user(auth: &AuthContext) -> Result<(), ApiError> {
    if auth.claims.roles.iter().any(|r| r == DEMO_ROLE) {
        Err(ApiError::Forbidden(
            "This setting is not available in demo mode.".to_string(),
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanosiem_core::auth::ApiKeyInfo;

    #[test]
    fn ensure_not_demo_user_refuses_only_the_demo_role() {
        let mut auth = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "k".to_string(),
            permissions: vec!["settings:ai".to_string()],
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        assert!(ensure_not_demo_user(&auth).is_ok());
        auth.claims.roles.push(DEMO_ROLE.to_string());
        assert!(matches!(
            ensure_not_demo_user(&auth),
            Err(ApiError::Forbidden(_))
        ));
    }

    /// NAN-6308: every tenant claim, malformed ones included, limits the caller;
    /// a role that merely mentions a tenant does not.
    #[test]
    fn a_tenant_claim_limits_the_caller_and_its_rule_reads() {
        let caller = |roles: &[&str]| {
            let mut auth = AuthContext::from_api_key(&ApiKeyInfo {
                id: Uuid::now_v7(),
                name: "k".to_string(),
                permissions: vec![],
                user_id: None,
                agent_lane: false,
            });
            auth.claims.roles.extend(roles.iter().map(|r| r.to_string()));
            auth
        };
        for roles in [&[][..], &["Admin"], &["tenant admins"]] {
            assert!(!caller(roles).is_limited_to_one_tenant(), "{roles:?}");
            assert!(caller(roles).rule_read_scope().is_unrestricted(), "{roles:?}");
        }
        for roles in [
            &["Admin", "tenant:acme"][..],
            &["tenant:default"],
            &["tenant:acme", "tenant:globex"],
            &["tenant:"],
        ] {
            assert!(caller(roles).is_limited_to_one_tenant(), "{roles:?}");
            assert!(!caller(roles).rule_read_scope().is_unrestricted(), "{roles:?}");
        }
    }

    #[test]
    fn ensure_interactive_session_rejects_api_keys() {
        let user_id = Uuid::now_v7();
        // API key → rejected (its subject is its owner, not a human session).
        let key = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "k".to_string(),
            permissions: vec![],
            user_id: Some(user_id),
            agent_lane: false,
        });
        assert!(matches!(
            ensure_interactive_session(&key),
            Err(ApiError::Forbidden(_))
        ));
        // Interactive (JWT) session → allowed.
        let human = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: "t".to_string(),
            aud: "t".to_string(),
            sub: user_id,
            roles: vec![],
            permissions: vec![],
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::nil(),
            purpose: "access".to_string(),
        });
        assert!(ensure_interactive_session(&human).is_ok());
    }

    #[test]
    fn test_auth_context_from_api_key() {
        let user_id = Uuid::now_v7();
        let info = ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "test-key".to_string(),
            permissions: vec!["search:view".to_string(), "search:execute".to_string()],
            user_id: Some(user_id),
            agent_lane: false,
        };

        let context = AuthContext::from_api_key(&info);

        assert!(context.is_api_key);
        assert_eq!(context.api_key_id, Some(info.id));
        assert_eq!(context.api_key_name.as_deref(), Some("test-key"));
        assert!(context.has_permission("search:view"));
        assert!(context.has_permission("search:execute"));
        assert!(!context.has_permission("detections:create"));
    }

    /// NAN-2043: an API key resolves SOURCE-scope against the KEY id (its own
    /// authorization principal), never the owner's user_id — otherwise a key
    /// without `source_scopes:view_all` would inherit the owner's group
    /// source-grants. `user_id()` must still return the OWNER for FK / audit.
    #[test]
    fn test_api_key_scope_principal_is_key_not_owner() {
        let owner_id = Uuid::now_v7();
        let key_id = Uuid::now_v7();
        let info = ApiKeyInfo {
            id: key_id,
            name: "restricted-key".to_string(),
            permissions: vec!["search:execute".to_string()],
            user_id: Some(owner_id),
            agent_lane: false,
        };

        let context = AuthContext::from_api_key(&info);

        // Scope resolves against the key, NOT the owner (the fix).
        assert_eq!(context.source_scope_principal(), key_id);
        assert_ne!(context.source_scope_principal(), owner_id);
        // Owner identity is preserved for FK / audit attribution.
        assert_eq!(context.user_id(), owner_id);
    }

    /// An orphaned key (owner deleted) still resolves scope against the key id
    /// and never falls back to some other principal.
    #[test]
    fn test_orphaned_api_key_scope_principal_is_key_id() {
        let key_id = Uuid::now_v7();
        let info = ApiKeyInfo {
            id: key_id,
            name: "orphan-key".to_string(),
            permissions: vec!["search:execute".to_string()],
            user_id: None,
            agent_lane: false,
        };

        let context = AuthContext::from_api_key(&info);

        assert_eq!(context.source_scope_principal(), key_id);
        // `user_id()` falls back to the key id for orphaned keys (existing
        // `from_api_key` behaviour), so scope and attribution coincide here.
        assert_eq!(context.user_id(), key_id);
    }

    /// An interactive session resolves scope against the caller's own user_id,
    /// so their group source-grants continue to apply.
    #[test]
    fn test_session_scope_principal_is_user_id() {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};

        let user_id = Uuid::now_v7();
        let claims = TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: user_id,
            roles: vec!["Analyst".to_string()],
            permissions: vec!["search:execute".to_string()],
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        };

        let context = AuthContext::from_jwt(claims);

        assert!(!context.is_api_key);
        assert_eq!(context.source_scope_principal(), user_id);
        assert_eq!(context.user_id(), user_id);
    }

    #[test]
    fn test_check_permission() {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};

        let claims = TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: vec!["Editor".to_string()],
            permissions: vec!["search:view".to_string(), "search:execute".to_string()],
            exp: chrono::Utc::now().timestamp() + 3600,
            iat: chrono::Utc::now().timestamp(),
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        };

        let auth = AuthContext::from_jwt(claims);

        assert!(check_permission(&auth, "search:view").is_ok());
        assert!(check_permission(&auth, "search:execute").is_ok());
        assert!(check_permission(&auth, "detections:create").is_err());
    }

    #[test]
    fn test_check_any_permission() {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};

        let claims = TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: vec!["Editor".to_string()],
            permissions: vec!["search:view".to_string()],
            exp: chrono::Utc::now().timestamp() + 3600,
            iat: chrono::Utc::now().timestamp(),
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        };

        let auth = AuthContext::from_jwt(claims);

        // Has at least one
        assert!(check_any_permission(&auth, &["search:view", "detections:create"]).is_ok());

        // Has none
        assert!(check_any_permission(&auth, &["detections:create", "alerts:view"]).is_err());
    }

    fn jwt_auth(perms: Vec<String>) -> AuthContext {
        use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
        AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: vec!["Admin".to_string()],
            permissions: perms,
            exp: chrono::Utc::now().timestamp() + 3600,
            iat: chrono::Utc::now().timestamp(),
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        })
    }

    fn api_key_auth(id: Uuid, perms: Vec<String>) -> AuthContext {
        let info = ApiKeyInfo {
            id,
            name: "test-key".to_string(),
            permissions: perms,
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        };
        AuthContext::from_api_key(&info)
    }

    #[test]
    fn require_session_auth_allows_jwt() {
        let auth = jwt_auth(vec!["apikeys:create".to_string()]);
        assert!(require_session_auth(&auth).is_ok());
    }

    #[test]
    fn require_session_auth_blocks_api_key() {
        let auth = api_key_auth(Uuid::now_v7(), vec!["apikeys:create".to_string()]);
        let err = require_session_auth(&auth).expect_err("api-key must be rejected");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn require_session_or_self_allows_jwt_against_any_target() {
        let auth = jwt_auth(vec!["apikeys:edit".to_string()]);
        assert!(require_session_or_self(&auth, Uuid::now_v7()).is_ok());
    }

    #[test]
    fn require_session_or_self_allows_api_key_targeting_itself() {
        let id = Uuid::now_v7();
        let auth = api_key_auth(id, vec!["apikeys:edit".to_string()]);
        assert!(require_session_or_self(&auth, id).is_ok());
    }

    #[test]
    fn require_session_or_self_blocks_api_key_targeting_other_key() {
        let auth = api_key_auth(Uuid::now_v7(), vec!["apikeys:edit".to_string()]);
        let err = require_session_or_self(&auth, Uuid::now_v7())
            .expect_err("cross-key mutation must be rejected");
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn effective_viewer_scope_unions_the_audit_gate_onto_the_source_deny_set() {
        // NAN-2055: this composition was hand-inlined in a growing number of
        // log-reading handlers, and the `audit` half was the part that kept
        // getting forgotten — `/api/source-types` returned `audit` event counts
        // to callers without `audit:view`. Pin both halves in one place.
        let mut auth = jwt_auth(vec!["search:execute".to_string()]);
        auth.denied_sources = nanosiem_core::auth::ScopeSet::from_denied(
            ["windows_sysmon".to_string()].into_iter().collect(),
        );

        // No `audit:view` → the audit source is denied on top of RBAC's deny set.
        let scope = auth.effective_viewer_scope();
        assert!(scope.deny_set().contains("audit"));
        assert!(scope.deny_set().contains("windows_sysmon"));
        assert!(scope.is_restricted());

        // Holding `audit:view` drops only the audit half.
        let mut with_audit = jwt_auth(vec![
            "search:execute".to_string(),
            "audit:view".to_string(),
        ]);
        with_audit.denied_sources = nanosiem_core::auth::ScopeSet::from_denied(
            ["windows_sysmon".to_string()].into_iter().collect(),
        );
        let scope = with_audit.effective_viewer_scope();
        assert!(!scope.deny_set().contains("audit"));
        assert!(scope.deny_set().contains("windows_sysmon"));
    }

    #[test]
    fn effective_viewer_scope_is_empty_only_for_an_unrestricted_audit_viewer() {
        // An EMPTY ROW-FILTER deny set is the contract every live-data caller
        // relies on to keep its SQL byte-identical to the pre-scoping form. It
        // must require BOTH an unrestricted source scope and `audit:view` — a
        // caller missing `audit:view` is row-filter-restricted even with no
        // per-source denials.
        let unrestricted = jwt_auth(vec!["audit:view".to_string()]);
        assert!(!unrestricted.effective_viewer_scope().is_restricted());

        let no_audit_view = jwt_auth(vec![]);
        assert!(no_audit_view.effective_viewer_scope().is_restricted());

        // NAN-2219 — the deliberate change to this test. The ARTIFACT half of
        // the same scope tells the opposite story, and that is the whole fix:
        // `audit:view` is Admin-only, so treating its absence as "source
        // restricted" classified every Editor / ReadOnly / custom role / API
        // key as scoped — including on tenants whose `restricted_source_types`
        // registry is empty and which therefore have no per-source boundary at
        // all. NAN-2053 / NAN-2137's fail-closed provenance gates then denied
        // them every artifact whose `source_types_complete` was still the
        // shipped `DEFAULT FALSE`, inverting prevalence and blanking tuning
        // analytics.
        assert!(!no_audit_view.effective_viewer_scope().is_artifact_restricted());
        assert!(!unrestricted
            .effective_viewer_scope()
            .is_artifact_restricted());
    }

    /// NAN-2219: the two halves must stay split in the right direction for a
    /// caller with NO per-source grants restricting them.
    #[test]
    fn unscoped_caller_without_audit_view_is_row_restricted_but_not_artifact_restricted() {
        let auth = jwt_auth(vec!["search:execute".to_string()]);
        let scope = auth.effective_viewer_scope();

        // Row filter: audit rows stay denied (NAN-1801 unchanged).
        assert!(scope.deny_set().contains("audit"));
        assert!(scope.is_restricted());

        // Artifacts: no per-source boundary exists, so none is invented.
        assert!(scope.artifact_deny_set().is_empty());
        assert!(!scope.is_artifact_restricted());
        assert!(
            nanosiem_core::auth::ArtifactScope::from_scope(&scope).is_unrestricted(),
            "the artifact-provenance gates must see an unrestricted scope"
        );
    }

    /// A GENUINELY source-scoped caller keeps its real per-source denies in
    /// BOTH halves; only the audit gate is split off.
    #[test]
    fn a_source_scoped_caller_keeps_its_real_denies_in_both_halves() {
        let mut auth = jwt_auth(vec!["search:execute".to_string()]);
        auth.denied_sources = nanosiem_core::auth::ScopeSet::from_denied(
            ["insider_threat".to_string()].into_iter().collect(),
        );
        let scope = auth.effective_viewer_scope();

        assert!(scope.deny_set().contains("insider_threat"));
        assert!(scope.deny_set().contains("audit"));
        assert!(scope.artifact_deny_set().contains("insider_threat"));
        assert!(!scope.artifact_deny_set().contains("audit"));
        assert!(scope.is_restricted() && scope.is_artifact_restricted());
    }

    /// A tenant that explicitly registers `audit` in `restricted_source_types`
    /// gets it in the per-source RBAC scope, so it is denied in BOTH halves —
    /// the split must not launder a real registry deny into visibility.
    #[test]
    fn registry_restricted_audit_survives_in_the_artifact_half() {
        for perms in [
            vec!["search:execute".to_string()],
            vec!["search:execute".to_string(), "audit:view".to_string()],
        ] {
            let mut auth = jwt_auth(perms);
            auth.denied_sources = nanosiem_core::auth::ScopeSet::from_denied(
                ["audit".to_string()].into_iter().collect(),
            );
            let scope = auth.effective_viewer_scope();
            assert!(scope.deny_set().contains("audit"));
            assert!(
                scope.artifact_deny_set().contains("audit"),
                "a registry-configured audit restriction must survive in the artifact half"
            );
        }
    }

    /// The `ScopeSet` form and the raw `BTreeSet` form must never disagree —
    /// handlers pick whichever their downstream takes.
    #[test]
    fn effective_viewer_scope_agrees_with_effective_source_deny_set() {
        let auth = jwt_auth(vec!["search:execute".to_string()]);
        assert_eq!(
            auth.effective_viewer_scope().deny_set(),
            &auth.effective_source_deny_set()
        );
    }

    #[test]
    fn agent_credentials_always_exclude_audit_from_effective_viewer_scope() {
        let agent_flag_auth = AuthContext::from_api_key(&nanosiem_core::auth::ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "my-agent".to_string(),
            permissions: vec!["search:execute".to_string(), "audit:view".to_string()],
            user_id: Some(Uuid::now_v7()),
            agent_lane: true,
        });
        assert!(agent_flag_auth.is_agent_credential());
        assert!(agent_flag_auth.effective_viewer_scope().deny_set().contains("audit"));

        let desktop_agent_auth = AuthContext::from_api_key(&nanosiem_core::auth::ApiKeyInfo {
            id: Uuid::now_v7(),
            name: format!(
                "{}analyst-laptop",
                nanosiem_core::search::admission::DESKTOP_AGENT_KEY_NAME_PREFIX
            ),
            permissions: vec!["search:execute".to_string(), "audit:view".to_string()],
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        assert!(desktop_agent_auth.is_agent_credential());
        assert!(desktop_agent_auth.effective_viewer_scope().deny_set().contains("audit"));
    }

    #[tokio::test]
    async fn effective_tenant_id_enforces_enclave_pinning_over_claims_and_deployment_default() {
        let mut claimed_auth = jwt_auth(vec!["cases:view".to_string()]);
        claimed_auth.claims.roles = vec!["analyst".to_string(), "tenant:Beta-Corp".to_string()];

        // 1. Active MSSP enclave pinning (`with_gdpr_tenant`) MUST override conflicting role claim.
        let pinned = nanosiem_core::search::external_executor::with_gdpr_tenant(
            "Enclave-Alpha",
            async { claimed_auth.effective_tenant_id() },
        )
        .await;
        assert_eq!(pinned, "enclave-alpha");

        // 2. When unpinned, explicit `tenant:<id>` claim takes precedence over deployment default.
        assert_eq!(
            AuthContext::resolve_effective_tenant_id_with(
                None,
                claimed_auth.explicit_tenant_id(),
                || "deploy-default".to_string(),
            ),
            "beta-corp"
        );

        // 3. Whitespace-only request tenant falls through cleanly to explicit claim.
        assert_eq!(
            AuthContext::resolve_effective_tenant_id_with(
                Some("   ".to_string()),
                claimed_auth.explicit_tenant_id(),
                || "deploy-default".to_string(),
            ),
            "beta-corp"
        );

        // 4. When neither request-local tenant nor explicit claim is present, use deployment config.
        let plain_auth = jwt_auth(vec!["cases:view".to_string()]);
        assert_eq!(
            AuthContext::resolve_effective_tenant_id_with(
                None,
                plain_auth.explicit_tenant_id(),
                || "Acme-Prod".to_string(),
            ),
            "acme-prod"
        );
    }
}
