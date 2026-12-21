// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared opt-in MSSP enclave session verification & least-privilege permission sets.
//!
//! Used by both `nanosiem-api` and `nanosiem-search` so exchanged MSSP broker tokens
//! (`mssp:soc_analyst` / `mssp:enclave_admin`) are enforced identically across API and
//! search services — including live customer kill-switch revocations persisted in
//! `mssp_enclave_sessions` / `mssp_enclave_revoked_jtis` — with zero dependency on
//! `nano-mssp` and zero runtime overhead when MSSP enclave mode is disabled.

use std::future::Future;
use std::pin::Pin;

use sqlx::PgPool;
use uuid::Uuid;

use super::permissions as perms;

/// Role claim carried by an exchanged `soc_analyst` MSSP broker session JWT.
pub const MSSP_ROLE_SOC_ANALYST: &str = "mssp:soc_analyst";
/// Role claim carried by an exchanged `enclave_admin` MSSP broker session JWT.
pub const MSSP_ROLE_ENCLAVE_ADMIN: &str = "mssp:enclave_admin";

/// Returns `true` if `roles` contains any `mssp:*` broker session role claim.
pub fn has_mssp_role(roles: &[String]) -> bool {
    roles.iter().any(|r| r.starts_with("mssp:"))
}

/// Explicit least-privilege permission set granted to an active `soc_analyst` MSSP session.
///
/// Strictly read/hunt/triage/case-update only: excludes ALL privilege-persistence, sharing,
/// playbook execution, detection authoring, audit, credentials, and admin mutation permissions.
pub fn mssp_soc_analyst_permissions() -> Vec<String> {
    const ALLOWED: &[&str] = &[
        perms::SEARCH_VIEW,
        perms::SEARCH_EXECUTE,
        perms::SEARCH_SAVE,
        perms::SEARCH_SQL,
        perms::DASHBOARDS_VIEW,
        perms::ARTIFACTS_VIEW,
        perms::ARTIFACTS_CREATE,
        perms::ARTIFACTS_EDIT,
        perms::NOTEBOOKS_VIEW,
        perms::NOTEBOOKS_CREATE,
        perms::NOTEBOOKS_EDIT,
        perms::DETECTIONS_VIEW,
        perms::ALERTS_VIEW,
        perms::ALERTS_ACKNOWLEDGE,
        perms::ALERTS_CLOSE,
        perms::ALERTS_ASSIGN,
        perms::CASES_VIEW,
        perms::CASES_CREATE,
        perms::CASES_EDIT,
        perms::CASES_ASSIGN,
        perms::CASES_CLOSE,
        perms::CASES_COMMENT,
        perms::PARSERS_VIEW,
        perms::LOG_SOURCES_VIEW,
        perms::SOURCE_CONFIGS_VIEW,
        perms::SOURCE_SCOPES_VIEW_ALL,
        perms::ENRICHMENTS_VIEW,
        perms::LOOKUP_VIEW,
        perms::RISK_VIEW,
        perms::PREVALENCE_VIEW,
        perms::NOTIFICATIONS_VIEW,
        perms::SYSTEM_HEALTH_VIEW,
        perms::MITRE_VIEW,
        perms::RULE_REPOSITORIES_VIEW,
        perms::PARSER_REPOSITORIES_VIEW,
        perms::PLAYBOOKS_VIEW,
        perms::PLAYBOOK_REPOSITORIES_VIEW,
        perms::HUNTS_VIEW,
        perms::HUNTS_TRIAGE,
        perms::HUNTS_REPORT,
        perms::MELOD_CHAT,
        perms::MELOD_QUERY,
        perms::MELOD_SUMMARIZE,
        perms::MELOD_NOTEBOOK,
    ];
    ALLOWED.iter().map(|s| (*s).to_string()).collect()
}

/// Returns `true` if a permission is strictly forbidden to EVERY MSSP broker session
/// (both `soc_analyst` and `enclave_admin`) to prevent local privilege persistence or
/// tampering with customer audit/kill-switch controls.
pub fn is_forbidden_for_mssp_grant(permission: &str) -> bool {
    let lower = permission.to_ascii_lowercase();
    lower.starts_with("users:")
        || lower.starts_with("apikeys:")
        || lower.starts_with("api_keys:")
        || lower.starts_with("groups:")
        || lower.starts_with("roles:")
        || lower.starts_with("sessions:")
        || lower.starts_with("credentials:")
        || lower.starts_with("oidc:")
        || lower.starts_with("sso:")
        || lower.starts_with("audit:")
        || lower.starts_with("gdpr:")
        || lower == perms::SETTINGS_SYSTEM
}

/// Hardened permission set for an active `enclave_admin` MSSP grant: operational enclave
/// management WITHOUT local user/API-key/SSO/RBAC/system-setting privilege persistence or
/// customer audit/kill-switch access.
pub fn mssp_enclave_admin_permissions() -> Vec<String> {
    perms::all_permissions()
        .into_iter()
        .filter(|p| !is_forbidden_for_mssp_grant(p))
        .map(str::to_string)
        .collect()
}

/// Result error from checking an MSSP enclave session against live revocation state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsspSessionCheckError {
    /// Grant does not exist, actor/role mismatched, expired, or revoked (HTTP 401).
    Unauthorized(String),
    /// Backing PostgreSQL store error — fail closed (HTTP 503).
    Storage(String),
}

/// Boxed future returned by [`MsspSessionVerifier`].
pub type BoxMsspSessionFuture<'a> =
    Pin<Box<dyn Future<Output = Result<String, MsspSessionCheckError>> + Send + 'a>>;

/// Verifies that an exchanged MSSP session grant (`sid` / `grant_id`) is still active and
/// unrevoked on this customer enclave.
pub trait MsspSessionVerifier: Send + Sync {
    /// Returns the verified `role_granted` (`"soc_analyst"` or `"enclave_admin"`) if active.
    fn verify_active_session(
        &self,
        grant_id: Uuid,
        actor_id: Uuid,
        expected_role: &str,
    ) -> BoxMsspSessionFuture<'_>;
}

/// PostgreSQL-backed [`MsspSessionVerifier`] checking `mssp_enclave_sessions` and
/// `mssp_enclave_revoked_jtis` live on every request (survives restarts; zero overhead when
/// MSSP enclave mode is disabled).
///
/// In open-core builds (`#[cfg(not(feature = "enterprise"))]`), the MSSP enclave tables are
/// absent from the schema, so [`Self::from_env`] always returns `None` and
/// [`Self::verify_active_session`] fails closed with [`MsspSessionCheckError::Unauthorized`].
#[derive(Clone)]
pub struct PgMsspSessionVerifier {
    #[cfg(feature = "enterprise")]
    pool: PgPool,
}

impl PgMsspSessionVerifier {
    #[cfg(feature = "enterprise")]
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    #[cfg(not(feature = "enterprise"))]
    pub fn new(_pool: PgPool) -> Self {
        Self {}
    }

    /// Opt-in constructor: returns `None` (100% dormant) unless BOTH
    /// `NANO_MSSP_BROKER_JWKS_URL` and a valid UUID `NANO_ENCLAVE_ID` are set.
    pub fn from_env(pool: PgPool) -> Option<Self> {
        Self::from_env_lookup(pool, |k| std::env::var(k).ok())
    }

    #[cfg(feature = "enterprise")]
    fn from_env_lookup(pool: PgPool, lookup: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let jwks = lookup("NANO_MSSP_BROKER_JWKS_URL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let enclave_id_raw = lookup("NANO_ENCLAVE_ID")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let _ = url::Url::parse(&jwks).ok()?;
        let _ = Uuid::parse_str(&enclave_id_raw).ok()?;
        Some(Self::new(pool))
    }

    #[cfg(not(feature = "enterprise"))]
    fn from_env_lookup(_pool: PgPool, _lookup: impl Fn(&str) -> Option<String>) -> Option<Self> {
        None
    }
}

impl MsspSessionVerifier for PgMsspSessionVerifier {
    #[cfg(feature = "enterprise")]
    fn verify_active_session(
        &self,
        grant_id: Uuid,
        actor_id: Uuid,
        expected_role: &str,
    ) -> BoxMsspSessionFuture<'_> {
        let pool = self.pool.clone();
        let expected = expected_role.to_string();
        Box::pin(async move {
            let role: Option<String> = sqlx::query_scalar(
                r#"
                SELECT s.role_granted
                  FROM mssp_enclave_sessions s
                 WHERE s.grant_id = $1
                   AND s.actor_id = $2
                   AND s.role_granted = $3
                   AND s.revoked_at IS NULL
                   AND s.expires_at > NOW()
                   AND NOT EXISTS (
                       SELECT 1 FROM mssp_enclave_revoked_jtis r WHERE r.jti = s.jti
                   )
                "#,
            )
            .bind(grant_id)
            .bind(actor_id)
            .bind(&expected)
            .fetch_optional(&pool)
            .await
            .map_err(|e| MsspSessionCheckError::Storage(e.to_string()))?;

            role.ok_or_else(|| {
                MsspSessionCheckError::Unauthorized(
                    "MSSP enclave session is invalid, expired, or revoked".into(),
                )
            })
        })
    }

    #[cfg(not(feature = "enterprise"))]
    fn verify_active_session(
        &self,
        _grant_id: Uuid,
        _actor_id: Uuid,
        _expected_role: &str,
    ) -> BoxMsspSessionFuture<'_> {
        Box::pin(async {
            Err(MsspSessionCheckError::Unauthorized(
                "MSSP enclave sessions are not available in open-core builds".into(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soc_analyst_and_enclave_admin_permissions_block_privilege_persistence() {
        let soc = mssp_soc_analyst_permissions();
        assert!(soc.contains(&perms::SEARCH_EXECUTE.to_string()));
        assert!(soc.contains(&perms::ALERTS_VIEW.to_string()));
        assert!(soc.contains(&perms::CASES_EDIT.to_string()));
        assert!(soc.contains(&perms::DETECTIONS_VIEW.to_string()));
        assert!(
            soc.contains(&perms::SOURCE_SCOPES_VIEW_ALL.to_string()),
            "authorized MSSP soc_analyst pivot sessions must hold source_scopes:view_all to investigate restricted enclave sources"
        );
        // Trimmed per audit P2: no sharing, playbook execution, or detection authoring
        assert!(!soc.iter().any(|p| p.ends_with(":share")));
        assert!(!soc.contains(&perms::PLAYBOOKS_RUN.to_string()));
        assert!(!soc.contains(&perms::DETECTIONS_CREATE.to_string()));
        assert!(!soc.contains(&perms::DETECTIONS_EDIT.to_string()));
        assert!(!soc.iter().any(|p| is_forbidden_for_mssp_grant(p)));

        let admin = mssp_enclave_admin_permissions();
        assert!(!admin.iter().any(|p| p.starts_with("users:")));
        assert!(!admin.iter().any(|p| p.starts_with("apikeys:")));
        assert!(!admin.iter().any(|p| p.starts_with("groups:")));
        assert!(!admin.iter().any(|p| p.starts_with("roles:")));
        assert!(!admin.iter().any(|p| p.starts_with("sessions:")));
        assert!(!admin.iter().any(|p| p.starts_with("credentials:")));
        assert!(!admin.iter().any(|p| p.starts_with("audit:")));
        assert!(!admin.contains(&perms::SETTINGS_SYSTEM.to_string()));
    }

    #[cfg(not(feature = "enterprise"))]
    #[tokio::test]
    async fn open_core_mssp_session_verifier_is_dormant_and_fails_closed() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .expect("lazy pool parses");
        let enclave_id = Uuid::new_v4().to_string();
        assert!(
            PgMsspSessionVerifier::from_env_lookup(pool.clone(), |k| match k {
                "NANO_MSSP_BROKER_JWKS_URL" => Some("https://broker.example/.well-known/jwks.json".into()),
                "NANO_ENCLAVE_ID" => Some(enclave_id.clone()),
                _ => None,
            })
            .is_none(),
            "open-core builds must never enable PgMsspSessionVerifier even when env vars are set"
        );
        let verifier = PgMsspSessionVerifier::new(pool);
        let err = verifier
            .verify_active_session(Uuid::new_v4(), Uuid::new_v4(), "soc_analyst")
            .await
            .expect_err("open-core verify_active_session must fail closed");
        assert!(
            matches!(err, MsspSessionCheckError::Unauthorized(_)),
            "expected Unauthorized in open-core build, got {err:?}"
        );
    }

    #[cfg(feature = "enterprise")]
    #[tokio::test]
    async fn enterprise_mssp_session_verifier_parses_valid_env() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .expect("lazy pool parses");
        let enclave_id = Uuid::new_v4().to_string();
        assert!(
            PgMsspSessionVerifier::from_env_lookup(pool.clone(), |k| match k {
                "NANO_MSSP_BROKER_JWKS_URL" => Some("https://broker.example/.well-known/jwks.json".into()),
                "NANO_ENCLAVE_ID" => Some(enclave_id.clone()),
                _ => None,
            })
            .is_some(),
            "enterprise builds must construct PgMsspSessionVerifier when both env vars are valid"
        );
        assert!(
            PgMsspSessionVerifier::from_env_lookup(pool, |_| None).is_none(),
            "enterprise builds stay dormant when env vars are unset"
        );
    }
}
