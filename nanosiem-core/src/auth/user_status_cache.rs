// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cached, fail-closed user-status resolver (F-32).
//!
//! The auth middleware NEVER read the `users` row after validating a JWT — it
//! trusted the token until natural expiry (default 900s). A disabled user (or a
//! user whose password was changed) therefore kept a working access token for up
//! to that window. This resolver gives the middleware a cheap current view of
//! each user's `status` + `tokens_valid_from` watermark so it can reject:
//!
//! - any principal whose account is no longer `active` (disabled / locked /
//!   deleted), and
//! - any access token issued BEFORE a forced-revocation watermark
//!   (`users.tokens_valid_from`, stamped on disable + password change).
//!
//! FAIL-CLOSED: on a PostgreSQL error the resolver returns
//! [`UserStatusError::Unavailable`] — it NEVER falls through as "active" and
//! NEVER caches an error-path value. The caller (middleware) turns that into a
//! 503, mirroring `SourceScopeResolver`'s fail-closed posture.
//!
//! - any session-bound token (`sid` claim) whose session row is gone, so ending
//!   one session ends its access token at once without touching the user's other
//!   sessions (NAN-6308).
//!
//! NAN-3904: the row is read on EVERY request (one primary-key lookup) rather
//! than cached for 30s. A forced revocation — disable, password change, or an
//! SSO group shrink that stamps `tokens_valid_from` and bumps
//! `authz_generation` — therefore takes effect on the next request on every
//! replica, with no cross-process staleness window.
//!
//! Like the source-scope resolver it INVERTS the permission resolver's failure
//! behaviour: permission resolution caches an empty set on error (safe for an
//! ADD-only permission model); a status gate must never answer a stale
//! "active".

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use super::types::TokenClaims;

/// Errors from user-status resolution.
#[derive(Debug, thiserror::Error)]
pub enum UserStatusError {
    /// The user row could not be read and there is no safe answer — the caller
    /// MUST fail closed (respond 503), never proceed as if the user were active.
    #[error("user-status lookup unavailable — failing closed")]
    Unavailable,
}

/// Whether the login session an access token was minted for still exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionBinding {
    /// The token names no session (`sid` claim absent), so only its issue time
    /// can be compared with the revocation watermark.
    Unbound,
    /// The named session exists, belongs to the user, has not expired and was
    /// opened after the last forced revocation.
    Live,
    /// The named session was signed out, terminated, evicted or revoked.
    Ended,
}

/// Point-in-time view of a user's gate-relevant state.
#[derive(Debug, Clone)]
pub struct UserStatusSnapshot {
    /// `users.status` — `active` is the only value that passes the gate. An
    /// unknown/deleted user is represented by an empty string (never active).
    pub status: String,
    /// `users.tokens_valid_from` — forced-revocation watermark. `None` means no
    /// forced revocation has ever happened for this user.
    pub tokens_valid_from: Option<DateTime<Utc>>,
    /// `users.authz_generation` at read time (NAN-3904).
    pub authz_generation: Option<i64>,
    /// State of the session named by the token being checked (NAN-6308).
    pub session: SessionBinding,
    /// Role names the user holds NOW through group membership. The token's own
    /// `roles` claim is a copy from sign-in and must not decide anything.
    pub roles: Vec<String>,
}

impl UserStatusSnapshot {
    /// True only when the account is `active`.
    pub fn is_active(&self) -> bool {
        self.status == "active"
    }

    /// True when a token issued at `issued_at` is not newer than the forced
    /// revocation watermark and must be rejected. A tie is a rejection. No
    /// watermark → never revoked (users who were never disabled).
    pub fn token_predates_revocation(&self, issued_at: DateTime<Utc>) -> bool {
        self.tokens_valid_from
            .is_some_and(|watermark| issued_at <= watermark)
    }

    /// The one access decision for a validated JWT (NAN-6308).
    ///
    /// A session-bound token is judged by its session row: every revocation
    /// path deletes the row or moves the watermark past it, and both sides are
    /// stamped by the database clock, so the answer does not depend on the
    /// second-granular `iat` or on clock differences between hosts.
    pub fn admits(&self, claims: &TokenClaims) -> bool {
        self.is_active()
            && match self.session {
                SessionBinding::Live => true,
                SessionBinding::Ended => false,
                SessionBinding::Unbound => !self.token_predates_revocation(claims.issued_at()),
            }
    }
}


/// Role injected for demo sign-ins; demo users have no group memberships.
const DEMO_ROLE: &str = "demo_analyst";

#[derive(sqlx::FromRow)]
struct StatusRow {
    status: String,
    tokens_valid_from: Option<DateTime<Utc>>,
    authz_generation: i64,
    session_live: Option<bool>,
    roles: Vec<String>,
}

/// Fail-closed resolver of per-user status + revocation watermark.
///
/// Cheap to clone so it can live in `AuthState`.
#[derive(Clone)]
pub struct UserStatusResolver {
    pool: PgPool,
}

/// Returns `true` when `err` represents a transient PostgreSQL connection drop
/// (e.g. PlanetScale / PgBouncer admin recycle `57P01`, shutdown `57P02`/`57P03`,
/// connection exception `08xxx`, or socket I/O / pool timeout) where retrying once
/// on a fresh pooled connection is safe for this read-only lookup.
pub(crate) fn is_transient_pg_connection_error(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut | sqlx::Error::Protocol(_) => true,
        sqlx::Error::Database(db_err) => matches!(
            db_err.code().as_deref(),
            Some("57P01" | "57P02" | "57P03" | "08000" | "08003" | "08006")
        ),
        _ => false,
    }
}

impl UserStatusResolver {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn query_user_status(
        &self,
        user_id: Uuid,
        session_id: Option<Uuid>,
    ) -> Result<Option<StatusRow>, sqlx::Error> {
        // One round trip per request: the session and the current role names
        // are index lookups next to the `users` primary-key read.
        sqlx::query_as::<_, StatusRow>(
            r#"
            SELECT u.status, u.tokens_valid_from, u.authz_generation,
                   CASE WHEN $2::uuid IS NULL THEN NULL ELSE EXISTS (
                       SELECT 1 FROM sessions s
                        WHERE s.id = $2
                          AND s.user_id = u.id
                          AND s.expires_at > NOW()
                          AND (u.tokens_valid_from IS NULL OR s.created_at >= u.tokens_valid_from)
                   ) END AS session_live,
                   ARRAY(
                       SELECT DISTINCT r.name::text
                         FROM user_groups ug
                         JOIN group_roles gr ON gr.group_id = ug.group_id
                         JOIN roles r ON r.id = gr.role_id
                        WHERE ug.user_id = u.id
                        ORDER BY 1
                   ) AS roles
              FROM users u
             WHERE u.id = $1
            "#,
        )
        .bind(user_id)
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
    }

    /// Check a validated JWT against the current account, session and roles
    /// (NAN-6308). Shared by the api and search middleware so both services
    /// apply the same rule.
    ///
    /// `Ok(None)` means the token must be refused (401). On success
    /// `claims.roles` is replaced with the roles the user holds now and the
    /// user's authorization generation is returned for the permission and
    /// source-scope resolvers. An unreadable status is an error (503).
    pub async fn admit_token(
        &self,
        claims: &mut TokenClaims,
    ) -> Result<Option<UserStatusSnapshot>, UserStatusError> {
        let snapshot = self.resolve_for_session(claims.sub, claims.sid).await?;
        if !snapshot.admits(claims) {
            tracing::warn!(
                user_id = %claims.sub,
                status = %snapshot.status,
                session = ?snapshot.session,
                "rejecting token: account not active, session ended or token revoked"
            );
            return Ok(None);
        }
        // Demo users have no groups; the role is injected at sign-in. Keep it
        // only while the demo session itself is active.
        let keep_demo = claims.roles.iter().any(|r| r == DEMO_ROLE)
            && !snapshot.roles.iter().any(|r| r == DEMO_ROLE)
            && crate::demo::is_demo_session_active(&self.pool, claims.sub).await;
        claims.roles = snapshot.roles.clone();
        if keep_demo {
            claims.roles.push(DEMO_ROLE.to_string());
        }
        Ok(Some(snapshot))
    }

    /// Resolve the current [`UserStatusSnapshot`] for a user, without a
    /// session. To judge an access token use [`Self::admit_token`].
    pub async fn resolve(&self, user_id: Uuid) -> Result<UserStatusSnapshot, UserStatusError> {
        self.resolve_for_session(user_id, None).await
    }

    /// Read on every call (NAN-3904).
    ///
    /// Retries once on a transient connection drop (e.g. PlanetScale idle/admin
    /// connection recycle) to avoid spurious 503s while remaining strictly
    /// FAIL-CLOSED: if the retry or any non-transient query error fails, returns
    /// [`UserStatusError::Unavailable`] (caller → 503). A missing user row is a
    /// definitive "not active".
    async fn resolve_for_session(
        &self,
        user_id: Uuid,
        session_id: Option<Uuid>,
    ) -> Result<UserStatusSnapshot, UserStatusError> {
        // NAN-3904: read on every request — see the module docs.
        let result = match self.query_user_status(user_id, session_id).await {
            Ok(row) => Ok(row),
            Err(first_err) if is_transient_pg_connection_error(&first_err) => {
                tracing::warn!(
                    user_id = %user_id,
                    error = %first_err,
                    "user-status lookup hit transient PG connection error; retrying once on fresh pooled connection"
                );
                self.query_user_status(user_id, session_id).await
            }
            Err(err) => Err(err),
        };
        match result {
            Ok(Some(row)) => Ok(UserStatusSnapshot {
                status: row.status,
                tokens_valid_from: row.tokens_valid_from,
                authz_generation: Some(row.authz_generation),
                session: match row.session_live {
                    None => SessionBinding::Unbound,
                    Some(true) => SessionBinding::Live,
                    Some(false) => SessionBinding::Ended,
                },
                roles: row.roles,
            }),
            // Deleted/unknown user holding a still-valid token: definitively not
            // active.
            Ok(None) => Ok(UserStatusSnapshot {
                status: String::new(),
                tokens_valid_from: None,
                authz_generation: None,
                session: SessionBinding::Ended,
                roles: Vec::new(),
            }),
            // F-32: FAIL CLOSED — never treat an unreadable status as active.
            // The middleware turns this into a 503.
            Err(e) => {
                tracing::error!(user_id = %user_id, error = %e, "user-status lookup failed — failing closed");
                Err(UserStatusError::Unavailable)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(status: &str, tvf: Option<DateTime<Utc>>) -> UserStatusSnapshot {
        UserStatusSnapshot {
            status: status.to_string(),
            tokens_valid_from: tvf,
            authz_generation: None,
            session: SessionBinding::Unbound,
            roles: Vec::new(),
        }
    }

    #[test]
    fn only_active_status_passes() {
        assert!(snap("active", None).is_active());
        assert!(!snap("disabled", None).is_active());
        assert!(!snap("locked", None).is_active());
        assert!(!snap("", None).is_active()); // deleted/unknown
        assert!(!snap("system", None).is_active());
    }

    fn at(millis: i64) -> DateTime<Utc> {
        DateTime::<Utc>::from_timestamp_millis(millis).unwrap()
    }

    #[test]
    fn token_before_watermark_is_revoked() {
        let s = snap("active", Some(at(1_000_000)));
        assert!(s.token_predates_revocation(at(999_000)));
        // Exactly at the watermark is a tie, which fails closed.
        assert!(s.token_predates_revocation(at(1_000_000)));
        assert!(!s.token_predates_revocation(at(1_000_001)));
        assert!(!s.token_predates_revocation(at(1_001_000)));
    }

    /// f198: `iat` has whole-second precision, so a token minted in the same
    /// second as the revocation used to survive it.
    #[test]
    fn same_second_token_does_not_survive_revocation() {
        let tokens = crate::auth::TokenService::new(crate::auth::TokenConfig::new("k".repeat(32)));
        let token = tokens.create_mfa_challenge_token(Uuid::now_v7()).unwrap();
        let claims = tokens.validate_mfa_challenge_token(&token).unwrap();
        let revoked = snap("active", Some(claims.issued_at() + chrono::Duration::milliseconds(1)));
        assert!(!revoked.admits(&claims));
        let earlier = snap("active", Some(claims.issued_at() - chrono::Duration::milliseconds(1)));
        assert!(earlier.admits(&claims));
    }

    #[test]
    fn an_ended_session_refuses_and_a_live_one_ignores_token_time() {
        let tokens = crate::auth::TokenService::new(crate::auth::TokenConfig::new("k".repeat(32)));
        let token = tokens
            .create_access_token_for_session(Uuid::now_v7(), vec![], Uuid::now_v7())
            .unwrap();
        let claims = tokens.validate_access_token(&token).unwrap();
        let mut s = snap("active", None);
        s.session = SessionBinding::Ended;
        assert!(!s.admits(&claims));
        s.session = SessionBinding::Live;
        s.tokens_valid_from = Some(claims.issued_at() + chrono::Duration::milliseconds(5));
        assert!(s.admits(&claims), "host clock skew must not refuse a live session");
        s.status = "disabled".into();
        assert!(!s.admits(&claims));
    }

    #[test]
    fn no_watermark_never_revokes() {
        let s = snap("active", None);
        assert!(!s.token_predates_revocation(at(0)));
        assert!(!s.token_predates_revocation(at(i64::from(i32::MAX) * 1000)));
    }

    #[test]
    fn transient_pg_connection_error_classification() {
        assert!(is_transient_pg_connection_error(&sqlx::Error::PoolTimedOut));
        assert!(is_transient_pg_connection_error(&sqlx::Error::Io(
            std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer")
        )));
        assert!(is_transient_pg_connection_error(&sqlx::Error::Protocol(
            "unexpected EOF".into()
        )));
        assert!(!is_transient_pg_connection_error(&sqlx::Error::RowNotFound));
    }
}
