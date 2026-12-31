// SPDX-License-Identifier: AGPL-3.0-or-later

//! Authentication Service
//!
//! Requirements: 1.2, 1.3, 1.5, 1.6, 2.3, 2.4, 2.6
//!
//! This module provides the core authentication service handling:
//! - Login with credential validation and lockout
//! - Logout with session invalidation
//! - Token refresh with rotation
//! - Password reset request and completion

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{Duration, Utc};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use super::password::{validate_password, verify_password, PasswordError};
use super::repository::{
    GroupRepository, GroupRepositoryError, SessionRepository, SessionRepositoryError,
    UserRepository, UserRepositoryError,
};
use super::login_throttle::{self, Claim, LoginThrottle};
use super::token::{TokenError, TokenService};
use crate::settings::local_auth::LocalAuthSettings;
use super::types::{
    config_defaults, AcceptedInviteUser, AuthResponse, InvitePreviewResponse, LandingPage,
    LoginResult, QueryMode, TimeRangePreset, TokenPair, User, UserInfo,
};

/// SECURITY: Dummy bcrypt hash used for timing attack mitigation
/// This is a valid bcrypt hash that will always fail verification
/// but takes the same time as a real verification
const DUMMY_BCRYPT_HASH: &str = "$2b$12$LQv3c1yqBWVHxkd0LHAkCOYz6TtxMQJqhN8/X4.VTtYA/pWrZ5Wiq";
#[cfg(test)]
pub(crate) const DUMMY_BCRYPT_HASH_FOR_TESTS: &str = DUMMY_BCRYPT_HASH;

/// Authentication service errors
/// NAN-2453: how long the immediately previous refresh token stays usable
/// after a rotation (concurrent tabs presenting the same cookie).
pub const REFRESH_GRACE_SECS: i64 = 20;

/// Result of [`AuthService::logout_current_session`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurrentSessionLogout {
    /// The caller's session was found and deleted.
    Ended(Uuid),
    /// The access token names a session (`sid`) that no longer exists:
    /// a repeat logout, or a session already revoked. Idempotent success.
    AlreadyEnded(Uuid),
    /// The access token predates `sid` and no presented refresh token matched
    /// a live session of the caller, so the session to end is unknown.
    /// Nothing was deleted.
    NotIdentified,
}

impl CurrentSessionLogout {
    /// The session this logout is about, when known (audit `resource_id`).
    pub fn session_id(&self) -> Option<Uuid> {
        match self {
            Self::Ended(id) | Self::AlreadyEnded(id) => Some(*id),
            Self::NotIdentified => None,
        }
    }
}

/// How a refresh was served (see [`AuthService::refresh_token`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshKind {
    /// The presented token was the session's current one: it was rotated and
    /// a new refresh token issued.
    Rotated,
    /// NAN-5973 reuse interval: the presented token was the session's
    /// immediately previous one, within [`REFRESH_GRACE_SECS`] of its
    /// rotation. The session's CURRENT refresh token is handed back (no new
    /// branch), so a client whose rotation response was lost catches up.
    GraceReissued,
    /// Within the grace window, but the current token could not be re-derived
    /// (it was minted by a pre-NAN-5973 build, or the refresh TTL changed in
    /// between). An access token only; `refresh_token` is empty and the
    /// refresh cookie must be left untouched (the NAN-2453 behaviour).
    GraceAccessOnly,
}

/// Result of [`AuthService::refresh_token`].
#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    /// `refresh_token` is empty for [`RefreshKind::GraceAccessOnly`].
    pub tokens: TokenPair,
    pub kind: RefreshKind,
    /// The session (token family) that was refreshed, for the audit row.
    pub session_id: Uuid,
}

impl RefreshOutcome {
    /// Whether the response carries a refresh token the client must store
    /// (and the refresh cookie must be set to).
    pub fn sets_refresh_token(&self) -> bool {
        !matches!(self.kind, RefreshKind::GraceAccessOnly)
    }

    /// Served from the previous-token grace window.
    pub fn is_grace(&self) -> bool {
        !matches!(self.kind, RefreshKind::Rotated)
    }
}

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("Invalid credentials")]
    InvalidCredentials,

    #[error("Account is locked. Please try again later.")]
    AccountLocked,

    /// A failed password or MFA-code attempt that crossed a sign-in throttle
    /// threshold (NAN-5149): `ip_locked` when it locked this (email, source
    /// address) pair, `account_alert` when the account-wide failures reached
    /// the alert threshold. Reported once per crossing so the handler can
    /// audit it; clients see the same generic 401 as `InvalidCredentials`.
    #[error("Invalid credentials")]
    LoginThrottled { ip_locked: bool, account_alert: bool },

    #[error("Account is disabled")]
    AccountDisabled,

    /// Local password sign-in is turned off for this tenant (NAN-2181).
    ///
    /// Distinct from `InvalidCredentials` on purpose. This is a statement about
    /// tenant configuration, which `GET /api/auth/methods` already publishes
    /// unauthenticated, and it reveals nothing about which accounts exist —
    /// the check runs before any user lookup, so every request gets the same
    /// answer. Collapsing it into a generic 401 would strand users watching a
    /// correct password fail with no way to learn why.
    #[error("Password sign-in is disabled. Use single sign-on.")]
    LocalPasswordDisabled,

    #[error("Invalid or expired token")]
    InvalidToken,

    #[error("Session not found or expired")]
    SessionNotFound,

    /// NAN-5973: a refresh token that is no longer current was presented
    /// outside the reuse interval (the previous token after
    /// [`REFRESH_GRACE_SECS`], or any older token). Treated as theft: the
    /// whole session (token family) was revoked. Clients see the same 401 as
    /// [`AuthError::SessionNotFound`]; the session id is for the audit row.
    #[error("Session not found or expired")]
    RefreshTokenReused { session_id: Uuid },

    #[error("Password does not meet requirements: {0}")]
    PasswordRequirementsNotMet(String),

    #[error("Invalid password reset token")]
    InvalidResetToken,

    #[error("Password reset token has expired")]
    ResetTokenExpired,

    /// NAN-6301: uniform error for unknown, malformed, expired, revoked, or
    /// already-consumed invite tokens (zero token-state enumeration).
    #[error("This invite link is invalid or has expired.")]
    InvalidOrExpiredInvite,

    /// NAN-6301: invalid client-supplied field (e.g., NUL/control bytes or
    /// oversized display name on invite acceptance).
    #[error("{0}")]
    InvalidInput(String),

    #[error("User not found")]
    UserNotFound,

    #[error("Database error: {0}")]
    DatabaseError(String),

    #[error("Token revocation status is temporarily unavailable")]
    RevocationUnavailable,

    #[error("Token error: {0}")]
    TokenError(String),

    #[error("Internal error: {0}")]
    InternalError(String),
}

impl From<UserRepositoryError> for AuthError {
    fn from(err: UserRepositoryError) -> Self {
        match err {
            UserRepositoryError::NotFound(_) | UserRepositoryError::NotFoundByEmail(_) => {
                AuthError::UserNotFound
            }
            UserRepositoryError::InvalidResetToken => AuthError::InvalidResetToken,
            UserRepositoryError::ResetTokenExpired => AuthError::ResetTokenExpired,
            UserRepositoryError::InvalidOrExpiredInvite => AuthError::InvalidOrExpiredInvite,
            UserRepositoryError::InvalidDisplayName(msg) => AuthError::InvalidInput(msg),
            UserRepositoryError::PasswordRequirementsNotMet(msg) => {
                AuthError::PasswordRequirementsNotMet(msg)
            }
            _ => AuthError::DatabaseError(err.to_string()),
        }
    }
}

impl From<SessionRepositoryError> for AuthError {
    fn from(err: SessionRepositoryError) -> Self {
        match err {
            SessionRepositoryError::NotFound(_) | SessionRepositoryError::NotFoundByToken => {
                AuthError::SessionNotFound
            }
            SessionRepositoryError::SessionExpired => AuthError::SessionNotFound,
            _ => AuthError::DatabaseError(err.to_string()),
        }
    }
}

impl From<GroupRepositoryError> for AuthError {
    fn from(err: GroupRepositoryError) -> Self {
        AuthError::DatabaseError(err.to_string())
    }
}

impl From<TokenError> for AuthError {
    fn from(err: TokenError) -> Self {
        match err {
            TokenError::Expired => AuthError::InvalidToken,
            TokenError::Invalid(_) => AuthError::InvalidToken,
            TokenError::ValidationFailed(_) => AuthError::InvalidToken,
            TokenError::CreationFailed(msg) => AuthError::TokenError(msg),
            TokenError::DecodingFailed(_) => AuthError::InvalidToken,
            TokenError::RevocationUnavailable => AuthError::RevocationUnavailable,
        }
    }
}

impl From<PasswordError> for AuthError {
    fn from(err: PasswordError) -> Self {
        match err {
            PasswordError::ComplexityNotMet(msg) => AuthError::PasswordRequirementsNotMet(msg),
            // A password past MAX_PASSWORD_BYTES is a client error (400), not a
            // 500 — it must not fall into the InternalError arm below.
            PasswordError::TooLong(_) => AuthError::PasswordRequirementsNotMet(err.to_string()),
            _ => AuthError::InternalError(err.to_string()),
        }
    }
}

/// Configuration for the auth service
#[derive(Debug, Clone)]
pub struct AuthConfig {
    /// Number of failed login attempts before lockout
    pub lockout_threshold: i32,
    /// Duration of account lockout in seconds
    pub lockout_duration: i64,
    /// Password reset token validity in seconds (default: 1 hour)
    pub reset_token_ttl: i64,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            lockout_threshold: config_defaults::LOCKOUT_THRESHOLD,
            lockout_duration: config_defaults::LOCKOUT_DURATION,
            reset_token_ttl: 3600, // 1 hour
        }
    }
}

/// Outcome of a successful MFA challenge completion.
///
/// Carries the authenticated `response` plus whether a single-use backup code
/// (rather than a live TOTP code) satisfied the challenge, so the caller can
/// audit `mfa_backup_code_used` distinctly from a normal `mfa_challenge_success`.
pub struct MfaCompletion {
    /// The completed authentication response (tokens + user).
    pub response: AuthResponse,
    /// True when a backup code (not a TOTP code) satisfied the challenge.
    pub used_backup_code: bool,
}

/// Authentication service
///
/// Requirements: 1.2, 1.3, 1.5, 1.6, 2.3, 2.4, 2.6
pub struct AuthService {
    user_repo: UserRepository,
    session_repo: SessionRepository,
    group_repo: GroupRepository,
    token_service: TokenService,
    config: AuthConfig,
    /// Tenant toggle for local password sign-in (NAN-2181). Held here rather
    /// than checked in the handler so every caller of `login()` passes the
    /// same gate.
    local_auth_settings: LocalAuthSettings,
}

impl AuthService {
    /// Create a new auth service
    pub fn new(
        user_repo: UserRepository,
        session_repo: SessionRepository,
        group_repo: GroupRepository,
        token_service: TokenService,
        config: AuthConfig,
        local_auth_settings: LocalAuthSettings,
    ) -> Self {
        Self {
            user_repo,
            session_repo,
            group_repo,
            token_service,
            config,
            local_auth_settings,
        }
    }

    /// Authenticate user with email and password
    ///
    /// Requirements: 1.2, 1.3, 1.5, 1.6
    /// - 1.2: Issue JWT access token and refresh token on valid credentials
    /// - 1.3: Return authentication error without revealing which field was incorrect
    /// - 1.5: Reject authentication for locked accounts
    /// - 1.6: Lock accounts after 5 consecutive failed login attempts for 15 minutes
    pub async fn login(
        &self,
        email: &str,
        password: &str,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<LoginResult, AuthError> {
        // NAN-2181: SSO-only tenants reject local password sign-in outright.
        //
        // Deliberately the first check, before the user lookup. A gate placed
        // after the lookup would answer faster for unknown emails than for
        // known ones, turning an SSO-only tenant into an account oracle. Here
        // every request costs one settings read and returns the same error.
        if !self
            .local_auth_settings
            .is_local_password_enabled()
            .await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))?
        {
            return Err(AuthError::LocalPasswordDisabled);
        }

        // NAN-5149 / NAN-5150 / NAN-5066: credential-guessing throttle (see
        // `login_throttle`). Everything is keyed on the normalised email
        // STRING and runs before the account lookup, identically for known
        // and unknown emails:
        //  - a reservation in the (email, source address) lock bucket, then
        //  - the per-email reserved-slot delay (atomic, so a concurrent burst
        //    cannot all verify at once; never a hard account lock).
        // A locked pair, or a slot too far ahead, burns the same single bcrypt
        // as every other rejection and returns the same generic error, so a
        // correct guess made while throttled is not confirmed.
        let throttle = self.login_throttle();
        let ip_key = login_throttle::account_ip_key(email, ip_address);
        let ip_locks_on_failure = match throttle
            .claim(
                login_throttle::CATEGORY_ACCOUNT_IP,
                &ip_key,
                self.config.lockout_threshold,
                self.config.lockout_duration,
            )
            .await
            .map_err(throttle_db)?
        {
            Claim::Locked => {
                let _ = verify_or_burn(password, None).await;
                return Err(AuthError::InvalidCredentials);
            }
            Claim::Allowed { locks_on_failure } => locks_on_failure,
        };
        // The per-email delay reservation runs only for an address that is
        // still within its lock budget, so a locked address cannot keep
        // pushing the queue forward for everyone (NAN-5149 review).
        if self.await_account_slot(&throttle, email).await? == SlotWait::BeyondHorizon {
            let _ = verify_or_burn(password, None).await;
            return Err(AuthError::InvalidCredentials);
        }

        let user = match self.verify_local_password(email, password).await {
            Ok(user) => user,
            Err(AuthError::InvalidCredentials) => {
                return Err(self.record_login_failure(email, ip_locks_on_failure).await);
            }
            Err(e) => return Err(e),
        };

        if user.mfa_enabled {
            // NAN-5150: the password was right but a second factor is still
            // owed. Give back this address's reservation without clearing it,
            // and keep the account-wide counter, so code failures keep
            // counting across challenges. Both clear once the code verifies.
            throttle
                .refund(
                    login_throttle::CATEGORY_ACCOUNT_IP,
                    &ip_key,
                    self.config.lockout_threshold,
                )
                .await
                .map_err(throttle_db)?;
        } else {
            // Successful login - reset failed attempts and update last login
            self.user_repo.reset_failed_attempts(user.id).await?;
            self.clear_throttle_after_success(email, &ip_key).await;
        }

        // === MFA Check ===
        // If user has MFA enabled, issue a challenge token instead of full auth
        if user.mfa_enabled {
            let challenge_token = self.token_service.create_mfa_challenge_token(user.id)?;
            return Ok(LoginResult::MfaRequired { challenge_token });
        }

        // If admin requires MFA globally and this non-OIDC user hasn't set up yet
        if user.oidc_provider_id.is_none() {
            let mfa_required = self
                .user_repo
                .is_mfa_required_globally()
                .await
                .unwrap_or(false);
            if mfa_required && !user.mfa_enabled {
                if !user.mfa_setup_pending {
                    let _ = self.user_repo.set_mfa_setup_pending(user.id, true).await;
                }
                let challenge_token = self.token_service.create_mfa_challenge_token(user.id)?;
                return Ok(LoginResult::MfaSetupRequired { challenge_token });
            }
        }

        // Get user's roles and permissions
        let roles = self.group_repo.get_user_roles(user.id).await?;
        let permissions = self.group_repo.get_user_permissions(user.id).await?;

        // M6: Enforce per-user session limit (max 10) — evict oldest sessions
        const MAX_SESSIONS_PER_USER: i64 = 10;
        let current_count = self
            .session_repo
            .count_user_sessions(user.id)
            .await
            .unwrap_or(0);
        if current_count >= MAX_SESSIONS_PER_USER {
            // Delete oldest sessions to make room
            let excess = (current_count - MAX_SESSIONS_PER_USER + 1) as i64;
            if let Err(e) = self
                .session_repo
                .delete_oldest_user_sessions(user.id, excess)
                .await
            {
                tracing::warn!(user_id = %user.id, error = %e, "Failed to evict oldest sessions");
            }
        }

        // Create the session and its tokens (Requirement 1.2). Permissions are
        // NOT embedded in the JWT — they are resolved server-side by the auth
        // middleware via PermissionResolver.
        let token_pair = self
            .open_session(user.id, roles.clone(), ip_address, user_agent)
            .await?;

        // Parse query mode preference (default to Standard if not set)
        let preferred_query_mode = user
            .preferred_query_mode
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(QueryMode::Standard);

        // Parse default time range preference (default to Last24Hours if not set)
        let default_time_range = user
            .default_time_range
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(TimeRangePreset::Last24Hours);

        // Parse landing page preference (default to Home if not set)
        let landing_page = user
            .landing_page
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(LandingPage::Home);

        Ok(LoginResult::Success(AuthResponse {
            user: UserInfo {
                id: user.id,
                email: user.email,
                name: user.name,
                tenant_limited: crate::auth::RuleReadScope::for_roles(&roles).is_limited(),
                roles,
                permissions,
                preferred_query_mode,
                default_time_range,
                landing_page,
            },
            tokens: token_pair,
        }))
    }

    /// Complete MFA login by verifying a TOTP code or backup code
    ///
    /// Called after the user receives a challenge token from login().
    /// Verifies the TOTP code, creates tokens and session, and returns AuthResponse.
    pub async fn complete_mfa_login(
        &self,
        challenge_token: &str,
        code: &str,
        encryption: &crate::crypto::EncryptionService,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<MfaCompletion, AuthError> {
        // Validate the challenge token (async so Redis/Valkey single-use revocations are enforced
        // across replicas — Carbon-21 P1-3).
        let claims = self
            .token_service
            .validate_mfa_challenge_token_async(challenge_token)
            .await
            .map_err(|e| match e {
                TokenError::RevocationUnavailable => AuthError::RevocationUnavailable,
                _ => AuthError::InvalidToken,
            })?;
        let user_id = claims.sub;

        // Get the user
        let user = self.user_repo.get_user_by_id(user_id).await?;

        // Carbon-21 P1-4: reject disabled/locked accounts and challenges issued before a
        // password reset or forced token invalidation (`tokens_valid_from`).
        if !user.mfa_enabled || user.status != "active" {
            return Err(AuthError::InvalidToken);
        }
        if let Some(valid_from) = self.user_repo.tokens_valid_from(user.id).await? {
            if claims.issued_at() <= valid_from {
                return Err(AuthError::InvalidToken);
            }
        }

        // Decrypt the TOTP secret
        let totp_encrypted =
            user.totp_secret_encrypted
                .as_ref()
                .ok_or(AuthError::InternalError(
                    "MFA enabled but no TOTP secret".to_string(),
                ))?;
        let totp_nonce = user
            .totp_secret_nonce
            .as_ref()
            .ok_or(AuthError::InternalError(
                "MFA enabled but no TOTP nonce".to_string(),
            ))?;

        let secret = super::mfa::decrypt_secret(totp_encrypted, totp_nonce, encryption)
            .map_err(|e| AuthError::InternalError(e.to_string()))?;

        // NAN-5150: every code attempt goes through the same throttle as the
        // password step: the account-wide delay, the (email, source IP) lock,
        // and a per-challenge budget so one challenge cannot be guessed from
        // many addresses. A locked bucket revokes the challenge without
        // checking the code.
        let throttle = self.login_throttle();
        let ip_key = login_throttle::account_ip_key(&user.email, ip_address);
        let challenge_key = claims.jti.to_string();
        let ip_locks_on_failure = match throttle
            .claim(
                login_throttle::CATEGORY_ACCOUNT_IP,
                &ip_key,
                self.config.lockout_threshold,
                self.config.lockout_duration,
            )
            .await
            .map_err(throttle_db)?
        {
            Claim::Locked => {
                self.token_service.revoke_token(claims.jti, claims.exp).await;
                return Err(AuthError::InvalidCredentials);
            }
            Claim::Allowed { locks_on_failure } => locks_on_failure,
        };
        // No per-email reserved-slot delay here: the code step is already
        // bounded by the (email, address) lock above and the per-challenge
        // budget below, and getting fresh code attempts needs a fresh
        // challenge, which costs a password login that IS slot-delayed. Adding
        // the delay here too would reject a legitimate user who fumbles codes
        // and re-enters their password a few times.
        let challenge_spent_on_failure = match throttle
            .claim(
                login_throttle::CATEGORY_MFA_CHALLENGE,
                &challenge_key,
                self.config.lockout_threshold,
                login_throttle::MFA_CHALLENGE_WINDOW_SECS,
            )
            .await
            .map_err(throttle_db)?
        {
            Claim::Locked => {
                self.token_service.revoke_token(claims.jti, claims.exp).await;
                return Err(AuthError::InvalidCredentials);
            }
            Claim::Allowed { locks_on_failure } => locks_on_failure,
        };
        // A wrong code: count it, and burn the challenge once this address or
        // the challenge itself has used its budget.
        let reject_code = || async {
            if ip_locks_on_failure || challenge_spent_on_failure {
                self.token_service.revoke_token(claims.jti, claims.exp).await;
            }
            Err(self
                .record_login_failure(&user.email, ip_locks_on_failure)
                .await)
        };

        // Try TOTP verification first. RFC 6238 replay prevention: atomically
        // advance `users.last_totp_step` so the same 6-digit code cannot be
        // replayed within the 90-second skew window or under concurrent calls.
        let matched_totp_step =
            super::mfa::verify_totp_step(&secret, &user.email, code).unwrap_or(None);
        let totp_valid = if let Some(step) = matched_totp_step {
            if self.user_repo.consume_totp_step(user_id, step).await? {
                true
            } else {
                tracing::warn!(
                    user_id = %user_id,
                    step,
                    "rejected replayed TOTP code within skew window"
                );
                return reject_code().await;
            }
        } else {
            false
        };

        let mut used_backup_code = false;
        if !totp_valid {
            // Try backup code
            if let (Some(backup_enc), Some(backup_nonce)) =
                (&user.backup_codes_encrypted, &user.backup_codes_nonce)
            {
                let mut hashed_codes =
                    super::mfa::decrypt_backup_codes(backup_enc, backup_nonce, encryption)
                        .map_err(|e| AuthError::InternalError(e.to_string()))?;

                if let Some(idx) = super::mfa::verify_backup_code(code, &hashed_codes) {
                    used_backup_code = true;
                    // Remove used backup code, re-encrypt, and atomically CAS-update
                    // against the previously read ciphertext+nonce so concurrent calls
                    // cannot spend the same single-use backup code twice.
                    hashed_codes.remove(idx);
                    let new_encrypted = super::mfa::encrypt_backup_codes(&hashed_codes, encryption)
                        .map_err(|e| AuthError::InternalError(e.to_string()))?;
                    let ciphertext = base64::engine::general_purpose::STANDARD
                        .decode(&new_encrypted.ciphertext)
                        .map_err(|e| AuthError::InternalError(e.to_string()))?;
                    let consumed = self
                        .user_repo
                        .consume_backup_codes_cas(
                            user_id,
                            backup_enc,
                            backup_nonce,
                            &ciphertext,
                            &new_encrypted.nonce,
                        )
                        .await?;
                    if !consumed {
                        tracing::warn!(
                            user_id = %user_id,
                            "rejected concurrent or stale MFA backup code spend"
                        );
                        return reject_code().await;
                    }
                } else {
                    // Neither TOTP nor backup code matched
                    return reject_code().await;
                }
            } else {
                // No backup codes, TOTP failed
                return reject_code().await;
            }
        }

        // Revoke the challenge token (single-use)
        self.token_service.revoke_token(claims.jti, claims.exp).await;

        // Fully authenticated: record the sign-in and clear the throttle
        // state for this address, the account and the challenge.
        self.user_repo.reset_failed_attempts(user_id).await?;
        self.clear_throttle_after_success(&user.email, &ip_key).await;
        let _ = throttle
            .clear(login_throttle::CATEGORY_MFA_CHALLENGE, &challenge_key)
            .await;

        // MFA verified — now complete login (same flow as non-MFA)
        let roles = self.group_repo.get_user_roles(user_id).await?;
        let permissions = self.group_repo.get_user_permissions(user_id).await?;
        const MAX_SESSIONS_PER_USER: i64 = 10;
        let current_count = self
            .session_repo
            .count_user_sessions(user_id)
            .await
            .unwrap_or(0);
        if current_count >= MAX_SESSIONS_PER_USER {
            let excess = (current_count - MAX_SESSIONS_PER_USER + 1) as i64;
            let _ = self
                .session_repo
                .delete_oldest_user_sessions(user_id, excess)
                .await;
        }

        let token_pair = self
            .open_session(user_id, roles.clone(), ip_address, user_agent)
            .await?;

        let preferred_query_mode = user
            .preferred_query_mode
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(QueryMode::Standard);
        let default_time_range = user
            .default_time_range
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(TimeRangePreset::Last24Hours);
        let landing_page = user
            .landing_page
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(LandingPage::Home);

        Ok(MfaCompletion {
            used_backup_code,
            response: AuthResponse {
                user: UserInfo {
                    id: user.id,
                    email: user.email,
                    name: user.name,
                    tenant_limited: crate::auth::RuleReadScope::for_roles(&roles).is_limited(),
                    roles,
                    permissions,
                    preferred_query_mode,
                    default_time_range,
                    landing_page,
                },
                tokens: token_pair,
            },
        })
    }

    /// Refresh access token using refresh token
    ///
    /// Requirements: 2.3, 2.4
    /// - 2.3: Allow token refresh using a valid refresh token
    /// - 2.4: Issue new access token and rotate the refresh token
    ///
    /// Refresh tokens are single-use and rotate on every refresh. NAN-5973
    /// (reuse interval, replacing the NAN-2453 access-only grace):
    /// - the session's CURRENT token rotates ([`RefreshKind::Rotated`]);
    /// - its IMMEDIATELY PREVIOUS token, within [`REFRESH_GRACE_SECS`] of the
    ///   rotation, gets the session's current refresh token back plus a fresh
    ///   access token ([`RefreshKind::GraceReissued`]). Nothing new is minted
    ///   into the chain, so a client whose rotation response was lost (an
    ///   aborted request) or a racing second tab converges on the same token;
    /// - the previous token after the window, or any older token of a known
    ///   session, is reuse: the whole session is revoked and the call fails
    ///   with [`AuthError::RefreshTokenReused`].
    ///
    /// Every step is a single committed statement, so a caller that is
    /// dropped mid-way never leaves a half-rotated session; the HTTP handler
    /// additionally runs this on a spawned task so a client disconnect cannot
    /// cancel it.
    pub async fn refresh_token(
        &self,
        refresh_token: &str,
        _ip_address: Option<&str>,
        _user_agent: Option<&str>,
    ) -> Result<RefreshOutcome, AuthError> {
        // Validate the refresh token JWT (signature, type, expiry).
        let claims = self.token_service.validate_refresh_token(refresh_token)?;
        let refresh_token_hash = hash_token(refresh_token);

        let session = match self
            .session_repo
            .get_session_by_token_hash(&refresh_token_hash)
            .await
        {
            Ok(session) => session,
            Err(SessionRepositoryError::NotFoundByToken) => {
                return self.refresh_with_rotated_token(&claims, &refresh_token_hash).await;
            }
            Err(e) => return Err(e.into()),
        };
        check_refresh_binding(&claims, &session)?;
        let roles = self.refresh_roles(&session).await?;

        // Rotation (Requirement 2.4). The new token is derived from the token
        // it replaces so a reuse-interval replay can hand it back later.
        let new_expires_at = Utc::now() + Duration::seconds(self.token_service.refresh_token_ttl());
        let exp = new_expires_at.timestamp();
        let new_refresh_token = self.token_service.rotated_refresh_token(
            session.user_id,
            session.id,
            &refresh_token_hash,
            exp,
        )?;
        let new_expires_at = chrono::DateTime::from_timestamp(exp, 0)
            .ok_or_else(|| AuthError::InternalError("refresh expiry out of range".into()))?;

        // Compare-and-swap on the old hash so only one concurrent refresh of
        // a single-use token rotates. A concurrent loser just lost to the
        // rotation of THIS token, so it takes the reuse-interval path and
        // gets the winner's token back.
        match self
            .session_repo
            .rotate_refresh_token(
                session.id,
                &refresh_token_hash,
                &hash_token(&new_refresh_token),
                new_expires_at,
            )
            .await
        {
            Ok(_) => {
                let access_token = self
                    .token_service
                    .create_access_token_for_session(session.user_id, roles, session.id)?;
                Ok(RefreshOutcome {
                    tokens: TokenPair::new(
                        access_token,
                        new_refresh_token,
                        self.token_service.access_token_ttl(),
                    ),
                    kind: RefreshKind::Rotated,
                    session_id: session.id,
                })
            }
            Err(SessionRepositoryError::NotFoundByToken) => {
                self.refresh_with_rotated_token(&claims, &refresh_token_hash).await
            }
            Err(e) => Err(e.into()),
        }
    }

    /// A signature-valid refresh token that is not any session's current
    /// token: the reuse interval, reuse detection, or an unknown session.
    async fn refresh_with_rotated_token(
        &self,
        claims: &super::token::RefreshTokenClaims,
        refresh_token_hash: &str,
    ) -> Result<RefreshOutcome, AuthError> {
        match self
            .session_repo
            .find_session_by_previous_token_hash(refresh_token_hash, REFRESH_GRACE_SECS)
            .await?
        {
            Some((session, true)) => {
                check_refresh_binding(claims, &session)?;
                let roles = self.refresh_roles(&session).await?;
                let access_token = self
                    .token_service
                    .create_access_token_for_session(session.user_id, roles, session.id)?;
                // Re-derive the session's current token and hand it out only
                // if it IS the stored current token.
                let current = self.token_service.rotated_refresh_token(
                    session.user_id,
                    session.id,
                    refresh_token_hash,
                    session.expires_at.timestamp(),
                )?;
                let (refresh, kind) = if hash_token(&current) == session.refresh_token_hash {
                    (current, RefreshKind::GraceReissued)
                } else {
                    (String::new(), RefreshKind::GraceAccessOnly)
                };
                Ok(RefreshOutcome {
                    tokens: TokenPair::new(access_token, refresh, self.token_service.access_token_ttl()),
                    kind,
                    session_id: session.id,
                })
            }
            Some((session, false)) => {
                // The previous token, after the reuse interval.
                check_refresh_binding(claims, &session)?;
                self.revoke_reused_family(session.id, session.user_id).await
            }
            None => match claims.sid {
                // Older than the previous token, or an unknown token of a
                // session that still exists: reuse of a family member.
                Some(sid) => self.revoke_reused_family(sid, claims.sub).await,
                // No family to name (pre-NAN-5973 or demo token): refused.
                None => Err(AuthError::SessionNotFound),
            },
        }
    }

    /// Revoke the token family `session_id` (scoped to its owner). When it no
    /// longer exists (logged out, expired, already revoked) this is an
    /// ordinary unknown-session refusal.
    async fn revoke_reused_family(
        &self,
        session_id: Uuid,
        user_id: Uuid,
    ) -> Result<RefreshOutcome, AuthError> {
        if self
            .session_repo
            .revoke_session_family(session_id, user_id)
            .await?
        {
            tracing::warn!(
                session_id = %session_id,
                user_id = %user_id,
                "refresh token reuse detected; session revoked"
            );
            Err(AuthError::RefreshTokenReused { session_id })
        } else {
            Err(AuthError::SessionNotFound)
        }
    }

    /// Account checks and fresh roles for a refresh of `session`.
    async fn refresh_roles(&self, session: &crate::auth::Session) -> Result<Vec<String>, AuthError> {
        let user = self.user_repo.get_user_by_id(session.user_id).await?;

        // NAN-5014 defense in depth: a session created before the user's
        // forced-revocation watermark is dead even if its row survived (every
        // revocation path deletes it, but the watermark is authoritative).
        if let Some(watermark) = self.user_repo.tokens_valid_from(user.id).await? {
            if session.created_at < watermark {
                return Err(AuthError::SessionNotFound);
            }
        }

        // Check if account is still active (never refresh disabled or non-loginable system accounts)
        if user.status == "disabled" || user.status == "system" {
            return Err(AuthError::AccountDisabled);
        }

        if user.status == "locked" {
            if self.is_account_locked(&user).await? {
                return Err(AuthError::AccountLocked);
            }
        }

        // Get fresh roles (permissions are resolved server-side by auth middleware)
        let mut roles = self.group_repo.get_user_roles(user.id).await?;

        // Preserve demo_analyst role for active demo sessions.
        // Demo users have no database role assignments — the role is injected
        // at session creation. Without this, token refresh strips all permissions.
        if !roles.contains(&"demo_analyst".to_string())
            && crate::demo::is_demo_session_active(self.user_repo.pool(), user.id).await
        {
            roles.push("demo_analyst".to_string());
        }
        Ok(roles)
    }

    /// Request a password reset
    ///
    /// Requirements: 1.7 - Generate a time-limited reset token valid for 1 hour
    pub async fn request_password_reset(
        &self,
        email: &str,
        _ip_address: Option<&str>,
        _user_agent: Option<&str>,
    ) -> Result<String, AuthError> {
        // Try to find the user
        let user = match self.user_repo.get_user_by_email(email).await {
            Ok(user) => user,
            Err(UserRepositoryError::NotFoundByEmail(_)) => {
                // SECURITY: Don't reveal whether user exists
                // Return a dummy token (in production, you'd send an email regardless)
                return Ok(generate_reset_token());
            }
            Err(e) => return Err(e.into()),
        };

        // NAN-6301: Only active local accounts that already have a password
        // (or SSO break-glass accounts with a local password) may request a
        // password reset. Pending-invite (`status = 'disabled'`,
        // `password_hash = NULL`), disabled, locked, system, and passwordless
        // SSO accounts receive a dummy token without persisting so forgot-
        // password can never bypass invite acceptance/expiry or enumerate status.
        if !is_password_reset_eligible(&user) {
            return Ok(generate_reset_token());
        }

        // Generate reset token
        let reset_token = generate_reset_token();
        let expires_at = Utc::now() + Duration::seconds(self.config.reset_token_ttl);

        // Store the token
        self.user_repo
            .set_password_reset_token(user.id, &reset_token, expires_at)
            .await?;

        Ok(reset_token)
    }

    /// Reset password using a reset token
    ///
    /// Requirements: 1.7 - Reset password with valid token
    pub async fn reset_password(
        &self,
        token: &str,
        new_password: &str,
        _ip_address: Option<&str>,
        _user_agent: Option<&str>,
    ) -> Result<(), AuthError> {
        // Validate complexity AND the MAX_PASSWORD_BYTES upper bound before any
        // bcrypt work is scheduled, so an oversized body cannot dictate hashing
        // cost (same cap the activation paths enforce).
        validate_password(new_password)?;

        // Find user by reset token (this also validates expiration)
        let user = self.user_repo.get_user_by_reset_token(token).await?;
        if !is_password_reset_eligible(&user) {
            return Err(AuthError::InvalidResetToken);
        }

        // Update the password. `update_password` revokes every token and
        // session in the same transaction (NAN-5014: this path used to delete
        // sessions but leave access tokens valid until expiry).
        self.user_repo
            .update_password(user.id, new_password)
            .await?;

        Ok(())
    }

    /// NAN-6301: preview minimal metadata for an active invite link without
    /// consuming it. Rejects malformed, empty, oversized, unknown, expired,
    /// revoked, or already-used tokens with the uniform
    /// [`AuthError::InvalidOrExpiredInvite`].
    pub async fn preview_invite(&self, token: &str) -> Result<InvitePreviewResponse, AuthError> {
        let trimmed = normalize_invite_token(token)?;
        let token_hash = hash_token(trimmed);
        self.user_repo
            .preview_invite(&token_hash)
            .await
            .map_err(AuthError::from)
    }

    /// NAN-6301: atomically accept a single-use invite link, validate and set
    /// the recipient's chosen password, and activate their account. Does NOT
    /// mint a session or JWT so the user must sign in via `/login` (enforcing
    /// org/enclave MFA enrollment and auth policies).
    pub async fn accept_invite(
        &self,
        token: &str,
        password: &str,
        name: Option<&str>,
    ) -> Result<AcceptedInviteUser, AuthError> {
        let trimmed = normalize_invite_token(token)?;
        let token_hash = hash_token(trimmed);
        self.user_repo
            .accept_invite(&token_hash, password, name)
            .await
            .map_err(AuthError::from)
    }

    /// Change password for an authenticated user
    ///
    /// Verifies the current password, validates the new password complexity,
    /// updates the password, and invalidates all other sessions.
    pub async fn change_password(
        &self,
        user_id: uuid::Uuid,
        current_password: &str,
        new_password: &str,
        _ip_address: Option<&str>,
        _user_agent: Option<&str>,
    ) -> Result<(), AuthError> {
        // Get the user
        let user = self.user_repo.get_user_by_id(user_id).await?;

        // Verify current password
        let password_hash = user
            .password_hash
            .as_ref()
            .ok_or(AuthError::InvalidCredentials)?;
        let pwd = current_password.to_string();
        let h = password_hash.clone();
        let password_valid = tokio::task::spawn_blocking(move || verify_password(&pwd, &h))
            .await
            .map_err(|e| AuthError::InternalError(e.to_string()))?
            .map_err(|_| AuthError::InvalidCredentials)?;

        if !password_valid {
            return Err(AuthError::InvalidCredentials);
        }

        // Validate new-password complexity AND the MAX_PASSWORD_BYTES upper
        // bound before scheduling the bcrypt hash.
        validate_password(new_password)?;

        // Update the password. F-32: `update_password` stamps the revocation
        // watermark and deletes every session in the SAME transaction as the
        // hash write (previously three separate statements, so a concurrent
        // refresh between them could mint a post-change access token).
        self.user_repo
            .update_password(user_id, new_password)
            .await?;

        Ok(())
    }

    fn login_throttle(&self) -> LoginThrottle {
        LoginThrottle::new(self.user_repo.pool().clone())
    }

    /// Reserve the per-email delay slot and either sleep until it or, if it is
    /// too far ahead, report `BeyondHorizon` so the caller rejects the attempt
    /// generically without verifying. Keeps worker tasks from piling up asleep
    /// during a burst while never blocking an honest attempt longer than the
    /// horizon.
    async fn await_account_slot(
        &self,
        throttle: &LoginThrottle,
        email: &str,
    ) -> Result<SlotWait, AuthError> {
        let wait = throttle
            .reserve_account_slot(email)
            .await
            .map_err(throttle_db)?;
        if wait > std::time::Duration::from_secs(login_throttle::ACCOUNT_DELAY_HORIZON_SECS) {
            return Ok(SlotWait::BeyondHorizon);
        }
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
        Ok(SlotWait::Ready)
    }

    /// The account checks and the password verification of [`Self::login`].
    /// Every rejection is `InvalidCredentials` after exactly one bcrypt.
    async fn verify_local_password(&self, email: &str, password: &str) -> Result<User, AuthError> {
        // Try to find the user by email
        let user = match self.user_repo.get_user_by_email(email).await {
            Ok(user) => user,
            Err(UserRepositoryError::NotFoundByEmail(_)) => {
                // SECURITY: Perform dummy password verification to prevent timing attacks
                // This ensures the response time is similar whether user exists or not
                let _ = verify_or_burn(password, None).await;

                // Return generic error (Requirement 1.3)
                return Err(AuthError::InvalidCredentials);
            }
            Err(e) => return Err(e.into()),
        };

        // NAN-5036: every rejection below costs exactly one bcrypt verification
        // (real hash when usable, DUMMY_BCRYPT_HASH otherwise). A passwordless
        // SSO/JIT account, a `system` service account (empty hash) and a
        // disabled/locked one must be indistinguishable by latency from an
        // unknown email or a wrong password.

        // Only `active` and `locked` accounts can sign in with a password;
        // `disabled`, `system` and any unknown status are rejected generically.
        if user.status != "active" && user.status != "locked" {
            let _ = verify_or_burn(password, user.password_hash.as_deref()).await;
            // SECURITY: Return generic error to prevent account status enumeration
            return Err(AuthError::InvalidCredentials);
        }

        // Check if account is locked (Requirement 1.5)
        if self.is_account_locked(&user).await? {
            let _ = verify_or_burn(password, user.password_hash.as_deref()).await;
            // SECURITY: Return generic error to prevent account status enumeration
            return Err(AuthError::InvalidCredentials);
        }

        // NAN-5027: an SSO-linked account signs in through its IdP. A leftover
        // local password (set before the link, or on a tenant upgraded from a
        // build that kept it) is not a second way in unless an administrator
        // set the audited break-glass flag on the account.
        if user.oidc_provider_id.is_some() && !user.local_login_break_glass {
            let _ = verify_or_burn(password, None).await;
            return Err(AuthError::InvalidCredentials);
        }

        // A passwordless account (SSO/JIT) burns the dummy and fails. Its
        // failures count toward the throttle like any other email string (no
        // existence oracle), which only ever slows or locks PASSWORD sign-in,
        // a path this account cannot use: its SSO sign-in is unaffected.
        if !user.password_hash.as_deref().is_some_and(is_usable_bcrypt_hash) {
            let _ = verify_or_burn(password, None).await;
            return Err(AuthError::InvalidCredentials);
        }

        if verify_or_burn(password, user.password_hash.as_deref()).await? {
            Ok(user)
        } else {
            Err(AuthError::InvalidCredentials)
        }
    }

    /// Count one failed password or MFA-code attempt against the account-wide
    /// counter and turn a threshold crossing into the signal the handlers
    /// audit. Crossing [`login_throttle::ACCOUNT_ALERT_THRESHOLD`] also
    /// publishes a health event (once per episode).
    async fn record_login_failure(&self, email: &str, ip_locked: bool) -> AuthError {
        let failures = match self.login_throttle().record_account_failure(email).await {
            Ok(n) => n,
            Err(e) => return throttle_db(e),
        };
        let account_alert = failures == login_throttle::ACCOUNT_ALERT_THRESHOLD;
        if account_alert {
            self.publish_guessing_event(email, failures).await;
        }
        if ip_locked || account_alert {
            AuthError::LoginThrottled {
                ip_locked,
                account_alert,
            }
        } else {
            AuthError::InvalidCredentials
        }
    }

    /// Health-bus event for distributed guessing against one email. Best
    /// effort: a failed publish is logged, never turned into a login error.
    async fn publish_guessing_event(&self, email: &str, failures: i32) {
        use crate::system_health::{
            HealthCategory, HealthSeverity, PublishHealthEvent, SystemHealthRepository,
        };
        let email = login_throttle::normalize_email(email);
        let mut event = PublishHealthEvent::new(
            login_throttle::GUESSING_DEDUP_KEY,
            HealthCategory::Service,
            HealthSeverity::High,
            "Repeated failed sign-ins for one or more accounts",
            format!(
                "{failures} password or MFA-code attempts for {email} (the latest account to \
                 reach the threshold) failed within an hour. Each source address is locked \
                 after {} failures, and every further attempt for the email is delayed (up to \
                 {} s), but the attempts may be coming from many addresses.",
                self.config.lockout_threshold,
                login_throttle::ACCOUNT_DELAY_MAX_SECS,
            ),
            "user",
            "nanosiem-api",
        );
        event.resource_name = Some(email.clone());
        event.diagnostic_context = serde_json::json!({ "failures": failures });
        event.remediation = Some(
            "Review the login_failed and login_account_throttled audit events for this email \
             and their source addresses. If the account exists, confirm it uses MFA or SSO and \
             rotate its password if it may be exposed. Block the source addresses at the edge \
             or with the IP allowlist."
                .to_string(),
        );
        if let Err(e) = SystemHealthRepository::new(self.user_repo.pool().clone())
            .publish(&event)
            .await
        {
            tracing::warn!(error = %e, "failed to publish the login-guessing health event");
        }
    }

    /// After a full sign-in: forget this address's lock bucket and the
    /// account-wide delay. Best effort (the sign-in already succeeded).
    async fn clear_throttle_after_success(&self, email: &str, ip_key: &str) {
        let throttle = self.login_throttle();
        let email_key = login_throttle::normalize_email(email);
        for (category, key) in [
            (login_throttle::CATEGORY_ACCOUNT_IP, ip_key.to_string()),
            (login_throttle::CATEGORY_ACCOUNT, email_key.clone()),
            (login_throttle::CATEGORY_ACCOUNT_SLOT, email_key),
        ] {
            if let Err(e) = throttle.clear(category, &key).await {
                tracing::warn!(error = %e, category, "failed to clear sign-in throttle state");
            }
        }
    }

    /// Check if an account is currently locked
    async fn is_account_locked(&self, user: &User) -> Result<bool, AuthError> {
        if user.status != "locked" {
            return Ok(false);
        }

        // Check if lock has expired
        if let Some(locked_until) = user.locked_until {
            if locked_until > Utc::now() {
                return Ok(true);
            }
            // Lock expired, auto-unlock
            self.user_repo.unlock_user(user.id).await?;
        }

        Ok(false)
    }

    /// Get the token service (for middleware use)
    pub fn token_service(&self) -> &TokenService {
        &self.token_service
    }

    /// Validate an access token
    pub fn validate_access_token(
        &self,
        token: &str,
    ) -> Result<super::types::TokenClaims, AuthError> {
        self.token_service
            .validate_access_token(token)
            .map_err(|e| e.into())
    }

    /// Create a session for a user (used by OIDC callback)
    ///
    /// This method creates tokens and a session for a user who has already been
    /// authenticated through an external provider (OIDC).
    pub async fn create_session_for_user(
        &self,
        user: &User,
        roles: &[String],
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<TokenPair, AuthError> {
        // Create the session and its tokens — permissions are NOT embedded in the JWT
        self.open_session(user.id, roles.to_vec(), ip_address, user_agent)
            .await
    }

    /// Open a login session and mint its tokens (NAN-5573).
    ///
    /// The refresh token is minted first so the session row can be keyed by
    /// its hash; the access token is then bound to the new session (`sid`),
    /// which is what lets logout end only this session and lets
    /// `GET /api/sessions/me` mark it as current.
    async fn open_session(
        &self,
        user_id: Uuid,
        roles: Vec<String>,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
    ) -> Result<TokenPair, AuthError> {
        // NAN-5973: the session id is chosen here so the first refresh token
        // already names its family (`sid`), which lets reuse of it be
        // detected and the family revoked after later rotations.
        let session_id = Uuid::new_v4();
        let refresh_token = self
            .token_service
            .create_refresh_token_for_session(user_id, session_id)?;
        let expires_at = Utc::now() + Duration::seconds(self.token_service.refresh_token_ttl());
        let session = self
            .session_repo
            .create_session_with_id(
                session_id,
                user_id,
                &hash_token(&refresh_token),
                ip_address,
                user_agent,
                expires_at,
            )
            .await?;
        let access_token =
            self.token_service
                .create_access_token_for_session(user_id, roles, session.id)?;
        Ok(TokenPair::new(
            access_token,
            refresh_token,
            self.token_service.access_token_ttl(),
        ))
    }

    /// End the caller's current session only (NAN-5573).
    ///
    /// The session is identified by the access token's `sid` claim. Access
    /// tokens minted before that claim existed carry no `sid`; for those the
    /// refresh token (request body or cookie) identifies the session instead,
    /// matching its current or immediately previous (rotated) hash. The
    /// user's other sessions are left alone: signing out everywhere is the
    /// explicit `DELETE /api/sessions/user/{user_id}`.
    ///
    /// A database error is returned, never swallowed: the caller must not
    /// report a logout whose session may still be live.
    pub async fn logout_current_session(
        &self,
        user_id: Uuid,
        session_id: Option<Uuid>,
        refresh_token: Option<&str>,
    ) -> Result<CurrentSessionLogout, AuthError> {
        if let Some(session_id) = session_id {
            // Scoped to the caller: a sid never ends another user's session.
            let ended = self
                .session_repo
                .delete_user_session(user_id, session_id)
                .await?;
            return Ok(if ended {
                CurrentSessionLogout::Ended(session_id)
            } else {
                CurrentSessionLogout::AlreadyEnded(session_id)
            });
        }
        let Some(token) = refresh_token else {
            return Ok(CurrentSessionLogout::NotIdentified);
        };
        Ok(self
            .session_repo
            .delete_user_session_by_token_hash(user_id, &hash_token(token))
            .await?
            .map_or(CurrentSessionLogout::NotIdentified, CurrentSessionLogout::Ended))
    }
}

/// True when `hash` is a bcrypt hash `verify_password` can actually check.
fn is_usable_bcrypt_hash(hash: &str) -> bool {
    hash.starts_with("$2") && hash.len() == 60
}

/// NAN-5036: verify `password` with exactly ONE bcrypt run, whatever the
/// account looks like. A missing or unusable hash (SSO/JIT user, `system`
/// service account with an empty hash) is verified against
/// [`DUMMY_BCRYPT_HASH`] and always yields `false`, so every login rejection
/// costs the same.
pub(crate) async fn verify_or_burn(password: &str, hash: Option<&str>) -> Result<bool, AuthError> {
    let real = hash.filter(|h| is_usable_bcrypt_hash(h)).map(str::to_string);
    let is_real = real.is_some();
    let target = real.unwrap_or_else(|| DUMMY_BCRYPT_HASH.to_string());
    let pwd = password.to_string();
    let ok = tokio::task::spawn_blocking(move || verify_password(&pwd, &target))
        .await
        .map_err(|e| AuthError::InternalError(e.to_string()))?
        .unwrap_or(false);
    #[cfg(feature = "test-support")]
    if !is_real {
        dummy_hash_probe::record(password);
    }
    Ok(is_real && ok)
}

/// NAN-5984, test-support builds only (never compiled into a release): a
/// record of which passwords were verified against [`DUMMY_BCRYPT_HASH`], so
/// a test can assert that the unknown-email path really ran the dummy bcrypt
/// (the NAN-5066 anti-enumeration property) without timing it.
#[cfg(feature = "test-support")]
pub mod dummy_hash_probe {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    fn burns() -> &'static Mutex<HashMap<String, u64>> {
        static BURNS: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();
        BURNS.get_or_init(Default::default)
    }

    pub(crate) fn record(password: &str) {
        *burns().lock().unwrap_or_else(|e| e.into_inner()).entry(password.to_string()).or_default() += 1;
    }

    /// How many completed verifications of exactly `password` used the dummy
    /// hash. Tests pass a unique password per attempt, so parallel tests in
    /// the same binary cannot disturb the count.
    pub fn burns_for(password: &str) -> u64 {
        burns().lock().unwrap_or_else(|e| e.into_inner()).get(password).copied().unwrap_or(0)
    }
}

/// Whether a reserved per-email delay slot can be waited out or is too far
/// ahead to bother a worker task with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SlotWait {
    Ready,
    BeyondHorizon,
}

/// A throttle-state database error, as an auth error.
fn throttle_db(e: sqlx::Error) -> AuthError {
    AuthError::DatabaseError(e.to_string())
}

/// NAN-5973: a refresh token must belong to the session it was matched to:
/// same owner, and (when the token names one) the same session id.
fn check_refresh_binding(
    claims: &super::token::RefreshTokenClaims,
    session: &crate::auth::Session,
) -> Result<(), AuthError> {
    if session.user_id != claims.sub || claims.sid.is_some_and(|sid| sid != session.id) {
        return Err(AuthError::SessionNotFound);
    }
    Ok(())
}

/// Hash a token using SHA-256 for storage.
/// Used by auth service, session service, and demo service.
pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    let result = hasher.finalize();
    hex::encode(result)
}

/// NAN-6301: Only active accounts that already hold a local password (or an
/// SSO account with explicit `local_login_break_glass` AND a local password)
/// may request or complete a password reset. Pending-invite, disabled, locked,
/// system, and passwordless SSO accounts are rejected so forgot-password can
/// never bypass invite acceptance or expiry.
pub(crate) fn is_password_reset_eligible(user: &User) -> bool {
    user.status == "active"
        && user.password_hash.is_some()
        && (user.oidc_provider_id.is_none() || user.local_login_break_glass)
}

/// Normalize and bound an incoming invite token before hashing. Any empty,
/// whitespace-only, or absurdly large value returns the uniform
/// [`AuthError::InvalidOrExpiredInvite`] without leaking state.
fn normalize_invite_token(token: &str) -> Result<&str, AuthError> {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return Err(AuthError::InvalidOrExpiredInvite);
    }
    Ok(trimmed)
}

/// Generate a 256-bit cryptographically random single-use invite token
/// directly from the OS CSPRNG (`OsRng`), encoded as base64url without padding
/// (43 URL-safe ASCII characters).
pub fn generate_invite_token() -> String {
    use rand::TryRngCore;
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .expect("OS CSPRNG unavailable for invite token generation");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Build the relative invite path (`{public_base_path}/invite#token={token}`)
/// with no double slashes.
pub fn build_invite_path(public_base_path: &str, invite_token: &str) -> String {
    let base = public_base_path.trim().trim_end_matches('/');
    if base.is_empty() {
        format!("/invite#token={invite_token}")
    } else {
        format!("{base}/invite#token={invite_token}")
    }
}

/// Generate a secure random reset token
fn generate_reset_token() -> String {
    use rand::Rng;
    let mut rng = rand::rng();
    let bytes: [u8; 32] = rng.random();
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_token() {
        let token = "test-token-123";
        let hash1 = hash_token(token);
        let hash2 = hash_token(token);

        // Same input should produce same hash
        assert_eq!(hash1, hash2);

        // Hash should be 64 characters (SHA-256 hex)
        assert_eq!(hash1.len(), 64);

        // Different input should produce different hash
        let hash3 = hash_token("different-token");
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_generate_reset_token() {
        let token1 = generate_reset_token();
        let token2 = generate_reset_token();

        // Tokens should be unique
        assert_ne!(token1, token2);

        // Token should be 64 characters (32 bytes hex encoded)
        assert_eq!(token1.len(), 64);
    }

    #[test]
    fn test_auth_config_default() {
        let config = AuthConfig::default();

        assert_eq!(config.lockout_threshold, 5);
        assert_eq!(config.lockout_duration, 900); // 15 minutes
        assert_eq!(config.reset_token_ttl, 3600); // 1 hour
    }

    /// Behavioral test for atomic TOTP step advancement (mirroring the SQL
    /// `UPDATE users SET last_totp_step = $1 WHERE id = $2 AND (last_totp_step IS NULL OR last_totp_step < $1)`):
    /// verifies that the same 6-digit code cannot be replayed across the 90s
    /// skew window and that under N concurrent calls only ONE caller wins.
    #[tokio::test]
    async fn totp_step_replay_and_concurrency_rejection() {
        use std::sync::atomic::{AtomicI64, Ordering};
        use std::sync::Arc;

        // Sentinel i64::MIN stands for SQL NULL (`last_totp_step IS NULL`).
        let last_step = Arc::new(AtomicI64::new(i64::MIN));
        let try_consume = |store: &AtomicI64, step: i64| -> bool {
            store
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |prev| {
                    let prev_opt = (prev != i64::MIN).then_some(prev);
                    super::super::mfa::is_fresh_totp_step(prev_opt, step).then_some(step)
                })
                .is_ok()
        };

        let (totp, secret) = super::super::mfa::generate_totp_secret("analyst@example.com").unwrap();
        let t0 = 1_700_000_010u64;
        let code_s0 = totp.generate(t0).to_string();
        let code_s1 = totp.generate(t0 + 30).to_string();

        // 1. Concurrent replay race with the same 6-digit code: exactly ONE wins.
        let mut handles = Vec::new();
        for _ in 0..8 {
            let store = Arc::clone(&last_step);
            let secret = secret.clone();
            let code = code_s0.clone();
            handles.push(tokio::spawn(async move {
                let step = super::super::mfa::verify_totp_step_at(
                    &secret,
                    "analyst@example.com",
                    &code,
                    t0,
                )
                .unwrap()
                .expect("valid code");
                try_consume(&store, step)
            }));
        }
        let mut wins = 0usize;
        for h in handles {
            if h.await.unwrap() {
                wins += 1;
            }
        }
        assert_eq!(wins, 1, "exactly one concurrent login may consume a TOTP step");

        // 2. Replaying the same code 30s later (still inside +/-1 skew window) MUST fail.
        let skew_step = super::super::mfa::verify_totp_step_at(
            &secret,
            "analyst@example.com",
            &code_s0,
            t0 + 30,
        )
        .unwrap()
        .expect("code still valid in 90s skew window");
        assert!(
            !try_consume(&last_step, skew_step),
            "replaying a used code 30s later within the skew window must be rejected"
        );

        // 3. The next 30-second code advances the step and succeeds once.
        let next_step = super::super::mfa::verify_totp_step_at(
            &secret,
            "analyst@example.com",
            &code_s1,
            t0 + 30,
        )
        .unwrap()
        .expect("next step code valid");
        assert!(try_consume(&last_step, next_step));
        assert!(!try_consume(&last_step, next_step), "second use of next step rejected");
    }

    fn fixture_user() -> User {
        let now = Utc::now();
        User {
            id: Uuid::new_v4(),
            email: "invitee@example.com".to_string(),
            name: "Invitee".to_string(),
            password_hash: None,
            status: "disabled".to_string(),
            failed_login_attempts: 0,
            locked_until: None,
            password_reset_token: None,
            password_reset_expires: None,
            oidc_provider_id: None,
            oidc_subject: None,
            last_oidc_groups: None,
            last_login_at: None,
            preferred_query_mode: None,
            default_time_range: None,
            search_hub_style: None,
            landing_page: None,
            mfa_enabled: false,
            totp_secret_encrypted: None,
            totp_secret_nonce: None,
            backup_codes_encrypted: None,
            backup_codes_nonce: None,
            mfa_setup_pending: false,
            local_login_break_glass: false,
            invite_token_hash: None,
            invite_expires_at: None,
            invite_accepted_at: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn invite_token_is_256_bit_url_safe_unique_and_hashed_to_sha256() {
        let t1 = generate_invite_token();
        let t2 = generate_invite_token();
        assert_ne!(t1, t2);
        // 32 raw bytes in base64url no-pad is always 43 characters.
        assert_eq!(t1.len(), 43);
        assert!(t1
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let decoded = URL_SAFE_NO_PAD.decode(&t1).expect("valid base64url");
        assert_eq!(decoded.len(), 32);

        let digest = hash_token(&t1);
        assert_eq!(digest.len(), 64);
        assert_ne!(digest, t1);
        assert_eq!(digest, hash_token(&t1));
    }

    #[test]
    fn invite_path_respects_public_base_path_without_double_slashes() {
        assert_eq!(build_invite_path("", "tok123"), "/invite#token=tok123");
        assert_eq!(build_invite_path("/", "tok123"), "/invite#token=tok123");
        assert_eq!(
            build_invite_path("/t/acme", "tok123"),
            "/t/acme/invite#token=tok123"
        );
        assert_eq!(
            build_invite_path("/t/acme/", "tok123"),
            "/t/acme/invite#token=tok123"
        );
    }

    #[test]
    fn invite_expiry_defaults_to_48h_and_clamps_to_1_through_168() {
        use super::super::types::{
            resolve_invite_expiry_hours, DEFAULT_INVITE_EXPIRY_HOURS, MAX_INVITE_EXPIRY_HOURS,
            MIN_INVITE_EXPIRY_HOURS,
        };
        assert_eq!(DEFAULT_INVITE_EXPIRY_HOURS, 48);
        assert_eq!(resolve_invite_expiry_hours(None), 48);
        assert_eq!(resolve_invite_expiry_hours(Some(0)), MIN_INVITE_EXPIRY_HOURS);
        assert_eq!(resolve_invite_expiry_hours(Some(1)), 1);
        assert_eq!(resolve_invite_expiry_hours(Some(72)), 72);
        assert_eq!(resolve_invite_expiry_hours(Some(168)), 168);
        assert_eq!(
            resolve_invite_expiry_hours(Some(9_999)),
            MAX_INVITE_EXPIRY_HOURS
        );
    }

    #[test]
    fn user_invite_pending_and_expired_states_and_never_serialize_hash() {
        use super::super::types::UserWithGroups;

        let now = Utc::now();
        let mut pending = fixture_user();
        pending.invite_token_hash = Some("deadbeef".repeat(8));
        pending.invite_expires_at = Some(now + Duration::hours(48));

        assert!(pending.is_invite_pending());
        assert!(!pending.is_invite_expired(now));

        let payload = serde_json::to_value(UserWithGroups::new_at(pending.clone(), vec![], now))
            .expect("serialize UserWithGroups");
        assert_eq!(payload["invite_pending"], true);
        assert_eq!(payload["invite_expired"], false);
        assert!(payload["invite_expires_at"].is_string());
        assert!(
            payload.get("invite_token_hash").is_none(),
            "invite_token_hash must NEVER be serialized into JSON"
        );
        assert!(
            payload.get("password_hash").is_none(),
            "password_hash must NEVER be serialized into JSON"
        );

        // Expired pending invite
        let mut expired = pending.clone();
        expired.invite_expires_at = Some(now - Duration::minutes(1));
        assert!(expired.is_invite_pending());
        assert!(expired.is_invite_expired(now));
        let exp_payload = serde_json::to_value(UserWithGroups::new_at(expired, vec![], now))
            .expect("serialize expired UserWithGroups");
        assert_eq!(exp_payload["invite_pending"], true);
        assert_eq!(exp_payload["invite_expired"], true);

        // Email-edited pending invite (`invite_token_hash = None, invite_expires_at = Some(now)`)
        // transitions cleanly to `Invite expired` so the admin can 1-click regenerate a new link.
        let mut email_edited = pending.clone();
        email_edited.invite_token_hash = None;
        email_edited.invite_expires_at = Some(now);
        assert!(email_edited.is_invite_pending());
        assert!(email_edited.is_invite_expired(now));
        let edited_payload =
            serde_json::to_value(UserWithGroups::new_at(email_edited, vec![], now))
                .expect("serialize email-edited UserWithGroups");
        assert_eq!(edited_payload["invite_pending"], true);
        assert_eq!(edited_payload["invite_expired"], true);

        // Detached OIDC account (no password, no provider, no invite columns) is NOT invite-pending.
        let detached_oidc = fixture_user();
        assert!(!detached_oidc.is_invite_pending());
        assert!(!detached_oidc.is_invite_expired(now));

        // Accepted / active user
        let mut accepted = pending.clone();
        accepted.status = "active".to_string();
        accepted.password_hash = Some(DUMMY_BCRYPT_HASH.to_string());
        accepted.invite_token_hash = None;
        accepted.invite_expires_at = None;
        accepted.invite_accepted_at = Some(now);
        assert!(!accepted.is_invite_pending());
        assert!(!accepted.is_invite_expired(now));

        // OIDC user with no local password is never invite-pending
        let mut sso = pending;
        sso.oidc_provider_id = Some(Uuid::new_v4());
        assert!(!sso.is_invite_pending());
    }

    #[test]
    fn password_reset_rejects_pending_expired_disabled_locked_system_and_sso_accounts() {
        let now = Utc::now();

        // Pending invite (disabled + password_hash=None) -> MUST be rejected
        let mut pending = fixture_user();
        pending.invite_token_hash = Some("a".repeat(64));
        pending.invite_expires_at = Some(now + Duration::hours(48));
        assert!(!is_password_reset_eligible(&pending));

        // Expired invite -> MUST be rejected
        pending.invite_expires_at = Some(now - Duration::hours(1));
        assert!(!is_password_reset_eligible(&pending));

        // Active user with NULL password (edge case) -> MUST be rejected
        let mut active_pwless = fixture_user();
        active_pwless.status = "active".to_string();
        assert!(!is_password_reset_eligible(&active_pwless));

        // Disabled user with a password -> MUST be rejected
        let mut disabled_local = fixture_user();
        disabled_local.status = "disabled".to_string();
        disabled_local.password_hash = Some(DUMMY_BCRYPT_HASH.to_string());
        assert!(!is_password_reset_eligible(&disabled_local));

        // Locked user -> MUST be rejected
        let mut locked = disabled_local.clone();
        locked.status = "locked".to_string();
        assert!(!is_password_reset_eligible(&locked));

        // System user -> MUST be rejected
        let mut system = disabled_local.clone();
        system.status = "system".to_string();
        assert!(!is_password_reset_eligible(&system));

        // Active SSO user without break-glass -> MUST be rejected
        let mut sso = disabled_local.clone();
        sso.status = "active".to_string();
        sso.oidc_provider_id = Some(Uuid::new_v4());
        sso.local_login_break_glass = false;
        assert!(!is_password_reset_eligible(&sso));

        // Active SSO user WITH break-glass and local password -> allowed
        sso.local_login_break_glass = true;
        assert!(is_password_reset_eligible(&sso));

        // Normal active local user with password -> allowed
        let mut active_local = disabled_local;
        active_local.status = "active".to_string();
        assert!(is_password_reset_eligible(&active_local));
    }

    #[test]
    fn normalize_invite_token_rejects_empty_and_oversized_uniformly() {
        assert!(matches!(
            normalize_invite_token(""),
            Err(AuthError::InvalidOrExpiredInvite)
        ));
        assert!(matches!(
            normalize_invite_token("   \t\n  "),
            Err(AuthError::InvalidOrExpiredInvite)
        ));
        assert!(matches!(
            normalize_invite_token(&"a".repeat(513)),
            Err(AuthError::InvalidOrExpiredInvite)
        ));
        assert_eq!(normalize_invite_token("  abc123  ").unwrap(), "abc123");
    }

    /// Behavioral test mirroring the atomic SQL invite lifecycle:
    /// - expired token is rejected
    /// - concurrent double-accept allows strictly ONE winner
    /// - regenerating an invite immediately invalidates the old token
    /// - active/accepted/OIDC accounts are rejected by the regenerate guard
    #[tokio::test]
    async fn invite_atomic_consume_expiry_rotation_and_anti_takeover_invariants() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Row {
            status: String,
            password_hash: Option<String>,
            oidc_provider_id: Option<Uuid>,
            invite_token_hash: Option<String>,
            invite_expires_at: Option<chrono::DateTime<Utc>>,
            invite_accepted_at: Option<chrono::DateTime<Utc>>,
        }

        let try_accept = |row: &Mutex<Row>, raw_token: &str, now: chrono::DateTime<Utc>| -> bool {
            let digest = hash_token(raw_token);
            let mut r = row.lock().unwrap();
            let eligible = r.invite_token_hash.as_deref() == Some(digest.as_str())
                && r.status == "disabled"
                && r.password_hash.is_none()
                && r.invite_accepted_at.is_none()
                && r.oidc_provider_id.is_none()
                && r.invite_expires_at.is_some_and(|exp| exp > now);
            if !eligible {
                return false;
            }
            r.password_hash = Some("hashed".to_string());
            r.status = "active".to_string();
            r.invite_token_hash = None;
            r.invite_expires_at = None;
            r.invite_accepted_at = Some(now);
            true
        };

        let try_regenerate =
            |row: &Mutex<Row>, new_token: &str, new_exp: chrono::DateTime<Utc>| -> bool {
                let mut r = row.lock().unwrap();
                let eligible = r.status == "disabled"
                    && r.password_hash.is_none()
                    && r.invite_accepted_at.is_none()
                    && r.oidc_provider_id.is_none()
                    && (r.invite_token_hash.is_some() || r.invite_expires_at.is_some());
                if !eligible {
                    return false;
                }
                r.invite_token_hash = Some(hash_token(new_token));
                r.invite_expires_at = Some(new_exp);
                true
            };

        let now = Utc::now();
        let tok1 = generate_invite_token();
        let store = Arc::new(Mutex::new(Row {
            status: "disabled".to_string(),
            password_hash: None,
            oidc_provider_id: None,
            invite_token_hash: Some(hash_token(&tok1)),
            invite_expires_at: Some(now - Duration::seconds(1)),
            invite_accepted_at: None,
        }));

        // 1. Expired token is rejected.
        assert!(!try_accept(&store, &tok1, now));

        // 2. Regenerating rotates the hash and invalidates tok1 immediately.
        let tok2 = generate_invite_token();
        assert!(try_regenerate(&store, &tok2, now + Duration::hours(48)));
        assert!(!try_accept(&store, &tok1, now), "old rotated token must fail");

        // 2b. Email-edit revocation (`invite_token_hash = None, invite_expires_at = Some(now)`)
        // immediately invalidates tok2 while allowing regenerate to issue tok3 cleanly.
        {
            let mut r = store.lock().unwrap();
            r.invite_token_hash = None;
            r.invite_expires_at = Some(now);
        }
        assert!(!try_accept(&store, &tok2, now), "revoked token after email edit must fail");
        let tok3 = generate_invite_token();
        assert!(
            try_regenerate(&store, &tok3, now + Duration::hours(48)),
            "regenerate after email edit must succeed"
        );

        // 3. Concurrent double-accept on tok3: strictly ONE caller succeeds.
        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&store);
            let t = tok3.clone();
            handles.push(tokio::spawn(async move { try_accept(&s, &t, now) }));
        }
        let mut wins = 0usize;
        for h in handles {
            if h.await.unwrap() {
                wins += 1;
            }
        }
        assert_eq!(wins, 1, "single-use invite must succeed at most once");

        // 4. Subsequent replay and regeneration after acceptance MUST fail (anti-takeover).
        assert!(!try_accept(&store, &tok3, now));
        assert!(
            !try_regenerate(&store, &generate_invite_token(), now + Duration::hours(48)),
            "regenerating an accepted/active user MUST be refused"
        );

        // 4b. Detached OIDC / plain-disabled user (both invite columns NULL) MUST be refused.
        let detached_row = Mutex::new(Row {
            status: "disabled".to_string(),
            password_hash: None,
            oidc_provider_id: None,
            invite_token_hash: None,
            invite_expires_at: None,
            invite_accepted_at: None,
        });
        assert!(!try_regenerate(
            &detached_row,
            &generate_invite_token(),
            now + Duration::hours(48)
        ));

        // 5. OIDC user is also rejected by regenerate.
        let sso_row = Mutex::new(Row {
            status: "disabled".to_string(),
            password_hash: None,
            oidc_provider_id: Some(Uuid::new_v4()),
            invite_token_hash: Some(hash_token("stale")),
            invite_expires_at: Some(now + Duration::hours(48)),
            invite_accepted_at: None,
        });
        assert!(!try_regenerate(
            &sso_row,
            &generate_invite_token(),
            now + Duration::hours(48)
        ));
    }
}
