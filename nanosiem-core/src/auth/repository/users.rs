// SPDX-License-Identifier: AGPL-3.0-or-later

//! User repository for CRUD operations
//!
//! Requirements: 1.1, 1.6, 1.7

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use crate::auth::password::{hash_password, validate_password, PasswordError};
use crate::auth::types::{
    builtin_groups, builtin_roles, AcceptedInviteUser, CreateUserRequest, GroupSummary,
    InvitePreviewResponse, InviteUserRequest, LandingPage, QueryMode, SearchHubStyle,
    TimeRangePreset, UpdateUserRequest, User, UserPreferences,
};
use crate::nanostore_control_plane::is_undefined_column_error;

#[derive(Error, Debug)]
pub enum UserRepositoryError {
    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("User not found: {0}")]
    NotFound(Uuid),
    #[error("User not found by email: {0}")]
    NotFoundByEmail(String),
    #[error("Email already exists: {0}")]
    EmailExists(String),
    #[error("Password hashing error: {0}")]
    PasswordHashError(String),
    #[error("Password does not meet requirements: {0}")]
    PasswordRequirementsNotMet(String),
    #[error("Invalid password reset token")]
    InvalidResetToken,
    #[error("Password reset token expired")]
    ResetTokenExpired,
    /// NAN-6301: target user is not a pending local invite (already active,
    /// accepted, disabled with a password, or SSO-managed).
    #[error("User does not have a pending invite")]
    InviteNotPending,
    /// NAN-6301: attempting to activate a passwordless local account before
    /// the recipient accepts their invite link and sets a password.
    #[error("User must accept their invite link before activation")]
    InviteMustBeAcceptedFirst,
    /// NAN-6301: uniform error for unknown, malformed, expired, revoked, or
    /// already-consumed invite tokens (zero token-state enumeration).
    #[error("This invite link is invalid or has expired.")]
    InvalidOrExpiredInvite,
    /// NAN-6301: rolling-upgrade guard when a new binary serves an invite
    /// creation or regeneration request before migration 454 has applied.
    #[error("User invite links are temporarily unavailable while database migrations complete")]
    InviteSchemaUnavailable,
    /// NAN-6301: invalid display name supplied during invite acceptance
    /// (e.g., NUL/control bytes or length > 255).
    #[error("Invalid display name: {0}")]
    InvalidDisplayName(String),
    #[error("MFA is already enabled for this user")]
    MfaAlreadyEnabled,
    #[error("grant authority changed during validation; retry the request")]
    GrantAuthorityChanged,
    /// NAN-5707: the caller would remove their own administrator access.
    #[error("you cannot remove your own administrator access")]
    CannotRemoveOwnAdmin,
    /// NAN-5707: the change would leave the tenant with no active administrator.
    #[error("at least one active administrator is required")]
    LastAdminRequired,
    /// NAN-5721: the user is still referenced by a record whose foreign key
    /// does not detach deleted users (constraint name for the operator log).
    #[error("user is still referenced by other records ({constraint})")]
    StillReferenced { constraint: String },
    /// NAN-5742: detaching the user broke a NOT NULL column (23502) or a CHECK
    /// (23514) on a dependent table: a schema bug, not a client error.
    #[error("deleting the user would break {} (SQLSTATE {})", .0.label(), .0.sqlstate)]
    DeleteBreaksConstraint(super::DeleteIntegrityViolation),
}

/// Map an integrity violation raised by a user delete: a foreign-key refusal
/// (23503) to [`UserRepositoryError::StillReferenced`], a NOT NULL (23502) or
/// CHECK (23514) a SET NULL cascade broke to
/// [`UserRepositoryError::DeleteBreaksConstraint`] (NAN-5742). Anything else
/// stays a database error.
fn still_referenced_or_db_error(e: sqlx::Error) -> UserRepositoryError {
    match super::DeleteIntegrityViolation::from_sqlx(&e) {
        Some(v) if v.is_foreign_key() => UserRepositoryError::StillReferenced {
            constraint: v.label(),
        },
        Some(v) => UserRepositoryError::DeleteBreaksConstraint(v),
        None => UserRepositoryError::DatabaseError(e),
    }
}

impl From<PasswordError> for UserRepositoryError {
    fn from(err: PasswordError) -> Self {
        match err {
            PasswordError::ComplexityNotMet(msg) => {
                UserRepositoryError::PasswordRequirementsNotMet(msg)
            }
            PasswordError::TooLong(_) => {
                UserRepositoryError::PasswordRequirementsNotMet(err.to_string())
            }
            PasswordError::HashingFailed(_) | PasswordError::VerificationFailed(_) => {
                UserRepositoryError::PasswordHashError(err.to_string())
            }
        }
    }
}

/// A security-relevant action an administrator applies to another principal
/// (NAN-5027). See [`UserRepository::apply_principal_action_authorized`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrincipalAction {
    Disable,
    Enable,
    Unlock,
    Delete,
    /// Clear every MFA field and revoke the target's tokens and sessions.
    ResetMfa,
}

/// N-1 rolling-upgrade check: true once migration 454 (`invite_token_hash`)
/// is present on the visible `users` table. Safe to call inside or outside a
/// transaction without risking `25P02` transaction abort.
async fn users_has_invite_columns(conn: &mut sqlx::PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS ( \
             SELECT 1 FROM pg_attribute a \
             JOIN pg_class c ON c.oid = a.attrelid \
             WHERE c.relname = 'users' \
               AND pg_table_is_visible(c.oid) \
               AND a.attname = 'invite_token_hash' \
               AND NOT a.attisdropped \
         )",
    )
    .fetch_one(&mut *conn)
    .await
}

/// F-32 invariant, in ONE place: everything issued for `user_id` before now
/// stops working.
///
/// - `tokens_valid_from = clock_timestamp()` — the auth middleware (api AND
///   search) rejects every access token whose `iat` predates it, and
///   `refresh_token` rejects every session created before it;
/// - every session row is deleted (current AND grace refresh hash);
/// - any outstanding password-reset token and pending invite token are cleared.
///
/// Runs on the CALLER's connection so it commits atomically with the
/// credential / status mutation that triggered it. Keyed on the TARGET user —
/// the acting administrator's own tokens and sessions are never touched.
///
/// Every path that changes a password, email, MFA enrolment or disables an
/// account must call this; do not re-implement it inline.
pub async fn revoke_credentials_in(
    conn: &mut sqlx::PgConnection,
    user_id: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE users SET tokens_valid_from = clock_timestamp(), \
         password_reset_token = NULL, password_reset_expires = NULL, updated_at = NOW() \
         WHERE id = $1",
    )
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    if users_has_invite_columns(conn).await? {
        // NAN-6301 P1-R2: Always revoke any active `invite_token_hash`, but
        // NEVER clear `invite_expires_at` to NULL on an unaccepted passwordless
        // local invite row (`password_hash IS NULL AND oidc_provider_id IS NULL
        // AND invite_accepted_at IS NULL`). Clamping `invite_expires_at <= NOW()`
        // keeps `is_invite_pending() == true` and `is_invite_expired() == true`
        // so `disable -> enable` can never act as a 2-step passwordless
        // activation bypass, while leaving detached OIDC accounts (whose invite
        // columns are already both NULL) completely untouched.
        sqlx::query(
            "UPDATE users \
             SET invite_token_hash = NULL, \
                 invite_expires_at = CASE \
                     WHEN password_hash IS NULL AND oidc_provider_id IS NULL AND invite_accepted_at IS NULL \
                         THEN LEAST(COALESCE(invite_expires_at, NOW()), NOW()) \
                     ELSE NULL \
                 END \
             WHERE id = $1 AND (invite_token_hash IS NOT NULL OR invite_expires_at IS NOT NULL)",
        )
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    }
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// NAN-6301: pure model of the invite-column revocation transition executed by
/// [`revoke_credentials_in`] for unit testing without a live database.
#[cfg(test)]
pub(crate) fn apply_revoke_invite_transition(user: &mut User, now: DateTime<Utc>) {
    if user.invite_token_hash.is_none() && user.invite_expires_at.is_none() {
        return;
    }
    user.invite_token_hash = None;
    if user.password_hash.is_none()
        && user.oidc_provider_id.is_none()
        && user.invite_accepted_at.is_none()
    {
        user.invite_expires_at = Some(user.invite_expires_at.map_or(now, |exp| exp.min(now)));
    } else {
        user.invite_expires_at = None;
    }
}

/// NAN-6301: true when activating `existing` without setting a password must be
/// refused because the user is a pending invite (never blocking detached OIDC
/// accounts whose `oidc_provider_id` was cleared with no invite metadata).
pub(crate) fn requires_invite_acceptance_before_activation(
    existing: &User,
    resulting_password_hash: Option<&str>,
) -> bool {
    existing.is_invite_pending() && resulting_password_hash.is_none()
}

/// NAN-6301: how `PUT /api/users/{id}` should mutate invite columns when
/// migration 454 columns exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InviteColumnMutation {
    /// Leave `invite_token_hash` and `invite_expires_at` untouched.
    Unchanged,
    /// Revoke the old token (`invite_token_hash = NULL`) and clamp the invite
    /// immediately expired (`invite_expires_at <= NOW()`) so the old link is
    /// dead, `is_invite_pending()` stays `true` (blocking 2-step passwordless
    /// activation via `enable`/`unlock`/`PUT status=active`), and an admin can
    /// 1-click regenerate a fresh link.
    ExpireForReissue,
    /// Clear both `invite_token_hash = NULL` and `invite_expires_at = NULL`
    /// (only when a password is set or the user is NOT a pending invite).
    Clear,
}

pub(crate) fn plan_invite_column_mutation(
    existing: &User,
    request: &UpdateUserRequest,
    resulting_email: &str,
) -> InviteColumnMutation {
    if request.password.is_some()
        || (!existing.is_invite_pending() && request.status.as_deref() == Some("disabled"))
    {
        InviteColumnMutation::Clear
    } else if existing.is_invite_pending()
        && (request.status.as_deref() == Some("disabled") || resulting_email != existing.email)
    {
        InviteColumnMutation::ExpireForReissue
    } else {
        InviteColumnMutation::Unchanged
    }
}

/// NAN-6301: validate an optional display name override supplied on invite
/// acceptance, rejecting NUL/control characters and lengths above 255 bytes
/// before hitting PostgreSQL (`22021`).
pub(crate) fn sanitize_accept_invite_name(
    display_name: Option<&str>,
) -> Result<Option<String>, UserRepositoryError> {
    let Some(raw) = display_name else {
        return Ok(None);
    };
    if raw.chars().any(char::is_control) {
        return Err(UserRepositoryError::InvalidDisplayName(
            "Display name cannot contain control characters.".to_string(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > 255 {
        return Err(UserRepositoryError::InvalidDisplayName(
            "Display name must be 255 characters or fewer.".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Reject a plaintext that does not satisfy the single authoritative policy
/// (`PasswordRequirements::default()` plus `MAX_PASSWORD_BYTES`).
///
/// SECURITY (password-policy bypass): the admin user-management endpoints used
/// to hand `CreateUserRequest.password` / `UpdateUserRequest.password` straight
/// to `hash_password`, so `POST /api/users` and `PUT /api/users/{id}` could
/// install a one-character credential that `login`, `reset_password` and
/// `change_password` would all have refused. The check lives in the repository
/// rather than in the HTTP handler deliberately: `create_user` has three
/// independent callers (the admin endpoint, first-run `POST
/// /api/setup/initialize`, and demo provisioning), and handler-level validation
/// would leave every current and future non-HTTP caller able to skip it. This
/// is the last layer before `users.password_hash` is written, so it is the only
/// place the policy cannot be routed around.
fn reject_noncompliant_password(password: &str) -> Result<(), UserRepositoryError> {
    validate_password(password).map_err(UserRepositoryError::from)
}

/// Validate a new plaintext against the authoritative policy, then hash it off
/// the async runtime (bcrypt is CPU-intensive).
///
/// Every repository path that writes `users.password_hash` calls this — it is
/// the only place `hash_password` is invoked in this module, which is asserted
/// by `hashing_only_happens_behind_validation` below. Validation runs first so
/// a rejected password is never hashed.
async fn validate_and_hash_password(password: &str) -> Result<String, UserRepositoryError> {
    reject_noncompliant_password(password)?;
    let pwd = password.to_string();
    tokio::task::spawn_blocking(move || hash_password(&pwd))
        .await
        .map_err(|e| UserRepositoryError::PasswordHashError(e.to_string()))?
        .map_err(|e| UserRepositoryError::PasswordHashError(e.to_string()))
}

/// Repository for user operations
#[derive(Clone)]
pub struct UserRepository {
    pool: PgPool,
}

impl UserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Get a reference to the database pool
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Create a new local user
    /// Requirements: 1.1
    ///
    /// Uses database unique constraint to atomically prevent duplicate emails (race-condition safe)
    pub async fn create_user(
        &self,
        request: &CreateUserRequest,
    ) -> Result<User, UserRepositoryError> {
        let mut conn = self.pool.acquire().await?;
        Self::create_user_in(&mut conn, request).await
    }

    /// [`create_user`](Self::create_user) on the CALLER's connection, so the
    /// new user commits (or rolls back) with the rest of the caller's
    /// transaction (NAN-5237: the first-admin claim).
    ///
    /// The password is validated against the authoritative policy, then
    /// hashed, before any row is written.
    pub async fn create_user_in(
        conn: &mut sqlx::PgConnection,
        request: &CreateUserRequest,
    ) -> Result<User, UserRepositoryError> {
        let password_hash = validate_and_hash_password(&request.password).await?;
        Self::insert_user_in(conn, request, &password_hash).await
    }

    /// Insert the user row and the requested memberships. The caller has
    /// already validated and hashed the password.
    async fn insert_user_in(
        conn: &mut sqlx::PgConnection,
        request: &CreateUserRequest,
        password_hash: &str,
    ) -> Result<User, UserRepositoryError> {
        // Rely on the unique constraint for email uniqueness (race-condition safe)
        let user = sqlx::query_as::<_, User>(
            r#"
            INSERT INTO users (email, name, password_hash, status)
            VALUES ($1, $2, $3, 'active')
            RETURNING *
            "#,
        )
        .bind(&request.email)
        .bind(&request.name)
        .bind(password_hash)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(ref db_err) = e {
                if db_err.constraint() == Some("users_email_key") {
                    return UserRepositoryError::EmailExists(request.email.clone());
                }
            }
            UserRepositoryError::DatabaseError(e)
        })?;

        for group_id in &request.group_ids {
            // Skip the Everyone group as it's auto-added by trigger
            if *group_id != builtin_groups::EVERYONE_ID {
                sqlx::query(
                    "INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                )
                .bind(user.id)
                .bind(group_id)
                .execute(&mut *conn)
                .await?;
            }
        }

        Ok(user)
    }

    /// Create a user and all requested memberships under the generation
    /// returned by the authoritative privilege-grant validator.
    pub async fn create_user_authorized(
        &self,
        request: &CreateUserRequest,
        stamp: crate::auth::GrantAuthorityStamp,
    ) -> Result<User, UserRepositoryError> {
        let password_hash = validate_and_hash_password(&request.password).await?;

        let mut tx = self.pool.begin().await?;
        if !crate::auth::lock_and_verify_grant_authority(&mut tx, stamp).await? {
            return Err(UserRepositoryError::GrantAuthorityChanged);
        }
        let user = Self::insert_user_in(&mut tx, request, &password_hash).await?;
        tx.commit().await?;
        Ok(user)
    }

    /// NAN-6301: create a pending-invite local user (`status = 'disabled'`,
    /// `password_hash = NULL`) storing ONLY the SHA-256 hex digest of the
    /// single-use invite token, under the authoritative privilege-grant stamp.
    pub async fn create_invited_user_authorized(
        &self,
        request: &InviteUserRequest,
        invite_token_hash: &str,
        invite_expires_at: DateTime<Utc>,
        stamp: crate::auth::GrantAuthorityStamp,
    ) -> Result<User, UserRepositoryError> {
        let mut tx = self.pool.begin().await?;
        if !crate::auth::lock_and_verify_grant_authority(&mut tx, stamp).await? {
            return Err(UserRepositoryError::GrantAuthorityChanged);
        }
        // N-1 rolling-upgrade guard: fail cleanly with 503 if migration 454
        // has not finished applying yet rather than surfacing Postgres 42703.
        if !users_has_invite_columns(&mut tx).await? {
            return Err(UserRepositoryError::InviteSchemaUnavailable);
        }

        // Case-insensitive shadow-duplicate guard: `users_email_key` is
        // case-sensitive, while OIDC/SCIM match by `lower(email)`. Rejecting
        // case variants inside the serialized transaction prevents duplicate
        // shadow accounts that collide on login or SSO linking.
        let normalized_email = request.email.trim().to_ascii_lowercase();
        let duplicate: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users WHERE lower(email) = lower($1))",
        )
        .bind(&normalized_email)
        .fetch_one(&mut *tx)
        .await?;
        if duplicate {
            return Err(UserRepositoryError::EmailExists(normalized_email));
        }

        let user = sqlx::query_as::<_, User>(
            r#"
            INSERT INTO users (
                email, name, password_hash, status,
                invite_token_hash, invite_expires_at, invite_accepted_at
            )
            VALUES ($1, $2, NULL, 'disabled', $3, $4, NULL)
            RETURNING *
            "#,
        )
        .bind(&normalized_email)
        .bind(&request.name)
        .bind(invite_token_hash)
        .bind(invite_expires_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if let sqlx::Error::Database(ref db_err) = e {
                if db_err.constraint() == Some("users_email_key") {
                    return UserRepositoryError::EmailExists(normalized_email.clone());
                }
            }
            UserRepositoryError::DatabaseError(e)
        })?;

        for group_id in &request.group_ids {
            if *group_id != builtin_groups::EVERYONE_ID {
                sqlx::query(
                    "INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
                )
                .bind(user.id)
                .bind(group_id)
                .execute(&mut *tx)
                .await?;
            }
        }

        tx.commit().await?;
        Ok(user)
    }

    /// NAN-6301: rotate the single-use invite token for a user that is STILL
    /// pending invite (`status = 'disabled' AND password_hash IS NULL AND
    /// invite_accepted_at IS NULL AND oidc_provider_id IS NULL AND
    /// (invite_token_hash IS NOT NULL OR invite_expires_at IS NOT NULL)`).
    /// Immediately invalidates the previous link and refuses active, accepted,
    /// detached/plain-disabled, or OIDC users (`InviteNotPending`) so this can
    /// never act as an account-takeover path.
    pub async fn regenerate_invite_authorized(
        &self,
        user_id: Uuid,
        new_token_hash: &str,
        new_expires_at: DateTime<Utc>,
        stamp: crate::auth::GrantAuthorityStamp,
    ) -> Result<User, UserRepositoryError> {
        let mut tx = self.pool.begin().await?;
        if !crate::auth::lock_and_verify_grant_authority(&mut tx, stamp).await? {
            return Err(UserRepositoryError::GrantAuthorityChanged);
        }
        // N-1 rolling-upgrade guard before reading/writing migration 454 columns.
        if !users_has_invite_columns(&mut tx).await? {
            return Err(UserRepositoryError::InviteSchemaUnavailable);
        }

        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await?;
        if locked.is_none() {
            return Err(UserRepositoryError::NotFound(user_id));
        }

        let updated = sqlx::query_as::<_, User>(
            r#"
            UPDATE users
            SET invite_token_hash = $2,
                invite_expires_at = $3,
                updated_at = NOW()
            WHERE id = $1
              AND status = 'disabled'
              AND password_hash IS NULL
              AND invite_accepted_at IS NULL
              AND oidc_provider_id IS NULL
              AND (invite_token_hash IS NOT NULL OR invite_expires_at IS NOT NULL)
            RETURNING *
            "#,
        )
        .bind(user_id)
        .bind(new_token_hash)
        .bind(new_expires_at)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(user) = updated else {
            return Err(UserRepositoryError::InviteNotPending);
        };

        tx.commit().await?;
        Ok(user)
    }

    /// NAN-6301: look up minimal preview metadata for an unexpired, unaccepted
    /// invite by its SHA-256 token digest without consuming it. Returns a
    /// uniform [`UserRepositoryError::InvalidOrExpiredInvite`] for unknown,
    /// expired, revoked, or already-accepted tokens (and during N-1 rolling
    /// upgrade before migration 454 applies).
    pub async fn preview_invite(
        &self,
        token_hash: &str,
    ) -> Result<InvitePreviewResponse, UserRepositoryError> {
        let row = sqlx::query_as::<_, (String, String, Option<DateTime<Utc>>)>(
            r#"
            SELECT email, name, invite_expires_at
            FROM users
            WHERE invite_token_hash = $1
              AND status = 'disabled'
              AND password_hash IS NULL
              AND invite_accepted_at IS NULL
              AND oidc_provider_id IS NULL
              AND invite_expires_at > NOW()
            "#,
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await;

        match row {
            Ok(Some((email, name, Some(expires_at)))) => Ok(InvitePreviewResponse {
                email,
                name,
                expires_at,
            }),
            Ok(_) => Err(UserRepositoryError::InvalidOrExpiredInvite),
            Err(err) if is_undefined_column_error(&err) => {
                Err(UserRepositoryError::InvalidOrExpiredInvite)
            }
            Err(err) => Err(UserRepositoryError::DatabaseError(err)),
        }
    }

    /// NAN-6301: validate password complexity, verify an unexpired pending invite
    /// exists (preventing unauthenticated bogus-token bcrypt DoS), hash the
    /// password, and atomically consume the single-use invite token in a single
    /// SQL `UPDATE ... WHERE ... RETURNING` so concurrent double-accepts can
    /// only succeed once.
    pub async fn accept_invite(
        &self,
        token_hash: &str,
        new_password: &str,
        display_name: Option<&str>,
    ) -> Result<AcceptedInviteUser, UserRepositoryError> {
        // Validate policy and display name first so weak/oversized passwords or
        // control/NUL bytes fail fast with 400 without disclosing token validity
        // or burning bcrypt work.
        let trimmed_name = sanitize_accept_invite_name(display_name)?;
        reject_noncompliant_password(new_password)?;

        // Fast indexed check before bcrypt so unauthenticated bogus-token
        // probes cannot saturate the password-hashing blocking pool.
        let exists = sqlx::query_scalar::<_, bool>(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM users
                WHERE invite_token_hash = $1
                  AND status = 'disabled'
                  AND password_hash IS NULL
                  AND invite_accepted_at IS NULL
                  AND oidc_provider_id IS NULL
                  AND invite_expires_at > NOW()
            )
            "#,
        )
        .bind(token_hash)
        .fetch_one(&self.pool)
        .await;

        match exists {
            Ok(true) => {}
            Ok(false) => return Err(UserRepositoryError::InvalidOrExpiredInvite),
            Err(err) if is_undefined_column_error(&err) => {
                return Err(UserRepositoryError::InvalidOrExpiredInvite);
            }
            Err(err) => return Err(UserRepositoryError::DatabaseError(err)),
        }

        let password_hash = validate_and_hash_password(new_password).await?;

        // Atomic single-use consumption: concurrent accepts on the same token
        // contend on the row lock, and only the first sees invite_token_hash = $3
        // AND status = 'disabled' AND password_hash IS NULL AND invite_accepted_at IS NULL.
        let accepted = sqlx::query_as::<_, AcceptedInviteUser>(
            r#"
            UPDATE users
            SET password_hash = $1,
                name = COALESCE(NULLIF(BTRIM($2), ''), name),
                status = 'active',
                failed_login_attempts = 0,
                locked_until = NULL,
                password_reset_token = NULL,
                password_reset_expires = NULL,
                invite_token_hash = NULL,
                invite_expires_at = NULL,
                invite_accepted_at = NOW(),
                tokens_valid_from = clock_timestamp(),
                updated_at = NOW()
            WHERE invite_token_hash = $3
              AND status = 'disabled'
              AND password_hash IS NULL
              AND invite_accepted_at IS NULL
              AND oidc_provider_id IS NULL
              AND invite_expires_at > NOW()
            RETURNING id, email, name
            "#,
        )
        .bind(&password_hash)
        .bind(trimmed_name.as_deref().unwrap_or(""))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await;

        match accepted {
            Ok(Some(user)) => Ok(user),
            Ok(None) => Err(UserRepositoryError::InvalidOrExpiredInvite),
            Err(err) if is_undefined_column_error(&err) => {
                Err(UserRepositoryError::InvalidOrExpiredInvite)
            }
            Err(err) => Err(UserRepositoryError::DatabaseError(err)),
        }
    }

    /// Get a user by ID
    pub async fn get_user_by_id(&self, id: Uuid) -> Result<User, UserRepositoryError> {
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(UserRepositoryError::NotFound(id))
    }

    /// Get a user by email
    pub async fn get_user_by_email(&self, email: &str) -> Result<User, UserRepositoryError> {
        sqlx::query_as::<_, User>("SELECT * FROM users WHERE email = $1")
            .bind(email)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| UserRepositoryError::NotFoundByEmail(email.to_string()))
    }

    /// List all users
    pub async fn list_users(
        &self,
        limit: i64,
        offset: i64,
    ) -> Result<Vec<User>, UserRepositoryError> {
        let users = sqlx::query_as::<_, User>(
            r#"
            SELECT * FROM users
            ORDER BY created_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?;

        Ok(users)
    }

    /// One page of `accounts`, newest first.
    pub async fn list_users_among(
        &self,
        accounts: &[Uuid],
        limit: i64,
        offset: i64,
    ) -> Result<Vec<User>, UserRepositoryError> {
        Ok(sqlx::query_as::<_, User>(
            "SELECT * FROM users WHERE id = ANY($1) ORDER BY created_at DESC LIMIT $2 OFFSET $3",
        )
        .bind(accounts)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await?)
    }

    /// The groups of each of `users`, by user id.
    pub async fn groups_by_user(
        &self,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<GroupSummary>>, UserRepositoryError> {
        let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT ug.user_id, g.id, g.name FROM user_groups ug \
             JOIN groups g ON g.id = ug.group_id WHERE ug.user_id = ANY($1) ORDER BY g.name",
        )
        .bind(users)
        .fetch_all(&self.pool)
        .await?;
        let mut groups: HashMap<Uuid, Vec<GroupSummary>> = HashMap::new();
        for (user, id, name) in rows {
            groups.entry(user).or_default().push(GroupSummary { id, name });
        }
        Ok(groups)
    }

    /// Get groups for a user
    pub async fn get_user_groups(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<GroupSummary>, UserRepositoryError> {
        let groups = sqlx::query_as::<_, GroupSummary>(
            r#"
            SELECT g.id, g.name
            FROM groups g
            INNER JOIN user_groups ug ON g.id = ug.group_id
            WHERE ug.user_id = $1
            ORDER BY g.name
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(groups)
    }

    /// Update a user
    ///
    /// Uses database unique constraint to atomically prevent duplicate emails (race-condition safe)
    pub async fn update_user(
        &self,
        id: Uuid,
        request: &UpdateUserRequest,
    ) -> Result<User, UserRepositoryError> {
        self.update_user_with_groups(id, request, None).await
    }

    /// Update a user's profile and, optionally, replace their group memberships
    /// in a SINGLE transaction (NAN-2121). Committing the profile write and the
    /// membership replacement together means a failure in EITHER rolls back the
    /// whole request — the endpoint can no longer persist an
    /// email/password/name/status change while the membership update fails (which
    /// also skipped the success audit). `group_ids = None` leaves memberships
    /// untouched; `Some(&[])` clears all non-Everyone memberships.
    pub async fn update_user_with_groups(
        &self,
        id: Uuid,
        request: &UpdateUserRequest,
        group_ids: Option<&[Uuid]>,
    ) -> Result<User, UserRepositoryError> {
        // Read current values (for field defaults) and hash the password BEFORE
        // opening the transaction (bcrypt is CPU-intensive → spawn_blocking).
        let existing = self.get_user_by_id(id).await?;
        let password_hash = if let Some(ref new_password) = request.password {
            Some(validate_and_hash_password(new_password).await?)
        } else {
            existing.password_hash.clone()
        };

        let mut tx = self.pool.begin().await?;
        let user =
            Self::apply_profile_update_in(&mut tx, id, &existing, request, password_hash).await?;
        if let Some(group_ids) = group_ids {
            Self::replace_user_groups_in(&mut tx, id, group_ids).await?;
        }
        tx.commit().await?;
        Ok(user)
    }

    /// Update profile fields and memberships only while the authoritative
    /// privilege-grant generation remains current.
    pub async fn update_user_with_groups_authorized(
        &self,
        id: Uuid,
        request: &UpdateUserRequest,
        group_ids: Option<&[Uuid]>,
        stamp: crate::auth::GrantAuthorityStamp,
        actor_user_id: Uuid,
    ) -> Result<User, UserRepositoryError> {
        let existing = self.get_user_by_id(id).await?;
        let password_hash = if let Some(ref new_password) = request.password {
            Some(validate_and_hash_password(new_password).await?)
        } else {
            existing.password_hash.clone()
        };

        let mut tx = self.pool.begin().await?;
        if !crate::auth::lock_and_verify_grant_authority(&mut tx, stamp).await? {
            return Err(UserRepositoryError::GrantAuthorityChanged);
        }
        let was_admin = Self::is_active_admin_in(&mut tx, id).await?;
        let user =
            Self::apply_profile_update_in(&mut tx, id, &existing, request, password_hash).await?;
        if let Some(group_ids) = group_ids {
            Self::replace_user_groups_in(&mut tx, id, group_ids).await?;
        }
        Self::ensure_admin_retained_in(&mut tx, id, actor_user_id, was_admin).await?;
        tx.commit().await?;
        Ok(user)
    }

    /// Whether `user_id` is an ACTIVE member of a group bound to the built-in
    /// Admin role (a system role whose permissions cannot be edited).
    pub(crate) async fn is_active_admin_in(
        conn: &mut sqlx::PgConnection,
        user_id: Uuid,
    ) -> Result<bool, UserRepositoryError> {
        Ok(sqlx::query_scalar(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM users u
                JOIN user_groups ug ON ug.user_id = u.id
                JOIN group_roles gr ON gr.group_id = ug.group_id
                WHERE u.id = $1 AND u.status = 'active' AND gr.role_id = $2
            )
            "#,
        )
        .bind(user_id)
        .bind(builtin_roles::ADMIN_ID)
        .fetch_one(&mut *conn)
        .await?)
    }

    /// NAN-5707: after a write that may have taken Admin away from `target`
    /// (`was_admin` = held it before the write), refuse it when the caller is
    /// demoting themselves, or when no active administrator would remain.
    /// Runs inside the write transaction, which holds the grant-authority row
    /// lock, so two concurrent demotions cannot both see "another admin left".
    pub(crate) async fn ensure_admin_retained_in(
        conn: &mut sqlx::PgConnection,
        target: Uuid,
        actor_user_id: Uuid,
        was_admin: bool,
    ) -> Result<(), UserRepositoryError> {
        if !was_admin || Self::is_active_admin_in(conn, target).await? {
            return Ok(());
        }
        if target == actor_user_id {
            return Err(UserRepositoryError::CannotRemoveOwnAdmin);
        }
        Self::ensure_an_admin_remains_in(conn).await
    }

    /// NAN-5707: refuse a write that leaves no active administrator.
    pub(crate) async fn ensure_an_admin_remains_in(
        conn: &mut sqlx::PgConnection,
    ) -> Result<(), UserRepositoryError> {
        let remaining: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM users u
                JOIN user_groups ug ON ug.user_id = u.id
                JOIN group_roles gr ON gr.group_id = ug.group_id
                WHERE u.status = 'active' AND gr.role_id = $1
            )
            "#,
        )
        .bind(builtin_roles::ADMIN_ID)
        .fetch_one(&mut *conn)
        .await?;
        if !remaining {
            return Err(UserRepositoryError::LastAdminRequired);
        }
        Ok(())
    }

    /// Apply the profile-column update within a caller-provided transaction.
    async fn apply_profile_update_in(
        conn: &mut sqlx::PgConnection,
        id: Uuid,
        existing: &User,
        request: &UpdateUserRequest,
        password_hash: Option<String>,
    ) -> Result<User, UserRepositoryError> {
        let email = request.email.as_ref().unwrap_or(&existing.email);
        let name = request.name.as_ref().unwrap_or(&existing.name);
        let status = request.status.as_ref().unwrap_or(&existing.status);
        let break_glass = request
            .local_login_break_glass
            .unwrap_or(existing.local_login_break_glass);
        // NAN-5027: withdrawing break-glass from an SSO-linked account drops its
        // local password (local login is refused for it from now on anyway).
        let drop_local_password =
            existing.oidc_provider_id.is_some() && existing.local_login_break_glass && !break_glass;
        let password_hash = if drop_local_password { None } else { password_hash };

        // NAN-6301: refuse flipping a pending-invite account to `active`
        // without setting a password. Detached OIDC accounts (no invite
        // metadata) are NOT blocked.
        if status == "active"
            && requires_invite_acceptance_before_activation(existing, password_hash.as_deref())
        {
            return Err(UserRepositoryError::InviteMustBeAcceptedFirst);
        }

        // F-32 / NAN-5014: a password set, an email change (OIDC links an
        // existing local account BY EMAIL, so the email is a credential) or a
        // move out of `active` revokes everything already issued to the target.
        let revoke = request.password.is_some()
            || drop_local_password
            || email != &existing.email
            || (status != &existing.status && status != "active");

        // NAN-6301:
        // - password set (or disable on a non-pending user) => Clear both invite columns.
        // - email change (including case-only) or disable on a pending invite without
        //   setting a password => ExpireForReissue (revokes old token hash while
        //   clamping invite_expires_at <= NOW() so the user stays pending/expired
        //   and cannot be activated passwordless in a 2-step disable->enable bypass).
        // - name/group-only edits => Unchanged.
        let invite_mutation = plan_invite_column_mutation(existing, request, email);
        let apply_invite_mutation =
            invite_mutation != InviteColumnMutation::Unchanged && users_has_invite_columns(conn).await?;

        // Rely on unique constraint for email uniqueness (race-condition safe)
        let update_sql = match (apply_invite_mutation, invite_mutation) {
            (true, InviteColumnMutation::Clear) => {
                r#"
                UPDATE users SET
                    email = $2,
                    name = $3,
                    status = $4,
                    password_hash = $5,
                    local_login_break_glass = $6,
                    invite_token_hash = NULL,
                    invite_expires_at = NULL,
                    updated_at = NOW()
                WHERE id = $1
                RETURNING *
                "#
            }
            (true, InviteColumnMutation::ExpireForReissue) => {
                r#"
                UPDATE users SET
                    email = $2,
                    name = $3,
                    status = $4,
                    password_hash = $5,
                    local_login_break_glass = $6,
                    invite_token_hash = NULL,
                    invite_expires_at = LEAST(COALESCE(invite_expires_at, NOW()), NOW()),
                    updated_at = NOW()
                WHERE id = $1
                RETURNING *
                "#
            }
            _ => {
                r#"
                UPDATE users SET
                    email = $2,
                    name = $3,
                    status = $4,
                    password_hash = $5,
                    local_login_break_glass = $6,
                    updated_at = NOW()
                WHERE id = $1
                RETURNING *
                "#
            }
        };

        let user = sqlx::query_as::<_, User>(update_sql)
        .bind(id)
        .bind(email)
        .bind(name)
        .bind(status)
        .bind(password_hash)
        .bind(break_glass)
        .fetch_one(&mut *conn)
        .await
        .map_err(|e| {
            // Check for unique constraint violation
            if let sqlx::Error::Database(ref db_err) = e {
                if db_err.constraint() == Some("users_email_key") {
                    return UserRepositoryError::EmailExists(email.clone());
                }
            }
            UserRepositoryError::DatabaseError(e)
        })?;

        if revoke {
            revoke_credentials_in(conn, id).await?;
        }
        if request.revoke_api_keys == Some(true) {
            sqlx::query("DELETE FROM api_keys WHERE created_by = $1")
                .bind(id)
                .execute(&mut *conn)
                .await?;
        }
        Ok(user)
    }

    /// Delete a user
    pub async fn delete_user(&self, id: Uuid) -> Result<(), UserRepositoryError> {
        let mut tx = self.pool.begin().await?;
        Self::delete_user_in(&mut tx, id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Delete a user within a caller-provided transaction.
    async fn delete_user_in(
        tx: &mut sqlx::PgConnection,
        id: Uuid,
    ) -> Result<(), UserRepositoryError> {
        // Serialize assignment with deletion before touching any dependent
        // rows. A concurrent approval insert takes a foreign-key key-share lock
        // on this row: it either commits before this lock (and is withdrawn
        // below) or waits until deletion commits and then fails its FK check.
        // Without the lock, an assignment could land after the withdrawal
        // statement and be converted to an open approval by ON DELETE SET NULL.
        let locked: Option<Uuid> =
            sqlx::query_scalar("SELECT id FROM users WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        if locked.is_none() {
            return Err(UserRepositoryError::NotFound(id));
        }

        // F-32: delete the user's API keys first. The api_keys.created_by FK is
        // ON DELETE SET NULL, which would orphan the keys (created_by => NULL)
        // and let them keep authenticating with the deleted user's permissions
        // (the owner-status check in validate_key can't fire on a NULL owner).
        // Removing them makes deletion a real revocation.
        sqlx::query("DELETE FROM api_keys WHERE created_by = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        // NAN-2098: an assigned playbook approval must not become an OPEN
        // approval when its reviewer is hard-deleted. The FK below is
        // intentionally ON DELETE SET NULL, so terminalize pending assignments
        // before deleting the user. Otherwise an API key (which has no human
        // assignee claim) could answer the now-NULL row despite the
        // human-only orphan-recovery rule.
        //
        // Keep this repository usable against minimal/auth-only schemas used by
        // tests and tooling, where the enterprise playbook tables may not exist.
        // The open edition has no playbook tables at all, so it compiles no
        // statement naming them.
        #[cfg(feature = "enterprise")]
        let approvals_exist: bool =
            sqlx::query_scalar("SELECT to_regclass('public.playbook_approvals') IS NOT NULL")
                .fetch_one(&mut *tx)
                .await?;
        #[cfg(feature = "enterprise")]
        if approvals_exist {
            sqlx::query(
                r#"UPDATE playbook_approvals
                      SET status = 'withdrawn',
                          response = COALESCE(
                              response,
                              'Assigned reviewer was deleted; resubmit for review'
                          ),
                          responded_at = NOW()
                    WHERE approver_id = $1
                      AND status = 'pending'"#,
            )
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }

        // NAN-5721: every user FK either cascades or is ON DELETE SET NULL
        // (migration 396). Should a future table add a bare `REFERENCES users`,
        // the delete fails with a foreign-key violation: report it as a
        // conflict naming the constraint instead of a generic database error.
        let result = sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(still_referenced_or_db_error)?;

        debug_assert_eq!(result.rows_affected(), 1);

        Ok(())
    }

    /// NAN-5027: apply a security-relevant action to ANOTHER principal only
    /// while the privilege-grant generation validated by
    /// `ensure_can_manage_principal` is still current. Every user, group, role
    /// and api-key change bumps that generation (migration 272), so a target
    /// promoted between the check and this write is refused
    /// ([`UserRepositoryError::GrantAuthorityChanged`] → 409), never mutated.
    pub async fn apply_principal_action_authorized(
        &self,
        id: Uuid,
        action: PrincipalAction,
        stamp: crate::auth::GrantAuthorityStamp,
    ) -> Result<(), UserRepositoryError> {
        let mut tx = self.pool.begin().await?;
        if !crate::auth::lock_and_verify_grant_authority(&mut tx, stamp).await? {
            return Err(UserRepositoryError::GrantAuthorityChanged);
        }
        // NAN-5707: disabling or deleting the last active administrator (by a
        // caller whose custom role covers Admin's permissions) is refused.
        let removes_admin = matches!(action, PrincipalAction::Delete | PrincipalAction::Disable)
            && Self::is_active_admin_in(&mut tx, id).await?;
        match action {
            PrincipalAction::Delete => Self::delete_user_in(&mut tx, id).await?,
            PrincipalAction::Disable | PrincipalAction::Enable | PrincipalAction::Unlock => {
                if matches!(action, PrincipalAction::Enable | PrincipalAction::Unlock) {
                    // NAN-6301: a pending-invite user must accept their invite
                    // link and set a password before becoming `active` —
                    // Enable/Unlock cannot bypass onboarding. Detached OIDC
                    // accounts (no invite metadata) are NOT blocked.
                    let target: Option<User> =
                        sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1 FOR UPDATE")
                            .bind(id)
                            .fetch_optional(&mut *tx)
                            .await?;
                    let Some(target) = target else {
                        return Err(UserRepositoryError::NotFound(id));
                    };
                    if target.is_invite_pending() {
                        return Err(UserRepositoryError::InviteMustBeAcceptedFirst);
                    }
                }
                let sql = match action {
                    PrincipalAction::Disable => {
                        "UPDATE users SET status = 'disabled', updated_at = NOW() WHERE id = $1"
                    }
                    PrincipalAction::Enable => {
                        "UPDATE users SET status = 'active', updated_at = NOW() WHERE id = $1"
                    }
                    _ => {
                        "UPDATE users SET status = 'active', locked_until = NULL, \
                         failed_login_attempts = 0, updated_at = NOW() WHERE id = $1"
                    }
                };
                let result = sqlx::query(sql).bind(id).execute(&mut *tx).await?;
                if result.rows_affected() == 0 {
                    return Err(UserRepositoryError::NotFound(id));
                }
                if action == PrincipalAction::Disable {
                    revoke_credentials_in(&mut tx, id).await?;
                }
                if action == PrincipalAction::Unlock {
                    // NAN-5149: also forget the sign-in throttle state for
                    // this email (every per-address lock and the account
                    // delay), in the same transaction.
                    let email: String =
                        sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
                            .bind(id)
                            .fetch_one(&mut *tx)
                            .await?;
                    crate::auth::login_throttle::clear_account_in(&mut *tx, &email).await?;
                }
            }
            PrincipalAction::ResetMfa => {
                let result = sqlx::query(
                    r#"
                    UPDATE users SET
                        mfa_enabled = FALSE,
                        totp_secret_encrypted = NULL,
                        totp_secret_nonce = NULL,
                        backup_codes_encrypted = NULL,
                        backup_codes_nonce = NULL,
                        mfa_setup_pending = FALSE,
                        last_totp_step = NULL,
                        updated_at = NOW()
                    WHERE id = $1
                    "#,
                )
                .bind(id)
                .execute(&mut *tx)
                .await?;
                if result.rows_affected() == 0 {
                    return Err(UserRepositoryError::NotFound(id));
                }
                revoke_credentials_in(&mut tx, id).await?;
            }
        }
        if removes_admin {
            Self::ensure_an_admin_remains_in(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Reset failed login attempts (on successful login)
    pub async fn reset_failed_attempts(&self, id: Uuid) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                failed_login_attempts = 0,
                locked_until = NULL,
                last_login_at = NOW(),
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(id));
        }

        Ok(())
    }

    /// Unlock a user account
    pub async fn unlock_user(&self, id: Uuid) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                status = 'active',
                locked_until = NULL,
                failed_login_attempts = 0,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(id));
        }

        Ok(())
    }

    /// Check if a user account is locked
    pub async fn is_locked(&self, id: Uuid) -> Result<bool, UserRepositoryError> {
        let user = self.get_user_by_id(id).await?;

        if user.status == "locked" {
            // Check if lock has expired
            if let Some(locked_until) = user.locked_until {
                if locked_until > Utc::now() {
                    return Ok(true);
                }
                // Lock expired, auto-unlock
                self.unlock_user(id).await?;
            }
        }

        Ok(false)
    }

    /// Set password reset token
    /// Requirements: 1.7
    ///
    /// NAN-5048: only the SHA-256 digest (`hash_token`) is stored, exactly like
    /// refresh tokens, so a reader of the `users` table (SQL read primitive,
    /// leaked backup) cannot redeem a pending reset. Callers pass the plaintext.
    pub async fn set_password_reset_token(
        &self,
        id: Uuid,
        token: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                password_reset_token = $2,
                password_reset_expires = $3,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(id)
        .bind(crate::auth::service::hash_token(token))
        .bind(expires_at)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(id));
        }

        Ok(())
    }

    /// Get user by password reset token
    pub async fn get_user_by_reset_token(&self, token: &str) -> Result<User, UserRepositoryError> {
        // NAN-5048: look up by digest; a stored value can never be replayed.
        let user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE password_reset_token = $1")
            .bind(crate::auth::service::hash_token(token))
            .fetch_optional(&self.pool)
            .await?
            .ok_or(UserRepositoryError::InvalidResetToken)?;

        // Check if token has expired
        if let Some(expires) = user.password_reset_expires {
            if expires < Utc::now() {
                return Err(UserRepositoryError::ResetTokenExpired);
            }
        } else {
            return Err(UserRepositoryError::InvalidResetToken);
        }

        Ok(user)
    }

    /// Update user password
    pub async fn update_password(
        &self,
        id: Uuid,
        new_password: &str,
    ) -> Result<(), UserRepositoryError> {
        let password_hash = validate_and_hash_password(new_password).await?;

        // F-32 / NAN-5014: the hash write and the revocation commit together,
        // so no refresh can slip in between and mint a post-change token.
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            r#"
            UPDATE users SET
                password_hash = $2,
                password_reset_token = NULL,
                password_reset_expires = NULL,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(id)
        .bind(password_hash)
        .execute(&mut *tx)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(id));
        }

        revoke_credentials_in(&mut tx, id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Set user groups (replaces existing group memberships)
    pub async fn set_user_groups(
        &self,
        user_id: Uuid,
        group_ids: &[Uuid],
    ) -> Result<(), UserRepositoryError> {
        // Verify user exists
        self.get_user_by_id(user_id).await?;

        // Replace atomically so a bad group_id (FK violation) cannot leave the
        // user with their prior non-Everyone memberships already deleted
        // (NAN-2121 partial-mutation hardening).
        let mut tx = self.pool.begin().await?;
        Self::replace_user_groups_in(&mut tx, user_id, group_ids).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Replace memberships under an authoritative privilege-grant generation.
    pub async fn set_user_groups_authorized(
        &self,
        user_id: Uuid,
        group_ids: &[Uuid],
        stamp: crate::auth::GrantAuthorityStamp,
        actor_user_id: Uuid,
    ) -> Result<(), UserRepositoryError> {
        let mut tx = self.pool.begin().await?;
        if !crate::auth::lock_and_verify_grant_authority(&mut tx, stamp).await? {
            return Err(UserRepositoryError::GrantAuthorityChanged);
        }
        let exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
        if !exists {
            return Err(UserRepositoryError::NotFound(user_id));
        }
        let was_admin = Self::is_active_admin_in(&mut tx, user_id).await?;
        Self::replace_user_groups_in(&mut tx, user_id, group_ids).await?;
        Self::ensure_admin_retained_in(&mut tx, user_id, actor_user_id, was_admin).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Replace a user's non-Everyone group memberships within a caller-provided
    /// transaction. Everyone (built-in) is deliberately preserved (`group_id !=
    /// EVERYONE_ID`), so every user always retains baseline membership. Shared by
    /// `set_user_groups`, `update_user_with_groups` and the first-admin claim
    /// so they stay in lock-step.
    pub(crate) async fn replace_user_groups_in(
        conn: &mut sqlx::PgConnection,
        user_id: Uuid,
        group_ids: &[Uuid],
    ) -> Result<(), UserRepositoryError> {
        // Remove existing group memberships (except Everyone)
        sqlx::query("DELETE FROM user_groups WHERE user_id = $1 AND group_id != $2")
            .bind(user_id)
            .bind(builtin_groups::EVERYONE_ID)
            .execute(&mut *conn)
            .await?;

        // Add new group memberships
        for group_id in group_ids {
            sqlx::query(
                "INSERT INTO user_groups (user_id, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"
            )
            .bind(user_id)
            .bind(group_id)
            .execute(&mut *conn)
            .await?;
        }

        Ok(())
    }

    /// Count total users
    pub async fn count_users(&self) -> Result<i64, UserRepositoryError> {
        let count =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE status != 'system'")
                .fetch_one(&self.pool)
                .await?;
        Ok(count)
    }

    /// Check if any human users exist (for first-run setup)
    /// Excludes system service accounts (status = 'system')
    pub async fn has_users(&self) -> Result<bool, UserRepositoryError> {
        let count =
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM users WHERE status != 'system'")
                .fetch_one(&self.pool)
                .await?;
        Ok(count > 0)
    }

    /// Disable a user account.
    ///
    /// F-32: also stamps `tokens_valid_from = NOW()` in the SAME update so every
    /// already-issued (still-unexpired) access token is invalidated atomically
    /// with the status flip — the auth middleware rejects any token whose `iat`
    /// predates this watermark. Flipping `status` alone left outstanding JWTs
    /// working until natural expiry (default 900s).
    pub async fn disable_user(&self, id: Uuid) -> Result<(), UserRepositoryError> {
        let mut tx = self.pool.begin().await?;
        let result = sqlx::query(
            "UPDATE users SET status = 'disabled', updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(id));
        }

        // NAN-5014: watermark + session delete in the SAME transaction (was a
        // best-effort second call from the handler).
        revoke_credentials_in(&mut tx, id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// F-32: stamp the forced-revocation watermark (`tokens_valid_from = NOW()`)
    /// for a user without changing their status. Called on password change so a
    /// still-`active` user's previously-issued access tokens stop working
    /// immediately (the refresh path + session delete already handle refresh
    /// tokens; this closes the access-token hole).
    pub async fn stamp_tokens_valid_from(&self, id: Uuid) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            "UPDATE users SET tokens_valid_from = NOW(), updated_at = NOW() WHERE id = $1",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(id));
        }

        Ok(())
    }

    /// Enable a user account
    pub async fn enable_user(&self, id: Uuid) -> Result<(), UserRepositoryError> {
        let mut tx = self.pool.begin().await?;
        let target: Option<User> =
            sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(target) = target else {
            return Err(UserRepositoryError::NotFound(id));
        };
        if target.is_invite_pending() {
            return Err(UserRepositoryError::InviteMustBeAcceptedFirst);
        }
        sqlx::query("UPDATE users SET status = 'active', updated_at = NOW() WHERE id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Get user preferences
    pub async fn get_preferences(&self, id: Uuid) -> Result<UserPreferences, UserRepositoryError> {
        let user = self.get_user_by_id(id).await?;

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

        let search_hub_style = user
            .search_hub_style
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(SearchHubStyle::Popover);

        let landing_page = user
            .landing_page
            .as_deref()
            .and_then(|s| s.parse().ok())
            .unwrap_or(LandingPage::Home);

        Ok(UserPreferences {
            preferred_query_mode,
            default_time_range,
            search_hub_style,
            landing_page,
        })
    }

    /// Update user preferences
    pub async fn update_preferences(
        &self,
        id: Uuid,
        query_mode: Option<QueryMode>,
        time_range: Option<TimeRangePreset>,
        hub_style: Option<SearchHubStyle>,
        landing_page: Option<LandingPage>,
    ) -> Result<UserPreferences, UserRepositoryError> {
        if let Some(mode) = query_mode {
            let result = sqlx::query(
                "UPDATE users SET preferred_query_mode = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(id)
            .bind(mode.to_string())
            .execute(&self.pool)
            .await?;

            if result.rows_affected() == 0 {
                return Err(UserRepositoryError::NotFound(id));
            }
        }

        if let Some(range) = time_range {
            let result = sqlx::query(
                "UPDATE users SET default_time_range = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(id)
            .bind(range.to_string())
            .execute(&self.pool)
            .await?;

            if result.rows_affected() == 0 {
                return Err(UserRepositoryError::NotFound(id));
            }
        }

        if let Some(style) = hub_style {
            let result = sqlx::query(
                "UPDATE users SET search_hub_style = $2, updated_at = NOW() WHERE id = $1",
            )
            .bind(id)
            .bind(style.to_string())
            .execute(&self.pool)
            .await?;

            if result.rows_affected() == 0 {
                return Err(UserRepositoryError::NotFound(id));
            }
        }

        if let Some(page) = landing_page {
            let result =
                sqlx::query("UPDATE users SET landing_page = $2, updated_at = NOW() WHERE id = $1")
                    .bind(id)
                    .bind(page.to_string())
                    .execute(&self.pool)
                    .await?;

            if result.rows_affected() == 0 {
                return Err(UserRepositoryError::NotFound(id));
            }
        }

        self.get_preferences(id).await
    }

    // === MFA Methods ===

    /// Enable MFA for a user (stores encrypted TOTP secret and backup codes)
    pub async fn enable_mfa(
        &self,
        user_id: Uuid,
        totp_encrypted: &[u8],
        totp_nonce: &str,
        backup_encrypted: &[u8],
        backup_nonce: &str,
    ) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                mfa_enabled = TRUE,
                totp_secret_encrypted = $2,
                totp_secret_nonce = $3,
                backup_codes_encrypted = $4,
                backup_codes_nonce = $5,
                mfa_setup_pending = FALSE,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .bind(totp_encrypted)
        .bind(totp_nonce)
        .bind(backup_encrypted)
        .bind(backup_nonce)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(user_id));
        }
        Ok(())
    }

    /// Atomically activate MFA for a pending setup while recording the
    /// confirmed TOTP time step (`last_totp_step`) so the setup verification
    /// code cannot be replayed during subsequent login within the 90s skew
    /// window (or under concurrent verify-setup requests).
    ///
    /// Returns `Ok(true)` if MFA was activated and the step advanced, or
    /// `Ok(false)` if MFA was already enabled, no pending setup existed, or
    /// `totp_step` was already consumed.
    pub async fn enable_mfa_with_step(
        &self,
        user_id: Uuid,
        totp_encrypted: &[u8],
        totp_nonce: &str,
        backup_encrypted: &[u8],
        backup_nonce: &str,
        totp_step: i64,
    ) -> Result<bool, UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                mfa_enabled = TRUE,
                totp_secret_encrypted = $2,
                totp_secret_nonce = $3,
                backup_codes_encrypted = $4,
                backup_codes_nonce = $5,
                mfa_setup_pending = FALSE,
                last_totp_step = $6,
                updated_at = NOW()
            WHERE id = $1
              AND mfa_enabled = FALSE
              AND mfa_setup_pending = TRUE
              AND (last_totp_step IS NULL OR last_totp_step < $6)
            "#,
        )
        .bind(user_id)
        .bind(totp_encrypted)
        .bind(totp_nonce)
        .bind(backup_encrypted)
        .bind(backup_nonce)
        .bind(totp_step)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    /// Atomically advance `users.last_totp_step` to `totp_step` iff it strictly
    /// exceeds the previously consumed step (`last_totp_step IS NULL OR last_totp_step < $1`).
    ///
    /// Returns `Ok(true)` if the step was fresh and recorded, or `Ok(false)` on
    /// replay (same/older step or lost concurrent race).
    pub async fn consume_totp_step(
        &self,
        user_id: Uuid,
        totp_step: i64,
    ) -> Result<bool, UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users
               SET last_totp_step = $1,
                   updated_at = NOW()
             WHERE id = $2
               AND (last_totp_step IS NULL OR last_totp_step < $1)
            "#,
        )
        .bind(totp_step)
        .bind(user_id)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    /// Store a pending TOTP secret before MFA is activated (setup phase).
    /// Sets `mfa_setup_pending = TRUE` atomically and guards `mfa_enabled = FALSE`
    /// so a concurrent setup request can never overwrite an already-enabled TOTP
    /// secret or clear its `last_totp_step` replay watermark.
    pub async fn store_pending_totp_secret(
        &self,
        user_id: Uuid,
        totp_encrypted: &[u8],
        totp_nonce: &str,
    ) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                totp_secret_encrypted = $2,
                totp_secret_nonce = $3,
                mfa_setup_pending = TRUE,
                last_totp_step = NULL,
                updated_at = NOW()
            WHERE id = $1
              AND mfa_enabled = FALSE
            "#,
        )
        .bind(user_id)
        .bind(totp_encrypted)
        .bind(totp_nonce)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            let exists: Option<bool> =
                sqlx::query_scalar("SELECT mfa_enabled FROM users WHERE id = $1")
                    .bind(user_id)
                    .fetch_optional(&self.pool)
                    .await?;
            return match exists {
                Some(true) => Err(UserRepositoryError::MfaAlreadyEnabled),
                _ => Err(UserRepositoryError::NotFound(user_id)),
            };
        }
        Ok(())
    }

    /// Disable MFA for a user (clears all MFA fields)
    pub async fn disable_mfa(&self, user_id: Uuid) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                mfa_enabled = FALSE,
                totp_secret_encrypted = NULL,
                totp_secret_nonce = NULL,
                backup_codes_encrypted = NULL,
                backup_codes_nonce = NULL,
                mfa_setup_pending = FALSE,
                last_totp_step = NULL,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(user_id));
        }
        Ok(())
    }

    /// The user's forced-revocation watermark (`tokens_valid_from`), if any.
    pub async fn tokens_valid_from(
        &self,
        user_id: Uuid,
    ) -> Result<Option<DateTime<Utc>>, UserRepositoryError> {
        Ok(sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
            "SELECT tokens_valid_from FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?
        .flatten())
    }

    /// Set MFA setup pending flag (for admin-enforced enrollment)
    pub async fn set_mfa_setup_pending(
        &self,
        user_id: Uuid,
        pending: bool,
    ) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            "UPDATE users SET mfa_setup_pending = $2, updated_at = NOW() WHERE id = $1",
        )
        .bind(user_id)
        .bind(pending)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(user_id));
        }
        Ok(())
    }

    /// Update backup codes (after regeneration)
    pub async fn update_backup_codes(
        &self,
        user_id: Uuid,
        backup_encrypted: &[u8],
        backup_nonce: &str,
    ) -> Result<(), UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                backup_codes_encrypted = $2,
                backup_codes_nonce = $3,
                updated_at = NOW()
            WHERE id = $1
            "#,
        )
        .bind(user_id)
        .bind(backup_encrypted)
        .bind(backup_nonce)
        .execute(&self.pool)
        .await?;

        if result.rows_affected() == 0 {
            return Err(UserRepositoryError::NotFound(user_id));
        }
        Ok(())
    }

    /// Atomically replace encrypted backup codes using compare-and-swap on the
    /// previously observed ciphertext and nonce so concurrent MFA logins cannot
    /// spend the same single-use backup code twice.
    pub async fn consume_backup_codes_cas(
        &self,
        user_id: Uuid,
        expected_encrypted: &[u8],
        expected_nonce: &str,
        new_encrypted: &[u8],
        new_nonce: &str,
    ) -> Result<bool, UserRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE users SET
                backup_codes_encrypted = $4,
                backup_codes_nonce = $5,
                updated_at = NOW()
            WHERE id = $1
              AND backup_codes_encrypted = $2
              AND backup_codes_nonce = $3
            "#,
        )
        .bind(user_id)
        .bind(expected_encrypted)
        .bind(expected_nonce)
        .bind(new_encrypted)
        .bind(new_nonce)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() == 1)
    }

    /// Check if MFA is required globally
    pub async fn is_mfa_required_globally(&self) -> Result<bool, UserRepositoryError> {
        let result: Option<(bool,)> =
            sqlx::query_as("SELECT mfa_required FROM system_settings WHERE id = 'default'")
                .fetch_optional(&self.pool)
                .await?;

        Ok(result.map(|r| r.0).unwrap_or(false))
    }

    /// Set global MFA requirement
    pub async fn set_mfa_required_globally(
        &self,
        required: bool,
    ) -> Result<(), UserRepositoryError> {
        sqlx::query("UPDATE system_settings SET mfa_required = $1 WHERE id = 'default'")
            .bind(required)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod password_policy_tests {
    use super::*;
    use crate::auth::password::MAX_PASSWORD_BYTES;

    #[test]
    fn admin_set_password_must_meet_complexity() {
        // The exact bypass that existed before: a one-character admin-set
        // password reached bcrypt unvalidated.
        for weak in ["x", "short", "alllowercase1!", "NoSpecials12345", "NoDigits-Here!"] {
            assert!(
                matches!(
                    reject_noncompliant_password(weak),
                    Err(UserRepositoryError::PasswordRequirementsNotMet(_))
                ),
                "{weak:?} must be rejected"
            );
        }
    }

    #[test]
    fn admin_set_password_respects_the_max_byte_cap() {
        let oversized = format!("Aa1!{}", "x".repeat(MAX_PASSWORD_BYTES));
        assert!(matches!(
            reject_noncompliant_password(&oversized),
            Err(UserRepositoryError::PasswordRequirementsNotMet(_))
        ));
    }

    #[test]
    fn compliant_password_is_accepted() {
        assert!(reject_noncompliant_password("Strong-Passphrase-2361!").is_ok());
    }

    /// Guard against a future call site re-introducing the bypass by hashing
    /// directly. `hash_password` must be invoked exactly once in this module —
    /// inside `validate_and_hash_password`, after validation.
    #[test]
    fn hashing_only_happens_behind_validation() {
        let source = include_str!("users.rs");
        // Assembled at runtime so this assertion does not match itself.
        let needle = format!("{}_password(&pwd)", "hash");
        let invocations = source.matches(needle.as_str()).count();
        assert_eq!(
            invocations, 1,
            "every password write must go through validate_and_hash_password"
        );
    }

    fn sample_user() -> User {
        let now = Utc::now();
        User {
            id: Uuid::new_v4(),
            email: "alice@example.com".to_string(),
            name: "Alice".to_string(),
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

    /// NAN-6301 P1-2: pending-invite activation guard blocks pending/expired
    /// invites when no password is set, but NEVER falsely blocks detached OIDC
    /// accounts (`password_hash = None, oidc_provider_id = None, invite_* = None`).
    #[test]
    fn pending_invite_activation_guard_allows_detached_oidc_accounts() {
        let now = Utc::now();

        let mut pending = sample_user();
        pending.invite_token_hash = Some("a".repeat(64));
        pending.invite_expires_at = Some(now + chrono::Duration::hours(48));
        assert!(requires_invite_acceptance_before_activation(&pending, None));
        assert!(!requires_invite_acceptance_before_activation(
            &pending,
            Some("$2b$12$hash")
        ));

        // Revoked-on-email-edit pending invite (`invite_token_hash = None, invite_expires_at = Some(now)`)
        let mut email_edited_pending = sample_user();
        email_edited_pending.invite_expires_at = Some(now);
        assert!(email_edited_pending.is_invite_pending());
        assert!(email_edited_pending.is_invite_expired(now));
        assert!(requires_invite_acceptance_before_activation(
            &email_edited_pending,
            None
        ));

        // Detached OIDC account (oidc_provider_id = None, password_hash = None, invite_* = None)
        let detached_oidc = sample_user();
        assert!(!detached_oidc.is_invite_pending());
        assert!(!requires_invite_acceptance_before_activation(
            &detached_oidc,
            None
        ));
    }

    /// NAN-6301 P1-2: editing email on a pending invite transitions to
    /// `ExpireForReissue` (revoking old token while keeping `Invite expired`
    /// for 1-click regeneration); password/disable clears both; name-only leaves intact.
    #[test]
    fn plan_invite_column_mutation_transitions() {
        let now = Utc::now();
        let mut pending = sample_user();
        pending.invite_token_hash = Some("a".repeat(64));
        pending.invite_expires_at = Some(now + chrono::Duration::hours(48));

        let empty_req = UpdateUserRequest {
            name: None,
            email: None,
            password: None,
            status: None,
            group_ids: None,
            revoke_api_keys: None,
            local_login_break_glass: None,
        };

        // Name-only edit preserves active invite token.
        let name_edit = UpdateUserRequest {
            name: Some("Alice Renamed".to_string()),
            ..empty_req.clone()
        };
        assert_eq!(
            plan_invite_column_mutation(&pending, &name_edit, &pending.email),
            InviteColumnMutation::Unchanged
        );

        // Email-typo edit AND case-only email edit revoke token hash and mark
        // expired for 1-click reissue (staying in lockstep with `revoke`).
        let email_edit = UpdateUserRequest {
            email: Some("alice.fixed@example.com".to_string()),
            ..empty_req.clone()
        };
        assert_eq!(
            plan_invite_column_mutation(&pending, &email_edit, "alice.fixed@example.com"),
            InviteColumnMutation::ExpireForReissue
        );

        let case_only_email_edit = UpdateUserRequest {
            email: Some("ALICE@EXAMPLE.COM".to_string()),
            ..empty_req.clone()
        };
        assert_eq!(
            plan_invite_column_mutation(&pending, &case_only_email_edit, "ALICE@EXAMPLE.COM"),
            InviteColumnMutation::ExpireForReissue
        );

        // Explicitly disabling a pending invite without setting a password MUST
        // also use `ExpireForReissue` (never clearing `invite_expires_at` to NULL)
        // so a follow-up `enable`/`unlock`/`PUT {status:active}` stays blocked.
        let disable_edit = UpdateUserRequest {
            status: Some("disabled".to_string()),
            ..empty_req.clone()
        };
        assert_eq!(
            plan_invite_column_mutation(&pending, &disable_edit, &pending.email),
            InviteColumnMutation::ExpireForReissue
        );

        // Setting a password on a pending invite clears both invite columns.
        let pw_edit = UpdateUserRequest {
            password: Some("Strong-Pass-123!".to_string()),
            ..empty_req.clone()
        };
        assert_eq!(
            plan_invite_column_mutation(&pending, &pw_edit, &pending.email),
            InviteColumnMutation::Clear
        );

        // Disabling a non-pending (already active) user clears both columns.
        let mut active_user = sample_user();
        active_user.status = "active".to_string();
        active_user.password_hash = Some("$2b$12$hash".to_string());
        assert_eq!(
            plan_invite_column_mutation(&active_user, &disable_edit, &active_user.email),
            InviteColumnMutation::Clear
        );
    }

    /// NAN-6301 P1-R2: `revoke_credentials_in` (used by `POST /disable`,
    /// `PUT {email}`, etc.) revokes `invite_token_hash` while clamping
    /// `invite_expires_at <= NOW()` on pending-invite rows so a 2-step
    /// `disable -> enable` (or case-only email edit -> enable) can NEVER
    /// bypass `invite_must_be_accepted_first`, while detached OIDC accounts
    /// remain completely untouched and re-enableable.
    #[test]
    fn revoke_credentials_blocks_two_step_passwordless_activation_bypass() {
        let now = Utc::now();

        // 1. Active pending invite disabled via `POST /api/users/{id}/disable`
        let mut pending = sample_user();
        pending.invite_token_hash = Some("a".repeat(64));
        pending.invite_expires_at = Some(now + chrono::Duration::hours(48));

        apply_revoke_invite_transition(&mut pending, now);
        assert!(
            pending.invite_token_hash.is_none(),
            "old invite token hash must be immediately revoked"
        );
        assert!(
            pending.invite_expires_at.is_some_and(|exp| exp <= now),
            "invite_expires_at must be clamped <= now, never NULL"
        );
        assert!(pending.is_invite_pending());
        assert!(pending.is_invite_expired(now));
        assert!(
            requires_invite_acceptance_before_activation(&pending, None),
            "subsequent enable/unlock/PUT active MUST remain refused with invite_must_be_accepted_first"
        );

        // 2. Already-expired pending invite retains its earlier expiry timestamp
        let past = now - chrono::Duration::hours(5);
        let mut already_expired = sample_user();
        already_expired.invite_token_hash = Some("b".repeat(64));
        already_expired.invite_expires_at = Some(past);
        apply_revoke_invite_transition(&mut already_expired, now);
        assert_eq!(already_expired.invite_expires_at, Some(past));
        assert!(already_expired.is_invite_pending());
        assert!(already_expired.is_invite_expired(now));

        // 3. Detached OIDC account (both invite columns already NULL) stays untouched & re-enableable
        let mut detached_oidc = sample_user();
        apply_revoke_invite_transition(&mut detached_oidc, now);
        assert!(detached_oidc.invite_token_hash.is_none());
        assert!(detached_oidc.invite_expires_at.is_none());
        assert!(!detached_oidc.is_invite_pending());
        assert!(!requires_invite_acceptance_before_activation(
            &detached_oidc,
            None
        ));

        // 4. User with a password has both invite columns cleared cleanly
        let mut with_password = sample_user();
        with_password.password_hash = Some("$2b$12$hash".to_string());
        with_password.invite_expires_at = Some(now);
        apply_revoke_invite_transition(&mut with_password, now);
        assert!(with_password.invite_token_hash.is_none());
        assert!(with_password.invite_expires_at.is_none());
    }

    #[test]
    fn sanitize_accept_invite_name_rejects_control_chars_and_oversized() {
        assert_eq!(sanitize_accept_invite_name(None).unwrap(), None);
        assert_eq!(sanitize_accept_invite_name(Some("   ")).unwrap(), None);
        assert_eq!(
            sanitize_accept_invite_name(Some("  Alice Analyst  ")).unwrap(),
            Some("Alice Analyst".to_string())
        );
        assert!(matches!(
            sanitize_accept_invite_name(Some("Alice\0Bob")),
            Err(UserRepositoryError::InvalidDisplayName(_))
        ));
        assert!(matches!(
            sanitize_accept_invite_name(Some("Alice\nBob")),
            Err(UserRepositoryError::InvalidDisplayName(_))
        ));
        let too_long = "a".repeat(256);
        assert!(matches!(
            sanitize_accept_invite_name(Some(&too_long)),
            Err(UserRepositoryError::InvalidDisplayName(_))
        ));
    }
}
