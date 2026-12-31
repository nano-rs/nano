// SPDX-License-Identifier: AGPL-3.0-or-later

//! Session repository for CRUD operations
//!
//! Requirements: 7.1, 7.4, 7.5, 7.6

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use crate::auth::types::Session;

#[derive(Error, Debug)]
pub enum SessionRepositoryError {
    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("Session not found: {0}")]
    NotFound(Uuid),
    #[error("Session not found by token")]
    NotFoundByToken,
    #[error("Session expired")]
    SessionExpired,
}

/// Repository for session operations
#[derive(Clone)]
pub struct SessionRepository {
    pool: PgPool,
}

impl SessionRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create a new session
    /// Requirements: 7.1
    pub async fn create_session(
        &self,
        user_id: Uuid,
        refresh_token_hash: &str,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<Session, SessionRepositoryError> {
        let session = sqlx::query_as::<_, Session>(
            r#"
            INSERT INTO sessions (user_id, refresh_token_hash, ip_address, user_agent, expires_at)
            VALUES ($1, $2, $3, $4, $5)
            RETURNING *
            "#,
        )
        .bind(user_id)
        .bind(refresh_token_hash)
        .bind(ip_address)
        .bind(user_agent)
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await?;

        Ok(session)
    }

    /// NAN-5973: create a session with a caller-chosen id, so its first
    /// refresh token can carry the session id (`sid`) before the row exists.
    pub async fn create_session_with_id(
        &self,
        id: Uuid,
        user_id: Uuid,
        refresh_token_hash: &str,
        ip_address: Option<&str>,
        user_agent: Option<&str>,
        expires_at: DateTime<Utc>,
    ) -> Result<Session, SessionRepositoryError> {
        Ok(sqlx::query_as::<_, Session>(
            r#"
            INSERT INTO sessions (id, user_id, refresh_token_hash, ip_address, user_agent, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(user_id)
        .bind(refresh_token_hash)
        .bind(ip_address)
        .bind(user_agent)
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await?)
    }

    /// Get a session by its refresh token hash
    pub async fn get_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<Session, SessionRepositoryError> {
        let session =
            sqlx::query_as::<_, Session>("SELECT * FROM sessions WHERE refresh_token_hash = $1")
                .bind(token_hash)
                .fetch_optional(&self.pool)
                .await?
                .ok_or(SessionRepositoryError::NotFoundByToken)?;

        // Check if session has expired
        if session.expires_at < Utc::now() {
            // Delete the expired session
            self.delete_session(session.id).await?;
            return Err(SessionRepositoryError::SessionExpired);
        }

        Ok(session)
    }

    /// Get a session by ID
    pub async fn get_session_by_id(&self, id: Uuid) -> Result<Session, SessionRepositoryError> {
        sqlx::query_as::<_, Session>("SELECT * FROM sessions WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(SessionRepositoryError::NotFound(id))
    }

    /// Get all sessions for a user
    /// Requirements: 7.4
    pub async fn get_user_sessions(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<Session>, SessionRepositoryError> {
        let sessions = sqlx::query_as::<_, Session>(
            r#"
            SELECT * FROM sessions
            WHERE user_id = $1 AND expires_at > NOW()
            ORDER BY last_used_at DESC
            "#,
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(sessions)
    }

    /// Get all active sessions (admin view), or only those of the accounts `among`
    pub async fn get_all_sessions(
        &self,
        limit: i64,
        offset: i64,
        among: Option<&[Uuid]>,
    ) -> Result<Vec<Session>, SessionRepositoryError> {
        let sessions = sqlx::query_as::<_, Session>(
            r#"
            SELECT * FROM sessions
            WHERE expires_at > NOW() AND ($3::uuid[] IS NULL OR user_id = ANY($3))
            ORDER BY last_used_at DESC
            LIMIT $1 OFFSET $2
            "#,
        )
        .bind(limit)
        .bind(offset)
        .bind(among)
        .fetch_all(&self.pool)
        .await?;

        Ok(sessions)
    }

    /// Delete a session (logout or admin termination)
    /// Requirements: 7.5
    pub async fn delete_session(&self, id: Uuid) -> Result<(), SessionRepositoryError> {
        let result = sqlx::query("DELETE FROM sessions WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(SessionRepositoryError::NotFound(id));
        }

        Ok(())
    }

    /// Delete a session by token hash
    pub async fn delete_session_by_token_hash(
        &self,
        token_hash: &str,
    ) -> Result<(), SessionRepositoryError> {
        let result = sqlx::query("DELETE FROM sessions WHERE refresh_token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(SessionRepositoryError::NotFoundByToken);
        }

        Ok(())
    }

    /// Delete one of `user_id`'s sessions by id (NAN-5573 single-session
    /// logout). The `user_id` predicate scopes the delete to the caller, so a
    /// session id alone can never end another user's session. Returns whether
    /// a row was deleted.
    pub async fn delete_user_session(
        &self,
        user_id: Uuid,
        id: Uuid,
    ) -> Result<bool, SessionRepositoryError> {
        let result = sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Delete one of `user_id`'s sessions by refresh-token hash (NAN-5573
    /// logout fallback for access tokens minted without a `sid` claim).
    ///
    /// Matches the session's current OR immediately previous refresh token,
    /// so a token that was already rotated (a second tab, or a thief who
    /// refreshed first) still ends the whole session it belongs to: the row
    /// is the refresh-token family. Returns the ended session's id.
    pub async fn delete_user_session_by_token_hash(
        &self,
        user_id: Uuid,
        token_hash: &str,
    ) -> Result<Option<Uuid>, SessionRepositoryError> {
        Ok(sqlx::query_scalar(
            "DELETE FROM sessions WHERE user_id = $2 \
             AND (refresh_token_hash = $1 OR previous_refresh_token_hash = $1) \
             RETURNING id",
        )
        .bind(token_hash)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Delete all sessions for a user (force logout from all devices)
    pub async fn delete_user_sessions(&self, user_id: Uuid) -> Result<u64, SessionRepositoryError> {
        let result = sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await?;

        Ok(result.rows_affected())
    }

    /// NAN-5014: revoke every session AND outstanding access token of
    /// `user_id` (stamps `tokens_valid_from` via the shared F-32 primitive).
    /// Returns the number of sessions deleted.
    pub async fn revoke_user_credentials(&self, user_id: Uuid) -> Result<u64, SessionRepositoryError> {
        let mut tx = self.pool.begin().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await?;
        crate::auth::repository::revoke_credentials_in(&mut tx, user_id).await?;
        tx.commit().await?;
        Ok(count as u64)
    }

    /// M6: Delete oldest sessions for a user, keeping the most recent ones
    pub async fn delete_oldest_user_sessions(
        &self,
        user_id: Uuid,
        count: i64,
    ) -> Result<u64, SessionRepositoryError> {
        let result = sqlx::query(
            "DELETE FROM sessions WHERE id IN (
                SELECT id FROM sessions WHERE user_id = $1
                ORDER BY last_used_at ASC LIMIT $2
            )",
        )
        .bind(user_id)
        .bind(count)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Update last used timestamp for a session
    pub async fn update_last_used(&self, id: Uuid) -> Result<(), SessionRepositoryError> {
        let result = sqlx::query("UPDATE sessions SET last_used_at = NOW() WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;

        if result.rows_affected() == 0 {
            return Err(SessionRepositoryError::NotFound(id));
        }

        Ok(())
    }

    /// Atomically rotate a session's refresh token (single-use rotation).
    ///
    /// The UPDATE is a compare-and-swap: it only matches when the session
    /// still holds `current_token_hash`. Concurrent refreshes that read the
    /// same session race here — exactly one wins, and the losers (or any
    /// replay of an already-rotated token) match 0 rows and get
    /// `NotFoundByToken`, which the handler surfaces as 401. Without the
    /// `refresh_token_hash` predicate every concurrent request would succeed,
    /// minting multiple valid token pairs from a single-use token (NAN-1391).
    pub async fn rotate_refresh_token(
        &self,
        id: Uuid,
        current_token_hash: &str,
        new_token_hash: &str,
        new_expires_at: DateTime<Utc>,
    ) -> Result<Session, SessionRepositoryError> {
        let session = sqlx::query_as::<_, Session>(
            r#"
            UPDATE sessions SET
                refresh_token_hash = $3,
                expires_at = $4,
                last_used_at = NOW(),
                previous_refresh_token_hash = $2,
                rotated_at = clock_timestamp()
            WHERE id = $1 AND refresh_token_hash = $2
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(current_token_hash)
        .bind(new_token_hash)
        .bind(new_expires_at)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(SessionRepositoryError::NotFoundByToken)?;

        Ok(session)
    }

    /// NAN-2453 / NAN-5973: the live session whose IMMEDIATELY PREVIOUS
    /// refresh token hash is `token_hash`, plus whether that rotation happened
    /// less than `grace_secs` ago (database clock, the same clock that stamped
    /// `rotated_at`). Inside the window the caller replays the session's
    /// current token (reuse interval); outside it the presentation is reuse
    /// and the caller revokes the session.
    pub async fn find_session_by_previous_token_hash(
        &self,
        token_hash: &str,
        grace_secs: i64,
    ) -> Result<Option<(Session, bool)>, SessionRepositoryError> {
        use sqlx::{FromRow, Row};
        let row = sqlx::query(
            "SELECT *, (rotated_at > clock_timestamp() - make_interval(secs => $2::double precision)) \
                 AS in_refresh_grace \
             FROM sessions WHERE previous_refresh_token_hash = $1 AND expires_at > NOW()",
        )
        .bind(token_hash)
        .bind(grace_secs as f64)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let in_grace: Option<bool> = row.try_get("in_refresh_grace")?;
        Ok(Some((Session::from_row(&row)?, in_grace.unwrap_or(false))))
    }

    /// NAN-5973: revoke a whole refresh-token family (the session row, which
    /// holds the current and previous token hashes) after refresh-token reuse
    /// was detected. Scoped to `user_id` so a token can only ever revoke its
    /// own owner's session. Returns whether a session was deleted.
    pub async fn revoke_session_family(
        &self,
        id: Uuid,
        user_id: Uuid,
    ) -> Result<bool, SessionRepositoryError> {
        let result = sqlx::query("DELETE FROM sessions WHERE id = $1 AND user_id = $2")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Cleanup expired sessions
    /// Requirements: 7.6
    pub async fn cleanup_expired_sessions(&self) -> Result<u64, SessionRepositoryError> {
        let result = sqlx::query("DELETE FROM sessions WHERE expires_at < NOW()")
            .execute(&self.pool)
            .await?;

        Ok(result.rows_affected())
    }

    /// Count active sessions for a user
    pub async fn count_user_sessions(&self, user_id: Uuid) -> Result<i64, SessionRepositoryError> {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sessions WHERE user_id = $1 AND expires_at > NOW()",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(count)
    }

    /// Count total active sessions, or only those of the accounts `among`
    pub async fn count_all_sessions(&self, among: Option<&[Uuid]>) -> Result<i64, SessionRepositoryError> {
        let count =
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM sessions WHERE expires_at > NOW() \
                 AND ($1::uuid[] IS NULL OR user_id = ANY($1))",
            )
            .bind(among)
            .fetch_one(&self.pool)
            .await?;

        Ok(count)
    }

    /// Check if a session exists and is valid
    pub async fn is_session_valid(&self, id: Uuid) -> Result<bool, SessionRepositoryError> {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM sessions WHERE id = $1 AND expires_at > NOW()",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await?;

        Ok(count > 0)
    }
}
