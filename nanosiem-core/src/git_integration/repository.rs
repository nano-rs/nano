// SPDX-License-Identifier: AGPL-3.0-or-later

//! PostgreSQL repository for Unified Customer Git Integration (NAN-6442).
//!
//! Stores credentials and webhook secrets as AES-256-GCM [`EncryptedData`] JSON
//! envelopes (`BYTEA`), matching `crypto::rotation::Storage::JsonBytes`.
//!
//! Pool-safety invariant (NAN-6448): NEVER query `&self.pool` while holding an
//! open `&mut Transaction`.

use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{pool::PoolConnection, Connection, PgPool, Postgres, Row};
use std::str::FromStr;
use thiserror::Error;
use uuid::Uuid;

use super::credentials::GitCredentialEnvelope;
use super::models::{
    GitArtifactDomain, GitAuthMode, GitIntegration, GitPathOverrides, GitRollingPr,
    GitRollingPrState, GitSyncDirection, GitSyncMode, GitSyncRun, GitSyncRunStatus, GitSyncTrigger,
    NewGitIntegration, UpdateGitIntegration,
};
use crate::crypto::{EncryptedData, EncryptionService};

#[derive(Debug, Error)]
pub enum GitIntegrationRepoError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("Git integration not found: {0}")]
    NotFound(Uuid),

    #[error("a Git integration named '{0}' already exists")]
    DuplicateName(String),

    #[error("an enabled Git integration already exists for this deployment (1:1 limit); disable or delete it first")]
    ActiveIntegrationAlreadyExists,

    #[error("encryption error: {0}")]
    Encryption(String),

    #[error("corrupt stored data: {0}")]
    CorruptData(String),
}

const INTEGRATION_SELECT: &str = r#"
    id, name, owner, repo, base_branch, auth_mode, sync_mode, enabled,
    auto_activate_new_rules, manifest_path_overrides,
    (encrypted_credentials IS NOT NULL) AS has_credentials,
    (encrypted_webhook_secret IS NOT NULL) AS has_webhook_secret,
    github_app_id, github_installation_id,
    last_synced_sha, last_synced_at, last_sync_status, last_sync_error,
    created_by, created_at, updated_at
"#;

#[derive(Clone)]
pub struct GitIntegrationRepository {
    pool: PgPool,
    crypto: EncryptionService,
}

impl GitIntegrationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            crypto: EncryptionService::from_env(),
        }
    }

    pub fn with_crypto(pool: PgPool, crypto: EncryptionService) -> Self {
        Self { pool, crypto }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    fn encrypt_json_bytes(&self, plaintext: &[u8]) -> Result<Vec<u8>, GitIntegrationRepoError> {
        let encrypted = self
            .crypto
            .encrypt(plaintext)
            .map_err(|e| GitIntegrationRepoError::Encryption(e.to_string()))?;
        serde_json::to_vec(&encrypted)
            .map_err(|e| GitIntegrationRepoError::Encryption(e.to_string()))
    }

    fn decrypt_json_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, GitIntegrationRepoError> {
        let encrypted: EncryptedData = serde_json::from_slice(bytes)
            .map_err(|e| GitIntegrationRepoError::Encryption(e.to_string()))?;
        self.crypto
            .decrypt(&encrypted)
            .map_err(|e| GitIntegrationRepoError::Encryption(e.to_string()))
    }

    fn encrypt_credentials(
        &self,
        env: &GitCredentialEnvelope,
    ) -> Result<Vec<u8>, GitIntegrationRepoError> {
        let raw = serde_json::to_vec(env)
            .map_err(|e| GitIntegrationRepoError::Encryption(e.to_string()))?;
        self.encrypt_json_bytes(&raw)
    }

    pub async fn create(
        &self,
        req: &NewGitIntegration,
        created_by: Option<Uuid>,
    ) -> Result<GitIntegration, GitIntegrationRepoError> {
        let encrypted_credentials = match req.credentials.as_ref() {
            Some(env) => Some(self.encrypt_credentials(env)?),
            None => None,
        };
        let encrypted_webhook_secret = match req.webhook_secret.as_deref() {
            Some(secret) if !secret.is_empty() => Some(self.encrypt_json_bytes(secret.as_bytes())?),
            _ => None,
        };
        let overrides_json = serde_json::to_value(&req.manifest_path_overrides)
            .map_err(|e| GitIntegrationRepoError::CorruptData(e.to_string()))?;

        let sql = format!(
            "INSERT INTO git_integrations \
                (name, owner, repo, base_branch, auth_mode, sync_mode, enabled, \
                 auto_activate_new_rules, manifest_path_overrides, encrypted_credentials, \
                 github_app_id, github_installation_id, encrypted_webhook_secret, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             RETURNING {INTEGRATION_SELECT}"
        );

        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&req.name)
            .bind(&req.owner)
            .bind(&req.repo)
            .bind(&req.base_branch)
            .bind(req.auth_mode.as_str())
            .bind(req.sync_mode.as_str())
            .bind(req.enabled)
            .bind(req.auto_activate_new_rules)
            .bind(overrides_json)
            .bind(encrypted_credentials)
            .bind(req.github_app_id)
            .bind(req.github_installation_id)
            .bind(encrypted_webhook_secret)
            .bind(created_by)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_unique_err(e, &req.name))?;

        row_to_integration(&row)
    }

    pub async fn list(&self) -> Result<Vec<GitIntegration>, GitIntegrationRepoError> {
        let sql = format!(
            "SELECT {INTEGRATION_SELECT} FROM git_integrations ORDER BY created_at DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(row_to_integration).collect()
    }

    pub async fn get(&self, id: Uuid) -> Result<GitIntegration, GitIntegrationRepoError> {
        let sql = format!("SELECT {INTEGRATION_SELECT} FROM git_integrations WHERE id = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(GitIntegrationRepoError::NotFound(id))?;
        row_to_integration(&row)
    }

    /// Return the single enabled customer Git integration for this deployment, if any.
    pub async fn find_active(&self) -> Result<Option<GitIntegration>, GitIntegrationRepoError> {
        let sql = format!(
            "SELECT {INTEGRATION_SELECT} FROM git_integrations \
             WHERE enabled = TRUE ORDER BY updated_at DESC LIMIT 1"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(row_to_integration(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn update(
        &self,
        id: Uuid,
        req: &UpdateGitIntegration,
    ) -> Result<GitIntegration, GitIntegrationRepoError> {
        let encrypted_credentials = match req.credentials.as_ref() {
            Some(env) => Some(self.encrypt_credentials(env)?),
            None => None,
        };
        let encrypted_webhook_secret = match req.webhook_secret.as_deref() {
            Some(secret) if !secret.is_empty() => Some(self.encrypt_json_bytes(secret.as_bytes())?),
            _ => None,
        };
        let overrides_json = match req.manifest_path_overrides.as_ref() {
            Some(o) => Some(
                serde_json::to_value(o)
                    .map_err(|e| GitIntegrationRepoError::CorruptData(e.to_string()))?,
            ),
            None => None,
        };

        let update_app_id = req.github_app_id.is_some();
        let app_id_val = req.github_app_id.flatten();
        let update_install_id = req.github_installation_id.is_some();
        let install_id_val = req.github_installation_id.flatten();

        let sql = format!(
            "UPDATE git_integrations SET \
                name = COALESCE($2, name), \
                owner = COALESCE($3, owner), \
                repo = COALESCE($4, repo), \
                base_branch = COALESCE($5, base_branch), \
                auth_mode = COALESCE($6, auth_mode), \
                sync_mode = COALESCE($7, sync_mode), \
                enabled = COALESCE($8, enabled), \
                auto_activate_new_rules = COALESCE($9, auto_activate_new_rules), \
                manifest_path_overrides = COALESCE($10, manifest_path_overrides), \
                encrypted_credentials = CASE WHEN $17 THEN $11 ELSE COALESCE($11, encrypted_credentials) END, \
                github_app_id = CASE WHEN $12 THEN $13 ELSE github_app_id END, \
                github_installation_id = CASE WHEN $14 THEN $15 ELSE github_installation_id END, \
                encrypted_webhook_secret = COALESCE($16, encrypted_webhook_secret) \
             WHERE id = $1 \
             RETURNING {INTEGRATION_SELECT}"
        );

        let name_hint = req.name.as_deref().unwrap_or("");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .bind(&req.name)
            .bind(&req.owner)
            .bind(&req.repo)
            .bind(&req.base_branch)
            .bind(req.auth_mode.map(|m| m.as_str()))
            .bind(req.sync_mode.map(|m| m.as_str()))
            .bind(req.enabled)
            .bind(req.auto_activate_new_rules)
            .bind(overrides_json)
            .bind(encrypted_credentials)
            .bind(update_app_id)
            .bind(app_id_val)
            .bind(update_install_id)
            .bind(install_id_val)
            .bind(encrypted_webhook_secret)
            .bind(req.clear_credentials)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_unique_err(e, name_hint))?
            .ok_or(GitIntegrationRepoError::NotFound(id))?;

        row_to_integration(&row)
    }

    pub async fn delete(&self, id: Uuid) -> Result<(), GitIntegrationRepoError> {
        let res = sqlx::query("DELETE FROM git_integrations WHERE id = $1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(GitIntegrationRepoError::NotFound(id));
        }
        Ok(())
    }

    /// Decrypt the stored credential envelope (never returned from HTTP GETs).
    pub async fn get_decrypted_credentials(
        &self,
        id: Uuid,
    ) -> Result<Option<GitCredentialEnvelope>, GitIntegrationRepoError> {
        let row = sqlx::query(
            "SELECT encrypted_credentials FROM git_integrations WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(GitIntegrationRepoError::NotFound(id))?;

        let raw: Option<Vec<u8>> = row.get("encrypted_credentials");
        let Some(bytes) = raw else {
            return Ok(None);
        };
        let plaintext = self.decrypt_json_bytes(&bytes)?;
        let env: GitCredentialEnvelope = serde_json::from_slice(&plaintext)
            .map_err(|e| GitIntegrationRepoError::CorruptData(e.to_string()))?;
        Ok(Some(env))
    }

    /// Decrypt the stored webhook HMAC secret.
    pub async fn get_decrypted_webhook_secret(
        &self,
        id: Uuid,
    ) -> Result<Option<String>, GitIntegrationRepoError> {
        let row = sqlx::query(
            "SELECT encrypted_webhook_secret FROM git_integrations WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(GitIntegrationRepoError::NotFound(id))?;

        let raw: Option<Vec<u8>> = row.get("encrypted_webhook_secret");
        let Some(bytes) = raw else {
            return Ok(None);
        };
        let plaintext = self.decrypt_json_bytes(&bytes)?;
        String::from_utf8(plaintext)
            .map(Some)
            .map_err(|e| GitIntegrationRepoError::CorruptData(e.to_string()))
    }

    /// Record pull-sync status metadata on `git_integrations`.
    pub async fn record_sync_status(
        &self,
        id: Uuid,
        synced_sha: Option<&str>,
        status: &str,
        error: Option<&str>,
    ) -> Result<(), GitIntegrationRepoError> {
        sqlx::query(
            "UPDATE git_integrations SET \
                last_synced_sha = COALESCE($2, last_synced_sha), \
                last_synced_at = NOW(), \
                last_sync_status = $3, \
                last_sync_error = $4 \
             WHERE id = $1",
        )
        .bind(id)
        .bind(synced_sha)
        .bind(status)
        .bind(error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    // =========================================================================
    // Rolling Batched PRs (Anti-PR-Spam)
    // =========================================================================

    pub async fn list_rolling_prs(
        &self,
        integration_id: Uuid,
    ) -> Result<Vec<GitRollingPr>, GitIntegrationRepoError> {
        let rows = sqlx::query(
            "SELECT id, integration_id, domain, branch_name, pr_number, pr_url, \
                    head_sha, state, change_count, created_at, updated_at \
             FROM git_rolling_prs \
             WHERE integration_id = $1 \
             ORDER BY updated_at DESC",
        )
        .bind(integration_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_rolling_pr).collect()
    }

    pub async fn find_open_rolling_pr(
        &self,
        integration_id: Uuid,
        domain: GitArtifactDomain,
    ) -> Result<Option<GitRollingPr>, GitIntegrationRepoError> {
        let row = sqlx::query(
            "SELECT id, integration_id, domain, branch_name, pr_number, pr_url, \
                    head_sha, state, change_count, created_at, updated_at \
             FROM git_rolling_prs \
             WHERE integration_id = $1 AND domain = $2 AND state = 'open' \
             LIMIT 1",
        )
        .bind(integration_id)
        .bind(domain.as_str())
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(Some(row_to_rolling_pr(&r)?)),
            None => Ok(None),
        }
    }

    /// Insert or update the single open rolling PR for `(integration_id, domain)`.
    /// Relies on the partial unique index `idx_git_rolling_prs_open_domain`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_open_rolling_pr(
        &self,
        integration_id: Uuid,
        domain: GitArtifactDomain,
        branch_name: &str,
        pr_number: i64,
        pr_url: &str,
        head_sha: &str,
    ) -> Result<GitRollingPr, GitIntegrationRepoError> {
        let row = sqlx::query(
            "INSERT INTO git_rolling_prs \
                (integration_id, domain, branch_name, pr_number, pr_url, head_sha, state, change_count) \
             VALUES ($1, $2, $3, $4, $5, $6, 'open', 1) \
             ON CONFLICT (integration_id, domain) WHERE state = 'open' \
             DO UPDATE SET \
                pr_number = EXCLUDED.pr_number, \
                pr_url = EXCLUDED.pr_url, \
                head_sha = EXCLUDED.head_sha, \
                change_count = git_rolling_prs.change_count + 1, \
                updated_at = NOW() \
             RETURNING id, integration_id, domain, branch_name, pr_number, pr_url, \
                       head_sha, state, change_count, created_at, updated_at",
        )
        .bind(integration_id)
        .bind(domain.as_str())
        .bind(branch_name)
        .bind(pr_number)
        .bind(pr_url)
        .bind(head_sha)
        .fetch_one(&self.pool)
        .await?;
        row_to_rolling_pr(&row)
    }

    pub async fn mark_rolling_pr_state(
        &self,
        rolling_pr_id: Uuid,
        state: GitRollingPrState,
    ) -> Result<(), GitIntegrationRepoError> {
        sqlx::query("UPDATE git_rolling_prs SET state = $2 WHERE id = $1")
            .bind(rolling_pr_id)
            .bind(state.as_str())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    // =========================================================================
    // Sync Runs Audit History
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    pub async fn start_sync_run(
        &self,
        integration_id: Uuid,
        direction: GitSyncDirection,
        trigger: GitSyncTrigger,
        domain: Option<GitArtifactDomain>,
    ) -> Result<GitSyncRun, GitIntegrationRepoError> {
        let row = sqlx::query(
            "INSERT INTO git_sync_runs \
                (integration_id, direction, trigger, domain, status) \
             VALUES ($1, $2, $3, $4, 'running') \
             RETURNING id, integration_id, direction, trigger, commit_sha, pr_number, pr_url, \
                       domain, files_changed, status, summary_json, error, started_at, completed_at",
        )
        .bind(integration_id)
        .bind(direction.as_str())
        .bind(trigger.as_str())
        .bind(domain.map(|d| d.as_str()))
        .fetch_one(&self.pool)
        .await?;
        row_to_sync_run(&row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn finish_sync_run(
        &self,
        run_id: Uuid,
        status: GitSyncRunStatus,
        commit_sha: Option<&str>,
        pr_number: Option<i64>,
        pr_url: Option<&str>,
        files_changed: i32,
        summary_json: &Value,
        error: Option<&str>,
    ) -> Result<GitSyncRun, GitIntegrationRepoError> {
        let row = sqlx::query(
            "UPDATE git_sync_runs SET \
                status = $2, \
                commit_sha = $3, \
                pr_number = $4, \
                pr_url = $5, \
                files_changed = $6, \
                summary_json = $7, \
                error = $8, \
                completed_at = NOW() \
             WHERE id = $1 \
             RETURNING id, integration_id, direction, trigger, commit_sha, pr_number, pr_url, \
                       domain, files_changed, status, summary_json, error, started_at, completed_at",
        )
        .bind(run_id)
        .bind(status.as_str())
        .bind(commit_sha)
        .bind(pr_number)
        .bind(pr_url)
        .bind(files_changed)
        .bind(summary_json)
        .bind(error)
        .fetch_one(&self.pool)
        .await?;
        row_to_sync_run(&row)
    }

    pub async fn list_sync_runs(
        &self,
        integration_id: Uuid,
        limit: i64,
    ) -> Result<Vec<GitSyncRun>, GitIntegrationRepoError> {
        let capped = limit.clamp(1, 200);
        let rows = sqlx::query(
            "SELECT id, integration_id, direction, trigger, commit_sha, pr_number, pr_url, \
                    domain, files_changed, status, summary_json, error, started_at, completed_at \
             FROM git_sync_runs \
             WHERE integration_id = $1 \
             ORDER BY started_at DESC \
             LIMIT $2",
        )
        .bind(integration_id)
        .bind(capped)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_sync_run).collect()
    }

    // =========================================================================
    // Webhook Delivery Deduplication (Replay Protection)
    // =========================================================================

    /// Atomically claim `delivery_id`. Returns `Ok(true)` if this is a brand-new
    /// delivery, or `Ok(false)` if it was already processed (replay).
    pub async fn record_webhook_delivery(
        &self,
        delivery_id: &str,
        integration_id: Option<Uuid>,
        event_type: &str,
    ) -> Result<bool, GitIntegrationRepoError> {
        let inserted: Option<String> = sqlx::query_scalar(
            "INSERT INTO git_webhook_deliveries (delivery_id, integration_id, event_type) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (delivery_id) DO NOTHING \
             RETURNING delivery_id",
        )
        .bind(delivery_id)
        .bind(integration_id)
        .bind(event_type)
        .fetch_optional(&self.pool)
        .await?;
        Ok(inserted.is_some())
    }

    /// Prune webhook delivery records older than `older_than` (e.g. 7 days).
    pub async fn prune_webhook_deliveries(
        &self,
        older_than: DateTime<Utc>,
    ) -> Result<u64, GitIntegrationRepoError> {
        let res = sqlx::query("DELETE FROM git_webhook_deliveries WHERE received_at < $1")
            .bind(older_than)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    // =========================================================================
    // GitHub App Manifest CSRF State Tokens (Single-Use, User-Bound)
    // =========================================================================

    pub async fn store_manifest_state(
        &self,
        state_sha256: &str,
        user_id: Uuid,
        expires_at: DateTime<Utc>,
    ) -> Result<(), GitIntegrationRepoError> {
        sqlx::query(
            "INSERT INTO git_app_manifest_states (state_sha256, user_id, expires_at) \
             VALUES ($1, $2, $3)",
        )
        .bind(state_sha256)
        .bind(user_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Atomically consume a single-use, user-bound, unexpired manifest CSRF state token.
    pub async fn consume_manifest_state(
        &self,
        state_sha256: &str,
        user_id: Uuid,
    ) -> Result<bool, GitIntegrationRepoError> {
        let consumed: Option<String> = sqlx::query_scalar(
            "DELETE FROM git_app_manifest_states \
             WHERE state_sha256 = $1 AND user_id = $2 AND expires_at > NOW() \
             RETURNING state_sha256",
        )
        .bind(state_sha256)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(consumed.is_some())
    }

    /// Prune expired manifest CSRF state rows.
    pub async fn prune_expired_manifest_states(&self) -> Result<u64, GitIntegrationRepoError> {
        let res = sqlx::query("DELETE FROM git_app_manifest_states WHERE expires_at <= NOW()")
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
}

/// Deterministic 64-bit PostgreSQL advisory lock key for Git sync / rolling PR serialization.
pub fn advisory_lock_key(namespace: &str, id: Uuid, extra: &str) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"nano_git_integration_lock:");
    hasher.update(namespace.as_bytes());
    hasher.update(b":");
    hasher.update(id.as_bytes());
    hasher.update(b":");
    hasher.update(extra.as_bytes());
    let digest = hasher.finalize();
    i64::from_be_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

/// RAII guard owning a dedicated checked-out PostgreSQL session holding a
/// session-level advisory lock (`pg_try_advisory_lock`).
///
/// Pool-safety invariant:
/// - Explicit [`Self::unlock`] runs `pg_advisory_unlock` and returns the clean
///   connection to `PgPool` (or detaches & closes on unlock error).
/// - If dropped without explicit [`Self::unlock`] (task cancellation, timeout,
///   or panic), [`Drop`] **NEVER** returns the still-locked session to `PgPool`:
///   it immediately detaches the connection and closes the TCP session
///   asynchronously so PostgreSQL releases the session advisory lock cleanly.
pub struct AdvisoryLockGuard {
    conn: Option<PoolConnection<Postgres>>,
    lock_key: i64,
}

impl AdvisoryLockGuard {
    pub fn lock_key(&self) -> i64 {
        self.lock_key
    }

    /// Explicitly release the PostgreSQL session advisory lock and return the
    /// connection to the pool (detaching and closing on error).
    pub async fn unlock(mut self) {
        if let Some(mut conn) = self.conn.take() {
            if let Err(err) = sqlx::query("SELECT pg_advisory_unlock($1)")
                .bind(self.lock_key)
                .execute(&mut *conn)
                .await
            {
                tracing::warn!(
                    lock_key = self.lock_key,
                    error = %err,
                    "Failed to unlock PG advisory lock; detaching and closing session"
                );
                let detached = conn.detach();
                let _ = detached.close().await;
            }
        }
    }
}

impl Drop for AdvisoryLockGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            // Never return a locked session to PgPool on cancellation/panic.
            let detached = conn.detach();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = detached.close().await;
                });
            } else {
                drop(detached);
            }
        }
    }
}

/// Acquire a non-blocking session-level PostgreSQL advisory lock on a dedicated
/// checked-out connection (zero open transactions held!). Returns `Ok(None)` if
/// another worker already holds `lock_key`.
pub async fn try_acquire_advisory_lock(
    pool: &PgPool,
    lock_key: i64,
) -> Result<Option<AdvisoryLockGuard>, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(lock_key)
        .fetch_one(&mut *conn)
        .await?;
    if acquired {
        Ok(Some(AdvisoryLockGuard {
            conn: Some(conn),
            lock_key,
        }))
    } else {
        Ok(None)
    }
}

/// Acquire a session-level PostgreSQL advisory lock using non-blocking polling
/// (`pg_try_advisory_lock` + bounded 150ms sleep) up to `timeout`.
///
/// Avoids blocking `SELECT pg_advisory_lock($1)` so cancellation or timeout can
/// NEVER race an in-flight lock grant and leak a locked session back to `PgPool`.
pub async fn acquire_advisory_lock_with_timeout(
    pool: &PgPool,
    lock_key: i64,
    timeout: std::time::Duration,
) -> Result<Option<AdvisoryLockGuard>, sqlx::Error> {
    const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(150);
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(guard) = try_acquire_advisory_lock(pool, lock_key).await? {
            return Ok(Some(guard));
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(POLL_INTERVAL.min(remaining)).await;
    }
}

fn map_unique_err(error: sqlx::Error, name: &str) -> GitIntegrationRepoError {
    if let sqlx::Error::Database(ref db_err) = error {
        if db_err.code().as_deref() == Some("23505") {
            match db_err.constraint() {
                Some("idx_git_integrations_single_enabled") => {
                    return GitIntegrationRepoError::ActiveIntegrationAlreadyExists;
                }
                Some("git_integrations_name_key") => {
                    return GitIntegrationRepoError::DuplicateName(name.to_string());
                }
                _ => {}
            }
        }
    }
    GitIntegrationRepoError::Database(error)
}

fn row_to_integration(row: &sqlx::postgres::PgRow) -> Result<GitIntegration, GitIntegrationRepoError> {
    let auth_mode_str: String = row.get("auth_mode");
    let sync_mode_str: String = row.get("sync_mode");
    let overrides_val: Value = row.get("manifest_path_overrides");
    let manifest_path_overrides: GitPathOverrides = serde_json::from_value(overrides_val)
        .unwrap_or_default();

    Ok(GitIntegration {
        id: row.get("id"),
        name: row.get("name"),
        owner: row.get("owner"),
        repo: row.get("repo"),
        base_branch: row.get("base_branch"),
        auth_mode: GitAuthMode::from_str(&auth_mode_str)
            .map_err(GitIntegrationRepoError::CorruptData)?,
        sync_mode: GitSyncMode::from_str(&sync_mode_str)
            .map_err(GitIntegrationRepoError::CorruptData)?,
        enabled: row.get("enabled"),
        auto_activate_new_rules: row.get("auto_activate_new_rules"),
        manifest_path_overrides,
        has_credentials: row.get("has_credentials"),
        has_webhook_secret: row.get("has_webhook_secret"),
        github_app_id: row.get("github_app_id"),
        github_installation_id: row.get("github_installation_id"),
        last_synced_sha: row.get("last_synced_sha"),
        last_synced_at: row.get("last_synced_at"),
        last_sync_status: row.get("last_sync_status"),
        last_sync_error: row.get("last_sync_error"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

fn row_to_rolling_pr(row: &sqlx::postgres::PgRow) -> Result<GitRollingPr, GitIntegrationRepoError> {
    let domain_str: String = row.get("domain");
    let state_str: String = row.get("state");
    Ok(GitRollingPr {
        id: row.get("id"),
        integration_id: row.get("integration_id"),
        domain: GitArtifactDomain::from_str(&domain_str)
            .map_err(GitIntegrationRepoError::CorruptData)?,
        branch_name: row.get("branch_name"),
        pr_number: row.get("pr_number"),
        pr_url: row.get("pr_url"),
        head_sha: row.get("head_sha"),
        state: GitRollingPrState::from_str(&state_str)
            .map_err(GitIntegrationRepoError::CorruptData)?,
        change_count: row.get("change_count"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

fn row_to_sync_run(row: &sqlx::postgres::PgRow) -> Result<GitSyncRun, GitIntegrationRepoError> {
    let direction_str: String = row.get("direction");
    let trigger_str: String = row.get("trigger");
    let status_str: String = row.get("status");
    let domain_opt: Option<String> = row.get("domain");
    let domain = match domain_opt {
        Some(d) => Some(GitArtifactDomain::from_str(&d).map_err(GitIntegrationRepoError::CorruptData)?),
        None => None,
    };
    Ok(GitSyncRun {
        id: row.get("id"),
        integration_id: row.get("integration_id"),
        direction: GitSyncDirection::from_str(&direction_str)
            .map_err(GitIntegrationRepoError::CorruptData)?,
        trigger: GitSyncTrigger::from_str(&trigger_str)
            .map_err(GitIntegrationRepoError::CorruptData)?,
        commit_sha: row.get("commit_sha"),
        pr_number: row.get("pr_number"),
        pr_url: row.get("pr_url"),
        domain,
        files_changed: row.get("files_changed"),
        status: GitSyncRunStatus::from_str(&status_str)
            .map_err(GitIntegrationRepoError::CorruptData)?,
        summary_json: row.get("summary_json"),
        error: row.get("error"),
        started_at: row.get("started_at"),
        completed_at: row.get("completed_at"),
    })
}
