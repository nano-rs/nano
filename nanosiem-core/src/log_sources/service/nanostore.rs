// SPDX-License-Identifier: AGPL-3.0-or-later

//! Zero-Vector PostgreSQL state-commit helpers for NanoStore mode (`state.nano_ocsf.is_some()`).
//!
//! When NanoSIEM runs directly on `nano-spool` (zero Vector), publishing, deploying,
//! undeploying, reverting, and deleting a log source/pipeline push compiled VRL directly to
//! NanoStore ingest nodes via `/internal/parsers/pipeline/*` and commit PostgreSQL state via
//! these helpers — without touching Vector `.toml` staging directories or calling `reload_vector`.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use sqlx::pool::PoolConnection;
use sqlx::{Connection as _, Postgres};
use uuid::Uuid;

use super::crud::DeletedLogSource;
use super::{LogSourceService, LogSourceServiceError};
use crate::log_sources::repository::LogSourceRepositoryError;
use crate::log_sources::types::{
    DeploymentAction, DeploymentResult, DeploymentStatus, LogSource, LogSourceVersion,
    VrlValidationResult,
};

/// Fixed domain seed for PostgreSQL `hashtextextended` advisory locks on NanoStore pipeline
/// lifecycle operations (ASCII `"nano"`).
const PIPELINE_ADVISORY_LOCK_SEED: i64 = 0x6e61_6e6f;

/// Generic transport `source_type` values shared across many log sources; never mass-delete
/// `routing_rules` by these values on single-source undeploy/delete (P2-8).
const GENERIC_ROUTING_SOURCE_TYPES: &[&str] = &[
    "custom",
    "routed",
    "splunk_hec",
    "hec",
    "http",
    "http_json",
    "http_server",
    "syslog",
    "vector",
    "webhook",
    "otlp",
    "kafka",
    "aws_s3",
    "gcp_pubsub",
    "azure_event_hubs",
];

fn is_generic_routing_source_type(st: &str) -> bool {
    let lc = st.trim().to_ascii_lowercase();
    GENERIC_ROUTING_SOURCE_TYPES.contains(&lc.as_str())
}

/// Cross-replica PostgreSQL advisory lock guard serializing NanoStore publish/deploy/undeploy/
/// revert against periodic reconciliation across all API replicas (P1-4).
///
/// Always call [`Self::release`] when done so the pooled connection is cleanly unlocked and
/// returned to `PgPool`. If dropped without calling `release()` (e.g. task cancellation or panic),
/// the underlying connection is detached and closed so PostgreSQL immediately releases the session
/// lock and a locked connection can never return to the pool.
pub struct NanostorePipelineLockGuard {
    conn: Option<PoolConnection<Postgres>>,
    log_source_id: Uuid,
}

impl NanostorePipelineLockGuard {
    /// Explicitly unlock the PostgreSQL advisory lock and return the connection to the pool.
    pub async fn release(mut self) {
        if let Some(mut conn) = self.conn.take() {
            let unlock_res = sqlx::query(
                "SELECT pg_advisory_unlock(hashtextextended($1::text, $2))",
            )
            .bind(self.log_source_id)
            .bind(PIPELINE_ADVISORY_LOCK_SEED)
            .execute(&mut *conn)
            .await;
            if let Err(err) = unlock_res {
                tracing::warn!(
                    log_source_id = %self.log_source_id,
                    error = %err,
                    "Failed to release NanoStore pipeline advisory lock; closing connection"
                );
                let _ = conn.detach().close().await;
            }
        }
    }
}

impl Drop for NanostorePipelineLockGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let raw = conn.detach();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = raw.close().await;
                });
            }
        }
    }
}

/// Single-connection cross-replica PostgreSQL batch advisory lock guard for bulk NanoStore
/// deletes (`BULK_DELETE_MAX` = 500).
///
/// Acquires EVERY lock on **one** dedicated `PoolConnection<Postgres>` in strict ascending UUID
/// order (deadlock-free, 1 network round-trip, O(1) pool connections regardless of batch size so
/// bulk deletes of 20–500 sources can never exhaust `PG_MAX_CONNECTIONS`).
pub struct NanostorePipelineBatchLockGuard {
    conn: Option<PoolConnection<Postgres>>,
    log_source_ids: Vec<Uuid>,
}

impl NanostorePipelineBatchLockGuard {
    /// Explicitly unlock every PostgreSQL advisory lock on the single held connection and return
    /// that connection to `PgPool`.
    pub async fn release(mut self) {
        if let Some(mut conn) = self.conn.take() {
            if !self.log_source_ids.is_empty() {
                let unlock_res = sqlx::query(
                    "SELECT pg_advisory_unlock(hashtextextended(id::text, $2)) \
                     FROM unnest($1::uuid[]) AS id",
                )
                .bind(&self.log_source_ids)
                .bind(PIPELINE_ADVISORY_LOCK_SEED)
                .execute(&mut *conn)
                .await;
                if let Err(err) = unlock_res {
                    tracing::warn!(
                        count = self.log_source_ids.len(),
                        error = %err,
                        "Failed to release NanoStore pipeline batch advisory locks; closing connection"
                    );
                    let _ = conn.detach().close().await;
                }
            }
        }
    }
}

impl Drop for NanostorePipelineBatchLockGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let raw = conn.detach();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _ = raw.close().await;
                });
            }
        }
    }
}

#[derive(sqlx::FromRow)]
struct LockedPublishSource {
    name: String,
    parser_vrl: String,
    output_fields: Option<serde_json::Value>,
    extension_vrl: Option<String>,
    extension_enabled: bool,
    updated_at: DateTime<Utc>,
}

async fn acquire_pipeline_batch_lock_on_pool(
    pool: &sqlx::PgPool,
    ids: &[Uuid],
) -> Result<NanostorePipelineBatchLockGuard, LogSourceServiceError> {
    let mut sorted: Vec<Uuid> = ids.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.is_empty() {
        return Ok(NanostorePipelineBatchLockGuard {
            conn: None,
            log_source_ids: sorted,
        });
    }

    let mut conn = pool.acquire().await.map_err(LogSourceRepositoryError::from)?;
    let lock_res = sqlx::query(
        "WITH ordered AS MATERIALIZED ( \
            SELECT id FROM unnest($1::uuid[]) WITH ORDINALITY AS t(id, ord) ORDER BY t.ord \
         ) \
         SELECT pg_advisory_lock(hashtextextended(id::text, $2)) FROM ordered",
    )
    .bind(&sorted)
    .bind(PIPELINE_ADVISORY_LOCK_SEED)
    .execute(&mut *conn)
    .await;
    if let Err(err) = lock_res {
        let _ = conn.detach().close().await;
        return Err(LogSourceRepositoryError::from(err).into());
    }
    Ok(NanostorePipelineBatchLockGuard {
        conn: Some(conn),
        log_source_ids: sorted,
    })
}

async fn try_acquire_pipeline_lock_on_pool(
    pool: &sqlx::PgPool,
    id: Uuid,
) -> Result<Option<NanostorePipelineLockGuard>, LogSourceServiceError> {
    let mut conn = pool.acquire().await.map_err(LogSourceRepositoryError::from)?;
    let acquired: bool =
        sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtextextended($1::text, $2))")
            .bind(id)
            .bind(PIPELINE_ADVISORY_LOCK_SEED)
            .fetch_one(&mut *conn)
            .await
            .map_err(LogSourceRepositoryError::from)?;
    if acquired {
        Ok(Some(NanostorePipelineLockGuard {
            conn: Some(conn),
            log_source_id: id,
        }))
    } else {
        Ok(None)
    }
}

impl LogSourceService {
    /// Acquire a cross-replica PostgreSQL advisory lock for NanoStore pipeline mutations on `id`.
    pub async fn acquire_nanostore_pipeline_lock(
        &self,
        id: Uuid,
    ) -> Result<NanostorePipelineLockGuard, LogSourceServiceError> {
        let mut conn = self
            .pool
            .acquire()
            .await
            .map_err(LogSourceRepositoryError::from)?;
        sqlx::query("SELECT pg_advisory_lock(hashtextextended($1::text, $2))")
            .bind(id)
            .bind(PIPELINE_ADVISORY_LOCK_SEED)
            .execute(&mut *conn)
            .await
            .map_err(LogSourceRepositoryError::from)?;
        Ok(NanostorePipelineLockGuard {
            conn: Some(conn),
            log_source_id: id,
        })
    }

    /// Acquire cross-replica PostgreSQL advisory locks for a batch of log source IDs on **one**
    /// pooled connection in canonical ascending UUID order (deadlock-free, O(1) pool connections).
    ///
    /// Uses `WITH ordered AS MATERIALIZED` so PostgreSQL evaluates `pg_advisory_lock` strictly in
    /// ascending UUID order in a single round-trip. If the query fails partway through, the
    /// connection is detached and closed immediately so partial session locks never leak back into
    /// `PgPool`.
    pub async fn acquire_nanostore_pipeline_batch_lock(
        &self,
        ids: &[Uuid],
    ) -> Result<NanostorePipelineBatchLockGuard, LogSourceServiceError> {
        acquire_pipeline_batch_lock_on_pool(&self.pool, ids).await
    }

    /// Non-blocking attempt to acquire the cross-replica PostgreSQL advisory lock for `id`
    /// (used by periodic reconciliation so it yields immediately to active interactive mutations).
    pub async fn try_acquire_nanostore_pipeline_lock(
        &self,
        id: Uuid,
    ) -> Result<Option<NanostorePipelineLockGuard>, LogSourceServiceError> {
        try_acquire_pipeline_lock_on_pool(&self.pool, id).await
    }
    /// Fetch the active `log_source_versions` row for `id`, if one exists.
    pub async fn get_active_version(
        &self,
        id: Uuid,
    ) -> Result<Option<LogSourceVersion>, LogSourceServiceError> {
        Ok(self.version_repository().get_active_version(id).await?)
    }

    /// Fetch a specific `log_source_versions` row by its integer primary key.
    pub async fn get_version(
        &self,
        version_id: i32,
    ) -> Result<LogSourceVersion, LogSourceServiceError> {
        Ok(self.version_repository().get_version(version_id).await?)
    }

    /// Compute the next monotonic `version_number` that a publish/revert on `id` will allocate.
    pub async fn next_version_number(&self, id: Uuid) -> Result<i32, LogSourceServiceError> {
        let next: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version_number), 0) + 1 \
             FROM log_source_versions \
             WHERE log_source_id = $1",
        )
        .bind(id)
        .fetch_one(&self.pool)
        .await
        .map_err(LogSourceRepositoryError::from)?;
        Ok(next)
    }

    /// Atomically commit a NanoStore publish in PostgreSQL AFTER all ingest nodes have accepted
    /// the compiled pipeline VRL:
    /// 1. Locks `log_sources` row (`FOR UPDATE`) and checks `expected_updated_at` CAS (409 on drift).
    /// 2. Inserts a new active `log_source_versions` snapshot (`change_reason = "publish"`).
    /// 3. Marks the log source `validated = true, enabled = true, deployed = true,
    ///    deployed_at = NOW(), lifecycle_status = 'active'` (zero Vector reload).
    /// 4. Records a `Success` entry in `log_source_deployments`.
    pub async fn commit_nanostore_publish(
        &self,
        id: Uuid,
        expected_updated_at: Option<DateTime<Utc>>,
        user_id: Option<Uuid>,
    ) -> Result<(LogSourceVersion, DeploymentResult), LogSourceServiceError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(LogSourceRepositoryError::from)?;

        let locked = sqlx::query_as::<_, LockedPublishSource>(
            "SELECT name, parser_vrl, output_fields, extension_vrl, extension_enabled, updated_at \
             FROM log_sources WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;

        if expected_updated_at.is_some_and(|expected| expected != locked.updated_at) {
            return Err(LogSourceServiceError::RepositoryError(
                LogSourceRepositoryError::StaleVersion(id),
            ));
        }

        let next_version: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version_number), 0) + 1 \
             FROM log_source_versions \
             WHERE log_source_id = $1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        sqlx::query("UPDATE log_source_versions SET is_active = false WHERE log_source_id = $1")
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(LogSourceRepositoryError::from)?;

        let version: LogSourceVersion = sqlx::query_as(
            r#"INSERT INTO log_source_versions
               (log_source_id, version_number, parser_vrl, output_fields, is_active,
                created_by, change_reason, reverted_from_version,
                extension_vrl, extension_enabled)
               VALUES ($1, $2, $3, $4, true, $5, 'publish', NULL, $6, $7)
               RETURNING id, log_source_id, version_number, parser_vrl, output_fields,
                         is_active, created_at, created_by, change_reason, reverted_from_version,
                         extension_vrl, extension_enabled"#,
        )
        .bind(id)
        .bind(next_version)
        .bind(&locked.parser_vrl)
        .bind(&locked.output_fields)
        .bind(user_id)
        .bind(locked.extension_vrl.as_deref())
        .bind(locked.extension_enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        sqlx::query(
            "UPDATE log_sources SET \
                validated = true, \
                validation_error = NULL, \
                enabled = true, \
                deployed = true, \
                deployed_at = NOW(), \
                first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END), \
                lifecycle_status = 'active', \
                updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        let deployment_id: Uuid = sqlx::query_scalar(
            "INSERT INTO log_source_deployments (log_source_id, action, status, error_message, config_snapshot) \
             VALUES ($1, $2, $3, NULL, NULL) \
             RETURNING id",
        )
        .bind(id)
        .bind(DeploymentAction::Deploy.as_str())
        .bind(DeploymentStatus::Success.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        tx.commit().await.map_err(LogSourceRepositoryError::from)?;

        let _ = self.version_repository().prune_versions(id, 10).await;

        tracing::info!(
            log_source_id = %id,
            name = %locked.name,
            version = version.version_number,
            "Committed NanoStore publish in PostgreSQL (zero Vector)"
        );

        let result = DeploymentResult {
            success: true,
            log_source_id: id,
            action: DeploymentAction::Deploy.as_str().to_string(),
            message: format!(
                "Log source '{}' published and promoted to NanoStore (v{})",
                locked.name, version.version_number
            ),
            validation_result: None,
            deployment_id: Some(deployment_id),
            delivery: None,
        };
        Ok((version, result))
    }

    /// Atomically mark a log source active/deployed in PostgreSQL AFTER all NanoStore ingest nodes
    /// accepted the compiled pipeline VRL (zero Vector reload).
    ///
    /// If no active `log_source_versions` row exists yet, atomically snapshots the deployed VRL as
    /// an active version (`change_reason = 'deploy'`) inside the same transaction so subsequent
    /// working-copy edits cannot bypass publish/OCSF attestation via reconciliation (P1-7).
    pub async fn commit_nanostore_deploy(
        &self,
        id: Uuid,
        expected_updated_at: Option<DateTime<Utc>>,
        user_id: Option<Uuid>,
    ) -> Result<DeploymentResult, LogSourceServiceError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(LogSourceRepositoryError::from)?;

        let locked = sqlx::query_as::<_, LockedPublishSource>(
            "SELECT name, parser_vrl, output_fields, extension_vrl, extension_enabled, updated_at \
             FROM log_sources WHERE id = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;

        // P1-C: Refuse committing if the working copy changed between compile/fanout and commit.
        if expected_updated_at.is_some_and(|expected| expected != locked.updated_at) {
            return Err(LogSourceServiceError::RepositoryError(
                LogSourceRepositoryError::StaleVersion(id),
            ));
        }

        let has_active_version: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM log_source_versions WHERE log_source_id = $1 AND is_active = true)",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        let mut created_version = false;
        if !has_active_version {
            let next_version: i32 = sqlx::query_scalar(
                "SELECT COALESCE(MAX(version_number), 0) + 1 \
                 FROM log_source_versions \
                 WHERE log_source_id = $1",
            )
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .map_err(LogSourceRepositoryError::from)?;

            sqlx::query(
                r#"INSERT INTO log_source_versions
                   (log_source_id, version_number, parser_vrl, output_fields, is_active,
                    created_by, change_reason, reverted_from_version,
                    extension_vrl, extension_enabled)
                   VALUES ($1, $2, $3, $4, true, $5, 'deploy', NULL, $6, $7)"#,
            )
            .bind(id)
            .bind(next_version)
            .bind(&locked.parser_vrl)
            .bind(&locked.output_fields)
            .bind(user_id)
            .bind(locked.extension_vrl.as_deref())
            .bind(locked.extension_enabled)
            .execute(&mut *tx)
            .await
            .map_err(LogSourceRepositoryError::from)?;
            created_version = true;
        }

        sqlx::query(
            "UPDATE log_sources SET \
                validated = true, \
                validation_error = NULL, \
                enabled = true, \
                deployed = true, \
                deployed_at = NOW(), \
                first_deployed_at = COALESCE(first_deployed_at, CASE WHEN deployed_at IS NOT NULL THEN created_at ELSE NOW() END), \
                lifecycle_status = 'active', \
                updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        let deployment_id: Uuid = sqlx::query_scalar(
            "INSERT INTO log_source_deployments (log_source_id, action, status, error_message, config_snapshot) \
             VALUES ($1, $2, $3, NULL, NULL) \
             RETURNING id",
        )
        .bind(id)
        .bind(DeploymentAction::Deploy.as_str())
        .bind(DeploymentStatus::Success.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        tx.commit().await.map_err(LogSourceRepositoryError::from)?;

        if created_version {
            let _ = self.version_repository().prune_versions(id, 10).await;
        }

        tracing::info!(
            log_source_id = %id,
            name = %locked.name,
            created_version,
            "Committed NanoStore deploy in PostgreSQL (zero Vector)"
        );

        Ok(DeploymentResult {
            success: true,
            log_source_id: id,
            action: DeploymentAction::Deploy.as_str().to_string(),
            message: format!("Log source '{}' deployed to NanoStore successfully", locked.name),
            validation_result: None,
            deployment_id: Some(deployment_id),
            delivery: None,
        })
    }

    /// Atomically mark a log source disabled/undeployed in PostgreSQL AFTER all NanoStore ingest
    /// nodes unloaded its tenant pipeline override (zero Vector reload).
    pub async fn commit_nanostore_undeploy(
        &self,
        id: Uuid,
    ) -> Result<DeploymentResult, LogSourceServiceError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(LogSourceRepositoryError::from)?;

        let (name, source_type): (String, String) = sqlx::query_as(
            "UPDATE log_sources SET \
                enabled = false, \
                deployed = false, \
                deployed_at = NULL, \
                updated_at = NOW() \
             WHERE id = $1 \
             RETURNING name, source_type",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?
        .ok_or_else(|| LogSourceRepositoryError::NotFound(id.to_string()))?;

        let deployment_id: Uuid = sqlx::query_scalar(
            "INSERT INTO log_source_deployments (log_source_id, action, status, error_message, config_snapshot) \
             VALUES ($1, $2, $3, NULL, NULL) \
             RETURNING id",
        )
        .bind(id)
        .bind(DeploymentAction::Undeploy.as_str())
        .bind(DeploymentStatus::Success.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        tx.commit().await.map_err(LogSourceRepositoryError::from)?;

        // P2-8: Only remove `routing_rules` for a dedicated non-generic `source_type` that is not
        // still referenced by another enabled log source.
        if !is_generic_routing_source_type(&source_type) {
            if let Err(err) = sqlx::query(
                "DELETE FROM routing_rules \
                 WHERE target_source_type = $1 \
                   AND NOT EXISTS (SELECT 1 FROM log_sources WHERE source_type = $1 AND id <> $2 AND enabled = true)",
            )
            .bind(&source_type)
            .bind(id)
            .execute(&self.pool)
            .await
            {
                tracing::warn!(
                    log_source_id = %id,
                    source_type = %source_type,
                    error = %err,
                    "Failed to clean up routing rules after NanoStore undeploy"
                );
            }
        }

        tracing::info!(
            log_source_id = %id,
            name = %name,
            "Committed NanoStore undeploy in PostgreSQL (zero Vector)"
        );

        Ok(DeploymentResult {
            success: true,
            log_source_id: id,
            action: DeploymentAction::Undeploy.as_str().to_string(),
            message: format!("Log source '{}' undeployed from NanoStore successfully", name),
            validation_result: None,
            deployment_id: Some(deployment_id),
            delivery: None,
        })
    }

    /// Record a failed NanoStore deploy/publish/undeploy attempt in `log_source_deployments`
    /// without marking the log source live or mutating its active `enabled` flag.
    pub async fn record_nanostore_deployment_failure(
        &self,
        id: Uuid,
        action: DeploymentAction,
        error_msg: &str,
        mark_invalid: bool,
    ) -> Result<DeploymentResult, LogSourceServiceError> {
        let _ = self
            .repository()
            .record_deployment(
                id,
                action.as_str(),
                DeploymentStatus::Failed.as_str(),
                Some(error_msg),
                None,
            )
            .await;

        let validation_result = if mark_invalid {
            let _ = self
                .repository()
                .set_validation_status(id, false, Some(error_msg))
                .await;
            Some(VrlValidationResult {
                valid: false,
                errors: vec![error_msg.to_string()],
                diagnostics: vec![],
            })
        } else {
            None
        };

        Ok(DeploymentResult {
            success: false,
            log_source_id: id,
            action: action.as_str().to_string(),
            message: error_msg.to_string(),
            validation_result,
            deployment_id: None,
            delivery: None,
        })
    }

    /// Zero-Vector variant of [`Self::delete_many`] for NanoStore mode: deletes rows in PostgreSQL
    /// and cleans up orphaned `routing_rules` without staging or reloading Vector `.toml` files.
    pub async fn delete_many_nanostore(
        &self,
        ids: Vec<Uuid>,
    ) -> Vec<(Uuid, Result<DeletedLogSource, LogSourceServiceError>)> {
        let mut seen = HashSet::new();
        let ids: Vec<Uuid> = ids.into_iter().filter(|id| seen.insert(*id)).collect();
        let mut found: Vec<LogSource> = Vec::new();
        let mut outcomes: HashMap<Uuid, Result<DeletedLogSource, LogSourceServiceError>> =
            HashMap::new();

        for id in &ids {
            match self.repository().find_by_id(*id).await {
                Ok(ls) => found.push(ls),
                Err(err) => {
                    outcomes.insert(*id, Err(LogSourceServiceError::RepositoryError(err)));
                }
            }
        }

        if !found.is_empty() {
            let found_ids: Vec<Uuid> = found.iter().map(|s| s.id).collect();
            match self.repository().delete_many(&found_ids).await {
                Ok(deleted_ids) => {
                    let deleted_set: HashSet<Uuid> = deleted_ids.into_iter().collect();
                    for ls in &found {
                        if deleted_set.contains(&ls.id) {
                            if !is_generic_routing_source_type(&ls.source_type) {
                                let _ = sqlx::query(
                                    "DELETE FROM routing_rules \
                                     WHERE target_source_type = $1 \
                                       AND NOT EXISTS (SELECT 1 FROM log_sources WHERE source_type = $1)",
                                )
                                .bind(&ls.source_type)
                                .execute(&self.pool)
                                .await;
                            }
                            outcomes.insert(
                                ls.id,
                                Ok(DeletedLogSource {
                                    name: ls.name.clone(),
                                }),
                            );
                        } else {
                            outcomes.insert(
                                ls.id,
                                Err(LogSourceServiceError::RepositoryError(
                                    LogSourceRepositoryError::NotFound(ls.id.to_string()),
                                )),
                            );
                        }
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    for ls in &found {
                        outcomes.insert(
                            ls.id,
                            Err(LogSourceServiceError::DeploymentFailed(msg.clone())),
                        );
                    }
                }
            }
        }

        ids.into_iter()
            .map(|id| {
                let res = outcomes.remove(&id).unwrap_or_else(|| {
                    Err(LogSourceServiceError::DeploymentFailed(
                        "the delete recorded no result".to_string(),
                    ))
                });
                (id, res)
            })
            .collect()
    }

    /// List all enabled log sources paired with their currently active `log_source_versions` row
    /// (in two bounded PostgreSQL queries) for NanoStore startup/periodic reconciliation.
    pub async fn list_enabled_with_active_versions(
        &self,
    ) -> Result<Vec<(LogSource, Option<LogSourceVersion>)>, LogSourceServiceError> {
        let enabled = self.repository().list_enabled().await?;
        if enabled.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<Uuid> = enabled.iter().map(|s| s.id).collect();
        let active_versions: Vec<LogSourceVersion> = sqlx::query_as(
            r#"SELECT id, log_source_id, version_number, parser_vrl, output_fields,
                      is_active, created_at, created_by, change_reason, reverted_from_version,
                      extension_vrl, extension_enabled
               FROM log_source_versions
               WHERE is_active = true AND log_source_id = ANY($1)"#,
        )
        .bind(&ids)
        .fetch_all(&self.pool)
        .await
        .map_err(LogSourceRepositoryError::from)?;

        let mut by_source: HashMap<Uuid, LogSourceVersion> = active_versions
            .into_iter()
            .map(|v| (v.log_source_id, v))
            .collect();

        Ok(enabled
            .into_iter()
            .map(|ls| {
                let active = by_source.remove(&ls.id);
                (ls, active)
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real-PostgreSQL verification (when a local test PG instance is available): locking 30
    /// log source IDs via `acquire_nanostore_pipeline_batch_lock` on a `max_connections = 2` pool
    /// consumes ONLY 1 connection, leaves the 2nd connection immediately usable for queries and
    /// `try_acquire_nanostore_pipeline_lock` checks, and unlocks cleanly on `release()`.
    #[tokio::test]
    async fn batch_advisory_lock_holds_30_ids_on_one_connection_against_2_conn_pool() {
        let Ok(schema) = nanosiem_test_db::PgSchema::create("nanostore_batch_lock", 2).await else {
            return;
        };
        let ids: Vec<Uuid> = (0..30).map(|_| Uuid::new_v4()).collect();
        let unlocked_id = Uuid::new_v4();

        let guard = acquire_pipeline_batch_lock_on_pool(&schema.pool, &ids)
            .await
            .expect("30 advisory locks must fit on 1 connection of a 2-connection pool");

        // Second connection MUST remain free while all 30 locks are held!
        let one: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&schema.pool)
            .await
            .expect("2nd pool connection must stay free for delete queries");
        assert_eq!(one, 1);

        // Every locked ID must be contended from the 2nd connection, while an unlocked ID succeeds.
        for id in &ids {
            assert!(
                try_acquire_pipeline_lock_on_pool(&schema.pool, *id)
                    .await
                    .expect("try_acquire")
                    .is_none(),
                "ID {id} must be locked while batch guard is held"
            );
        }
        let other_guard = try_acquire_pipeline_lock_on_pool(&schema.pool, unlocked_id)
            .await
            .expect("try_acquire unlocked")
            .expect("unlocked ID must succeed on 2nd connection");
        other_guard.release().await;

        guard.release().await;

        // After release, all 30 IDs must be immediately re-acquirable.
        let sample = try_acquire_pipeline_lock_on_pool(&schema.pool, ids[0])
            .await
            .expect("try_acquire after release")
            .expect("released ID must be unlocked");
        sample.release().await;
    }
}
