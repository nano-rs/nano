// SPDX-License-Identifier: AGPL-3.0-or-later

//! Health issue tracking repository

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use thiserror::Error;
use uuid::Uuid;

use super::types::{HealthIssue, HealthIssueType};
use crate::models::notification::NotificationType;

/// One in-app notification per active admin ($1 type, $2 title, $3 message,
/// $4 link, $5 metadata).
const NOTIFY_ADMINS_SQL: &str = r#"
    INSERT INTO notifications (
        user_id, notification_type, title, message, link, metadata
    )
    SELECT DISTINCT
        u.id, $1, $2, $3, $4, $5
    FROM users u
    WHERE u.status = 'active'
      AND EXISTS (
          SELECT 1 FROM user_groups ug
          JOIN group_roles gr ON gr.group_id = ug.group_id
          JOIN roles r ON r.id = gr.role_id
          WHERE ug.user_id = u.id AND r.name = 'Admin'
      )
"#;

/// One in-app notification per active global admin (excludes admins restricted
/// to a specific `tenant:*` role so deployment-wide telemetry is never leaked
/// to tenant-scoped admins; NAN-6187 P2-9).
const NOTIFY_GLOBAL_ADMINS_SQL: &str = r#"
    INSERT INTO notifications (
        user_id, notification_type, title, message, link, metadata
    )
    SELECT DISTINCT
        u.id, $1, $2, $3, $4, $5
    FROM users u
    WHERE u.status = 'active'
      AND EXISTS (
          SELECT 1 FROM user_groups ug
          JOIN group_roles gr ON gr.group_id = ug.group_id
          JOIN roles r ON r.id = gr.role_id
          WHERE ug.user_id = u.id AND r.name = 'Admin'
      )
      AND NOT EXISTS (
          SELECT 1 FROM user_groups ug
          JOIN group_roles gr ON gr.group_id = ug.group_id
          JOIN roles r ON r.id = gr.role_id
          WHERE ug.user_id = u.id AND r.name LIKE 'tenant:%'
      )
"#;

/// One in-app notification per active admin eligible for `$6` (tenant_id):
/// global admins (no `tenant:*` role) plus admins holding `tenant:<$6>`.
/// Excludes admins scoped to a different `tenant:*` role.
const NOTIFY_ADMINS_FOR_TENANT_SQL: &str = r#"
    INSERT INTO notifications (
        user_id, notification_type, title, message, link, metadata
    )
    SELECT DISTINCT
        u.id, $1, $2, $3, $4, $5
    FROM users u
    WHERE u.status = 'active'
      AND EXISTS (
          SELECT 1 FROM user_groups ug
          JOIN group_roles gr ON gr.group_id = ug.group_id
          JOIN roles r ON r.id = gr.role_id
          WHERE ug.user_id = u.id AND r.name = 'Admin'
      )
      AND (
          NOT EXISTS (
              SELECT 1 FROM user_groups ug
              JOIN group_roles gr ON gr.group_id = ug.group_id
              JOIN roles r ON r.id = gr.role_id
              WHERE ug.user_id = u.id AND r.name LIKE 'tenant:%'
          )
          OR EXISTS (
              SELECT 1 FROM user_groups ug
              JOIN group_roles gr ON gr.group_id = ug.group_id
              JOIN roles r ON r.id = gr.role_id
              WHERE ug.user_id = u.id AND r.name = 'tenant:' || $6
          )
      )
"#;


/// Notification payload inserted transactionally with a health-issue claim.
pub struct HealthNotification {
    pub notification_type: NotificationType,
    pub title: String,
    pub message: Option<String>,
    pub link: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Error, Debug)]
pub enum HealthRepositoryError {
    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),
    #[error("Issue not found: {0}")]
    NotFound(String),
}

pub struct HealthRepository {
    pool: PgPool,
}

impl HealthRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Find an active (unresolved) issue by type and key
    pub async fn find_active_issue(
        &self,
        issue_type: &str,
        issue_key: &str,
    ) -> Result<Option<HealthIssue>, HealthRepositoryError> {
        let row = sqlx::query(
            r#"
            SELECT id, issue_type, issue_key, first_detected_at, resolved_at, notification_sent
            FROM health_issue_tracker
            WHERE issue_type = $1 AND issue_key = $2 AND resolved_at IS NULL
            "#,
        )
        .bind(issue_type)
        .bind(issue_key)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row.map(|r| HealthIssue {
            id: r.get("id"),
            issue_type: r.get("issue_type"),
            issue_key: r.get("issue_key"),
            first_detected_at: r.get("first_detected_at"),
            resolved_at: r.get("resolved_at"),
            notification_sent: r.get("notification_sent"),
        }))
    }

    /// Create a new health issue
    pub async fn create_issue(
        &self,
        issue_type: &str,
        issue_key: &str,
    ) -> Result<HealthIssue, HealthRepositoryError> {
        let row = sqlx::query(
            r#"
            INSERT INTO health_issue_tracker (issue_type, issue_key)
            VALUES ($1, $2)
            ON CONFLICT (issue_type, issue_key) DO UPDATE
                SET resolved_at = NULL, first_detected_at = NOW(), notification_sent = false
            RETURNING id, issue_type, issue_key, first_detected_at, resolved_at, notification_sent
            "#,
        )
        .bind(issue_type)
        .bind(issue_key)
        .fetch_one(&self.pool)
        .await?;

        Ok(HealthIssue {
            id: row.get("id"),
            issue_type: row.get("issue_type"),
            issue_key: row.get("issue_key"),
            first_detected_at: row.get("first_detected_at"),
            resolved_at: row.get("resolved_at"),
            notification_sent: row.get("notification_sent"),
        })
    }

    /// Reopen/create an issue and notify admins exactly once in one transaction.
    ///
    /// `Some(recipient_count)` means this caller won the notification claim;
    /// `None` means another scheduler already completed it for this active issue.
    pub async fn notify_issue_once(
        &self,
        issue_type: &str,
        issue_key: &str,
        notification: &HealthNotification,
    ) -> Result<Option<u64>, HealthRepositoryError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            r#"
            INSERT INTO health_issue_tracker (issue_type, issue_key)
            VALUES ($1, $2)
            ON CONFLICT (issue_type, issue_key) DO UPDATE SET
                resolved_at = NULL,
                first_detected_at = CASE
                    WHEN health_issue_tracker.resolved_at IS NOT NULL THEN NOW()
                    ELSE health_issue_tracker.first_detected_at
                END,
                notification_sent = CASE
                    WHEN health_issue_tracker.resolved_at IS NOT NULL THEN false
                    ELSE COALESCE(health_issue_tracker.notification_sent, false)
                END
            RETURNING id
            "#,
        )
        .bind(issue_type)
        .bind(issue_key)
        .fetch_one(&mut *tx)
        .await?;
        let issue_id: Uuid = row.get("id");

        let claimed = sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE health_issue_tracker
            SET notification_sent = true
            WHERE id = $1 AND COALESCE(notification_sent, false) = false
            RETURNING id
            "#,
        )
        .bind(issue_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();

        if !claimed {
            tx.commit().await?;
            return Ok(None);
        }

        let inserted = sqlx::query(NOTIFY_ADMINS_SQL)
        .bind(notification.notification_type.to_string())
        .bind(&notification.title)
        .bind(&notification.message)
        .bind(&notification.link)
        .bind(&notification.metadata)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        Ok(Some(inserted))
    }

    /// Reopen/create a tracked health issue and notify eligible admins once per
    /// episode, returning `(tracker_row_id, first_detected_at, newly_claimed)`.
    ///
    /// - When `tenant_id` is `Some(tid)`, notifies global admins plus admins of
    ///   `tenant:<tid>` (never admins of other tenants).
    /// - When `tenant_id` is `None` (deployment-wide scan), notifies ONLY global
    ///   admins (excludes any `tenant:*`-scoped admin so deployment-wide counts
    ///   never leak across tenant boundaries; NAN-6187 P2-9).
    /// - Returns `(id, first_detected_at)` so callers can derive a unique-per-episode
    ///   incident ID for PagerDuty `dedup_key` and `idempotency_key` even when the
    ///   same `(issue_type, issue_key)` row is reopened across separate outages.
    pub async fn notify_issue_once_for_tenant(
        &self,
        tenant_id: Option<&str>,
        issue_type: &str,
        issue_key: &str,
        notification: &HealthNotification,
    ) -> Result<(Uuid, DateTime<Utc>, bool), HealthRepositoryError> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            r#"
            INSERT INTO health_issue_tracker (issue_type, issue_key)
            VALUES ($1, $2)
            ON CONFLICT (issue_type, issue_key) DO UPDATE SET
                resolved_at = NULL,
                first_detected_at = CASE
                    WHEN health_issue_tracker.resolved_at IS NOT NULL THEN NOW()
                    ELSE health_issue_tracker.first_detected_at
                END,
                notification_sent = CASE
                    WHEN health_issue_tracker.resolved_at IS NOT NULL THEN false
                    ELSE COALESCE(health_issue_tracker.notification_sent, false)
                END
            RETURNING id, first_detected_at
            "#,
        )
        .bind(issue_type)
        .bind(issue_key)
        .fetch_one(&mut *tx)
        .await?;
        let issue_id: Uuid = row.get("id");
        let first_detected_at: DateTime<Utc> = row.get("first_detected_at");

        let claimed = sqlx::query_scalar::<_, Uuid>(
            r#"
            UPDATE health_issue_tracker
            SET notification_sent = true
            WHERE id = $1 AND COALESCE(notification_sent, false) = false
            RETURNING id
            "#,
        )
        .bind(issue_id)
        .fetch_optional(&mut *tx)
        .await?
        .is_some();

        if !claimed {
            tx.commit().await?;
            return Ok((issue_id, first_detected_at, false));
        }

        if let Some(tid) = tenant_id {
            sqlx::query(NOTIFY_ADMINS_FOR_TENANT_SQL)
                .bind(notification.notification_type.to_string())
                .bind(&notification.title)
                .bind(&notification.message)
                .bind(&notification.link)
                .bind(&notification.metadata)
                .bind(tid)
                .execute(&mut *tx)
                .await?;
        } else {
            sqlx::query(NOTIFY_GLOBAL_ADMINS_SQL)
                .bind(notification.notification_type.to_string())
                .bind(&notification.title)
                .bind(&notification.message)
                .bind(&notification.link)
                .bind(&notification.metadata)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;

        Ok((issue_id, first_detected_at, true))
    }

    /// NAN-5450: one notification to every active admin, no issue tracking
    /// (the caller rate-limits: the hourly imminent-disk reminder). Returns
    /// the recipients.
    pub async fn notify_admins(&self, notification: &HealthNotification) -> Result<u64, HealthRepositoryError> {
        Ok(sqlx::query(NOTIFY_ADMINS_SQL)
            .bind(notification.notification_type.to_string())
            .bind(&notification.title)
            .bind(&notification.message)
            .bind(&notification.link)
            .bind(&notification.metadata)
            .execute(&self.pool)
            .await?
            .rows_affected())
    }

    /// Notify active admins eligible for `tenant_id` (global admins plus admins
    /// scoped to `tenant:<tenant_id>`), excluding admins scoped to other tenants.
    pub async fn notify_admins_for_tenant(
        &self,
        tenant_id: &str,
        notification: &HealthNotification,
    ) -> Result<u64, HealthRepositoryError> {
        Ok(sqlx::query(NOTIFY_ADMINS_FOR_TENANT_SQL)
            .bind(notification.notification_type.to_string())
            .bind(&notification.title)
            .bind(&notification.message)
            .bind(&notification.link)
            .bind(&notification.metadata)
            .bind(tenant_id)
            .execute(&self.pool)
            .await?
            .rows_affected())
    }

    /// Mark an issue as resolved
    pub async fn resolve_issue(
        &self,
        issue_type: &str,
        issue_key: &str,
    ) -> Result<(), HealthRepositoryError> {
        sqlx::query(
            r#"
            UPDATE health_issue_tracker
            SET resolved_at = NOW()
            WHERE issue_type = $1 AND issue_key = $2 AND resolved_at IS NULL
            "#,
        )
        .bind(issue_type)
        .bind(issue_key)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// NAN-5785: resolve the open data-feed issues (in-app notification
    /// de-duplication rows; `issue_key` is the source id) of deleted log
    /// sources.
    pub async fn resolve_data_feed_issues(
        &self,
        source_ids: &[Uuid],
    ) -> Result<u64, HealthRepositoryError> {
        if source_ids.is_empty() {
            return Ok(0);
        }
        let keys: Vec<String> = source_ids.iter().map(Uuid::to_string).collect();
        let result = sqlx::query(
            r#"
            UPDATE health_issue_tracker
            SET resolved_at = NOW()
            WHERE issue_type = $1 AND issue_key = ANY($2) AND resolved_at IS NULL
            "#,
        )
        .bind(HealthIssueType::DataFeed.to_string())
        .bind(&keys)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// NAN-5785: resolve open data-feed issues whose log source no longer
    /// exists. This row only de-duplicates the in-app admin notification (the
    /// alert itself lives in `system_health_events` and is never closed by a
    /// delete), so closing it for a source that is gone is quiet bookkeeping.
    /// A disabled source keeps its issue.
    pub async fn resolve_orphaned_data_feed_issues(&self) -> Result<u64, HealthRepositoryError> {
        let result = sqlx::query(
            r#"
            UPDATE health_issue_tracker t
            SET resolved_at = NOW()
            WHERE t.issue_type = $1 AND t.resolved_at IS NULL
              AND NOT EXISTS (SELECT 1 FROM log_sources ls WHERE ls.id::text = t.issue_key)
            "#,
        )
        .bind(HealthIssueType::DataFeed.to_string())
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    /// Mark that a notification was sent for an issue
    pub async fn mark_notification_sent(
        &self,
        issue_id: Uuid,
    ) -> Result<(), HealthRepositoryError> {
        sqlx::query(
            r#"
            UPDATE health_issue_tracker
            SET notification_sent = true
            WHERE id = $1
            "#,
        )
        .bind(issue_id)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    /// List all active issues
    pub async fn list_active_issues(&self) -> Result<Vec<HealthIssue>, HealthRepositoryError> {
        let rows = sqlx::query(
            r#"
            SELECT id, issue_type, issue_key, first_detected_at, resolved_at, notification_sent
            FROM health_issue_tracker
            WHERE resolved_at IS NULL
            ORDER BY first_detected_at ASC
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .iter()
            .map(|r| HealthIssue {
                id: r.get("id"),
                issue_type: r.get("issue_type"),
                issue_key: r.get("issue_key"),
                first_detected_at: r.get("first_detected_at"),
                resolved_at: r.get("resolved_at"),
                notification_sent: r.get("notification_sent"),
            })
            .collect())
    }

    /// Get users with the Admin role for notifications
    /// Finds users who have Admin role through group membership (via user_groups -> group_roles)
    pub async fn get_admin_user_ids(&self) -> Result<Vec<Uuid>, HealthRepositoryError> {
        let rows = sqlx::query(
            r#"
            SELECT DISTINCT u.id
            FROM users u
            WHERE u.status = 'active'
              AND EXISTS (
                  SELECT 1 FROM user_groups ug
                  JOIN group_roles gr ON gr.group_id = ug.group_id
                  JOIN roles r ON r.id = gr.role_id
                  WHERE ug.user_id = u.id AND r.name = 'Admin'
              )
            "#,
        )
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.iter().map(|r| r.get("id")).collect())
    }

    /// Check if AI provider monitoring is enabled in system settings
    pub async fn is_ai_monitoring_enabled(&self) -> Result<bool, HealthRepositoryError> {
        let enabled: bool = sqlx::query_scalar(
            "SELECT COALESCE(ai_monitoring_enabled, false) FROM system_settings WHERE id = 'default'"
        )
        .fetch_optional(&self.pool)
        .await?
        // Missing settings row → disabled. AI provider monitoring polls the
        // provider on a schedule and costs API tokens, so it must be opt-in;
        // defaulting a missing row to enabled re-introduced the token drain
        // this setting is meant to gate (NAN-1685).
        .unwrap_or(false);

        Ok(enabled)
    }

    /// Check if feed staleness monitoring is enabled in system settings
    pub async fn is_feed_monitoring_enabled(&self) -> Result<bool, HealthRepositoryError> {
        let enabled: bool = sqlx::query_scalar(
            "SELECT COALESCE(feed_monitoring_enabled, true) FROM system_settings WHERE id = 'default'"
        )
        .fetch_optional(&self.pool)
        .await?
        .unwrap_or(true);

        Ok(enabled)
    }
}
