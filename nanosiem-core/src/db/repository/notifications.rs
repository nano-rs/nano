// SPDX-License-Identifier: AGPL-3.0-or-later

//! Notifications Repository
//!
//! Stores and retrieves user notifications from PostgreSQL.

use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use crate::auth::RuleReadScope;
use crate::models::{NewNotification, Notification};

#[derive(Debug, Error)]
pub enum NotificationError {
    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("Notification not found: {0}")]
    NotFound(Uuid),
}

/// SQL limiting a feed to what a reader with this rule scope may see (NAN-6308).
///
/// Notifications record no tenant. A tenant-limited reader keeps the types
/// addressed to it personally, plus tuning ones whose proposal is for a readable
/// rule. The rest (disk, feeds, AI provider, system) describe the deployment.
pub fn readable_sql(rules: &RuleReadScope) -> String {
    if !rules.is_limited() {
        return "TRUE".into();
    }
    // The open edition has no tuning tables. Use compile-time #[cfg] (not runtime
    // `if cfg!(...)`) so the enterprise SQL referencing `tuning_proposals` is never
    // compiled into open builds or seen by `open_core_relation_inventory`.
    #[cfg(feature = "enterprise")]
    let tuning = format!(
        "(notification_type LIKE 'tuning\\_%' AND EXISTS ( \
             SELECT 1 FROM tuning_proposals p JOIN detection_rules r ON r.id = p.rule_id \
              WHERE notifications.link = '/rules/tuning/' || p.id::text AND {}))",
        rules.allows_sql("r.tags")
    );
    #[cfg(not(feature = "enterprise"))]
    let tuning = "FALSE".to_string();
    format!(
        "(notification_type IN ('case_mention', 'case_assigned', 'case_status_change', \
              'case_escalated', 'case_shared', 'case_access_removed', 'alert_assigned', \
              'notebook_mention', 'report_ready', 'search_completed', 'search_failed', \
              'search_access_removed') \
          OR {tuning})"
    )
}

/// Notifications repository
pub struct NotificationRepository {
    pool: PgPool,
}

impl NotificationRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Create a new notification
    pub async fn create(
        &self,
        notification: &NewNotification,
    ) -> Result<Notification, NotificationError> {
        let result = sqlx::query_as::<_, Notification>(
            r#"
            INSERT INTO notifications (user_id, notification_type, title, message, link, metadata)
            VALUES ($1, $2, $3, $4, $5, $6)
            RETURNING *
            "#,
        )
        .bind(notification.user_id)
        .bind(notification.notification_type.to_string())
        .bind(&notification.title)
        .bind(&notification.message)
        .bind(&notification.link)
        .bind(&notification.metadata)
        .fetch_one(&self.pool)
        .await?;

        Ok(result)
    }

    /// Get notification by ID
    pub async fn get(&self, id: Uuid) -> Result<Notification, NotificationError> {
        let result = sqlx::query_as::<_, Notification>(
            r#"
            SELECT * FROM notifications WHERE id = $1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(NotificationError::NotFound(id))?;

        Ok(result)
    }

    /// List notifications for a user. `readable` limits this and the other
    /// feed calls, see [`readable_sql`].
    pub async fn list_for_user(
        &self,
        user_id: Uuid,
        limit: i64,
        unread_only: bool,
        readable: &RuleReadScope,
    ) -> Result<Vec<Notification>, NotificationError> {
        let sql = format!(
            "SELECT * FROM notifications \
             WHERE user_id = $1 AND (NOT $3 OR read_at IS NULL) AND {} \
             ORDER BY created_at DESC LIMIT $2",
            readable_sql(readable)
        );
        Ok(sqlx::query_as::<_, Notification>(sqlx::AssertSqlSafe(sql))
            .bind(user_id)
            .bind(limit)
            .bind(unread_only)
            .fetch_all(&self.pool)
            .await?)
    }

    /// Get unread notification count for a user
    pub async fn get_unread_count(
        &self,
        user_id: Uuid,
        readable: &RuleReadScope,
    ) -> Result<i64, NotificationError> {
        let sql = format!(
            "SELECT COUNT(*) FROM notifications \
             WHERE user_id = $1 AND read_at IS NULL AND {}",
            readable_sql(readable)
        );
        Ok(sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(user_id)
            .fetch_one(&self.pool)
            .await?)
    }

    /// Mark a notification as read. One the reader may not see is not found.
    pub async fn mark_read(
        &self,
        id: Uuid,
        readable: &RuleReadScope,
    ) -> Result<Notification, NotificationError> {
        let sql = format!(
            "UPDATE notifications SET read_at = NOW() WHERE id = $1 AND {} RETURNING *",
            readable_sql(readable)
        );
        sqlx::query_as::<_, Notification>(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(NotificationError::NotFound(id))
    }

    /// Mark all notifications as read for a user
    pub async fn mark_all_read(
        &self,
        user_id: Uuid,
        readable: &RuleReadScope,
    ) -> Result<i64, NotificationError> {
        let sql = format!(
            "UPDATE notifications SET read_at = NOW() \
             WHERE user_id = $1 AND read_at IS NULL AND {}",
            readable_sql(readable)
        );
        let result = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(user_id)
            .execute(&self.pool)
            .await?;

        Ok(result.rows_affected() as i64)
    }

    /// NAN-5450: retention for the bell. Deletes read notifications older
    /// than `read_days` and every notification older than `any_days`, in
    /// batches of `batch` rows so a first run on a large table never holds one
    /// long transaction. Returns the rows deleted.
    pub async fn prune(&self, read_days: i64, any_days: i64, batch: i64) -> Result<i64, NotificationError> {
        let mut total = 0i64;
        loop {
            let deleted = sqlx::query(
                r#"
                DELETE FROM notifications
                WHERE ctid IN (
                    SELECT ctid FROM notifications
                    WHERE (read_at IS NOT NULL AND created_at < NOW() - INTERVAL '1 day' * $1)
                       OR created_at < NOW() - INTERVAL '1 day' * $2
                    LIMIT $3
                )
                "#,
            )
            .bind(read_days)
            .bind(any_days)
            .bind(batch)
            .execute(&self.pool)
            .await?
            .rows_affected() as i64;
            total += deleted;
            if deleted < batch {
                return Ok(total);
            }
        }
    }

    /// Delete old notifications (for cleanup)
    pub async fn delete_old(&self, days: i64) -> Result<i64, NotificationError> {
        let result = sqlx::query(
            r#"
            DELETE FROM notifications
            WHERE created_at < NOW() - INTERVAL '1 day' * $1
            "#,
        )
        .bind(days)
        .execute(&self.pool)
        .await?;

        Ok(result.rows_affected() as i64)
    }
}
