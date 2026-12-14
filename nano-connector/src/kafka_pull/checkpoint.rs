// SPDX-License-Identifier: AGPL-3.0-or-later

//! Durable PostgreSQL checkpoint and multi-replica lease stores for native
//! cloud pull consumers (migration `409_cloud_pull_checkpoints.sql`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Durable offset checkpoint store keyed by `(source_configuration_id, partition_key)`.
///
/// The stored value is always `next_offset` (i.e. `last_acked_offset + 1`),
/// persisted ONLY after downstream durability (nanostore WAL fsync) is confirmed.
#[async_trait::async_trait]
pub trait CheckpointStore: Send + Sync {
    /// Load the next offset to fetch for `(source_id, partition_key)`, or `None`
    /// if no checkpoint exists yet.
    async fn load_offset(
        &self,
        source_id: Uuid,
        partition_key: &str,
    ) -> Result<Option<i64>, String>;

    /// Persist `next_offset` (`last_acked_offset + 1`) durably.
    async fn save_offset(
        &self,
        source_id: Uuid,
        partition_key: &str,
        next_offset: i64,
    ) -> Result<(), String>;
}

/// PostgreSQL-backed [`CheckpointStore`] writing to `public.cloud_pull_checkpoints`.
///
/// Construct via [`PgCheckpointStore::new_fenced`] in multi-replica supervisors so
/// every `save_offset` / `save_cursor` atomically checks that `owner_node` still
/// holds an unexpired lease in `public.cloud_pull_leases`, preventing a zombie
/// replica from overwriting a newer owner's checkpoint.
#[derive(Clone)]
pub struct PgCheckpointStore {
    pool: PgPool,
    owner_node: Option<String>,
}

impl PgCheckpointStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            owner_node: None,
        }
    }

    /// Construct a lease-fenced [`PgCheckpointStore`] bound to `owner_node`.
    ///
    /// `save_offset` and `save_cursor` execute an atomic SQL fence against
    /// `public.cloud_pull_leases (source_configuration_id = $1 AND owner_node = $owner
    /// AND leased_until > NOW())`, returning `Err("lease_lost: ...")` when 0 rows are
    /// affected.
    pub fn new_fenced(pool: PgPool, owner_node: impl Into<String>) -> Self {
        Self {
            pool,
            owner_node: Some(owner_node.into()),
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    pub fn owner_node(&self) -> Option<&str> {
        self.owner_node.as_deref()
    }

    /// Load the opaque JSON cursor associated with `(source_id, partition_key)`.
    pub async fn load_cursor(
        &self,
        source_id: Uuid,
        partition_key: &str,
    ) -> Result<Option<(i64, Value)>, String> {
        let row: Option<(i64, Value)> = sqlx::query_as(
            "SELECT offset_value, cursor_json \
             FROM public.cloud_pull_checkpoints \
             WHERE source_configuration_id = $1 AND partition_key = $2",
        )
        .bind(source_id)
        .bind(partition_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to load cloud_pull_checkpoints row: {e}"))?;
        Ok(row)
    }

    /// Upsert both `offset_value` and `cursor_json` for `(source_id, partition_key)`.
    ///
    /// When constructed via [`Self::new_fenced`], atomically verifies an active
    /// lease for `owner_node` in `public.cloud_pull_leases` and returns
    /// `Err("lease_lost: ...")` if the lease has expired or moved to another node.
    pub async fn save_cursor(
        &self,
        source_id: Uuid,
        partition_key: &str,
        next_offset: i64,
        cursor_json: &Value,
    ) -> Result<(), String> {
        if let Some(owner) = self.owner_node.as_deref() {
            let res = sqlx::query(
                "INSERT INTO public.cloud_pull_checkpoints \
                     (source_configuration_id, partition_key, offset_value, cursor_json, updated_at) \
                 SELECT $1::uuid, $2::text, $3::bigint, $4::jsonb, NOW() \
                 WHERE EXISTS ( \
                     SELECT 1 FROM public.cloud_pull_leases \
                     WHERE source_configuration_id = $1::uuid \
                       AND owner_node = $5::text \
                       AND leased_until > NOW() \
                 ) \
                 ON CONFLICT (source_configuration_id, partition_key) \
                 DO UPDATE SET \
                     offset_value = EXCLUDED.offset_value, \
                     cursor_json = EXCLUDED.cursor_json, \
                     updated_at = NOW()",
            )
            .bind(source_id)
            .bind(partition_key)
            .bind(next_offset)
            .bind(cursor_json)
            .bind(owner)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to upsert fenced cloud_pull_checkpoints cursor: {e}"))?;
            if res.rows_affected() == 0 {
                return Err(format!(
                    "lease_lost: node `{owner}` no longer holds an active lease for source {source_id}"
                ));
            }
            return Ok(());
        }

        sqlx::query(
            "INSERT INTO public.cloud_pull_checkpoints \
                 (source_configuration_id, partition_key, offset_value, cursor_json, updated_at) \
             VALUES ($1, $2, $3, $4, NOW()) \
             ON CONFLICT (source_configuration_id, partition_key) \
             DO UPDATE SET \
                 offset_value = EXCLUDED.offset_value, \
                 cursor_json = EXCLUDED.cursor_json, \
                 updated_at = NOW()",
        )
        .bind(source_id)
        .bind(partition_key)
        .bind(next_offset)
        .bind(cursor_json)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to upsert cloud_pull_checkpoints cursor: {e}"))?;
        Ok(())
    }
}

#[async_trait::async_trait]
impl CheckpointStore for PgCheckpointStore {
    async fn load_offset(
        &self,
        source_id: Uuid,
        partition_key: &str,
    ) -> Result<Option<i64>, String> {
        let offset: Option<i64> = sqlx::query_scalar(
            "SELECT offset_value \
             FROM public.cloud_pull_checkpoints \
             WHERE source_configuration_id = $1 AND partition_key = $2",
        )
        .bind(source_id)
        .bind(partition_key)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to load checkpoint offset: {e}"))?;
        Ok(offset)
    }

    async fn save_offset(
        &self,
        source_id: Uuid,
        partition_key: &str,
        next_offset: i64,
    ) -> Result<(), String> {
        if let Some(owner) = self.owner_node.as_deref() {
            let res = sqlx::query(
                "INSERT INTO public.cloud_pull_checkpoints \
                     (source_configuration_id, partition_key, offset_value, updated_at) \
                 SELECT $1::uuid, $2::text, $3::bigint, NOW() \
                 WHERE EXISTS ( \
                     SELECT 1 FROM public.cloud_pull_leases \
                     WHERE source_configuration_id = $1::uuid \
                       AND owner_node = $4::text \
                       AND leased_until > NOW() \
                 ) \
                 ON CONFLICT (source_configuration_id, partition_key) \
                 DO UPDATE SET \
                     offset_value = EXCLUDED.offset_value, \
                     updated_at = NOW()",
            )
            .bind(source_id)
            .bind(partition_key)
            .bind(next_offset)
            .bind(owner)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("failed to save fenced checkpoint offset: {e}"))?;
            if res.rows_affected() == 0 {
                return Err(format!(
                    "lease_lost: node `{owner}` no longer holds an active lease for source {source_id}"
                ));
            }
            return Ok(());
        }

        sqlx::query(
            "INSERT INTO public.cloud_pull_checkpoints \
                 (source_configuration_id, partition_key, offset_value, updated_at) \
             VALUES ($1, $2, $3, NOW()) \
             ON CONFLICT (source_configuration_id, partition_key) \
             DO UPDATE SET \
                 offset_value = EXCLUDED.offset_value, \
                 updated_at = NOW()",
        )
        .bind(source_id)
        .bind(partition_key)
        .bind(next_offset)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to save checkpoint offset: {e}"))?;
        Ok(())
    }
}

/// In-memory [`CheckpointStore`] for unit and integration tests.
#[derive(Debug, Default)]
pub struct MemoryCheckpointStore {
    offsets: Mutex<HashMap<(Uuid, String), i64>>,
}

impl MemoryCheckpointStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Synchronous read helper for test assertions.
    pub fn get_sync(&self, source_id: Uuid, partition_key: &str) -> Option<i64> {
        self.offsets
            .lock()
            .expect("memory checkpoint lock")
            .get(&(source_id, partition_key.to_string()))
            .copied()
    }

    /// Snapshot all stored offsets for test inspection.
    pub fn snapshot(&self) -> HashMap<(Uuid, String), i64> {
        self.offsets.lock().expect("memory checkpoint lock").clone()
    }
}

#[async_trait::async_trait]
impl CheckpointStore for MemoryCheckpointStore {
    async fn load_offset(
        &self,
        source_id: Uuid,
        partition_key: &str,
    ) -> Result<Option<i64>, String> {
        Ok(self.get_sync(source_id, partition_key))
    }

    async fn save_offset(
        &self,
        source_id: Uuid,
        partition_key: &str,
        next_offset: i64,
    ) -> Result<(), String> {
        self.offsets
            .lock()
            .expect("memory checkpoint lock")
            .insert((source_id, partition_key.to_string()), next_offset);
        Ok(())
    }
}

/// Multi-replica ownership lease store backed by `public.cloud_pull_leases`.
///
/// Prevents multiple `nano-connector-runner` pods from simultaneously consuming
/// the same `source_configuration_id`.
#[derive(Clone)]
pub struct CloudPullLeaseStore {
    pool: PgPool,
}

impl CloudPullLeaseStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Atomically claim `source_id` for `owner_node` if unleased, expired, or
    /// already owned by `owner_node`. Returns `true` when the lease is acquired.
    pub async fn try_claim(
        &self,
        source_id: Uuid,
        owner_node: &str,
        lease_ttl: Duration,
    ) -> Result<bool, String> {
        let ttl_secs = lease_ttl.as_secs_f64().max(1.0);
        let claimed: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO public.cloud_pull_leases \
                 (source_configuration_id, owner_node, leased_until, status, updated_at) \
             VALUES ($1, $2, NOW() + make_interval(secs => $3), 'running', NOW()) \
             ON CONFLICT (source_configuration_id) DO UPDATE \
             SET owner_node = EXCLUDED.owner_node, \
                 leased_until = EXCLUDED.leased_until, \
                 status = 'running', \
                 updated_at = NOW() \
             WHERE public.cloud_pull_leases.leased_until <= NOW() \
                OR public.cloud_pull_leases.owner_node = EXCLUDED.owner_node \
             RETURNING source_configuration_id",
        )
        .bind(source_id)
        .bind(owner_node)
        .bind(ttl_secs)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("failed to claim cloud_pull_leases row: {e}"))?;
        Ok(claimed.is_some())
    }

    /// Extend an active lease owned by `owner_node`. Returns `false` if the
    /// lease expired or was taken over by another node.
    pub async fn renew(
        &self,
        source_id: Uuid,
        owner_node: &str,
        lease_ttl: Duration,
    ) -> Result<bool, String> {
        let ttl_secs = lease_ttl.as_secs_f64().max(1.0);
        let res = sqlx::query(
            "UPDATE public.cloud_pull_leases \
             SET leased_until = NOW() + make_interval(secs => $3), \
                 updated_at = NOW() \
             WHERE source_configuration_id = $1 \
               AND owner_node = $2 \
               AND leased_until > NOW()",
        )
        .bind(source_id)
        .bind(owner_node)
        .bind(ttl_secs)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to renew cloud_pull_leases row: {e}"))?;
        Ok(res.rows_affected() > 0)
    }

    /// Release ownership cleanly so another replica can immediately claim the source,
    /// while preserving `events_ingested` and `last_event_at` observability columns.
    pub async fn release(&self, source_id: Uuid, owner_node: &str) -> Result<bool, String> {
        let res = sqlx::query(
            "UPDATE public.cloud_pull_leases \
             SET leased_until = NOW(), \
                 status = 'stopped', \
                 updated_at = NOW() \
             WHERE source_configuration_id = $1 \
               AND owner_node = $2",
        )
        .bind(source_id)
        .bind(owner_node)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to release cloud_pull_leases row: {e}"))?;
        Ok(res.rows_affected() > 0)
    }

    /// Record runtime progress (event delta, status, sanitized last_error) while
    /// owned by `owner_node`.
    pub async fn record_progress(
        &self,
        source_id: Uuid,
        owner_node: &str,
        events_delta: i64,
        status: &str,
        last_error: Option<&str>,
    ) -> Result<(), String> {
        let sanitized_err = last_error.map(sanitize_error_message);
        sqlx::query(
            "UPDATE public.cloud_pull_leases \
             SET events_ingested = events_ingested + $3, \
                 last_event_at = CASE WHEN $3 > 0 THEN NOW() ELSE last_event_at END, \
                 status = $4, \
                 last_error = $5, \
                 updated_at = NOW() \
             WHERE source_configuration_id = $1 \
               AND owner_node = $2",
        )
        .bind(source_id)
        .bind(owner_node)
        .bind(events_delta.max(0))
        .bind(status)
        .bind(sanitized_err)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("failed to record cloud_pull_leases progress: {e}"))?;
        Ok(())
    }
}

/// Sanitize error strings before persisting to Postgres or logging so secrets
/// cannot accidentally leak into `cloud_pull_leases.last_error`.
pub fn sanitize_error_message(raw: &str) -> String {
    let mut s: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(512)
        .collect();
    for needle in [
        "sharedaccesskey=",
        "sharedaccesssignature ",
        "bearer ",
        "splunk ",
        "client_secret=",
        "password=",
        "x-amz-security-token",
        "private_key",
        "refresh_token",
        "assertion=",
    ] {
        // `to_ascii_lowercase` preserves byte offsets 1:1 with `s`.
        let lower = s.to_ascii_lowercase();
        if let Some(idx) = lower.find(needle) {
            let prefix = &s[..idx + needle.len()];
            s = format!("{prefix}[REDACTED]");
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_checkpoint_store_round_trip() {
        let store = MemoryCheckpointStore::new();
        let src = Uuid::new_v4();
        assert_eq!(store.load_offset(src, "logs:0").await.unwrap(), None);
        store.save_offset(src, "logs:0", 125).await.unwrap();
        assert_eq!(store.load_offset(src, "logs:0").await.unwrap(), Some(125));
        store.save_offset(src, "logs:0", 130).await.unwrap();
        assert_eq!(store.get_sync(src, "logs:0"), Some(130));
    }

    #[tokio::test]
    async fn pg_checkpoint_store_new_vs_new_fenced_tracks_owner_node() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:5432/unused")
            .expect("lazy pool");
        let unfenced = PgCheckpointStore::new(pool.clone());
        assert_eq!(unfenced.owner_node(), None);
        let fenced = PgCheckpointStore::new_fenced(pool, "runner-pod-a");
        assert_eq!(fenced.owner_node(), Some("runner-pod-a"));
    }

    #[test]
    fn sanitize_error_message_redacts_secrets() {
        let msg = sanitize_error_message(
            "failed auth with SharedAccessKey=superSecret12345==;EntityPath=hub",
        );
        assert!(!msg.contains("superSecret12345"));
        assert!(msg.contains("SharedAccessKey=[REDACTED]"));

        for (raw, secret) in [
            ("Authorization: Splunk tok-super-secret-999", "tok-super-secret-999"),
            ("header X-Amz-Security-Token: IQoJb3JpZ2luX2VjSecret", "IQoJb3JpZ2luX2VjSecret"),
            ("bad key {\"private_key\":\"-----BEGIN PRIVATE KEY-----MIIEv\"}", "MIIEv"),
            ("oauth error refresh_token=1//0gSuperSecretRefresh", "1//0gSuperSecretRefresh"),
            ("sts failure assertion=eyJhbGciOiJSUzI1NiJ9.secret.sig", "eyJhbGciOiJSUzI1NiJ9"),
            ("Authorization: Bearer eyJsecret.jwt.token", "eyJsecret.jwt.token"),
        ] {
            let redacted = sanitize_error_message(raw);
            assert!(
                !redacted.contains(secret),
                "secret `{secret}` leaked in `{redacted}`"
            );
            assert!(
                redacted.contains("[REDACTED]"),
                "expected [REDACTED] in `{redacted}`"
            );
        }
    }
}
