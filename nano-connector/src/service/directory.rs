// SPDX-License-Identifier: AGPL-3.0-or-later

//! G22 / NAN-6104: where a `kind: identity` feed's rows land.
//!
//! The runner opens one [`IdentityDirectory`] per identity run from its
//! [`IdentityDirectories`]. Depending on the deployment storage engine:
//! - In pure PostgreSQL / `nanostore` mode (zero ClickHouse), [`PgDirectories`]
//!   writes directly to PostgreSQL `public.user_registry` (plus the feed's
//!   `identity_providers` row) through `FeedDirectory`.
//! - In legacy ClickHouse deployments, [`ClickHouseDirectories`] writes to the
//!   ClickHouse `user_registry` ReplacingMergeTree (plus PostgreSQL
//!   `identity_providers`) through `FeedDirectory`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use nanosiem_core::identity::IdentityRepository;
use nanosiem_core::identity::directory_feed::{DirectoryRow, FeedDirectory, provider_type_for_connector};

use super::feed::FeedDefinition;
use crate::identity::{Directory, MemoryDirectory};

/// One identity run's directory, with the provider status hooks.
#[async_trait::async_trait]
pub trait IdentityDirectory: Directory {
    /// The run started (provider `in_progress`).
    async fn started(&self) -> Result<(), String>;
    /// The run ended: record status, error, duration and rows written.
    async fn finished(&self, ok: bool, error: Option<&str>, duration_ms: i64, rows: u64);
}

/// Opens the directory of a claimed identity feed.
#[async_trait::async_trait]
pub trait IdentityDirectories: Send + Sync {
    async fn open(&self, feed: &FeedDefinition) -> Result<Arc<dyn IdentityDirectory>, String>;
}

/// The PostgreSQL `public.user_registry` behind a feed's `identity_providers`
/// row (pure PostgreSQL / `nanostore` mode, zero ClickHouse).
pub struct PgDirectories {
    repo: IdentityRepository,
}

impl PgDirectories {
    pub fn new(pool: sqlx::PgPool) -> Self {
        Self { repo: IdentityRepository::new(pool) }
    }

    pub fn with_repo(repo: IdentityRepository) -> Self {
        Self { repo }
    }
}

#[async_trait::async_trait]
impl IdentityDirectories for PgDirectories {
    async fn open(&self, feed: &FeedDefinition) -> Result<Arc<dyn IdentityDirectory>, String> {
        let provider_type = provider_type_for_connector(&feed.connector)
            .ok_or_else(|| format!("connector `{}` has no identity provider type", feed.connector))?;
        let dir = FeedDirectory::open(self.repo.clone(), feed.feed_id, &feed.name, provider_type)
            .await
            .map_err(|e| format!("identity directory: {e}"))?;
        Ok(Arc::new(FeedDirectoryAdapter(dir)))
    }
}

/// The ClickHouse `user_registry` behind a feed's `identity_providers` row.
pub struct ClickHouseDirectories {
    repo: IdentityRepository,
}

impl ClickHouseDirectories {
    pub fn new(pool: sqlx::PgPool, clickhouse: clickhouse::Client) -> Self {
        Self { repo: IdentityRepository::new_with_clickhouse(pool, clickhouse) }
    }
}

#[async_trait::async_trait]
impl IdentityDirectories for ClickHouseDirectories {
    async fn open(&self, feed: &FeedDefinition) -> Result<Arc<dyn IdentityDirectory>, String> {
        let provider_type = provider_type_for_connector(&feed.connector)
            .ok_or_else(|| format!("connector `{}` has no identity provider type", feed.connector))?;
        let dir = FeedDirectory::open(self.repo.clone(), feed.feed_id, &feed.name, provider_type)
            .await
            .map_err(|e| format!("identity directory: {e}"))?;
        Ok(Arc::new(FeedDirectoryAdapter(dir)))
    }
}

struct FeedDirectoryAdapter(FeedDirectory);

fn err(e: impl std::fmt::Display) -> String {
    format!("identity directory: {e}")
}

#[async_trait::async_trait]
impl Directory for FeedDirectoryAdapter {
    async fn upsert(&self, rows: &[DirectoryRow], patch: bool) -> Result<u64, String> {
        self.0.upsert(rows, patch).await.map_err(err)
    }
    async fn references(&self, ids: &[String]) -> Result<HashMap<String, String>, String> {
        self.0.references(ids).await.map_err(err)
    }
    async fn set_managers(&self, pairs: &[(String, String)]) -> Result<u64, String> {
        self.0.set_managers(pairs).await.map_err(err)
    }
    async fn retire_absent(&self, seen: &HashSet<String>) -> Result<u64, String> {
        self.0.retire_absent(seen).await.map_err(err)
    }
    async fn replace_groups(&self, groups: &HashMap<String, Vec<String>>) -> Result<(u64, u64), String> {
        self.0.replace_groups(groups).await.map_err(err)
    }
}

#[async_trait::async_trait]
impl IdentityDirectory for FeedDirectoryAdapter {
    async fn started(&self) -> Result<(), String> {
        self.0.mark_running().await.map_err(err)
    }
    async fn finished(&self, ok: bool, error: Option<&str>, duration_ms: i64, rows: u64) {
        let status = if ok { "completed" } else { "failed" };
        if let Err(e) = self.0.finish(status, error, duration_ms, rows).await {
            tracing::warn!(provider_id = %self.0.provider_id(), error = %e, "identity provider status was not recorded");
        }
    }
}

/// Runner without a directory: identity feeds fail with this reason.
pub const IDENTITY_UNCONFIGURED: &str =
    "identity_directory_unconfigured: this runner has no user directory configured (use PostgreSQL PgDirectories in nanostore mode or set CLICKHOUSE_URL and its credentials for ClickHouse mode)";

/// In-memory directories, one per feed (tests).
#[derive(Default)]
pub struct MemoryDirectories {
    pub feeds: std::sync::Mutex<HashMap<uuid::Uuid, Arc<MemoryFeedDirectory>>>,
}

impl MemoryDirectories {
    pub fn feed(&self, id: uuid::Uuid) -> Arc<MemoryFeedDirectory> {
        self.feeds.lock().expect("directories").entry(id).or_default().clone()
    }
}

#[async_trait::async_trait]
impl IdentityDirectories for MemoryDirectories {
    async fn open(&self, feed: &FeedDefinition) -> Result<Arc<dyn IdentityDirectory>, String> {
        Ok(self.feed(feed.feed_id))
    }
}

/// A [`MemoryDirectory`] that also records run outcomes.
#[derive(Default)]
pub struct MemoryFeedDirectory {
    pub dir: MemoryDirectory,
    pub outcomes: std::sync::Mutex<Vec<(bool, Option<String>, u64)>>,
}

#[async_trait::async_trait]
impl Directory for MemoryFeedDirectory {
    async fn upsert(&self, rows: &[DirectoryRow], patch: bool) -> Result<u64, String> {
        self.dir.upsert(rows, patch).await
    }
    async fn references(&self, ids: &[String]) -> Result<HashMap<String, String>, String> {
        self.dir.references(ids).await
    }
    async fn set_managers(&self, pairs: &[(String, String)]) -> Result<u64, String> {
        self.dir.set_managers(pairs).await
    }
    async fn retire_absent(&self, seen: &HashSet<String>) -> Result<u64, String> {
        self.dir.retire_absent(seen).await
    }
    async fn replace_groups(&self, groups: &HashMap<String, Vec<String>>) -> Result<(u64, u64), String> {
        self.dir.replace_groups(groups).await
    }
}

#[async_trait::async_trait]
impl IdentityDirectory for MemoryFeedDirectory {
    async fn started(&self) -> Result<(), String> {
        Ok(())
    }
    async fn finished(&self, ok: bool, error: Option<&str>, _duration_ms: i64, rows: u64) {
        self.outcomes.lock().expect("outcomes").push((ok, error.map(str::to_string), rows));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use uuid::Uuid;

    fn sample_feed(connector: &str) -> FeedDefinition {
        FeedDefinition {
            feed_id: Uuid::new_v4(),
            name: "test-identity-feed".into(),
            connector: connector.into(),
            spec_yaml: String::new(),
            spec_sha256: "0".repeat(64),
            source_type: connector.into(),
            schedule: None,
            config: serde_json::Map::new(),
            credential_id: None,
            vendor_credentials: HashMap::new(),
            max_run_secs: Some(600),
            consecutive_failures: 0,
        }
    }

    #[tokio::test]
    async fn pg_directories_rejects_non_identity_connector_before_db() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:5432/nanosiem")
            .expect("lazy pool");
        let repo = IdentityRepository::new_with_encryption(
            pool,
            nanosiem_core::crypto::EncryptionService::new(&[7u8; 32]),
        );
        let dirs = PgDirectories::with_repo(repo);
        let err = dirs
            .open(&sample_feed("okta_system_log"))
            .await
            .err()
            .expect("non-identity connector must be refused");
        assert!(err.contains("has no identity provider type"), "unexpected error: {err}");
    }

    #[test]
    fn identity_unconfigured_keeps_machine_prefix_and_mentions_pg_and_clickhouse() {
        assert!(IDENTITY_UNCONFIGURED.starts_with("identity_directory_unconfigured:"));
        assert!(IDENTITY_UNCONFIGURED.contains("PgDirectories"));
        assert!(IDENTITY_UNCONFIGURED.contains("CLICKHOUSE_URL"));
    }

    #[tokio::test]
    async fn memory_directories_opens_and_records_outcomes() {
        let mem = MemoryDirectories::default();
        let feed = sample_feed("okta_users");
        let dir = mem.open(&feed).await.expect("open memory dir");
        dir.started().await.expect("started");
        dir.finished(true, None, 12, 3).await;
        let outcomes = mem.feed(feed.feed_id).outcomes.lock().expect("outcomes").clone();
        assert_eq!(outcomes, vec![(true, None, 3)]);
    }
}
