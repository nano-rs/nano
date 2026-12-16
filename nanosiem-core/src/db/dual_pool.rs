// SPDX-License-Identifier: AGPL-3.0-or-later

//! Dual database connection pool management for PostgreSQL and ClickHouse
//!
//! This module provides a unified interface for managing connections to both
//! PostgreSQL (for metadata, configuration, alerts) and ClickHouse (for log storage).

use clickhouse::Client as ClickHouseClient;
use sqlx::postgres::{PgPool, PgPoolOptions};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Errors that can occur when working with the dual database pool
#[derive(Error, Debug)]
pub enum DualPoolError {
    #[error("PostgreSQL connection failed: {0}")]
    PostgresConnectionError(String),

    #[error("ClickHouse connection failed: {0}")]
    ClickHouseConnectionError(String),

    #[error("PostgreSQL health check failed: {0}")]
    PostgresHealthCheckError(String),

    /// PostgreSQL is reachable, but the one-shot migrator has not applied the
    /// schema embedded in this serving binary.
    #[error("PostgreSQL schema is behind: {0}")]
    PostgresSchemaBehind(String),

    #[error("ClickHouse health check failed: {0}")]
    ClickHouseHealthCheckError(String),

    #[error("Configuration error: {0}")]
    ConfigError(String),

    #[error("Both databases failed health check - PostgreSQL: {postgres_error}, ClickHouse: {clickhouse_error}")]
    BothDatabasesUnhealthy {
        postgres_error: String,
        clickhouse_error: String,
    },

    /// ClickHouse is reachable but the schema is behind the binary — some
    /// migrations from `/clickhouse/*.sql` are not yet applied. Distinct from
    /// connection errors so callers can hard-fail (rather than silently
    /// falling back to PostgreSQL-only mode against a stale ClickHouse).
    /// Run the `clickhouse_migrator` binary to bring the schema forward.
    /// See NAN-607.
    #[error("ClickHouse schema is behind: {0}")]
    SchemaBehind(String),
}

/// Configuration for dual database connections
#[derive(Debug, Clone)]
pub struct DualPoolConfig {
    /// PostgreSQL connection URL
    pub postgres_url: String,
    /// ClickHouse connection URL (e.g., "http://localhost:8123")
    pub clickhouse_url: String,
    /// ClickHouse database name
    pub clickhouse_database: String,
    /// ClickHouse username (runtime user - no DDL permissions)
    pub clickhouse_user: String,
    /// ClickHouse password (runtime user)
    pub clickhouse_password: String,
    /// ClickHouse admin username (for migrations - has DDL permissions)
    pub clickhouse_admin_user: Option<String>,
    /// ClickHouse admin password (for migrations)
    pub clickhouse_admin_password: Option<String>,
    /// NAN-2001: raw-SQL feature identity (audit-capable, read-only). Its GRANT
    /// SELECT list IS the raw-SQL table allowlist. Username defaults to
    /// `nanosiem_rawsql`; password is REQUIRED (boot fails if absent — no
    /// fallback to the broad `nanosiem` client).
    pub clickhouse_rawsql_user: String,
    pub clickhouse_rawsql_password: Option<String>,
    /// NAN-2001: raw-SQL feature identity for callers WITHOUT `audit:view`
    /// (narrower grants + a RESTRICTIVE `source_type!='audit'` row policy).
    /// Username defaults to `nanosiem_rawsql_noaudit`; password REQUIRED.
    pub clickhouse_rawsql_noaudit_user: String,
    pub clickhouse_rawsql_noaudit_password: Option<String>,
    /// NAN-5470: the interactive search identity (`nanosiem_search`, own
    /// profile and hourly quota). The API's AI search paths (pivt notebook
    /// chat, meloD data access) use it through [`DualPool::clickhouse_search`].
    /// Optional: unset (older .env, dev stacks) keeps those paths on the
    /// runtime client. nano-search itself sets it as its `CLICKHOUSE_USER`.
    pub clickhouse_search_user: String,
    pub clickhouse_search_password: Option<String>,
    /// Maximum PostgreSQL connections
    pub pg_max_connections: u32,
    /// Minimum PostgreSQL connections
    pub pg_min_connections: u32,
    /// Maximum ClickHouse connections (used for connection pool sizing)
    pub ch_max_connections: u32,
    /// PostgreSQL connection timeout in seconds
    pub pg_connect_timeout_secs: u64,
    /// ClickHouse connection timeout in seconds
    pub ch_connect_timeout_secs: u64,
    /// PostgreSQL idle timeout in seconds
    pub pg_idle_timeout_secs: u64,
    /// PostgreSQL max connection lifetime in seconds
    pub pg_max_lifetime_secs: u64,
    /// Test PostgreSQL connections before use
    pub pg_test_before_acquire: bool,
}

/// Connection pool defaults.
///
/// **Multi-node sizing:** With N API nodes, total PostgreSQL connections =
/// N × pg_max_connections. Ensure PostgreSQL `max_connections` ≥ (N × 20) + 20 headroom.
/// For 3 API nodes + 1 search node: recommend `max_connections` ≥ 100.
///
/// All pool sizes are configurable via environment variables:
/// `PG_MAX_CONNECTIONS`, `PG_MIN_CONNECTIONS`, `CH_MAX_CONNECTIONS`.
impl Default for DualPoolConfig {
    fn default() -> Self {
        Self {
            postgres_url: "postgres://localhost/nanosiem".to_string(),
            clickhouse_url: "http://localhost:8123".to_string(),
            clickhouse_database: "nanosiem".to_string(),
            // Never the passwordless `default` user: nano's users.d keeps it
            // container-local, so a network client cannot log in as it.
            clickhouse_user: "nanosiem".to_string(),
            clickhouse_password: String::new(),
            clickhouse_admin_user: None,
            clickhouse_admin_password: None,
            clickhouse_rawsql_user: "nanosiem_rawsql".to_string(),
            clickhouse_rawsql_password: None,
            clickhouse_rawsql_noaudit_user: "nanosiem_rawsql_noaudit".to_string(),
            clickhouse_rawsql_noaudit_password: None,
            clickhouse_search_user: "nanosiem_search".to_string(),
            clickhouse_search_password: None,
            pg_max_connections: 20, // Increased for tuning workload
            pg_min_connections: 2,  // Maintain ready connections
            ch_max_connections: 10,
            pg_connect_timeout_secs: 30,
            ch_connect_timeout_secs: 30,
            pg_idle_timeout_secs: 600,
            pg_max_lifetime_secs: 1800, // 30 minutes
            pg_test_before_acquire: true,
        }
    }
}

impl DualPoolConfig {
    /// Create a new configuration from environment variables
    ///
    /// Environment variables:
    /// - `DATABASE_URL`: PostgreSQL connection URL
    /// - `CLICKHOUSE_URL`: ClickHouse HTTP interface URL
    /// - `CLICKHOUSE_DATABASE`: ClickHouse database name
    /// - `CLICKHOUSE_USER`: ClickHouse username for runtime queries (default: "nanosiem")
    /// - `CLICKHOUSE_PASSWORD`: ClickHouse password for runtime user (default: empty)
    /// - `CLICKHOUSE_ADMIN_USER`: ClickHouse admin username for migrations (optional, defaults to CLICKHOUSE_USER)
    /// - `CLICKHOUSE_ADMIN_PASSWORD`: ClickHouse admin password for migrations (optional, defaults to CLICKHOUSE_PASSWORD)
    /// - `PG_MAX_CONNECTIONS`: Maximum PostgreSQL connections (default: 10)
    /// - `CH_MAX_CONNECTIONS`: Maximum ClickHouse connections (default: 10)
    /// - `PG_CONNECT_TIMEOUT`: PostgreSQL connection timeout in seconds (default: 30)
    /// - `CH_CONNECT_TIMEOUT`: ClickHouse connection timeout in seconds (default: 30)
    pub fn from_env() -> Result<Self, DualPoolError> {
        let clickhouse_url = std::env::var("CLICKHOUSE_URL").map_err(|_| {
            DualPoolError::ConfigError(
                "CLICKHOUSE_URL environment variable is required".to_string(),
            )
        })?;
        Self::from_env_with_clickhouse_url(clickhouse_url)
    }

    /// [`Self::from_env`] with the ClickHouse URL given by the caller instead
    /// of read from `CLICKHOUSE_URL`. Tests use it so their own
    /// `CLICKHOUSE_TEST_URL` wins over a `CLICKHOUSE_URL` the shell may export
    /// for a developer's local stack (NAN-5964). `DATABASE_URL` is still required.
    pub fn from_env_with_clickhouse_url(clickhouse_url: String) -> Result<Self, DualPoolError> {
        let postgres_url = std::env::var("DATABASE_URL").map_err(|_| {
            DualPoolError::ConfigError("DATABASE_URL environment variable is required".to_string())
        })?;
        Ok(Self::from_env_with_urls(postgres_url, clickhouse_url))
    }

    /// [`Self::from_env`] with both database URLs given by the caller; every
    /// other setting still comes from the environment. Tests pass URLs from
    /// the `nanosiem-test-db` helper, so `DATABASE_URL` / `CLICKHOUSE_URL`
    /// exported for a developer's local stack are never read (NAN-5967).
    pub fn from_env_with_urls(postgres_url: String, clickhouse_url: String) -> Self {
        let clickhouse_database =
            std::env::var("CLICKHOUSE_DATABASE").unwrap_or_else(|_| "nanosiem".to_string());

        let clickhouse_user =
            std::env::var("CLICKHOUSE_USER").unwrap_or_else(|_| "nanosiem".to_string());

        let clickhouse_password = std::env::var("CLICKHOUSE_PASSWORD").unwrap_or_default();

        // Admin credentials for migrations (optional - falls back to runtime credentials)
        let clickhouse_admin_user = std::env::var("CLICKHOUSE_ADMIN_USER").ok();
        let clickhouse_admin_password = std::env::var("CLICKHOUSE_ADMIN_PASSWORD").ok();

        // NAN-2001: raw-SQL feature identities. Username overridable; password
        // REQUIRED (validated at DualPool::new — boot fails closed if absent).
        let clickhouse_rawsql_user =
            std::env::var("CLICKHOUSE_RAWSQL_USER").unwrap_or_else(|_| "nanosiem_rawsql".to_string());
        let clickhouse_rawsql_password = std::env::var("CLICKHOUSE_RAWSQL_PASSWORD").ok();
        let clickhouse_rawsql_noaudit_user = std::env::var("CLICKHOUSE_RAWSQL_NOAUDIT_USER")
            .unwrap_or_else(|_| "nanosiem_rawsql_noaudit".to_string());
        let clickhouse_rawsql_noaudit_password =
            std::env::var("CLICKHOUSE_RAWSQL_NOAUDIT_PASSWORD").ok();
        // NAN-5470: interactive search identity (optional, see the field).
        let clickhouse_search_user =
            std::env::var("CLICKHOUSE_SEARCH_USER").unwrap_or_else(|_| "nanosiem_search".to_string());
        let clickhouse_search_password = std::env::var("CLICKHOUSE_SEARCH_PASSWORD")
            .ok()
            .filter(|p| !p.trim().is_empty());

        let pg_max_connections = std::env::var("PG_MAX_CONNECTIONS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(20);

        let pg_min_connections = std::env::var("PG_MIN_CONNECTIONS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(2);

        let ch_max_connections = std::env::var("CH_MAX_CONNECTIONS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(10);

        let pg_connect_timeout_secs = std::env::var("PG_CONNECT_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(30);

        let ch_connect_timeout_secs = std::env::var("CH_CONNECT_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(30);

        let pg_idle_timeout_secs = std::env::var("PG_IDLE_TIMEOUT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(600);

        let pg_max_lifetime_secs = std::env::var("PG_MAX_LIFETIME")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1800);

        let pg_test_before_acquire = std::env::var("PG_TEST_BEFORE_ACQUIRE")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(true);

        Self {
            postgres_url,
            clickhouse_url,
            clickhouse_database,
            clickhouse_user,
            clickhouse_password,
            clickhouse_admin_user,
            clickhouse_admin_password,
            clickhouse_rawsql_user,
            clickhouse_rawsql_password,
            clickhouse_rawsql_noaudit_user,
            clickhouse_rawsql_noaudit_password,
            clickhouse_search_user,
            clickhouse_search_password,
            pg_max_connections,
            pg_min_connections,
            ch_max_connections,
            pg_connect_timeout_secs,
            ch_connect_timeout_secs,
            pg_idle_timeout_secs,
            pg_max_lifetime_secs,
            pg_test_before_acquire,
        }
    }

    /// Create configuration with explicit values (useful for testing)
    pub fn new(
        postgres_url: impl Into<String>,
        clickhouse_url: impl Into<String>,
        clickhouse_database: impl Into<String>,
    ) -> Self {
        Self {
            postgres_url: postgres_url.into(),
            clickhouse_url: clickhouse_url.into(),
            clickhouse_database: clickhouse_database.into(),
            ..Default::default()
        }
    }

    /// Create configuration with authentication (useful for testing)
    pub fn with_auth(
        postgres_url: impl Into<String>,
        clickhouse_url: impl Into<String>,
        clickhouse_database: impl Into<String>,
        clickhouse_user: impl Into<String>,
        clickhouse_password: impl Into<String>,
    ) -> Self {
        Self {
            postgres_url: postgres_url.into(),
            clickhouse_url: clickhouse_url.into(),
            clickhouse_database: clickhouse_database.into(),
            clickhouse_user: clickhouse_user.into(),
            clickhouse_password: clickhouse_password.into(),
            ..Default::default()
        }
    }

    /// Create a ClickHouse client with admin credentials for running migrations
    ///
    /// If admin credentials are not configured, falls back to runtime credentials.
    /// Returns the client and whether admin credentials were used.
    pub fn create_admin_clickhouse_client(&self) -> (ClickHouseClient, bool) {
        let (user, password, is_admin) =
            match (&self.clickhouse_admin_user, &self.clickhouse_admin_password) {
                (Some(user), Some(password)) => (user.clone(), password.clone(), true),
                _ => (
                    self.clickhouse_user.clone(),
                    self.clickhouse_password.clone(),
                    false,
                ),
            };

        let mut client = super::clickhouse_transport::client()
            .with_url(&self.clickhouse_url)
            .with_database(&self.clickhouse_database)
            .with_user(&user);

        if !password.is_empty() {
            client = client.with_password(&password);
        }

        if is_admin {
            tracing::info!(
                "Using admin credentials for ClickHouse migrations (user: {})",
                user
            );
        } else {
            tracing::warn!(
                "No admin credentials configured (CLICKHOUSE_ADMIN_USER/PASSWORD), \
                 using runtime user '{}' for migrations. This may fail if DDL is restricted.",
                user
            );
        }

        (client, is_admin)
    }
}

/// Health status for both database connections
#[derive(Debug, Clone)]
pub struct HealthStatus {
    /// Whether PostgreSQL is healthy
    pub postgres_healthy: bool,
    /// Whether ClickHouse is healthy
    pub clickhouse_healthy: bool,
    /// PostgreSQL health check latency in milliseconds
    pub postgres_latency_ms: u64,
    /// ClickHouse health check latency in milliseconds
    pub clickhouse_latency_ms: u64,
    /// PostgreSQL error message if unhealthy
    pub postgres_error: Option<String>,
    /// ClickHouse error message if unhealthy
    pub clickhouse_error: Option<String>,
}

impl HealthStatus {
    /// Returns true if both databases are healthy
    pub fn is_healthy(&self) -> bool {
        self.postgres_healthy && self.clickhouse_healthy
    }
}

/// Manages connections to both PostgreSQL and ClickHouse databases
///
/// PostgreSQL is used for:
/// - Detection rules and alerts
/// - Dashboards and saved searches
/// - Parser configurations
/// - Enrichment data and lookup tables
/// - AI/meloD settings
/// - System configuration
///
/// ClickHouse is used for:
/// - Log storage and retrieval
/// - Time-series queries and aggregations

/// Resolves ClickHouse table names for read vs. write/DDL queries.
///
/// In cluster mode, read queries target `{table}_distributed` (Distributed engine)
/// so they fan out across all shards. DDL/mutation queries (ALTER TABLE UPDATE/DELETE)
/// must target the local MergeTree table because the Distributed engine does not
/// support mutations.
///
/// In standalone mode, all methods return the base table name — no behavior change.
#[derive(Clone, Debug)]
pub struct TableNames {
    is_clustered: bool,
}

/// **The** canonical list of tables that get `_distributed` wrappers on a
/// cluster.
///
/// This is the single source of truth shared by BOTH consumers so they can
/// never drift (findings L-5 / D9 — they were split into two hand-maintained
/// lists that had silently diverged before):
///   1. Read routing here (`TableNames::read` / `read_bare`) — a table listed
///      here is read via `{table}_distributed` on a cluster.
///   2. The wrapper reconciler in `clickhouse_migrate::distributed`
///      (`ClickHouseMigrator::DISTRIBUTED_TABLES` re-exports this slice) which
///      CREATEs the wrappers and column-/sharding-key-syncs them.
/// A table read-routed here without a wrapper created there would target a
/// non-existent `_distributed` table on a cluster, and vice-versa.
///
/// **Reference tables get ADDITIVE `_distributed` wrappers** (NAN-1728, revised
/// approach). `custom_enrichment_results`, `ip_enrichments`, `user_registry`,
/// and `lookup_rows` are small, key-addressed reference tables
/// (IOC/enrichment/identity/lookup sources) whose rows scatter across shards
/// (writers reach one arbitrary shard through the load-balanced ingest Service).
/// A read via the `_distributed` wrapper fans across all shards so the complete
/// keyspace is visible — WITHOUT any engine change, DROP, or recreate of the
/// populated local tables (the cluster-wide-replication rewrite was abandoned as
/// unshippable: it would DROP+recreate live enrichment/IOC data). The wrappers
/// are **read-only** — writes and per-node dictionary sources still target the
/// LOCAL table; only cross-shard SELECTs route to the wrapper. No inserts are
/// routed through these four wrappers, so their sharding key is irrelevant
/// (`sharding_key_for` gives them the default `rand()`).
pub(crate) const DISTRIBUTED_TABLES: &[&str] = &[
    "logs",
    // OCSF canonical log table (NAN-1241). Listed so cluster-mode read routing
    // (`ocsf_logs_distributed`) applies identically to the UDM `logs` table when
    // the active schema profile is OCSF.
    "ocsf_logs",
    "signals",
    "domain_prevalence_agg",
    "hash_prevalence_agg",
    "ip_prevalence_agg",
    // NAN-2053: profile/source-attributed prevalence states. Restricted
    // readers merge these across every shard only after source filtering.
    "domain_prevalence_source_agg",
    "hash_prevalence_source_agg",
    "ip_prevalence_source_agg",
    // Per-shard prevalence SUMMARIES (AggregatingMergeTree read with uniqMerge,
    // NAN-1728 C3 / Lane L4). Without a wrapper the summary reads (rare/common
    // verdicts, D4b rescue, cache-dict pushdown) see only ~1/N of the hosts and
    // an artifact on N×k hosts reads as "rare" everywhere. Wrappers make the
    // uniqMerge GROUP BY fan out; the reconciler auto-creates them.
    "hash_prevalence_summary",
    "domain_prevalence_summary",
    "ip_prevalence_summary",
    "domain_prevalence_source_summary",
    "hash_prevalence_source_summary",
    "ip_prevalence_source_summary",
    // Reference tables — read-only additive wrappers (see doc above): the
    // reconciler creates `<t>_distributed` on clusters so cross-shard reads see
    // the complete scattered keyspace; writes/dict sources stay LOCAL.
    "custom_enrichment_results",
    // IOC list publication commit markers (NAN-4902 lane G, migration 182):
    // read with GLOBAL IN alongside custom_enrichment_results so a commit
    // written on any shard is visible to every reader.
    "ioc_list_commits",
    // Platform feed bundle commit markers (NAN-4948, migration 184): read with
    // GLOBAL IN by the IP / marketplace-IOC dict refreshes and the IOC readers.
    "platform_feed_commits",
    // Declarative BulkFeed slot commits and additive IP context rows (migration 205, P1-9):
    // read with GLOBAL IN across shards by `ip_enrichment_dict_refresh` and
    // `ip_context_dict_refresh`.
    "enrichment_slot_commits",
    "ip_context_enrichments",
    "ip_enrichments",
    "user_registry",
    "lookup_rows",
    "entity_time_range_agg",
    // Per-day first-seen aggregates behind `| baseline`'s new-to-entity fast
    // path (NAN-1888). One per schema lane — the reader is profile-keyed
    // (`dimension_agg_table_key`), mirroring logs/ocsf_logs.
    "entity_dimension_day_agg",
    "ocsf_entity_dimension_day_agg",
    "cloud_user_activity_agg",
    "ingestion_errors",
    "identity_observations",
    "logs_per_source_5m",
    // Profile-aware successor to logs_per_source_5m (NAN-2154). Both UDM and
    // OCSF MVs write lane-discriminated rows; readers select exactly one lane.
    "logs_per_source_5m_v2",
    // NAN-5170: arrival-time hourly ingest volume (Self-run usage metering).
    "ingest_volume_1h",
    // Long-retention hourly per-source rollup. Only some builds create it;
    // where the table is absent the reconciler skips it (no wrapper, no
    // error), so readers must check the table exists before reading.
    "logs_per_source_1h",
    "parser_health_5m",
    // Observability / OTLP native-storage tables (NAN-1721 O1). Their READ SQL
    // (traces, RED charts, metrics, synthetics) routes to the `_distributed`
    // wrapper on clusters so it unions all shards, mirroring the `logs` lane.
    "otel_spans",
    "otel_spans_trace_id_ts",
    "otel_metrics",
    "otel_metrics_1m",
    "otel_metrics_1h",
    "otel_service_red_1m",
    "synthetic_check_results",
    // Durable search background job results (NAN-4915, clickhouse/181). A
    // worker INSERTs into the LOCAL table on whichever shard its connection
    // lands; a page read must see every shard, so reads route via the wrapper.
    "search_job_results",
    // Watchdog transitions are journaled locally on each controlled shard;
    // health and operator reads need cluster-wide visibility.
    "ingest_watchdog_journal",
    "ingest_watchdog_replica_status",
    // NAN-5447: eviction audit archive (clickhouse/201). The evictor INSERTs
    // into the LOCAL table; the audit reader reads every shard.
    "audit_archive",
];

/// Canonical ` ON CLUSTER \`<name>\`` clause for **runtime** DDL sites.
///
/// This is THE way runtime (non-migration) DDL should emit `ON CLUSTER`. Unlike
/// migration SQL — which the migrator's `transform_for_cluster` auto-injects
/// `ON CLUSTER` into — DDL built at runtime (GDPR erasure mutations, retention
/// `MODIFY TTL`, `DROP PARTITION`, `KILL QUERY`, dictionary reloads, real-time
/// detection MVs, …) has to add the clause itself. Downstream NAN-1728 fixes
/// call this so every runtime DDL site gates on the cluster identically.
///
/// Returns ` ON CLUSTER \`<name>\`` when `CLICKHOUSE_CLUSTER` is set to a
/// non-empty value (the deploy sets it only on clustered ClickHouse), else an
/// empty string — so on single-node / open-core the emitted DDL is
/// byte-identical to the pre-cluster form. Splice the result verbatim (it is
/// pre-spaced and self-quoting).
pub fn on_cluster_clause() -> String {
    format_on_cluster(std::env::var("CLICKHOUSE_CLUSTER").ok().as_deref())
}

/// The least-privilege read source for runtime `system.processes` consumers.
///
/// `clusterAllReplicas(..., system.processes)` requires the broad ClickHouse
/// `REMOTE` privilege. The runtime user deliberately does not hold it. Clustered
/// deployments instead read the migration-owned, SQL SECURITY DEFINER view,
/// whose projection contains only the process fields nano needs. Single-node
/// installs retain the direct system-table path required by `KILL QUERY`.
pub fn system_processes_source() -> &'static str {
    system_processes_source_for_cluster(
        std::env::var("CLICKHOUSE_CLUSTER").ok().as_deref(),
    )
}

pub(crate) fn system_processes_source_for_cluster(cluster: Option<&str>) -> &'static str {
    if cluster.map(str::trim).is_some_and(|value| !value.is_empty()) {
        "cluster_processes"
    } else {
        "system.processes"
    }
}

/// NAN-5215: trailing SETTINGS for a read of [`system_processes_source`].
/// On a cluster the `cluster_processes` view fans out with
/// `clusterAllReplicas`, which fails outright when any one replica is down;
/// skipping the dead replica keeps progress, cancel preflight and the stuck-
/// query watchdog working on the live ones (a down replica runs no queries).
/// Empty for the single-node `system.processes` source.
pub fn processes_read_settings(source: &str) -> &'static str {
    if source == "cluster_processes" {
        " SETTINGS skip_unavailable_shards = 1"
    } else {
        ""
    }
}

/// NAN-5215: options for runtime `ON CLUSTER` statements that must not wait
/// out a hard-down replica (rule views, `KILL QUERY`). The statement returns
/// once the live hosts have run it, NULL status for the rest, which the
/// Keeper DDL queue applies when they return. A host that reports an error
/// still raises it, but a slow live host that fails after the short wait is
/// NOT reported; callers whose correctness depends on every live replica
/// (rule views) must verify the result themselves. Empty when `on_cluster`
/// is empty (single-node).
pub fn runtime_on_cluster_ddl_options(on_cluster: &str) -> &'static [(&'static str, &'static str)] {
    if on_cluster.is_empty() {
        &[]
    } else {
        &[
            ("distributed_ddl_output_mode", "null_status_on_timeout"),
            ("distributed_ddl_task_timeout", "15"),
        ]
    }
}

/// NAN-1728 (P1) decision (pure, testable): given the current
/// `CLICKHOUSE_CLUSTER` env value and the cluster name probed from
/// `system.clusters`, return `Some(name)` when we should SET the env — i.e. the
/// env is unset/blank AND a non-empty cluster name was probed. Returns `None`
/// when the env already has a usable value (keep it) or nothing was probed
/// (nothing to converge to). Trims both sides.
pub(crate) fn cluster_env_to_set(current_env: Option<&str>, probed: Option<&str>) -> Option<String> {
    if current_env.map(str::trim).is_some_and(|v| !v.is_empty()) {
        return None;
    }
    probed
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
}

/// Pure formatter behind [`on_cluster_clause`] (testable without touching env).
/// Backtick-quoted to match the pre-existing runtime convention in
/// `detection::materialized_view` (backticks and `'…'` are both valid CH
/// `ON CLUSTER` identifier forms); the clause is spliced verbatim by callers.
pub fn format_on_cluster(cluster: Option<&str>) -> String {
    match cluster {
        Some(c) if !c.trim().is_empty() => format!(" ON CLUSTER `{}`", c.trim()),
        _ => String::new(),
    }
}

impl TableNames {
    /// Create a new TableNames resolver.
    pub fn new(is_clustered: bool) -> Self {
        Self { is_clustered }
    }

    /// Fully qualified table name for **read** queries (SELECT).
    /// Returns `nanosiem.{table}_distributed` in cluster mode for tables that have
    /// distributed variants, `nanosiem.{table}` otherwise.
    pub fn read(&self, table: &str) -> String {
        if self.is_clustered && DISTRIBUTED_TABLES.contains(&table) {
            format!("nanosiem.{}_distributed", table)
        } else {
            format!("nanosiem.{}", table)
        }
    }

    /// Fully qualified table name for **DDL / mutation** queries (ALTER TABLE, DROP, etc.).
    /// Always returns the local MergeTree table (`nanosiem.{table}`).
    pub fn local(&self, table: &str) -> String {
        format!("nanosiem.{}", table)
    }

    /// Bare table name (without database prefix) for read queries.
    /// Used by components like ClickHouseSqlGenerator that prepend `nanosiem.` themselves.
    pub fn read_bare(&self, table: &str) -> String {
        if self.is_clustered && DISTRIBUTED_TABLES.contains(&table) {
            format!("{}_distributed", table)
        } else {
            table.to_string()
        }
    }

    pub fn is_clustered(&self) -> bool {
        self.is_clustered
    }
}

/// NAN-2001: expected SELECT allowlist (bare names) for the audit-capable
/// `nanosiem_rawsql` identity. The boot-time grant assertion requires the
/// granted set (normalized of `_local`/`_distributed` twins) to be a subset of
/// this. Keep in sync with `clickhouse/users.d/nanosiem-users.xml` and the
/// per-surface user configs.
// pub(crate) so the migrator's `ensure_rawsql_users` (NAN-2003) grants the SAME
// allowlist it would validate here — single source of truth for the two.
pub(crate) const RAWSQL_ALLOWED_TABLES: &[&str] = &[
    "logs",
    "ocsf_logs",
    "signals",
    "domain_prevalence_agg",
    "hash_prevalence_agg",
    "ip_prevalence_agg",
    "identity_observations",
    "nat_candidates",
    "entity_time_range_agg",
    "cloud_user_activity_agg",
    "custom_enrichment_results",
    "ingestion_errors",
    "otel_spans",
    "otel_metrics",
    "otel_metrics_1m",
    "otel_metrics_1h",
];

/// NAN-2001: expected SELECT allowlist for the audit-HIDDEN
/// `nanosiem_rawsql_noaudit` identity. NARROWER than `RAWSQL_ALLOWED_TABLES` —
/// the audit-baked aggregates (`*_prevalence_agg`, `entity_time_range_agg`,
/// `cloud_user_activity_agg`, `nat_candidates`) are OMITTED because a row policy
/// cannot retroactively strip audit contribution baked into their merge states.
/// Granting any of those to this identity is a boot-failing security drift.
pub(crate) const RAWSQL_NOAUDIT_ALLOWED_TABLES: &[&str] = &[
    "logs",
    "ocsf_logs",
    "signals",
    "identity_observations",
    "custom_enrichment_results",
    "ingestion_errors",
    "otel_spans",
    "otel_metrics",
    "otel_metrics_1m",
    "otel_metrics_1h",
];

/// NAN-2001: the RESTRICTIVE audit row-policy short-names created by the
/// migrator's `ensure_rawsql_row_policies`. Boot verifies these exist (when an
/// admin client is available) so a noaudit identity can never have grants but no
/// audit-hiding policy. Keep in sync with the reconciler's `rawsql_hide_audit_*`.
const RAWSQL_HIDE_POLICY_NAMES: &[&str] = &[
    "rawsql_hide_audit_logs",
    "rawsql_hide_audit_ocsf_logs",
    "rawsql_hide_audit_signals",
    "rawsql_hide_audit_identity_observations",
];

#[derive(Clone)]
pub struct DualPool {
    postgres: PgPool,
    clickhouse: ClickHouseClient,
    /// Admin client for DDL operations (CREATE/DROP views, etc.)
    /// Falls back to regular client if admin credentials not configured
    clickhouse_admin: ClickHouseClient,
    /// NAN-5367: `clickhouse_admin` is a distinct admin identity (admin
    /// credentials configured), not the runtime-user fallback.
    has_clickhouse_admin: bool,
    /// NAN-2001: raw-SQL feature clients. `clickhouse_rawsql` is audit-capable;
    /// `clickhouse_rawsql_noaudit` carries the RESTRICTIVE audit row policy. The
    /// raw-SQL handler picks by the caller's `audit:view`. Both are REQUIRED —
    /// boot fails (no fallback to `clickhouse`) if a credential is missing, and
    /// their grant sets are asserted against the expected allowlist at boot.
    clickhouse_rawsql: ClickHouseClient,
    clickhouse_rawsql_noaudit: ClickHouseClient,
    /// NAN-5470: the interactive search identity, derived from `clickhouse`
    /// (same URL and per-client settings, other credentials). `None` when no
    /// search credential is configured or when `clickhouse` already is that
    /// identity (nano-search); [`Self::clickhouse_search`] then returns
    /// `clickhouse`.
    clickhouse_search: Option<ClickHouseClient>,
    /// Whether distributed tables exist (logs_distributed, etc.)
    /// Detected at init time by checking system.tables.
    is_clustered: bool,
    /// The table name to use for log queries — "logs_distributed" when clustered, "logs" otherwise.
    logs_table: &'static str,
    /// NAN-4957: the ClickHouse node's EFFECTIVE `max_server_memory_usage`
    /// (bytes) read at boot; 0 when unreadable. Sizes the default per-query
    /// memory ceiling for searches ([`Self::query_memory_ceiling_bytes`]).
    server_memory_limit_bytes: u64,
    /// Resolved once at boot by [`super::clickhouse_transport::query_memory_ceiling`].
    query_memory_ceiling_bytes: Option<u64>,
}

impl DualPool {
    /// Create a new dual pool with connections to both databases
    ///
    /// This will establish connections to both PostgreSQL and ClickHouse.
    /// If either connection fails, an error is returned with a clear message.
    pub async fn new(config: &DualPoolConfig) -> Result<Self, DualPoolError> {
        // Initialize PostgreSQL connection pool with enhanced configuration
        super::tls_provider::install_default_crypto_provider();
        let mut pg_options = PgPoolOptions::new()
            .max_connections(config.pg_max_connections)
            .min_connections(config.pg_min_connections)
            .acquire_timeout(Duration::from_secs(config.pg_connect_timeout_secs))
            .idle_timeout(Duration::from_secs(config.pg_idle_timeout_secs))
            .test_before_acquire(config.pg_test_before_acquire);

        // Set max lifetime if configured
        if config.pg_max_lifetime_secs > 0 {
            pg_options = pg_options.max_lifetime(Duration::from_secs(config.pg_max_lifetime_secs));
        }

        // NAN-4933: declare this process's credential write key on every
        // session (the write-fence trigger refuses secrets stored under a
        // retired key) and disable PG LLVM JIT on OLTP connections. A process
        // without a key ring (search) declares no write key.
        let write_key_id = crate::crypto::EncryptionService::process_ring()
            .ok()
            .map(|cipher| cipher.active_key_id().to_owned());
        pg_options = super::pool::apply_oltp_session_hooks(pg_options, write_key_id);

        let pg_connect_options =
            super::slow_query::pg_connect_options_from_url(&config.postgres_url).map_err(|e| {
                DualPoolError::PostgresConnectionError(format!(
                    "Failed to parse PostgreSQL URL '{}': {}",
                    Self::sanitize_url(&config.postgres_url),
                    e
                ))
            })?;

        let postgres = pg_options
            .connect_with(pg_connect_options)
            .await
            .map_err(|e| {
                DualPoolError::PostgresConnectionError(format!(
                    "Failed to connect to PostgreSQL at '{}': {}",
                    Self::sanitize_url(&config.postgres_url),
                    e
                ))
            })?;

        // Try to ensure ClickHouse database exists using admin credentials (DDL required)
        // Must NOT set .with_database() — the database doesn't exist yet on fresh deploys
        {
            let (user, password) = match (
                &config.clickhouse_admin_user,
                &config.clickhouse_admin_password,
            ) {
                (Some(u), Some(p)) => (u.clone(), p.clone()),
                _ => (
                    config.clickhouse_user.clone(),
                    config.clickhouse_password.clone(),
                ),
            };
            let mut bootstrap = super::clickhouse_transport::client()
                .with_url(&config.clickhouse_url)
                .with_user(&user);
            if !password.is_empty() {
                bootstrap = bootstrap.with_password(&password);
            }
            // NAN-5470: only CREATE when missing. A narrow identity (the
            // search service's `nanosiem_search`, no admin credentials on
            // single-node Compose) is denied CREATE DATABASE even when the
            // database exists, which logged a refusal on every boot.
            let exists = bootstrap
                .query("SELECT count() FROM system.databases WHERE name = ?")
                .bind(&config.clickhouse_database)
                .fetch_one::<u64>()
                .await
                .map(|n| n > 0)
                .unwrap_or(false);
            let created = if exists {
                Ok(())
            } else {
                bootstrap
                    .query(&format!(
                        "CREATE DATABASE IF NOT EXISTS `{}`",
                        config.clickhouse_database
                    ))
                    .execute()
                    .await
            };
            match created
            {
                Ok(_) => {
                    tracing::info!("ClickHouse database '{}' ready", config.clickhouse_database);
                }
                Err(e) => {
                    tracing::warn!(
                        "Could not CREATE DATABASE '{}' (user may lack DDL privileges, \
                         continuing assuming it already exists): {}",
                        config.clickhouse_database,
                        e
                    );
                }
            }
        }

        // Initialize ClickHouse client with authentication
        let mut clickhouse = super::clickhouse_transport::client()
            .with_url(&config.clickhouse_url)
            .with_database(&config.clickhouse_database)
            .with_user(&config.clickhouse_user);

        // Only set password if it's not empty
        if !config.clickhouse_password.is_empty() {
            clickhouse = clickhouse.with_password(&config.clickhouse_password);
        }

        // Verify ClickHouse connection by running a simple query
        clickhouse
            .query("SELECT 1")
            .fetch_one::<u8>()
            .await
            .map_err(|e| {
                DualPoolError::ClickHouseConnectionError(format!(
                    "Failed to connect to ClickHouse at '{}': {}",
                    config.clickhouse_url, e
                ))
            })?;

        // Create admin client for DDL operations (CREATE/DROP views, etc.)
        // Falls back to regular client if admin credentials not configured
        let (clickhouse_admin, using_admin) = config.create_admin_clickhouse_client();

        if using_admin {
            // Verify admin connection
            clickhouse_admin
                .query("SELECT 1")
                .fetch_one::<u8>()
                .await
                .map_err(|e| {
                    DualPoolError::ClickHouseConnectionError(format!(
                        "Failed to connect to ClickHouse with admin credentials: {}",
                        e
                    ))
                })?;
            tracing::info!("ClickHouse admin client initialized for DDL operations");
        } else {
            tracing::warn!(
                "ClickHouse admin credentials not configured (CLICKHOUSE_ADMIN_USER/CLICKHOUSE_ADMIN_PASSWORD). \
                 DDL operations (real-time detection views) will use runtime credentials, which may fail if DDL is restricted."
            );
        }

        // CH-2610 (NAN-4923): render absent Nullable JSON type hints of the OCSF
        // `event` column as absent, not `"path": null`. Only when the server
        // reports a version that knows the setting (26.9+), because the persisted
        // profiles must stay loadable by the 26.8 rollback target. A ClickHouse
        // downgrade below the gate under a running service needs a service
        // restart (the options are pinned here).
        //
        // NAN-4934 (codex P1): a gate holds only if EVERY server the client can
        // reach knows the setting. One `SELECT version()` behind a Service/NLB
        // samples a single pod, so mid-rollout it could enable a setting that old
        // pods reject (UNKNOWN_SETTING on every request they receive).
        // - Not clustered (no `logs_distributed`; readable by every identity):
        //   one server, so its own `version()` is the fleet.
        // - Clustered: every replica's version via `clusterAllReplicas`, which
        //   needs `system.clusters` and REMOTE grants that only the admin identity
        //   has. Without an admin client (the search service) the settings stay
        //   off rather than trust one pod.
        // Any probe error leaves every gated setting off.
        let fleet_versions: Result<Vec<String>, String> = match clickhouse
            .query(&format!(
                "SELECT count() FROM system.tables WHERE database = '{}' AND name = 'logs_distributed'",
                crate::sql_hygiene::escape_sql_string(&config.clickhouse_database)
            ))
            .fetch_one::<u64>()
            .await
        {
            Ok(0) => clickhouse
                .query("SELECT version()")
                .fetch_one::<String>()
                .await
                .map(|v| vec![v])
                .map_err(|e| format!("version(): {e}")),
            Ok(_) if using_admin => {
                super::clickhouse_transport::fleet_server_versions(&clickhouse_admin).await
            }
            Ok(_) => Err("clustered ClickHouse and no admin identity to read every replica's version".into()),
            Err(e) => Err(format!("cluster detection: {e}")),
        };
        match &fleet_versions {
            Ok(versions) => tracing::info!(?versions, "ClickHouse server versions for setting gates"),
            Err(e) => tracing::warn!(error = %e, "ClickHouse fleet version probe failed; version-gated settings stay off"),
        }
        if super::clickhouse_transport::fleet_supports(
            &fleet_versions,
            super::clickhouse_transport::supports_skip_null_typed_paths,
        ) {
            clickhouse = clickhouse.with_setting("type_json_skip_null_typed_paths", "1");
        } else if fleet_versions.is_ok() {
            tracing::info!(
                "A ClickHouse server predates type_json_skip_null_typed_paths; hinted JSON paths render NULL when absent"
            );
        }

        // NAN-4934: let large `IN (subquery)` sets (IOC lists, retro hunts,
        // GLOBAL IN shipping) spill to disk past a per-tier threshold instead of
        // growing in memory. Only when every server is 26.10+ (fleet gate above);
        // also applied to the raw-SQL clients below.
        let external_set_option = if super::clickhouse_transport::fleet_supports(
            &fleet_versions,
            super::clickhouse_transport::supports_external_set_spill,
        ) {
            // Sized from the per-query memory limit of the app identity's
            // profile (the budget an IN set competes for). `getSetting` needs
            // no grant, unlike `system.server_settings`, so api, search and
            // jobs all land on the same value. On error the small tier applies.
            let max_memory_usage = clickhouse
                .query("SELECT toUInt64(getSetting('max_memory_usage'))")
                .fetch_one::<u64>()
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(error = %e, "Could not read max_memory_usage; using the small-tier IN-set spill threshold");
                    0
                });
            let bytes = super::clickhouse_transport::external_set_spill_bytes(max_memory_usage);
            tracing::info!(max_memory_usage, bytes, "ClickHouse IN-set spill threshold (max_bytes_before_external_set)");
            Some(bytes.to_string())
        } else {
            None
        };
        if let Some(bytes) = &external_set_option {
            clickhouse = clickhouse.with_setting("max_bytes_before_external_set", bytes);
        }

        // NAN-5426: ClickHouse replaces invalid UTF-8 in JSON output with
        // U+FFFD, so one row's bytes cannot fail a search or a rule query.
        let (utf8_setting, utf8_value) = super::clickhouse_transport::JSON_VALIDATE_UTF8_SETTING;
        clickhouse = clickhouse.with_setting(utf8_setting, utf8_value);

        // NAN-2001: build the two raw-SQL feature clients. FAIL BOOT if a
        // credential is missing (never fall back to the broad `nanosiem` client)
        // and if a client's granted table set drifts from the expected allowlist.
        let clickhouse_rawsql = Self::build_rawsql_client(
            config,
            &config.clickhouse_rawsql_user,
            &config.clickhouse_rawsql_password,
            "CLICKHOUSE_RAWSQL_PASSWORD",
            RAWSQL_ALLOWED_TABLES,
            external_set_option.as_deref(),
        )
        .await?;
        let clickhouse_rawsql_noaudit = Self::build_rawsql_client(
            config,
            &config.clickhouse_rawsql_noaudit_user,
            &config.clickhouse_rawsql_noaudit_password,
            "CLICKHOUSE_RAWSQL_NOAUDIT_PASSWORD",
            RAWSQL_NOAUDIT_ALLOWED_TABLES,
            external_set_option.as_deref(),
        )
        .await?;

        // NAN-2001 defense-in-depth: the noaudit identity is granted SELECT
        // declaratively, but audit-hiding depends on the RESTRICTIVE row policies
        // created by the migrator's `ensure_rawsql_row_policies`. When we have an
        // access-management admin client (api / jobs / migrator services — NOT the
        // search service, which has no admin and skips this), verify those
        // policies actually exist. This catches a version-skew deploy (a new app
        // booting before the current migrator ran the reconciler): the noaudit
        // user can't self-check them (`system.row_policies` needs a grant it lacks)
        // and the search service has no admin, but api/jobs boot from the same
        // DualPool and will fail the deploy visibly rather than silently leak audit.
        if using_admin {
            Self::assert_rawsql_row_policies_present(&clickhouse_admin, &config.clickhouse_database)
                .await?;
        }

        // Detect whether distributed tables exist (cluster mode)
        let is_clustered = clickhouse
            .query(&format!(
                "SELECT count() FROM system.tables WHERE database='{}' AND name='logs_distributed'",
                config.clickhouse_database
            ))
            .fetch_one::<u64>()
            .await
            .unwrap_or(0)
            > 0;

        if is_clustered {
            tracing::info!(
                "Detected clustered ClickHouse — will use distributed tables for queries"
            );
            // NAN-1728 (P1): unify the three cluster signals. `is_clustered`
            // (logs_distributed present), `detect_cluster()` (env or
            // system.clusters probe), and `on_cluster_clause()` (CLICKHOUSE_CLUSTER
            // env) MUST agree — otherwise runtime DDL built via on_cluster_clause
            // (GDPR erasure, retention MODIFY TTL, dict reload, KILL QUERY) runs on
            // ONE shard while reads route distributed, re-opening the exact
            // single-shard bugs this epic fixes. If a cluster is detected but
            // CLICKHOUSE_CLUSTER is unset (auto-detected via system.clusters, no
            // explicit env), resolve the authoritative name and set the env so
            // every env-reading helper converges with is_clustered()/detect_cluster().
            // Safe here: DualPool::new runs at early boot before request handling,
            // and edition 2021's set_var is not `unsafe` (matches crypto.rs /
            // migrations.rs boot-time env writes).
            Self::converge_cluster_env(&clickhouse).await;
        }

        tracing::info!(
            "Dual pool initialized - PostgreSQL: {} (max_conn: {}, min_conn: {}), ClickHouse: {}/{} (clustered: {})",
            Self::sanitize_url(&config.postgres_url),
            config.pg_max_connections,
            config.pg_min_connections,
            config.clickhouse_url,
            config.clickhouse_database,
            is_clustered,
        );

        let logs_table = if is_clustered {
            "logs_distributed"
        } else {
            "logs"
        };

        // NAN-4957: getServerSetting needs no grant and returns the effective
        // limit (the ratio of the cgroup limit when the configured absolute is
        // 0), so a 4G compose box reads ~3.2 GiB and a k8s pod its own size.
        let server_memory_limit_bytes = clickhouse
            .query("SELECT toUInt64(getServerSetting('max_server_memory_usage'))")
            .fetch_one::<u64>()
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(error = %e, "Could not read the ClickHouse server memory limit; searches keep the profile's per-query limit");
                0
            });
        let query_memory_ceiling_bytes = super::clickhouse_transport::query_memory_ceiling(
            crate::search::admission::query_memory_ceiling_from_env(),
            server_memory_limit_bytes,
        );
        tracing::info!(
            server_memory_limit_bytes,
            ?query_memory_ceiling_bytes,
            "ClickHouse memory budget for searches"
        );

        // NAN-5470: the interactive search identity for the API's AI search
        // paths. Same per-client settings as the runtime client.
        let clickhouse_search = match &config.clickhouse_search_password {
            Some(password) if config.clickhouse_search_user != config.clickhouse_user => {
                tracing::info!(user = %config.clickhouse_search_user, "ClickHouse interactive search identity configured");
                Some(clickhouse.clone().with_user(&config.clickhouse_search_user).with_password(password))
            }
            _ => None,
        };

        Ok(Self {
            postgres,
            clickhouse,
            clickhouse_admin,
            has_clickhouse_admin: using_admin,
            clickhouse_rawsql,
            clickhouse_rawsql_noaudit,
            clickhouse_search,
            is_clustered,
            logs_table,
            server_memory_limit_bytes,
            query_memory_ceiling_bytes,
        })
    }

    /// NAN-5991: Connect PostgreSQL only (auth, RBAC, saved searches) without touching ClickHouse.
    /// Used when `NANO_OCSF_DATA_DIR` routes all log search/storage to the stateless `nano-ocsf` engine.
    pub async fn new_without_clickhouse(config: &DualPoolConfig) -> Result<Self, DualPoolError> {
        super::tls_provider::install_default_crypto_provider();
        let mut pg_options = PgPoolOptions::new()
            .max_connections(config.pg_max_connections)
            .min_connections(config.pg_min_connections)
            .acquire_timeout(Duration::from_secs(config.pg_connect_timeout_secs))
            .idle_timeout(Duration::from_secs(config.pg_idle_timeout_secs))
            .test_before_acquire(config.pg_test_before_acquire);

        if config.pg_max_lifetime_secs > 0 {
            pg_options = pg_options.max_lifetime(Duration::from_secs(config.pg_max_lifetime_secs));
        }

        let write_key_id = crate::crypto::EncryptionService::process_ring()
            .ok()
            .map(|cipher| cipher.active_key_id().to_owned());
        pg_options = super::pool::apply_oltp_session_hooks(pg_options, write_key_id);

        let pg_connect_options =
            super::slow_query::pg_connect_options_from_url(&config.postgres_url).map_err(|e| {
                DualPoolError::PostgresConnectionError(format!(
                    "Failed to parse PostgreSQL URL '{}': {}",
                    Self::sanitize_url(&config.postgres_url),
                    e
                ))
            })?;

        let postgres = pg_options
            .connect_with(pg_connect_options)
            .await
            .map_err(|e| {
                DualPoolError::PostgresConnectionError(format!(
                    "Failed to connect to PostgreSQL at '{}': {}",
                    Self::sanitize_url(&config.postgres_url),
                    e
                ))
            })?;

        Ok(Self::from_postgres_with_inert_clickhouse(postgres, config))
    }

    /// NAN-5991: Zero-DB standalone pool (`connect_lazy` Postgres + inert ClickHouse clients)
    /// strictly for local `NANO_OCSF_STANDALONE=1` + `AUTH_ENABLED=false` dev/E2E runs.
    pub fn new_lazy_standalone(postgres_url: &str) -> Result<Self, DualPoolError> {
        super::tls_provider::install_default_crypto_provider();
        let pg_connect_options = super::slow_query::pg_connect_options_from_url(postgres_url)
            .map_err(|e| {
                DualPoolError::PostgresConnectionError(format!(
                    "Failed to parse PostgreSQL URL '{}': {}",
                    Self::sanitize_url(postgres_url),
                    e
                ))
            })?;
        let postgres = PgPoolOptions::new()
            .max_connections(2)
            .connect_lazy_with(pg_connect_options);
        let config = DualPoolConfig::default();
        Ok(Self::from_postgres_with_inert_clickhouse(postgres, &config))
    }

    fn from_postgres_with_inert_clickhouse(postgres: PgPool, config: &DualPoolConfig) -> Self {
        let inert = super::clickhouse_transport::client()
            .with_url("http://127.0.0.1:1")
            .with_database(&config.clickhouse_database);
        Self {
            postgres,
            clickhouse: inert.clone(),
            clickhouse_admin: inert.clone(),
            has_clickhouse_admin: false,
            clickhouse_rawsql: inert.clone(),
            clickhouse_rawsql_noaudit: inert,
            clickhouse_search: None,
            is_clustered: false,
            logs_table: "logs",
            server_memory_limit_bytes: 0,
            query_memory_ceiling_bytes: None,
        }
    }

    /// NAN-4957: the effective ClickHouse server memory limit read at boot (0 =
    /// unknown).
    pub fn server_memory_limit_bytes(&self) -> u64 {
        self.server_memory_limit_bytes
    }

    /// Per-query memory ceiling for searches: `CLICKHOUSE_QUERY_MAX_MEMORY_BYTES`
    /// when the deployment sets it, else a share of the server limit, so one
    /// heavy search cannot take the memory that inserts and dictionary reloads
    /// need. `None` leaves the ClickHouse profile in control.
    pub fn query_memory_ceiling_bytes(&self) -> Option<u64> {
        self.query_memory_ceiling_bytes
    }

    /// NAN-2001: build + verify a raw-SQL feature client, failing boot if the
    /// credential is missing (no fallback to the broad account) or if its granted
    /// table set has drifted from the expected allowlist.
    async fn build_rawsql_client(
        config: &DualPoolConfig,
        user: &str,
        password: &Option<String>,
        env_var: &str,
        allowed: &[&str],
        external_set_spill: Option<&str>,
    ) -> Result<ClickHouseClient, DualPoolError> {
        let password = password.as_ref().ok_or_else(|| {
            DualPoolError::ConfigError(format!(
                "{env_var} is required for the raw-SQL feature identity '{user}' (NAN-2001). \
                 Boot fails closed rather than falling back to the broad ClickHouse account. \
                 Set {env_var} to the password of the '{user}' ClickHouse user."
            ))
        })?;

        let mut client = super::clickhouse_transport::client()
            .with_url(&config.clickhouse_url)
            .with_database(&config.clickhouse_database)
            .with_user(user);
        if !password.is_empty() {
            client = client.with_password(password);
        }
        // NAN-4934: same IN-set spill threshold as the main client (26.10+ only).
        // The rawsql profile is readonly=2, which still accepts per-query settings.
        if let Some(bytes) = external_set_spill {
            client = client.with_setting("max_bytes_before_external_set", bytes);
        }
        // NAN-5426: same JSON UTF-8 replacement as the main client.
        let (utf8_setting, utf8_value) = super::clickhouse_transport::JSON_VALIDATE_UTF8_SETTING;
        client = client.with_setting(utf8_setting, utf8_value);

        client
            .query("SELECT 1")
            .fetch_one::<u8>()
            .await
            .map_err(|e| {
                DualPoolError::ClickHouseConnectionError(format!(
                    "Failed to connect to ClickHouse as raw-SQL identity '{user}': {e}"
                ))
            })?;

        Self::assert_rawsql_grants(&client, user, allowed).await?;
        tracing::info!(
            "ClickHouse raw-SQL identity '{}' connected and grant-verified ({} allowlisted tables)",
            user,
            allowed.len()
        );
        Ok(client)
    }

    /// NAN-2001 grant drift guard. Read the current user's own SELECT grants and
    /// assert the normalized (`_local`/`_distributed`-stripped) `nanosiem.<table>`
    /// set is a SUBSET of `allowed` (no over-grant) and includes `logs`. This is
    /// the security property: the noaudit identity must never be granted the
    /// audit-baked aggregates, and neither identity may hold a whole-DB grant.
    async fn assert_rawsql_grants(
        client: &ClickHouseClient,
        user: &str,
        allowed: &[&str],
    ) -> Result<(), DualPoolError> {
        // `SHOW GRANTS` is always readable for the current user (no privilege
        // needed) — unlike `system.grants`, which a grant-only user cannot read.
        let grant_rows: Vec<String> = client
            .query("SHOW GRANTS")
            .fetch_all::<String>()
            .await
            .map_err(|e| {
                DualPoolError::ClickHouseConnectionError(format!(
                    "Could not read grants for raw-SQL identity '{user}' to verify the allowlist \
                     (NAN-2001): {e}"
                ))
            })?;

        // Capture BOTH the database and table token from each
        // `GRANT SELECT[(...)] ON <db>.<table>` line, so the guard rejects any
        // grant outside the `nanosiem` database (not just `nanosiem.*`) and any
        // whole-database grant — both are over-grants the allowlist must exclude.
        let re =
            regex::Regex::new(r"(?i)\bON\s+`?([A-Za-z0-9_*]+)`?\.`?([A-Za-z0-9_*]+)`?").unwrap();
        let mut normalized: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for row in &grant_rows {
            // Only SELECT grants define read access (skip dictGet / other privileges).
            if !row.to_uppercase().contains("GRANT SELECT") {
                continue;
            }
            let Some(caps) = re.captures(row) else {
                continue;
            };
            let db = &caps[1];
            let table = &caps[2];
            // Cross-database SELECT grant (incl. `*.*`) → over-grant, fail closed.
            if !db.eq_ignore_ascii_case("nanosiem") {
                return Err(DualPoolError::ConfigError(format!(
                    "raw-SQL identity '{user}' holds a SELECT grant outside the nanosiem database \
                     ('{db}.{table}', NAN-2001) — it must be granted SELECT only on the explicit \
                     nanosiem allowlist tables. Fix the grant declaration for this identity."
                )));
            }
            // Whole-database grant (`nanosiem.*`) → over-grant, fail closed.
            if table == "*" {
                return Err(DualPoolError::ConfigError(format!(
                    "raw-SQL identity '{user}' holds a whole-database SELECT grant on nanosiem.* \
                     (NAN-2001) — it must be granted SELECT only on the explicit allowlist tables. \
                     Fix the grant declaration for this identity."
                )));
            }
            let norm = table
                .trim_end_matches("_distributed")
                .trim_end_matches("_local")
                .to_string();
            normalized.insert(norm);
        }

        for t in &normalized {
            if !allowed.contains(&t.as_str()) {
                return Err(DualPoolError::ConfigError(format!(
                    "raw-SQL identity '{user}' is granted SELECT on 'nanosiem.{t}', which is NOT in \
                     its expected raw-SQL allowlist (NAN-2001). This is a security drift — refusing \
                     to boot. Reconcile the grant declaration (users.d XML / k8s tpl / nano-main)."
                )));
            }
        }
        if !normalized.contains("logs") {
            return Err(DualPoolError::ConfigError(format!(
                "raw-SQL identity '{user}' is not granted SELECT on nanosiem.logs (NAN-2001) — its \
                 grants did not load. Check the user's <grants> in the ClickHouse user config."
            )));
        }
        Ok(())
    }

    /// NAN-2001: verify (via an access-management admin client) that the
    /// RESTRICTIVE audit row policies for `nanosiem_rawsql_noaudit` exist. The
    /// short-names are created cluster-wide by the migrator's
    /// `ensure_rawsql_row_policies`; policies created `ON CLUSTER` are present in
    /// every node's access storage, so a single-node `system.row_policies` read is
    /// authoritative. Fails boot if any is missing (audit-hiding would be broken).
    async fn assert_rawsql_row_policies_present(
        admin: &ClickHouseClient,
        database: &str,
    ) -> Result<(), DualPoolError> {
        let names = RAWSQL_HIDE_POLICY_NAMES.join("', '");
        let found: u64 = admin
            .query(&format!(
                "SELECT count(DISTINCT short_name) FROM system.row_policies \
                 WHERE database = '{database}' AND short_name IN ('{names}')"
            ))
            .fetch_one()
            .await
            .map_err(|e| {
                DualPoolError::ClickHouseConnectionError(format!(
                    "Could not verify raw-SQL audit row policies via the admin client (NAN-2001): {e}"
                ))
            })?;

        let expected = RAWSQL_HIDE_POLICY_NAMES.len() as u64;
        if found < expected {
            return Err(DualPoolError::ConfigError(format!(
                "Only {found}/{expected} raw-SQL audit row policies exist in ClickHouse (NAN-2001). \
                 `nanosiem_rawsql_noaudit` is granted SELECT but the RESTRICTIVE \
                 `source_type != 'audit'` policies are missing — a noaudit raw-SQL caller could read \
                 audit rows. This means the ClickHouse migrator's `ensure_rawsql_row_policies` step \
                 has not run against this database (e.g. a version-skew deploy where the app started \
                 before the current migrator). Run the current ClickHouse migrator, then restart. \
                 Refusing to boot."
            )));
        }
        Ok(())
    }

    /// NAN-1728 (P1): converge `CLICKHOUSE_CLUSTER` with the detected cluster.
    /// Called from `new` only when a cluster is detected (logs_distributed
    /// present). If the env is already set (deploy provided it) we keep it; else
    /// we probe `system.clusters` for the authoritative name (same query +
    /// deterministic tiebreak as the migrator's `detect_cluster`) and set the env
    /// so `on_cluster_clause()` and every other env-reading helper fan runtime
    /// DDL out ON CLUSTER instead of running on a single shard.
    async fn converge_cluster_env(client: &ClickHouseClient) {
        let current = std::env::var("CLICKHOUSE_CLUSTER").ok();
        // Fast path: env already provides a usable name.
        if current.as_deref().map(str::trim).is_some_and(|v| !v.is_empty()) {
            tracing::info!(
                "Cluster mode: using CLICKHOUSE_CLUSTER='{}' (from env)",
                current.as_deref().unwrap_or("").trim()
            );
            return;
        }
        let probed: Option<String> = client
            .query(
                "SELECT cluster FROM system.clusters \
                 WHERE cluster NOT IN ('_all_databases', 'system') \
                 GROUP BY cluster HAVING count() > 1 \
                 ORDER BY count() DESC, cluster ASC LIMIT 1",
            )
            .fetch_all::<String>()
            .await
            .ok()
            .and_then(|rows| rows.into_iter().next());

        match cluster_env_to_set(current.as_deref(), probed.as_deref()) {
            Some(name) => {
                std::env::set_var("CLICKHOUSE_CLUSTER", &name);
                tracing::info!(
                    "Cluster mode: resolved CLICKHOUSE_CLUSTER='{}' from system.clusters and set \
                     it (was unset) so runtime ON CLUSTER DDL fans out to all shards",
                    name
                );
            }
            None => {
                tracing::warn!(
                    "Cluster mode (logs_distributed present) but no multi-node cluster found in \
                     system.clusters and CLICKHOUSE_CLUSTER unset — runtime ON CLUSTER DDL will be \
                     NODE-LOCAL. Set CLICKHOUSE_CLUSTER to the operator's cluster name."
                );
            }
        }
    }

    /// Get a reference to the PostgreSQL connection pool
    pub fn postgres(&self) -> &PgPool {
        &self.postgres
    }

    /// A copy of this pool whose application ClickHouse client
    /// ([`Self::clickhouse`]) sends `name=value` as a query setting on every
    /// request. Exists so integration tests can make the REAL server fail the
    /// app identity's queries — e.g. `max_memory_usage=1` produces a genuine
    /// MEMORY_LIMIT_EXCEEDED (241) — without touching the read-only XML users
    /// (NAN-4954).
    pub fn with_clickhouse_setting(&self, name: &str, value: &str) -> Self {
        let mut pool = self.clone();
        pool.clickhouse = pool.clickhouse.with_setting(name, value);
        pool
    }

    /// A copy of this pool whose application client ([`Self::clickhouse`])
    /// and admin / fan-out client ([`Self::clickhouse_fanout`]) send each
    /// `name=value` as a query setting on every request. For a bounded
    /// background job that reads through both clients and needs per-query
    /// limits (execution time, result size) without a dedicated profile. The
    /// raw-SQL clients are unchanged.
    pub fn with_clickhouse_read_settings(&self, settings: &[(&str, &str)]) -> Self {
        let mut pool = self.clone();
        for (name, value) in settings {
            pool.clickhouse = pool.clickhouse.with_setting(*name, *value);
            pool.clickhouse_admin = pool.clickhouse_admin.with_setting(*name, *value);
        }
        pool
    }

    /// Get a reference to the ClickHouse client
    pub fn clickhouse(&self) -> &ClickHouseClient {
        &self.clickhouse
    }

    /// Get a reference to the ClickHouse admin client for DDL operations
    ///
    /// This client has elevated permissions for CREATE/DROP operations.
    /// Use this for materialized view creation, schema changes, etc.
    pub fn clickhouse_admin(&self) -> &ClickHouseClient {
        &self.clickhouse_admin
    }

    /// NAN-5367: whether [`Self::clickhouse_admin`] authenticates as the admin
    /// identity (`CLICKHOUSE_ADMIN_USER`/`PASSWORD` set) rather than falling
    /// back to the runtime user. Callers that need an admin-only privilege
    /// (REMOTE for `clusterAllReplicas`) skip instead of issuing a query the
    /// runtime user is denied.
    pub fn has_clickhouse_admin(&self) -> bool {
        self.has_clickhouse_admin
    }

    /// NAN-5367: the client for `cluster()` / `clusterAllReplicas()` reads of
    /// `system.*` metadata: the admin identity, which holds REMOTE. `None`
    /// without admin credentials; callers then read the local node instead of
    /// issuing a fan-out the runtime user is denied (Code 497).
    pub fn clickhouse_fanout(&self) -> Option<&ClickHouseClient> {
        self.has_clickhouse_admin.then_some(&self.clickhouse_admin)
    }

    /// NAN-2001: audit-capable raw-SQL client (`nanosiem_rawsql`). Read-only,
    /// SELECT only on the raw-SQL allowlist. Used for `POST /api/search/sql`
    /// (and dashboards SQL / meloD advanced validation) when the caller HAS
    /// `audit:view`.
    pub fn clickhouse_rawsql(&self) -> &ClickHouseClient {
        &self.clickhouse_rawsql
    }

    /// NAN-2001: audit-HIDDEN raw-SQL client (`nanosiem_rawsql_noaudit`). Carries
    /// the RESTRICTIVE `source_type!='audit'` row policy and a narrower grant
    /// set. Used (fail-closed default) when the caller LACKS `audit:view`, and
    /// always for reports.
    pub fn clickhouse_rawsql_noaudit(&self) -> &ClickHouseClient {
        &self.clickhouse_rawsql_noaudit
    }

    /// NAN-5470: the interactive search identity (`nanosiem_search`): own
    /// profile limits and hourly quota. AI-written searches the API runs in
    /// process (pivt notebook chat, meloD data access) use it, so they share
    /// the search budget instead of the app's uncapped internal identity.
    /// Falls back to [`Self::clickhouse`] when no search credential is set.
    pub fn clickhouse_search(&self) -> &ClickHouseClient {
        self.clickhouse_search.as_ref().unwrap_or(&self.clickhouse)
    }

    /// NAN-5470: this pool with its runtime client replaced by
    /// [`Self::clickhouse_search`], for services constructed from a whole pool
    /// (the API's AI `SearchService`). Admin, raw-SQL and PostgreSQL are the
    /// same.
    pub fn with_search_identity(&self) -> Self {
        let mut pool = self.clone();
        pool.clickhouse = self.clickhouse_search().clone();
        pool.clickhouse_search = None;
        pool
    }

    /// NAN-5470: whether [`Self::clickhouse_search`] is a distinct identity.
    pub fn has_clickhouse_search(&self) -> bool {
        self.clickhouse_search.is_some()
    }

    /// Whether this ClickHouse deployment has distributed tables (cluster mode).
    /// When true, queries should target `logs_distributed` instead of `logs`.
    pub fn is_clustered(&self) -> bool {
        self.is_clustered
    }

    /// The table name to use for log queries.
    /// Returns `"logs_distributed"` in cluster mode, `"logs"` otherwise.
    pub fn logs_table(&self) -> &'static str {
        self.logs_table
    }

    /// Get a TableNames resolver for this pool's cluster state.
    /// Use `.read("logs")` for SELECT queries, `.local("logs")` for DDL/mutations.
    pub fn table_names(&self) -> TableNames {
        TableNames::new(self.is_clustered)
    }

    /// Test-only pool that never connects. The PostgreSQL pool is lazy and
    /// points at a closed port; the ClickHouse clients are unconfigured. Use it
    /// for SQL-generation tests (`explain`, golden corpus) that must build a
    /// real `SearchService` but never execute a query.
    #[cfg(test)]
    pub(crate) fn for_sql_generation_tests(is_clustered: bool) -> Self {
        let postgres = PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool never connects");
        Self {
            postgres,
            clickhouse: ClickHouseClient::default(),
            clickhouse_admin: ClickHouseClient::default(),
            has_clickhouse_admin: false,
            clickhouse_rawsql: ClickHouseClient::default(),
            clickhouse_rawsql_noaudit: ClickHouseClient::default(),
            clickhouse_search: None,
            is_clustered,
            logs_table: if is_clustered { "logs_distributed" } else { "logs" },
            server_memory_limit_bytes: 0,
            query_memory_ceiling_bytes: None,
        }
    }

    /// Integration-test pool over a REAL PostgreSQL with unconfigured
    /// ClickHouse clients, for the PostgreSQL-only CI lane
    /// (`pg-integration-tests.yml`) driving services whose code under test
    /// never reaches ClickHouse (NAN-5789: log-source delete and render).
    /// Not a runtime fallback: compiled only for tests and the `test-support`
    /// feature (enabled by this crate's own dev-dependency, never by a
    /// service build), and any ClickHouse query on it fails.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_postgres_integration_tests(postgres: PgPool) -> Self {
        Self {
            postgres,
            clickhouse: ClickHouseClient::default(),
            clickhouse_admin: ClickHouseClient::default(),
            has_clickhouse_admin: false,
            clickhouse_rawsql: ClickHouseClient::default(),
            clickhouse_rawsql_noaudit: ClickHouseClient::default(),
            clickhouse_search: None,
            is_clustered: false,
            logs_table: "logs",
            server_memory_limit_bytes: 0,
            query_memory_ceiling_bytes: None,
        }
    }

    /// Test-only pool whose ClickHouse clients all point at `url` (a mock
    /// HTTP server in emitter tests); PostgreSQL is lazy and never dialled.
    #[cfg(test)]
    pub(crate) fn for_mock_clickhouse_tests(url: &str) -> Self {
        let mut pool = Self::for_sql_generation_tests(false);
        let client = ClickHouseClient::default().with_url(url).with_database("nanosiem");
        pool.clickhouse = client.clone();
        pool.clickhouse_admin = client.clone();
        pool.clickhouse_rawsql = client.clone();
        pool.clickhouse_rawsql_noaudit = client;
        pool
    }

    /// Test-only pool whose ClickHouse clients are all `client` (a disposable
    /// ClickHouse in live differential tests, NAN-5751); PostgreSQL is lazy
    /// and never dialled.
    #[cfg(test)]
    pub(crate) fn for_live_clickhouse_tests(client: ClickHouseClient) -> Self {
        let mut pool = Self::for_sql_generation_tests(false);
        pool.clickhouse = client.clone();
        pool.clickhouse_admin = client.clone();
        pool.clickhouse_rawsql = client.clone();
        pool.clickhouse_rawsql_noaudit = client;
        pool
    }

    /// Test-only pool over a disposable PostgreSQL and ClickHouse (NAN-5751
    /// alerting tests).
    #[cfg(test)]
    pub(crate) fn for_live_tests(postgres: PgPool, client: ClickHouseClient) -> Self {
        let mut pool = Self::for_live_clickhouse_tests(client);
        pool.postgres = postgres;
        pool
    }

    /// Like [`Self::for_mock_clickhouse_tests`], with uncompressed responses,
    /// for mocks that answer SELECTs with hand-built RowBinary (NAN-5362).
    #[cfg(test)]
    pub(crate) fn for_mock_clickhouse_select_tests(url: &str) -> Self {
        let mut pool = Self::for_mock_clickhouse_tests(url);
        let client = pool.clickhouse.clone().with_compression(clickhouse::Compression::None);
        pool.clickhouse = client.clone();
        pool.clickhouse_admin = client;
        pool
    }

    /// Re-detect cluster state after migrations create distributed tables.
    /// Call this after `ensure_distributed_tables()` to pick up newly created tables.
    pub async fn refresh_cluster_state(&mut self, database: &str) {
        let is_clustered = self
            .clickhouse
            .query(&format!(
                "SELECT count() FROM system.tables WHERE database='{}' AND name='logs_distributed'",
                database
            ))
            .fetch_one::<u64>()
            .await
            .unwrap_or(0)
            > 0;

        if is_clustered && !self.is_clustered {
            tracing::info!(
                "Detected clustered ClickHouse after migrations — switching to distributed tables"
            );
        }

        self.is_clustered = is_clustered;
        self.logs_table = if is_clustered {
            "logs_distributed"
        } else {
            "logs"
        };
    }

    /// Check the health of both database connections
    ///
    /// Returns detailed status including latency metrics for both databases.
    /// This method tests both connections even if one fails, providing
    /// complete diagnostic information.
    pub async fn health_check(&self) -> HealthStatus {
        // Check PostgreSQL health
        let pg_start = Instant::now();
        let pg_result = sqlx::query("SELECT 1").execute(&self.postgres).await;
        let postgres_latency_ms = pg_start.elapsed().as_millis() as u64;

        let (postgres_healthy, postgres_error) = match pg_result {
            Ok(_) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        };

        // Check ClickHouse health
        let ch_start = Instant::now();
        let ch_result = self.clickhouse.query("SELECT 1").fetch_one::<u8>().await;
        let clickhouse_latency_ms = ch_start.elapsed().as_millis() as u64;

        let (clickhouse_healthy, clickhouse_error) = match ch_result {
            Ok(_) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        };

        HealthStatus {
            postgres_healthy,
            clickhouse_healthy,
            postgres_latency_ms,
            clickhouse_latency_ms,
            postgres_error,
            clickhouse_error,
        }
    }

    /// Close all connections in both pools
    pub async fn close(&self) {
        self.postgres.close().await;
        // ClickHouse client doesn't have an explicit close method
        // as it uses HTTP connections that are managed automatically
    }

    /// Sanitize a database URL for logging (removes password)
    fn sanitize_url(url: &str) -> String {
        // Simple sanitization - replace password in postgres URLs
        if let Some(at_pos) = url.find('@') {
            if let Some(colon_pos) = url[..at_pos].rfind(':') {
                let prefix = &url[..colon_pos + 1];
                let suffix = &url[at_pos..];
                return format!("{}****{}", prefix, suffix);
            }
        }
        url.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = DualPoolConfig::default();
        assert_eq!(config.postgres_url, "postgres://localhost/nanosiem");
        assert_eq!(config.clickhouse_url, "http://localhost:8123");
        assert_eq!(config.clickhouse_database, "nanosiem");
        // Never the container-local passwordless `default` user.
        assert_eq!(config.clickhouse_user, "nanosiem");
        assert_eq!(config.pg_max_connections, 20);
        assert_eq!(config.pg_min_connections, 2);
        assert_eq!(config.ch_max_connections, 10);
        assert_eq!(config.pg_idle_timeout_secs, 600);
        assert_eq!(config.pg_max_lifetime_secs, 1800);
        assert!(config.pg_test_before_acquire);
    }

    #[test]
    fn test_config_new() {
        let config = DualPoolConfig::new(
            "postgres://user:pass@host/db",
            "http://clickhouse:8123",
            "logs",
        );
        assert_eq!(config.postgres_url, "postgres://user:pass@host/db");
        assert_eq!(config.clickhouse_url, "http://clickhouse:8123");
        assert_eq!(config.clickhouse_database, "logs");
    }

    #[test]
    fn test_sanitize_url() {
        assert_eq!(
            DualPool::sanitize_url("postgres://user:secret@localhost/db"),
            "postgres://user:****@localhost/db"
        );
        assert_eq!(
            DualPool::sanitize_url("http://localhost:8123"),
            "http://localhost:8123"
        );
    }

    #[test]
    fn test_health_status_is_healthy() {
        let healthy = HealthStatus {
            postgres_healthy: true,
            clickhouse_healthy: true,
            postgres_latency_ms: 5,
            clickhouse_latency_ms: 3,
            postgres_error: None,
            clickhouse_error: None,
        };
        assert!(healthy.is_healthy());

        let unhealthy_pg = HealthStatus {
            postgres_healthy: false,
            clickhouse_healthy: true,
            postgres_latency_ms: 0,
            clickhouse_latency_ms: 3,
            postgres_error: Some("connection refused".to_string()),
            clickhouse_error: None,
        };
        assert!(!unhealthy_pg.is_healthy());

        let unhealthy_ch = HealthStatus {
            postgres_healthy: true,
            clickhouse_healthy: false,
            postgres_latency_ms: 5,
            clickhouse_latency_ms: 0,
            postgres_error: None,
            clickhouse_error: Some("timeout".to_string()),
        };
        assert!(!unhealthy_ch.is_healthy());
    }

    #[test]
    fn cluster_process_reads_and_runtime_ddl_tolerate_a_down_replica() {
        // NAN-5215
        assert_eq!(processes_read_settings("system.processes"), "");
        assert_eq!(
            processes_read_settings("cluster_processes"),
            " SETTINGS skip_unavailable_shards = 1"
        );
        assert!(runtime_on_cluster_ddl_options("").is_empty());
        assert_eq!(
            runtime_on_cluster_ddl_options(" ON CLUSTER `default`"),
            &[
                ("distributed_ddl_output_mode", "null_status_on_timeout"),
                ("distributed_ddl_task_timeout", "15"),
            ]
        );
    }

    #[test]
    fn format_on_cluster_gates_on_cluster_name() {
        // Single-node / open-core (no cluster name) → no clause, so runtime DDL
        // is byte-identical to the pre-cluster form. A configured cluster → the
        // clause. Whitespace-only is treated as unset.
        assert_eq!(format_on_cluster(None), "");
        assert_eq!(format_on_cluster(Some("")), "");
        assert_eq!(format_on_cluster(Some("   ")), "");
        assert_eq!(
            format_on_cluster(Some("nanosiem_cluster")),
            " ON CLUSTER `nanosiem_cluster`"
        );
        // Trimmed.
        assert_eq!(
            format_on_cluster(Some("  nanosiem_cluster  ")),
            " ON CLUSTER `nanosiem_cluster`"
        );
    }

    #[test]
    fn system_processes_reads_use_the_definer_view_only_on_clusters() {
        assert_eq!(system_processes_source_for_cluster(None), "system.processes");
        assert_eq!(
            system_processes_source_for_cluster(Some("   ")),
            "system.processes"
        );
        assert_eq!(
            system_processes_source_for_cluster(Some("nanosiem_cluster")),
            "cluster_processes"
        );
    }

    /// Read an enterprise-only deploy surface at RUNTIME (NAN-2353).
    ///
    /// These live under `deploy/`, which `tools/sync-to-nano-mirror.sh` strips
    /// outright. `include_str!` resolves at COMPILE time, so pointing one at a
    /// stripped path makes this crate unbuildable in the mirror tree and fails
    /// `sync-mirror` — which runs AFTER the build has already published GHCR
    /// `:latest`. That strands the public `images.lock` a release behind, and
    /// `install.sh` (defaulting to `NANO_VERSION=latest`) then rejects a fresh
    /// install on a digest mismatch. Exactly the NAN-2169 chain; this test
    /// reproduced it on v0.1.697.
    ///
    /// `None` ONLY when the file is genuinely absent. Every other IO error
    /// panics: `cargo test` captures stderr on passing tests, so `.ok()` here
    /// would quietly turn the assertions below into a green half-check the day
    /// these manifests move or get renamed inside the enterprise tree.
    fn enterprise_deploy_surface(relative_path: &str) -> Option<String> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join(relative_path);
        match std::fs::read_to_string(&path) {
            Ok(contents) => Some(contents),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("failed to read {}: {e}", path.display()),
        }
    }

    #[test]
    fn shipped_runtime_users_get_process_reads_without_remote() {
        // Safe as a compile-time include: only `clickhouse/_archive` is
        // stripped, not `clickhouse/` itself.
        let users_d = include_str!("../../../clickhouse/users.d/nanosiem-users.xml");

        // users.d ships in BOTH editions, so its half of the contract is
        // asserted unconditionally — the skip below must never cover it.
        let users_runtime = users_d
            .split_once("<nanosiem>")
            .and_then(|(_, rest)| rest.split_once("</nanosiem>"))
            .map(|(section, _)| section)
            .expect("users.d runtime section");
        assert!(
            users_d.contains("GRANT SELECT ON system.processes"),
            "users.d must preserve local KILL/progress visibility"
        );
        assert!(
            users_d.contains("GRANT SELECT ON nanosiem.cluster_processes"),
            "users.d must grant the narrow clustered process view"
        );
        assert!(
            !users_runtime.contains("GRANT REMOTE"),
            "users.d must not grant REMOTE to the runtime user"
        );
        // Security review 2026-11-08: any CREATE TABLE grant implies CREATE
        // TEMPORARY TABLE, which is what ClickHouse checks for `executable()`.
        // The runtime user must not hold it (a bare `CREATE` includes it).
        for grant in users_runtime.lines().filter(|l| l.contains("<query>")) {
            assert!(
                !grant.contains("CREATE TABLE")
                    && !grant.contains("CREATE TEMPORARY TABLE")
                    && !grant.contains(", CREATE,")
                    && !grant.contains("GRANT CREATE ON")
                    && !grant.contains("GRANT ALL"),
                "users.d must not grant CREATE TABLE (implies CREATE TEMPORARY TABLE) \
                 to the runtime user: {grant}"
            );
        }

        let (Some(generic), Some(aws), Some(self_managed)) = (
            enterprise_deploy_surface("deploy/k8s/clickhouse/clickhouse.yaml"),
            enterprise_deploy_surface("deploy/k8s/aws-db/clickhouse.yaml.tpl"),
            enterprise_deploy_surface("deploy/k8s/self-managed-db/clickhouse.yaml.tpl"),
        ) else {
            // Open-core / mirror tree: `deploy/` is absent by design. The
            // users.d assertions above already ran.
            return;
        };
        let (generic, aws, self_managed) = (generic.as_str(), aws.as_str(), self_managed.as_str());

        // users.d is asserted above, unconditionally — only the deploy-only
        // surfaces belong here.
        let surfaces = [
            ("generic k8s", generic),
            ("aws", aws),
            ("self-managed", self_managed),
        ];

        for (name, config) in surfaces {
            assert!(
                config.contains("GRANT SELECT ON system.processes"),
                "{name} must preserve local KILL/progress visibility"
            );
            assert!(
                config.contains("GRANT SELECT ON nanosiem.cluster_processes"),
                "{name} must grant the narrow clustered process view"
            );
        }

        let aws_runtime = aws
            .split_once("        nanosiem:\n")
            .and_then(|(_, rest)| rest.split_once("        nanosiem_admin:\n"))
            .map(|(section, _)| section)
            .expect("AWS runtime section");
        let self_managed_runtime = self_managed
            .split_once("        nanosiem:\n")
            .and_then(|(_, rest)| rest.split_once("        nanosiem_admin:\n"))
            .map(|(section, _)| section)
            .expect("self-managed runtime section");
        for (name, runtime_section) in [("aws", aws_runtime), ("self-managed", self_managed_runtime)] {
            assert!(
                !runtime_section.contains("GRANT REMOTE"),
                "{name} must not grant REMOTE to the runtime user"
            );
        }
        assert!(
            !generic.contains("GRANT REMOTE ON *.* TO nanosiem;"),
            "generic k8s must not grant REMOTE to the runtime user"
        );

        // The migration identity owns the DEFINER view and must be able to fan
        // out its source plus reconcile SELECT for already-created users.
        for (name, config) in [
            ("generic k8s", generic),
            ("aws", aws),
            ("self-managed", self_managed),
        ] {
            assert!(
                config.contains("GRANT REMOTE, CLUSTER ON *.*"),
                "{name} admin must be able to execute clustered DEFINER DDL"
            );
            assert!(
                config.contains("GRANT SELECT ON system.processes")
                    && config.contains("WITH GRANT OPTION"),
                "{name} admin must reconcile the runtime process grants"
            );
        }
    }

    #[test]
    fn vector_user_has_only_explicit_landing_and_mv_dependency_grants() {
        let users_d = include_str!("../../../clickhouse/users.d/nanosiem-users.xml");
        let vector = users_d
            .split_once("<nanosiem_vector>")
            .and_then(|(_, rest)| rest.split_once("</nanosiem_vector>"))
            .map(|(section, _)| section)
            .expect("users.d vector section");

        assert!(vector.contains("GRANT INSERT ON nanosiem.logs_ingest"));
        assert!(vector.contains("GRANT dictGet ON nanosiem.ip_geo_trie_dict"));
        assert!(vector.contains("GRANT dictGet ON nanosiem.ip_geo_attrs_dict"));
        for forbidden in [
            " ON nanosiem.*",
            " ON *.*",
            " ON nanosiem.logs</query>",
            " ON nanosiem.logs_local",
            " ON nanosiem.logs_distributed",
            " ON nanosiem.ocsf_logs</query>",
            "GRANT SELECT ON nanosiem.ocsf_logs_raw",
            "_migrations",
            "ingest_watchdog_journal",
            "ingest_watchdog_replica_status",
            "GRANT dictGet ON nanosiem.ip_enrichment_dict",
        ] {
            assert!(
                !vector.contains(forbidden),
                "nanosiem_vector must not receive forbidden grant fragment {forbidden:?}"
            );
        }
    }

    #[test]
    fn cluster_env_to_set_converges_only_when_needed() {
        // Env already set → keep it (return None), regardless of probe.
        assert_eq!(cluster_env_to_set(Some("nanosiem_cluster"), Some("default")), None);
        assert_eq!(cluster_env_to_set(Some("  ncl  "), None), None);
        // Env unset/blank + a probed cluster → set the probed name (trimmed).
        assert_eq!(
            cluster_env_to_set(None, Some("nanosiem_cluster")),
            Some("nanosiem_cluster".to_string())
        );
        assert_eq!(
            cluster_env_to_set(Some(""), Some("  auto_cluster  ")),
            Some("auto_cluster".to_string())
        );
        assert_eq!(
            cluster_env_to_set(Some("   "), Some("c")),
            Some("c".to_string())
        );
        // Env unset AND nothing probed → nothing to converge (None).
        assert_eq!(cluster_env_to_set(None, None), None);
        assert_eq!(cluster_env_to_set(None, Some("   ")), None);
    }

    #[test]
    fn distributed_tables_membership_invariant() {
        // L-5/D9: the read-routing set and the reconciler's wrapper list are the
        // SAME canonical slice — they cannot drift.
        //
        // Reference tables get ADDITIVE read-only `_distributed` wrappers so
        // cross-shard reads see the complete scattered keyspace (the cluster-wide
        // replication rewrite was abandoned). They MUST be present.
        for t in [
            "custom_enrichment_results",
            "ip_enrichments",
            "user_registry",
            "lookup_rows",
        ] {
            assert!(
                DISTRIBUTED_TABLES.contains(&t),
                "{t} must be distributed so cross-shard reads see its full scattered keyspace"
            );
        }
        // The per-shard prevalence summaries MUST be present (C3/Lane L4).
        for t in [
            "hash_prevalence_summary",
            "domain_prevalence_summary",
            "ip_prevalence_summary",
            "hash_prevalence_source_agg",
            "domain_prevalence_source_agg",
            "ip_prevalence_source_agg",
            "hash_prevalence_source_summary",
            "domain_prevalence_source_summary",
            "ip_prevalence_source_summary",
        ] {
            assert!(
                DISTRIBUTED_TABLES.contains(&t),
                "{t} must be distributed so its uniqMerge summary fans across shards (C3)"
            );
        }
        // No duplicates.
        let mut seen = std::collections::HashSet::new();
        for t in DISTRIBUTED_TABLES {
            assert!(seen.insert(*t), "duplicate table in DISTRIBUTED_TABLES: {t}");
        }
    }

    #[test]
    fn table_names_routing_uses_canonical_list() {
        let clustered = TableNames::new(true);
        assert_eq!(clustered.read("logs"), "nanosiem.logs_distributed");
        assert_eq!(
            clustered.read("hash_prevalence_summary"),
            "nanosiem.hash_prevalence_summary_distributed"
        );
        assert_eq!(
            clustered.read("parser_health_5m"),
            "nanosiem.parser_health_5m_distributed"
        );
        // Reference table: additive read-only wrapper fans reads across shards.
        assert_eq!(
            clustered.read("custom_enrichment_results"),
            "nanosiem.custom_enrichment_results_distributed"
        );
        assert_eq!(
            clustered.read("ip_enrichments"),
            "nanosiem.ip_enrichments_distributed"
        );
        // DDL/mutation always local.
        assert_eq!(clustered.local("logs"), "nanosiem.logs");
        // Standalone: never routes.
        let standalone = TableNames::new(false);
        assert_eq!(standalone.read("logs"), "nanosiem.logs");
    }

    #[test]
    fn test_config_from_env_missing_postgres() {
        // Clear env vars
        std::env::remove_var("DATABASE_URL");
        std::env::remove_var("CLICKHOUSE_URL");

        let result = DualPoolConfig::from_env();
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(matches!(err, DualPoolError::ConfigError(_)));
    }
}
