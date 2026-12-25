// SPDX-License-Identifier: AGPL-3.0-or-later

//! Database connection and pool management

pub mod tls_provider;
pub mod clickhouse_insert;
pub mod clickhouse_migrate;
pub mod clickhouse_transport;
pub mod config;
pub mod dual_pool;
pub mod future_timestamp_repair;
pub mod listener;
pub mod migration_refresh;
pub mod migrations;
pub mod pg_text;
pub mod pinned_session;
pub mod pool;
pub mod postgres_preflight;
pub mod repo_error;
pub mod repo_store;
pub mod repository;
pub mod slow_query;

pub use clickhouse_migrate::{ClickHouseMigrateError, ClickHouseMigrator};
pub use config::DatabaseConfig;
pub use dual_pool::{DualPool, DualPoolConfig, DualPoolError, HealthStatus, TableNames};
pub use migrations::{
    ensure_migrator_is_current, ensure_postgres_schema_is_current,
    patch_enterprise_overlay_migrator, run_postgres_migrations, MigrationError, MigrationMode,
    SchemaCheckError, migrator_has_pending_work, postgres_migrations_pending,
    schema_check_means_pending,
};
pub use pool::Database;
pub use postgres_preflight::{
    check_postgres_compatibility, PostgresPreflightError, PostgresPreflightReport,
    PublicSchemaAccess, MIN_POSTGRES_VERSION, REQUIRED_POSTGRES_EXTENSIONS,
};
pub use repo_error::RepoError;
pub use repository::*;
pub use slow_query::{
    apply_slow_query_logging, configured_slow_query_warn_threshold, evaluate_slow_query_rows,
    parse_slow_query_warn_threshold, pg_connect_options_from_url,
    probe_pg_stat_statements_headroom, probe_pg_stat_statements_headroom_default,
    sanitize_query_preview, PgSlowQueryEntry, PgSlowQueryHeadroomReport, PgSlowQueryProbeStatus,
    PgStatDeltaTracker, PgStatStatementRow, DEFAULT_PG_SLOW_QUERY_WARN_MS,
    DEFAULT_PG_STATEMENT_BUDGET_MS, DEFAULT_SLOW_QUERY_WARN_COOLDOWN, PG_SLOW_QUERY_WARN_MS_ENV,
};
