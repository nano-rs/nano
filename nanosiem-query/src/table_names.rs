// SPDX-License-Identifier: AGPL-3.0-or-later

//! ClickHouse table name routing (standalone vs. `_distributed` cluster wrappers).
//!
//! Pure string resolver with zero database or runtime dependencies so both
//! `nanosiem-query` (SQL codegen) and `nanosiem-core` (`DualPool` / migrator)
//! share one canonical list (`DISTRIBUTED_TABLES`).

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
/// Shared by read routing ([`TableNames::read`] / [`TableNames::read_bare`])
/// and the ClickHouse wrapper reconciler in `nanosiem-core`.
pub const DISTRIBUTED_TABLES: &[&str] = &[
    "logs",
    "ocsf_logs",
    "signals",
    "domain_prevalence_agg",
    "hash_prevalence_agg",
    "ip_prevalence_agg",
    "domain_prevalence_source_agg",
    "hash_prevalence_source_agg",
    "ip_prevalence_source_agg",
    "hash_prevalence_summary",
    "domain_prevalence_summary",
    "ip_prevalence_summary",
    "domain_prevalence_source_summary",
    "hash_prevalence_source_summary",
    "ip_prevalence_source_summary",
    "custom_enrichment_results",
    "ioc_list_commits",
    "platform_feed_commits",
    "enrichment_slot_commits",
    "ip_context_enrichments",
    "ip_enrichments",
    "user_registry",
    "lookup_rows",
    "entity_time_range_agg",
    "entity_dimension_day_agg",
    "ocsf_entity_dimension_day_agg",
    "cloud_user_activity_agg",
    "ingestion_errors",
    "identity_observations",
    "logs_per_source_5m",
    "logs_per_source_5m_v2",
    "ingest_volume_1h",
    "logs_per_source_1h",
    "parser_health_5m",
    "otel_spans",
    "otel_spans_trace_id_ts",
    "otel_metrics",
    "otel_metrics_1m",
    "otel_metrics_1h",
    "otel_service_red_1m",
    "synthetic_check_results",
    "search_job_results",
    "ingest_watchdog_journal",
    "ingest_watchdog_replica_status",
    "audit_archive",
];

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
