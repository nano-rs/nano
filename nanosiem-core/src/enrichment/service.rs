// SPDX-License-Identifier: AGPL-3.0-or-later

//! IP enrichment service: lookups against the ingest-time IP dictionary,
//! source listing and stats.
//!
//! IPinfo Lite geo/ASN comes only from nano's signed platform feed bundle
//! (`platform_enrichment`, NAN-4948). NAN-4959 removed main's native
//! bring-your-own IPinfo download (configure URL, scheduled CSV sync) and the
//! legacy air-gap IP bundle import; the platform feed loader is the only
//! writer of `ip_enrichments` (plus this service's source tombstone).

use thiserror::Error;
use tracing::{info, instrument};

use super::repository::{EnrichmentRepository, EnrichmentRepositoryError};
use super::types::*;
use crate::db::dual_pool::{on_cluster_clause, TableNames};

#[derive(Error, Debug)]
pub enum EnrichmentError {
    #[error("Repository error: {0}")]
    RepositoryError(#[from] EnrichmentRepositoryError),
    #[error("ClickHouse error: {0}")]
    ClickHouseError(#[from] clickhouse::error::Error),
    #[error("ClickHouse client not configured")]
    ClickHouseNotConfigured,
}

/// IP enrichment service (lookups, source listing, stats)
pub struct EnrichmentService {
    repository: EnrichmentRepository,
    /// ClickHouse client. The IP enrichment payload + lookups live in CH as of
    /// NAN-1117 (ip_enrichment_dict was repointed off PostgreSQL — see CH
    /// migration 123). Optional so the service can still be constructed in
    /// contexts without a CH pool, but lookups error if it's absent rather
    /// than silently no-op'ing.
    clickhouse_client: Option<clickhouse::Client>,
}

impl EnrichmentService {
    /// Create the service
    pub fn with_defaults(repository: EnrichmentRepository) -> Self {
        Self {
            repository,
            clickhouse_client: None,
        }
    }

    /// Attach the ClickHouse client used for dictGet lookups, the source
    /// tombstone and the record-count stat (NAN-1117).
    pub fn with_clickhouse(mut self, client: clickhouse::Client) -> Self {
        self.clickhouse_client = Some(client);
        self
    }

    /// Get the ClickHouse client or a typed error if it was never configured.
    fn ch(&self) -> Result<&clickhouse::Client, EnrichmentError> {
        self.clickhouse_client
            .as_ref()
            .ok_or(EnrichmentError::ClickHouseNotConfigured)
    }

    /// Get the repository reference
    pub fn repository(&self) -> &EnrichmentRepository {
        &self.repository
    }

    /// Purge a source's CH IP enrichment rows by writing tombstones (deleted=1)
    /// for every CIDR it currently has. This preserves the legacy "disable the
    /// source -> dict blanks on next reload" UX (NAN-1117): the old PG dict
    /// source filtered `WHERE enabled = true`; CH can't join PG, so disabling a
    /// source instead tombstones its payload so the dict's `HAVING deleted = 0`
    /// drops it. Re-enabling repopulates on the next sync.
    ///
    /// Tombstones (rather than a hard ALTER DELETE) keep this cheap and
    /// merge-friendly: a new tombstone row per CIDR with a fresh `updated_at`
    /// wins the ReplacingMergeTree argMax against the prior live row.
    pub async fn clear_ip_enrichments_for_source(
        &self,
        source_id: &str,
    ) -> Result<(), EnrichmentError> {
        let ch = self.ch()?;
        let run_ms = chrono::Utc::now().timestamp_millis() as u64;
        // NAN-1728: ip_enrichments is a per-shard table with an additive
        // `_distributed` wrapper (in DISTRIBUTED_TABLES). The SELECT source must
        // read ALL shards so we re-stamp a tombstone for every live CIDR the
        // source owns cluster-wide, not just those on the connected shard — so it
        // routes through the wrapper (`.read()` returns the local name on
        // single-node → byte-identical). The INSERT TARGET stays the LOCAL name
        // (a Distributed table can't be an INSERT target here and the write path
        // is deliberately left per-shard, NAN-1728 M-6). `INSERT … SELECT` takes
        // no ON CLUSTER; the ALTER-DELETE purge path is what gets
        // `on_cluster_clause()`.
        let src = TableNames::new(!on_cluster_clause().is_empty()).read("ip_enrichments");
        ch.query(&format!(
            "INSERT INTO nanosiem.ip_enrichments \
             (network, source_id, country, country_code, continent, continent_code, \
              asn, as_name, as_domain, updated_at, deleted) \
             SELECT network, source_id, country, country_code, continent, continent_code, \
              asn, as_name, as_domain, fromUnixTimestamp64Milli(toInt64(?)), 1 \
             FROM {src} \
             WHERE source_id = ? AND deleted = 0",
        ))
        .bind(run_ms)
        .bind(source_id)
        .execute()
        .await?;
        info!(source_id, "Tombstoned IP enrichment rows for disabled source");
        Ok(())
    }

    // ========================================================================
    // Lookup Operations (for ingestion-time enrichment)
    // ========================================================================

    /// Lookup enrichment for a single IP via the ClickHouse dictionary.
    ///
    /// Uses the ip_geo dictionaries (`enrichment::ip_geo`, NAN-4957) so on-demand
    /// lookups resolve identically to ingest-time enrichment (same dicts, same IP_TRIE
    /// longest-prefix match, same toIPv4OrDefault/toIPv6OrDefault keying for
    /// v4 vs v6). NAN-1117 moved this off the PG `lookup_ip_enrichment`
    /// function.
    #[instrument(skip(self))]
    pub async fn lookup_ip(&self, ip: &str) -> Result<Option<IpEnrichmentResult>, EnrichmentError> {
        if ip.is_empty() {
            return Ok(None);
        }
        let mut map = self.lookup_ips_bulk(&[ip]).await?;
        Ok(map.remove(ip))
    }

    /// Bulk lookup enrichments for multiple IPs (optimized for batch ingestion).
    ///
    /// One ClickHouse round-trip: for each IP we evaluate the 8 dict attributes
    /// with `dictGetOrDefault`, branching on `isIPv4String` to key the IP_TRIE
    /// with `toIPv4OrDefault` / `toIPv6OrDefault` exactly as the nanosiem.logs
    /// enriched_* MATERIALIZED columns do (init.sql:557-570) — so v6 lookups
    /// don't silently miss. An all-empty result for an IP is treated as "no
    /// enrichment" and omitted from the map, matching the PG behavior.
    #[instrument(skip(self, ips))]
    pub async fn lookup_ips_bulk(
        &self,
        ips: &[&str],
    ) -> Result<std::collections::HashMap<String, IpEnrichmentResult>, EnrichmentError> {
        use std::collections::{HashMap, HashSet};

        let mut results: HashMap<String, IpEnrichmentResult> = HashMap::new();

        let unique_ips: Vec<String> = ips
            .iter()
            .filter(|ip| !ip.is_empty())
            .map(|ip| ip.to_string())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        if unique_ips.is_empty() {
            return Ok(results);
        }

        // NAN-6080: in nanostore mode, resolve directly against the local MMDB
        // file instead of hitting dead ClickHouse (`127.0.0.1:1`).
        if super::nano_feeds::is_nano_ocsf_mode() {
            if let Some(mmdb_path) = super::nano_feeds::resolve_ipinfo_mmdb_path(None) {
                if mmdb_path.is_file() {
                    let ips_owned = unique_ips;
                    let mmdb_results = tokio::task::spawn_blocking(move || {
                        let refs: Vec<&str> = ips_owned.iter().map(String::as_str).collect();
                        super::nano_feeds::lookup_ips_bulk_mmdb(&mmdb_path, &refs)
                    })
                    .await
                    .unwrap_or_else(|e| Err(format!("MMDB bulk lookup worker failed: {e}")));
                    match mmdb_results {
                        Ok(map) => return Ok(map),
                        Err(err) => {
                            tracing::warn!(error = %err, "Local MMDB bulk IP lookup failed");
                            return Ok(results);
                        }
                    }
                }
            }
            return Ok(results);
        }

        let ch = self.ch()?;

        // Build a SELECT over an injected array of IPs. The IP value is bound
        // as a parameter (no string splicing of user data into SQL). Each
        // attribute branches on isIPv4String to pick the right trie key type.
        // NAN-4957: the same two-step trie -> geo_id -> attribute lookup the
        // ingest columns use (migration 185); never the old single trie,
        // which would load 1.32 GiB back into ClickHouse.
        let sql = super::ip_geo::bulk_ip_geo_lookup_sql();

        let rows: Vec<(
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
        )> = ch
            .query(&sql)
            .bind(&unique_ips)
            .fetch_all()
            .await?;

        for (ip, country, country_code, continent, continent_code, asn, as_name, as_domain) in rows
        {
            // Skip IPs the dict had no entry for (all attributes default to '').
            if country.is_empty() && asn.is_empty() {
                continue;
            }
            let to_opt = |s: String| if s.is_empty() { None } else { Some(s) };
            results.insert(
                ip,
                IpEnrichmentResult {
                    source_id: Some("ipinfo_lite".to_string()),
                    network: None,
                    country: to_opt(country),
                    country_code: to_opt(country_code),
                    continent: to_opt(continent),
                    continent_code: to_opt(continent_code),
                    asn: to_opt(asn),
                    as_name: to_opt(as_name),
                    as_domain: to_opt(as_domain),
                },
            );
        }

        Ok(results)
    }

    /// Lookup additive BulkFeed IP context (e.g. Spur) for a single IP via ClickHouse
    /// `ip_context_trie_dict` / `ip_context_attrs_dict` (migration 205 / Fable P1-9).
    #[instrument(skip(self))]
    pub async fn lookup_ip_context(
        &self,
        ip: &str,
    ) -> Result<Option<IpContextResult>, EnrichmentError> {
        if ip.is_empty() {
            return Ok(None);
        }
        let mut map = self.lookup_ip_context_bulk(&[ip]).await?;
        Ok(map.remove(ip))
    }

    /// Bulk lookup additive BulkFeed IP context for multiple IPs via ClickHouse
    /// [`super::ip_geo::bulk_ip_context_lookup_sql`] (which uses
    /// [`super::ip_geo::ip_context_attr_expr`], Fable P1-9).
    #[instrument(skip(self, ips))]
    pub async fn lookup_ip_context_bulk(
        &self,
        ips: &[&str],
    ) -> Result<std::collections::HashMap<String, IpContextResult>, EnrichmentError> {
        use std::collections::{HashMap, HashSet};

        let mut results: HashMap<String, IpContextResult> = HashMap::new();

        let unique_ips: Vec<String> = ips
            .iter()
            .filter(|ip| !ip.is_empty())
            .map(|ip| ip.to_string())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        if unique_ips.is_empty() || super::nano_feeds::is_nano_ocsf_mode() {
            return Ok(results);
        }

        let ch = self.ch()?;
        let sql = super::ip_geo::bulk_ip_context_lookup_sql();
        let rows: Vec<(String, String, String, String)> = ch
            .query(&sql)
            .bind(&unique_ips)
            .fetch_all()
            .await?;

        for (ip, namespace, slug, attrs_json) in rows {
            if let Some(parsed) = parse_ip_context_row(&ip, namespace, slug, &attrs_json) {
                results.insert(ip, parsed);
            }
        }

        Ok(results)
    }

    // ========================================================================
    // Source Management
    // ========================================================================

    /// List all enrichment sources
    pub async fn list_sources(&self) -> Result<Vec<EnrichmentSource>, EnrichmentError> {
        Ok(self.repository.list_sources().await?)
    }

    /// Get enrichment statistics.
    ///
    /// Hybrid since NAN-1117: `enabled_sources` is a PG count from
    /// enrichment_sources (config/metadata stays in PG); `total_ip_records` is
    /// a CH count of live (non-tombstoned) IP enrichment rows.
    pub async fn get_stats(&self) -> Result<super::repository::EnrichmentStats, EnrichmentError> {
        let enabled_sources = self.repository.count_enabled_sources().await?;

        if super::nano_feeds::is_nano_ocsf_mode() {
            return Ok(super::repository::EnrichmentStats {
                enabled_sources,
                total_ip_records: 0,
            });
        }

        let total_ip_records = match self.ch() {
            Ok(ch) => {
                // NAN-1728: ip_enrichments is per-shard with an additive
                // `_distributed` wrapper. Route the read through the wrapper so
                // the count spans all shards, not just the connected one;
                // `.read()` returns the local name on single-node → byte-identical.
                // `count(DISTINCT network)` collapses cross-shard duplicates of a
                // CIDR intrinsically, so no version-collapse is needed for this
                // display-only stat.
                let table =
                    TableNames::new(!on_cluster_clause().is_empty()).read("ip_enrichments");
                let count: u64 = ch
                    .query(&format!(
                        "SELECT count(DISTINCT network) FROM {table} WHERE deleted = 0"
                    ))
                    .fetch_one::<u64>()
                    .await?;
                count as i64
            }
            // No CH client (constructed without a pool): report 0 rather than
            // failing the whole stats endpoint.
            Err(_) => 0,
        };

        Ok(super::repository::EnrichmentStats {
            enabled_sources,
            total_ip_records,
        })
    }
}

/// Enrichment data for a log record
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct LogEnrichment {
    pub src: Option<IpEnrichmentResult>,
    pub dest: Option<IpEnrichmentResult>,
}

impl LogEnrichment {
    /// Check if any enrichment data is present
    pub fn has_data(&self) -> bool {
        self.src.is_some() || self.dest.is_some()
    }
}

/// Parse one `(namespace, slug, attrs_json)` row returned by
/// [`super::ip_geo::bulk_ip_context_lookup_sql`]. Returns `None` on dictionary miss
/// (all empty) or malformed JSON (logged at WARN, never crashing the batch).
pub(crate) fn parse_ip_context_row(
    ip: &str,
    namespace: String,
    slug: String,
    attrs_json: &str,
) -> Option<IpContextResult> {
    if namespace.is_empty() && slug.is_empty() && attrs_json.is_empty() {
        return None;
    }
    let trimmed = attrs_json.trim();
    if trimmed.is_empty() {
        return None;
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(attrs) => Some(IpContextResult {
            namespace,
            slug,
            attrs,
        }),
        Err(err) => {
            tracing::warn!(
                ip = %ip,
                slug = %slug,
                error = %err,
                "Failed to parse ip_context_attrs_dict attrs_json payload"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ip_context_row_handles_hit_miss_and_malformed_json() {
        assert_eq!(
            parse_ip_context_row("1.1.1.1", String::new(), String::new(), ""),
            None
        );
        assert_eq!(
            parse_ip_context_row("1.1.1.1", "spur".into(), "spur_res".into(), "   "),
            None
        );
        assert_eq!(
            parse_ip_context_row("1.1.1.1", "spur".into(), "spur_res".into(), "{not-json"),
            None
        );
        let hit = parse_ip_context_row(
            "1.1.1.10",
            "spur".into(),
            "spur_anonymous_residential".into(),
            r#"{"infrastructure":"RESIDENTIAL","proxies":["LUMINATI_PROXY"]}"#,
        )
        .expect("valid attrs_json must parse");
        assert_eq!(hit.namespace, "spur");
        assert_eq!(hit.slug, "spur_anonymous_residential");
        assert_eq!(hit.attrs["infrastructure"], "RESIDENTIAL");
        assert_eq!(hit.attrs["proxies"], serde_json::json!(["LUMINATI_PROXY"]));
    }
}
