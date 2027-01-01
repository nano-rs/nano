// SPDX-License-Identifier: AGPL-3.0-or-later

//! Asset dossier — single aggregate endpoint that populates the redesigned Asset view.
//!
//! The redesigned Asset view (NAN-393) renders an entity dossier with identity header,
//! activity timeline, and a 2-column grid of section cards (processes, network, auth,
//! files, dns). This module exposes `query_asset_dossier` which runs those aggregates
//! in parallel against ClickHouse and assembles the response.
//!
//! Alerts and risk are fetched separately by the frontend via `entity_context` (which
//! lives in nanosiem-api and reads from Postgres cases/alerts), and prevalence dots
//! come from the existing `asset-artifacts` endpoint — so this module focuses purely
//! on what can be derived from the UDM event stream in ClickHouse.

use super::lateral::{source_scope_bound_predicate, SourceScopedClient};
use super::SearchService;
use crate::auth::ScopeSet;
use crate::query::TimeRange;
use crate::schema::SchemaProfile;
use crate::search::SearchError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ============================================================================
// Response types
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, Default)]
pub struct AssetDossier {
    pub identity: AssetIdentity,
    pub timeline: AssetActivityTimeline,
    pub processes: AssetProcessesSummary,
    pub network: AssetNetworkSummary,
    pub auth: AssetAuthSummary,
    pub files: AssetFilesSummary,
    pub dns: AssetDnsSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, Default)]
pub struct AssetIdentity {
    /// Latest observed hostname (argMax by timestamp)
    pub hostname: Option<String>,
    /// Latest observed primary IP
    pub ip: Option<String>,
    /// Latest observed MAC address
    pub mac: Option<String>,
    /// Latest observed user (for user-field entities, this is just the entity)
    pub user: Option<String>,
    /// Latest observed vendor_product (proxy for OS/agent)
    pub vendor_product: Option<String>,
    /// First event seen in the query range
    pub first_seen_in_range: Option<String>,
    /// Last event seen in the query range
    pub last_seen_in_range: Option<String>,
    /// Per-source_type health: one entry per log source that saw this entity within the range
    pub log_sources: Vec<AssetLogSource>,
    /// Domain inferred from FQDN (everything after the first dot). Empty when hostname is bare.
    pub domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AssetLogSource {
    pub name: String,
    pub event_count: u64,
    pub last_event: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, Default)]
pub struct AssetActivityTimeline {
    /// Number of buckets in the timeline (default 28 — one per 6h slot across 7d)
    pub buckets: u32,
    /// Lane ordering — always [auth, proc, net, file, alert] for now
    pub lanes: Vec<String>,
    /// Sparse points: [bucket_index, lane_index, weight] — weight in {1, 2, 3}
    pub points: Vec<[u32; 3]>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, Default)]
pub struct AssetProcessesSummary {
    pub unique: u64,
    pub rare: u64,
    pub unsigned: u64,
    pub from_office: u64,
    pub top: Vec<ProcessTop>,
    pub rare_list: Vec<ProcessRare>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ProcessTop {
    pub name: String,
    pub count: u64,
    /// Prevalence percentage across the fleet (0-100)
    pub prev: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct ProcessRare {
    pub name: String,
    pub hash: Option<String>,
    pub prev: f32,
    pub cmd: Option<String>,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, Default)]
pub struct AssetNetworkSummary {
    pub total_conns: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub unique_dsts: u64,
    pub new_domains: u64,
    pub top_dsts: Vec<NetworkDest>,
    pub rare_countries: Vec<NetworkRareCountry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NetworkDest {
    pub host: String,
    pub ip: Option<String>,
    pub country: Option<String>,
    pub bytes: u64,
    pub conns: u64,
    /// Reputation: known-good | new-domain | suspicious | unknown
    pub rep: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NetworkRareCountry {
    pub country: String,
    pub conns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, Default)]
pub struct AssetAuthSummary {
    pub success: u64,
    pub failure: u64,
    pub interactive: u64,
    pub network: u64,
    pub lateral: u64,
    pub recent: Vec<AuthRecent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AuthRecent {
    /// Full RFC3339 UTC event time (`2026-12-05T13:04:05.123000Z`), so rows from
    /// different days in the range stay distinguishable (NAN-6140).
    pub ts: String,
    /// Auth type: interactive | network | vpn | saml | mfa | other
    pub auth_type: String,
    pub user: Option<String>,
    pub src: Option<String>,
    /// success | failure
    pub result: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, Default)]
pub struct AssetFilesSummary {
    pub writes: u64,
    pub sensitive: u64,
    pub exec: u64,
    pub recent: Vec<FileRecent>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct FileRecent {
    /// Full RFC3339 UTC event time (NAN-6140); see [`AuthRecent::ts`].
    pub ts: String,
    pub path: String,
    pub size_bytes: u64,
    /// create | modify | delete | read
    pub action: String,
    pub proc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema, Default)]
pub struct AssetDnsSummary {
    pub queries: u64,
    pub unique: u64,
    pub nx: u64,
    pub rare_tlds: u64,
    pub top: Vec<DnsTop>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct DnsTop {
    pub domain: String,
    pub count: u64,
    pub nx: u64,
}

// ============================================================================
// Constants
// ============================================================================

/// Number of buckets across the time range for the activity timeline.
const TIMELINE_BUCKETS: u32 = 28;
/// Recent-events list sizes (auth, files).
const RECENT_LIMIT: usize = 8;
/// Top-N sizes for section cards.
const TOP_LIMIT: usize = 8;
/// Prevalence threshold (in % of fleet) for "rare" process classification.
const RARE_PROCESS_THRESHOLD_PCT: f32 = 10.0;

#[inline]
fn resolve_fleet_size_denominator(observed_assets: Option<u64>) -> Option<f64> {
    observed_assets.filter(|&n| n > 0).map(|n| n as f64)
}

/// Build the ClickHouse host-identity expression used to count distinct fleet
/// assets for "% of fleet" prevalence denominators.
///
/// Under OCSF, prefers reporting `device.hostname` before `src_endpoint.hostname`,
/// then `device.ip`, then `src_endpoint.ip` so Sysmon / Windows Security / EDR
/// endpoints (which populate `device.*` rather than `src_endpoint.*`) are counted.
fn fleet_host_expr(profile: &dyn SchemaProfile) -> Option<String> {
    let mut candidates: Vec<String> = Vec::with_capacity(4);
    if profile.id() == crate::schema::SchemaId::Ocsf {
        candidates.push(crate::query::escape_identifier("device.hostname"));
    }
    if let Some(h) = profile.udm_column_sql("src_host") {
        if !candidates.contains(&h) {
            candidates.push(h);
        }
    }
    if profile.id() == crate::schema::SchemaId::Ocsf {
        let dev_ip = crate::query::escape_identifier("device.ip");
        if !candidates.contains(&dev_ip) {
            candidates.push(dev_ip);
        }
    }
    if let Some(i) = profile.udm_column_sql("src_ip") {
        if !candidates.contains(&i) {
            candidates.push(i);
        }
    }
    if candidates.is_empty() {
        return None;
    }
    let mut expr = "'unknown'".to_string();
    for col in candidates.into_iter().rev() {
        expr = format!("if({col} != '', {col}, {expr})");
    }
    Some(expr)
}

/// Prevalence-dict sentinel host_count. The dicts only load entities seen on
/// `< 1000` hosts, so `dictGetOrDefault(..., 9999)` returns this when an entity
/// is common / not tracked, and the materialized prevalence columns stamp
/// `65535` when the source field is empty. Any host_count at or above the
/// sentinel must NOT be treated as a literal count in fleet-% math — doing so
/// leaked a `9999 / fleet * 100` ≈ 574% spike into per-process prevalence
/// averages.
const PREVALENCE_SENTINEL_HOST_COUNT: u32 = 9999;

// ============================================================================
// Public entry
// ============================================================================

impl SearchService {
    /// Build the asset dossier for the redesigned Asset view.
    ///
    /// Runs identity + timeline + processes + network + auth + files + dns
    /// aggregates in parallel. Missing ClickHouse returns an empty dossier.
    ///
    /// `scope` (NAN-1801): the caller's source-scope deny-set. Every aggregate
    /// below is a fresh hand-built scan of the logs table that does NOT go
    /// through the nPL search path's injected source-scope gate, so the
    /// deny-set exclusion is ANDed into each of them here. An empty deny set
    /// emits nothing (byte-identical SQL to the pre-scoping form).
    pub async fn query_asset_dossier(
        &self,
        identifier_field: &str,
        identifier_value: &str,
        identities: &[serde_json::Value],
        time_range: &TimeRange,
        scope: &ScopeSet,
    ) -> Result<AssetDossier, SearchError> {
        let clickhouse = match &self.ch_client {
            Some(ch) => ch,
            None => return Ok(AssetDossier::default()),
        };
        // NAN-5793: every section query binds the caller's deny list as the
        // server-side parameter the scope predicate references.
        let clickhouse = SourceScopedClient::new(clickhouse, scope.deny_set());

        let (ips, hostnames, users) =
            Self::collect_asset_identifiers(identities, identifier_field, identifier_value, self.active_profile.as_ref());
        let (identity_clause, bind_values) =
            match Self::build_log_identity_clause_for(
                self.active_profile.as_ref(),
                &ips,
                &hostnames,
                &users,
            ) {
                Some(pair) => pair,
                None => return Ok(AssetDossier::default()),
            };

        // NAN-1801: render the caller's deny-set ONCE and fold it into the
        // identity clause — every per-section query below (identity,
        // log_sources, timeline, processes, network, auth, files, dns,
        // including their inner scalar/top/rare/recent sub-queries) embeds the
        // clause as `({ident})`, so this single composition scopes all of
        // them. Without it, `query_log_sources` alone would enumerate exactly
        // the caller's hidden sources. `None` (unrestricted) leaves every SQL
        // string byte-identical to the pre-scoping form.
        let scope_predicate = source_scope_bound_predicate("source_type", scope.deny_set());
        let identity_clause = match &scope_predicate {
            Some(pred) => format!("({identity_clause}) AND {pred}"),
            None => identity_clause,
        };

        let start_str = crate::sql_hygiene::format_ch_bound_micros(&time_range.start).to_string();
        let end_str = crate::sql_hygiene::format_ch_bound_micros(&time_range.end).to_string();
        let bucket_seconds = bucket_seconds_for_range(time_range);
        let unix_start = time_range.start.timestamp() as u64;

        let profile = self.active_profile.as_ref();
        let logs_table = self
            .table_names
            .read(Self::logs_table_key(profile));

        // Kick off all 7 queries in parallel
        let identity_fut = query_identity(
            clickhouse,
            profile,
            &logs_table,
            &identity_clause,
            &bind_values,
            &start_str,
            &end_str,
            &hostnames,
            &ips,
        );
        let log_sources_fut = query_log_sources(
            clickhouse,
            &logs_table,
            &identity_clause,
            &bind_values,
            &start_str,
            &end_str,
        );
        let timeline_fut = query_timeline(
            clickhouse,
            profile,
            &logs_table,
            &identity_clause,
            &bind_values,
            &start_str,
            &end_str,
            bucket_seconds,
            unix_start,
        );
        // Real fleet denominator for the processes card's "% of fleet" math.
        // Measured concurrently alongside the other dossier cards (never blocking
        // identity/timeline/network/auth/files/dns behind a fleet-wide timeout)
        // and returned as `Option<f64>` so an unavailable count never silently
        // collapses to `1.0` (which would fabricate 100% prevalence and 0 rare processes).
        let processes_fut = async {
            let observed_fleet_size = query_fleet_size(
                clickhouse,
                profile,
                &logs_table,
                scope_predicate.as_deref(),
                &start_str,
                &end_str,
            )
            .await;
            query_processes(
                clickhouse,
                profile,
                &logs_table,
                &identity_clause,
                &bind_values,
                &start_str,
                &end_str,
                observed_fleet_size,
            )
            .await
        };
        let network_fut = query_network(
            clickhouse,
            profile,
            &logs_table,
            &identity_clause,
            &bind_values,
            &start_str,
            &end_str,
            &hostnames,
        );
        let auth_fut = query_auth(
            clickhouse,
            profile,
            &logs_table,
            &identity_clause,
            &bind_values,
            &start_str,
            &end_str,
        );
        let files_fut = query_files(
            clickhouse,
            profile,
            &logs_table,
            &identity_clause,
            &bind_values,
            &start_str,
            &end_str,
        );
        let dns_fut = query_dns(
            clickhouse,
            profile,
            &logs_table,
            &identity_clause,
            &bind_values,
            &start_str,
            &end_str,
        );

        let (identity_res, log_sources, timeline, processes, network, auth, files, dns) = tokio::join!(
            identity_fut,
            log_sources_fut,
            timeline_fut,
            processes_fut,
            network_fut,
            auth_fut,
            files_fut,
            dns_fut,
        );

        // Propagate any subquery failure so a transient ClickHouse error aborts the
        // dossier build instead of silently producing a partial/empty dossier that
        // an upstream cache would store as "successful".
        let mut identity = identity_res?.unwrap_or_default();
        let log_sources = log_sources?;
        let timeline = timeline?;
        let processes = processes?;
        let network = network?;
        let auth = auth?;
        let files = files?;
        let dns = dns?;
        identity.log_sources = log_sources;
        if let Some(ref host) = identity.hostname {
            // Only derive a domain from a hostname — not from an IP literal
            if !looks_like_ip(host) {
                if let Some(idx) = host.find('.') {
                    identity.domain = Some(host[idx + 1..].to_string());
                }
            }
        }

        Ok(AssetDossier {
            identity,
            timeline,
            processes,
            network,
            auth,
            files,
            dns,
        })
    }

}

// ============================================================================
// Per-section queries
// ============================================================================

fn apply_binds(
    query: clickhouse::query::Query,
    binds: &[String],
) -> clickhouse::query::Query {
    let mut q = query;
    for val in binds {
        q = q.bind(val);
    }
    q
}

/// Execute one of the per-section dossier queries and return parsed JSON rows.
///
/// Failures are logged at `error` level with the `subquery` tag so a broken
/// section (e.g. a misaligned alias, a changed column) surfaces in log
/// aggregators, AND propagated as a `SearchError` so a transient ClickHouse
/// failure aborts the whole dossier build instead of silently degrading to an
/// empty card. Previously these errors were swallowed into empty rows; the UI
/// renders `—` placeholders when data is missing, so a silent failure looked
/// identical to "entity has no events" — and worse, an upstream cache would
/// store that partial/empty dossier as a "successful" result. Propagating means
/// the partial result is never cached and the caller can retry. The `subquery`
/// tag still lets dashboards count failures per subquery.
async fn fetch_rows(
    query: clickhouse::query::Query,
    subquery: &'static str,
) -> Result<Vec<serde_json::Value>, SearchError> {
    let mut cursor = match query.fetch_bytes("JSONEachRow") {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(subquery, error = %e, "Asset dossier subquery failed to start");
            return Err(crate::search::search_error_from_error(&e));
        }
    };
    let mut bytes = Vec::new();
    loop {
        match cursor.next().await {
            Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
            Ok(None) => break,
            Err(e) => {
                tracing::error!(subquery, error = %e, "Asset dossier subquery chunk read failed");
                return Err(crate::search::search_error_from_error(&e));
            }
        }
    }
    let text = crate::db::clickhouse_transport::decode_response_text(bytes, "asset_dossier");
    let rows = text
        .lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    Ok(rows)
}

/// ClickHouse `formatDateTime` pattern for the dossier "recent" lists: full RFC3339
/// UTC (date + time + fraction), matching `first_seen_in_range` / `last_event`.
const RECENT_TS_FORMAT: &str = "%Y-%m-%dT%H:%i:%S.%fZ";

/// ClickHouse SQL predicate rejecting empty/placeholder values.
fn valid_ocsf_str_pred(col: &str) -> String {
    format!(
        "({col} != '' AND lower(trimBoth({col})) NOT IN ('-', 'unknown', 'n/a', 'none', 'null'))"
    )
}

/// ClickHouse SQL predicate rejecting empty/placeholder/unspecified/loopback IPs.
fn valid_ocsf_ip_pred(col: &str) -> String {
    format!(
        "({col} != '' AND lower(trimBoth({col})) NOT IN ('-', 'unknown', 'n/a', 'none', 'null', '0.0.0.0', '::', '::1', '0:0:0:0:0:0:0:0', '0:0:0:0:0:0:0:1', '::ffff:0.0.0.0') AND NOT startsWith(lower(trimBoth({col})), '127.') AND NOT startsWith(lower(trimBoth({col})), '::ffff:127.'))"
    )
}

/// Latest observed IP for the asset. Under OCSF the reporting device's own IP
/// (`device.ip`: Sysmon / Windows Security) is preferred across ALL matching rows,
/// falling back to `src_endpoint.ip` only when `device.ip` is absent and the
/// source endpoint plausibly belongs to the reporting host (never on inbound-client
/// classes like Auth/HTTP/Network/API unless `src_endpoint.hostname` matches
/// `device.hostname`). UDM keeps `src_ip`.
fn identity_ip_select(profile: &dyn SchemaProfile) -> String {
    identity_ip_select_scoped(profile, None)
}

fn identity_ip_select_scoped(profile: &dyn SchemaProfile, row_guard: Option<&str>) -> String {
    let src = profile.udm_column_sql("src_ip");
    if profile.id() == crate::schema::SchemaId::Ocsf {
        let dev = crate::query::escape_identifier("device.ip");
        let dev_ok = valid_ocsf_ip_pred(&dev);
        let guard = |pred: &str| match row_guard {
            Some(g) => format!("({g} AND {pred})"),
            None => pred.to_string(),
        };
        let dev_cond = guard(&dev_ok);
        return match src {
            Some(src) => {
                let src_ok = valid_ocsf_ip_pred(&src);
                let dev_host = crate::query::escape_identifier("device.hostname");
                let src_host = crate::query::escape_identifier("src_endpoint.hostname");
                let dst_ip = crate::query::escape_identifier("dst_endpoint.ip");
                let dst_host = crate::query::escape_identifier("dst_endpoint.hostname");
                let dev_host_ok = valid_ocsf_str_pred(&dev_host);
                let src_host_ok = valid_ocsf_str_pred(&src_host);
                let dst_ip_ok = valid_ocsf_str_pred(&dst_ip);
                let dst_host_ok = valid_ocsf_str_pred(&dst_host);
                let dev_norm = format!("lower(trimRight(trimBoth({dev_host}), '.'))");
                let src_norm = format!("lower(trimRight(trimBoth({src_host}), '.'))");
                // Only fall back to `src_endpoint.ip` when `device.hostname` is absent,
                // `src_endpoint.hostname` matches `device.hostname`, OR the event is a
                // local System (category 1) / DHCP (4004) event with no `dst_endpoint.*`
                // and no conflicting `src_endpoint.hostname`. Never adopt remote client
                // `src_endpoint.ip` on inbound Auth/Network/HTTP/DNS/API events!
                let src_safe = format!(
                    "({src_ok} AND (NOT {dev_host_ok} OR ({src_host_ok} AND ({src_norm} = {dev_norm} OR startsWith({src_norm}, concat({dev_norm}, '.')) OR startsWith({dev_norm}, concat({src_norm}, '.')))) OR ((category_uid = 1 OR class_uid = 4004) AND NOT {dst_ip_ok} AND NOT {dst_host_ok} AND NOT {src_host_ok})))"
                );
                let src_cond = guard(&src_safe);
                format!(
                    "if(argMaxIf({dev}, timestamp, {dev_cond}) != '', argMaxIf({dev}, timestamp, {dev_cond}), argMaxIf({src}, timestamp, {src_cond})) AS ip"
                )
            }
            None => format!("argMaxIf({dev}, timestamp, {dev_cond}) AS ip"),
        };
    }
    match src {
        Some(col) => format!("argMaxIf({col}, timestamp, {col} != '') AS ip"),
        None => "'' AS ip".to_string(),
    }
}

/// Build the SQL and ordered bind values for [`query_identity`].
/// Under OCSF:
/// - With non-empty `self_hosts`: prefers rows whose reporting `device.hostname`
///   (or `src_endpoint.hostname` when `device.hostname` is empty) matches `self_hosts`,
///   falling back to all matched rows only if no row matched `self_hosts`.
/// - With empty `self_hosts` and non-empty `self_ips` (e.g. external IP investigation):
///   prefers rows where `device.ip` matches `self_ips`; when no row has `device.ip`
///   matching `self_ips`, only reads the matching endpoint's own `hostname`/`ip` so an
///   external IP is never mislabeled as the reporting sensor/server host.
#[allow(clippy::too_many_arguments)]
fn build_identity_query_sql(
    profile: &dyn SchemaProfile,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
    self_hosts: &[String],
    self_ips: &[String],
) -> (String, Vec<String>) {
    let is_ocsf = profile.id() == crate::schema::SchemaId::Ocsf;
    let mut self_binds: Vec<String> = Vec::new();

    // Case 1: OCSF IP-only query (`self_hosts` empty, `self_ips` non-empty).
    let clean_self_ips: Vec<String> = if is_ocsf && self_hosts.is_empty() && !self_ips.is_empty() {
        let mut seen = std::collections::BTreeSet::new();
        self_ips
            .iter()
            .map(|ip| ip.trim().to_ascii_lowercase())
            .filter(|ip| !super::asset::is_placeholder_asset_value(ip) && seen.insert(ip.clone()))
            .collect()
    } else {
        Vec::new()
    };

    if !clean_self_ips.is_empty() {
        let placeholders = vec!["?"; clean_self_ips.len()].join(", ");
        let dev_ip = crate::query::escape_identifier("device.ip");
        let src_ip = crate::query::escape_identifier("src_endpoint.ip");
        let dst_ip = crate::query::escape_identifier("dst_endpoint.ip");
        let dev_host = crate::query::escape_identifier("device.hostname");
        let src_host = crate::query::escape_identifier("src_endpoint.hostname");
        let dst_host = crate::query::escape_identifier("dst_endpoint.hostname");
        let dev_ip_ok = valid_ocsf_ip_pred(&dev_ip);
        let src_ip_ok = valid_ocsf_ip_pred(&src_ip);
        let dst_ip_ok = valid_ocsf_ip_pred(&dst_ip);
        let dev_host_ok = valid_ocsf_str_pred(&dev_host);
        let src_host_ok = valid_ocsf_str_pred(&src_host);
        let dst_host_ok = valid_ocsf_str_pred(&dst_host);

        // Bind clean_self_ips once per IN (...) list in WITH.
        for _ in 0..3 {
            self_binds.extend(clean_self_ips.iter().cloned());
        }

        let dev_only_field = |udm_field: &str, alias: &str| -> String {
            match profile.udm_column_sql(udm_field) {
                Some(col) => {
                    let valid = valid_ocsf_str_pred(&col);
                    format!(
                        "if(countIf(_is_self_dev) > 0, argMaxIf({col}, timestamp, _is_self_dev AND {valid}), '') AS {alias}"
                    )
                }
                None => format!("'' AS {alias}"),
            }
        };

        let sql = format!(
            r#"WITH
    lower(trimBoth({dev_ip})) IN ({placeholders}) AS _is_self_dev,
    lower(trimBoth({src_ip})) IN ({placeholders}) AS _is_self_src,
    lower(trimBoth({dst_ip})) IN ({placeholders}) AS _is_self_dst
SELECT
    if(countIf(_is_self_dev) > 0,
       argMaxIf(if({dev_host_ok}, {dev_host}, {src_host}), timestamp, _is_self_dev AND ({dev_host_ok} OR {src_host_ok})),
       argMaxIf(if(_is_self_src AND {src_host_ok}, {src_host}, {dst_host}), timestamp, (_is_self_src AND {src_host_ok}) OR (_is_self_dst AND {dst_host_ok}))) AS hostname,
    if(countIf(_is_self_dev) > 0,
       argMaxIf({dev_ip}, timestamp, _is_self_dev AND {dev_ip_ok}),
       argMaxIf(if(_is_self_src AND {src_ip_ok}, {src_ip}, {dst_ip}), timestamp, (_is_self_src AND {src_ip_ok}) OR (_is_self_dst AND {dst_ip_ok}))) AS ip,
    {mac},
    {latest_user},
    {vendor_product},
    formatDateTime(min(timestamp), '%Y-%m-%dT%H:%i:%S.%fZ') AS first_seen_in_range,
    formatDateTime(max(timestamp), '%Y-%m-%dT%H:%i:%S.%fZ') AS last_seen_in_range
FROM {logs}
WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})
"#,
            mac = dev_only_field("src_mac", "mac"),
            latest_user = dev_only_field("user", "latest_user"),
            vendor_product = dev_only_field("vendor_product", "vendor_product"),
        );
        self_binds.extend(binds.iter().cloned());
        return (sql, self_binds);
    }

    // Case 2: OCSF host-scoped query (with factored `_eff_host` + deduped terms).
    let with_clause = if is_ocsf && !self_hosts.is_empty() {
        let dev_host = crate::query::escape_identifier("device.hostname");
        let src_host = crate::query::escape_identifier("src_endpoint.hostname");
        let dev_host_ok = valid_ocsf_str_pred(&dev_host);
        let eff_host_expr = format!(
            "if({dev_host_ok}, lower(trimRight(trimBoth({dev_host}), '.')), lower(trimRight(trimBoth({src_host}), '.')))"
        );
        let mut exact_terms: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut prefix_terms: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for raw_host in self_hosts {
            let h = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
            if super::asset::is_placeholder_asset_value(&h) {
                continue;
            }
            exact_terms.insert(h.clone());
            prefix_terms.insert(format!("{h}."));
            if let Some((short, _)) = h.split_once('.') {
                if !super::asset::is_placeholder_asset_value(short) {
                    exact_terms.insert(short.to_string());
                }
            }
        }
        let mut host_preds: Vec<String> = Vec::new();
        if !exact_terms.is_empty() {
            let phs = vec!["?"; exact_terms.len()].join(", ");
            host_preds.push(format!("_eff_host IN ({phs})"));
            self_binds.extend(exact_terms);
        }
        for pfx in prefix_terms {
            host_preds.push("startsWith(_eff_host, ?)".to_string());
            self_binds.push(pfx);
        }
        if host_preds.is_empty() {
            None
        } else {
            Some(format!(
                "WITH\n    {eff_host_expr} AS _eff_host,\n    ({}) AS _is_self\n",
                host_preds.join(" OR ")
            ))
        }
    } else {
        None
    };

    let has_self_cte = with_clause.is_some();
    let pick_scoped = |val_expr: &str, valid_pred: &str, alias: &str| -> String {
        if has_self_cte {
            format!(
                "if(countIf(_is_self) > 0, argMaxIf({val_expr}, timestamp, _is_self AND {valid_pred}), argMaxIf({val_expr}, timestamp, {valid_pred})) AS {alias}"
            )
        } else {
            format!("argMaxIf({val_expr}, timestamp, {valid_pred}) AS {alias}")
        }
    };

    let hostname = if is_ocsf {
        let dev_host = crate::query::escape_identifier("device.hostname");
        let src_host = crate::query::escape_identifier("src_endpoint.hostname");
        let dev_ok = valid_ocsf_str_pred(&dev_host);
        let src_ok = valid_ocsf_str_pred(&src_host);
        let host_val = format!("if({dev_ok}, {dev_host}, {src_host})");
        let host_valid = format!("({dev_ok} OR {src_ok})");
        pick_scoped(&host_val, &host_valid, "hostname")
    } else {
        match profile.udm_column_sql("src_host") {
            Some(col) => format!("argMaxIf({col}, timestamp, {col} != '') AS hostname"),
            None => "'' AS hostname".to_string(),
        }
    };

    let ip = if is_ocsf && has_self_cte {
        let self_ip = identity_ip_select_scoped(profile, Some("_is_self"));
        let all_ip = identity_ip_select_scoped(profile, None);
        let self_expr = self_ip.strip_suffix(" AS ip").unwrap_or(&self_ip);
        let all_expr = all_ip.strip_suffix(" AS ip").unwrap_or(&all_ip);
        format!("if(countIf(_is_self) > 0, {self_expr}, {all_expr}) AS ip")
    } else {
        identity_ip_select(profile)
    };

    let arg_max = |udm_field: &str, alias: &str| -> String {
        match profile.udm_column_sql(udm_field) {
            Some(col) if is_ocsf => {
                let valid = valid_ocsf_str_pred(&col);
                pick_scoped(&col, &valid, alias)
            }
            Some(col) => format!("argMaxIf({col}, timestamp, {col} != '') AS {alias}"),
            None => format!("'' AS {alias}"),
        }
    };

    let sql = format!(
        r#"{with_prefix}SELECT
            {hostname},
            {ip},
            {mac},
            {latest_user},
            {vendor_product},
            formatDateTime(min(timestamp), '%Y-%m-%dT%H:%i:%S.%fZ') AS first_seen_in_range,
            formatDateTime(max(timestamp), '%Y-%m-%dT%H:%i:%S.%fZ') AS last_seen_in_range
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})
        "#,
        with_prefix = with_clause.unwrap_or_default(),
        hostname = hostname,
        ip = ip,
        mac = arg_max("src_mac", "mac"),
        latest_user = arg_max("user", "latest_user"),
        vendor_product = arg_max("vendor_product", "vendor_product"),
    );

    self_binds.extend(binds.iter().cloned());
    (sql, self_binds)
}

#[allow(clippy::too_many_arguments)]
async fn query_identity(
    ch: SourceScopedClient<'_>,
    profile: &dyn SchemaProfile,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
    self_hosts: &[String],
    self_ips: &[String],
) -> Result<Option<AssetIdentity>, SearchError> {
    let (sql, all_binds) =
        build_identity_query_sql(profile, logs, ident, binds, start, end, self_hosts, self_ips);
    // argMaxIf on a String column returns "" (not null) when no row matches the filter —
    // treat empty/placeholder strings as "not observed" so the frontend renders "—" instead.
    let str_or_none = |row: &serde_json::Value, key: &str| -> Option<String> {
        row.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !super::asset::is_placeholder_asset_value(s))
            .map(String::from)
    };
    let ip_or_none = |row: &serde_json::Value, key: &str| -> Option<String> {
        row.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !super::asset::is_non_routable_asset_ip(s))
            .map(String::from)
    };

    let rows = fetch_rows(apply_binds(ch.query(&sql), &all_binds), "identity").await?;
    Ok(rows.into_iter().next().map(|row| {
        let mut ip = ip_or_none(&row, "ip");
        if ip.is_none() && self_hosts.is_empty() && !self_ips.is_empty() {
            ip = self_ips
                .iter()
                .find(|s| !super::asset::is_non_routable_asset_ip(s))
                .cloned();
        }
        AssetIdentity {
            hostname: str_or_none(&row, "hostname"),
            ip,
            mac: str_or_none(&row, "mac"),
            user: str_or_none(&row, "latest_user"),
            vendor_product: str_or_none(&row, "vendor_product"),
            first_seen_in_range: str_or_none(&row, "first_seen_in_range"),
            last_seen_in_range: str_or_none(&row, "last_seen_in_range"),
            log_sources: Vec::new(),
            domain: None,
        }
    }))
}

async fn query_log_sources(
    ch: SourceScopedClient<'_>,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
) -> Result<Vec<AssetLogSource>, SearchError> {
    let sql = format!(
        r#"SELECT
            source_type AS name,
            count() AS event_count,
            formatDateTime(max(timestamp), '%Y-%m-%dT%H:%i:%S.%fZ') AS last_event
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})
        GROUP BY source_type
        ORDER BY event_count DESC
        LIMIT 16"#
    );
    let rows = fetch_rows(apply_binds(ch.query(&sql), binds), "log_sources").await?;
    Ok(rows
        .into_iter()
        .filter_map(|row| {
            Some(AssetLogSource {
                name: row.get("name")?.as_str()?.to_string(),
                event_count: row.get("event_count").and_then(|v| v.as_u64()).unwrap_or(0),
                last_event: row.get("last_event")?.as_str()?.to_string(),
            })
        })
        .collect())
}

// Lane / auth / file classification is shared with `service::asset`'s
// event-type classifier — see `search::classification` for the single source of
// truth. The profile-aware `lane_sql`/`auth_predicate`/`file_predicate` helpers
// return the UDM consts byte-identical for the UDM profile and the OCSF taxonomy
// expressions under OCSF.
use crate::search::classification::{auth_predicate, file_predicate, lane_sql};

async fn query_timeline(
    ch: SourceScopedClient<'_>,
    profile: &dyn SchemaProfile,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
    bucket_seconds: u32,
    unix_start: u64,
) -> Result<AssetActivityTimeline, SearchError> {
    let sql = format!(
        r#"SELECT
            toUInt32(intDiv(toUnixTimestamp(timestamp) - {unix_start}, {bucket_seconds})) AS bucket,
            toInt32({lane}) AS lane,
            count() AS c
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})
        GROUP BY bucket, lane
        HAVING lane >= 0 AND bucket < {buckets}"#,
        lane = lane_sql(profile),
        buckets = TIMELINE_BUCKETS,
    );
    let rows = fetch_rows(apply_binds(ch.query(&sql), binds), "timeline").await?;

    // Compute max count per lane so we can normalize weights to {1, 2, 3}
    let mut per_lane_max: BTreeMap<i32, u64> = BTreeMap::new();
    for row in &rows {
        let lane = row.get("lane").and_then(|v| v.as_i64()).unwrap_or(-1) as i32;
        let c = row.get("c").and_then(|v| v.as_u64()).unwrap_or(0);
        per_lane_max.entry(lane).and_modify(|m| *m = (*m).max(c)).or_insert(c);
    }

    let points: Vec<[u32; 3]> = rows
        .into_iter()
        .filter_map(|row| {
            let bucket = row.get("bucket").and_then(|v| v.as_u64())? as u32;
            let lane = row.get("lane").and_then(|v| v.as_i64())? as i32;
            if !(0..5).contains(&lane) {
                return None;
            }
            let c = row.get("c").and_then(|v| v.as_u64()).unwrap_or(0);
            let max = *per_lane_max.get(&lane).unwrap_or(&1).max(&1);
            let ratio = c as f64 / max as f64;
            let weight: u32 = if ratio >= 0.66 {
                3
            } else if ratio >= 0.33 {
                2
            } else if c > 0 {
                1
            } else {
                0
            };
            if weight == 0 {
                return None;
            }
            Some([bucket, lane as u32, weight])
        })
        .collect();

    let _ = bucket_seconds;

    Ok(AssetActivityTimeline {
        buckets: TIMELINE_BUCKETS,
        lanes: vec![
            "auth".into(),
            "proc".into(),
            "net".into(),
            "file".into(),
            "alert".into(),
        ],
        points,
    })
}

/// Measure the real fleet denominator for "% of fleet" prevalence math.
///
/// Counts distinct host identities over the last 30 days (matching the
/// prevalence MVs), falling back to the requested `[start, end]` range if the
/// 30-day window has no matching events (e.g. historical hunts). Uses `uniq`
/// (HLL) with a 15s execution cap and returns `None` when the schema exposes no
/// host column, no assets are observed, or both queries fail — never silently
/// returning `1.0` (which would falsely make every process appear at 100%
/// prevalence and drop rare-process counts to 0).
///
/// NAN-1801: `scope_predicate` is the caller's rendered source-scope exclusion
/// (from [`source_scope_bound_predicate`]; the scoped client binds it). This is the one dossier scan with no
/// identity clause to fold it into, so it is ANDed in directly — a fleet-wide
/// `uniq(host)` would otherwise count hosts that appear only in the caller's
/// hidden sources. `None` (unrestricted) keeps the SQL byte-identical.
async fn query_fleet_size(
    ch: SourceScopedClient<'_>,
    profile: &dyn SchemaProfile,
    logs: &str,
    scope_predicate: Option<&str>,
    start: &str,
    end: &str,
) -> Option<f64> {
    let Some(host_expr) = fleet_host_expr(profile) else {
        return resolve_fleet_size_denominator(None);
    };
    let scope_and = scope_predicate
        .map(|p| format!(" AND {p}"))
        .unwrap_or_default();
    let sql_30d = format!(
        "SELECT uniq({host_expr}) AS fleet FROM {logs} \
         WHERE timestamp >= now() - INTERVAL 30 DAY{scope_and} \
         SETTINGS max_execution_time = 15"
    );
    match ch.query(&sql_30d).fetch_one::<u64>().await {
        Ok(n) if n > 0 => return resolve_fleet_size_denominator(Some(n)),
        Ok(_) => {}
        Err(e) => {
            tracing::warn!(
                error = %e,
                "30-day fleet-size query failed; retrying over query time range"
            );
        }
    }
    let sql_range = format!(
        "SELECT uniq({host_expr}) AS fleet FROM {logs} \
         WHERE timestamp BETWEEN '{start}' AND '{end}'{scope_and} \
         SETTINGS max_execution_time = 15"
    );
    match ch.query(&sql_range).fetch_one::<u64>().await {
        Ok(n) if n > 0 => resolve_fleet_size_denominator(Some(n)),
        Ok(_) => resolve_fleet_size_denominator(None),
        Err(e) => {
            tracing::warn!(
                error = %e,
                "Range fleet-size query failed; fleet size unavailable (omitting prevalence calculation)"
            );
            resolve_fleet_size_denominator(None)
        }
    }
}

/// Build the ClickHouse SQL expressions for process rarity count and top-process prevalence.
///
/// Returns `(rare_count_expr, top_prev_expr, has_valid_fleet_prevalence)`. When
/// `observed_fleet_size` is `None` (or non-finite / `<= 0.0`), prevalence math is omitted instead
/// of dividing by a synthetic `1.0` denominator that would falsely yield 100% prevalence and 0
/// rare processes.
fn build_process_prevalence_sql_fragments(
    process_name: &str,
    prev_hash: Option<&str>,
    observed_fleet_size: Option<f64>,
) -> (String, String, Option<f64>) {
    let valid_fleet = observed_fleet_size.filter(|&f| f.is_finite() && f > 0.0);
    match (prev_hash, valid_fleet) {
        (Some(p), Some(fleet)) => (
            format!(
                "countIf({process_name} != '' AND {p} < {PREVALENCE_SENTINEL_HOST_COUNT} AND toFloat64({p}) / {fleet} * 100 < {rare_pct})",
                rare_pct = RARE_PROCESS_THRESHOLD_PCT
            ),
            format!(
                // Map BOTH sentinels (9999 common / 65535 empty) to the full fleet so
                // "common" reads as 100%, and clamp real counts to the fleet size — the
                // old `>= 10000` test let the 9999 sentinel slip through as a literal
                // host_count (~574%). `least(x, fleet)` keeps the percentage in [0, 100].
                "avg(least(toFloat64(if({p} >= {PREVALENCE_SENTINEL_HOST_COUNT}, {fleet}, {p})), toFloat64({fleet})) / {fleet} * 100)"
            ),
            Some(fleet),
        ),
        _ => ("toUInt64(0)".to_string(), "toFloat32(0)".to_string(), None),
    }
}

async fn query_processes(
    ch: SourceScopedClient<'_>,
    profile: &dyn SchemaProfile,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
    observed_fleet_size: Option<f64>,
) -> Result<AssetProcessesSummary, SearchError> {
    // The processes card is built around `process_name`; if the schema does not
    // expose a process-name column there is nothing to summarize.
    let process_name = match profile.udm_column_sql("process_name") {
        Some(c) => c,
        None => return Ok(AssetProcessesSummary::default()),
    };
    let prev_hash = profile.udm_column_sql("prevalence_process_hash");
    let parent = profile.udm_column_sql("parent_process_name");
    let process_hash = profile.udm_column_sql("process_hash");
    let command_line = profile.udm_column_sql("command_line");

    if prev_hash.is_some() && observed_fleet_size.is_none() {
        tracing::warn!(
            "Observed fleet size unavailable for asset dossier; skipping prevalence percentages and rare-process classification"
        );
    }

    // `rare` and per-process prevalence depend on both the prevalence column and a real
    // observed fleet denominator; without either they degrade gracefully instead of fabricating
    // 100% prevalence from a synthetic 1.0 denominator.
    let (rare_expr, top_prev_expr, valid_fleet) = build_process_prevalence_sql_fragments(
        &process_name,
        prev_hash.as_deref(),
        observed_fleet_size,
    );
    let from_office_expr = match &parent {
        Some(p) => format!(
            "countIf(lower({p}) IN ('winword.exe','excel.exe','powerpnt.exe','outlook.exe'))"
        ),
        None => "toUInt64(0)".to_string(),
    };
    // Scalar counters
    let scalar_sql = format!(
        r#"SELECT
            uniqExact({process_name}) AS unique,
            {rare_expr} AS rare,
            {from_office_expr} AS from_office
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident}) AND {process_name} != ''"#
    );
    let top_sql = format!(
        r#"SELECT
            {process_name} AS name,
            count() AS c,
            {top_prev_expr} AS prev
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident}) AND {process_name} != ''
        GROUP BY {process_name}
        ORDER BY c DESC
        LIMIT {TOP_LIMIT}"#
    );
    let hash_select = match &process_hash {
        Some(h) => format!("any({h})"),
        None => "''".to_string(),
    };
    let cmd_select = match &command_line {
        Some(c) => format!("any({c})"),
        None => "''".to_string(),
    };
    // The "rare" list is prevalence-driven; with no prevalence column or no observed fleet size
    // there is no basis to rank rarity, so skip the rare scan cleanly instead of fabricating 0%.
    let rare_sql_opt = match (&prev_hash, valid_fleet) {
        (Some(p), Some(fleet)) => Some(format!(
            r#"SELECT
            {process_name} AS name,
            {hash_select} AS hash,
            avg(least(toFloat64({p}), toFloat64({fleet})) / {fleet} * 100) AS prev,
            {cmd_select} AS cmd
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})
            AND {process_name} != '' AND {p} < {PREVALENCE_SENTINEL_HOST_COUNT}
            AND toFloat64({p}) / {fleet} * 100 < {RARE_PROCESS_THRESHOLD_PCT}
        GROUP BY {process_name}
        ORDER BY prev ASC
        LIMIT 5"#
        )),
        _ => None,
    };

    let rare_fut = async {
        match rare_sql_opt.as_deref() {
            Some(sql) => fetch_rows(apply_binds(ch.query(sql), binds), "processes_rare").await,
            None => Ok(Vec::new()),
        }
    };

    let (scalars, tops, rares) = tokio::join!(
        fetch_rows(apply_binds(ch.query(&scalar_sql), binds), "processes_scalar"),
        fetch_rows(apply_binds(ch.query(&top_sql), binds), "processes_top"),
        rare_fut,
    );
    let (scalars, tops, rares) = (scalars?, tops?, rares?);

    let (unique, rare, from_office) = scalars
        .into_iter()
        .next()
        .map(|r| {
            (
                r.get("unique").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("rare").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("from_office").and_then(|v| v.as_u64()).unwrap_or(0),
            )
        })
        .unwrap_or((0, 0, 0));

    let top = tops
        .into_iter()
        .filter_map(|r| {
            Some(ProcessTop {
                name: r.get("name")?.as_str()?.to_string(),
                count: r.get("c").and_then(|v| v.as_u64()).unwrap_or(0),
                prev: r.get("prev").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32,
            })
        })
        .collect();

    let rare_list = rares
        .into_iter()
        .filter_map(|r| {
            let name = r.get("name")?.as_str()?.to_string();
            let hash = r.get("hash").and_then(|v| v.as_str().map(String::from));
            let prev = r.get("prev").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
            let cmd = r.get("cmd").and_then(|v| v.as_str().map(String::from));
            let mut flags = Vec::new();
            if name.to_lowercase() == "rundll32.exe" || name.to_lowercase() == "certutil.exe" {
                flags.push("lolbin".to_string());
            }
            if prev < 5.0 {
                flags.push("rare".to_string());
            }
            Some(ProcessRare {
                name,
                hash,
                prev,
                cmd,
                flags,
            })
        })
        .collect();

    Ok(AssetProcessesSummary {
        unique,
        rare,
        unsigned: 0, // no signing field in logs today — surfaced as 0 until we add it
        from_office,
        top,
        rare_list,
    })
}

async fn query_network(
    ch: SourceScopedClient<'_>,
    profile: &dyn SchemaProfile,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
    self_hosts: &[String],
) -> Result<AssetNetworkSummary, SearchError> {
    // The network card needs at least a destination host/IP to have any content.
    let dest_host = match profile.udm_column_sql("dest_host") {
        Some(c) => c,
        None => return Ok(AssetNetworkSummary::default()),
    };
    // NAN-1327: a real destination hostname is non-empty AND not the `"-"`
    // placeholder Sysmon emits for an absent host (otherwise `dst_endpoint.hostname
    // = "-"` groups into a bogus "AT -" destination). `dest_host` is the resolved
    // column expression, so this is schema-agnostic; UDM never carries `"-"` here.
    let dest_host_present = format!("{dest_host} NOT IN ('', '-')");
    let dest_ip = profile.udm_column_sql("dest_ip");
    let bytes_in = profile.udm_column_sql("bytes_in");
    let bytes_out = profile.udm_column_sql("bytes_out");
    let country = profile.udm_column_sql("enriched_dest_country_code");
    let prev_domain = profile.udm_column_sql("prevalence_dest_domain");

    let dest_ip_expr = dest_ip.clone().unwrap_or_else(|| "''".to_string());
    let bytes_in_sum = bytes_in
        .as_ref()
        .map(|c| format!("sum({c})"))
        .unwrap_or_else(|| "toUInt64(0)".to_string());
    let bytes_out_sum = bytes_out
        .as_ref()
        .map(|c| format!("sum({c})"))
        .unwrap_or_else(|| "toUInt64(0)".to_string());
    let new_domains_expr = match &prev_domain {
        Some(p) => format!(
            "uniqExactIf({dest_host}, {dest_host_present} AND {p} < 5)"
        ),
        None => "toUInt64(0)".to_string(),
    };
    let scalar_sql = format!(
        r#"SELECT
            countIf({dest_ip_expr} != '' OR {dest_host} != '') AS total_conns,
            {bytes_in_sum} AS bytes_in,
            {bytes_out_sum} AS bytes_out,
            uniqExact({dest_ip_expr}) AS unique_dsts,
            {new_domains_expr} AS new_domains
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})"#
    );
    let top_ip_select = dest_ip
        .as_ref()
        .map(|c| format!("any({c})"))
        .unwrap_or_else(|| "''".to_string());
    let top_country_select = country
        .as_ref()
        .map(|c| format!("any({c})"))
        .unwrap_or_else(|| "''".to_string());
    let top_bytes_expr =
        format!("({bytes_in_sum}) + ({bytes_out_sum})");
    let top_prev_expr = prev_domain
        .as_ref()
        .map(|p| format!("min({p})"))
        .unwrap_or_else(|| "toUInt64(9999)".to_string());
    let top_sql = format!(
        r#"SELECT
            {dest_host} AS host,
            {top_ip_select} AS ip,
            {top_country_select} AS country,
            {top_bytes_expr} AS bytes,
            count() AS conns,
            {top_prev_expr} AS prev
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident}) AND {dest_host_present}
        GROUP BY {dest_host}
        ORDER BY bytes DESC
        LIMIT {TOP_LIMIT}"#
    );
    let country_sql = match &country {
        Some(c) => format!(
            r#"SELECT
            {c} AS country,
            count() AS conns
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})
            AND {c} != ''
            AND {c} NOT IN ('US','CA','GB','FR','DE','JP','AU','NL','IE','SG')
        GROUP BY {c}
        ORDER BY conns DESC
        LIMIT 5"#
        ),
        None => format!(
            r#"SELECT '' AS country, toUInt64(0) AS conns
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident}) AND 1 = 0
        LIMIT 5"#
        ),
    };

    let (scalars, tops, countries) = tokio::join!(
        fetch_rows(apply_binds(ch.query(&scalar_sql), binds), "network_scalar"),
        fetch_rows(apply_binds(ch.query(&top_sql), binds), "network_top"),
        fetch_rows(apply_binds(ch.query(&country_sql), binds), "network_countries"),
    );
    let (scalars, tops, countries) = (scalars?, tops?, countries?);

    let (total_conns, bytes_in, bytes_out, unique_dsts, new_domains) = scalars
        .into_iter()
        .next()
        .map(|r| {
            (
                r.get("total_conns").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("bytes_in").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("bytes_out").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("unique_dsts").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("new_domains").and_then(|v| v.as_u64()).unwrap_or(0),
            )
        })
        .unwrap_or((0, 0, 0, 0, 0));

    let top_dsts = tops
        .into_iter()
        .filter_map(|r| {
            let host = r.get("host")?.as_str()?.to_string();
            // NAN-1327: the asset match clause unions src/device/dst (NAN-1318), so
            // events where THIS host is the destination surface its own hostname as a
            // "top destination". A host isn't a destination of itself — drop it.
            if self_hosts
                .iter()
                .any(|h| super::asset::host_matches_family(&host, h))
            {
                return None;
            }
            let prev = r.get("prev").and_then(|v| v.as_u64()).unwrap_or(9999);
            let rep = if prev < 5 {
                "new-domain"
            } else if prev < 50 {
                "unknown"
            } else {
                "known-good"
            };
            Some(NetworkDest {
                host,
                ip: r.get("ip").and_then(|v| v.as_str().map(String::from)),
                country: r.get("country").and_then(|v| v.as_str().map(String::from)),
                bytes: r.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0),
                conns: r.get("conns").and_then(|v| v.as_u64()).unwrap_or(0),
                rep: rep.to_string(),
            })
        })
        .collect();

    let rare_countries = countries
        .into_iter()
        .filter_map(|r| {
            Some(NetworkRareCountry {
                country: r.get("country")?.as_str()?.to_string(),
                conns: r.get("conns").and_then(|v| v.as_u64()).unwrap_or(0),
            })
        })
        .collect();

    Ok(AssetNetworkSummary {
        total_conns,
        bytes_in,
        bytes_out,
        unique_dsts,
        new_domains,
        top_dsts,
        rare_countries,
    })
}

async fn query_auth(
    ch: SourceScopedClient<'_>,
    profile: &dyn SchemaProfile,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
) -> Result<AssetAuthSummary, SearchError> {
    // Auth membership uses the shared classifier predicate so dossier counts
    // and drilldown queries operate on the same row set (NAN-1049). Refining
    // sub-predicates (interactive / network logon type) stay local because
    // they're auth-internal and not part of the cross-module classifier.
    let auth_pred = auth_predicate(profile);

    // Auth-result expression: VALUE-SEMANTICS divergence (NAN-1241).
    //   UDM: `auth_result` is a STRING verb column; bare `result` is UDM-only, so
    //   the coalesce tail only applies when the schema exposes it. We keep the
    //   exact prior string ops (lower/coalesce/nullIf) → byte-identical for UDM.
    //   OCSF: `udm_column_sql("auth_result")` resolves to the INT `status_id`
    //   column (1=Success, 2=Failure, 0=Unknown, 99=Other). Applying lower()/
    //   nullIf(.,'')/coalesce on an int is a CH type error (500 / empty card), so
    //   instead we DECODE the int into the same lowercase verb tokens the IN()
    //   clauses below already expect via transform(); unknown/other → '' (matches
    //   neither the success nor failure IN-list, exactly like an unmapped value).
    let is_ocsf = profile.id() == crate::schema::SchemaId::Ocsf;
    let auth_result = profile.udm_column_sql("auth_result");
    let result_col = profile.udm_column_sql("result");
    let result_expr = if is_ocsf {
        match &auth_result {
            // status_id int → lowercase verb tokens consumed by the IN() clauses.
            Some(a) => format!("transform({a}, [1, 2], ['success', 'failure'], '')"),
            None => "''".to_string(),
        }
    } else {
        match (&auth_result, &result_col) {
            (Some(a), Some(r)) => format!("lower(coalesce(nullIf({a}, ''), {r}))"),
            (Some(a), None) => format!("lower({a})"),
            (None, Some(r)) => format!("lower({r})"),
            (None, None) => "''".to_string(),
        }
    };

    // Interactive / network refinement keys off `auth_type` + `action`.
    //   UDM: `auth_type` + `action` are both STRING columns → string ops apply.
    //   OCSF: `udm_column_sql("auth_type")` resolves to the INT `auth_protocol_id`
    //   column (1=NTLM, 2=Kerberos, ...), which is the auth PROTOCOL, not a logon
    //   type — it never carries 'interactive'/'network', and lower() on an int is
    //   a CH type error. So under OCSF we DROP the auth_type leg entirely and key
    //   the logon-type refinement off `action` only (which maps to the `activity`
    //   String column). `action` is string in both schemas, so its leg is safe.
    let auth_type = profile.udm_column_sql("auth_type");
    let action = profile.udm_column_sql("action");
    let logon_predicate = |kind: &str| -> String {
        let mut legs: Vec<String> = Vec::new();
        if let Some(at) = &auth_type {
            if !is_ocsf {
                legs.push(format!("lower({at}) = '{kind}'"));
            }
        }
        if let Some(ac) = &action {
            legs.push(format!("position(lower({ac}), '{kind}') > 0"));
        }
        if legs.is_empty() {
            "0".to_string()
        } else {
            format!("({})", legs.join(" OR "))
        }
    };
    // NAN-5271 E: OCSF keys every counter off the concept predicates. The
    // `activity` leg above never matched (activity captions are Logon/Logoff,
    // never "interactive"/"network"), so both logon counters were always 0, and
    // the bare IAM-category success/failure split also counted Logoff and
    // Authorize Session (3003) rows. Logon type lives in `logon_type_id`.
    let (success_predicate, failure_predicate, interactive_predicate, network_predicate) = if is_ocsf {
        use crate::schema::ocsf_predicates::Concept;
        (
            Concept::AuthSuccess.sql().to_string(),
            Concept::AuthFailure.sql().to_string(),
            Concept::InteractiveLogon.sql().to_string(),
            Concept::NetworkLogon.sql().to_string(),
        )
    } else {
        (
            format!("{result_expr} IN ('success','succeeded','allow')"),
            format!("{result_expr} IN ('failure','failed','denied','fail')"),
            logon_predicate("interactive"),
            logon_predicate("network"),
        )
    };

    let scalar_sql = format!(
        r#"SELECT
            countIf({auth_pred} AND {success_predicate}) AS success,
            countIf({auth_pred} AND {failure_predicate}) AS failure,
            countIf({auth_pred} AND {interactive_predicate}) AS interactive,
            countIf({auth_pred} AND {network_predicate}) AS network,
            0 AS lateral
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})"#
    );

    let user_select = profile
        .udm_column_sql("user")
        .map(|c| format!("{c} AS user"))
        .unwrap_or_else(|| "'' AS user".to_string());
    let src_host = profile.udm_column_sql("src_host");
    let src_ip = profile.udm_column_sql("src_ip");
    let src_expr = match (&src_host, &src_ip) {
        (Some(h), Some(i)) => format!("coalesce(nullIf({h}, ''), {i})"),
        (Some(h), None) => h.clone(),
        (None, Some(i)) => i.clone(),
        (None, None) => "''".to_string(),
    };
    // Auth-type display column for the recent list.
    //   UDM: `auth_type` is the STRING column → coalesce/nullIf string ops apply
    //   (byte-identical to before).
    //   OCSF: `auth_type` resolves to the INT `auth_protocol_id`; string ops would
    //   500. The OCSF schema carries a sibling DISPLAY string `auth_protocol`
    //   (LowCardinality(String), e.g. 'NTLM'/'Kerberos'), which is exactly the
    //   human-readable label we want here — read it directly and apply the same
    //   coalesce(nullIf(.,''),'other') string idiom on that string column.
    let auth_type_display = if is_ocsf {
        Some(crate::query::escape_identifier("auth_protocol"))
    } else {
        auth_type.clone()
    };
    let auth_type_select = auth_type_display
        .as_ref()
        .map(|c| format!("coalesce(nullIf({c}, ''), 'other')"))
        .unwrap_or_else(|| "'other'".to_string());
    let reason_select = action.clone().unwrap_or_else(|| "''".to_string());
    let recent_sql = format!(
        r#"SELECT
            formatDateTime(timestamp, '{RECENT_TS_FORMAT}') AS ts,
            {auth_type_select} AS auth_type,
            {user_select},
            {src_expr} AS src,
            {result_expr} AS result_raw,
            {reason_select} AS reason
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident}) AND {auth_pred}
        ORDER BY timestamp DESC
        LIMIT {RECENT_LIMIT}"#
    );

    let (scalars, recents) = tokio::join!(
        fetch_rows(apply_binds(ch.query(&scalar_sql), binds), "auth_scalar"),
        fetch_rows(apply_binds(ch.query(&recent_sql), binds), "auth_recent"),
    );
    let (scalars, recents) = (scalars?, recents?);

    let (success, failure, interactive, network, lateral) = scalars
        .into_iter()
        .next()
        .map(|r| {
            (
                r.get("success").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("failure").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("interactive").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("network").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("lateral").and_then(|v| v.as_u64()).unwrap_or(0),
            )
        })
        .unwrap_or((0, 0, 0, 0, 0));

    let recent = recents
        .into_iter()
        .filter_map(|r| {
            let ts = r.get("ts")?.as_str()?.to_string();
            let result_raw = r
                .get("result_raw")
                .and_then(|v| v.as_str())
                .unwrap_or("success");
            let result = match result_raw {
                "failure" | "failed" | "denied" | "fail" => "failure",
                _ => "success",
            };
            Some(AuthRecent {
                ts,
                auth_type: r
                    .get("auth_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("other")
                    .to_string(),
                user: r.get("user").and_then(|v| v.as_str().map(String::from)),
                src: r.get("src").and_then(|v| v.as_str().map(String::from)),
                result: result.to_string(),
                reason: r.get("reason").and_then(|v| v.as_str().map(String::from)),
            })
        })
        .collect();

    Ok(AssetAuthSummary {
        success,
        failure,
        interactive,
        network,
        lateral,
        recent,
    })
}

async fn query_files(
    ch: SourceScopedClient<'_>,
    profile: &dyn SchemaProfile,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
) -> Result<AssetFilesSummary, SearchError> {
    // File-event membership uses the shared classifier predicate so dossier
    // counts and the "All file events" drilldown operate on the same row set
    // (NAN-1049). Recent-list still narrows on `file_path != ''` so empty
    // paths don't render blank rows.
    let file_pred = file_predicate(profile);

    // The recent-list/"path" filter requires a file_path column; without it the
    // files card has no events to render.
    let file_path = match profile.udm_column_sql("file_path") {
        Some(c) => c,
        None => return Ok(AssetFilesSummary::default()),
    };
    let file_action = profile.udm_column_sql("file_action");
    let file_name = profile.udm_column_sql("file_name");
    let file_size = profile.udm_column_sql("file_size");
    let process_name = profile.udm_column_sql("process_name");

    // `file_action` is a string verb under UDM but a numeric `activity_id` under
    // OCSF, so the string-verb count only applies when the schema exposes a
    // text file-action column (string-typed). Otherwise writes are counted off
    // the classifier-membership row set already constrained by `file_pred`.
    let writes_expr = match (&file_action, profile.id()) {
        (Some(fa), crate::schema::SchemaId::Udm) => {
            format!("countIf(lower({fa}) IN ('create','write','modify','delete'))")
        }
        _ => "count()".to_string(),
    };
    let sensitive_expr = format!(
        "countIf({file_path} LIKE '%\\\\Documents\\\\%' OR {file_path} LIKE '%\\\\Desktop\\\\%' OR {file_path} LIKE '%payroll%' OR {file_path} LIKE '%secret%')"
    );
    let exec_expr = match &file_name {
        Some(fn_col) => format!(
            "countIf({fn_col} LIKE '%.exe' OR {fn_col} LIKE '%.dll' OR {fn_col} LIKE '%.ps1' OR {fn_col} LIKE '%.bat')"
        ),
        None => "toUInt64(0)".to_string(),
    };
    let scalar_sql = format!(
        r#"SELECT
            {writes_expr} AS writes,
            {sensitive_expr} AS sensitive,
            {exec_expr} AS exec_count
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident}) AND {file_pred}"#
    );
    let size_select = file_size
        .as_ref()
        .map(|c| c.clone())
        .unwrap_or_else(|| "toUInt64(0)".to_string());
    let action_select = file_action
        .as_ref()
        .map(|c| c.clone())
        .unwrap_or_else(|| "''".to_string());
    let proc_select = process_name
        .as_ref()
        .map(|c| c.clone())
        .unwrap_or_else(|| "''".to_string());
    let recent_sql = format!(
        r#"SELECT
            formatDateTime(timestamp, '{RECENT_TS_FORMAT}') AS ts,
            {file_path} AS path,
            {size_select} AS size_bytes,
            {action_select} AS action,
            {proc_select} AS proc
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident}) AND {file_pred} AND {file_path} != ''
        ORDER BY timestamp DESC
        LIMIT {RECENT_LIMIT}"#
    );

    let (scalars, recents) = tokio::join!(
        fetch_rows(apply_binds(ch.query(&scalar_sql), binds), "files_scalar"),
        fetch_rows(apply_binds(ch.query(&recent_sql), binds), "files_recent"),
    );
    let (scalars, recents) = (scalars?, recents?);

    let (writes, sensitive, exec) = scalars
        .into_iter()
        .next()
        .map(|r| {
            (
                r.get("writes").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("sensitive").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("exec_count").and_then(|v| v.as_u64()).unwrap_or(0),
            )
        })
        .unwrap_or((0, 0, 0));

    let recent = recents
        .into_iter()
        .filter_map(|r| {
            Some(FileRecent {
                ts: r.get("ts")?.as_str()?.to_string(),
                path: r.get("path")?.as_str()?.to_string(),
                size_bytes: r.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0),
                action: r
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                proc: r.get("proc").and_then(|v| v.as_str().map(String::from)),
            })
        })
        .collect();

    Ok(AssetFilesSummary {
        writes,
        sensitive,
        exec,
        recent,
    })
}

/// NX-detection predicate for the DNS card.
///
/// UDM `answer` is a scalar String: NX is an empty answer or the literal
/// `NXDOMAIN`. OCSF maps the concept to `answers.rdata`, an `Array(String)`,
/// so the scalar form (`lower(<Array>)`) is a ClickHouse Code 43 that failed
/// the whole dossier for every entity (NAN-5301). Array columns use
/// element-wise membership instead. No `answer` column → nothing is NX.
pub(crate) fn dns_nx_expr(profile: &dyn SchemaProfile) -> String {
    let Some(a) = profile.udm_column_sql("answer") else {
        return "0".to_string();
    };
    if profile.is_array_field("answer") {
        format!("(empty({a}) OR has(arrayMap(x -> lower(x), {a}), 'nxdomain'))")
    } else {
        format!("({a} = '' OR lower({a}) = 'nxdomain')")
    }
}

async fn query_dns(
    ch: SourceScopedClient<'_>,
    profile: &dyn SchemaProfile,
    logs: &str,
    ident: &str,
    binds: &[String],
    start: &str,
    end: &str,
) -> Result<AssetDnsSummary, SearchError> {
    // The DNS card is built entirely around the `query` column; without it there
    // is nothing to aggregate.
    let query = match profile.udm_column_sql("query") {
        Some(c) => c,
        None => return Ok(AssetDnsSummary::default()),
    };
    let nx_expr = dns_nx_expr(profile);
    let scalar_sql = format!(
        r#"SELECT
            countIf({query} != '') AS queries,
            uniqExactIf({query}, {query} != '') AS unique,
            countIf({query} != '' AND {nx_expr}) AS nx,
            uniqExactIf({query},
                {query} != ''
                AND position({query}, '.') > 0
                AND arrayExists(x -> endsWith(lower({query}), x),
                                ['.ru','.cn','.tk','.top','.xyz','.ro'])) AS rare_tlds
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident})"#
    );
    let top_sql = format!(
        r#"SELECT
            {query} AS domain,
            count() AS c,
            countIf({nx_expr}) AS nx
        FROM {logs}
        WHERE timestamp BETWEEN '{start}' AND '{end}' AND ({ident}) AND {query} != ''
        GROUP BY {query}
        ORDER BY c DESC
        LIMIT {TOP_LIMIT}"#
    );

    let (scalars, tops) = tokio::join!(
        fetch_rows(apply_binds(ch.query(&scalar_sql), binds), "dns_scalar"),
        fetch_rows(apply_binds(ch.query(&top_sql), binds), "dns_top"),
    );
    let (scalars, tops) = (scalars?, tops?);

    let (queries, unique, nx, rare_tlds) = scalars
        .into_iter()
        .next()
        .map(|r| {
            (
                r.get("queries").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("unique").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("nx").and_then(|v| v.as_u64()).unwrap_or(0),
                r.get("rare_tlds").and_then(|v| v.as_u64()).unwrap_or(0),
            )
        })
        .unwrap_or((0, 0, 0, 0));

    let top = tops
        .into_iter()
        .filter_map(|r| {
            Some(DnsTop {
                domain: r.get("domain")?.as_str()?.to_string(),
                count: r.get("c").and_then(|v| v.as_u64()).unwrap_or(0),
                nx: r.get("nx").and_then(|v| v.as_u64()).unwrap_or(0),
            })
        })
        .collect();

    Ok(AssetDnsSummary {
        queries,
        unique,
        nx,
        rare_tlds,
        top,
    })
}

// ============================================================================
// Helpers
// ============================================================================

/// Bucket size (seconds) for the activity timeline. TIMELINE_BUCKETS buckets
/// always span the query range.
/// Is this identifier an IP literal (v4 or v6) rather than a hostname?
/// Used to decide whether we should try to derive a `domain` from the value.
fn looks_like_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

fn bucket_seconds_for_range(range: &TimeRange) -> u32 {
    let span = (range.end - range.start).num_seconds().max(1) as u64;
    let per_bucket = (span / TIMELINE_BUCKETS as u64).max(1);
    // Cap at u32::MAX to be safe — anything over a century per bucket is nonsense
    per_bucket.min(u32::MAX as u64) as u32
}

#[cfg(test)]
mod nan6140_tests {
    use super::{identity_ip_select, RECENT_TS_FORMAT};
    use crate::schema::{OcsfProfile, UdmProfile};

    #[test]
    fn ocsf_identity_ip_prefers_device_ip_then_src_endpoint() {
        let sql = identity_ip_select(&OcsfProfile::new());
        assert!(sql.contains("\"device.ip\""), "{sql}");
        assert!(sql.contains("\"src_endpoint.ip\""), "{sql}");
        assert!(sql.contains("0.0.0.0"), "filters unspecified IP: {sql}");
        assert!(sql.contains("0:0:0:0:0:0:0:0"), "filters full-zero IPv6: {sql}");
        assert!(sql.contains("0:0:0:0:0:0:0:1"), "filters full-form loopback IPv6: {sql}");
        assert!(sql.contains("127."), "filters loopback IP: {sql}");
        assert!(
            sql.contains("(category_uid = 1 OR class_uid = 4004)"),
            "restricts src_endpoint.ip fallback to local System/DHCP classes: {sql}"
        );
        assert!(sql.ends_with(" AS ip"), "{sql}");
        let udm = identity_ip_select(&UdmProfile::new());
        assert_eq!(udm, "argMaxIf(src_ip, timestamp, src_ip != '') AS ip");
    }

    #[test]
    fn ocsf_identity_query_prefers_self_hosts_with_matching_bind_count() {
        let (sql, binds) = super::build_identity_query_sql(
            &OcsfProfile::new(),
            "ocsf_logs",
            "lower(\"device.hostname\") = ?",
            &["web01".to_string()],
            "2026-12-01 00:00:00.000000",
            "2026-12-02 00:00:00.000000",
            &["web01.corp.local".to_string(), "web01".to_string()],
            &["10.10.1.20".to_string()],
        );
        assert!(sql.starts_with("WITH\n"), "{sql}");
        assert!(sql.contains("AS _eff_host"), "{sql}");
        assert!(sql.contains("trimRight(trimBoth("), "{sql}");
        assert!(sql.contains("AS _is_self"), "{sql}");
        assert!(sql.contains("countIf(_is_self) > 0"), "{sql}");
        assert_eq!(
            sql.matches('?').count(),
            binds.len(),
            "placeholder count must match binds: {binds:?}\n{sql}"
        );
        // Deduplicated exact terms: `web01` appears once in `_eff_host IN (?, ?)` + once in WHERE ident.
        assert_eq!(binds.iter().filter(|b| b.as_str() == "web01.corp.local").count(), 1);
        assert_eq!(binds.iter().filter(|b| b.as_str() == "web01").count(), 2);
        assert!(binds.contains(&"web01.corp.local.".to_string()));
        assert!(binds.contains(&"web01.".to_string()));
    }

    #[test]
    fn ocsf_identity_query_ip_only_protects_external_ip_from_reporting_host_bleed() {
        let (sql, binds) = super::build_identity_query_sql(
            &OcsfProfile::new(),
            "ocsf_logs",
            "\"src_endpoint.ip\" = ?",
            &["37.27.52.19".to_string()],
            "2026-12-01 00:00:00.000000",
            "2026-12-02 00:00:00.000000",
            &[],
            &["37.27.52.19".to_string()],
        );
        assert!(sql.contains("AS _is_self_dev"), "{sql}");
        assert!(sql.contains("AS _is_self_src"), "{sql}");
        assert!(sql.contains("AS _is_self_dst"), "{sql}");
        assert!(sql.contains("countIf(_is_self_dev) > 0"), "{sql}");
        assert_eq!(
            sql.matches('?').count(),
            binds.len(),
            "placeholder count must match binds: {binds:?}\n{sql}"
        );
    }

    #[test]
    fn recent_lists_return_full_rfc3339_timestamps() {
        // Date + time + fraction + UTC designator, not a bare HH:MM:SS.
        assert_eq!(RECENT_TS_FORMAT, "%Y-%m-%dT%H:%i:%S.%fZ");
    }

    #[test]
    fn fleet_size_denominator_returns_none_when_unavailable_and_handles_gracefully() {
        // P3-14: Never silently return 1.0 when fleet size cannot be observed.
        assert_eq!(super::resolve_fleet_size_denominator(None), None);
        assert_eq!(super::resolve_fleet_size_denominator(Some(0)), None);
        assert_eq!(super::resolve_fleet_size_denominator(Some(42)), Some(42.0));
        assert_eq!(
            super::resolve_fleet_size_denominator(Some(1_000_000)),
            Some(1_000_000.0)
        );

        // When observed fleet size is None, prevalence SQL degrades cleanly without `/ 1`
        // (no fabricated 100% prevalence or bogus rarity division).
        let (rare_none, top_none, valid_none) = super::build_process_prevalence_sql_fragments(
            "\"process.name\"",
            Some("prevalence_process_hash"),
            None,
        );
        assert_eq!(rare_none, "toUInt64(0)");
        assert_eq!(top_none, "toFloat32(0)");
        assert_eq!(valid_none, None);

        // Non-finite or zero fleet sizes are also treated as unavailable.
        assert_eq!(
            super::build_process_prevalence_sql_fragments(
                "\"process.name\"",
                Some("prevalence_process_hash"),
                Some(0.0),
            )
            .2,
            None
        );
        assert_eq!(
            super::build_process_prevalence_sql_fragments(
                "\"process.name\"",
                Some("prevalence_process_hash"),
                Some(f64::NAN),
            )
            .2,
            None
        );

        // When observed fleet size is Some(42.0), real fleet-% expressions are emitted.
        let (rare_some, top_some, valid_some) = super::build_process_prevalence_sql_fragments(
            "\"process.name\"",
            Some("prevalence_process_hash"),
            Some(42.0),
        );
        assert_eq!(valid_some, Some(42.0));
        assert!(rare_some.contains("/ 42 * 100"), "{rare_some}");
        assert!(top_some.contains("/ 42 * 100"), "{top_some}");

        let ocsf_expr = super::fleet_host_expr(&OcsfProfile::new()).expect("ocsf host expr");
        assert!(ocsf_expr.contains("\"device.hostname\""), "{ocsf_expr}");
        assert!(
            ocsf_expr.contains("src_host_unified") || ocsf_expr.contains("\"src_endpoint.hostname\""),
            "{ocsf_expr}"
        );
        assert!(ocsf_expr.contains("\"device.ip\""), "{ocsf_expr}");
        assert!(ocsf_expr.contains("\"src_endpoint.ip\""), "{ocsf_expr}");

        let udm_expr = super::fleet_host_expr(&UdmProfile::new()).expect("udm host expr");
        assert_eq!(udm_expr, "if(src_host != '', src_host, if(src_ip != '', src_ip, 'unknown'))");
    }
}
