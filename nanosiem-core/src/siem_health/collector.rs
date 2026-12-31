// SPDX-License-Identifier: AGPL-3.0-or-later

//! Data collector for SIEM health metrics
//!
//! Queries ClickHouse for ingestion/parsing metrics and PostgreSQL for detection metrics.

use chrono::{DateTime, Utc};
use clickhouse::Client as ClickHouseClient;
use sqlx::{PgConnection, PgPool};
use tracing::{info, warn};

use super::types::*;
use crate::auth::ScopeSet;
use crate::db::TableNames;
use crate::search::service::{bind_source_scope, source_scope_bound_predicate};

#[derive(Debug, clickhouse::Row, serde::Deserialize)]
pub(crate) struct WatchdogHealthRow {
    pub(crate) node: String,
    pub(crate) action: String,
    pub(crate) mode: String,
    pub(crate) reason: String,
    pub(crate) age: u64,
    pub(crate) disabled_views: Vec<String>,
}

#[derive(Debug, clickhouse::Row, serde::Deserialize)]
pub(crate) struct WatchdogReplicaHealthRow {
    pub(crate) node: String,
    pub(crate) replica: String,
    pub(crate) endpoint: String,
    pub(crate) reachable: bool,
    pub(crate) error: String,
    pub(crate) hot: bool,
    pub(crate) age: u64,
}

/// NAN-5819: one replica's latest status row. A row older than `stale_after`
/// seconds is stale (the watchdog stopped or its status writes failed), so it
/// is reported as such and never as reachable or calm.
pub(crate) fn replica_health_from_row(
    row: WatchdogReplicaHealthRow,
    stale_after: u64,
) -> IngestWatchdogReplicaHealth {
    IngestWatchdogReplicaHealth {
        replica: row.replica,
        endpoint: row.endpoint,
        reachable: row.reachable,
        error: row.error,
        hot: row.hot,
        sample_age_secs: row.age,
        stale: row.age > stale_after,
    }
}

pub(crate) fn watchdog_health_from_row(row: WatchdogHealthRow) -> IngestWatchdogHealth {
    IngestWatchdogHealth {
        node: row.node,
        action: row.action,
        mode: row.mode,
        reason: row.reason,
        event_age_secs: row.age,
        disabled_views: row.disabled_views,
        replicas: Vec::new(),
    }
}

/// Collect all health metrics from ClickHouse and PostgreSQL.
///
/// `scope` applies to every logs-table scan. Scheduled/SYSTEM callers pass
/// [`ScopeSet::unrestricted`]; viewer-triggered checks pass the caller's
/// canonical effective scope so denied source rows never reach either analyzer.
/// `system_probe_client` is the admin-owned client used only for the narrow
/// cluster-wide `system.*` integrity probes; tenant-data scans use `ch_client`.
pub async fn collect_metrics(
    pool: &PgPool,
    ch_client: &ClickHouseClient,
    system_probe_client: &ClickHouseClient,
    is_clustered: bool,
    scope: &ScopeSet,
) -> CollectedMetrics {
    let mut ingestion =
        collect_ingestion_metrics(ch_client, system_probe_client, is_clustered, scope).await;
    // NAN-5976: ClickHouse errors from inside a rollout window that
    // `scripts/nano upgrade` recorded are shown, not scored. When an error is
    // still scored, the recorded runs are frozen so no later window can
    // excuse it.
    let recorded = super::upgrade_transients::load_recent(pool).await;
    super::upgrade_transients::set_aside_upgrade_transients(
        &mut ingestion.insert_integrity,
        &recorded,
    );
    super::upgrade_transients::freeze_runs_if_an_error_is_scored(
        pool,
        &ingestion.insert_integrity,
        &recorded,
    )
    .await;
    let parsing = collect_parsing_metrics(ch_client, is_clustered, scope).await;
    let enrichment = collect_enrichment_metrics(pool, ch_client, is_clustered, scope).await;
    let detection = collect_detection_metrics(pool).await;
    let alerting = collect_alerting_metrics(pool).await;
    let audit_durability = collect_audit_durability(pool).await;
    let reserved_source_names = collect_reserved_source_names(pool).await;
    // NAN-5342: system tables only, via the admin probe client. Single-node
    // installs (no cluster) run no query.
    let shard_skew = super::shard_skew::collect_shard_skew(
        &super::shard_skew::ClickHouseShardSkewSource(system_probe_client),
        super::shard_skew::cluster_from_env(is_clustered).as_deref(),
        &std::env::var("CLICKHOUSE_DATABASE").unwrap_or_else(|_| "nanosiem".into()),
        Utc::now().timestamp(),
    )
    .await;
    // NAN-5450: data volume usage. The admin probe client reads every
    // ClickHouse node on a cluster; a refused fan-out falls back to the
    // connected node.
    let disk = Some(
        crate::health::disk_monitor::collect_disk_health(
            pool,
            system_probe_client,
            super::shard_skew::cluster_from_env(is_clustered).as_deref(),
        )
        .await,
    );

    let mut metrics = CollectedMetrics {
        ingestion,
        parsing,
        enrichment,
        detection,
        alerting,
        audit_durability,
        reserved_source_names,
        shard_skew,
        disk,
        collected_at: Utc::now(),
    };
    // NAN-5760: the per-source lists above are keyed by ClickHouse
    // `source_type`, and a deleted source's events stay in `logs`. Set aside
    // every key a deleted source owned (and no live source claims) BEFORE
    // either analyzer scores the report, so it is never "silent".
    let logs_table = TableNames::new(is_clustered).read(crate::schema::active_logs_table());
    let removed =
        super::removed_sources::RemovedSourceKeys::load_or_empty(pool, ch_client, &logs_table)
            .await;
    if metrics.set_aside_removed_sources(&removed) {
        info!(
            removed_sources = ?removed.keys().collect::<Vec<_>>(),
            "Set aside source types of deleted log sources"
        );
    }
    metrics
}

/// NAN-5032: configured log sources whose route key (the value their events
/// are stored under) is a platform-owned source type. PostgreSQL-only.
async fn collect_reserved_source_names(pool: &PgPool) -> super::types::ReservedSourceNames {
    let rows: Vec<(String, Option<Vec<String>>)> =
        match sqlx::query_as("SELECT name, match_values FROM log_sources")
            .fetch_all(pool)
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                warn!(error = %e, "Failed to scan log sources for reserved source types");
                return Default::default();
            }
        };
    classify_reserved_source_names(
        rows.iter()
            .map(|(name, values)| crate::ingest_tokens::route_key(values.as_deref(), name)),
    )
}

/// Pure half of [`collect_reserved_source_names`].
pub(crate) fn classify_reserved_source_names(
    route_keys: impl Iterator<Item = String>,
) -> super::types::ReservedSourceNames {
    use crate::auth::reserved_source_types::{classify, Reservation};
    let mut out = super::types::ReservedSourceNames::default();
    for key in route_keys {
        match classify(&key) {
            Reservation::Enforced => out.enforced.push(key),
            Reservation::WarnOnly => out.warn_only.push(key),
            Reservation::None => {}
        }
    }
    out.enforced.sort();
    out.enforced.dedup();
    out.warn_only.sort();
    out.warn_only.dedup();
    out
}

/// NAN-4954: backlog and failure picture of the security-critical audit
/// outbox. PostgreSQL-only, so it reports even while ClickHouse is the thing
/// failing. `None` (not zeros) when the probe itself fails, so "couldn't
/// measure" never reads as "healthy".
async fn collect_audit_durability(pool: &PgPool) -> Option<crate::audit::AuditOutboxStats> {
    match crate::audit::SecurityAuditOutbox::new(pool.clone())
        .stats()
        .await
    {
        Ok(stats) => Some(stats),
        Err(e) => {
            warn!(error = %e, "Failed to collect security audit outbox stats");
            None
        }
    }
}

/// Canonical logs-row predicate shared by every source-derived health scan.
///
/// Empty source identities are never useful health partitions. The viewer deny
/// set is rendered by the same builder used by every other hand-built
/// ClickHouse side door, as the bound `nano_source_deny` parameter (NAN-5793):
/// every query carrying this predicate binds `scope.deny_set()`. An unrestricted scope adds no
/// source-scope predicate at all; in particular, the scheduled SYSTEM path is
/// not silently downgraded to the historical hard-coded `audit` exclusion.
pub(crate) fn source_rows_predicate(scope: &ScopeSet) -> String {
    let mut predicate = "source_type != ''".to_string();
    if let Some(scope_predicate) = source_scope_bound_predicate("source_type", scope.deny_set()) {
        predicate.push_str("\n          AND ");
        predicate.push_str(&scope_predicate);
    }
    predicate
}

fn build_ingestion_sql(logs_table: &str, scope: &ScopeSet) -> String {
    let source_rows = source_rows_predicate(scope);
    format!(
        r#"
        SELECT
            source_type,
            countIf(timestamp >= now() - INTERVAL 24 HOUR) AS count_24h,
            countIf(timestamp >= now() - INTERVAL 48 HOUR AND timestamp < now() - INTERVAL 24 HOUR) AS count_prior_24h
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 48 HOUR
          AND {source_rows}
        GROUP BY source_type
        ORDER BY count_24h DESC
    "#
    )
}

/// 14-day prior daily bucket rollup for per-source baseline classification.
///
/// Bucket `day_offset = 1` is `[now() - 48h, now() - 24h)` (prior 24h) and
/// `day_offset = 14` is `[now() - 15d, now() - 14d)` (oldest baseline day).
/// Uses exact elapsed seconds (NOT hour-boundary `dateDiff('hour', ...)`) so
/// events near day boundaries never double-count across adjacent buckets or
/// drop day 14's tail. Uses the exact same canonical `source_rows_predicate`
/// so source-scoped RBAC is strictly enforced.
fn build_ingestion_baseline_sql(logs_table: &str, scope: &ScopeSet) -> String {
    let source_rows = source_rows_predicate(scope);
    format!(
        r#"
        SELECT
            source_type,
            toUInt8(intDiv(greatest(0, dateDiff('second', timestamp, now()) - 1), 86400)) AS day_offset,
            count() AS cnt
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 15 DAY
          AND timestamp < now() - INTERVAL 24 HOUR
          AND {source_rows}
        GROUP BY source_type, day_offset
    "#
    )
}

/// Collect ingestion health metrics from ClickHouse
pub(crate) async fn collect_ingestion_metrics(
    ch: &ClickHouseClient,
    system_probe_client: &ClickHouseClient,
    is_clustered: bool,
    scope: &ScopeSet,
) -> IngestionMetrics {
    use std::collections::{BTreeMap, HashMap};
    use super::source_baseline::{
        assemble_source_volumes, compute_source_baseline, SourceVolumeBaseline,
        BASELINE_WINDOW_DAYS,
    };

    // Get per-source-type volumes for last 24h and prior 24h
    let logs_table = TableNames::new(is_clustered).read(crate::schema::active_logs_table());
    let sql = build_ingestion_sql(&logs_table, scope);
    let baseline_sql = build_ingestion_baseline_sql(&logs_table, scope);

    // Fetch 14-day prior daily buckets per source (gracefully falls back to legacy 48h
    // logic if the 15-day query errors).
    let mut prior_daily_by_source: BTreeMap<String, [u64; BASELINE_WINDOW_DAYS]> = BTreeMap::new();
    let mut max_observed_offset: u8 = 0;
    let baseline_available = match bind_source_scope(ch.query(&baseline_sql), scope.deny_set())
        .fetch_all::<(String, u8, u64)>()
        .await
    {
        Ok(rows) => {
            for (source_type, day_offset, cnt) in rows {
                if (1..=(BASELINE_WINDOW_DAYS as u8)).contains(&day_offset) {
                    if day_offset > max_observed_offset {
                        max_observed_offset = day_offset;
                    }
                    let idx = BASELINE_WINDOW_DAYS - (day_offset as usize);
                    let buckets = prior_daily_by_source
                        .entry(source_type)
                        .or_insert([0u64; BASELINE_WINDOW_DAYS]);
                    buckets[idx] = buckets[idx].saturating_add(cnt);
                }
            }
            true
        }
        Err(e) => {
            warn!("Failed to collect 14d ingestion baseline metrics (falling back to 48h): {}", e);
            false
        }
    };

    let mut recent_rows: Vec<(String, u64, u64)> = Vec::new();
    let mut total_24h: u64 = 0;
    let mut total_prior_24h: u64 = 0;
    let mut recent_by_source: HashMap<String, (u64, u64)> = HashMap::new();
    let mut recent_48h_ok = false;

    match bind_source_scope(ch.query(&sql), scope.deny_set())
        .fetch_all::<(String, u64, u64)>()
        .await
    {
        Ok(rows) => {
            recent_48h_ok = true;
            for (source_type, count_24h, count_prior_24h) in rows {
                total_24h = total_24h.saturating_add(count_24h);
                total_prior_24h = total_prior_24h.saturating_add(count_prior_24h);
                recent_by_source.insert(source_type.clone(), (count_24h, count_prior_24h));
                recent_rows.push((source_type, count_24h, count_prior_24h));
            }
        }
        Err(e) => {
            warn!("Failed to collect ingestion metrics: {}", e);
        }
    }

    let baselines: Option<BTreeMap<String, SourceVolumeBaseline>> = if baseline_available {
        let mut map = BTreeMap::new();
        for (source_type, &(count_24h, count_prior_24h)) in &recent_by_source {
            let mut prior = prior_daily_by_source
                .get(source_type)
                .copied()
                .unwrap_or([0u64; BASELINE_WINDOW_DAYS]);
            // Keep index 13 aligned with the authoritative 48h query's prior-24h count.
            prior[BASELINE_WINDOW_DAYS - 1] = count_prior_24h;
            let hist_days = max_observed_offset.max(u8::from(count_prior_24h > 0));
            map.insert(
                source_type.clone(),
                compute_source_baseline(count_24h, &prior, hist_days),
            );
        }
        // Only compute multi-day silent baselines for sources absent from the 48h query
        // when the 48h query actually succeeded (so a transient 48h query failure never
        // marks the entire fleet silent).
        if recent_48h_ok {
            for (source_type, prior_raw) in &prior_daily_by_source {
                if map.contains_key(source_type) {
                    continue;
                }
                let mut prior = *prior_raw;
                // Authoritative 48h query saw 0 events in prior 24h for this source.
                prior[BASELINE_WINDOW_DAYS - 1] = 0;
                map.insert(
                    source_type.clone(),
                    compute_source_baseline(0, &prior, max_observed_offset),
                );
            }
        }
        Some(map)
    } else {
        None
    };

    let (source_volumes, silent_sources) = assemble_source_volumes(
        recent_rows,
        baselines.as_ref(),
        baseline_available && recent_48h_ok,
    );

    let insert_integrity = collect_insert_integrity(system_probe_client, is_clustered).await;

    info!(
        "Collected ingestion metrics: {} source types, {} events (24h), {} silent sources, {} unhealthy logs dicts",
        source_volumes.len(),
        total_24h,
        silent_sources.len(),
        insert_integrity.failed_logs_dictionaries.len()
    );

    IngestionMetrics {
        source_volumes,
        total_events_24h: total_24h,
        total_events_prior_24h: total_prior_24h,
        silent_sources,
        removed_sources: Vec::new(),
        insert_integrity,
    }
}

/// NAN-5215: setting applied to every clustered insert-integrity probe so a
/// down replica is skipped instead of failing the probe.
pub(crate) const PROBE_SKIP_UNAVAILABLE_REPLICAS: (&str, &str) = ("skip_unavailable_shards", "1");

/// The `system.<table>` source for an insert-integrity probe: wrapped in
/// `clusterAllReplicas('<cluster>', system.<table>)` on a clustered deployment
/// (so every shard's node-local system tables are read), or plain
/// `system.<table>` on single-node — byte-identical to the pre-cluster SQL.
///
/// NAN-1728 (M-3): `system.*` tables are node-local. Reading only the connected
/// node (a) can pair the NAN-1404 inserts-vs-parts correlation across two
/// *different* LB'd nodes → false silent-loss alarms, and (b) leaves a real
/// stall on any *other* shard completely unmonitored.
fn probe_source(cluster: Option<&str>, table: &str) -> String {
    match cluster {
        Some(c) => format!(
            "clusterAllReplicas('{}', system.{})",
            crate::sql_hygiene::escape_sql_string(c),
            table
        ),
        None => format!("system.{table}"),
    }
}

/// How long after ClickHouse starts we refuse to attribute `system.errors`
/// counters to a live problem.
///
/// A cold `CACHE` dictionary legitimately raises code 510
/// (`CACHE_DICTIONARY_UPDATE_FAIL`) when something queries it before its first
/// scheduled update — "Could not update cache dictionary now, because nearest
/// update is scheduled at …; try again later". Migrations racing table creation
/// raise `UNKNOWN_TABLE`; services racing readiness raise `AUTHENTICATION_FAILED`.
/// All of it is normal startup churn, and all of it is permanent in the counter.
///
/// Five minutes clears the observed install window with room to spare (on the
/// NAN-2360 tenant the last dictionary failure was 7s after boot and the last
/// migration error 2m18s) while still admitting a genuine post-boot error — a
/// real `UNKNOWN_IDENTIFIER` at boot+5m22s on that same tenant is still counted.
const ERROR_COUNTER_BOOT_GRACE: &str = "INTERVAL 5 MINUTE";

/// `system.errors` counters for the two insert-integrity tells.
///
/// The counters are cumulative for the life of the server and never reset, so
/// recency has to come from `last_error_time`.
///
/// NAN-1728 (M-3): read every node so an error spiking on any one shard
/// surfaces (`system.errors` is per-node). NAN-5976: one row per node; the
/// collector sums per name.
///
/// NAN-2360: a 24h window alone is not enough. On a server up for LESS than 24h
/// every startup transient is trivially "within 24h", so a freshly installed
/// tenant reported 32 `CACHE_DICTIONARY_UPDATE_FAIL`s — every one of them from a
/// 14-second window during install, against a dictionary instance that had since
/// been dropped and recreated — as a live, high-priority incident. Meanwhile
/// `failed_logs_dictionaries`, the accurate signal, was correctly empty. The
/// second predicate excludes the boot settling window: `now() - uptime()` is the
/// server's start time.
///
/// On a cluster `uptime()` is per-node; if ClickHouse folds it on the initiator
/// instead of each replica, a node that restarted much more recently than the
/// initiator could still contribute boot noise. Nodes in a tenant start
/// together, so that window is small and strictly better than counting all of it.
fn build_error_counters_sql(cluster: Option<&str>) -> String {
    // The grace applies to the DICTIONARY counter only. `MEMORY_LIMIT_EXCEEDED`
    // is not startup churn — an OOM four minutes after boot is a real ingestion
    // failure, and on a too-small memory limit it is the FIRST symptom (the
    // NAN-2251 wedge). Applying the grace to both would have suppressed that for
    // the entire life of the server unless a second OOM happened later, trading
    // one false positive for a false negative on silent data loss.
    let recency = format!(
        "last_error_time >= now() - INTERVAL 24 HOUR \
           AND ( \
             name != 'CACHE_DICTIONARY_UPDATE_FAIL' \
             OR last_error_time >= now() - uptime() + {ERROR_COUNTER_BOOT_GRACE} \
           )"
    );
    // NAN-5976: one row per node (no cluster sum: the rollout rule must judge
    // each node's own last occurrence), with the node's own last_error_time
    // as Unix seconds, taken in this same query. The upgrade records its
    // windows on ClickHouse's clock, so no other clock and no derived "now"
    // enters the comparison. The per-name totals are summed in Rust.
    format!(
        "SELECT hostName() AS host, name, value, \
                toUInt64(toUnixTimestamp(last_error_time)) AS last_error_unix \
         FROM {} \
         WHERE name IN ('MEMORY_LIMIT_EXCEEDED', 'CACHE_DICTIONARY_UPDATE_FAIL') \
           AND {recency}",
        probe_source(cluster, "errors")
    )
}

/// NAN-5976: unhealthy dictionaries per ClickHouse node. Unhealthy is the
/// wider of the upgrade gate's rule and `dict_is_unhealthy` (FAILED*, or any
/// `last_exception`, which clears on recovery: NAN-1667). Per node with the
/// total row count, because `system.dictionaries` hides rows without the
/// SHOW DICTIONARIES grant instead of failing (NAN-1437): a node with no rows
/// is unchecked, not healthy.
fn build_failing_dictionaries_sql(cluster: Option<&str>) -> String {
    format!(
        "SELECT hostName() AS host, count() AS total, \
                countIf(startsWith(toString(status), 'FAILED') OR last_exception != '') AS unhealthy \
         FROM {} GROUP BY host",
        probe_source(cluster, "dictionaries")
    )
}

/// Durable refresh activations that have failed, or have remained pending
/// long enough to indicate that no jobs leader is completing them.
pub(crate) fn migration_refresh_failures_sql() -> &'static str {
    "SELECT concat('migration/', version, '/', view) AS view, \
            multiIf(state = 'pending', \
               'Waiting more than five minutes for the jobs leader to activate the refreshed view', \
               state = 'exhausted', \
               'Automatic retries exhausted; run clickhouse_migrator activate-migration-refreshes --retry-exhausted after correcting the cause', \
               substring(last_error, 1, 300)) AS exception, \
            toUInt64(dateDiff('second', updated_at, now())) AS age \
     FROM nanosiem._migration_refreshes FINAL \
     WHERE state IN ('failed', 'exhausted') \
         OR (state = 'pending' AND updated_at < now() - INTERVAL 5 MINUTE)"
}

/// Resident memory per dictionary plus the node's effective server memory
/// limit (NAN-4957). Leaves `dictionary_memory_probe_ok` false when the
/// `system.dictionaries` columns are not granted.
async fn collect_dictionary_memory(ch: &ClickHouseClient, m: &mut InsertIntegrityMetrics) {
    match ch
        .query(DICTIONARY_MEMORY_SQL)
        .fetch_all::<(String, String, String, u64, u64)>()
        .await
    {
        Ok(rows) => {
            m.dictionary_memory_probe_ok = true;
            m.dictionary_memory = rows
                .into_iter()
                .map(|(name, layout, status, element_count, bytes_allocated)| DictionaryMemory {
                    name,
                    layout,
                    status,
                    element_count,
                    bytes_allocated,
                })
                .collect();
            m.dictionary_bytes_total = m.dictionary_memory.iter().map(|d| d.bytes_allocated).sum();
        }
        Err(e) => warn!(
            "Dictionary memory probe: system.dictionaries unavailable (grant missing? NAN-4957): {}",
            e
        ),
    }
    // getServerSetting needs no grant and reports the EFFECTIVE limit (the
    // ratio of the cgroup limit when max_server_memory_usage is 0).
    match ch
        .query("SELECT toUInt64(getServerSetting('max_server_memory_usage'))")
        .fetch_one::<u64>()
        .await
    {
        Ok(limit) => m.server_memory_limit_bytes = limit,
        Err(e) => warn!(
            "Dictionary memory probe: server memory limit unavailable: {}",
            e
        ),
    }
}

/// `system.dictionaries` memory columns for the nanosiem database, largest
/// first. `toString` because CH 26.4 made `status` an Enum8 (NAN-1629).
pub(crate) const DICTIONARY_MEMORY_SQL: &str = "SELECT concat(database, '.', name), type, \
     toString(status), element_count, bytes_allocated FROM system.dictionaries \
     WHERE database = 'nanosiem' ORDER BY bytes_allocated DESC";

/// Collect insert-path integrity signals (NAN-1405) — the storage-layer tells
/// of the NAN-1404 silent-loss class. Every probe is best-effort: on a
/// pre-NAN-1405 deployment the app user lacks the system-table grants and the
/// probe degrades to its default (`probes_available` stays false), matching
/// the warn-and-continue posture of the other collectors.
///
/// NAN-1728 (M-3): on a clustered deployment (`is_clustered` + `CLICKHOUSE_CLUSTER`
/// set) the `system.query_log` / `part_log` / `errors` / `view_refreshes` /
/// `asynchronous_insert_log` probes read cluster-wide via `clusterAllReplicas`
/// so a stall on ANY node is caught, and the inserts-vs-parts correlation is
/// done per node (`GROUP BY hostName()`) so mismatched LB routing can no longer
/// forge or mask a NAN-1404 alarm. A `system.distribution_queue` probe surfaces
/// stuck async-forward inserts. On single-node every probe emits the exact
/// pre-cluster `system.*` SQL — this whole cluster path is a no-op there.
async fn collect_insert_integrity(
    ch: &ClickHouseClient,
    is_clustered: bool,
) -> InsertIntegrityMetrics {
    let logs_base = crate::schema::active_logs_table();
    let local_table = format!("nanosiem.{logs_base}");
    let mut m = InsertIntegrityMetrics::default();

    // Cluster name for `clusterAllReplicas(...)`, gated on the authoritative
    // pool-detected `is_clustered` AND the deploy's `CLICKHOUSE_CLUSTER` env
    // (the same source `on_cluster_clause` reads). `None` ⇒ single-node ⇒ every
    // probe below emits its original node-local SQL.
    let cluster: Option<String> = if is_clustered {
        std::env::var("CLICKHOUSE_CLUSTER")
            .ok()
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
    } else {
        None
    };
    let cluster_ref = cluster.as_deref();
    // NAN-5215: every probe below is read-only monitoring. With one replica
    // hard-down, `clusterAllReplicas` would fail each of them outright and
    // blank the whole insert-integrity section; skip the dead replica and
    // report on the nodes that answer (a down node takes no inserts, so it
    // cannot forge or mask the per-node inserts-vs-parts pairing).
    let skip_down_replicas = ch.clone();
    let ch = match cluster_ref {
        Some(_) => {
            let (name, value) = PROBE_SKIP_UNAVAILABLE_REPLICAS;
            skip_down_replicas.with_setting(name, value)
        }
        None => skip_down_replicas,
    };
    let ch = &ch;

    // 1) ACK-layer vs storage-layer pairing — the exact NAN-1404 correlation:
    // INSERT queries keep "finishing" (Vector ACKed, HTTP 200) while ZERO new
    // parts reach disk because every async-insert flush throws and discards
    // its batch. NOTE: written_rows on the per-query async entries is 0 even
    // when healthy (verified live, 791/795 on a healthy node) — the rows are
    // attributed to the flush, so parts created is the trustworthy signal.
    // Inserts target the local table even in cluster mode, but match the
    // distributed name too in case a writer routes through it.
    let inserts_where = format!(
        "type = 'QueryFinish' AND query_kind = 'Insert' \
         AND event_time >= now() - INTERVAL 1 HOUR \
         AND (has(tables, '{local_table}') OR has(tables, '{local_table}_distributed'))"
    );
    let parts_where = format!(
        "database = 'nanosiem' AND table = '{logs_base}' \
         AND event_type = 'NewPart' \
         AND event_time >= now() - INTERVAL 1 HOUR"
    );
    if let Some(cl) = cluster_ref {
        // NAN-1728 (M-3): correlate per node. Two cluster-wide `count() GROUP BY
        // hostName()` reads give the inserts and new-parts each node produced;
        // pairing them WITHIN a node is the only way to distinguish a genuine
        // NAN-1404 stall (a node ACKing inserts while creating no parts) from the
        // benign case where inserts and parts simply happened on different nodes.
        let insert_sql = format!(
            "SELECT hostName() AS host, count() AS inserts FROM {} WHERE {} GROUP BY host",
            probe_source(Some(cl), "query_log"),
            inserts_where
        );
        let inserts_by_host = match ch.query(&insert_sql).fetch_all::<(String, u64)>().await {
            Ok(rows) => {
                m.probes_available = true;
                Some(rows)
            }
            Err(e) => {
                warn!("Insert-integrity probe: system.query_log unavailable cluster-wide (grant missing? NAN-1405): {}", e);
                None
            }
        };
        let parts_sql = format!(
            "SELECT hostName() AS host, count() AS new_parts FROM {} WHERE {} GROUP BY host",
            probe_source(Some(cl), "part_log"),
            parts_where
        );
        let parts_by_host = match ch.query(&parts_sql).fetch_all::<(String, u64)>().await {
            Ok(rows) => {
                m.probes_available = true;
                m.new_parts_probe_ok = true;
                Some(rows)
            }
            Err(e) => {
                warn!("Insert-integrity probe: system.part_log unavailable cluster-wide (grant missing? NAN-1405/1461): {}", e);
                None
            }
        };
        match (inserts_by_host, parts_by_host) {
            (Some(ins), Some(parts)) => {
                let parts_map: std::collections::HashMap<String, u64> = parts.into_iter().collect();
                let total_inserts: u64 = ins.iter().map(|(_, n)| *n).sum();
                let total_parts: u64 = parts_map.values().sum();
                // A stall on ANY node: it finished inserts but produced no parts.
                // Report that node's figures so the analyzer's `inserts >= 10 &&
                // new_parts == 0` rule fires (it would be masked by a cluster-wide
                // SUM that other healthy nodes' parts inflate).
                let stalled = ins
                    .iter()
                    .find(|(host, n)| *n >= 10 && parts_map.get(host).copied().unwrap_or(0) == 0);
                if let Some((host, n)) = stalled {
                    warn!(
                        "Insert-integrity: node {} finished {} inserts in 1h but created 0 new parts \
                         (per-node NAN-1404 stall — other nodes may be masking it in aggregate)",
                        host, n
                    );
                    m.logs_inserts_1h = *n;
                    m.new_parts_1h = 0;
                } else {
                    m.logs_inserts_1h = total_inserts;
                    m.new_parts_1h = total_parts;
                }
            }
            // One probe's grant is missing: fall back to the cluster-wide totals
            // for whichever succeeded (matches the single-node independent handling).
            (Some(ins), None) => m.logs_inserts_1h = ins.iter().map(|(_, n)| *n).sum(),
            (None, Some(parts)) => m.new_parts_1h = parts.iter().map(|(_, n)| *n).sum(),
            (None, None) => {}
        }
    } else {
        let sql = format!("SELECT count() AS inserts FROM system.query_log WHERE {inserts_where}");
        match ch.query(&sql).fetch_one::<u64>().await {
            Ok(inserts) => {
                m.probes_available = true;
                m.logs_inserts_1h = inserts;
            }
            Err(e) => warn!(
                "Insert-integrity probe: system.query_log unavailable (grant missing? NAN-1405): {}",
                e
            ),
        }
        let sql = format!("SELECT count() AS new_parts FROM system.part_log WHERE {parts_where}");
        match ch.query(&sql).fetch_one::<u64>().await {
            Ok(new_parts) => {
                m.probes_available = true;
                m.new_parts_probe_ok = true;
                m.new_parts_1h = new_parts;
            }
            Err(e) => warn!(
                "Insert-integrity probe: system.part_log unavailable (grant missing? NAN-1405/1461): {}",
                e
            ),
        }
    }

    // 2) Error-counter tells from system.errors.
    let sql = build_error_counters_sql(cluster_ref);
    match ch.query(&sql).fetch_all::<(String, String, u64, u64)>().await {
        Ok(rows) => {
            m.probes_available = true;
            for (host, name, value, last_error_unix) in rows {
                match name.as_str() {
                    "MEMORY_LIMIT_EXCEEDED" => m.memory_limit_errors += value,
                    "CACHE_DICTIONARY_UPDATE_FAIL" => m.cache_dictionary_update_fails += value,
                    _ => continue,
                }
                m.error_counter_samples.push(ErrorCounterSample {
                    host,
                    name,
                    value,
                    last_error_unix,
                });
            }
        }
        Err(e) => warn!(
            "Insert-integrity probe: system.errors unavailable (grant missing? NAN-1405): {}",
            e
        ),
    }
    match ch
        .query(&build_failing_dictionaries_sql(cluster_ref))
        .fetch_all::<(String, u64, u64)>()
        .await
    {
        Ok(rows) => {
            m.dictionary_check = Some(DictionaryCheck {
                hosts: rows
                    .iter()
                    .filter(|(_, total, _)| *total > 0)
                    .map(|(host, _, _)| host.clone())
                    .collect(),
                unhealthy: rows.iter().map(|(_, _, unhealthy)| *unhealthy).sum(),
            })
        }
        Err(e) => warn!(
            "Insert-integrity probe: system.dictionaries on every node unavailable; \
             upgrade-transient ClickHouse errors stay counted: {}",
            e
        ),
    }

    // 3) FAILED dictionaries referenced by the logs table's MATERIALIZED
    // columns. Discovered from the live DDL (not a hardcoded list) so the set
    // tracks schema/profile changes by construction. dictGetOrDefault THROWS
    // when its dictionary is FAILED, so any hit here means inserts are being
    // rejected at flush time right now.
    let referenced = match ch
        .query(&format!(
            "SELECT create_table_query FROM system.tables \
             WHERE database = 'nanosiem' AND name = '{logs_base}'"
        ))
        .fetch_all::<String>()
        .await
    {
        Ok(rows) => rows
            .first()
            .map(|ddl| extract_dict_references(ddl))
            .unwrap_or_default(),
        Err(e) => {
            warn!("Insert-integrity probe: logs DDL unavailable: {}", e);
            Vec::new()
        }
    };
    if !referenced.is_empty() {
        let in_list = referenced
            .iter()
            .map(|n| format!("'{}'", crate::sql_hygiene::escape_sql_string(n)))
            .collect::<Vec<_>>()
            .join(", ");
        // Fetch ALL referenced dicts (not just FAILED) and filter in Rust:
        // system.dictionaries rows are filtered by SHOW DICTIONARIES visibility,
        // so a missing grant returns ZERO rows without an error — a FAILED-only
        // query can't tell "all healthy" from "blind" (NAN-1437). The DDL just
        // told us these dicts exist; seeing none of them means the grant is
        // missing and this probe must not claim it ran.
        let sql = format!(
            // toString(status): CH 26.4 made system.dictionaries.status an
            // Enum8('NOT_LOADED'=0,'LOADED'=1,'FAILED'=2,…) — deserializing it
            // directly into a String fails (NAN-1629). Cast so the client gets
            // a String and dict_is_unhealthy's status prefix check still matches.
            "SELECT concat(database, '.', name), toString(status), substring(last_exception, 1, 300) \
             FROM system.dictionaries \
             WHERE concat(database, '.', name) IN ({in_list})"
        );
        match ch.query(&sql).fetch_all::<(String, String, String)>().await {
            Ok(rows) if rows.is_empty() => warn!(
                "Insert-integrity probe: logs DDL references {} dictionaries but \
                 system.dictionaries shows none — GRANT SHOW DICTIONARIES ON *.* \
                 missing? (NAN-1437); unhealthy-dict detection is blind",
                referenced.len()
            ),
            Ok(rows) => {
                m.probes_available = true;
                // Flag FAILED status AND LOADED/NOT_LOADED-with-exception: a
                // degraded CACHE dict (the prevalence dicts) reports LOADED while
                // throwing at flush, so a status-only filter misses the halt
                // (NAN-1667, gap G2).
                m.failed_logs_dictionaries = rows
                    .into_iter()
                    .filter(|(_, status, last_exception)| {
                        dict_is_unhealthy(status, last_exception)
                    })
                    .map(|(name, _, last_exception)| FailedDictionary {
                        name,
                        last_exception,
                    })
                    .collect();
            }
            Err(e) => warn!(
                "Insert-integrity probe: system.dictionaries unavailable (grant missing? NAN-1405): {}",
                e
            ),
        }
    }

    // 3b) Dictionary memory (NAN-4957). Every dictionary is resident inside
    // the server memory limit, and a reload builds the new copy next to the
    // old one; a large dictionary on a small box is what pushed searches and
    // inserts into MEMORY_LIMIT_EXCEEDED once the platform feed loaded IPinfo.
    // Node-local on purpose: memory is per node and every node holds the same
    // dictionaries. Best-effort like the probes above.
    collect_dictionary_memory(ch, &mut m).await;

    // 4) Failing / disabled / overdue dictionary-staging refreshes (NAN-1407;
    // cadence-widened in NAN-1482). The *_dict_refresh refreshable MVs
    // repopulate the *_dict_staging tables the enrichment dicts load from; a
    // broken refresh keeps serving the last good snapshot (rows still land —
    // that's the design), but the staleness must surface somewhere. Cadence now
    // varies per view (ip_enrichment 6h, the other four 1h — NAN-1482), so the
    // old fixed "last success > 1h" threshold would false-flag the slow views
    // EVERY cycle. Key off the SCHEDULE instead: flag exception != '' (refresher
    // failing, retrying), status = 'Disabled' (refresher stopped), or
    // next_refresh_time more than 1h in the past (a scheduled refresh came due
    // and never ran — wedged). A healthy view's next_refresh_time sits in the
    // FUTURE at any cadence, so this is cadence-independent and never flaps on
    // the 6h ip_enrichment refresh. A view that has NEVER succeeded carries a
    // non-empty exception once its first refresh fails (covered); the brief
    // window right after CREATE (future next_refresh, empty exception) is not
    // flagged. The reported `age` is last-success staleness, for display. 26.4
    // note: system.view_refreshes has NO last_refresh_result column —
    // exception / status / next_refresh_time / last_success_time are the
    // signal columns.
    // NAN-1728 (M-3): the refreshable *_dict_refresh MVs are per-node, so a
    // refresh wedged on one shard is invisible from another. Read cluster-wide
    // and label each hit with its node (`hostName()/view`) so any node's stall
    // surfaces without collapsing distinct nodes into one row. Single-node emits
    // the original ungrouped, unlabeled SQL.
    let sql = if let Some(cl) = cluster_ref {
        format!(
            "SELECT concat(hostName(), '/', view) AS view, substring(exception, 1, 300) AS exception, \
                      toUInt64(if(last_success_time IS NULL, 0, \
                                  dateDiff('second', last_success_time, now()))) AS age \
               FROM {} \
               WHERE database = 'nanosiem' AND view LIKE '%\\_dict\\_refresh' \
                 AND (exception != '' OR status = 'Disabled' \
                      OR next_refresh_time < now() - INTERVAL 1 HOUR)",
            probe_source(Some(cl), "view_refreshes")
        )
    } else {
        "SELECT view, substring(exception, 1, 300) AS exception, \
                      toUInt64(if(last_success_time IS NULL, 0, \
                                  dateDiff('second', last_success_time, now()))) AS age \
               FROM system.view_refreshes \
               WHERE database = 'nanosiem' AND view LIKE '%\\_dict\\_refresh' \
                 AND (exception != '' OR status = 'Disabled' \
                      OR next_refresh_time < now() - INTERVAL 1 HOUR)"
            .to_string()
    };
    match ch.query(&sql).fetch_all::<(String, String, u64)>().await {
        Ok(rows) => {
            m.probes_available = true;
            m.stale_dict_refreshes = rows
                .into_iter()
                .map(|(view, exception, last_success_age_secs)| StaleDictRefresh {
                    view,
                    exception,
                    last_success_age_secs,
                })
                .collect();
        }
        Err(e) => warn!(
            "Insert-integrity probe: system.view_refreshes unavailable (grant missing? NAN-1407): {}",
            e
        ),
    }

    // NAN-4977: SYSTEM REFRESH VIEW may succeed while the required dictionary
    // reload fails. system.view_refreshes cannot see that second half, so merge
    // the durable activation queue into the same health signal. The table is
    // cluster-global; unlike system.view_refreshes it must not be fanned out.
    match ch
        .query(migration_refresh_failures_sql())
        .fetch_all::<(String, String, u64)>()
        .await
    {
        Ok(rows) => {
            m.probes_available = true;
            m.stale_dict_refreshes.extend(rows.into_iter().map(
                |(view, exception, last_success_age_secs)| StaleDictRefresh {
                    view,
                    exception,
                    last_success_age_secs,
                },
            ));
        }
        Err(e) => warn!(
            "Insert-integrity probe: durable migration refresh state unavailable: {}",
            e
        ),
    }

    // NAN-5296: a deadlocked async-insert flush blocks every later insert,
    // the watchdog's journal included, so read the stall straight from
    // system.processes on every replica instead of from a table it writes.
    let sql = format!(
        "SELECT countIf(elapsed > {limit}) AS stuck, toUInt64(max(elapsed)) AS longest \
         FROM {source} WHERE query_kind = 'AsyncInsertFlush'",
        limit = crate::ingest_stall::STUCK_FLUSH_ALERT_SECS,
        source = probe_source(cluster_ref, "processes"),
    );
    match ch.query(&sql).fetch_one::<(u64, u64)>().await {
        Ok((stuck, longest)) => {
            m.probes_available = true;
            m.stuck_async_flushes = stuck;
            m.longest_async_flush_secs = longest;
        }
        Err(e) => warn!("Insert-integrity probe: async-insert flush ages unavailable: {}", e),
    }

    // The watchdog journals transitions on each shard. Read through the
    // distributed wrapper in cluster mode and retain the latest state per node
    // so SIEM Health can distinguish automatic shedding from a manual stop.
    let watchdog_table = TableNames::new(is_clustered).read("ingest_watchdog_journal");
    let sql = format!(
        "SELECT node, \
                argMax(action, tuple(event_time, event_id)) AS action, \
                argMax(mode, tuple(event_time, event_id)) AS mode, \
                argMax(reason, tuple(event_time, event_id)) AS reason, \
                toUInt64(greatest(0, dateDiff('second', max(event_time), now64(3)))) AS age, \
                argMax(disabled_views, tuple(event_time, event_id)) AS disabled_views \
         FROM {watchdog_table} \
         GROUP BY node \
         ORDER BY node"
    );
    match ch.query(&sql).fetch_all::<WatchdogHealthRow>().await {
        Ok(rows) => {
            m.probes_available = true;
            m.ingest_watchdog = rows.into_iter().map(watchdog_health_from_row).collect();
        }
        Err(e) => warn!(
            "Insert-integrity probe: ingest watchdog journal unavailable: {}",
            e
        ),
    }

    // Status rows are written for every configured replica on every pass,
    // including failures. Read through the distributed wrapper so a replica
    // on any shard is visible from every API node.
    let status_table = TableNames::new(is_clustered).read("ingest_watchdog_replica_status");
    let sql = format!(
        "SELECT node, replica, \
                argMax(endpoint, observed_at) AS endpoint, \
                argMax(reachable, observed_at) AS reachable, \
                argMax(error, observed_at) AS error, \
                argMax(hot, observed_at) AS hot, \
                toUInt64(greatest(0, dateDiff('second', max(observed_at), now64(3)))) AS age \
         FROM {status_table} GROUP BY node, replica ORDER BY node, replica"
    );
    match ch.query(&sql).fetch_all::<WatchdogReplicaHealthRow>().await {
        Ok(rows) => {
            m.probes_available = true;
            let stale_after = crate::ingest_watchdog::replica_sample_stale_after_secs();
            for row in rows {
                let node_name = row.node.clone();
                let replica = replica_health_from_row(row, stale_after);
                if let Some(node) = m
                    .ingest_watchdog
                    .iter_mut()
                    .find(|node| node.node == node_name)
                {
                    node.replicas.push(replica);
                } else {
                    m.ingest_watchdog.push(IngestWatchdogHealth {
                        node: node_name,
                        action: "none".into(),
                        mode: "auto".into(),
                        reason: "no transition recorded".into(),
                        event_age_secs: 0,
                        disabled_views: Vec::new(),
                        replicas: vec![replica],
                    });
                }
            }
            m.ingest_watchdog
                .sort_by(|left, right| left.node.cmp(&right.node));
        }
        Err(e) => warn!(
            "Insert-integrity probe: watchdog replica status unavailable: {}",
            e
        ),
    }

    // 5) Flush failures from asynchronous_insert_log — only populated once the
    // NAN-1405 server config ships (the table does not exist before that, and
    // None distinguishes "log not enabled" from "no failures").
    // NAN-1728 (M-3): the countIf/anyLastIf aggregates run over the union of
    // every node's rows when `probe_source` wraps the table in
    // `clusterAllReplicas`, so a flush failure on any shard is counted; on
    // single-node the source is plain `system.asynchronous_insert_log`.
    let sql = format!(
        "SELECT countIf(status != 'Ok') AS failures, \
                anyLastIf(substring(exception, 1, 300), status != 'Ok') AS last_error \
         FROM {} \
         WHERE event_time >= now() - INTERVAL 1 HOUR \
           AND database = 'nanosiem' \
           AND table IN ('{logs_base}', '{logs_base}_distributed')",
        probe_source(cluster_ref, "asynchronous_insert_log")
    );
    match ch.query(&sql).fetch_one::<(u64, String)>().await {
        Ok((failures, last_error)) => {
            m.probes_available = true;
            m.async_insert_failures_1h = Some(failures);
            if !last_error.is_empty() {
                m.last_async_insert_error = Some(last_error);
            }
        }
        Err(e) => {
            // Expected on deployments whose server config predates NAN-1405.
            info!(
                "Insert-integrity probe: asynchronous_insert_log unavailable (not enabled yet?): {}",
                e
            );
        }
    }

    // 6) NAN-1728 (H7 tail): stuck async-forward inserts. When the ingest profile
    // uses insert_distributed_sync=0, a row acked by the receiving node sits in
    // its `.bin` distribution send queue until forwarded to the target shard — a
    // wedged or erroring queue means acked rows are NOT yet durable on any shard,
    // the exact hazard H7 flags for the audit path. `system.distribution_queue`
    // is per-node and only populated for Distributed tables, so this probe runs
    // cluster-wide and ONLY when clustered — a pure no-op on single-node.
    if let Some(cl) = cluster_ref {
        let sql = format!(
            "SELECT hostName() AS host, database, table, data_files, error_count, \
                    substring(last_exception, 1, 300) AS last_exception \
             FROM {} \
             WHERE database = 'nanosiem' AND (error_count > 0 OR data_files > 0)",
            probe_source(Some(cl), "distribution_queue")
        );
        match ch
            .query(&sql)
            .fetch_all::<(String, String, String, u64, u64, String)>()
            .await
        {
            Ok(rows) => {
                m.probes_available = true;
                for (host, db, table, data_files, error_count, last_exception) in rows {
                    if error_count > 0 {
                        warn!(
                            "Insert-integrity: distribution queue erroring on {} for {}.{} \
                             ({} pending .bin files, {} errors): {} — acked rows may not be \
                             durable on the target shard (NAN-1728 H7)",
                            host, db, table, data_files, error_count, last_exception
                        );
                    } else {
                        info!(
                            "Insert-integrity: distribution queue backlog on {} for {}.{} \
                             ({} pending .bin files, forwarding not yet complete)",
                            host, db, table, data_files
                        );
                    }
                }
            }
            Err(e) => info!(
                "Insert-integrity probe: system.distribution_queue unavailable \
                 (grant missing or no distributed tables?): {}",
                e
            ),
        }
    }

    m
}

/// Extract fully qualified dictionary names referenced by `dictGet*` calls in
/// a CREATE TABLE statement (the logs table's MATERIALIZED enrichment columns).
fn extract_dict_references(ddl: &str) -> Vec<String> {
    // dictGetOrDefault('nanosiem.ip_enrichment_dict', ...) — capture the first
    // quoted argument of any dictGet-family call.
    let re = regex::Regex::new(r"dictGet\w*\(\s*'([^']+)'").expect("static regex compiles");
    let mut names: Vec<String> = re.captures_iter(ddl).map(|c| c[1].to_string()).collect();
    names.sort();
    names.dedup();
    names
}

/// Whether a referenced dictionary is currently halting inserts.
///
/// `dictGetOrDefault` on a logs MATERIALIZED column THROWS at flush both when the
/// dictionary status is `FAILED*` (FLAT/HASHED load failure) AND when a
/// CACHE-layout dictionary's source is erroring — but a broken CACHE dict does
/// NOT report `FAILED`. Reproduced on CH 26.4 (COMPLEX_KEY_CACHE, missing source
/// table): the first failing lookup flips status to **`LOADED`** while populating
/// `last_exception` (Code 510 CACHE_DICTIONARY_UPDATE_FAIL), and every lookup
/// throws — the same total ingestion halt as a FAILED dict, invisible to a
/// status-only filter. `last_exception` is a CURRENT signal: it CLEARS on the
/// next successful update (verified), so keying off it never false-flags a
/// recovered dict. A benign never-referenced lazy dict sits at `NOT_LOADED` with
/// an EMPTY exception and is correctly not flagged.
///
/// Why the plain `last_exception != ''` clause is false-positive-safe across ALL
/// layouts, not just cache (verified on CH 26.4): a HASHED/Trie/FLAT dict (the
/// enrichment dicts) that fails a BACKGROUND reload keeps serving its last good
/// snapshot, stays `LOADED`, and leaves `last_exception` EMPTY — `dictGet` never
/// throws, so it never halts inserts and is correctly not flagged. Those dicts
/// only carry a non-empty `last_exception` when their INITIAL load fails, which
/// also flips status to `FAILED` (throwing → a real halt). So a non-empty
/// exception always means "throwing right now", regardless of layout.
/// (NAN-1667, audit gap G2.)
fn dict_is_unhealthy(status: &str, last_exception: &str) -> bool {
    // starts_with also catches FAILED_AND_RELOADING.
    status.starts_with("FAILED") || !last_exception.is_empty()
}

/// Collect parsing health metrics from ClickHouse
pub(crate) async fn collect_parsing_metrics(
    ch: &ClickHouseClient,
    is_clustered: bool,
    scope: &ScopeSet,
) -> ParsingMetrics {
    // Field coverage: percentage of events where key fields are populated.
    // Resolve the active profile once so the table name AND the column set used
    // by the coverage / ext-usage builders agree (UDM columns on `logs`, OCSF
    // promoted columns on `ocsf_logs`). NAN-1259.
    let ocsf = crate::schema::active_profile_from_env()
        .map(|p| p.id() == crate::schema::SchemaId::Ocsf)
        .unwrap_or(false);
    let logs_table = TableNames::new(is_clustered).read(crate::schema::active_logs_table());
    let coverage_sql = build_field_coverage_sql(&logs_table, ocsf, scope);

    let mut field_coverage: Vec<FieldCoverageMetric> = Vec::new();
    match bind_source_scope(ch.query(&coverage_sql), scope.deny_set())
        .fetch_all::<(String, u64, f64, f64, f64, f64)>()
        .await
    {
        Ok(rows) => {
            for (source_type, total_events, src_ip_pct, user_pct, event_type_pct, message_pct) in
                rows
            {
                field_coverage.push(FieldCoverageMetric {
                    source_type,
                    total_events,
                    src_ip_filled_pct: src_ip_pct,
                    user_filled_pct: user_pct,
                    event_type_filled_pct: event_type_pct,
                    message_filled_pct: message_pct,
                });
            }
        }
        Err(e) => {
            warn!("Failed to collect field coverage metrics: {}", e);
        }
    }

    let ext_sql = build_ext_usage_sql(&logs_table, ocsf, scope);

    let mut high_ext_sources: Vec<ExtUsageMetric> = Vec::new();
    match bind_source_scope(ch.query(&ext_sql), scope.deny_set()).fetch_all::<(String, u64, f64)>().await {
        Ok(rows) => {
            for (source_type, total_events, ext_pct) in rows {
                high_ext_sources.push(ExtUsageMetric {
                    source_type,
                    total_events,
                    ext_usage_pct: ext_pct,
                });
            }
        }
        Err(e) => {
            warn!("Failed to collect ext usage metrics: {}", e);
        }
    }

    // NAN-1643: ingest-lowercase invariant tripwire. UDM-only —
    // `LOWERCASE_NORMALIZED_FIELDS` names physical `logs` columns; the OCSF
    // table carries its own lowercased promoted columns, so skip rather than
    // error on columns that don't exist there (same posture as the
    // identity-enrichment probes, NAN-1241).
    let lowercase_invariant_violations = if ocsf {
        vec![]
    } else {
        collect_lowercase_invariant_violations(ch, &logs_table, scope).await
    };

    info!(
        "Collected parsing metrics: {} source types with coverage, {} with high ext usage, {} lowercase-invariant violations",
        field_coverage.len(),
        high_ext_sources.len(),
        lowercase_invariant_violations.len()
    );

    ParsingMetrics {
        field_coverage,
        high_ext_sources,
        lowercase_invariant_violations,
    }
}

/// NAN-1643: watch production data for ingest-lowercase invariant drift.
///
/// The query generator compares `LOWERCASE_NORMALIZED_FIELDS` columns RAW
/// (`src_ip = '<lowered>'`, no lower() wrapper) so their raw-column bloom/PK
/// indexes prune. That is only row-correct while ingest keeps those columns
/// all-lowercase (Vector downcases them; probed 0/1.75B violations on
/// Saturn). Nothing else watches the DATA for drift — a new ingest lane,
/// backfill, or parser regression writing mixed-case would silently diverge
/// query results. Best-effort like the other collectors: on error, warn and
/// return empty (absence never alarms).
async fn collect_lowercase_invariant_violations(
    ch: &ClickHouseClient,
    logs_table: &str,
    scope: &ScopeSet,
) -> Vec<LowercaseInvariantViolation> {
    let sql = build_lowercase_invariant_sql(logs_table, scope);
    match bind_source_scope(ch.query(&sql), scope.deny_set()).fetch_all::<(String, u64)>().await {
        Ok(rows) => rows
            .into_iter()
            .map(|(column, violation_count)| LowercaseInvariantViolation {
                column,
                violation_count,
            })
            .collect(),
        Err(e) => {
            warn!("Failed to collect lowercase-invariant violations: {}", e);
            vec![]
        }
    }
}

/// The columns the invariant probe covers: every `LOWERCASE_NORMALIZED_FIELDS`
/// entry that is a physical `logs` column, which drops (a) alias SPELLINGS the
/// router doesn't know as columns (`sourcetype` — not in `EXPLICIT_COLUMNS`)
/// and (b) DDL ALIAS columns (`event_type` is `ALIAS action` in the logs
/// schema — its leg would double-count `action`'s violations under a second
/// name; sourced from the UDM profile's `default_view_renames`, the single
/// Rust-side record of that alias pair). Derived, not hand-copied, so a
/// column added to the raw-compare set is probed by construction.
fn lowercase_invariant_columns() -> Vec<&'static str> {
    use crate::query::clickhouse_sql_gen::{EXPLICIT_COLUMNS, LOWERCASE_NORMALIZED_FIELDS};
    use crate::schema::SchemaProfile;
    let ddl_aliases = crate::schema::UdmProfile.default_view_renames();
    LOWERCASE_NORMALIZED_FIELDS
        .iter()
        .copied()
        .filter(|c| EXPLICIT_COLUMNS.contains(c))
        .filter(|c| !ddl_aliases.iter().any(|(_, alias)| alias == c))
        .collect()
}

/// Build the invariant-probe SQL: ONE bounded scan (1h window, no GROUP BY)
/// carrying a `countIf(col != lower(col))` leg per probed column — never a
/// query per column. The aggregate row is pivoted to `(column, violations)`
/// rows via ARRAY JOIN so the client-side row type stays fixed while the
/// column set evolves; `WHERE t.2 > 0` keeps the healthy case at zero rows.
/// The window is deliberately recent: pre-invariant history (mixed-case rows
/// ingested before the Vector downcase lanes) must not flag forever — the
/// tripwire is for ACTIVE drift. Validated on local CH (26.4): zero rows on
/// invariant-clean data, and the legs count real mixed-case when present.
fn build_lowercase_invariant_sql(logs_table: &str, scope: &ScopeSet) -> String {
    let legs = lowercase_invariant_columns()
        .iter()
        .map(|c| format!("('{c}', countIf({c} != lower({c})))"))
        .collect::<Vec<_>>()
        .join(",\n                ");
    let source_rows = source_rows_predicate(scope);
    format!(
        r#"
        SELECT t.1 AS column, t.2 AS violations
        FROM (
            SELECT [
                {legs}
            ] AS pairs
            FROM {logs_table}
            WHERE timestamp > now() - INTERVAL 1 HOUR
              AND {source_rows}
        )
        ARRAY JOIN pairs AS t
        WHERE t.2 > 0
    "#
    )
}

/// Percentage of rows with an IOC hit. OCSF keeps the IOC confidence in
/// `enrichments.ioc_confidence` (NAN-5293: this used to be a constant 0 there,
/// so the SIEM Health card always read 0% IOC hits on OCSF).
pub(crate) fn ioc_hit_pct_expr(ocsf: bool) -> &'static str {
    if ocsf {
        "countIf(`enrichments.ioc_confidence` > 0) * 100.0 / count()"
    } else {
        "countIf(ioc_confidence > 0) * 100.0 / count()"
    }
}

/// Collect enrichment health metrics from ClickHouse.
///
/// Computes fleet-wide fill rates for GeoIP / ASN / IOC / user-identity
/// columns over the last 24h, plus a per-source coverage breakdown for the
/// top sources by event volume.
async fn collect_enrichment_metrics(
    pool: &PgPool,
    ch: &ClickHouseClient,
    is_clustered: bool,
    scope: &ScopeSet,
) -> EnrichmentMetrics {
    // Installed marketplace/custom enrichment providers. Built into `empty`
    // (cloned into the live rollup below) so the list is attached on every
    // path, including the zero-events short-circuit.
    let empty = EnrichmentMetrics {
        total_events_24h: 0,
        geoip_fill_pct: 0.0,
        asn_fill_pct: 0.0,
        ioc_hit_pct: 0.0,
        identity_fill_pct: 0.0,
        identity_fill_prior_pct: 0.0,
        per_source_coverage: vec![],
        providers: collect_enrichment_providers(pool).await,
    };

    let logs_table = TableNames::new(is_clustered).read(crate::schema::active_logs_table());
    let source_rows = source_rows_predicate(scope);

    // Geo/ASN fill is meaningful only over *geo-eligible* rows — those with a
    // public, locatable IP on either end. The previous metric counted
    // `enriched_src_country` over ALL rows, which (a) ignored destination
    // enrichment entirely and (b) buried real coverage under host-based and
    // private-IP traffic that can never be geo-located. A proxy whose src_ip
    // is all 10.x but whose dest_ip is fully enriched scored 0% — see NAN-1178.
    // NAN-1241: under OCSF, geo/ASN enrichment lands in the OCSF-native objects
    // (src_endpoint.location.country / *.autonomous_system.number). IOC hits
    // land in `enrichments.ioc_confidence` (NAN-5293: this used to report a
    // constant 0 on OCSF). Identity has no promoted OCSF column yet, so it
    // reports 0 there rather than erroring on the UDM-only column. UDM path
    // byte-identical.
    let ocsf = crate::schema::active_profile_from_env()
        .map(|p| p.id() == crate::schema::SchemaId::Ocsf)
        .unwrap_or(false);
    let (src_pub, dest_pub) = if ocsf {
        (
            public_ipv4_expr("\"src_endpoint.ip\""),
            public_ipv4_expr("\"dst_endpoint.ip\""),
        )
    } else {
        (public_ipv4_expr("src_ip"), public_ipv4_expr("dest_ip"))
    };
    let geo_eligible = format!("({src_pub} OR {dest_pub})");
    let geoip_match = if ocsf {
        "\"src_endpoint.location.country\" != '' OR \"dst_endpoint.location.country\" != ''"
    } else {
        "enriched_src_country != '' OR enriched_dest_country != ''"
    };
    let asn_match = if ocsf {
        "\"src_endpoint.autonomous_system.number\" != 0 OR \"dst_endpoint.autonomous_system.number\" != 0"
    } else {
        "enriched_src_asn != '' OR enriched_dest_asn != ''"
    };
    let ioc_pct_expr = ioc_hit_pct_expr(ocsf);
    let identity_pct_expr = if ocsf {
        "0.0"
    } else {
        "countIf(user_identity_department != '') * 100.0 / count()"
    };

    // Fleet-wide rollup
    let rollup_sql = format!(
        r#"
        SELECT
            count() AS total_events,
            ifNull(countIf({geo_eligible} AND ({geoip_match})) * 100.0
                   / nullIf(countIf({geo_eligible}), 0), 0) AS geoip_pct,
            ifNull(countIf({geo_eligible} AND ({asn_match})) * 100.0
                   / nullIf(countIf({geo_eligible}), 0), 0) AS asn_pct,
            {ioc_pct_expr} AS ioc_pct,
            {identity_pct_expr} AS identity_pct
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 24 HOUR
          AND {source_rows}
        "#
    );

    let mut rollup = empty.clone();
    match bind_source_scope(ch.query(&rollup_sql), scope.deny_set())
        .fetch_one::<(u64, f64, f64, f64, f64)>()
        .await
    {
        Ok((total, geoip, asn, ioc, identity)) => {
            rollup.total_events_24h = total;
            // Guard against NaN: ClickHouse `countIf * 100.0 / count()` returns
            // NaN when no rows match. Short-circuit to zeros so the API never
            // emits NaN, which doesn't survive JSON serialization cleanly.
            if total == 0 {
                return empty;
            }
            rollup.geoip_fill_pct = geoip;
            rollup.asn_fill_pct = asn;
            rollup.ioc_hit_pct = ioc;
            rollup.identity_fill_pct = identity;
        }
        Err(e) => {
            warn!("Failed to collect enrichment rollup: {}", e);
            return empty;
        }
    }

    // Per-source coverage (top 20 by volume, min 100 events to avoid noise).
    // GeoIP coverage is over geo-eligible rows for the same reason as the
    // rollup; a host-based source with no public IPs shows 0 eligible and
    // therefore 0% (it is genuinely N/A for geo, not "broken").
    let per_source_sql = format!(
        r#"
        SELECT
            source_type,
            count() AS total_events,
            ifNull(countIf({geo_eligible} AND ({geoip_match})) * 100.0
                   / nullIf(countIf({geo_eligible}), 0), 0) AS geoip_pct,
            {ioc_pct_expr} AS ioc_pct,
            {identity_pct_expr} AS identity_pct
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 24 HOUR
          AND {source_rows}
        GROUP BY source_type
        HAVING total_events >= 100
        ORDER BY total_events DESC
        LIMIT 20
        "#
    );

    let mut per_source: Vec<EnrichmentCoverageMetric> = Vec::new();
    match bind_source_scope(ch.query(&per_source_sql), scope.deny_set())
        .fetch_all::<(String, u64, f64, f64, f64)>()
        .await
    {
        Ok(rows) => {
            for (source_type, total_events, geoip_pct, ioc_pct, identity_pct) in rows {
                per_source.push(EnrichmentCoverageMetric {
                    source_type,
                    total_events,
                    geoip_pct,
                    ioc_pct,
                    identity_pct,
                });
            }
        }
        Err(e) => {
            warn!("Failed to collect per-source enrichment coverage: {}", e);
        }
    }
    rollup.per_source_coverage = per_source;

    // Prior-24h identity fill (24-48h ago). A consumer compares this against
    // the current window to tell "identity was never configured" (both 0 → not
    // a finding) from "identity enrichment stopped" (prior > 0, now 0 → a real
    // regression). NAN-1178.
    // NAN-1241: identity enrichment has no promoted OCSF column, so the prior
    // window is 0 under OCSF (matches the current-window identity_pct above) —
    // skip the UDM-only query rather than error on it.
    if !ocsf {
        let identity_prior_sql = format!(
            r#"
        SELECT ifNull(countIf(user_identity_department != '') * 100.0 / nullIf(count(), 0), 0)
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 48 HOUR
          AND timestamp < now() - INTERVAL 24 HOUR
          AND {source_rows}
        "#
        );
        match bind_source_scope(ch.query(&identity_prior_sql), scope.deny_set()).fetch_one::<f64>().await {
            Ok(prior) => rollup.identity_fill_prior_pct = prior,
            Err(e) => warn!("Failed to collect prior-window identity fill: {}", e),
        }
    }

    info!(
        "Collected enrichment metrics: {} events, geoip={:.1}%, ioc={:.1}%, identity={:.1}%",
        rollup.total_events_24h,
        rollup.geoip_fill_pct,
        rollup.ioc_hit_pct,
        rollup.identity_fill_pct
    );

    rollup
}

/// Normalize a provider's raw `last_run_status` before it reaches the health
/// analyzer.
///
/// `agent`-type providers are on-demand artifact lookups (VirusTotal,
/// AbuseIPDB, GreyNoise) the triage agent calls per hash/IP/domain — they are
/// **never scheduled** (`list_enabled_data_enrichments` only runs
/// `enrichment_type = 'data'`, and manual "Sync now" rejects non-data), so
/// their `last_run_status` is `NULL` by design. Surface that as an explicit
/// `on_demand` marker instead of a raw null so the analyzer can't misread
/// "never scheduled" as "a scheduled feed that never ran" and invent an outage
/// (NAN-1994). Scheduled `data` feeds keep their real status untouched, so a
/// genuine `failed` still surfaces.
// Only the enterprise AI-tuning / DaC push paths call this.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
fn normalize_provider_run_status(
    enrichment_type: &str,
    last_run_status: Option<String>,
) -> Option<String> {
    match (enrichment_type, last_run_status) {
        ("agent", None) => Some("on_demand".to_string()),
        (_, status) => status,
    }
}

/// Map a *native* (built-in) enrichment provider's sync state to a
/// `last_run_status` string for the analyzer.
///
/// Native providers — chiefly IPinfo Lite (GeoIP/ASN) — have no
/// `custom_enrichments` row; their state lives in `marketplace_catalog`
/// (`last_sync_at`, `last_sync_status`, `record_count`). A provider that has
/// **never synced**, or synced **zero records**, is *not yet active* — surface
/// `never_synced` so the analyzer treats the capability as not-configured and
/// stays silent, instead of flagging 0% coverage as an outage (NAN-2002). Only
/// a provider that has actually loaded data reports its real sync status, so a
/// genuine `failed` on a previously-working feed still surfaces.
fn native_provider_run_status(
    ever_synced: bool,
    record_count: i64,
    last_sync_status: Option<String>,
) -> String {
    if !ever_synced || record_count == 0 {
        "never_synced".to_string()
    } else {
        last_sync_status.unwrap_or_else(|| "never_synced".to_string())
    }
}

/// Collect installed enrichment providers and their last run status. Gives the
/// analyzer ground truth for whether a low coverage number is "not configured"
/// (no provider / never synced) or "configured but failing" (provider enabled,
/// last run errored). NAN-1178.
///
/// Two sources are unioned:
/// - `custom_enrichments` — installed code (wasm sandbox) data/agent feeds. Enterprise-managed;
///   absent on open-core builds (treated as "nothing configured"). `agent`-type
///   on-demand lookups get their null status normalized to `on_demand` via
///   [`normalize_provider_run_status`] so they aren't flagged as broken
///   scheduled feeds (NAN-1994).
/// - `marketplace_catalog` native providers — chiefly IPinfo Lite (GeoIP/ASN).
///   These have no `custom_enrichments` row, so without this they were invisible
///   to the analyzer and GeoIP 0% got flagged even when geo was never set up
///   (NAN-2002). Their sync state maps through [`native_provider_run_status`],
///   and IPinfo Lite is surfaced as `enrichment_type = "geo"` so the analyzer
///   can tie it to the GeoIP/ASN fill numbers.
pub async fn collect_enrichment_providers(pool: &PgPool) -> Vec<EnrichmentProviderStatus> {
    let mut providers = Vec::new();

    // Installed code data/agent enrichments (enterprise overlay).
    #[cfg(feature = "enterprise")]
    match sqlx::query_as::<_, (String, String, bool, Option<String>)>(
        "SELECT name, enrichment_type, enabled, last_run_status \
         FROM custom_enrichments \
         ORDER BY enrichment_type, name",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => {
            for (name, enrichment_type, enabled, last_run_status) in rows {
                let last_run_status =
                    normalize_provider_run_status(&enrichment_type, last_run_status);
                providers.push(EnrichmentProviderStatus {
                    name,
                    enrichment_type,
                    enabled,
                    last_run_status,
                });
            }
        }
        Err(e) => {
            // Not an error worth alarming on — absent table or open-core build.
            tracing::debug!("No custom enrichment providers collected: {}", e);
        }
    }

    // Native (built-in) providers from the always-present marketplace_catalog.
    match sqlx::query_as::<_, (String, String, bool, bool, Option<String>, i64)>(
        "SELECT name, \
                CASE WHEN slug ILIKE 'ipinfo%' THEN 'geo' ELSE category END AS enrichment_type, \
                enabled, \
                last_sync_at IS NOT NULL AS ever_synced, \
                last_sync_status, \
                COALESCE(record_count, 0)::bigint AS record_count \
         FROM marketplace_catalog \
         WHERE execution_backend = 'native' \
         ORDER BY name",
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => {
            for (name, enrichment_type, enabled, ever_synced, last_sync_status, record_count) in
                rows
            {
                providers.push(EnrichmentProviderStatus {
                    name,
                    enrichment_type,
                    enabled,
                    last_run_status: Some(native_provider_run_status(
                        ever_synced,
                        record_count,
                        last_sync_status,
                    )),
                });
            }
        }
        Err(e) => {
            tracing::debug!("No native enrichment providers collected: {}", e);
        }
    }

    providers
}

/// Collect detection health metrics from PostgreSQL
pub async fn collect_detection_metrics(pool: &PgPool) -> DetectionMetrics {
    match pool.acquire().await {
        Ok(mut conn) => collect_detection_metrics_on(&mut conn).await,
        Err(e) => {
            warn!("Failed to acquire a connection for detection metrics: {}", e);
            DetectionMetrics::default()
        }
    }
}

/// Continuous rolling-24h noisy-rules query over `detection_daily_stats`.
///
/// Blends UTC today with the remaining `(1 - elapsed_day_frac)` share of UTC
/// yesterday so noisy-rule counts do not reset to 0 at UTC midnight and
/// sawtooth upward throughout the day, regardless of the PostgreSQL session
/// timezone. Orders `alerting`-mode rules before `live`-mode (signal-only)
/// rules so signal volume cannot crowd alerting noise out of the `LIMIT 20` cap.
pub(crate) const NOISY_RULES_ROLLING_24H_SQL: &str = r#"
    WITH bounds AS (
        SELECT
            (NOW() AT TIME ZONE 'UTC')::date AS utc_today,
            LEAST(
                1.0::numeric,
                GREATEST(
                    0.0::numeric,
                    EXTRACT(
                        EPOCH FROM (NOW() - (((NOW() AT TIME ZONE 'UTC')::date)::timestamp AT TIME ZONE 'UTC'))
                    )::numeric / 86400.0
                )
            ) AS frac
    ),
    rolled AS (
        SELECT
            dr.name,
            ROUND(
                COALESCE(SUM(CASE WHEN ds.date = b.utc_today THEN ds.match_count ELSE 0 END), 0)
                + COALESCE(SUM(CASE WHEN ds.date = b.utc_today - 1 THEN ds.match_count ELSE 0 END), 0)
                  * (1.0 - b.frac)
            )::bigint AS matches_24h,
            dr.severity,
            dr.mode
        FROM detection_daily_stats ds
        JOIN detection_rules dr ON dr.id = ds.rule_id
        CROSS JOIN bounds b
        WHERE ds.date IN (b.utc_today, b.utc_today - 1)
          AND dr.archived = FALSE
          AND dr.mode IN ('live', 'alerting')
        GROUP BY dr.id, dr.name, dr.severity, dr.mode, b.frac
    )
    SELECT name, matches_24h, severity, mode
    FROM rolled
    WHERE matches_24h > 1000
    ORDER BY (mode = 'alerting') DESC, matches_24h DESC, name
    LIMIT 20
"#;

/// Collect detection health metrics from PostgreSQL.
///
/// The work runs in [`collect_detection_metrics_on`] so tests can pass a
/// transaction that sees only its own rules.
async fn collect_detection_metrics_on(conn: &mut PgConnection) -> DetectionMetrics {
    // Total enabled rules. NAN-5772: every rule count / list below excludes
    // archived rules: deleting a rule archives it and resets it to `staging`,
    // so `mode != 'paused'` alone kept counting deleted rules.
    let total_enabled: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM detection_rules WHERE mode != 'paused' AND archived = FALSE",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap_or(0);

    // Total detection matches today. Distinguishes a detections-only
    // deployment that is actively firing (Live-mode rules counting matches)
    // from one where nothing is matching — so the alerting scorer doesn't
    // mistake "no alerts, but detections firing" for an outage (NAN-1178).
    let total_matches_24h: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(match_count), 0)::bigint \
         FROM detection_daily_stats WHERE date = CURRENT_DATE",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap_or(0);

    // Rules by mode
    let rules_by_mode: Vec<RulesByMode> = match sqlx::query_as::<_, (String, i64)>(
        "SELECT mode, COUNT(*) FROM detection_rules \
         WHERE mode != 'paused' AND archived = FALSE GROUP BY mode",
    )
    .fetch_all(&mut *conn)
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|(mode, count)| RulesByMode { mode, count })
            .collect(),
        Err(e) => {
            warn!("Failed to collect rules by mode: {}", e);
            vec![]
        }
    };

    // Stale rules: enabled rules that haven't matched in 30+ days (or never)
    let stale_rules: Vec<StaleRule> =
        match sqlx::query_as::<_, (String, Option<chrono::DateTime<Utc>>)>(
            r#"
        SELECT name, last_match_at
        FROM detection_rules
        WHERE mode = 'alerting' AND archived = FALSE
          AND (last_match_at IS NULL OR last_match_at < NOW() - INTERVAL '30 days')
        ORDER BY last_match_at ASC NULLS FIRST, name
        LIMIT 50
        "#,
        )
        .fetch_all(&mut *conn)
        .await
        {
            Ok(rows) => rows
                .into_iter()
                .map(|(name, last_match)| {
                    let days = match last_match {
                        Some(dt) => (Utc::now() - dt).num_days(),
                        None => 999,
                    };
                    StaleRule {
                        rule_name: name,
                        last_matched: last_match,
                        days_since_match: days,
                    }
                })
                .collect(),
            Err(e) => {
                warn!("Failed to collect stale rules: {}", e);
                vec![]
            }
        };

    // Noisy rules: running (live / alerting, not archived) rules whose continuous
    // rolling-24h match estimate exceeds 1,000. Uses a time-weighted blend of
    // `CURRENT_DATE` and `CURRENT_DATE - 1` (`today + yesterday * (1 - elapsed_day_frac)`)
    // so counts stay smooth across UTC midnight instead of sawtoothing from 0 at 00:00 UTC.
    // Staging rules do not execute (NAN-5772). Alerting rules sort ahead of `live`
    // signal-only rules so high-volume signal rules cannot push noisy alerting rules
    // past the LIMIT 20 cap.
    let noisy_rules: Vec<NoisyRule> = match sqlx::query_as::<_, (String, i64, String, String)>(
        NOISY_RULES_ROLLING_24H_SQL,
    )
    .fetch_all(&mut *conn)
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|(name, count, severity, mode)| NoisyRule {
                rule_name: name,
                matches_24h: count,
                severity,
                mode: Some(mode),
            })
            .collect(),
        Err(e) => {
            warn!("Failed to collect noisy rules: {}", e);
            vec![]
        }
    };

    // Alerts by severity in last 24h
    let alerts_24h: Vec<AlertsBySeverity> = match sqlx::query_as::<_, (String, i64)>(
        r#"
        SELECT severity, COUNT(*)
        FROM alerts
        WHERE created_at >= NOW() - INTERVAL '24 hours'
          AND kind <> 'hunt_finding' -- NAN-5577: not a detection
        GROUP BY severity
        "#,
    )
    .fetch_all(&mut *conn)
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|(severity, count)| AlertsBySeverity { severity, count })
            .collect(),
        Err(e) => {
            warn!("Failed to collect alerts by severity: {}", e);
            vec![]
        }
    };

    // NAN-4910: detection windows the scheduler gave up on (minimum catch-up
    // slice kept failing for a size reason) — coverage that was NOT evaluated.
    let coverage_gaps_7d_total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM detection_coverage_gaps g \
         JOIN detection_rules dr ON dr.id = g.rule_id \
         WHERE g.recorded_at >= NOW() - INTERVAL '7 days' AND dr.archived = FALSE",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap_or_else(|e| {
        warn!("Failed to count detection coverage gaps: {}", e);
        0
    });
    let coverage_gaps_7d: Vec<DetectionCoverageGapSummary> =
        match sqlx::query_as::<_, (String, DateTime<Utc>, DateTime<Utc>, DateTime<Utc>, String)>(
            r#"
        SELECT dr.name, g.window_start, g.window_end, g.recorded_at, g.error_message
        FROM detection_coverage_gaps g
        JOIN detection_rules dr ON dr.id = g.rule_id
        WHERE g.recorded_at >= NOW() - INTERVAL '7 days' AND dr.archived = FALSE
        ORDER BY g.recorded_at DESC
        LIMIT 50
        "#,
        )
        .fetch_all(&mut *conn)
        .await
        {
            Ok(rows) => rows
                .into_iter()
                .map(
                    |(rule_name, window_start, window_end, recorded_at, error_message)| {
                        DetectionCoverageGapSummary {
                            rule_name,
                            window_start,
                            window_end,
                            recorded_at,
                            error_message,
                        }
                    },
                )
                .collect(),
            Err(e) => {
                warn!("Failed to collect detection coverage gaps: {}", e);
                vec![]
            }
        };

    // NAN-5424: rules whose executions fail (e.g. matched events PostgreSQL
    // refuses) — the same predicate as the rule-health API.
    let failing_rules_total = crate::detection::health::count_failing_rules(&mut *conn, None)
        .await
        .unwrap_or_else(|e| {
            warn!("Failed to count failing detection rules: {}", e);
            0
        });
    let currently_failing_rules_total =
        crate::detection::health::count_currently_failing_rules(&mut *conn)
            .await
            .unwrap_or_else(|e| {
                warn!("Failed to count currently failing detection rules: {}", e);
                0
            });
    let failing_rules = crate::detection::health::list_failing_rules(&mut *conn, 20)
        .await
        .unwrap_or_else(|e| {
            warn!("Failed to list failing detection rules: {}", e);
            vec![]
        });

    // NAN-5826: Live/Alerting scheduled rules with no cron. The scheduler's
    // claim requires one, so they never run.
    let unscheduled_rules_total: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM detection_rules \
         WHERE archived = FALSE AND detection_mode = 'scheduled' \
           AND mode IN ('live', 'alerting') \
           AND (schedule_cron IS NULL OR btrim(schedule_cron) = '')",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap_or_else(|e| {
        warn!("Failed to count unscheduled detection rules: {}", e);
        0
    });
    let unscheduled_rules: Vec<String> = if unscheduled_rules_total > 0 {
        sqlx::query_scalar(
            "SELECT name FROM detection_rules \
             WHERE archived = FALSE AND detection_mode = 'scheduled' \
               AND mode IN ('live', 'alerting') \
               AND (schedule_cron IS NULL OR btrim(schedule_cron) = '') \
             ORDER BY name LIMIT 20",
        )
        .fetch_all(&mut *conn)
        .await
        .unwrap_or_else(|e| {
            warn!("Failed to list unscheduled detection rules: {}", e);
            vec![]
        })
    } else {
        vec![]
    };

    info!(
        "Collected detection metrics: {} enabled rules, {} stale, {} noisy, {} coverage gaps (7d), {} failing",
        total_enabled,
        stale_rules.len(),
        noisy_rules.len(),
        coverage_gaps_7d_total,
        failing_rules_total
    );

    DetectionMetrics {
        total_enabled_rules: total_enabled,
        total_matches_24h,
        rules_by_mode,
        stale_rules,
        noisy_rules,
        alerts_24h_by_severity: alerts_24h,
        coverage_gaps_7d,
        coverage_gaps_7d_total,
        failing_rules,
        failing_rules_total,
        currently_failing_rules_total,
        unscheduled_rules,
        unscheduled_rules_total,
    }
}

/// Collect alerting health metrics from PostgreSQL.
///
/// Volume + status counts come from the `alerts` table; routing health from
/// `webhooks` + `webhook_delivery_log` + `queue_routing_rules`. MTTA is
/// computed inline against `alerts.acknowledged_at - alerts.created_at`
/// because no pre-built helper exists.
async fn collect_alerting_metrics(pool: &PgPool) -> AlertingMetrics {
    let total_alerts_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alerts WHERE created_at >= NOW() - INTERVAL '24 hours' AND kind <> 'hunt_finding'",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    let total_alerts_prior_24h: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(*) FROM alerts
        WHERE created_at >= NOW() - INTERVAL '48 hours'
          AND created_at <  NOW() - INTERVAL '24 hours'
          AND kind <> 'hunt_finding'
        "#,
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    let by_status: Vec<AlertStatusCount> = match sqlx::query_as::<_, (String, i64)>(
        r#"
        SELECT status, COUNT(*)
        FROM alerts
        WHERE created_at >= NOW() - INTERVAL '24 hours'
          AND kind <> 'hunt_finding'
        GROUP BY status
        "#,
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => rows
            .into_iter()
            .map(|(status, count)| AlertStatusCount { status, count })
            .collect(),
        Err(e) => {
            warn!("Failed to collect alerts by status: {}", e);
            vec![]
        }
    };

    // MTTA: average minutes between created_at and acknowledged_at, only over
    // alerts that were acknowledged in the window.
    let mean_mtta_minutes: Option<f64> = sqlx::query_scalar(
        r#"
        SELECT AVG(EXTRACT(EPOCH FROM (acknowledged_at - created_at)) / 60.0)::float8
        FROM alerts
        WHERE created_at >= NOW() - INTERVAL '24 hours'
          AND kind <> 'hunt_finding'
          AND acknowledged_at IS NOT NULL
        "#,
    )
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();

    let active_webhooks: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhooks WHERE enabled = true")
            .fetch_one(pool)
            .await
            .unwrap_or(0);

    // Webhook delivery success rate over the last 24h. Both columns are
    // SELECTed with explicit casts so sqlx can infer the row type.
    let (webhook_deliveries_24h, webhook_success_pct): (i64, Option<f64>) =
        match sqlx::query_as::<_, (i64, i64)>(
            r#"
        SELECT
            COUNT(*)::bigint AS total,
            COUNT(*) FILTER (WHERE success = true)::bigint AS succeeded
        FROM webhook_delivery_log
        WHERE delivered_at >= NOW() - INTERVAL '24 hours'
        "#,
        )
        .fetch_one(pool)
        .await
        {
            Ok((total, succeeded)) => {
                let pct = if total > 0 {
                    Some((succeeded as f64 / total as f64) * 100.0)
                } else {
                    None
                };
                (total, pct)
            }
            Err(e) => {
                warn!("Failed to collect webhook delivery stats: {}", e);
                (0, None)
            }
        };

    #[cfg(feature = "enterprise")]
    let active_routing_rules: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM queue_routing_rules WHERE enabled = true")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
    #[cfg(not(feature = "enterprise"))]
    let active_routing_rules: i64 = 0;

    info!(
        "Collected alerting metrics: {} alerts (24h, prior {}), MTTA {:?}m, {} webhooks, {} routing rules",
        total_alerts_24h, total_alerts_prior_24h, mean_mtta_minutes, active_webhooks, active_routing_rules
    );

    AlertingMetrics {
        total_alerts_24h,
        total_alerts_prior_24h,
        by_status,
        mean_mtta_minutes,
        active_webhooks,
        webhook_deliveries_24h,
        webhook_success_pct,
        active_routing_rules,
    }
}

/// Build the per-source field-coverage SQL. Extracted as a pure function so
/// regression tests can pin its shape — the inline version previously had a
/// JSON-vs-String comparison bug (NAN-614) that is hard to catch by reading.
fn build_field_coverage_sql(logs_table: &str, ocsf: bool, scope: &ScopeSet) -> String {
    // The result tuple `(source_type, total_events, src_ip_pct, user_pct,
    // event_type_pct, message_pct)` is fixed by `FieldCoverageMetric`, so under
    // OCSF we map the four semantic coverage slots onto the canonical OCSF
    // PROMOTED columns rather than the UDM columns (which don't exist on
    // `ocsf_logs`): src_ip → `src_endpoint.ip`, user → `user.name`, event_type
    // → `class_uid` (the OCSF event-kind discriminator; UInt32 so `!= 0`),
    // message → `message`. Dotted OCSF identifiers are double-quoted so
    // ClickHouse reads them as a single column, not a nested-tuple access.
    // UDM path is byte-identical. NAN-1259.
    let source_rows = source_rows_predicate(scope);
    if ocsf {
        format!(
            r#"
        SELECT
            source_type,
            count() AS total_events,
            countIf("src_endpoint.ip" != '') * 100.0 / count() AS src_ip_pct,
            countIf("user.name" != '' OR "actor.user.name" != '') * 100.0 / count() AS user_pct,
            countIf(class_uid != 0) * 100.0 / count() AS event_type_pct,
            countIf(message != '') * 100.0 / count() AS message_pct
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 24 HOUR
          AND {source_rows}
        GROUP BY source_type
        HAVING total_events >= 100
        ORDER BY total_events DESC
    "#
        )
    } else {
        format!(
            r#"
        SELECT
            source_type,
            count() AS total_events,
            countIf(src_ip != '') * 100.0 / count() AS src_ip_pct,
            countIf(user != '') * 100.0 / count() AS user_pct,
            countIf(event_type != '') * 100.0 / count() AS event_type_pct,
            countIf(message != '') * 100.0 / count() AS message_pct
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 24 HOUR
          AND {source_rows}
        GROUP BY source_type
        HAVING total_events >= 100
        ORDER BY total_events DESC
    "#
        )
    }
}

/// SQL boolean expression: true when `col` holds a *globally routable*,
/// geo-locatable IPv4.
///
/// Geo-eligibility must mean "an IP the geo provider (IPinfo Lite) can actually
/// map." That excludes not just RFC1918 private space, loopback, and
/// link-local, but every other
/// non-global block: shared CGN space, the RFC5737 documentation ranges
/// (`192.0.2/24`, `198.51.100/24`, `203.0.113/24` — heavily used by synthetic
/// data and never geolocatable), benchmarking space, multicast, and the
/// reserved/broadcast `240/4`. Counting these in an enrichment denominator
/// understates coverage: validated on the demo tenant, the ASN/GeoIP "gap" was
/// almost entirely cloudtrail events on TEST-NET ranges plus multicast — i.e.
/// every mappable IP WAS mapped (NAN-1178). IPv6 is treated as ineligible here
/// — current SIEM traffic is overwhelmingly v4 and `isIPv4String` gates it out.
fn public_ipv4_expr(col: &str) -> String {
    let non_global = [
        "0.0.0.0/8",       // "this network"
        "10.0.0.0/8",      // RFC1918
        "100.64.0.0/10",   // CGN / shared address space
        "127.0.0.0/8",     // loopback
        "169.254.0.0/16",  // link-local
        "172.16.0.0/12",   // RFC1918
        "192.0.0.0/24",    // IETF protocol assignments
        "192.0.2.0/24",    // TEST-NET-1 (RFC5737 documentation)
        "192.168.0.0/16",  // RFC1918
        "198.18.0.0/15",   // benchmarking (RFC2544)
        "198.51.100.0/24", // TEST-NET-2 (RFC5737 documentation)
        "203.0.113.0/24",  // TEST-NET-3 (RFC5737 documentation)
        "224.0.0.0/4",     // multicast
        "240.0.0.0/4",     // reserved + broadcast
    ];
    let mut expr = format!("(isIPv4String({col})");
    for range in non_global {
        expr.push_str(&format!(" AND NOT isIPAddressInRange({col}, '{range}')"));
    }
    expr.push(')');
    expr
}

/// Build the ext-column usage SQL.
///
/// `ext` is a JSON column (init.sql:508). An earlier implementation used
/// `length(toString(ext)) > 2`, which is broken: ClickHouse's JSON `toString`
/// serializes the full dynamic schema and almost always returns more than 2
/// chars even when the row's payload is effectively empty (NAN-614). Counting
/// keys is the correct emptiness check.
///
/// But "has ≥1 ext key" still saturates to ~100% for every structured source,
/// because even a well-normalized parser drops a handful of vendor/overflow
/// fields into `ext` on every row (apache_access averages a single ext key and
/// reads 100%). On its own that is NOT a normalization failure. So the finding
/// is gated to genuine passthrough: high ext usage *and* the canonical UDM
/// fields (`event_type` plus any entity) mostly empty. A source with
/// `event_type` populated is normalized regardless of how much overflow it
/// carries — NAN-1178. The HAVING references aggregates directly (ClickHouse
/// allows this) so the SELECT tuple stays `(source_type, total_events, ext_pct)`.
///
/// `ext` is a native ClickHouse `JSON` column, so the emptiness check uses the
/// native `JSONAllPaths(ext)` rather than `JSONExtractKeys(toString(ext))`. The
/// `toString` variant reserializes the full dynamic JSON for every row, which
/// dominated the scan (75s over 22M rows on demo); `JSONAllPaths` reads the
/// column directly with no reserialization (~15s, same bytes read). For the
/// `> 0` emptiness predicate the two are equivalent — `JSONAllPaths` returns all
/// paths (incl. nested) vs. only top-level keys, but any non-empty `ext` yields
/// ≥1 of each. Verified identical per-source on the demo tenant (NAN-1180). This
/// is per-row `length()`, NOT `arrayJoin(JSONAllPaths)` — no row explosion.
fn build_ext_usage_sql(logs_table: &str, ocsf: bool, scope: &ScopeSet) -> String {
    // UDM path is byte-identical (the `ext` JSON column, UDM guard fields). OCSF
    // has no `ext`; its raw JSON payload lives in the `event` column, the
    // event-type analog is `class_uid` (UInt32, so `!= 0` not `!= ''`), and the
    // entity guard uses OCSF promoted columns (`src_endpoint.ip`, `user.name`,
    // `dst_endpoint.ip`, double-quoted because they contain dots). NAN-1259.
    let source_rows = source_rows_predicate(scope);
    if ocsf {
        format!(
            r#"
        SELECT
            source_type,
            count() AS total_events,
            countIf(length(JSONAllPaths(event)) > 0) * 100.0 / count() AS ext_pct
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 24 HOUR
          AND {source_rows}
        GROUP BY source_type
        HAVING total_events >= 100
           AND ext_pct > 50
           AND countIf(class_uid != 0) * 100.0 / count() < 50
           AND countIf("src_endpoint.ip" != '' OR "user.name" != '' OR "actor.user.name" != '' OR "dst_endpoint.ip" != '') * 100.0 / count() < 50
        ORDER BY ext_pct DESC
    "#
        )
    } else {
        format!(
            r#"
        SELECT
            source_type,
            count() AS total_events,
            countIf(length(JSONAllPaths(ext)) > 0) * 100.0 / count() AS ext_pct
        FROM {logs_table}
        WHERE timestamp >= now() - INTERVAL 24 HOUR
          AND {source_rows}
        GROUP BY source_type
        HAVING total_events >= 100
           AND ext_pct > 50
           AND countIf(event_type != '') * 100.0 / count() < 50
           AND countIf(src_ip != '' OR user != '' OR dest_ip != '') * 100.0 / count() < 50
        ORDER BY ext_pct DESC
    "#
        )
    }
}

#[cfg(test)]
#[path = "collector_migration_refresh_tests.rs"]
mod migration_refresh_tests;

#[cfg(test)]
#[path = "detection_metrics_archived_tests.rs"]
mod detection_metrics_archived_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(denied: &[&str]) -> ScopeSet {
        ScopeSet::from_denied(
            denied
                .iter()
                .map(|source_type| source_type.to_string())
                .collect(),
        )
    }

    /// NAN-2360. A fresh tenant reported 32 `CACHE_DICTIONARY_UPDATE_FAIL`s as a
    /// live high-priority incident. Every one happened inside a 14-second window
    /// during install, against a dictionary that had since been dropped and
    /// recreated; `system.dictionaries` showed all seven LOADED with no
    /// exception. The counters are cumulative for the life of the server, so the
    /// pre-existing 24h recency gate filters nothing at all while the server has
    /// been up for less than 24h — precisely when the noise is worst.
    ///
    /// Both shapes must carry the boot-window exclusion; a cluster tenant is not
    /// less deserving of a truthful health report than a single-node one.
    #[test]
    fn error_counter_sql_excludes_the_boot_window_in_both_shapes() {
        for (name, sql) in [
            ("single-node", build_error_counters_sql(None)),
            (
                "cluster",
                build_error_counters_sql(Some("nanosiem_cluster")),
            ),
        ] {
            assert!(
                sql.contains("last_error_time >= now() - INTERVAL 24 HOUR"),
                "{name}: lost the 24h recency gate: {sql}"
            );
            assert!(
                sql.contains("last_error_time >= now() - uptime() + INTERVAL 5 MINUTE"),
                "{name}: missing the boot-window exclusion — a server up <24h reports \
                 every startup transient as a live incident: {sql}"
            );
        }
    }

    /// The grace must apply to the DICTIONARY counter only.
    ///
    /// Applying it to both names would suppress a genuine `MEMORY_LIMIT_EXCEEDED`
    /// at boot+4m for the whole life of the server — trading NAN-2360's false
    /// positive for a false negative on silent ingestion loss, which is the
    /// strictly worse bug. A cache-dictionary throttle during startup is noise;
    /// an OOM during startup is a too-small memory limit (NAN-2251).
    #[test]
    fn boot_grace_covers_only_the_dictionary_counter() {
        for (shape, sql) in [
            ("single-node", build_error_counters_sql(None)),
            (
                "cluster",
                build_error_counters_sql(Some("nanosiem_cluster")),
            ),
        ] {
            // The uptime predicate must sit inside a disjunction that exempts
            // every OTHER error name, not as a bare top-level AND.
            assert!(
                sql.contains("name != 'CACHE_DICTIONARY_UPDATE_FAIL'"),
                "{shape}: boot grace is unscoped — it will also swallow \
                 MEMORY_LIMIT_EXCEEDED, a silent-data-loss signal: {sql}"
            );

            let uptime_at = sql.find("uptime()").expect("uptime predicate present");
            let escape_at = sql
                .find("name != 'CACHE_DICTIONARY_UPDATE_FAIL'")
                .expect("escape hatch present");
            let or_between = sql[escape_at..uptime_at].contains("OR");
            assert!(
                or_between,
                "{shape}: the name exemption must be OR'd with the uptime bound, \
                 otherwise it does not actually exempt anything: {sql}"
            );
        }
    }

    /// The cluster shape must read every replica (NAN-1728 M-3). NAN-5976:
    /// one row per node (hostName), summed per name in Rust, so the upgrade
    /// rollout rule judges each node's own last occurrence.
    #[test]
    fn error_counter_sql_reads_every_replica_per_node() {
        let sql = build_error_counters_sql(Some("nanosiem_cluster"));
        assert!(sql.contains("clusterAllReplicas"), "cluster shape must read every replica: {sql}");
        assert!(sql.contains("hostName() AS host"), "{sql}");
        assert!(!sql.contains("sum(value)") && !sql.contains("max(last_error_time)"), "{sql}");
        assert!(sql.contains("toUnixTimestamp(last_error_time)) AS last_error_unix"), "{sql}");
        assert!(!sql.contains("dateDiff"), "no derived age: {sql}");

        let single = build_error_counters_sql(None);
        assert!(single.contains("FROM system.errors"), "single-node shape should read the local table: {single}");
        assert!(single.contains("hostName() AS host"), "{single}");
    }

    /// NAN-5976: a dictionary failing on any node blocks the upgrade rule.
    #[test]
    fn failing_dictionaries_sql_reads_every_replica() {
        let sql = build_failing_dictionaries_sql(Some("nanosiem_cluster"));
        assert!(sql.contains("clusterAllReplicas('nanosiem_cluster', system.dictionaries)"), "{sql}");
        assert!(sql.contains("startsWith(toString(status), 'FAILED') OR last_exception != ''"), "{sql}");
        assert!(sql.contains("hostName() AS host, count() AS total"), "{sql}");
        assert!(build_failing_dictionaries_sql(None).contains("FROM system.dictionaries"));
    }

    #[test]
    fn every_extracted_logs_scan_uses_the_canonical_scope_predicate() {
        let restricted = scope(&["Insider_Threat", "audit"]);
        let expected = source_scope_bound_predicate("source_type", restricted.deny_set()).unwrap();

        for (name, sql) in [
            ("ingestion", build_ingestion_sql("logs", &restricted)),
            ("ingestion baseline", build_ingestion_baseline_sql("logs", &restricted)),
            (
                "field coverage UDM",
                build_field_coverage_sql("logs", false, &restricted),
            ),
            (
                "field coverage OCSF",
                build_field_coverage_sql("ocsf_logs", true, &restricted),
            ),
            (
                "ext usage UDM",
                build_ext_usage_sql("logs", false, &restricted),
            ),
            (
                "ext usage OCSF",
                build_ext_usage_sql("ocsf_logs", true, &restricted),
            ),
            (
                "lowercase invariant",
                build_lowercase_invariant_sql("logs", &restricted),
            ),
        ] {
            assert!(
                sql.contains(&expected),
                "{name} must use the canonical bound scope predicate, got:\n{sql}"
            );
            assert!(
                sql.contains("source_type != ''"),
                "{name} must reject unpartitioned source rows, got:\n{sql}"
            );
        }
    }

    #[test]
    fn ingestion_sql_unrestricted_emits_no_scope_predicate() {
        let sql = build_ingestion_sql("logs", &ScopeSet::unrestricted());
        assert!(sql.contains("source_type != ''"));
        assert!(!sql.contains("lower(source_type)"));
        assert!(!sql.contains("NOT IN"));
    }

    #[tokio::test]
    #[ignore = "ClickHouse-backed; runs against the local integration database"]
    async fn ingestion_query_excludes_denied_rows_in_clickhouse() {
        let ch = ClickHouseClient::default()
            .with_url(
                nanosiem_test_db::require_ch_url(),
            )
            .with_user("nanosiem")
            .with_password("nanosiem")
            .with_database("nanosiem");
        let table = format!("nan2153_health_scope_{}", uuid::Uuid::now_v7().simple());
        // The runtime `nanosiem` user cannot CREATE TABLE (security review
        // 2026-11-08), so the fixture table is created and dropped as the admin.
        let admin = ClickHouseClient::default()
            .with_url(
                nanosiem_test_db::require_ch_url(),
            )
            .with_user("nanosiem_admin")
            .with_password(
                std::env::var("CLICKHOUSE_TEST_ADMIN_PASSWORD")
                    .unwrap_or_else(|_| "nanosiem_admin_secret".to_string()),
            )
            .with_database("nanosiem");

        admin.query(&format!(
            "CREATE TABLE {table} (source_type String, timestamp DateTime) ENGINE = Memory"
        ))
        .execute()
        .await
        .expect("create isolated health-scope table");
        ch.query(&format!(
            "INSERT INTO {table} VALUES
             ('apache', now()),
             ('apache', now() - INTERVAL 30 HOUR),
             ('InSiDeR_Threat', now()),
             ('audit', now()),
             ('', now())"
        ))
        .execute()
        .await
        .expect("seed allowed, denied, audit, and unresolved partitions");

        let restricted = scope(&["insider_threat", "audit"]);
        let result = bind_source_scope(ch.query(&build_ingestion_sql(&table, &restricted)), restricted.deny_set())
            .fetch_all::<(String, u64, u64)>()
            .await
            .expect("execute production ingestion query");

        admin.query(&format!("DROP TABLE {table}"))
            .execute()
            .await
            .expect("drop isolated health-scope table");

        assert_eq!(result, vec![("apache".to_string(), 1, 1)]);
    }

    #[test]
    fn ext_usage_sql_uses_json_aware_emptiness_check() {
        // Regression: NAN-614. The bug was `length(toString(ext)) > 2`, which
        // hits the JSON column's serialized schema rather than its payload and
        // reports ~100% ext usage for every source. The correct check counts
        // keys on the native JSON column via JSONAllPaths.
        let sql = build_ext_usage_sql("logs", false, &ScopeSet::unrestricted());
        assert!(
            sql.contains("length(JSONAllPaths(ext)) > 0"),
            "ext_pct must use JSONAllPaths-based emptiness check, got:\n{sql}"
        );
        assert!(
            !sql.contains("length(toString(ext))"),
            "ext_pct must not regress to length(toString(ext)) — that returns ~100% on JSON columns. got:\n{sql}"
        );
        // NAN-1180: the toString(ext) reserialization was the 75s-scan culprit;
        // the native JSONAllPaths path must not reintroduce it.
        assert!(
            !sql.contains("toString(ext)"),
            "ext_pct must not reserialize via toString(ext) — use native JSONAllPaths. got:\n{sql}"
        );
    }

    #[test]
    fn ext_usage_sql_ocsf_uses_event_column_and_promoted_guards() {
        // NAN-1259: OCSF has no `ext` column — the raw JSON payload is `event`,
        // and the normalization guard fields are the OCSF promoted columns
        // (class_uid as the event-type analog + dotted entity columns).
        let sql = build_ext_usage_sql("ocsf_logs", true, &ScopeSet::unrestricted());
        assert!(
            sql.contains("length(JSONAllPaths(event)) > 0"),
            "OCSF ext_pct must read the `event` JSON column, got:\n{sql}"
        );
        assert!(
            !sql.contains("JSONAllPaths(ext)") && !sql.contains("(ext)"),
            "OCSF ext_pct must not reference the non-existent `ext` column, got:\n{sql}"
        );
        assert!(
            sql.contains("countIf(class_uid != 0)"),
            "OCSF normalization guard must use class_uid (event-type analog), got:\n{sql}"
        );
        // Dotted OCSF entity columns must be double-quoted.
        assert!(
            sql.contains("\"src_endpoint.ip\" != ''")
                && sql.contains("\"user.name\" != ''")
                && sql.contains("\"dst_endpoint.ip\" != ''"),
            "OCSF entity guard must double-quote dotted promoted columns, got:\n{sql}"
        );
    }

    #[test]
    fn ext_usage_sql_only_flags_genuine_passthrough() {
        // NAN-1178: "has ≥1 ext key" saturates to ~100% even for fully
        // normalized sources. The finding must additionally require the
        // canonical UDM fields to be mostly empty, or it false-alarms on
        // every structured parser.
        let sql = build_ext_usage_sql("logs", false, &ScopeSet::unrestricted());
        assert!(
            sql.contains("countIf(event_type != '') * 100.0 / count() < 50"),
            "high-ext finding must require event_type to be mostly empty, got:\n{sql}"
        );
        assert!(
            sql.contains("src_ip != '' OR user != '' OR dest_ip != ''"),
            "high-ext finding must also require entity fields to be mostly empty, got:\n{sql}"
        );
    }

    #[test]
    fn public_ipv4_expr_excludes_private_and_loopback() {
        // NAN-1178: geo-eligibility must exclude RFC1918 + loopback + link-local
        // so private-IP traffic doesn't drag down enrichment coverage.
        let expr = public_ipv4_expr("src_ip");
        assert!(expr.contains("isIPv4String(src_ip)"));
        for range in [
            // private / loopback / link-local
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "127.0.0.0/8",
            "169.254.0.0/16",
            // reserved / non-geolocatable — must not be counted as eligible
            "100.64.0.0/10",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/4",
            "240.0.0.0/4",
        ] {
            assert!(
                expr.contains(range),
                "geo-eligibility must exclude {range}, got:\n{expr}"
            );
        }
    }

    #[test]
    fn field_coverage_sql_unrestricted_filters_only_empty_sources() {
        let sql = build_field_coverage_sql("logs", false, &ScopeSet::unrestricted());
        assert!(sql.contains("source_type != ''"));
        assert!(
            !sql.contains("source_type != 'audit'"),
            "SYSTEM collection must use its explicit unrestricted ScopeSet, got:\n{sql}"
        );
        assert!(sql.contains("HAVING total_events >= 100"));
        // UDM coverage must read the UDM columns, byte-identical to pre-NAN-1259.
        assert!(sql.contains("countIf(src_ip != '')"));
        assert!(sql.contains("countIf(user != '')"));
        assert!(sql.contains("countIf(event_type != '')"));
        assert!(sql.contains("countIf(message != '')"));
    }

    #[test]
    fn field_coverage_sql_ocsf_uses_promoted_columns() {
        // NAN-1259: under OCSF the UDM columns don't exist; the four coverage
        // slots map onto the canonical OCSF promoted columns (dotted entity
        // columns double-quoted, class_uid as the event-type analog).
        let sql = build_field_coverage_sql("ocsf_logs", true, &ScopeSet::unrestricted());
        assert!(sql.contains("FROM ocsf_logs"));
        assert!(
            sql.contains("countIf(\"src_endpoint.ip\" != '')"),
            "OCSF src_ip slot must read src_endpoint.ip, got:\n{sql}"
        );
        assert!(
            sql.contains("countIf(\"user.name\" != '' OR \"actor.user.name\" != '')"),
            "OCSF user slot must read user.name or actor.user.name, got:\n{sql}"
        );
        assert!(
            sql.contains("countIf(class_uid != 0)"),
            "OCSF event_type slot must read class_uid, got:\n{sql}"
        );
        assert!(
            sql.contains("countIf(message != '')"),
            "OCSF message slot must read message, got:\n{sql}"
        );
        // Must not leak UDM-only columns that don't exist on ocsf_logs.
        assert!(
            !sql.contains("countIf(src_ip != '')") && !sql.contains("countIf(event_type != '')"),
            "OCSF coverage must not reference UDM columns, got:\n{sql}"
        );
        // Filtering/grouping is shared and must survive.
        assert!(sql.contains("source_type != ''"));
        assert!(sql.contains("HAVING total_events >= 100"));
    }

    #[test]
    fn lowercase_invariant_columns_are_physical_logs_columns() {
        // NAN-1643: the probe set is LOWERCASE_NORMALIZED_FIELDS restricted to
        // physical columns — alias spellings must be dropped, entries deduped
        // to real `logs` columns.
        let cols = lowercase_invariant_columns();
        assert!(
            !cols.contains(&"sourcetype"),
            "alias spelling `sourcetype` must be dropped (source_type is the column), got {cols:?}"
        );
        // `event_type` is `ALIAS action` in the logs DDL (migration 113) —
        // probing it would report action's violations twice under two names.
        assert!(
            !cols.contains(&"event_type"),
            "DDL alias `event_type` must be dropped (action is the column), got {cols:?}"
        );
        assert!(
            cols.contains(&"action"),
            "the physical `action` column must cover the event_type alias, got {cols:?}"
        );
        for expected in ["source_type", "src_ip", "dest_ip", "src_host", "trace_id"] {
            assert!(
                cols.contains(&expected),
                "probe must cover raw-compared column {expected}, got {cols:?}"
            );
        }
        // NAN-1697: `user` left LOWERCASE_NORMALIZED_FIELDS (ingest doesn't
        // downcase it; queries now use lower(user)=), so a mixed-case `user` is
        // no longer a raw-compare violation and must not be probed.
        assert!(
            !cols.contains(&"user"),
            "`user` is no longer raw-compared and must be dropped from the probe, got {cols:?}"
        );
        // Every probed name must be a physical column, or the probe SQL errors.
        for c in &cols {
            assert!(
                crate::query::clickhouse_sql_gen::EXPLICIT_COLUMNS.contains(c),
                "{c} is not a physical logs column"
            );
        }
    }

    #[test]
    fn lowercase_invariant_sql_is_one_bounded_scan() {
        // NAN-1643: ONE aggregate scan with a countIf leg per column — never a
        // query per column — bounded to a 1h window with no GROUP BY (the
        // CH-migrations/probes resource rule: every aggregating query bounded).
        let sql = build_lowercase_invariant_sql("logs", &ScopeSet::unrestricted());
        assert_eq!(
            sql.matches("FROM logs").count(),
            1,
            "probe must be a single scan, got:\n{sql}"
        );
        assert!(
            sql.contains("timestamp > now() - INTERVAL 1 HOUR"),
            "probe must be time-bounded to the recent window, got:\n{sql}"
        );
        assert!(
            !sql.to_uppercase().contains("GROUP BY"),
            "probe must not group — single aggregate row only, got:\n{sql}"
        );
        for leg in [
            "('src_ip', countIf(src_ip != lower(src_ip)))",
            "('src_host', countIf(src_host != lower(src_host)))",
            "('source_type', countIf(source_type != lower(source_type)))",
        ] {
            assert!(sql.contains(leg), "probe must carry leg {leg}, got:\n{sql}");
        }
        // NAN-1697: `user` is no longer a raw-compared column, so it must not
        // appear as an invariant leg (mixed-case user is legal now).
        assert!(
            !sql.contains("('user', countIf"),
            "`user` must be dropped from the invariant probe, got:\n{sql}"
        );
        // The pivot keeps the healthy case at zero rows.
        assert!(
            sql.contains("ARRAY JOIN pairs AS t") && sql.contains("WHERE t.2 > 0"),
            "probe must pivot to (column, violations) rows and filter zeros, got:\n{sql}"
        );
    }

    #[test]
    fn pre_nan1643_reports_deserialize_without_invariant_field() {
        // Reports stored before NAN-1643 lack the violations key — the
        // serde(default) must keep them loadable.
        let old_json = r#"{
            "field_coverage": [],
            "high_ext_sources": []
        }"#;
        let m: ParsingMetrics =
            serde_json::from_str(old_json).expect("pre-NAN-1643 report deserializes");
        assert!(m.lowercase_invariant_violations.is_empty());
    }

    #[test]
    fn extract_dict_references_finds_all_dictget_forms() {
        // NAN-1405: shaped like the real nanosiem.logs DDL — dictGetOrDefault
        // with a quoted fully-qualified dict name, repeated per MATERIALIZED
        // column, plus a plain dictGet variant for good measure.
        let ddl = r#"CREATE TABLE nanosiem.logs (
            `enriched_src_country` String MATERIALIZED dictGetOrDefault('nanosiem.ip_enrichment_dict', 'country', src_ip, ''),
            `enriched_dest_country` String MATERIALIZED dictGetOrDefault('nanosiem.ip_enrichment_dict', 'country', dest_ip, ''),
            `ioc_confidence` UInt8 MATERIALIZED dictGetOrDefault('nanosiem.ioc_enrichment_dict', 'confidence', dest_ip, 0),
            `prevalence_file_hash` UInt64 MATERIALIZED dictGet('nanosiem.hash_prevalence_dict', 'cnt', file_hash),
            `user_identity_title` String MATERIALIZED dictGetOrDefault('nanosiem.user_registry_dict', 'title', user, '')
        ) ENGINE = MergeTree ORDER BY timestamp"#;
        let refs = extract_dict_references(ddl);
        assert_eq!(
            refs,
            vec![
                "nanosiem.hash_prevalence_dict".to_string(),
                "nanosiem.ioc_enrichment_dict".to_string(),
                "nanosiem.ip_enrichment_dict".to_string(),
                "nanosiem.user_registry_dict".to_string(),
            ],
            "deduped + sorted dict references from the DDL"
        );
        // A dict-free DDL (no enrichment MATERIALIZED columns) yields nothing.
        assert!(extract_dict_references("CREATE TABLE t (x String) ENGINE = Memory").is_empty());
    }

    #[test]
    fn dict_is_unhealthy_flags_failed_and_degraded_but_not_benign() {
        // FAILED family — status-only, no exception needed.
        assert!(dict_is_unhealthy("FAILED", ""));
        assert!(dict_is_unhealthy("FAILED_AND_RELOADING", ""));
        // Degraded CACHE dict: reports LOADED while its source errors — the G2
        // blind spot. Empirically reproduced on CH 26.4 (Code 510).
        assert!(dict_is_unhealthy(
            "LOADED",
            "Code: 510. DB::Exception: Update failed for dictionary ..."
        ));
        // NOT_LOADED with a load exception is unhealthy too.
        assert!(dict_is_unhealthy(
            "NOT_LOADED",
            "Code: 60. Unknown table ..."
        ));
        // Benign: healthy LOADED dict, and a never-referenced lazy dict sitting
        // at NOT_LOADED with an EMPTY exception — must NOT be flagged (the
        // false-positive trap). last_exception clears on recovery, so a
        // recovered dict lands here on the next probe.
        assert!(!dict_is_unhealthy("LOADED", ""));
        assert!(!dict_is_unhealthy("NOT_LOADED", ""));
    }

    #[test]
    fn agent_provider_null_status_normalized_to_on_demand() {
        // NAN-1994: agent-type lookups (VirusTotal, AbuseIPDB, GreyNoise) are
        // never scheduled, so a null last_run_status is expected. Surface it as
        // `on_demand` so the health analyzer doesn't invent a "feed never ran"
        // outage and tell the operator to check API keys / schedules.
        assert_eq!(
            normalize_provider_run_status("agent", None),
            Some("on_demand".to_string())
        );
        // A real status on an agent provider (shouldn't occur, but be safe) is
        // passed through untouched rather than masked.
        assert_eq!(
            normalize_provider_run_status("agent", Some("failed".to_string())),
            Some("failed".to_string())
        );
        // Scheduled data feeds are untouched: a genuine null (never ran) stays
        // null, and a real failure still surfaces so outages aren't hidden.
        assert_eq!(normalize_provider_run_status("data", None), None);
        assert_eq!(
            normalize_provider_run_status("data", Some("failed".to_string())),
            Some("failed".to_string())
        );
    }

    #[test]
    fn native_provider_never_synced_reports_never_synced() {
        // NAN-2002: IPinfo Lite installed + enabled but never synced (or synced
        // zero records) is not yet active — report `never_synced` so the
        // analyzer stays silent about GeoIP 0% instead of flagging an outage.
        assert_eq!(native_provider_run_status(false, 0, None), "never_synced");
        // Synced timestamp present but still zero records = no usable data yet.
        assert_eq!(
            native_provider_run_status(true, 0, Some("success".to_string())),
            "never_synced"
        );
        // Genuinely loaded data: report the real sync status so a later failure
        // on a provider that HAS data still surfaces.
        assert_eq!(
            native_provider_run_status(true, 5000, Some("success".to_string())),
            "success"
        );
        assert_eq!(
            native_provider_run_status(true, 5000, Some("failed".to_string())),
            "failed"
        );
        // Data present but null status: fall back to never_synced rather than
        // inventing a success.
        assert_eq!(native_provider_run_status(true, 5000, None), "never_synced");
    }

    #[test]
    fn ingestion_baseline_sql_uses_exact_second_bucketing_and_source_scope() {
        let sql = build_ingestion_baseline_sql("nanosiem.ocsf_logs", &ScopeSet::unrestricted());
        assert!(
            sql.contains("dateDiff('second', timestamp, now()) - 1"),
            "must use exact second-level bucketing instead of hour-truncated dateDiff: {sql}"
        );
        assert!(
            !sql.contains("dateDiff('hour'"),
            "must not use hour-boundary dateDiff: {sql}"
        );
        assert!(sql.contains("INTERVAL 15 DAY"), "{sql}");
        assert!(sql.contains("INTERVAL 24 HOUR"), "{sql}");
    }

    #[test]
    fn noisy_rules_sql_uses_rolling_24h_blend_and_prioritizes_alerting_mode() {
        assert!(
            NOISY_RULES_ROLLING_24H_SQL.contains("AT TIME ZONE 'UTC'"),
            "must compute UTC day bounds explicitly instead of session-local CURRENT_DATE"
        );
        assert!(
            NOISY_RULES_ROLLING_24H_SQL.contains("b.utc_today - 1"),
            "must blend yesterday's daily stats to avoid UTC-midnight sawtooth"
        );
        assert!(
            NOISY_RULES_ROLLING_24H_SQL.contains("ORDER BY (mode = 'alerting') DESC"),
            "alerting rules must sort ahead of live signal rules before LIMIT 20"
        );
        assert!(NOISY_RULES_ROLLING_24H_SQL.contains("dr.archived = FALSE"));
    }
}
