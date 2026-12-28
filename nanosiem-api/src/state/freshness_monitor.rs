// SPDX-License-Identifier: AGPL-3.0-or-later

//! Leader-scoped background monitor for enrichment/catalog feed freshness,
//! credential expiry headroom, and consecutive-`401`/`403` auth circuit breakers.
//!
//! Prevents silent multi-day outages caused by:
//! 1. Upstream export format changes or broken syncs leaving GeoIP (`ipinfo.mmdb`),
//!    IOC (`ioc.json` / `platform_ioc.json`), custom enrichment, parser/rule repo,
//!    or MITRE feeds silently stale.
//! 2. Expiring cloud credentials, API keys, Agent Lane tokens, mTLS client certs,
//!    or AI provider OAuth tokens crossing 7d warn / 24h alert / expired thresholds.
//! 3. Outbound integrations tripping `AuthCircuitRegistry` after repeated `401`/`403`
//!    responses.
//!
//! Cross-process safety (Carbon #1 & #2):
//! - `nanosiem-api`, `nanosiem-jobs` (which hosts this monitor), and
//!   `nano-connector-runner` run in separate OS processes.
//! - `credential:auth_circuit:*` and `enrichment:feed:*:format_regression` events
//!   are published and resolved directly in PostgreSQL by their owning process.
//! - This monitor NEVER resolves `credential:auth_circuit:*` merely because an
//!   integration is absent from local RAM — it only resolves them when an
//!   authoritative PostgreSQL query proves the backing resource was deleted or
//!   disabled.
//! - This monitor NEVER resolves `enrichment:feed:*:format_regression` merely
//!   because local RAM lacks the regression — it only resolves them when
//!   authoritative PG/disk metadata shows `last_success_at > event.last_seen_at`
//!   or proves the dynamic feed was deleted/disabled.
//! - Any transient PostgreSQL query error marks its corresponding dedup-key
//!   prefixes failed so auto-resolution is skipped for those prefixes during
//!   that pass.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use chrono::{DateTime, Utc};
use sqlx::PgPool;
use uuid::Uuid;

use nanosiem_core::enrichment::nano_feeds::{
    inspect_file_mtime, inspect_json_feed_file, resolve_enrichment_feeds_dir,
};
use nanosiem_core::system_health::auth_circuit::{
    evaluate_credential_expiry, global_auth_circuit_registry, CredentialExpiryConfig,
    CredentialExpiryTarget,
};
use nanosiem_core::system_health::freshness::{
    evaluate_feed, global_feed_freshness_tracker, sanitize_metric_label, FeedKind, FeedRecord,
    FeedSlaConfig,
};
use nanosiem_core::system_health::SystemHealthRepository;

use super::AppState;

/// Default tick interval for the freshness & credential monitor (5 minutes).
const DEFAULT_MONITOR_INTERVAL_SECS: u64 = 300;
/// Lower bound on tick interval so misconfiguration cannot busy-loop PG.
const MIN_MONITOR_INTERVAL_SECS: u64 = 30;
/// Initial startup stagger so migrations & initial syncs settle first.
const INITIAL_DELAY_SECS: u64 = 15;
/// Source tag written onto `system_health_events` published by this monitor.
const MONITOR_SOURCE: &str = "freshness_monitor";

/// Bounded `LEFT JOIN LATERAL` query for custom enrichment freshness & trailing failures.
/// Uses index seeks on `custom_enrichment_runs(enrichment_id)` per enabled enrichment
/// instead of scanning the entire run history table across multiple full-table CTEs.
#[cfg(feature = "enterprise")]
pub(crate) const CUSTOM_ENRICHMENT_FRESHNESS_SQL: &str = r#"
SELECT e.id,
       e.name,
       e.config,
       e.last_run_at,
       e.last_run_status,
       e.last_error,
       e.created_at,
       ls.last_success_at,
       ls.last_rows,
       COALESCE(tf.consecutive_failures, 0)::integer AS consecutive_failures
FROM custom_enrichments e
LEFT JOIN LATERAL (
    SELECT COALESCE(r.completed_at, r.started_at) AS last_success_at,
           COALESCE(r.records_stored, r.records_fetched, 0)::bigint AS last_rows
    FROM custom_enrichment_runs r
    WHERE r.enrichment_id = e.id
      AND r.status = 'success'
    ORDER BY r.started_at DESC
    LIMIT 1
) ls ON TRUE
LEFT JOIN LATERAL (
    SELECT COUNT(*)::integer AS consecutive_failures
    FROM (
        SELECT r.id
        FROM custom_enrichment_runs r
        WHERE r.enrichment_id = e.id
          AND r.status = 'failed'
          AND (
              ls.last_success_at IS NULL
              OR COALESCE(r.completed_at, r.started_at) > ls.last_success_at
          )
        ORDER BY r.started_at DESC
        LIMIT 100
    ) recent_failures
) tf ON TRUE
WHERE e.enabled = TRUE AND e.enrichment_type = 'data'
"#;

fn monitor_interval_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_MONITOR_INTERVAL_SECS)
        .max(MIN_MONITOR_INTERVAL_SECS)
}

impl AppState {
    /// Start the leader-only freshness, credential-expiry, and auth-circuit monitor.
    ///
    /// Runs an unconditional loop until shutdown cancels (obeying
    /// `LEADER_SCHEDULER_POLICY`). Checks `leader_fence.still_leader` on every
    /// pass so standby nodes never publish duplicate health alerts.
    pub fn start_freshness_monitor(&self) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        let dual_pool = self.dual_pool.clone();
        let nano_ocsf = self.nano_ocsf.clone();
        let log_source_service = self.log_source_service.clone();
        #[cfg(feature = "enterprise")]
        let enclave_tenant_id = self
            .mssp_enclave
            .as_ref()
            .map(|rt| rt.config.enclave_id.to_string());
        #[cfg(not(feature = "enterprise"))]
        let enclave_tenant_id: Option<String> = None;
        let fence = self.leader_fence.clone();
        let shutdown = self.shutdown_token();
        let egress_jobs_enabled = self.config.egress_jobs_enabled();
        let interval_secs = monitor_interval_secs(
            std::env::var("NANO_FRESHNESS_MONITOR_INTERVAL_SECS")
                .ok()
                .as_deref(),
        );

        tokio::spawn(async move {
            let sla_config = FeedSlaConfig::from_env();
            let expiry_config = CredentialExpiryConfig::from_env();

            if shutdown
                .run_until_cancelled(tokio::time::sleep(Duration::from_secs(INITIAL_DELAY_SECS)))
                .await
                .is_none()
            {
                return;
            }

            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    _ = ticker.tick() => {}
                }

                if !fence.still_leader(&pool).await {
                    continue;
                }

                let now = Utc::now();
                run_freshness_monitor_pass(
                    &pool,
                    egress_jobs_enabled,
                    &sla_config,
                    &expiry_config,
                    now,
                )
                .await;

                // NAN-6187 P1-2 / P3: bound the entire per-source health alert detection
                // pass with a 45s deadline (two 20s telemetry reads + headroom; webhook
                // deliveries run detached) so it never stalls freshness/expiry/circuit ticks.
                if tokio::time::timeout(
                    Duration::from_secs(HEALTH_ALERT_PASS_TIMEOUT_SECS),
                    run_log_source_health_alert_pass(
                        &pool,
                        &dual_pool,
                        nano_ocsf.as_ref(),
                        &log_source_service,
                        enclave_tenant_id.as_deref(),
                        now,
                    ),
                )
                .await
                .is_err()
                {
                    tracing::warn!(
                        "Log source health alert pass exceeded 30s deadline; continuing freshness monitor loop"
                    );
                }
            }
        })
    }
}

/// Summary counts from a single monitor pass (useful for logging and tests).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct MonitorPassSummary {
    pub feeds_evaluated: usize,
    pub feed_alerts_active: usize,
    pub credentials_evaluated: usize,
    pub credential_alerts_active: usize,
    pub open_auth_circuits: usize,
    pub resolved_alerts: usize,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct ActiveMonitorEventRow {
    dedup_key: String,
    last_seen_at: DateTime<Utc>,
}

/// Authoritative PG liveness snapshot for resources that can own
/// `credential:auth_circuit:*` alerts across separate OS processes.
///
/// Each field is `Some(live_keys)` ONLY when the authoritative PG query
/// succeeded (`None` means the table does not exist or the query errored, in
/// which case alerts for that prefix are never auto-resolved).
#[derive(Debug, Default)]
struct LiveAuthCircuitResources {
    webhooks: Option<BTreeSet<String>>,
    custom_enrichments: Option<BTreeSet<String>>,
    collectors: Option<BTreeSet<String>>,
    ai_providers: Option<BTreeSet<String>>,
    connectors: Option<BTreeSet<String>>,
    cloud_pulls: Option<BTreeSet<String>>,
    soar_connections: Option<BTreeSet<String>>,
}

impl LiveAuthCircuitResources {
    /// Returns `Some(true)` if the backing resource for `integration` is
    /// authoritatively known to be deleted or disabled in PostgreSQL,
    /// `Some(false)` if it is still live/enabled, or `None` if liveness could
    /// not be proven (transient PG error, missing table, or non-table-backed key).
    fn is_definitely_deleted_or_disabled(&self, integration: &str) -> Option<bool> {
        if integration.starts_with("webhook:") {
            return self.webhooks.as_ref().map(|live| !live.contains(integration));
        }
        if integration.starts_with("custom_enrichment:") {
            return self
                .custom_enrichments
                .as_ref()
                .map(|live| !live.contains(integration));
        }
        if integration.starts_with("collector:") {
            return self
                .collectors
                .as_ref()
                .map(|live| !live.contains(integration));
        }
        if let Some(rest) = integration.strip_prefix("ai_provider:") {
            // Supports both provider-wide `ai_provider:<provider>` and
            // model-scoped `ai_provider:<provider>:model:<model_id>`.
            let provider = rest.split(':').next().unwrap_or(rest);
            let parent_key = format!("ai_provider:{provider}");
            return self
                .ai_providers
                .as_ref()
                .map(|live| !live.contains(&parent_key));
        }
        if integration.starts_with("connector:") {
            return self
                .connectors
                .as_ref()
                .map(|live| !live.contains(integration));
        }
        if let Some(rest) = integration.strip_prefix("cloud_pull:") {
            // Supports both broker-scoped `cloud_pull:<uuid>` and child sink-scoped
            // `cloud_pull:<uuid>:hec` circuits mapped to `source_configurations.id`.
            let source_id = rest.split(':').next().unwrap_or(rest);
            if Uuid::parse_str(source_id).is_ok() {
                let parent_key = format!("cloud_pull:{source_id}");
                return self
                    .cloud_pulls
                    .as_ref()
                    .map(|live| !live.contains(&parent_key));
            }
            return None;
        }
        if let Some(rest) = integration.strip_prefix("soar:") {
            // Action-scoped SOAR circuits use `soar:<connection_uuid>:<action>`.
            let conn_id = rest.split(':').next().unwrap_or(rest);
            let parent_key = format!("soar:{conn_id}");
            return self
                .soar_connections
                .as_ref()
                .map(|live| !live.contains(&parent_key));
        }
        None
    }
}

/// Inputs to [`compute_resolution_keys`] so cross-process resolution and
/// transient-error prefix protection can be exhaustively unit tested.
#[derive(Debug)]
struct ResolutionContext<'a> {
    still_active: &'a BTreeSet<String>,
    failed_prefixes: &'a BTreeSet<String>,
    /// Canonical `sanitize_metric_label(feed_id) -> last_success_at` collected
    /// from authoritative PG/disk state during this pass.
    feed_last_success: &'a BTreeMap<String, Option<DateTime<Utc>>>,
    /// Dynamic feed prefixes (`custom_enrichment:`, `parser_repo:`, `rule_repo:`)
    /// whose authoritative PG table query succeeded and enumerated all live feeds.
    authoritative_dynamic_feed_prefixes: &'a BTreeSet<String>,
    /// Authoritative liveness for `credential:auth_circuit:*` backing resources.
    live_auth_resources: &'a LiveAuthCircuitResources,
}

async fn table_exists(pool: &PgPool, qualified_name: &str) -> Result<bool, sqlx::Error> {
    let regclass = sqlx::query_scalar::<_, Option<String>>("SELECT to_regclass($1)::text")
        .bind(qualified_name)
        .fetch_one(pool)
        .await?;
    Ok(regclass.is_some())
}

/// Execute one complete freshness, credential-expiry, and auth-circuit sweep.
pub(crate) async fn run_freshness_monitor_pass(
    pool: &PgPool,
    egress_jobs_enabled: bool,
    sla_config: &FeedSlaConfig,
    expiry_config: &CredentialExpiryConfig,
    now: DateTime<Utc>,
) -> MonitorPassSummary {
    let mut summary = MonitorPassSummary::default();
    let health = SystemHealthRepository::new(pool.clone());

    // Load currently active dedup keys + timestamps owned by this monitor.
    // Fail-safe: if this query errors, skip auto-resolution entirely on this pass.
    let active_events: Option<Vec<ActiveMonitorEventRow>> = match sqlx::query_as(
        r#"
        SELECT dedup_key, GREATEST(last_seen_at, updated_at) AS last_seen_at
        FROM system_health_events
        WHERE status = 'active'
          AND (
              dedup_key LIKE 'enrichment:feed:%'
              OR dedup_key LIKE 'credential:expiry:%'
              OR dedup_key LIKE 'credential:auth_circuit:%'
          )
        "#,
    )
    .fetch_all(pool)
    .await
    {
        Ok(rows) => Some(rows),
        Err(err) => {
            tracing::warn!(
                error = %err,
                "Failed to load active system_health_events; skipping auto-resolution on this pass"
            );
            None
        }
    };

    let mut still_active = BTreeSet::new();
    let mut failed_prefixes = BTreeSet::new();
    let mut authoritative_dynamic_feed_prefixes = BTreeSet::new();

    // -------------------------------------------------------------------------
    // 1. Enrichment & External Catalog Feeds
    // -------------------------------------------------------------------------
    let mut feeds: BTreeMap<String, FeedRecord> = global_feed_freshness_tracker()
        .snapshot()
        .into_iter()
        .map(|rec| (rec.feed_id.clone(), rec))
        .collect();

    let platform_ioc_last_success = match collect_platform_feeds(
        pool,
        egress_jobs_enabled,
        now,
        &mut feeds,
    )
    .await
    {
        Ok(ts) => ts,
        Err(err) => {
            tracing::warn!(error = %err, "Failed to query platform_feed_state; protecting platform feed alerts from auto-resolution");
            failed_prefixes.insert("enrichment:feed:ipinfo.mmdb".to_string());
            failed_prefixes.insert("enrichment:feed:ioc.json".to_string());
            failed_prefixes.insert("enrichment:feed:platform_ioc.".to_string());
            failed_prefixes.insert("enrichment:feed:platform_ioc:".to_string());
            None
        }
    };

    match collect_custom_enrichments(pool, sla_config, now, &mut feeds).await {
        Ok(true) => {
            authoritative_dynamic_feed_prefixes.insert("custom_enrichment:".to_string());
        }
        Ok(false) => {}
        Err(err) => {
            tracing::warn!(error = %err, "Failed to query custom enrichment freshness state");
            failed_prefixes.insert("enrichment:feed:custom_enrichment:".to_string());
        }
    }

    if egress_jobs_enabled {
        match collect_parser_repositories(pool, sla_config, &mut feeds).await {
            Ok(true) => {
                authoritative_dynamic_feed_prefixes.insert("parser_repo:".to_string());
            }
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(error = %err, "Failed to query parser_repositories freshness state");
                failed_prefixes.insert("enrichment:feed:parser_repo:".to_string());
            }
        }
        match collect_rule_repositories(pool, sla_config, &mut feeds).await {
            Ok(true) => {
                authoritative_dynamic_feed_prefixes.insert("rule_repo:".to_string());
            }
            Ok(false) => {}
            Err(err) => {
                tracing::warn!(error = %err, "Failed to query rule_repositories freshness state");
                failed_prefixes.insert("enrichment:feed:rule_repo:".to_string());
            }
        }
    } else {
        // In airgap mode we do not run repo sync collectors; protect any
        // pre-existing repo alerts from spurious resolution while offline.
        failed_prefixes.insert("enrichment:feed:parser_repo:".to_string());
        failed_prefixes.insert("enrichment:feed:rule_repo:".to_string());
    }

    if let Err(err) = collect_mitre_catalog(pool, egress_jobs_enabled, &mut feeds).await {
        tracing::warn!(error = %err, "Failed to query mitre_sync_state");
        failed_prefixes.insert("enrichment:feed:mitre_attack".to_string());
    }

    let mut feed_last_success: BTreeMap<String, Option<DateTime<Utc>>> = BTreeMap::new();
    // Track platform IOC freshness strictly from `platform_ioc.json` +
    // `platform_feed_state.installed_at` (never merged `ioc.json`, which custom
    // IOC enrichments and IOC-list edits rewrite continuously).
    feed_last_success.insert("platform_ioc.json".to_string(), platform_ioc_last_success);
    for record in feeds.values() {
        feed_last_success.insert(
            sanitize_metric_label(&record.feed_id),
            record.last_success_at,
        );
        let eval = evaluate_feed(record, sla_config, now);
        summary.feeds_evaluated += 1;
        if let Some(event) = eval.to_health_event(MONITOR_SOURCE) {
            still_active.insert(event.dedup_key.clone());
            summary.feed_alerts_active += 1;
            if let Err(err) = health.publish(&event).await {
                tracing::warn!(
                    feed = %eval.feed_id,
                    error = %err,
                    "Failed to publish feed freshness health event"
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Credential Expiry Headroom (7d warn / 24h alert / expired)
    // -------------------------------------------------------------------------
    let targets = collect_credential_expiry_targets(pool, &mut failed_prefixes).await;
    for target in &targets {
        let eval = evaluate_credential_expiry(target, expiry_config, now);
        summary.credentials_evaluated += 1;
        if let Some(event) = eval.to_health_event(MONITOR_SOURCE) {
            still_active.insert(event.dedup_key.clone());
            summary.credential_alerts_active += 1;
            if let Err(err) = health.publish(&event).await {
                tracing::warn!(
                    credential_kind = %eval.kind,
                    credential_id = %eval.id,
                    error = %err,
                    "Failed to publish credential expiry health event"
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Consecutive-401/403 Auth Circuit Breakers
    // -------------------------------------------------------------------------
    let live_auth_resources = collect_and_prune_auth_circuit_resources(pool).await;
    let circuit_snapshots = global_auth_circuit_registry().snapshot();
    for snap in &circuit_snapshots {
        if let Some(event) = snap.to_health_event(MONITOR_SOURCE) {
            still_active.insert(event.dedup_key.clone());
            summary.open_auth_circuits += 1;
            if let Err(err) = health.publish(&event).await {
                tracing::warn!(
                    integration = %snap.integration,
                    error = %err,
                    "Failed to publish auth circuit breaker health event"
                );
            }
        }
    }

    // -------------------------------------------------------------------------
    // 4. Resolve only proven-recovered / proven-deleted alerts
    // -------------------------------------------------------------------------
    if let Some(active_rows) = active_events {
        let ctx = ResolutionContext {
            still_active: &still_active,
            failed_prefixes: &failed_prefixes,
            feed_last_success: &feed_last_success,
            authoritative_dynamic_feed_prefixes: &authoritative_dynamic_feed_prefixes,
            live_auth_resources: &live_auth_resources,
        };
        for dedup_key in compute_resolution_keys(&active_rows, &ctx) {
            match health.resolve_by_dedup_key(&dedup_key).await {
                Ok(_) => {
                    summary.resolved_alerts += 1;
                }
                Err(err) => {
                    tracing::warn!(
                        dedup_key = %dedup_key,
                        error = %err,
                        "Failed to resolve recovered freshness/credential health event"
                    );
                }
            }
        }
    }

    if summary.feed_alerts_active > 0
        || summary.credential_alerts_active > 0
        || summary.open_auth_circuits > 0
    {
        tracing::info!(
            feeds_evaluated = summary.feeds_evaluated,
            feed_alerts_active = summary.feed_alerts_active,
            credentials_evaluated = summary.credentials_evaluated,
            credential_alerts_active = summary.credential_alerts_active,
            open_auth_circuits = summary.open_auth_circuits,
            resolved_alerts = summary.resolved_alerts,
            "Freshness & credential monitor pass completed with active alerts"
        );
    }

    summary
}

fn is_protected_by_failed_prefix(dedup_key: &str, failed_prefixes: &BTreeSet<String>) -> bool {
    failed_prefixes
        .iter()
        .any(|prefix| dedup_key.starts_with(prefix.as_str()))
}

/// Return dedup keys that were previously active in PostgreSQL and are proven
/// recovered or belong to a proven deleted/disabled resource.
///
/// Cross-process invariants:
/// 1. Any key matching `failed_prefixes` is NEVER resolved on this pass.
/// 2. `credential:auth_circuit:<integration>` is NEVER resolved merely because
///    it is absent from local RAM; it is ONLY resolved when `live_auth_resources`
///    authoritatively proves the backing resource was deleted or disabled.
/// 3. `enrichment:feed:<label>:format_regression` is NEVER resolved merely
///    because local RAM lacks the regression; it is ONLY resolved when
///    authoritative PG/disk state proves `last_success_at > event.last_seen_at`
///    OR the dynamic feed was deleted/disabled.
fn compute_resolution_keys(
    active_in_db: &[ActiveMonitorEventRow],
    ctx: &ResolutionContext<'_>,
) -> Vec<String> {
    let mut to_resolve = Vec::new();
    for row in active_in_db {
        let key = &row.dedup_key;
        if ctx.still_active.contains(key) {
            continue;
        }
        if is_protected_by_failed_prefix(key, ctx.failed_prefixes) {
            continue;
        }

        // Cross-process auth circuits: resolve ONLY when PG proves backing resource
        // is deleted or disabled (owning process resolves directly on recovery).
        if let Some(integration) = key.strip_prefix("credential:auth_circuit:") {
            if ctx.live_auth_resources.is_definitely_deleted_or_disabled(integration) == Some(true)
            {
                to_resolve.push(key.clone());
            }
            continue;
        }

        // Cross-process format regressions: resolve ONLY when a strictly newer
        // successful refresh occurred after the alert OR a dynamic DB-backed feed
        // was deleted/disabled.
        if let Some(rest) = key.strip_prefix("enrichment:feed:") {
            if let Some(feed_label) = rest.strip_suffix(":format_regression") {
                // Platform IOC regressions (`platform_ioc.json` / `platform_ioc:*`)
                // MUST check strictly against `platform_ioc.json` +
                // `platform_feed_state.installed_at`, NEVER merged `ioc.json` (which
                // custom IOC enrichments and IOC-list edits rewrite continuously).
                let canonical_label = if feed_label == "platform_ioc.json"
                    || feed_label.starts_with("platform_ioc:")
                {
                    "platform_ioc.json"
                } else {
                    feed_label
                };
                if let Some(last_success) = ctx.feed_last_success.get(canonical_label) {
                    if last_success.is_some_and(|ts| ts > row.last_seen_at) {
                        to_resolve.push(key.clone());
                    }
                } else if ctx
                    .authoritative_dynamic_feed_prefixes
                    .iter()
                    .any(|p| feed_label.starts_with(p.as_str()))
                {
                    // Dynamic DB-backed feed (custom enrichment / repo) no longer
                    // exists or was disabled in PostgreSQL.
                    to_resolve.push(key.clone());
                }
                continue;
            }
        }

        // Standard DB/disk-owned freshness (`:stale`, `:failing`) and
        // `credential:expiry:*` alerts whose collector succeeded cleanly.
        to_resolve.push(key.clone());
    }
    to_resolve.sort();
    to_resolve
}

#[derive(Debug, Default)]
struct DiskPlatformFeeds {
    mmdb_mtime: Option<DateTime<Utc>>,
    mmdb_bytes: Option<u64>,
    /// Strictly from `platform_ioc.json` (never polluted by custom IOC merges into `ioc.json`).
    platform_ioc_last_updated: Option<DateTime<Utc>>,
    platform_ioc_active_entries: Option<u64>,
    /// Fallback from merged `ioc.json` when `platform_ioc.json` does not exist on disk.
    merged_ioc_last_updated: Option<DateTime<Utc>>,
    merged_ioc_active_entries: Option<u64>,
}

fn inspect_disk_platform_feeds_sync(
    dir: &std::path::Path,
    now: DateTime<Utc>,
) -> DiskPlatformFeeds {
    let mmdb_path = dir.join("ipinfo.mmdb");
    let mmdb_mtime = inspect_file_mtime(&mmdb_path);
    let mmdb_bytes = std::fs::metadata(&mmdb_path).ok().map(|m| m.len());

    // Prefer `platform_ioc.json` strictly for platform IOC freshness so frequent
    // custom IOC enrichment / IOC-list rebuilds of merged `ioc.json` never mask
    // stale ThreatFox/Tor platform feeds or falsely resolve platform regressions.
    let (platform_ioc_last_updated, platform_ioc_active_entries) =
        match inspect_json_feed_file(&dir.join("platform_ioc.json"), now) {
            Some(info) => (
                info.fetched_at.or(info.modified_at),
                Some(info.active_entries as u64),
            ),
            None => (None, None),
        };
    let (merged_ioc_last_updated, merged_ioc_active_entries) =
        match inspect_json_feed_file(&dir.join("ioc.json"), now) {
            Some(info) => (
                info.fetched_at.or(info.modified_at),
                Some(info.active_entries as u64),
            ),
            None => (None, None),
        };
    DiskPlatformFeeds {
        mmdb_mtime,
        mmdb_bytes,
        platform_ioc_last_updated,
        platform_ioc_active_entries,
        merged_ioc_last_updated,
        merged_ioc_active_entries,
    }
}

async fn inspect_disk_platform_feeds(
    feeds_dir: Option<PathBuf>,
    now: DateTime<Utc>,
) -> DiskPlatformFeeds {
    let Some(dir) = feeds_dir else {
        return DiskPlatformFeeds::default();
    };
    tokio::task::spawn_blocking(move || inspect_disk_platform_feeds_sync(&dir, now))
        .await
        .unwrap_or_default()
}

#[derive(sqlx::FromRow)]
struct PlatformFeedStateRow {
    installed_at: Option<DateTime<Utc>>,
    feeds: serde_json::Value,
    last_check_status: Option<String>,
    last_error: Option<String>,
    last_error_at: Option<DateTime<Utc>>,
}

/// Collect platform GeoIP and IOC feed freshness records and return the
/// authoritative platform-only IOC refresh timestamp (`platform_ioc.json` +
/// `platform_feed_state.installed_at`, never merged `ioc.json`).
async fn collect_platform_feeds(
    pool: &PgPool,
    egress_jobs_enabled: bool,
    now: DateTime<Utc>,
    feeds: &mut BTreeMap<String, FeedRecord>,
) -> Result<Option<DateTime<Utc>>, sqlx::Error> {
    let db_state: Option<PlatformFeedStateRow> =
        if table_exists(pool, "public.platform_feed_state").await? {
            sqlx::query_as(
                r#"
                SELECT installed_at, feeds, last_check_status, last_error, last_error_at
                FROM platform_feed_state
                LIMIT 1
                "#,
            )
            .fetch_optional(pool)
            .await?
        } else {
            None
        };

    let disk = inspect_disk_platform_feeds(resolve_enrichment_feeds_dir(None), now).await;

    let check_failed = db_state.as_ref().is_some_and(|s| {
        s.last_error
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty())
            || matches!(s.last_check_status.as_deref(), Some("failed" | "error"))
    });
    let db_last_error = db_state
        .as_ref()
        .and_then(|s| s.last_error.clone())
        .filter(|e| !e.trim().is_empty());
    let db_installed_at = db_state.as_ref().and_then(|s| s.installed_at);
    let db_last_error_at = db_state.as_ref().and_then(|s| s.last_error_at);

    // 1. GeoIP (`ipinfo.mmdb`)
    let geoip_rows = db_state
        .as_ref()
        .and_then(|s| s.feeds.get("ipinfo_lite"))
        .and_then(|v| v.get("loaded").or_else(|| v.get("active")))
        .and_then(|v| v.as_u64())
        .or_else(|| disk.mmdb_bytes.filter(|&n| n > 0));
    let geoip_last_success = max_timestamp(disk.mmdb_mtime, db_installed_at);
    if geoip_last_success.is_some() || check_failed || feeds.contains_key("ipinfo.mmdb") {
        let entry = feeds
            .entry("ipinfo.mmdb".to_string())
            .or_insert_with(|| FeedRecord::new("ipinfo.mmdb", "GeoIP (ipinfo.mmdb)", FeedKind::GeoIp));
        entry.display_name = "GeoIP (ipinfo.mmdb)".to_string();
        entry.kind = FeedKind::GeoIp;
        entry.last_success_at = max_timestamp(entry.last_success_at, geoip_last_success);
        if let Some(rows) = geoip_rows {
            entry.last_row_count = Some(entry.last_row_count.unwrap_or(0).max(rows));
        }
        if check_failed {
            entry.consecutive_failures = entry.consecutive_failures.max(1);
            if entry.last_error.is_none() {
                entry.last_error = db_last_error.clone();
            }
            if entry.first_observed_at.is_none() {
                entry.first_observed_at = db_last_error_at.or(Some(now));
            }
        }
        // Fable #7c: in air-gapped deployments (`!egress_jobs_enabled`), keep
        // Prometheus staleness gauges and format-regression alerts active, but
        // do not raise external-fetch `Stale` pages while offline imports are healthy.
        if !egress_jobs_enabled && !check_failed && entry.consecutive_failures == 0 {
            entry.pinned_current = true;
        }
    }

    // 2. Platform & Merged IOC feed (`ioc.json` / `platform_ioc.json`).
    // Fold any in-memory `platform_ioc.json` record into the canonical `ioc.json`
    // feed entry so a platform IOC format regression or failure never double-alerts.
    let db_ioc_rows = db_state.as_ref().map(|s| {
        let threatfox = s
            .feeds
            .get("threatfox")
            .and_then(|v| v.get("loaded").or_else(|| v.get("active")))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let tor = s
            .feeds
            .get("tor_exits")
            .or_else(|| s.feeds.get("tor_exit_nodes"))
            .and_then(|v| v.get("loaded").or_else(|| v.get("active")))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        threatfox.saturating_add(tor)
    });
    let platform_ioc_last_success = max_timestamp(disk.platform_ioc_last_updated, db_installed_at);
    // Prefer authoritative `platform_ioc.json` / `platform_feed_state.installed_at`;
    // fall back to merged `ioc.json` ONLY when no platform IOC artifact exists yet.
    let ioc_last_success = platform_ioc_last_success.or(disk.merged_ioc_last_updated);
    let platform_ioc_in_mem = feeds.remove("platform_ioc.json");
    let platform_ioc_last_success = max_timestamp(
        platform_ioc_last_success,
        platform_ioc_in_mem
            .as_ref()
            .and_then(|rec| rec.last_success_at),
    );
    if ioc_last_success.is_some()
        || check_failed
        || platform_ioc_in_mem.is_some()
        || feeds.contains_key("ioc.json")
    {
        let entry = feeds
            .entry("ioc.json".to_string())
            .or_insert_with(|| FeedRecord::new("ioc.json", "IOC Threat Feed (ioc.json)", FeedKind::Ioc));
        entry.display_name = "IOC Threat Feed (ioc.json)".to_string();
        entry.kind = FeedKind::Ioc;
        entry.last_success_at = max_timestamp(entry.last_success_at, ioc_last_success);
        let row_count = disk
            .platform_ioc_active_entries
            .or(db_ioc_rows)
            .or(disk.merged_ioc_active_entries);
        if let Some(rows) = row_count {
            entry.last_row_count = Some(rows);
        }
        if let Some(in_mem) = platform_ioc_in_mem {
            entry.last_success_at = max_timestamp(entry.last_success_at, in_mem.last_success_at);
            entry.consecutive_failures = entry.consecutive_failures.max(in_mem.consecutive_failures);
            if entry.format_regression.is_none() {
                entry.format_regression = in_mem.format_regression;
            }
            if entry.last_error.is_none() {
                entry.last_error = in_mem.last_error;
            }
            if entry.last_row_count.is_none() {
                entry.last_row_count = in_mem.last_row_count;
            }
            if entry.first_observed_at.is_none() {
                entry.first_observed_at = in_mem.first_observed_at;
            }
        }
        if check_failed {
            entry.consecutive_failures = entry.consecutive_failures.max(1);
            if entry.last_error.is_none() {
                entry.last_error = db_last_error;
            }
            if entry.first_observed_at.is_none() {
                entry.first_observed_at = db_last_error_at.or(Some(now));
            }
        }
        if !egress_jobs_enabled && !check_failed && entry.consecutive_failures == 0 {
            entry.pinned_current = true;
        }
    }

    Ok(platform_ioc_last_success)
}

#[cfg(feature = "enterprise")]
#[derive(sqlx::FromRow)]
struct CustomEnrichmentFreshnessRow {
    id: Uuid,
    name: String,
    config: Option<serde_json::Value>,
    last_run_at: Option<DateTime<Utc>>,
    last_run_status: Option<String>,
    last_error: Option<String>,
    created_at: Option<DateTime<Utc>>,
    last_success_at: Option<DateTime<Utc>>,
    last_rows: Option<i64>,
    consecutive_failures: i32,
}

#[cfg(feature = "enterprise")]
async fn collect_custom_enrichments(
    pool: &PgPool,
    sla_config: &FeedSlaConfig,
    now: DateTime<Utc>,
    feeds: &mut BTreeMap<String, FeedRecord>,
) -> Result<bool, sqlx::Error> {
    if !table_exists(pool, "public.custom_enrichments").await?
        || !table_exists(pool, "public.custom_enrichment_runs").await?
    {
        return Ok(false);
    }

    let rows: Vec<CustomEnrichmentFreshnessRow> =
        sqlx::query_as(CUSTOM_ENRICHMENT_FRESHNESS_SQL)
            .fetch_all(pool)
            .await?;

    let mut live_ids = BTreeSet::new();
    for row in rows {
        let feed_id = format!("custom_enrichment:{}", row.id);
        live_ids.insert(feed_id.clone());
        let entry = feeds
            .entry(feed_id.clone())
            .or_insert_with(|| FeedRecord::new(&feed_id, &row.name, FeedKind::CustomEnrichment));
        entry.display_name = row.name;
        entry.kind = FeedKind::CustomEnrichment;
        entry.enabled = true;

        let db_success = row.last_success_at.or_else(|| {
            (row.last_run_status.as_deref() == Some("success")).then_some(row.last_run_at)?
        });
        entry.last_success_at = max_timestamp(entry.last_success_at, db_success);
        if entry.first_observed_at.is_none() {
            entry.first_observed_at = row.created_at;
        }
        let schedule_anchor = entry.last_success_at.or(entry.first_observed_at).unwrap_or(now);
        entry.sla_override_secs = row.config.as_ref().and_then(|cfg| {
            extract_custom_enrichment_sla_override(
                cfg,
                sla_config.custom_enrichment_sla_secs,
                schedule_anchor,
            )
        });
        if let Some(rows) = row.last_rows.filter(|&n| n >= 0) {
            entry.last_row_count = Some(rows as u64);
        }
        let db_failures = row.consecutive_failures.max(0) as u32;
        entry.consecutive_failures = entry.consecutive_failures.max(db_failures);
        if entry.last_error.is_none() {
            entry.last_error = row.last_error.filter(|e| !e.trim().is_empty());
        }
    }
    // Prune deleted/disabled custom enrichments from both the pass map and the
    // process-wide tracker so deleted enrichments never alert forever until restart.
    feeds.retain(|k, _| !k.starts_with("custom_enrichment:") || live_ids.contains(k));
    global_feed_freshness_tracker().remove_stale_with_prefix("custom_enrichment:", &live_ids);
    Ok(true)
}

#[cfg(not(feature = "enterprise"))]
async fn collect_custom_enrichments(
    _pool: &PgPool,
    _sla_config: &FeedSlaConfig,
    _now: DateTime<Utc>,
    _feeds: &mut BTreeMap<String, FeedRecord>,
) -> Result<bool, sqlx::Error> {
    Ok(false)
}

#[derive(sqlx::FromRow)]
struct RepoFreshnessRow {
    id: Uuid,
    name: String,
    sync_interval_hours: Option<i32>,
    last_synced_at: Option<DateTime<Utc>>,
    last_sync_status: Option<String>,
    last_sync_error: Option<String>,
    item_count: Option<i32>,
    created_at: Option<DateTime<Utc>>,
}

async fn collect_parser_repositories(
    pool: &PgPool,
    sla_config: &FeedSlaConfig,
    feeds: &mut BTreeMap<String, FeedRecord>,
) -> Result<bool, sqlx::Error> {
    if !table_exists(pool, "public.parser_repositories").await? {
        return Ok(false);
    }
    let rows: Vec<RepoFreshnessRow> = sqlx::query_as(
        r#"
        SELECT id, name, sync_interval_hours, last_synced_at,
               last_sync_status, last_sync_error,
               parser_count AS item_count, created_at
        FROM parser_repositories
        WHERE enabled = TRUE AND auto_sync_enabled = TRUE
        "#,
    )
    .fetch_all(pool)
    .await?;
    merge_repo_rows("parser_repo", FeedKind::ParserRepo, rows, sla_config, feeds);
    Ok(true)
}

async fn collect_rule_repositories(
    pool: &PgPool,
    sla_config: &FeedSlaConfig,
    feeds: &mut BTreeMap<String, FeedRecord>,
) -> Result<bool, sqlx::Error> {
    if !table_exists(pool, "public.rule_repositories").await? {
        return Ok(false);
    }
    let rows: Vec<RepoFreshnessRow> = sqlx::query_as(
        r#"
        SELECT id, name, sync_interval_hours, last_synced_at,
               last_sync_status, last_sync_error,
               rule_count AS item_count, created_at
        FROM rule_repositories
        WHERE enabled = TRUE AND auto_sync_enabled = TRUE
        "#,
    )
    .fetch_all(pool)
    .await?;
    merge_repo_rows("rule_repo", FeedKind::RuleRepo, rows, sla_config, feeds);
    Ok(true)
}

fn merge_repo_rows(
    prefix: &str,
    kind: FeedKind,
    rows: Vec<RepoFreshnessRow>,
    sla_config: &FeedSlaConfig,
    feeds: &mut BTreeMap<String, FeedRecord>,
) {
    let key_prefix = format!("{prefix}:");
    let mut live_ids = BTreeSet::new();
    for row in rows {
        let feed_id = format!("{prefix}:{}", row.id);
        live_ids.insert(feed_id.clone());
        let interval_secs = (row.sync_interval_hours.unwrap_or(24).max(1) as u64).saturating_mul(3600);
        let sla_override = interval_secs.saturating_mul(2).max(sla_config.repo_sla_secs);

        let entry = feeds
            .entry(feed_id.clone())
            .or_insert_with(|| FeedRecord::new(&feed_id, &row.name, kind));
        entry.display_name = row.name;
        entry.kind = kind;
        entry.enabled = true;
        entry.sla_override_secs = Some(sla_override);
        entry.last_success_at = max_timestamp(entry.last_success_at, row.last_synced_at);
        if entry.first_observed_at.is_none() {
            entry.first_observed_at = row.created_at;
        }
        if let Some(count) = row.item_count.filter(|&c| c >= 0) {
            entry.last_row_count = Some(count as u64);
        }
        if row.last_sync_status.as_deref() == Some("failed") {
            entry.consecutive_failures = entry.consecutive_failures.max(1);
            entry.last_error = row.last_sync_error.filter(|e| !e.trim().is_empty());
        } else if row.last_sync_status.as_deref() == Some("success") {
            entry.consecutive_failures = 0;
            entry.last_error = None;
        }
    }
    feeds.retain(|k, _| !k.starts_with(&key_prefix) || live_ids.contains(k));
    global_feed_freshness_tracker().remove_stale_with_prefix(&key_prefix, &live_ids);
}

/// Collect authoritative PostgreSQL liveness sets for every resource type that
/// can open a `credential:auth_circuit:*` alert, and prune local RAM entries
/// for deleted/disabled integrations.
///
/// Fail-safe: any table check or query error leaves that resource's `Option` as
/// `None` so neither local RAM nor cross-process PG alerts are pruned on error.
async fn collect_and_prune_auth_circuit_resources(pool: &PgPool) -> LiveAuthCircuitResources {
    let registry = global_auth_circuit_registry();
    let mut live = LiveAuthCircuitResources::default();

    if let Ok(true) = table_exists(pool, "public.webhooks").await {
        if let Ok(ids) =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM webhooks WHERE enabled = TRUE")
                .fetch_all(pool)
                .await
        {
            let set: BTreeSet<String> = ids.into_iter().map(|id| format!("webhook:{id}")).collect();
            registry.remove_stale_with_prefix("webhook:", &set);
            live.webhooks = Some(set);
        }
    }

    #[cfg(feature = "enterprise")]
    if let Ok(true) = table_exists(pool, "public.custom_enrichments").await {
        if let Ok(ids) = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM custom_enrichments WHERE enabled = TRUE AND enrichment_type = 'data'",
        )
        .fetch_all(pool)
        .await
        {
            let set: BTreeSet<String> = ids
                .into_iter()
                .map(|id| format!("custom_enrichment:{id}"))
                .collect();
            registry.remove_stale_with_prefix("custom_enrichment:", &set);
            live.custom_enrichments = Some(set);
        }
    }

    #[cfg(feature = "enterprise")]
    if let Ok(true) = table_exists(pool, "public.integration_instances").await {
        if let Ok(ids) = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM integration_instances WHERE enabled = TRUE",
        )
        .fetch_all(pool)
        .await
        {
            let set: BTreeSet<String> = ids
                .into_iter()
                .map(|id| format!("collector:{id}"))
                .collect();
            registry.remove_stale_with_prefix("collector:", &set);
            live.collectors = Some(set);
        }
    }

    if let Ok(true) = table_exists(pool, "public.provider_credentials").await {
        if let Ok(providers) = sqlx::query_scalar::<_, String>(
            "SELECT provider FROM provider_credentials WHERE enabled = TRUE",
        )
        .fetch_all(pool)
        .await
        {
            let parent_set: BTreeSet<String> = providers
                .into_iter()
                .map(|p| format!("ai_provider:{}", p.to_ascii_lowercase()))
                .collect();
            // Keep both provider-wide `ai_provider:<p>` and model-scoped
            // `ai_provider:<p>:model:<m>` entries for enabled providers.
            let mut ram_live = parent_set.clone();
            for snap in registry.snapshot() {
                if let Some(rest) = snap.integration.strip_prefix("ai_provider:") {
                    let provider = rest.split(':').next().unwrap_or(rest);
                    if parent_set.contains(&format!("ai_provider:{provider}")) {
                        ram_live.insert(snap.integration);
                    }
                }
            }
            registry.remove_stale_with_prefix("ai_provider:", &ram_live);
            live.ai_providers = Some(parent_set);
        }
    }

    if let Ok(true) = table_exists(pool, "public.connector_feeds").await {
        if let Ok(ids) =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM connector_feeds WHERE enabled = TRUE")
                .fetch_all(pool)
                .await
        {
            let set: BTreeSet<String> = ids
                .into_iter()
                .map(|id| format!("connector:{id}"))
                .collect();
            registry.remove_stale_with_prefix("connector:", &set);
            live.connectors = Some(set);
        }
    }

    if let Ok(true) = table_exists(pool, "public.source_configurations").await {
        // Match `CloudPullSupervisor::list_deployed`: a source runs whenever `deployed = TRUE`
        // regardless of the legacy `enabled` flag, so never prune active auth-circuit alerts
        // for a running deployed source.
        if let Ok(ids) =
            sqlx::query_scalar::<_, Uuid>("SELECT id FROM source_configurations WHERE deployed = TRUE")
                .fetch_all(pool)
                .await
        {
            let set: BTreeSet<String> = ids
                .into_iter()
                .map(|id| format!("cloud_pull:{id}"))
                .collect();
            live.cloud_pulls = Some(set);
        }
    }

    #[cfg(feature = "enterprise")]
    if let Ok(true) = table_exists(pool, "public.soar_connections").await {
        if let Ok(ids) = sqlx::query_scalar::<_, Uuid>("SELECT id FROM soar_connections")
            .fetch_all(pool)
            .await
        {
            let parent_set: BTreeSet<String> =
                ids.into_iter().map(|id| format!("soar:{id}")).collect();
            // Keep all action-scoped `soar:<id>:<action>` entries whose parent
            // connection still exists.
            let mut ram_live = parent_set.clone();
            for snap in registry.snapshot() {
                if let Some(rest) = snap.integration.strip_prefix("soar:") {
                    let conn_id = rest.split(':').next().unwrap_or(rest);
                    if parent_set.contains(&format!("soar:{conn_id}")) {
                        ram_live.insert(snap.integration);
                    }
                }
            }
            registry.remove_stale_with_prefix("soar:", &ram_live);
            live.soar_connections = Some(parent_set);
        }
    }

    live
}

#[derive(sqlx::FromRow)]
struct MitreSyncStateRow {
    status: String,
    tactic_count: Option<i32>,
    technique_count: Option<i32>,
    last_success_at: Option<DateTime<Utc>>,
    last_error: Option<String>,
    consecutive_failures: i32,
    updated_at: DateTime<Utc>,
}

async fn collect_mitre_catalog(
    pool: &PgPool,
    egress_jobs_enabled: bool,
    feeds: &mut BTreeMap<String, FeedRecord>,
) -> Result<(), sqlx::Error> {
    if !table_exists(pool, "public.mitre_sync_state").await? {
        return Ok(());
    }
    let row: Option<MitreSyncStateRow> = sqlx::query_as(
        r#"
        SELECT status, tactic_count, technique_count, last_success_at,
               last_error, consecutive_failures, updated_at
        FROM mitre_sync_state
        LIMIT 1
        "#,
    )
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(());
    };

    // In air-gapped installs where online MITRE sync is disabled and has never
    // run, do not emit false staleness alerts.
    if !egress_jobs_enabled && row.status == "idle" && row.consecutive_failures == 0 {
        return Ok(());
    }

    let total_items = row
        .technique_count
        .unwrap_or(0)
        .max(0)
        .saturating_add(row.tactic_count.unwrap_or(0).max(0)) as u64;
    let consecutive_failures = row.consecutive_failures.max(0) as u32;
    let pinned_current =
        row.status == "succeeded" && consecutive_failures == 0 && row.technique_count.unwrap_or(0) > 0;

    let entry = feeds
        .entry("mitre_attack".to_string())
        .or_insert_with(|| FeedRecord::new("mitre_attack", "MITRE ATT&CK Catalog", FeedKind::MitreCatalog));
    entry.display_name = "MITRE ATT&CK Catalog".to_string();
    entry.kind = FeedKind::MitreCatalog;
    entry.enabled = true;
    entry.last_success_at = max_timestamp(entry.last_success_at, row.last_success_at);
    entry.last_row_count = Some(total_items);
    entry.consecutive_failures = consecutive_failures;
    entry.last_error = row.last_error.filter(|e| !e.trim().is_empty());
    entry.pinned_current = pinned_current;
    if entry.first_observed_at.is_none() {
        entry.first_observed_at = Some(row.updated_at);
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct CloudCredExpiryRow {
    id: Uuid,
    name: String,
    provider: String,
    created_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct NamedExpiryRow {
    id: Uuid,
    name: String,
    created_at: Option<DateTime<Utc>>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(sqlx::FromRow)]
struct ProviderCredRow {
    provider: String,
    display_name: String,
    config: Option<serde_json::Value>,
    created_at: Option<DateTime<Utc>>,
    updated_at: Option<DateTime<Utc>>,
}

async fn collect_credential_expiry_targets(
    pool: &PgPool,
    failed_prefixes: &mut BTreeSet<String>,
) -> Vec<CredentialExpiryTarget> {
    let mut targets = Vec::new();

    // 1. Cloud / connector / enrichment credentials
    match table_exists(pool, "public.cloud_credentials").await {
        Ok(true) => match sqlx::query_as::<_, CloudCredExpiryRow>(
            "SELECT id, name, provider, created_at, expires_at FROM cloud_credentials WHERE expires_at IS NOT NULL",
        )
        .fetch_all(pool)
        .await
        {
            Ok(rows) => {
                for row in rows {
                    targets.push(CredentialExpiryTarget {
                        kind: "cloud_credential".to_string(),
                        id: row.id.to_string(),
                        display_name: row.name,
                        provider: Some(row.provider),
                        created_at: row.created_at,
                        expires_at: row.expires_at,
                    });
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to query cloud_credentials expiry state");
                failed_prefixes.insert("credential:expiry:cloud_credential:".to_string());
            }
        },
        Ok(false) => {}
        Err(err) => {
            tracing::warn!(error = %err, "Failed checking public.cloud_credentials existence");
            failed_prefixes.insert("credential:expiry:cloud_credential:".to_string());
        }
    }

    // 2. Active API keys with an expiry deadline
    match table_exists(pool, "public.api_keys").await {
        Ok(true) => match sqlx::query_as::<_, NamedExpiryRow>(
            "SELECT id, name, created_at, expires_at FROM api_keys WHERE enabled = TRUE AND expires_at IS NOT NULL",
        )
        .fetch_all(pool)
        .await
        {
            Ok(rows) => {
                for row in rows {
                    targets.push(CredentialExpiryTarget {
                        kind: "api_key".to_string(),
                        id: row.id.to_string(),
                        display_name: row.name,
                        provider: None,
                        created_at: row.created_at,
                        expires_at: row.expires_at,
                    });
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to query api_keys expiry state");
                failed_prefixes.insert("credential:expiry:api_key:".to_string());
            }
        },
        Ok(false) => {}
        Err(err) => {
            tracing::warn!(error = %err, "Failed checking public.api_keys existence");
            failed_prefixes.insert("credential:expiry:api_key:".to_string());
        }
    }

    // 3. Enterprise Agent Lane bearer tokens (unrevoked, not yet expired/dropped)
    #[cfg(feature = "enterprise")]
    match table_exists(pool, "public.agentlane_tokens").await {
        Ok(true) => match sqlx::query_as::<_, NamedExpiryRow>(
            "SELECT id, name, created_at, expires_at FROM agentlane_tokens WHERE revoked_at IS NULL AND expired_at IS NULL",
        )
        .fetch_all(pool)
        .await
        {
            Ok(rows) => {
                for row in rows {
                    targets.push(CredentialExpiryTarget {
                        kind: "agentlane_token".to_string(),
                        id: row.id.to_string(),
                        display_name: row.name,
                        provider: Some("agentlane".to_string()),
                        created_at: row.created_at,
                        expires_at: row.expires_at,
                    });
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to query agentlane_tokens expiry state");
                failed_prefixes.insert("credential:expiry:agentlane_token:".to_string());
            }
        },
        Ok(false) => {}
        Err(err) => {
            tracing::warn!(error = %err, "Failed checking public.agentlane_tokens existence");
            failed_prefixes.insert("credential:expiry:agentlane_token:".to_string());
        }
    }

    // 4. Active Vector native mTLS client certificates (`not_before` anchors lifetime)
    match table_exists(pool, "public.vector_native_client_certs").await {
        Ok(true) => match sqlx::query_as::<_, NamedExpiryRow>(
            "SELECT id, name, not_before AS created_at, expires_at FROM vector_native_client_certs WHERE status = 'active'",
        )
        .fetch_all(pool)
        .await
        {
            Ok(rows) => {
                for row in rows {
                    targets.push(CredentialExpiryTarget {
                        kind: "mtls_client_cert".to_string(),
                        id: row.id.to_string(),
                        display_name: row.name,
                        provider: Some("vector_native_mtls".to_string()),
                        created_at: row.created_at,
                        expires_at: row.expires_at,
                    });
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to query vector_native_client_certs expiry state");
                failed_prefixes.insert("credential:expiry:mtls_client_cert:".to_string());
            }
        },
        Ok(false) => {}
        Err(err) => {
            tracing::warn!(error = %err, "Failed checking public.vector_native_client_certs existence");
            failed_prefixes.insert("credential:expiry:mtls_client_cert:".to_string());
        }
    }

    // 5. Enabled AI provider credentials with optional expiry metadata in `config` JSON
    match table_exists(pool, "public.provider_credentials").await {
        Ok(true) => match sqlx::query_as::<_, ProviderCredRow>(
            "SELECT provider, display_name, config, created_at, updated_at FROM provider_credentials WHERE enabled = TRUE",
        )
        .fetch_all(pool)
        .await
        {
            Ok(rows) => {
                for row in rows {
                    if let Some(expires_at) = row.config.as_ref().and_then(extract_config_expires_at)
                    {
                        targets.push(CredentialExpiryTarget {
                            kind: "ai_provider".to_string(),
                            id: row.provider.clone(),
                            display_name: row.display_name,
                            provider: Some(row.provider),
                            created_at: row.updated_at.or(row.created_at),
                            expires_at: Some(expires_at),
                        });
                    }
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "Failed to query provider_credentials expiry state");
                failed_prefixes.insert("credential:expiry:ai_provider:".to_string());
            }
        },
        Ok(false) => {}
        Err(err) => {
            tracing::warn!(error = %err, "Failed checking public.provider_credentials existence");
            failed_prefixes.insert("credential:expiry:ai_provider:".to_string());
        }
    }

    targets
}

/// Extract an optional credential expiry timestamp from a non-secret provider
/// `config` JSON object (`expires_at`, `credential_expires_at`, `oauth_expires_at`,
/// or `token_expires_at` as RFC3339 string or Unix epoch seconds).
pub(crate) fn extract_config_expires_at(config: &serde_json::Value) -> Option<DateTime<Utc>> {
    let obj = config.as_object()?;
    for key in [
        "expires_at",
        "credential_expires_at",
        "oauth_expires_at",
        "token_expires_at",
    ] {
        let Some(val) = obj.get(key) else {
            continue;
        };
        if let Some(raw) = val.as_str() {
            if let Ok(dt) = DateTime::parse_from_rfc3339(raw.trim()) {
                return Some(dt.with_timezone(&Utc));
            }
        } else if let Some(ts) = val.as_i64() {
            if let Some(dt) = DateTime::<Utc>::from_timestamp(ts, 0) {
                return Some(dt);
            }
        }
    }
    None
}

/// Extract an optional per-enrichment SLA override from `custom_enrichments.config`:
/// 1. Explicit `sla_secs` override (clamped to `>= 60s`), if configured.
/// 2. First scheduled run **after `schedule_anchor`** (`last_success_at` or
///    `first_observed_at`) derived from `refresh_schedule` cron expression:
///    `effective_sla = (next_run - schedule_anchor) + default_sla_secs`.
///    This alerts only once the next scheduled run is overdue by `default_sla_secs`,
///    cleanly handling business-hours (`0 9-17 * * 1-5` over weekends), weekly,
///    monthly, and arbitrary crons without false alerts.
/// 3. Legacy `refresh_interval_hours` / `interval_hours` fallback
///    (`max(default_sla_secs, 2 * hours)`).
#[cfg(any(feature = "enterprise", test))]
fn extract_custom_enrichment_sla_override(
    config: &serde_json::Value,
    default_sla_secs: u64,
    schedule_anchor: DateTime<Utc>,
) -> Option<u64> {
    let obj = config.as_object()?;
    if let Some(sla) = obj.get("sla_secs").and_then(|v| v.as_u64()) {
        return Some(sla.max(60));
    }
    if let Some(schedule_str) = obj
        .get("refresh_schedule")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(gap_to_next_run_secs) = cron_next_run_gap_secs(schedule_str, schedule_anchor) {
            return Some(gap_to_next_run_secs.saturating_add(default_sla_secs));
        }
    }
    if let Some(hours) = obj
        .get("refresh_interval_hours")
        .or_else(|| obj.get("interval_hours"))
        .and_then(|v| v.as_u64())
    {
        let derived = hours.max(1).saturating_mul(3600).saturating_mul(2);
        return Some(default_sla_secs.max(derived));
    }
    None
}

/// Compute the wait (in seconds) from `anchor` (typically `last_success_at`) until
/// the very next scheduled execution of a 5-field or 6-field cron expression.
#[cfg(any(feature = "enterprise", test))]
fn cron_next_run_gap_secs(expression: &str, anchor: DateTime<Utc>) -> Option<u64> {
    use std::str::FromStr;

    let normalized = nanosiem_core::scheduler::normalize_cron(expression);
    let schedule = cron::Schedule::from_str(&normalized).ok()?;
    let next_run = schedule.after(&anchor).next()?;
    let gap_secs = next_run.signed_duration_since(anchor).num_seconds();
    (gap_secs > 0).then_some(gap_secs as u64)
}

fn max_timestamp(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

/// Process-wide concurrency and queue bounds for detached per-source health
/// alert webhook deliveries (NAN-6187 P1-1 / P1-2).
static HEALTH_ALERT_DELIVERY_CONCURRENCY: once_cell::sync::Lazy<std::sync::Arc<tokio::sync::Semaphore>> =
    once_cell::sync::Lazy::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)));
static HEALTH_ALERT_DELIVERY_QUEUE: once_cell::sync::Lazy<std::sync::Arc<tokio::sync::Semaphore>> =
    once_cell::sync::Lazy::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(64)));

/// Per-delivery timeout covering `WebhookService::deliver`'s worst-case 3 attempts
/// + exponential backoff (~31.5s) so retries are never cancelled mid-flight and
/// delivery logs + auth circuit breakers always update cleanly (NAN-6187 P1-1).
const HEALTH_ALERT_WEBHOOK_TIMEOUT_SECS: u64 = 45;
/// Timeout for telemetry reads inside a single health-alert detection pass (NAN-6187 P1-2).
const HEALTH_ALERT_TELEMETRY_TIMEOUT_SECS: u64 = 20;
/// Outer deadline for one health-alert detection pass (two 20s reads + headroom; NAN-6187 P3).
const HEALTH_ALERT_PASS_TIMEOUT_SECS: u64 = 45;

/// Build a normalized `"resolved"` webhook payload for a per-source health alert
/// episode (normal recovery OR orphan cleanup on pause/undeploy/toggle-off; NAN-6187 P1-3/P3).
#[allow(clippy::too_many_arguments)]
fn build_resolved_health_alert_payload(
    source_id: Uuid,
    source_name: &str,
    kind: nanosiem_core::log_sources::health_alerts::LogSourceHealthAlertKind,
    incident_id: Uuid,
    base_url: Option<&str>,
    now: DateTime<Utc>,
) -> (String, nanosiem_core::webhooks::WebhookPayload) {
    use nanosiem_core::webhooks::{WebhookPayload, WebhookService};

    let lsrc_typeid = nanosiem_core::typeid::encode(
        nanosiem_core::typeid::log_source::PREFIX,
        &source_id,
    );
    let link_path = format!("ingestion/log-sources/{lsrc_typeid}");
    let event_type = format!("log_source_health.{}.resolved", kind.as_str());
    let title = kind.resolved_title(source_name);
    let summary = kind.resolved_message(source_name);
    let payload = WebhookPayload {
        event_type: event_type.clone(),
        kind: Some(nanosiem_core::system_health::SYSTEM_HEALTH_EVENT_TYPE.to_string()),
        alert_id: None,
        rule_id: None,
        rule_name: Some(title),
        severity: Some("informational".to_string()),
        entity: Some(source_name.to_string()),
        link_url: WebhookService::ui_link_public(base_url, &link_path),
        matched_event_count: None,
        matched_events: None,
        created_at: now,
        health_event_id: Some(incident_id),
        health_status: Some("resolved".to_string()),
        health_category: Some("log_source".to_string()),
        health_resource_type: Some("log_source".to_string()),
        health_resource_id: Some(lsrc_typeid.clone()),
        health_summary: Some(summary.clone()),
        health_diagnostic_context: Some(serde_json::json!({
            "log_source_id": lsrc_typeid,
            "log_source_name": source_name,
            "alert_kind": kind.as_str(),
            "status": "resolved",
        })),
        health_remediation: None,
        idempotency_key: Some(format!("log_source_health:{incident_id}:resolved")),
        summary: Some(summary),
        details: None,
    };
    (event_type, payload)
}

/// Spawn a bounded detached webhook delivery for one per-source health alert
/// (trigger or recovery). On trigger delivery failure (`!res.success`, error, or
/// timeout), rewinds the cooldown to a 5-minute retry backoff so transient
/// receiver outages retry promptly without holding a 60m dead cooldown (NAN-6187 P1-1).
#[allow(clippy::too_many_arguments)]
fn spawn_detached_channel_delivery(
    pool: PgPool,
    webhook_service: nanosiem_core::webhooks::WebhookService,
    source_id: Uuid,
    kind: nanosiem_core::log_sources::health_alerts::LogSourceHealthAlertKind,
    channel_id: Uuid,
    payload: nanosiem_core::webhooks::WebhookPayload,
    event_type: String,
    is_trigger: bool,
) {
    use nanosiem_core::log_sources::health_alerts::{
        LogSourceHealthAlertRepository, DEFAULT_ALERT_COOLDOWN_MINUTES,
        FAILED_DELIVERY_RETRY_BACKOFF_MINUTES,
    };

    let Ok(queue_permit) = HEALTH_ALERT_DELIVERY_QUEUE.clone().try_acquire_owned() else {
        tracing::warn!(
            log_source_id = %source_id,
            channel_id = %channel_id,
            kind = %kind.as_str(),
            "Detached log source health alert delivery queue full; deferring retry"
        );
        if is_trigger {
            tokio::spawn(async move {
                let repo = LogSourceHealthAlertRepository::new(pool);
                let _ = repo
                    .backoff_alert_cooldown(
                        source_id,
                        kind,
                        Utc::now(),
                        DEFAULT_ALERT_COOLDOWN_MINUTES,
                        FAILED_DELIVERY_RETRY_BACKOFF_MINUTES,
                    )
                    .await;
            });
        }
        return;
    };

    tokio::spawn(async move {
        let _queue_guard = queue_permit;
        let Ok(_conc_permit) = HEALTH_ALERT_DELIVERY_CONCURRENCY.clone().acquire_owned().await
        else {
            return;
        };

        let failed_reason = match tokio::time::timeout(
            Duration::from_secs(HEALTH_ALERT_WEBHOOK_TIMEOUT_SECS),
            webhook_service.deliver_to_channel(channel_id, &payload, &event_type),
        )
        .await
        {
            Ok(Ok(result)) if result.success => None,
            Ok(Ok(result)) => Some(
                result
                    .error
                    .unwrap_or_else(|| format!("HTTP {:?}", result.status_code)),
            ),
            Ok(Err(err)) => Some(err),
            Err(_) => Some(format!(
                "timed out after {HEALTH_ALERT_WEBHOOK_TIMEOUT_SECS}s"
            )),
        };

        if let Some(reason) = failed_reason {
            tracing::warn!(
                log_source_id = %source_id,
                channel_id = %channel_id,
                kind = %kind.as_str(),
                is_trigger,
                error = %reason,
                "Log source health alert channel delivery failed"
            );
            if is_trigger {
                let repo = LogSourceHealthAlertRepository::new(pool);
                if let Err(err) = repo
                    .backoff_alert_cooldown(
                        source_id,
                        kind,
                        Utc::now(),
                        DEFAULT_ALERT_COOLDOWN_MINUTES,
                        FAILED_DELIVERY_RETRY_BACKOFF_MINUTES,
                    )
                    .await
                {
                    tracing::warn!(
                        log_source_id = %source_id,
                        kind = %kind.as_str(),
                        error = %err,
                        "Failed to apply retry backoff after channel delivery failure"
                    );
                }
            }
        } else if is_trigger {
            // NAN-6187 P2-1: ONLY record delivery confirmation after `result.success == true`
            // so retries continue past 60m during extended outages and recovery never emits
            // a phantom "resolved" event when the trigger never delivered.
            let repo = LogSourceHealthAlertRepository::new(pool);
            if let Err(err) = repo.mark_alert_delivered(source_id, kind).await {
                tracing::warn!(
                    log_source_id = %source_id,
                    kind = %kind.as_str(),
                    error = %err,
                    "Failed to record successful health alert delivery timestamp"
                );
            }
        }
    });
}

/// Evaluate per-source health alert rules (`log_source_health_alerts`, NAN-6187)
/// on the leader node:
/// - Honors global `feed_monitoring_enabled` (P1-3).
/// - Uses `health_issue_tracker` episodes (`notify_issue_once_for_tenant` +
///   `resolve_issue`) so alerts fire once per outage episode (never hourly forever)
///   and send matching `health_event_id` + `resolved` events for PagerDuty
///   auto-resolution (P1-3, P2-9).
/// - Runs webhook deliveries detached with bounded concurrency and 45s timeout
///   so slow receivers never stall the freshness monitor loop (P1-1, P1-2).
pub(crate) async fn run_log_source_health_alert_pass(
    pool: &PgPool,
    dual_pool: &nanosiem_core::db::DualPool,
    nano_ocsf: Option<&std::sync::Arc<nanosiem_search::NanoOcsfBackend>>,
    log_source_service: &nanosiem_parsers::log_sources::LogSourceService,
    enclave_tenant_id: Option<&str>,
    now: DateTime<Utc>,
) -> usize {
    use std::collections::{HashMap, HashSet};

    use nanosiem_core::auth::ScopeSet;
    use nanosiem_core::health::repository::HealthNotification;
    use nanosiem_core::health::{HealthIssue, HealthRepository};
    use nanosiem_core::log_sources::cadence::effective_stale_threshold_minutes;
    use nanosiem_core::log_sources::health_alerts::{
        decide_episode_resolution, episode_incident_id, episode_was_delivered,
        evaluate_active_health_conditions, EpisodeResolutionDecision, LogSourceHealthAlertKind,
        LogSourceHealthAlertRepository, DEFAULT_ALERT_COOLDOWN_MINUTES, HEALTH_ALERT_ISSUE_TYPE,
        RECENT_PARSE_WINDOW_HOURS,
    };
    use nanosiem_core::log_sources::health_series::{
        collect_hourly_series, evaluate_source_volume_health, hour_floor, read_hours,
        source_route_keys, HealthPolicy, HealthSeriesReader, ParseRateSample, SmartHealthContext,
        SourceHistoricalSummary, DEFAULT_SERIES_HOURS,
    };
    use nanosiem_core::webhooks::{WebhookPayload, WebhookRepository, WebhookService};

    let health_repo = HealthRepository::new(pool.clone());
    // NAN-6187 P1-3: honor the global feed monitoring kill switch.
    if !health_repo.is_feed_monitoring_enabled().await.unwrap_or(true) {
        return 0;
    }

    let alert_repo = LogSourceHealthAlertRepository::new(pool.clone());
    let enabled_rules = match alert_repo.list_enabled().await {
        Ok(rules) => rules,
        Err(err) => {
            tracing::warn!(error = %err, "Failed to load enabled log_source_health_alerts");
            return 0;
        }
    };

    // Load open per-source health alert episodes once so we can deduplicate active
    // triggers, send PagerDuty resolutions on recovery, and close orphaned episodes.
    let active_episodes: HashMap<String, HealthIssue> = match health_repo.list_active_issues().await {
        Ok(issues) => issues
            .into_iter()
            .filter(|i| i.issue_type == HEALTH_ALERT_ISSUE_TYPE)
            .map(|i| (i.issue_key.clone(), i))
            .collect(),
        Err(err) => {
            tracing::warn!(error = %err, "Failed to load active health_issue_tracker episodes; skipping alert pass");
            return 0;
        }
    };

    if enabled_rules.is_empty() && active_episodes.is_empty() {
        return 0;
    }

    let all_sources = match log_source_service.list(None).await {
        Ok(sources) => sources,
        Err(err) => {
            tracing::warn!(error = %err, "Failed to list log sources for health alert evaluation");
            return 0;
        }
    };
    let source_by_id: HashMap<Uuid, nanosiem_parsers::log_sources::LogSource> =
        all_sources.into_iter().map(|s| (s.id, s)).collect();

    let mut evaluated_keys: HashSet<String> = HashSet::new();
    let mut target_sources = Vec::with_capacity(enabled_rules.len());
    for rule in &enabled_rules {
        if let Some(src) = source_by_id.get(&rule.log_source_id) {
            if src.kind != "enrichment" && src.deployed && src.enabled {
                target_sources.push(src.clone());
            }
        }
    }

    // Fetch 7-day hourly counts + recent parse samples in a single bounded pass.
    // Fail safe on any store outage/timeout so transient read errors never spam or
    // spuriously resolve active alerts.
    let (
        counts,
        data_start,
        parse_rates_24h,
        recent_parse_samples,
        parse_telemetry_ok,
        historical_by_key,
        history_bounded_to_7d,
    ) = if target_sources.is_empty() {
        (
            Vec::new(),
            hour_floor(now),
            HashMap::new(),
            HashMap::new(),
            true,
            HashMap::new(),
            nano_ocsf.is_none(),
        )
    } else {
        let mut keys: Vec<String> = target_sources.iter().flat_map(source_route_keys).collect();
        keys.sort();
        keys.dedup();
        let hours = read_hours(DEFAULT_SERIES_HOURS);
        let scope = ScopeSet::unrestricted();
        let read_timeout = Duration::from_secs(HEALTH_ALERT_TELEMETRY_TIMEOUT_SECS);

        if let Some(nano) = nano_ocsf {
            let scoped_nano = nano.for_tenant(enclave_tenant_id.map(str::to_string));
            let counts_res = tokio::time::timeout(
                read_timeout,
                scoped_nano.hourly_source_counts(Some(keys), hours, now, &scope),
            )
            .await;
            let (counts, data_start) = match counts_res {
                Ok(Ok(res)) => res,
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "NanoStore hourly_source_counts failed; skipping source health alert pass");
                    return 0;
                }
                Err(_) => {
                    tracing::warn!("NanoStore hourly_source_counts timed out; skipping source health alert pass");
                    return 0;
                }
            };
            let nano_ov = std::sync::Arc::clone(&scoped_nano);
            let scope_ov = scope.clone();
            let overview_res = tokio::time::timeout(
                read_timeout,
                tokio::task::spawn_blocking(move || nano_ov.telemetry_overview(&scope_ov, now)),
            )
            .await;
            let overview = match overview_res {
                Ok(Ok(ov)) => ov,
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "NanoStore telemetry_overview failed; skipping source health alert pass");
                    return 0;
                }
                Err(_) => {
                    tracing::warn!("NanoStore telemetry_overview timed out; skipping source health alert pass");
                    return 0;
                }
            };
            let (rates_24h, hist) =
                crate::handlers::log_source_health_series::overview_parse_and_history(
                    &overview,
                    &target_sources,
                );
            let recent_parse =
                crate::handlers::log_source_health_series::overview_recent_parse_samples(
                    &overview,
                    &target_sources,
                );
            (counts, data_start, rates_24h, recent_parse, true, hist, false)
        } else {
            let reader =
                HealthSeriesReader::new(dual_pool.clickhouse().clone(), dual_pool.table_names());
            let counts = match tokio::time::timeout(
                read_timeout,
                reader.read_counts(&keys, hours, &scope),
            )
            .await
            {
                Ok(Ok(c)) => c,
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "ClickHouse rollup read failed; skipping source health alert pass");
                    return 0;
                }
                Err(_) => {
                    tracing::warn!("ClickHouse rollup read timed out; skipping source health alert pass");
                    return 0;
                }
            };
            let source_ids: Vec<Uuid> = target_sources.iter().map(|s| s.id).collect();
            let (recent_parse, parse_ok) = match tokio::time::timeout(
                read_timeout,
                reader.try_read_parse_rate_samples(&source_ids, RECENT_PARSE_WINDOW_HOURS, &scope),
            )
            .await
            {
                Ok(Ok(samples)) => (samples, true),
                Ok(Err(err)) => {
                    tracing::warn!(error = %err, "ClickHouse parser_health_5m read failed; skipping parse-failure alert transitions");
                    (HashMap::new(), false)
                }
                Err(_) => {
                    tracing::warn!("ClickHouse parser_health_5m read timed out; skipping parse-failure alert transitions");
                    (HashMap::new(), false)
                }
            };
            let rates_24h: HashMap<Uuid, f64> = recent_parse
                .iter()
                .map(|(&id, s)| (id, s.parsed_pct))
                .collect();
            let data_start = hour_floor(now) - chrono::Duration::hours(hours);
            (
                counts,
                data_start,
                rates_24h,
                recent_parse,
                parse_ok,
                HashMap::<String, SourceHistoricalSummary>::new(),
                true,
            )
        }
    };

    let policy = HealthPolicy::default();
    let webhook_service = WebhookService::new(WebhookRepository::new(pool.clone()));
    // NAN-6187 P3: resolve base URL ONCE per pass instead of per trigger.
    let base_url = webhook_service.resolve_base_url().await;
    let mut dispatched = 0usize;

    for rule in &enabled_rules {
        let Some(source) = source_by_id.get(&rule.log_source_id) else {
            continue;
        };
        if source.kind == "enrichment" || !source.deployed || !source.enabled {
            continue;
        }
        let src_keys = source_route_keys(source);
        let (series, last_in_counts) = collect_hourly_series(&src_keys, &counts, data_start, now);
        let current = hour_floor(now);
        let events_24h: u64 = (0..DEFAULT_SERIES_HOURS)
            .map(|back| series.at(current - chrono::Duration::hours(back)).unwrap_or(0).max(0) as u64)
            .fold(0u64, u64::saturating_add);

        let hist_last = src_keys
            .iter()
            .filter_map(|k| historical_by_key.get(k).and_then(|h| h.last_seen))
            .max();
        let hist_total = {
            let mut found = false;
            let mut sum = 0u64;
            for k in &src_keys {
                if let Some(h) = historical_by_key.get(k) {
                    found = true;
                    sum = sum.saturating_add(h.total_events);
                }
            }
            found.then_some(sum)
        };
        let live_since = source.first_live_at();
        let has_live_parser =
            nanosiem_parsers::log_sources::health_series::is_live_non_passthrough_parser(source);
        let recently_published_within_24h = has_live_parser
            && nanosiem_parsers::log_sources::health_series::active_parser_published_at(source)
                .is_some_and(|t| {
                    let age = now.signed_duration_since(t);
                    age >= chrono::Duration::zero() && age <= chrono::Duration::hours(24)
                });
        let ctx = SmartHealthContext {
            deployed: source.deployed,
            enabled: source.enabled,
            stale_threshold_minutes: effective_stale_threshold_minutes(
                source.stale_threshold_minutes,
                &src_keys,
            ),
            historical_last_seen: hist_last,
            historical_total_events: hist_total,
            token_last_used_at: None,
            token_request_count: 0,
            parsed_pct: parse_rates_24h.get(&source.id).copied(),
            history_bounded_to_7d,
            source_age_days: Some(now.signed_duration_since(live_since).num_days().max(0)),
            has_live_non_passthrough_parser: has_live_parser,
            recently_published_within_24h,
            post_publish_events_observed: false,
        };
        let volume =
            evaluate_source_volume_health(&series, events_24h, last_in_counts, now, &policy, ctx);
        let recent_parse: Option<ParseRateSample> = recent_parse_samples.get(&source.id).copied();
        let active_triggers =
            evaluate_active_health_conditions(source, rule, &volume, recent_parse, now);

        let lsrc_typeid = nanosiem_core::typeid::encode(
            nanosiem_core::typeid::log_source::PREFIX,
            &source.id,
        );
        let link_path = format!("/ingestion/log-sources/{lsrc_typeid}");

        for kind in LogSourceHealthAlertKind::ALL {
            if !rule.is_kind_enabled(kind) {
                continue;
            }
            let issue_key = kind.issue_key(source.id);
            evaluated_keys.insert(issue_key.clone());
            // Do not trigger or spuriously resolve parse-failure episodes when
            // parser_health_5m telemetry failed/timed out on this tick.
            if kind == LogSourceHealthAlertKind::ParseFailure && !parse_telemetry_ok {
                continue;
            }
            let existing_episode = active_episodes.get(&issue_key);

            if let Some(trigger) = active_triggers.iter().find(|t| t.kind == kind) {
                // Open episode & notify eligible admins once per episode (P1-3, P2-9).
                let notification = HealthNotification {
                    notification_type: trigger.notification_type,
                    title: trigger.title.clone(),
                    message: Some(trigger.message.clone()),
                    link: Some(link_path.clone()),
                    metadata: trigger.metadata.clone(),
                };
                let (tracker_id, episode_started, newly_opened) = match health_repo
                    .notify_issue_once_for_tenant(
                        enclave_tenant_id,
                        HEALTH_ALERT_ISSUE_TYPE,
                        &issue_key,
                        &notification,
                    )
                    .await
                {
                    Ok(res) => res,
                    Err(err) => {
                        tracing::warn!(
                            log_source_id = %source.id,
                            kind = %kind.as_str(),
                            error = %err,
                            "Failed to claim episode for log source health alert"
                        );
                        continue;
                    }
                };
                let incident_id = episode_incident_id(tracker_id, episode_started);

                // Dispatch to configured notification channel until delivery actually
                // succeeds (`last_*_delivered_at >= episode_started - 30s`; P2-1),
                // retrying every ~5m on transient receiver failures even past 60m.
                if let Some(channel_id) = trigger.notification_channel_id {
                    let already_delivered = !newly_opened
                        && episode_was_delivered(rule.last_delivered_at(kind), episode_started);

                    if !already_delivered {
                        let claimed = match alert_repo
                            .claim_alert_cooldown(
                                source.id,
                                kind,
                                now,
                                DEFAULT_ALERT_COOLDOWN_MINUTES,
                            )
                            .await
                        {
                            Ok(c) => c,
                            Err(err) => {
                                tracing::warn!(
                                    log_source_id = %source.id,
                                    kind = %kind.as_str(),
                                    error = %err,
                                    "Failed to claim cooldown for log source health alert"
                                );
                                false
                            }
                        };
                        if claimed {
                            let event_type = format!("log_source_health.{}", kind.as_str());
                            let payload = WebhookPayload {
                                event_type: event_type.clone(),
                                kind: Some(
                                    nanosiem_core::system_health::SYSTEM_HEALTH_EVENT_TYPE
                                        .to_string(),
                                ),
                                alert_id: None,
                                rule_id: None,
                                rule_name: Some(trigger.title.clone()),
                                severity: Some(trigger.severity.to_string()),
                                entity: Some(source.name.clone()),
                                link_url: WebhookService::ui_link_public(
                                    base_url.as_deref(),
                                    link_path.trim_start_matches('/'),
                                ),
                                matched_event_count: trigger.matched_event_count,
                                matched_events: None,
                                created_at: now,
                                health_event_id: Some(incident_id),
                                health_status: Some("active".to_string()),
                                health_category: Some("log_source".to_string()),
                                health_resource_type: Some("log_source".to_string()),
                                health_resource_id: Some(lsrc_typeid.clone()),
                                health_summary: Some(trigger.message.clone()),
                                health_diagnostic_context: Some(trigger.metadata.clone()),
                                health_remediation: None,
                                idempotency_key: Some(format!(
                                    "log_source_health:{incident_id}:active"
                                )),
                                summary: Some(trigger.message.clone()),
                                details: None,
                            };
                            spawn_detached_channel_delivery(
                                pool.clone(),
                                webhook_service.clone(),
                                source.id,
                                kind,
                                channel_id,
                                payload,
                                event_type,
                                true,
                            );
                            dispatched += 1;
                        }
                    }
                } else if newly_opened {
                    let _ = alert_repo
                        .claim_alert_cooldown(
                            source.id,
                            kind,
                            now,
                            DEFAULT_ALERT_COOLDOWN_MINUTES,
                        )
                        .await;
                    dispatched += 1;
                }
            } else if let Some(episode) = existing_episode {
                // NAN-6187 P2-2: hold open ParseFailure episodes when recent volume dropped
                // below MIN_PARSE_FAILURE_SAMPLE_EVENTS (20) rather than falsely resolving.
                if decide_episode_resolution(kind, parse_telemetry_ok, recent_parse)
                    == EpisodeResolutionDecision::HoldInsufficientEvidence
                {
                    continue;
                }
                // Condition genuinely recovered: close episode and emit PagerDuty/channel
                // resolution ONLY if the trigger actually delivered (P1-3, P2-1).
                if let Err(err) = health_repo
                    .resolve_issue(HEALTH_ALERT_ISSUE_TYPE, &issue_key)
                    .await
                {
                    tracing::warn!(
                        log_source_id = %source.id,
                        kind = %kind.as_str(),
                        error = %err,
                        "Failed to resolve recovered log source health alert episode"
                    );
                    continue;
                }
                if let Some(channel_id) = rule.notification_channel_id {
                    if episode_was_delivered(rule.last_delivered_at(kind), episode.first_detected_at)
                    {
                        let incident_id =
                            episode_incident_id(episode.id, episode.first_detected_at);
                        let (event_type, payload) = build_resolved_health_alert_payload(
                            source.id,
                            &source.name,
                            kind,
                            incident_id,
                            base_url.as_deref(),
                            now,
                        );
                        spawn_detached_channel_delivery(
                            pool.clone(),
                            webhook_service.clone(),
                            source.id,
                            kind,
                            channel_id,
                            payload,
                            event_type,
                            false,
                        );
                    }
                }
            }
        }
    }

    // Close any orphaned active episodes whose source was deleted/disabled/undeployed
    // or whose alert rule toggle was turned off. When a delivered channel exists, send
    // a best-effort `"resolved"` event so PagerDuty does not leave an orphaned incident (P3).
    for (issue_key, episode) in &active_episodes {
        if !evaluated_keys.contains(issue_key) {
            let _ = health_repo
                .resolve_issue(HEALTH_ALERT_ISSUE_TYPE, issue_key)
                .await;
            if let Some((source_id, kind)) = LogSourceHealthAlertKind::parse_issue_key(issue_key) {
                if let Ok(rule) = alert_repo.get(source_id).await {
                    if let Some(channel_id) = rule.notification_channel_id {
                        if episode_was_delivered(
                            rule.last_delivered_at(kind),
                            episode.first_detected_at,
                        ) {
                            let fallback_name = nanosiem_core::typeid::encode(
                                nanosiem_core::typeid::log_source::PREFIX,
                                &source_id,
                            );
                            let source_name = source_by_id
                                .get(&source_id)
                                .map(|s| s.name.as_str())
                                .unwrap_or(fallback_name.as_str());
                            let incident_id =
                                episode_incident_id(episode.id, episode.first_detected_at);
                            let (event_type, payload) = build_resolved_health_alert_payload(
                                source_id,
                                source_name,
                                kind,
                                incident_id,
                                base_url.as_deref(),
                                now,
                            );
                            spawn_detached_channel_delivery(
                                pool.clone(),
                                webhook_service.clone(),
                                source_id,
                                kind,
                                channel_id,
                                payload,
                                event_type,
                                false,
                            );
                        }
                    }
                }
            }
        }
    }

    if dispatched > 0 {
        tracing::info!(
            dispatched,
            rules_checked = enabled_rules.len(),
            "Log source health alert monitor pass dispatched alerts"
        );
    }
    dispatched
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;
    use nanosiem_core::system_health::auth_circuit::{
        AuthCircuitConfig, AuthCircuitRegistry, CredentialExpiryStatus,
    };
    use nanosiem_core::system_health::freshness::FeedFreshnessState;
    use nanosiem_core::system_health::HealthSeverity;

    #[test]
    fn monitor_interval_defaults_and_clamps_lower_bound() {
        assert_eq!(monitor_interval_secs(None), DEFAULT_MONITOR_INTERVAL_SECS);
        assert_eq!(
            monitor_interval_secs(Some("bad")),
            DEFAULT_MONITOR_INTERVAL_SECS
        );
        assert_eq!(monitor_interval_secs(Some("0")), MIN_MONITOR_INTERVAL_SECS);
        assert_eq!(monitor_interval_secs(Some("10")), MIN_MONITOR_INTERVAL_SECS);
        assert_eq!(monitor_interval_secs(Some("120")), 120);
    }

    #[test]
    fn extract_config_expires_at_supports_rfc3339_and_unix_epoch() {
        let rfc = serde_json::json!({ "oauth_expires_at": "2026-08-01T12:00:00Z" });
        assert_eq!(
            extract_config_expires_at(&rfc).unwrap().to_rfc3339(),
            "2026-08-01T12:00:00+00:00"
        );

        let epoch = serde_json::json!({ "expires_at": 1_800_000_000i64 });
        assert_eq!(
            extract_config_expires_at(&epoch).unwrap().timestamp(),
            1_800_000_000
        );

        let none = serde_json::json!({ "region": "us-east-1", "expires_at": "not-a-date" });
        assert!(extract_config_expires_at(&none).is_none());
    }

    #[test]
    fn compute_resolution_keys_preserves_cross_process_circuits_and_regressions() {
        let now = Utc::now();
        let active = vec![
            // Stale alert that recovered cleanly -> SHOULD resolve.
            ActiveMonitorEventRow {
                dedup_key: "enrichment:feed:ioc.json:stale".to_string(),
                last_seen_at: now - ChronoDuration::hours(2),
            },
            // Credential expiry still active -> MUST NOT resolve.
            ActiveMonitorEventRow {
                dedup_key: "credential:expiry:api_key:123".to_string(),
                last_seen_at: now - ChronoDuration::hours(1),
            },
            // Cross-process webhook auth circuit on LIVE webhook -> MUST NOT resolve
            // merely because absent from local RAM (Carbon #1)!
            ActiveMonitorEventRow {
                dedup_key: "credential:auth_circuit:webhook:live-wh".to_string(),
                last_seen_at: now - ChronoDuration::minutes(10),
            },
            // Cross-process webhook auth circuit on DELETED webhook -> SHOULD resolve!
            ActiveMonitorEventRow {
                dedup_key: "credential:auth_circuit:webhook:deleted-wh".to_string(),
                last_seen_at: now - ChronoDuration::minutes(10),
            },
            // Model-scoped AI provider auth circuit on LIVE provider -> MUST NOT resolve!
            ActiveMonitorEventRow {
                dedup_key: "credential:auth_circuit:ai_provider:openai:model:gpt-5".to_string(),
                last_seen_at: now - ChronoDuration::minutes(10),
            },
            // Format regression on custom enrichment whose last_success_at is OLDER
            // than the regression -> MUST NOT resolve (Carbon #1)!
            ActiveMonitorEventRow {
                dedup_key: "enrichment:feed:custom_enrichment:ce-1:format_regression".to_string(),
                last_seen_at: now - ChronoDuration::minutes(5),
            },
            // Format regression on custom enrichment whose last_success_at is NEWER
            // than the regression -> SHOULD resolve!
            ActiveMonitorEventRow {
                dedup_key: "enrichment:feed:custom_enrichment:ce-2:format_regression".to_string(),
                last_seen_at: now - ChronoDuration::hours(1),
            },
            // Format regression on DELETED custom enrichment -> SHOULD resolve!
            ActiveMonitorEventRow {
                dedup_key: "enrichment:feed:custom_enrichment:ce-deleted:format_regression"
                    .to_string(),
                last_seen_at: now - ChronoDuration::minutes(5),
            },
        ];

        let still: BTreeSet<String> = ["credential:expiry:api_key:123".to_string()]
            .into_iter()
            .collect();
        let failed = BTreeSet::new();
        let mut feed_last_success = BTreeMap::new();
        feed_last_success.insert(
            "custom_enrichment:ce-1".to_string(),
            Some(now - ChronoDuration::hours(2)),
        );
        feed_last_success.insert(
            "custom_enrichment:ce-2".to_string(),
            Some(now - ChronoDuration::minutes(1)),
        );
        let auth_dynamic: BTreeSet<String> = ["custom_enrichment:".to_string()]
            .into_iter()
            .collect();
        let live_resources = LiveAuthCircuitResources {
            webhooks: Some(["webhook:live-wh".to_string()].into_iter().collect()),
            ai_providers: Some(["ai_provider:openai".to_string()].into_iter().collect()),
            ..Default::default()
        };

        let ctx = ResolutionContext {
            still_active: &still,
            failed_prefixes: &failed,
            feed_last_success: &feed_last_success,
            authoritative_dynamic_feed_prefixes: &auth_dynamic,
            live_auth_resources: &live_resources,
        };

        let to_resolve = compute_resolution_keys(&active, &ctx);
        assert_eq!(
            to_resolve,
            vec![
                "credential:auth_circuit:webhook:deleted-wh".to_string(),
                "enrichment:feed:custom_enrichment:ce-2:format_regression".to_string(),
                "enrichment:feed:custom_enrichment:ce-deleted:format_regression".to_string(),
                "enrichment:feed:ioc.json:stale".to_string(),
            ]
        );
    }

    #[test]
    fn compute_resolution_keys_skips_prefixes_whose_collector_errored() {
        let now = Utc::now();
        let active = vec![
            ActiveMonitorEventRow {
                dedup_key: "credential:expiry:cloud_credential:cred-1".to_string(),
                last_seen_at: now - ChronoDuration::hours(1),
            },
            ActiveMonitorEventRow {
                dedup_key: "credential:expiry:api_key:key-1".to_string(),
                last_seen_at: now - ChronoDuration::hours(1),
            },
            ActiveMonitorEventRow {
                dedup_key: "enrichment:feed:custom_enrichment:ce-1:stale".to_string(),
                last_seen_at: now - ChronoDuration::hours(1),
            },
        ];

        let still = BTreeSet::new();
        let failed: BTreeSet<String> = [
            "credential:expiry:cloud_credential:".to_string(),
            "enrichment:feed:custom_enrichment:".to_string(),
        ]
        .into_iter()
        .collect();
        let feed_last_success = BTreeMap::new();
        let auth_dynamic = BTreeSet::new();
        let live_resources = LiveAuthCircuitResources::default();

        let ctx = ResolutionContext {
            still_active: &still,
            failed_prefixes: &failed,
            feed_last_success: &feed_last_success,
            authoritative_dynamic_feed_prefixes: &auth_dynamic,
            live_auth_resources: &live_resources,
        };

        // Only api_key (whose collector succeeded) is eligible for auto-resolution.
        // cloud_credential & custom_enrichment alerts are preserved on transient PG error (Carbon #2).
        let to_resolve = compute_resolution_keys(&active, &ctx);
        assert_eq!(
            to_resolve,
            vec!["credential:expiry:api_key:key-1".to_string()]
        );
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn custom_enrichment_query_uses_bounded_lateral_joins_not_full_table_ctes() {
        assert!(
            CUSTOM_ENRICHMENT_FRESHNESS_SQL.contains("LEFT JOIN LATERAL"),
            "query must use per-enrichment LATERAL index seeks"
        );
        assert!(
            CUSTOM_ENRICHMENT_FRESHNESS_SQL.contains("LIMIT 1")
                && CUSTOM_ENRICHMENT_FRESHNESS_SQL.contains("LIMIT 100"),
            "query must bound both latest-success and trailing-failure scans"
        );
        assert!(
            !CUSTOM_ENRICHMENT_FRESHNESS_SQL.contains("WITH latest_success"),
            "full-table CTE scan must be removed"
        );
    }

    #[test]
    fn credential_expiry_emits_7d_warn_24h_alert_and_critical_expired() {
        let now = Utc::now();
        let cfg = CredentialExpiryConfig::default();

        // 15 days left -> healthy (no alert)
        let healthy = evaluate_credential_expiry(
            &CredentialExpiryTarget {
                kind: "ai_provider".to_string(),
                id: "openai".to_string(),
                display_name: "OpenAI".to_string(),
                provider: Some("openai".to_string()),
                created_at: Some(now - ChronoDuration::days(15)),
                expires_at: Some(now + ChronoDuration::days(15)),
            },
            &cfg,
            now,
        );
        assert!(matches!(
            healthy.status,
            CredentialExpiryStatus::Healthy { .. }
        ));
        assert!(healthy.to_health_event(MONITOR_SOURCE).is_none());

        // 5 days left -> 7d warn (Medium)
        let warn = evaluate_credential_expiry(
            &CredentialExpiryTarget {
                kind: "ai_provider".to_string(),
                id: "openai".to_string(),
                display_name: "OpenAI".to_string(),
                provider: Some("openai".to_string()),
                created_at: Some(now - ChronoDuration::days(25)),
                expires_at: Some(now + ChronoDuration::days(5)),
            },
            &cfg,
            now,
        );
        assert!(matches!(warn.status, CredentialExpiryStatus::Warn { .. }));
        let warn_ev = warn.to_health_event(MONITOR_SOURCE).unwrap();
        assert_eq!(warn_ev.severity, HealthSeverity::Medium);

        // 12 hours left -> 24h alert (High)
        let alert = evaluate_credential_expiry(
            &CredentialExpiryTarget {
                kind: "cloud_credential".to_string(),
                id: "aws-prod".to_string(),
                display_name: "AWS Prod".to_string(),
                provider: Some("aws_s3".to_string()),
                created_at: Some(now - ChronoDuration::days(29)),
                expires_at: Some(now + ChronoDuration::hours(12)),
            },
            &cfg,
            now,
        );
        assert!(matches!(alert.status, CredentialExpiryStatus::Alert { .. }));
        let alert_ev = alert.to_health_event(MONITOR_SOURCE).unwrap();
        assert_eq!(alert_ev.severity, HealthSeverity::High);

        // Expired -> Critical
        let expired = evaluate_credential_expiry(
            &CredentialExpiryTarget {
                kind: "mtls_client_cert".to_string(),
                id: "edge-vector-1".to_string(),
                display_name: "Edge Vector 1".to_string(),
                provider: Some("vector_native_mtls".to_string()),
                created_at: Some(now - ChronoDuration::days(90)),
                expires_at: Some(now - ChronoDuration::hours(2)),
            },
            &cfg,
            now,
        );
        assert!(matches!(
            expired.status,
            CredentialExpiryStatus::Expired { .. }
        ));
        let expired_ev = expired.to_health_event(MONITOR_SOURCE).unwrap();
        assert_eq!(expired_ev.severity, HealthSeverity::Critical);

        // Short-lived STS token (12h total lifetime, 6h left) -> suppressed (Fable #7b)
        let sts = evaluate_credential_expiry(
            &CredentialExpiryTarget {
                kind: "cloud_credential".to_string(),
                id: "sts-session".to_string(),
                display_name: "STS Session".to_string(),
                provider: Some("aws_s3".to_string()),
                created_at: Some(now - ChronoDuration::hours(6)),
                expires_at: Some(now + ChronoDuration::hours(6)),
            },
            &cfg,
            now,
        );
        assert!(sts.to_health_event(MONITOR_SOURCE).is_none());
    }

    #[test]
    fn repo_and_mitre_freshness_respect_sla_and_pinned_release() {
        let now = Utc::now();
        let sla = FeedSlaConfig::default();

        // Pinned MITRE catalog synced 30 days ago with 0 failures stays Fresh.
        let mut mitre = FeedRecord::new("mitre_attack", "MITRE ATT&CK Catalog", FeedKind::MitreCatalog);
        mitre.last_success_at = Some(now - ChronoDuration::days(30));
        mitre.last_row_count = Some(625);
        mitre.pinned_current = true;
        let eval = evaluate_feed(&mitre, &sla, now);
        assert_eq!(eval.state, FeedFreshnessState::Fresh);
        assert!(!eval.requires_alert());

        // Air-gapped platform feed (`pinned_current = true`) stays Fresh past 24h SLA,
        // while STILL alerting immediately if a format regression occurs (Fable #7c).
        let mut airgap_ioc = FeedRecord::new("ioc.json", "IOC Threat Feed (ioc.json)", FeedKind::Ioc);
        airgap_ioc.last_success_at = Some(now - ChronoDuration::days(5));
        airgap_ioc.last_row_count = Some(10_000);
        airgap_ioc.pinned_current = true;
        let airgap_eval = evaluate_feed(&airgap_ioc, &sla, now);
        assert_eq!(airgap_eval.state, FeedFreshnessState::Fresh);
        assert!(airgap_eval.to_health_event(MONITOR_SOURCE).is_none());

        airgap_ioc.format_regression = Some(nanosiem_core::system_health::FormatRegression {
            feed_id: "ioc.json".to_string(),
            previous_row_count: 10_000,
            observed_raw_records: 500,
            observed_valid_rows: 0,
            reason: "schema broke on manual import".to_string(),
            detected_at: now,
        });
        let reg_eval = evaluate_feed(&airgap_ioc, &sla, now);
        assert!(matches!(
            reg_eval.state,
            FeedFreshnessState::FormatRegression { .. }
        ));
        assert!(reg_eval.to_health_event(MONITOR_SOURCE).is_some());

        // Broken MITRE sync with failures past 7d alerts loudly.
        mitre.pinned_current = false;
        mitre.consecutive_failures = 4;
        mitre.last_error = Some("GitHub 403 rate limit".to_string());
        let stale = evaluate_feed(&mitre, &sla, now);
        assert!(matches!(stale.state, FeedFreshnessState::Stale { .. }));
        assert_eq!(stale.alert_severity, Some(HealthSeverity::Critical));
        assert!(stale.to_health_event(MONITOR_SOURCE).is_some());
    }

    #[test]
    fn auth_circuit_snapshot_produces_critical_health_event_only_when_open() {
        let now = Utc::now();
        let reg = AuthCircuitRegistry::new(AuthCircuitConfig {
            failure_threshold: 5,
            cooldown: Duration::from_secs(300),
            max_entries: 64,
        });

        for i in 0..4 {
            reg.record_auth_failure(
                "ai_provider:anthropic",
                "Anthropic",
                401,
                "invalid_api_key",
                now + ChronoDuration::seconds(i),
                Some("fp-v1"),
            );
        }
        let snaps = reg.snapshot();
        assert_eq!(snaps.len(), 1);
        assert!(!snaps[0].is_open);
        assert!(snaps[0].to_health_event(MONITOR_SOURCE).is_none());

        // 5th consecutive 401 trips the circuit.
        reg.record_auth_failure(
            "ai_provider:anthropic",
            "Anthropic",
            401,
            "invalid_api_key",
            now + ChronoDuration::seconds(5),
            Some("fp-v1"),
        );
        let snaps = reg.snapshot();
        assert!(snaps[0].is_open);
        let ev = snaps[0].to_health_event(MONITOR_SOURCE).unwrap();
        assert_eq!(ev.severity, HealthSeverity::Critical);
        assert_eq!(ev.dedup_key, "credential:auth_circuit:ai_provider:anthropic");
    }

    #[test]
    fn merged_ioc_json_does_not_mask_stale_platform_ioc_or_resolve_platform_regression() {
        let now = Utc::now();
        let stale_ts = now - ChronoDuration::days(30);
        let fresh_ts = now - ChronoDuration::minutes(1);
        let dir = tempfile::tempdir().unwrap();

        let platform_doc = serde_json::json!({
            "revision": "nanfeed-seq-1",
            "provider": "platform_feeds",
            "fetched_at": stale_ts.to_rfc3339(),
            "entries": [
                { "indicator": "198.51.100.1", "ioc_type": "ip", "provider": "threatfox" }
            ]
        });
        let merged_doc = serde_json::json!({
            "revision": "merged-custom-rebuild",
            "provider": "merged",
            "fetched_at": fresh_ts.to_rfc3339(),
            "entries": [
                { "indicator": "198.51.100.1", "ioc_type": "ip", "provider": "threatfox" },
                { "indicator": "203.0.113.9", "ioc_type": "ip", "provider": "custom_enrichment" }
            ]
        });
        std::fs::write(
            dir.path().join("platform_ioc.json"),
            serde_json::to_vec(&platform_doc).unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("ioc.json"),
            serde_json::to_vec(&merged_doc).unwrap(),
        )
        .unwrap();

        let disk = inspect_disk_platform_feeds_sync(dir.path(), now);
        assert_eq!(
            disk.platform_ioc_last_updated.map(|t| t.timestamp()),
            Some(stale_ts.timestamp()),
            "platform_ioc_last_updated must come strictly from platform_ioc.json, not merged ioc.json"
        );
        assert_eq!(disk.platform_ioc_active_entries, Some(1));

        // Platform IOC record evaluated using platform_ioc_last_updated still alerts Stale.
        let mut platform_rec =
            FeedRecord::new("ioc.json", "IOC Threat Feed (ioc.json)", FeedKind::Ioc);
        platform_rec.last_success_at = disk.platform_ioc_last_updated;
        platform_rec.last_row_count = disk.platform_ioc_active_entries;
        let eval = evaluate_feed(&platform_rec, &FeedSlaConfig::default(), now);
        assert!(matches!(eval.state, FeedFreshnessState::Stale { .. }));

        // Fresh merged `ioc.json` MUST NOT auto-resolve active platform format_regression alerts.
        let active = vec![ActiveMonitorEventRow {
            dedup_key: "enrichment:feed:platform_ioc:threatfox:format_regression".to_string(),
            last_seen_at: now - ChronoDuration::minutes(10),
        }];
        let still = BTreeSet::new();
        let failed = BTreeSet::new();
        let mut feed_last_success = BTreeMap::new();
        feed_last_success.insert("ioc.json".to_string(), Some(fresh_ts));
        feed_last_success.insert(
            "platform_ioc.json".to_string(),
            disk.platform_ioc_last_updated,
        );
        let auth_dynamic = BTreeSet::new();
        let live_resources = LiveAuthCircuitResources::default();
        let ctx = ResolutionContext {
            still_active: &still,
            failed_prefixes: &failed,
            feed_last_success: &feed_last_success,
            authoritative_dynamic_feed_prefixes: &auth_dynamic,
            live_auth_resources: &live_resources,
        };
        assert!(
            compute_resolution_keys(&active, &ctx).is_empty(),
            "newer merged ioc.json must NEVER resolve platform_ioc:threatfox:format_regression"
        );

        // Once a genuine platform bundle installs AFTER the alert, resolution proceeds cleanly.
        feed_last_success.insert(
            "platform_ioc.json".to_string(),
            Some(now - ChronoDuration::seconds(30)),
        );
        let ctx2 = ResolutionContext {
            still_active: &still,
            failed_prefixes: &failed,
            feed_last_success: &feed_last_success,
            authoritative_dynamic_feed_prefixes: &auth_dynamic,
            live_auth_resources: &live_resources,
        };
        assert_eq!(
            compute_resolution_keys(&active, &ctx2),
            vec!["enrichment:feed:platform_ioc:threatfox:format_regression".to_string()]
        );
    }

    #[test]
    fn custom_enrichment_sla_derives_from_refresh_schedule_cron_for_weekly_and_monthly_feeds() {
        let sla_cfg = FeedSlaConfig::default();

        // 1a. Business-hours cron ("0 9-17 * * MON-FRI" = Mon-Fri 09:00..17:00 UTC,
        //     matching `CustomEnrichmentScheduler::is_schedule_due` cron syntax):
        //     last_success_at = Friday 2026-08-07 17:00 UTC -> next run = Monday 2026-08-10 09:00 UTC
        //     (64h weekend gap) -> effective SLA = 64h + 24h = 88h (Tuesday 09:00 UTC).
        let fri_17 = DateTime::parse_from_rfc3339("2026-08-07T17:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let sun_22 = DateTime::parse_from_rfc3339("2026-08-09T22:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let tue_10 = DateTime::parse_from_rfc3339("2026-08-11T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let biz_cfg = serde_json::json!({ "refresh_schedule": "0 9-17 * * MON-FRI" });
        let biz_sla = extract_custom_enrichment_sla_override(
            &biz_cfg,
            sla_cfg.custom_enrichment_sla_secs,
            fri_17,
        )
        .expect("business-hours cron must produce SLA override");
        assert_eq!(biz_sla, (64 + 24) * 3600);

        let mut biz_rec = FeedRecord::new(
            "custom_enrichment:biz-hours-1",
            "Business Hours Enrichment",
            FeedKind::CustomEnrichment,
        );
        biz_rec.sla_override_secs = Some(biz_sla);
        biz_rec.last_success_at = Some(fri_17);
        biz_rec.last_row_count = Some(250);

        // Sunday 22:00 UTC (53h after Friday 17:00) MUST stay Fresh (ZERO weekend false alerts!).
        let sun_eval = evaluate_feed(&biz_rec, &sla_cfg, sun_22);
        assert_eq!(
            sun_eval.state,
            FeedFreshnessState::Fresh,
            "business-hours cron must not false-alert over the weekend"
        );
        assert!(sun_eval.to_health_event(MONITOR_SOURCE).is_none());

        // Tuesday 10:00 UTC (25h past missed Monday 09:00 run) MUST alert Stale!
        let tue_eval = evaluate_feed(&biz_rec, &sla_cfg, tue_10);
        assert!(
            matches!(tue_eval.state, FeedFreshnessState::Stale { .. }),
            "business-hours cron overdue past Monday 09:00 + 24h grace must alert Stale, got {:?}",
            tue_eval.state
        );
        assert!(tue_eval.to_health_event(MONITOR_SOURCE).is_some());

        // 1b. Numeric `cron` crate range ("0 9-17 * * 1-5" = Sun..Thu in `cron` crate):
        //     last_success_at = Thu 2026-08-06 17:00 -> next run = Sun 2026-08-09 09:00 (64h gap).
        let thu_17 = DateTime::parse_from_rfc3339("2026-08-06T17:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let sat_22 = DateTime::parse_from_rfc3339("2026-08-08T22:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mon_10 = DateTime::parse_from_rfc3339("2026-08-10T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let numeric_biz_cfg = serde_json::json!({ "refresh_schedule": "0 9-17 * * 1-5" });
        let numeric_biz_sla = extract_custom_enrichment_sla_override(
            &numeric_biz_cfg,
            sla_cfg.custom_enrichment_sla_secs,
            thu_17,
        )
        .expect("numeric business-hours cron must produce SLA override");
        assert_eq!(numeric_biz_sla, (64 + 24) * 3600);
        let mut num_rec = FeedRecord::new(
            "custom_enrichment:biz-hours-numeric",
            "Numeric Business Hours Enrichment",
            FeedKind::CustomEnrichment,
        );
        num_rec.sla_override_secs = Some(numeric_biz_sla);
        num_rec.last_success_at = Some(thu_17);
        num_rec.last_row_count = Some(100);
        assert_eq!(
            evaluate_feed(&num_rec, &sla_cfg, sat_22).state,
            FeedFreshnessState::Fresh
        );
        assert!(matches!(
            evaluate_feed(&num_rec, &sla_cfg, mon_10).state,
            FeedFreshnessState::Stale { .. }
        ));

        // 2. Weekly 5-field cron ("0 3 * * MON" = Mondays at 03:00 UTC):
        //    last_success_at = Mon 03:00 -> next run = +7d -> effective SLA = 7d + 24h = 8d.
        let mon_03 = DateTime::parse_from_rfc3339("2026-08-03T03:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let thu_03 = mon_03 + ChronoDuration::days(3);
        let weekly_cfg = serde_json::json!({ "refresh_schedule": "0 3 * * MON" });
        let weekly_sla = extract_custom_enrichment_sla_override(
            &weekly_cfg,
            sla_cfg.custom_enrichment_sla_secs,
            mon_03,
        )
        .expect("weekly cron must produce SLA override");
        assert_eq!(weekly_sla, 8 * 86_400);

        let mut rec = FeedRecord::new(
            "custom_enrichment:weekly-1",
            "Weekly Geo/ASN Feed",
            FeedKind::CustomEnrichment,
        );
        rec.sla_override_secs = Some(weekly_sla);
        rec.last_success_at = Some(mon_03);
        rec.last_row_count = Some(500);
        let eval = evaluate_feed(&rec, &sla_cfg, thu_03);
        assert_eq!(
            eval.state,
            FeedFreshnessState::Fresh,
            "weekly cron feed at age 3 days must stay Fresh"
        );
        assert!(eval.to_health_event(MONITOR_SOURCE).is_none());

        // 3. 6-field weekly cron ("0 0 3 * * TUE" = Tuesdays 03:00 UTC) anchored on Tuesday 03:00 -> 8d SLA.
        let tue_03 = DateTime::parse_from_rfc3339("2026-08-04T03:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let weekly6_cfg = serde_json::json!({ "refresh_schedule": "0 0 3 * * TUE" });
        assert_eq!(
            extract_custom_enrichment_sla_override(
                &weekly6_cfg,
                sla_cfg.custom_enrichment_sla_secs,
                tue_03,
            ),
            Some(8 * 86_400)
        );

        // 4. Monthly cron ("0 4 1 * *" = 1st of month at 04:00 UTC): Aug 1 -> Sep 1 = 31d + 24h = 32d.
        let aug_1 = DateTime::parse_from_rfc3339("2026-08-01T04:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let monthly_cfg = serde_json::json!({ "refresh_schedule": "0 4 1 * *" });
        assert_eq!(
            extract_custom_enrichment_sla_override(
                &monthly_cfg,
                sla_cfg.custom_enrichment_sla_secs,
                aug_1,
            ),
            Some(32 * 86_400)
        );

        // 5. Hourly cron ("0 * * * *") -> 1h gap + 24h grace = 25h; explicit `sla_secs` wins.
        let hourly_cfg = serde_json::json!({ "refresh_schedule": "0 * * * *" });
        assert_eq!(
            extract_custom_enrichment_sla_override(
                &hourly_cfg,
                sla_cfg.custom_enrichment_sla_secs,
                mon_03,
            ),
            Some(3600 + sla_cfg.custom_enrichment_sla_secs)
        );
        let explicit_cfg = serde_json::json!({
            "refresh_schedule": "0 3 * * 1",
            "sla_secs": 7200
        });
        assert_eq!(
            extract_custom_enrichment_sla_override(
                &explicit_cfg,
                sla_cfg.custom_enrichment_sla_secs,
                mon_03,
            ),
            Some(7200)
        );

        // 6. Deleted cloud_pull source resolves both `cloud_pull:<uuid>` and `cloud_pull:<uuid>:hec`.
        let live_id = Uuid::new_v4();
        let dead_id = Uuid::new_v4();
        let mut live_resources = LiveAuthCircuitResources::default();
        live_resources.cloud_pulls = Some([format!("cloud_pull:{live_id}")].into_iter().collect());
        assert_eq!(
            live_resources.is_definitely_deleted_or_disabled(&format!("cloud_pull:{live_id}:hec")),
            Some(false)
        );
        assert_eq!(
            live_resources.is_definitely_deleted_or_disabled(&format!("cloud_pull:{dead_id}:hec")),
            Some(true)
        );
    }
}
