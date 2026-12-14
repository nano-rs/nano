// SPDX-License-Identifier: AGPL-3.0-or-later

//! Health check handlers
//!
//! Provides health check endpoints for monitoring the API server and database connections.
//! Supports dual database architecture with ClickHouse and PostgreSQL.
//! Also checks downstream service health (Ingest Service, Search Service) when available.
//!
//! Requirements: 4.4 (Main API reports its own status and downstream service status)
//! Requirements: 7.3 (X-Request-ID header propagation)

use axum::{extract::State, Extension, Json};
use serde::Serialize;

use crate::middleware::RequestId;
use crate::state::AppState;

/// NAN-1728 (L-1): all-shard ClickHouse liveness probe. On a multi-shard cluster
/// the DualPool health `SELECT 1` only touches the LB-connected node, so a dead
/// shard reports healthy while every `_distributed` read errors. This forces
/// contact with every shard's replica set via `clusterAllReplicas('<cluster>',
/// system.one)`; `Ok(())` means all shards answered. `CLICKHOUSE_CLUSTER` is set
/// only on clustered ClickHouse — unset (single-node / open-core) returns
/// `Ok(())` without issuing any query, so the health path is byte-identical.
async fn cluster_all_shard_ch_probe(
    dual_pool: &nanosiem_core::db::DualPool,
) -> Result<(), String> {
    if !dual_pool.is_clustered() {
        return Ok(());
    }
    let Some(cluster) = std::env::var("CLICKHOUSE_CLUSTER")
        .ok()
        .filter(|c| !c.trim().is_empty())
    else {
        return Ok(());
    };
    // NAN-5367: run the fan-out as the admin identity, which holds REMOTE
    // (users.d admin = ALL; k8s/BYOC admin is granted REMOTE, CLUSTER). The
    // runtime user deliberately has no REMOTE (NAN-2001 SSRF posture), so
    // issuing this as the runtime user was denied (Code 497) on every call and
    // the probe never ran. Remote shards answer as the remote_servers user,
    // which can read system.one. Without admin credentials there is no
    // identity allowed to fan out: skip without querying, as before.
    if !dual_pool.has_clickhouse_admin() {
        tracing::debug!("all-shard health probe skipped: no ClickHouse admin identity configured");
        return Ok(());
    }
    let sql = format!(
        "SELECT count() FROM clusterAllReplicas('{}', system.one)",
        nanosiem_core::sql_hygiene::escape_sql_string(&cluster)
    );
    dual_pool
        .clickhouse_admin()
        .query(&sql)
        .fetch_one::<u64>()
        .await
        .map(|_| ())
        .or_else(|e| {
            // Defense in depth: an admin identity without REMOTE (a custom
            // BYOC role) is a skip, not a false ClickHouse-down verdict.
            let msg = e.to_string();
            if msg.contains("ACCESS_DENIED") || msg.contains("Code: 497") {
                tracing::debug!("all-shard health probe skipped (probe not permitted): {msg}");
                Ok(())
            } else {
                Err(msg)
            }
        })
}

/// NAN-5390: `/health` query. `strict=1` (or `true`) maps "error" to HTTP 503.
#[derive(Debug, Default, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HealthQuery {
    /// `1` / `true`: answer 503 instead of 200 when the status is "error".
    pub strict: Option<String>,
}

impl HealthQuery {
    pub fn from_raw(raw: Option<&str>) -> Self {
        let strict = raw
            .unwrap_or("")
            .split('&')
            .filter_map(|kv| kv.split_once('=').or(Some((kv, ""))))
            .find(|(k, _)| *k == "strict")
            .map(|(_, v)| v.to_string());
        Self { strict }
    }

    pub fn is_strict(&self) -> bool {
        matches!(self.strict.as_deref(), Some("1") | Some("true"))
    }
}

/// Minimal public health check response (prevents information disclosure)
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct PublicHealthResponse {
    pub status: String,
}

async fn control_plane_ready(state: &AppState) -> bool {
    if is_nano_ocsf_mode(state) {
        return check_postgres_only(&state.pool).await.0;
    }
    // The API intentionally degrades to PostgreSQL-only operation when ClickHouse
    // is unavailable. Search has its own CH-dependent readiness endpoint.
    state.dual_pool().health_check().await.postgres_healthy
}

/// Health check response for PostgreSQL-only mode
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub database: String,
}

/// Detailed health check response for dual database mode with downstream services
/// SECURITY: This detailed response should only be returned to authenticated users
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DualHealthResponse {
    pub status: String,
    pub version: String,
    /// Overall database status
    pub database: String,
    /// PostgreSQL connection status
    pub postgres: DatabaseHealth,
    /// ClickHouse connection status (if enabled)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clickhouse: Option<DatabaseHealth>,
    /// Whether dual database mode is enabled
    pub dual_mode_enabled: bool,
    /// Downstream service health (Ingest and Search services)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<DownstreamServicesHealth>,
    /// NAN-5424: detection execution health. `critical` while a rule is
    /// failing now, `degraded` when a rule failed or a detection window went
    /// unevaluated in the last 24h but the rule runs again (NAN-5629); either
    /// way the overall `status` is then `degraded`. Only on this authenticated
    /// endpoint: the public `/health` answers infrastructure liveness and
    /// must not tell an unauthenticated caller that detection is impaired.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detection: Option<nanosiem_core::detection::health::DetectionExecutionHealth>,
    /// NAN-5450: usage of the ClickHouse disks, the PostgreSQL volume and the
    /// Vector disk buffers (warning at 80 %, critical at 90 %). A critical
    /// volume makes the overall `status` `degraded`. Cached for 30 seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<nanosiem_core::health::disk_monitor::DiskHealthReport>,
}

/// Health status for a single database
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DatabaseHealth {
    pub status: String,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Health status for downstream services
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DownstreamServicesHealth {
    /// Ingest (Vector) health: its metrics endpoint, or the ingest proxy on a
    /// role-split app host
    pub ingest: ServiceHealth,
    /// Search Service health (port 3002)
    pub search: ServiceHealth,
}

/// Health status for a single downstream service
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ServiceHealth {
    pub status: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// NAN-5387: where `/health/detailed` probes ingest and search.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DownstreamProbeUrls {
    pub ingest: String,
    pub search: String,
}

/// Compose service names shared by the open-core and enterprise single-host
/// stacks (docker-compose.opensource.yml). Helm and role-split set the
/// variables below to their own addresses.
const DEFAULT_INGEST_PROBE_URL: &str = "http://vector:9598/metrics";
const DEFAULT_SEARCH_PROBE_URL: &str = "http://nano-search:3002/health";

/// NAN-5387: the probes used to default to `http://ingest:3001/health` and
/// `http://search:3002/health`, services no shipped topology has (there is no
/// separate ingest service: Vector is ingest), so open-core Compose and Helm
/// always reported both "unavailable".
///
/// * ingest: `INGEST_SERVICE_URL` (role-split app hosts: the ingest proxy's
///   end-to-end `/healthz`), else `VECTOR_METRICS_URL` (Vector's
///   internal-metrics exporter, which the deploy path already reads; Helm
///   points it at the vector-metrics Service), else the Compose default.
/// * search: `SEARCH_SERVICE_URL`, else `NANO_HEALTH_SEARCH_URL` (the
///   variable the health exporter reads), else the Compose default.
pub(crate) fn downstream_probe_urls(get: impl Fn(&str) -> Option<String>) -> DownstreamProbeUrls {
    let first = |keys: &[&str], default: &str| {
        keys.iter()
            .filter_map(|key| get(key))
            .map(|value| value.trim().to_string())
            .find(|value| !value.is_empty())
            .unwrap_or_else(|| default.to_string())
    };
    DownstreamProbeUrls {
        ingest: first(&["INGEST_SERVICE_URL", "VECTOR_METRICS_URL"], DEFAULT_INGEST_PROBE_URL),
        search: first(&["SEARCH_SERVICE_URL", "NANO_HEALTH_SEARCH_URL"], DEFAULT_SEARCH_PROBE_URL),
    }
}

/// NAN-5564: ingest health while Vector waits for this release's pipeline.
pub(crate) fn gated_ingest_health(health: ServiceHealth, pipeline_pending: bool) -> ServiceHealth {
    if !pipeline_pending {
        return health;
    }
    ServiceHealth {
        status: "gated".to_string(),
        error: Some(
            "Vector is waiting for nano-api to render this release's pipeline; ingest refuses \
             connections until it does (nano-api retries the render; see its logs)"
                .to_string(),
        ),
        ..health
    }
}

/// Check health of a downstream service
/// Propagates X-Request-ID header for distributed tracing (Requirements: 7.3)
async fn check_service_health(url: &str, request_id: Option<&str>) -> ServiceHealth {
    // Internal services (nanostore ingest / search) may serve the internal CA (Wave 6B).
    let client = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(5))
        .build();

    let client = match client {
        Ok(c) => c,
        Err(e) => {
            return ServiceHealth {
                status: "error".to_string(),
                url: url.to_string(),
                latency_ms: None,
                error: Some(format!("Failed to create HTTP client: {}", e)),
            };
        }
    };

    let start = std::time::Instant::now();

    // Build request with optional X-Request-ID header
    let mut request_builder = client.get(url);
    if let Some(rid) = request_id {
        request_builder = request_builder.header("X-Request-ID", rid);
    }

    let result = request_builder.send().await;
    let latency_ms = start.elapsed().as_millis() as u64;

    match result {
        Ok(response) => {
            if response.status().is_success() {
                ServiceHealth {
                    status: "healthy".to_string(),
                    url: url.to_string(),
                    latency_ms: Some(latency_ms),
                    error: None,
                }
            } else {
                ServiceHealth {
                    status: "unhealthy".to_string(),
                    url: url.to_string(),
                    latency_ms: Some(latency_ms),
                    error: Some(format!("HTTP {}", response.status())),
                }
            }
        }
        Err(e) => {
            // Service might not be deployed yet - this is expected in some configurations
            ServiceHealth {
                status: "unavailable".to_string(),
                url: url.to_string(),
                latency_ms: None,
                error: Some(e.to_string()),
            }
        }
    }
}

fn nano_ocsf_mode_enabled() -> bool {
    std::env::var("NANO_OCSF_DATA_DIR")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn is_nano_ocsf_mode(state: &AppState) -> bool {
    state.nano_ocsf.is_some() || nano_ocsf_mode_enabled()
}

fn normalize_ingest_health_probe_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let base = trimmed.strip_suffix("/ingest").unwrap_or(trimmed);
    if base.ends_with("/health") {
        Some(base.to_string())
    } else {
        Some(format!("{base}/health"))
    }
}

/// Resolve ALL configured ingest service health probe URLs in `nano_ocsf` mode (WS3 P1-6).
///
/// Honors `INGEST_SERVICE_URL`, then comma/whitespace-separated `NANO_OCSF_INGEST_URLS`, then
/// singular `NANO_OCSF_INGEST_URL` (mapping `/ingest` -> `/health`), then falls back to
/// `http://127.0.0.1:${NANO_OCSF_INGEST_PORT:-18080}/health`.
pub(crate) fn nano_ocsf_ingest_probe_urls(get: impl Fn(&str) -> Option<String>) -> Vec<String> {
    if let Some(url) = get("INGEST_SERVICE_URL")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
    {
        return vec![url];
    }
    let mut urls = Vec::new();
    if let Some(raw_list) = get("NANO_OCSF_INGEST_URLS") {
        for part in raw_list.split(|c: char| c == ',' || c.is_whitespace()) {
            if let Some(u) = normalize_ingest_health_probe_url(part) {
                if !urls.iter().any(|existing| existing == &u) {
                    urls.push(u);
                }
            }
        }
    }
    if let Some(raw_single) = get("NANO_OCSF_INGEST_URL") {
        if let Some(u) = normalize_ingest_health_probe_url(&raw_single) {
            if !urls.iter().any(|existing| existing == &u) {
                urls.push(u);
            }
        }
    }
    if !urls.is_empty() {
        return urls;
    }
    let port = get("NANO_OCSF_INGEST_PORT")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "18080".to_string());
    vec![format!("http://127.0.0.1:{port}/health")]
}

/// Resolve live Multi-VM ingest health probe URLs dynamically from PostgreSQL
/// `nanostore_ingest_nodes` (so HPA replicas `-2..-N` are probed alongside `-0..-1`),
/// falling back cleanly to static env resolution ([`nano_ocsf_ingest_probe_urls`]).
async fn resolve_nano_ocsf_ingest_probe_urls_dynamic(pool: &sqlx::PgPool) -> Vec<String> {
    if std::env::var("INGEST_SERVICE_URL")
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
    {
        return nano_ocsf_ingest_probe_urls(|k| std::env::var(k).ok());
    }
    let static_probes = nano_ocsf_ingest_probe_urls(|k| std::env::var(k).ok());
    let static_bases: Vec<String> = static_probes
        .iter()
        .map(|u| u.trim().trim_end_matches("/health").trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .collect();
    let merged_bases =
        nanosiem_core::nanostore_control_plane::resolve_active_ingest_base_urls_with_fallback(
            pool,
            &static_bases,
        )
        .await;
    let mut urls = Vec::with_capacity(merged_bases.len());
    for base in merged_bases {
        if let Some(u) = normalize_ingest_health_probe_url(&base) {
            if !urls.iter().any(|existing| existing == &u) {
                urls.push(u);
            }
        }
    }
    if urls.is_empty() {
        static_probes
    } else {
        urls
    }
}

/// Resolve the primary ingest service health probe URL in stateless `nano_ocsf` mode.
pub(crate) fn nano_ocsf_ingest_probe_url(get: impl Fn(&str) -> Option<String>) -> String {
    nano_ocsf_ingest_probe_urls(get)
        .into_iter()
        .next()
        .unwrap_or_else(|| "http://127.0.0.1:18080/health".to_string())
}

/// Probe ALL configured `nano-spool` ingest nodes in parallel and roll up per-node statuses
/// (`healthy` when all pass, `degraded` when a subset fail, `unavailable` when all fail, WS3 P1-6).
pub(crate) async fn check_nano_ocsf_ingest_cluster_health(
    urls: &[String],
    request_id: Option<&str>,
) -> ServiceHealth {
    if urls.len() <= 1 {
        let single = urls
            .first()
            .map(String::as_str)
            .unwrap_or("http://127.0.0.1:18080/health");
        return check_service_health(single, request_id).await;
    }
    let checks = futures::future::join_all(
        urls.iter()
            .map(|url| check_service_health(url, request_id)),
    )
    .await;
    rollup_ingest_cluster_health(checks)
}

/// Pure rollup helper aggregating per-node [`ServiceHealth`] checks across `NANO_OCSF_INGEST_URLS`.
pub(crate) fn rollup_ingest_cluster_health(checks: Vec<ServiceHealth>) -> ServiceHealth {
    if checks.len() <= 1 {
        return checks.into_iter().next().unwrap_or(ServiceHealth {
            status: "unavailable".to_string(),
            url: String::new(),
            latency_ms: None,
            error: Some("no ingest health URLs configured".to_string()),
        });
    }
    let total = checks.len();
    let healthy_count = checks.iter().filter(|c| c.status == "healthy").count();
    let max_latency_ms = checks.iter().filter_map(|c| c.latency_ms).max();
    let joined_urls = checks
        .iter()
        .map(|c| c.url.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if healthy_count == total {
        ServiceHealth {
            status: "healthy".to_string(),
            url: joined_urls,
            latency_ms: max_latency_ms,
            error: None,
        }
    } else {
        let failures: Vec<String> = checks
            .iter()
            .filter(|c| c.status != "healthy")
            .map(|c| {
                format!(
                    "{} ({})",
                    c.url,
                    c.error.as_deref().unwrap_or(c.status.as_str())
                )
            })
            .collect();
        let status = if healthy_count == 0 {
            "unavailable"
        } else {
            "degraded"
        };
        ServiceHealth {
            status: status.to_string(),
            url: joined_urls,
            latency_ms: max_latency_ms,
            error: Some(format!(
                "{healthy_count}/{total} ingest nodes healthy; failing: {}",
                failures.join("; ")
            )),
        }
    }
}

/// Overall `/health/detailed` status in `nano_ocsf` mode: never degrades solely
/// because ClickHouse or Vector are absent.
pub(crate) fn nano_ocsf_overall_status(
    postgres_healthy: bool,
    detection_ok: bool,
    disk_ok: bool,
) -> &'static str {
    if !postgres_healthy {
        "unhealthy"
    } else if !detection_ok || !disk_ok {
        "degraded"
    } else {
        "ok"
    }
}

/// Direct PostgreSQL liveness check without probing dead ClickHouse (`127.0.0.1:1`).
async fn check_postgres_only(pool: &sqlx::PgPool) -> (bool, u64, Option<String>) {
    let start = std::time::Instant::now();
    match tokio::time::timeout(
        std::time::Duration::from_secs(5),
        sqlx::query("SELECT 1").execute(pool),
    )
    .await
    {
        Ok(Ok(_)) => (true, start.elapsed().as_millis() as u64, None),
        Ok(Err(e)) => (false, start.elapsed().as_millis() as u64, Some(e.to_string())),
        Err(_) => (
            false,
            start.elapsed().as_millis() as u64,
            Some("PostgreSQL health check timed out".to_string()),
        ),
    }
}

/// Build the `nano/spool` NVMe disk volume from `NanoStoreStorageStats`.
pub(crate) fn build_nanostore_disk_volume(
    stats: &nanosiem_search::nano_ocsf::prevalence_cutover::NanoStoreStorageStats,
    band: &nanosiem_core::health::disk_monitor::EvictorBand,
) -> nanosiem_core::health::disk_monitor::DiskVolumeHealth {
    use nanosiem_core::health::disk_monitor::{
        classify_usage_from, human_bytes, warn_fraction_for, DiskComponent, DiskLevel,
        DiskVolumeHealth,
    };

    let warn = warn_fraction_for(DiskComponent::Nanostore, band);
    let (total_bytes, used_bytes, free_bytes, usage_fraction, level, detail) = match stats.fs_stats
    {
        Some(fs) => {
            let level = classify_usage_from(fs.usage_fraction, warn);
            let detail = format!(
                "{:.1}% used (nano/spool: {} across {} segments, WAL {})",
                fs.usage_fraction * 100.0,
                human_bytes(stats.total_size_bytes),
                stats.segment_count,
                human_bytes(stats.wal_bytes),
            );
            (
                Some(fs.total_bytes),
                Some(fs.used_bytes),
                Some(fs.available_bytes),
                Some(fs.usage_fraction),
                level,
                detail,
            )
        }
        None => (
            None,
            Some(stats.total_size_bytes),
            None,
            None,
            DiskLevel::Unknown,
            format!(
                "nano/spool holds {} across {} segments (filesystem stats unavailable)",
                human_bytes(stats.total_size_bytes),
                stats.segment_count,
            ),
        ),
    };

    DiskVolumeHealth {
        component: DiskComponent::Nanostore,
        host: None,
        name: "nano/spool".to_string(),
        path: Some(stats.data_dir.clone()),
        total_bytes,
        used_bytes,
        free_bytes,
        usage_fraction,
        level,
        detail,
        forecast: None,
        shared_with: None,
    }
}

async fn collect_nanostore_disk_health(
    state: &AppState,
) -> nanosiem_core::health::disk_monitor::DiskHealthReport {
    use nanosiem_core::health::disk_monitor::{
        apply_forecasts, load_samples, postgres_volume, DiskHealthReport, EvictorBand,
        PostgresCapacity,
    };

    let band = EvictorBand::from_env();
    let mut volumes = Vec::new();
    let mut notes = Vec::new();

    let nvme_vol = if let Some(ref nano) = state.nano_ocsf {
        let mut stats = nano.storage_stats();
        // WS3 P1-3: In Multi-VM mode `nanosiem-api`'s local `statvfs` measures its own cache
        // disk rather than ingest nodes' NVMe/WAL volumes; probe all `NANO_OCSF_INGEST_URLS`
        // `/health` endpoints to aggregate the worst ingest node's disk/WAL telemetry!
        if nano.is_multi_vm() {
            let probe_urls = resolve_nano_ocsf_ingest_probe_urls_dynamic(&state.pool).await;
            if let Ok(client) = nanosiem_core::internal_tls_client::nanostore_client_builder()
                .connect_timeout(std::time::Duration::from_secs(2))
                .timeout(std::time::Duration::from_secs(3))
                .redirect(reqwest::redirect::Policy::none())
                .build()
            {
                let probes = futures::future::join_all(probe_urls.iter().map(|url| {
                    let c = client.clone();
                    let u = url.clone();
                    async move {
                        let resp = c.get(&u).send().await.ok()?;
                        if !resp.status().is_success() {
                            return None;
                        }
                        resp.json::<serde_json::Value>().await.ok()
                    }
                }))
                .await;
                let mut worst_fs: Option<nanosiem_search::nano_ocsf::prevalence_cutover::NanoFsStats> = None;
                let mut total_wal_bytes = 0u64;
                for body in probes.into_iter().flatten() {
                    if let Some(wb) = body.get("wal_bytes").and_then(|v| v.as_u64()) {
                        total_wal_bytes = total_wal_bytes.saturating_add(wb);
                    }
                    let frac = body
                        .get("data_dir_disk_usage_fraction")
                        .and_then(|v| v.as_f64());
                    let total = body.get("data_dir_total_bytes").and_then(|v| v.as_u64());
                    let used = body.get("data_dir_used_bytes").and_then(|v| v.as_u64());
                    if let (Some(total_bytes), Some(used_bytes)) = (total, used) {
                        let available_bytes = total_bytes.saturating_sub(used_bytes);
                        let usage_fraction = frac.unwrap_or_else(|| {
                            if total_bytes > 0 {
                                used_bytes as f64 / total_bytes as f64
                            } else {
                                0.0
                            }
                        });
                        if worst_fs
                            .as_ref()
                            .is_none_or(|prev| usage_fraction > prev.usage_fraction)
                        {
                            worst_fs = Some(
                                nanosiem_search::nano_ocsf::prevalence_cutover::NanoFsStats {
                                    total_bytes,
                                    available_bytes,
                                    used_bytes,
                                    usage_fraction,
                                },
                            );
                        }
                    }
                }
                if let Some(fs) = worst_fs {
                    stats.fs_stats = Some(fs);
                }
                if total_wal_bytes > 0 {
                    stats.wal_bytes = total_wal_bytes;
                }
            }
        }
        let vol = build_nanostore_disk_volume(&stats, &band);
        volumes.push(vol.clone());
        Some(vol)
    } else {
        None
    };

    // Read PostgreSQL size directly (zero ClickHouse / Vector contact).
    let pg_db = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        sqlx::query_scalar::<_, i64>("SELECT pg_database_size(current_database())")
            .fetch_one(&state.pool),
    )
    .await;
    match pg_db {
        Ok(Ok(db_size)) => {
            let wal = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                sqlx::query_scalar::<_, i64>(
                    "SELECT COALESCE(sum(size), 0)::bigint FROM pg_ls_waldir()",
                )
                .fetch_one(&state.pool),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .map(|n| n.max(0) as u64);
            let capacity = PostgresCapacity::from_env(|k| std::env::var(k).ok());
            volumes.push(postgres_volume(
                db_size.max(0) as u64,
                wal,
                &capacity,
                nvme_vol.as_ref(),
            ));
        }
        Ok(Err(e)) => notes.push(format!("Could not read PostgreSQL database size: {e}")),
        Err(_) => notes.push("Reading PostgreSQL database size timed out.".to_string()),
    }

    let mut report = DiskHealthReport::new(volumes, notes);
    let samples = load_samples(&state.pool).await;
    apply_forecasts(&mut report, &samples, &band);
    report
}

const NANOSTORE_DISK_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(30);
static NANOSTORE_DISK_CACHE: std::sync::OnceLock<
    tokio::sync::Mutex<
        Option<(
            std::time::Instant,
            nanosiem_core::health::disk_monitor::DiskHealthReport,
        )>,
    >,
> = std::sync::OnceLock::new();

async fn cached_nanostore_disk_health(
    state: &AppState,
) -> nanosiem_core::health::disk_monitor::DiskHealthReport {
    let lock = NANOSTORE_DISK_CACHE.get_or_init(|| tokio::sync::Mutex::new(None));
    let mut guard = lock.lock().await;
    if let Some((at, report)) = guard.as_ref() {
        if at.elapsed() < NANOSTORE_DISK_CACHE_TTL {
            return report.clone();
        }
    }
    let report = collect_nanostore_disk_health(state).await;
    *guard = Some((std::time::Instant::now(), report.clone()));
    report
}

/// Public health check endpoint - returns minimal information
///
/// SECURITY: This endpoint is public and returns only "ok" or "error" status
/// to prevent information disclosure about system architecture.
/// Use /health/detailed (authenticated) for full diagnostics.
///
/// NAN-5390: `?strict=1` serves "error" with HTTP 503, for checks that only
/// read the status code (`helm test`, external monitors) and must see a
/// ClickHouse that refuses nano's login. Plain `/health` keeps its 200 +
/// body contract: Compose healthchecks, edge routing checks, the upgrader and
/// legacy k8s probes consume it, and a 503 there would unroute or restart the
/// API on every transient ClickHouse/shard blip (one replica down in HA fails
/// the all-shard probe). Kubernetes probes target `/livez`.
///
/// GET /health
#[utoipa::path(
    get,
    path = "/health",
    tag = "health",
    params(HealthQuery),
    responses(
        (status = 200, description = "Health status (always 200 without `strict`; read `status`)", body = PublicHealthResponse),
        (status = 503, description = "With `strict=1`: PostgreSQL or ClickHouse is down or refuses nano's login", body = PublicHealthResponse),
    ),
    security(())
)]
pub async fn health_check(
    State(state): State<AppState>,
    axum::extract::RawQuery(raw): axum::extract::RawQuery,
) -> (axum::http::StatusCode, Json<PublicHealthResponse>) {
    // Parsed by hand so a malformed query string can never turn a health
    // check into a 400 (the typed `Query` extractor rejects it).
    let query = HealthQuery::from_raw(raw.as_deref());
    let nano_ocsf_mode = is_nano_ocsf_mode(&state);
    let mut is_healthy = if nano_ocsf_mode {
        check_postgres_only(&state.pool).await.0
    } else {
        state.dual_pool().health_check().await.is_healthy()
    };

    // NAN-1728 (L-1): the DualPool `SELECT 1` only touches the LB-connected node,
    // so a cluster with a dead shard reports healthy while every distributed read
    // errors. When clustered, additionally require an all-shard probe to succeed.
    // Single-node skips the probe (`Ok(())`), so this is byte-identical there.
    if is_healthy && !nano_ocsf_mode {
        if let Err(e) = cluster_all_shard_ch_probe(state.dual_pool()).await {
            tracing::warn!("ClickHouse all-shard health probe failed: {}", e);
            is_healthy = false;
        }
    }

    let code = if is_healthy || !query.is_strict() {
        axum::http::StatusCode::OK
    } else {
        axum::http::StatusCode::SERVICE_UNAVAILABLE
    };
    (
        code,
        Json(PublicHealthResponse {
            status: if is_healthy { "ok" } else { "error" }.to_string(),
        }),
    )
}

#[utoipa::path(
    get, path = "/ready", tag = "health",
    responses(
        (status = 200, description = "API is ready", body = PublicHealthResponse),
        (status = 503, description = "API dependencies are unavailable", body = PublicHealthResponse),
    ),
    security(())
)]
pub async fn ready_check(State(state): State<AppState>) -> impl axum::response::IntoResponse {
    let ready = control_plane_ready(&state).await;
    let status = if ready { axum::http::StatusCode::OK }
        else { axum::http::StatusCode::SERVICE_UNAVAILABLE };
    (status, Json(PublicHealthResponse {
        status: if ready { "ready" } else { "not_ready" }.to_string(),
    }))
}

/// Shallow liveness/readiness probe (NAN-1786).
///
/// Returns 200 whenever the process is running and the HTTP server is
/// responsive — it deliberately touches NO dependencies. The listener only
/// binds after DualPool init + migrations (see `main.rs`), so "serving" already
/// implies "booted with deps present". This is what Kubernetes liveness (and
/// readiness) probes should target: gating them on a live PG/CH check — as
/// `/health` (deep PG+CH+shards) and `/ready` (control-plane) do — restart-storms
/// or de-pools every replica on a transient backend blip. `/health` and `/ready`
/// remain for monitoring/dashboards, not for k8s probes.
#[utoipa::path(
    get, path = "/livez", tag = "health",
    responses((status = 200, description = "Process is alive", body = PublicHealthResponse)),
    security(())
)]
pub async fn livez() -> Json<PublicHealthResponse> {
    Json(PublicHealthResponse {
        status: "alive".to_string(),
    })
}

/// Detailed health check endpoint (authenticated)
///
/// Returns health status for all configured databases and downstream services.
/// In dual mode, checks both PostgreSQL and ClickHouse.
/// Also checks ingest (Vector) and the Search Service (port 3002).
/// Propagates X-Request-ID header to downstream services for distributed tracing.
///
/// SECURITY: This endpoint requires authentication to prevent information disclosure.
///
/// Requirements: 1.4, 4.4, 7.3, 8.3, 9.5
///
/// GET /health/detailed (authenticated)
#[utoipa::path(
    get,
    path = "/health/detailed",
    tag = "health",
    responses(
        (status = 200, description = "Detailed health status with database and service diagnostics", body = DualHealthResponse),
    ),
    security(
        ("bearer_auth" = []),
        ("api_key" = [])
    )
)]
pub async fn health_check_detailed(
    State(state): State<AppState>,
    Extension(auth): Extension<crate::middleware::AuthContext>,
    request_id: Option<Extension<RequestId>>,
) -> Result<Json<DualHealthResponse>, crate::error::ApiError> {
    // NAN-2070: this response leaks internal service URLs, database/service
    // topology, latencies, and raw backend/HTTP error strings that the public
    // `/health` endpoint intentionally suppresses. Gate it on the privileged
    // `settings:system` capability, not the broad read-only `settings:view`.
    crate::middleware::ensure_permission(&auth, nanosiem_core::auth::permissions::SETTINGS_SYSTEM)?;

    let nano_ocsf_mode = is_nano_ocsf_mode(&state);

    // NAN-5387 + WS3 P1-6: probe the services each topology actually runs, covering ALL
    // `NANO_OCSF_INGEST_URLS` in Multi-VM so dead sibling ingest replicas are never masked.
    let DownstreamProbeUrls {
        ingest: default_ingest_url,
        search: search_url,
    } = downstream_probe_urls(|key| std::env::var(key).ok());
    let nano_ingest_urls = if nano_ocsf_mode {
        resolve_nano_ocsf_ingest_probe_urls_dynamic(&state.pool).await
    } else {
        Vec::new()
    };

    // Extract request ID for propagation
    let rid = request_id.as_ref().map(|r| r.0.as_str());

    // Check downstream services in parallel, propagating request ID
    let (ingest_health, mut search_health) = if nano_ocsf_mode {
        tokio::join!(
            check_nano_ocsf_ingest_cluster_health(&nano_ingest_urls, rid),
            check_service_health(&search_url, rid)
        )
    } else {
        tokio::join!(
            check_service_health(&default_ingest_url, rid),
            check_service_health(&search_url, rid)
        )
    };

    // In embedded `nano_ocsf` mode, `nanosiem-api` mounts `NanoOcsfBackend` in-process, so
    // search is healthy locally even when no separate `nano-search` container is deployed.
    if nano_ocsf_mode && search_health.status != "healthy" {
        if let Some(ref nano) = state.nano_ocsf {
            let summary = nano.health_summary();
            search_health = ServiceHealth {
                status: "healthy".to_string(),
                url: format!(
                    "nano-spool://{} ({} segments, {} rows)",
                    nano.store().data_dir().display(),
                    summary.segments,
                    summary.total_rows
                ),
                latency_ms: Some(0),
                error: None,
            };
        }
    }

    // NAN-5564: a single node's Vector does not start (its ports refuse
    // connections) until this api has rendered the pipeline for this release.
    // Say so here instead of a bare "unavailable".
    let ingest_health = if nano_ocsf_mode {
        ingest_health
    } else {
        gated_ingest_health(
            ingest_health,
            state.parser_service.vector_config().pipeline_identity_pending().await,
        )
    };
    let services_health = DownstreamServicesHealth {
        ingest: ingest_health,
        search: search_health,
    };

    // In `nano_ocsf` mode, check PostgreSQL directly — NEVER probe dead ClickHouse (`127.0.0.1:1`).
    let (postgres_healthy, postgres_latency_ms, postgres_error, mut clickhouse_healthy, clickhouse_latency_ms, mut clickhouse_error) =
        if nano_ocsf_mode {
            let (pg_ok, pg_lat, pg_err) = check_postgres_only(&state.pool).await;
            (pg_ok, pg_lat, pg_err, true, 0, None)
        } else {
            let health_status = state.dual_pool().health_check().await;
            (
                health_status.postgres_healthy,
                health_status.postgres_latency_ms,
                health_status.postgres_error,
                health_status.clickhouse_healthy,
                health_status.clickhouse_latency_ms,
                health_status.clickhouse_error,
            )
        };

    // NAN-1728 (L-1): on a cluster, downgrade ClickHouse to error when the
    // all-shard probe fails even though the LB-connected node answered `SELECT 1`
    // — a dead shard would otherwise report healthy. Single-node skips the probe
    // (`Ok(())`), so `clickhouse_healthy` is unchanged and this is byte-identical.
    if !nano_ocsf_mode && clickhouse_healthy {
        if let Err(e) = cluster_all_shard_ch_probe(state.dual_pool()).await {
            tracing::warn!("ClickHouse all-shard health probe failed: {}", e);
            clickhouse_healthy = false;
            clickhouse_error = Some(format!("all-shard probe failed: {e}"));
        }
    }

    let is_healthy = postgres_healthy && clickhouse_healthy;

    let postgres_health = DatabaseHealth {
        status: if postgres_healthy { "connected" } else { "error" }.to_string(),
        latency_ms: postgres_latency_ms,
        error: postgres_error,
    };

    let clickhouse_health = if nano_ocsf_mode {
        None
    } else {
        Some(DatabaseHealth {
            status: if clickhouse_healthy { "connected" } else { "error" }.to_string(),
            latency_ms: clickhouse_latency_ms,
            error: clickhouse_error,
        })
    };

    let ingest_ok = services_health.ingest.status == "healthy";
    let search_ok = services_health.search.status == "healthy";

    // NAN-5424: a rule that cannot persist its matches, or a detection
    // window recorded as never evaluated, degrades the platform status.
    let detection = if postgres_healthy {
        match nanosiem_core::detection::health::read_execution_health(&state.pool).await {
            Ok(health) => Some(health),
            Err(e) => {
                tracing::warn!("Detection execution health read failed: {}", e);
                None
            }
        }
    } else {
        None
    };
    let detection_ok = detection.as_ref().is_none_or(|d| d.status == "ok");

    // NAN-5450: disk usage. In `nano_ocsf` mode report real nanostore NVMe + PostgreSQL
    // disk metrics instead of probing dead ClickHouse / Vector.
    let disk = if nano_ocsf_mode {
        cached_nanostore_disk_health(&state).await
    } else {
        nanosiem_core::health::disk_monitor::cached_disk_health(state.dual_pool()).await
    };
    let disk_ok = disk.status < nanosiem_core::health::disk_monitor::DiskLevel::Critical;

    let overall_status = if nano_ocsf_mode {
        let base = nano_ocsf_overall_status(postgres_healthy, detection_ok, disk_ok);
        if base == "ok" && services_health.ingest.status == "degraded" {
            "degraded"
        } else {
            base
        }
    } else if is_healthy {
        if !detection_ok || !disk_ok {
            "degraded"
        } else if ingest_ok && search_ok {
            "ok"
        } else if services_health.ingest.status == "unavailable"
            && services_health.search.status == "unavailable"
        {
            // Services not deployed yet
            "ok"
        } else {
            "degraded"
        }
    } else {
        "unhealthy"
    };

    let database_status = if nano_ocsf_mode {
        if postgres_healthy {
            "postgres + nano/spool".to_string()
        } else {
            "postgres error".to_string()
        }
    } else if is_healthy {
        "all connected".to_string()
    } else if postgres_healthy {
        "clickhouse error".to_string()
    } else if clickhouse_healthy {
        "postgres error".to_string()
    } else {
        "both databases error".to_string()
    };

    Ok(Json(DualHealthResponse {
        status: overall_status.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        database: database_status,
        postgres: postgres_health,
        clickhouse: clickhouse_health,
        dual_mode_enabled: !nano_ocsf_mode,
        services: Some(services_health),
        detection,
        disk: Some(disk),
    }))
}

/// NAN-5450: what the admin disk banner shows.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct DiskAlertResponse {
    /// Worst level over the data disks: `ok` / `unknown` show nothing,
    /// `warning` (80 %) a notice on Settings -> Storage, `critical` (90 %, or
    /// forecast to fill within 24 hours) a banner on every page, `imminent`
    /// (95 %) a red banner that cannot be dismissed.
    pub level: nanosiem_core::health::disk_monitor::DiskLevel,
    /// Disks at warning or worse, each underlying disk once, worst first.
    /// Each carries its free bytes, usage, growth rate and forecast.
    pub disks: Vec<nanosiem_core::health::disk_monitor::DiskVolumeHealth>,
    /// Whether ingestion is paused right now (by disk pressure or an admin).
    pub ingestion_paused: bool,
    /// `disk_pressure` or `manual` while paused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingestion_pause_source: Option<String>,
    /// Usage fractions the levels start at.
    pub warn_fraction: f64,
    pub critical_fraction: f64,
    pub imminent_fraction: f64,
    /// The disk-full recovery runbook.
    pub runbook: String,
    pub checked_at: chrono::DateTime<chrono::Utc>,
}

/// Disk space alert for the admin banner
///
/// The data disks (ClickHouse, PostgreSQL, Vector disk buffers) at 80 % or
/// more, with the growth forecast, and whether ingestion is paused. Polled by
/// the web app for `settings:system` holders. Cached for 30 seconds.
#[utoipa::path(
    get,
    path = "/api/system/disk-alert",
    tag = "system",
    responses(
        (status = 200, description = "Disk space alert", body = DiskAlertResponse),
        (status = 403, description = "Missing settings:system", body = crate::error::ErrorResponse)
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_disk_alert(
    State(state): State<AppState>,
    Extension(auth): Extension<crate::middleware::AuthContext>,
) -> Result<Json<DiskAlertResponse>, crate::error::ApiError> {
    use nanosiem_core::health::disk_monitor::{self, DiskLevel};
    crate::middleware::ensure_permission(&auth, nanosiem_core::auth::permissions::SETTINGS_SYSTEM)?;
    let report = if is_nano_ocsf_mode(&state) {
        cached_nanostore_disk_health(&state).await
    } else {
        disk_monitor::cached_disk_health(state.dual_pool()).await
    };
    let disks: Vec<_> = report.alarming_disks().into_iter().cloned().collect();
    let level = disks.first().map(|d| d.level).unwrap_or(if report.status == DiskLevel::Unknown {
        DiskLevel::Unknown
    } else {
        DiskLevel::Ok
    });
    let pause = state.ingestion_pause.state().await.ok();
    Ok(Json(DiskAlertResponse {
        level,
        disks,
        ingestion_paused: pause.as_ref().is_some_and(|p| p.paused),
        ingestion_pause_source: pause
            .as_ref()
            .filter(|p| p.paused)
            .and_then(|p| p.source)
            .map(|s| serde_json::to_value(s).ok().and_then(|v| v.as_str().map(String::from)).unwrap_or_default()),
        warn_fraction: report.warn_fraction,
        critical_fraction: report.critical_fraction,
        imminent_fraction: report.imminent_fraction,
        runbook: disk_monitor::DISK_FULL_RUNBOOK.to_string(),
        checked_at: report.checked_at,
    }))
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(health_check, ready_check, livez, health_check_detailed, get_disk_alert),
    components(schemas(
        PublicHealthResponse,
        HealthResponse,
        DualHealthResponse,
        DatabaseHealth,
        DownstreamServicesHealth,
        ServiceHealth,
        nanosiem_core::detection::health::DetectionExecutionHealth,
        nanosiem_core::health::disk_monitor::DiskHealthReport,
        nanosiem_core::health::disk_monitor::DiskVolumeHealth,
        nanosiem_core::health::disk_monitor::DiskLevel,
        nanosiem_core::health::disk_monitor::DiskComponent,
        nanosiem_core::health::disk_monitor::DiskForecast,
        nanosiem_core::health::disk_monitor::VectorDeadLetter,
        DiskAlertResponse
    ))
)]
pub struct HealthApiDoc;

#[cfg(test)]
#[path = "health_tests.rs"]
mod tests;

#[cfg(test)]
mod nano_ocsf_health_tests {
    use super::*;
    use nanosiem_core::health::disk_monitor::{DiskComponent, DiskLevel, EvictorBand};
    use nanosiem_search::nano_ocsf::prevalence_cutover::{NanoFsStats, NanoStoreStorageStats};

    #[test]
    fn nano_ocsf_ingest_probe_url_prefers_explicit_then_ingest_url_then_port() {
        let lookup = |vars: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |key: &str| {
                owned
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
            }
        };

        assert_eq!(
            nano_ocsf_ingest_probe_url(lookup(&[])),
            "http://127.0.0.1:18080/health"
        );
        assert_eq!(
            nano_ocsf_ingest_probe_url(lookup(&[("NANO_OCSF_INGEST_PORT", "19090")])),
            "http://127.0.0.1:19090/health"
        );
        assert_eq!(
            nano_ocsf_ingest_probe_url(lookup(&[(
                "NANO_OCSF_INGEST_URL",
                "http://10.0.0.5:18080/ingest"
            )])),
            "http://10.0.0.5:18080/health"
        );
        assert_eq!(
            nano_ocsf_ingest_probe_url(lookup(&[
                ("INGEST_SERVICE_URL", "http://custom-ingest:8080/healthz"),
                ("NANO_OCSF_INGEST_URL", "http://10.0.0.5:18080/ingest"),
            ])),
            "http://custom-ingest:8080/healthz"
        );
    }

    #[test]
    fn nano_ocsf_overall_status_is_ok_when_pg_detection_and_disk_are_healthy() {
        assert_eq!(nano_ocsf_overall_status(true, true, true), "ok");
        assert_eq!(nano_ocsf_overall_status(true, false, true), "degraded");
        assert_eq!(nano_ocsf_overall_status(true, true, false), "degraded");
        assert_eq!(nano_ocsf_overall_status(false, true, true), "unhealthy");
    }

    #[test]
    fn nanostore_disk_volume_reports_real_nvme_usage_and_levels() {
        let base_stats = NanoStoreStorageStats {
            data_dir: "/var/lib/nanostore".to_string(),
            total_size_bytes: 50 * 1024 * 1024,
            total_size_pretty: "50.00 MB".to_string(),
            uncompressed_size_bytes: 500 * 1024 * 1024,
            compression_ratio: 10.0,
            row_count: 100_000,
            segment_count: 6,
            utc_day_partition_count: 3,
            l0_segments: 2,
            l0_bytes: 10 * 1024 * 1024,
            l0_rows: 20_000,
            l1_segments: 2,
            l1_bytes: 20 * 1024 * 1024,
            l1_rows: 40_000,
            l2_segments: 2,
            l2_bytes: 20 * 1024 * 1024,
            l2_rows: 40_000,
            wal_bytes: 1024 * 1024,
            oldest_log: None,
            newest_log: None,
            fs_stats: Some(NanoFsStats {
                total_bytes: 100 * 1024 * 1024 * 1024,
                available_bytes: 70 * 1024 * 1024 * 1024,
                used_bytes: 30 * 1024 * 1024 * 1024,
                usage_fraction: 0.30,
            }),
            estimated_retention_days: Some(90.0),
            configured_retention_days: Some(30),
            max_data_bytes: 0,
        };

        let vol = build_nanostore_disk_volume(&base_stats, &EvictorBand::DEFAULT);
        assert_eq!(vol.component, DiskComponent::Nanostore);
        assert_eq!(vol.name, "nano/spool");
        assert_eq!(vol.level, DiskLevel::Ok);
        assert_eq!(vol.path.as_deref(), Some("/var/lib/nanostore"));
        assert!(vol.detail.contains("nano/spool:"));
        assert!(vol.detail.contains("6 segments"));

        let mut no_fs_stats = base_stats.clone();
        no_fs_stats.fs_stats = None;
        let unknown_vol = build_nanostore_disk_volume(&no_fs_stats, &EvictorBand::DEFAULT);
        assert_eq!(unknown_vol.level, DiskLevel::Unknown);
        assert!(unknown_vol.detail.contains("nano/spool holds"));

        let mut crit_stats = base_stats.clone();
        crit_stats.fs_stats = Some(NanoFsStats {
            total_bytes: 100,
            available_bytes: 8,
            used_bytes: 92,
            usage_fraction: 0.92,
        });
        let crit_vol = build_nanostore_disk_volume(&crit_stats, &EvictorBand::DEFAULT);
        assert_eq!(crit_vol.level, DiskLevel::Critical);
    }

    #[test]
    fn ws3_p1_6_ingest_probe_urls_and_cluster_health_rollup_detect_partial_node_failure() {
        let lookup = |vars: &[(&str, &str)]| {
            let owned: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |key: &str| {
                owned
                    .iter()
                    .find(|(k, _)| k == key)
                    .map(|(_, v)| v.clone())
            }
        };

        let urls = nano_ocsf_ingest_probe_urls(lookup(&[(
            "NANO_OCSF_INGEST_URLS",
            "http://ingest-1:18080/ingest, http://ingest-2:18080, http://ingest-1:18080/health",
        )]));
        assert_eq!(
            urls,
            vec![
                "http://ingest-1:18080/health".to_string(),
                "http://ingest-2:18080/health".to_string(),
            ]
        );

        let mk_ok = |url: &str| ServiceHealth {
            status: "healthy".to_string(),
            url: url.to_string(),
            latency_ms: Some(10),
            error: None,
        };
        let mk_dead = |url: &str| ServiceHealth {
            status: "unavailable".to_string(),
            url: url.to_string(),
            latency_ms: None,
            error: Some("connection refused".to_string()),
        };

        // 2/2 healthy -> healthy
        let all_ok = rollup_ingest_cluster_health(vec![
            mk_ok("http://ingest-1:18080/health"),
            mk_ok("http://ingest-2:18080/health"),
        ]);
        assert_eq!(all_ok.status, "healthy");
        assert!(all_ok.error.is_none());

        // 1/2 unhealthy -> degraded (never masked as healthy by checking only the first URL!)
        let partial = rollup_ingest_cluster_health(vec![
            mk_ok("http://ingest-1:18080/health"),
            mk_dead("http://ingest-2:18080/health"),
        ]);
        assert_eq!(partial.status, "degraded");
        assert!(
            partial.error.as_deref().unwrap_or("").contains("1/2"),
            "partial failure error should mention 1/2 healthy: {:?}",
            partial.error
        );

        // 0/2 healthy -> unavailable
        let all_dead = rollup_ingest_cluster_health(vec![
            mk_dead("http://ingest-1:18080/health"),
            mk_dead("http://ingest-2:18080/health"),
        ]);
        assert_eq!(all_dead.status, "unavailable");
    }
}
