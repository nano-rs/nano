// SPDX-License-Identifier: AGPL-3.0-or-later

//! Two-tier historical back-parsing (`NAN-6107`):
//!
//! 1. **Fast Auto Back-Parse** ([`run_fast_recent_backparse`]):
//!    Synchronously re-parses the most recent 20 minutes of unparsed (`class_uid = 0`)
//!    events immediately after a parser promotion or log-source deploy, flushing live
//!    ingest buffers first (`flush_first: true`) and capping row work (`max_rows: 50_000`).
//! 2. **Slow-Lane Historical Back-Parse** ([`BackparseJobRegistry`]):
//!    Processes older historical segments in small chunks (`max_segments: 2`,
//!    `max_rows: 25_000`) serialized behind a single global concurrency permit
//!    (`Semaphore::new(1)`) with cooperative tick pauses (`750ms`) and `/health`
//!    backpressure awareness so live ingestion and search are never impacted.
//!
//! Endpoints:
//! - `GET    /api/log-sources/{id}/backparse` (`log_sources:view`)
//! - `POST   /api/log-sources/{id}/backparse` (`log_sources:deploy` OR `parsers:edit`)
//! - `DELETE /api/log-sources/{id}/backparse` (`log_sources:deploy` OR `parsers:edit`)

use axum::{
    extract::{Path, State},
    http::StatusCode,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use nanosiem_core::auth::permissions;
use nanosiem_parsers::log_sources::LogSource;
use nanosiem_core::typeid::{self, TypeIdParam};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

use crate::error::ApiError;
use crate::handlers::parsers_forge::{
    log_source_allowed_for_scope, try_derive_tenant_id,
    resolve_internal_control_token, INTERNAL_CONTROL_TOKEN_HEADER,
};
use crate::middleware::{ensure_permission, AuthContext};
use crate::state::AppState;

/// Default inter-tick sleep for slow-lane historical back-parsing.
pub const SLOW_LANE_TICK_SLEEP: Duration = Duration::from_millis(750);

/// Default fast auto back-parse lookback window in minutes.
pub const DEFAULT_FAST_BACKPARSE_WINDOW_MINS: u64 = 20;

/// Default fast auto back-parse row cap per source_type per node.
pub const DEFAULT_FAST_BACKPARSE_MAX_ROWS: u64 = 50_000;

const FAST_BACKPARSE_HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const PROBE_HTTP_TIMEOUT: Duration = Duration::from_secs(8);
const SLOW_LANE_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const SLOW_LANE_HEALTH_TIMEOUT: Duration = Duration::from_secs(5);
const SLOW_LANE_MAX_SEGMENTS_PER_TICK: usize = 2;
const SLOW_LANE_MAX_ROWS_PER_TICK: u64 = 25_000;
const SLOW_LANE_MAX_HEALTH_BACKOFFS: usize = 20;
const SLOW_LANE_MAX_CONFLICT_RETRIES: usize = 30;
const DEFAULT_GC_GRACE_SECS: u64 = 30;
const MAX_COMPLETED_JOBS: usize = 512;

/// Generic transport names on `LogSource.source_type` that describe delivery transport
/// rather than the logical feed slug carried in `match_values` or the source name.
const GENERIC_TRANSPORT_SOURCE_TYPES: &[&str] = &[
    "routed",
    "splunk_hec",
    "http",
    "http_json",
    "http_server",
    "syslog",
    "webhook",
    "otlp",
    "kafka",
    "aws_s3",
    "gcp_pubsub",
    "azure_event_hubs",
];

// =============================================================================
// Public API Structs
// =============================================================================

/// Result of the immediate post-promote fast back-parse window (plus optional slow-lane job).
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct BackparseSummary {
    pub attempted: bool,
    pub window_mins: u64,
    pub rows_scanned: u64,
    pub rows_reparsed: u64,
    pub rows_reclassified: u64,
    pub segments_replaced: usize,
    pub older_unparsed_segments: usize,
    pub older_unparsed_rows: u64,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub slow_job: Option<BackparseJobSnapshot>,
}

/// Live status snapshot of a slow-lane historical back-parse job for a log source.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct BackparseJobSnapshot {
    pub job_id: String,
    pub log_source_id: String,
    pub tenant_id: String,
    pub source_type: String,
    /// `"idle" | "queued" | "running" | "completed" | "cancelled" | "failed"`
    pub status: String,
    pub segments_replaced: usize,
    pub rows_scanned: u64,
    pub rows_reparsed: u64,
    pub rows_reclassified: u64,
    pub remaining_segments: usize,
    pub remaining_rows: u64,
    pub initial_unparsed_segments: usize,
    pub initial_unparsed_rows: u64,
    pub started_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub error: Option<String>,
}

// =============================================================================
// Internal Storage Reparse Wire Contract (`POST /internal/storage/reparse`)
// =============================================================================

#[derive(Debug, Clone, Serialize)]
struct StorageReparseRequest {
    tenant_id: String,
    source_type: Option<String>,
    class_uid: Option<u32>,
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    max_rows: Option<u64>,
    max_segments: Option<usize>,
    newest_first: bool,
    flush_first: bool,
    dry_run: bool,
    gc_grace_secs: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct StorageReparseReport {
    #[serde(default)]
    #[allow(dead_code)]
    segments_scanned: usize,
    #[serde(default)]
    segments_matched: usize,
    #[serde(default)]
    segments_replaced: usize,
    #[serde(default)]
    #[allow(dead_code)]
    segments_written: usize,
    #[serde(default)]
    rows_scanned: u64,
    #[serde(default)]
    rows_reparsed: u64,
    #[serde(default)]
    rows_reclassified: u64,
    #[serde(default)]
    #[allow(dead_code)]
    rows_unchanged: u64,
    #[serde(default)]
    #[allow(dead_code)]
    dry_run: bool,
    #[serde(default)]
    #[allow(dead_code)]
    replaced_segment_ids: Vec<String>,
    #[serde(default)]
    #[allow(dead_code)]
    written_segment_ids: Vec<String>,
    #[serde(default)]
    remaining_matching_segments: usize,
    #[serde(default)]
    remaining_matching_rows: u64,
    #[serde(default)]
    older_unparsed_segments: usize,
    #[serde(default)]
    older_unparsed_rows: u64,
    #[serde(default)]
    duration_ms: u64,
}

// =============================================================================
// Helpers: Source Type Normalization & HTTP Client
// =============================================================================

/// Deduplicate `source_types` preserving order (trimmed, non-empty, case-insensitive).
pub fn dedupe_source_types(source_types: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in source_types {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn dedupe_base_urls(urls: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in urls {
        let norm = raw.trim().trim_end_matches('/');
        if norm.is_empty() {
            continue;
        }
        if seen.insert(norm.to_string()) {
            out.push(norm.to_string());
        }
    }
    out
}

fn is_generic_transport(raw: &str) -> bool {
    let lc = raw.trim().to_ascii_lowercase();
    GENERIC_TRANSPORT_SOURCE_TYPES.contains(&lc.as_str())
}

/// Resolve the canonical `source_type` slug for a [`LogSource`] by checking:
/// 1. First non-empty entry in `match_values`
/// 2. Non-generic `source_type`
/// 3. Slugged `name` (`vector_naming::safe_name`), falling back to `source_type`.
pub fn resolve_canonical_source_type(source: &LogSource) -> String {
    if let Some(ref vals) = source.match_values {
        if let Some(first) = vals.iter().map(|s| s.trim()).find(|s| !s.is_empty()) {
            return first.to_string();
        }
    }
    let st = source.source_type.trim();
    if !st.is_empty() && !is_generic_transport(st) {
        return st.to_string();
    }
    let slug = nanosiem_core::vector_naming::safe_name(&source.name);
    if !slug.trim().is_empty() {
        return slug;
    }
    st.to_string()
}

/// Collect all deduplicated candidate `source_type` values for a deployed [`LogSource`]
/// (its `match_values`, non-generic `source_type`, and route key).
pub fn collect_log_source_backparse_types(source: &LogSource) -> Vec<String> {
    let mut candidates = Vec::new();
    if let Some(ref vals) = source.match_values {
        for v in vals {
            candidates.push(v.clone());
        }
    }
    let st = source.source_type.trim();
    if !st.is_empty() && !is_generic_transport(st) {
        candidates.push(st.to_string());
    }
    let route_key = nanosiem_parsers::log_sources::connect::source_route_key(source);
    if !route_key.trim().is_empty() {
        candidates.push(route_key);
    }
    if candidates.is_empty() && !st.is_empty() {
        candidates.push(st.to_string());
    }
    dedupe_source_types(&candidates)
}

fn build_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    nanosiem_core::internal_tls_client::nanostore_client_builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|e| format!("failed to build backparse HTTP client: {e}"))
}

enum ReparsePostOutcome {
    Ok(StorageReparseReport),
    Conflict(String),
    Error(String),
}

async fn post_storage_reparse(
    client: &reqwest::Client,
    base_url: &str,
    internal_token: Option<&str>,
    body: &StorageReparseRequest,
) -> ReparsePostOutcome {
    let url = format!("{}/internal/storage/reparse", base_url.trim_end_matches('/'));
    let mut req = client.post(&url).json(body);
    let tid = body.tenant_id.trim();
    if !tid.is_empty() {
        req = req.header("X-Tenant-Id", tid);
    }
    if let Some(tok) = internal_token.map(str::trim).filter(|s| !s.is_empty()) {
        req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => return ReparsePostOutcome::Error(format!("{url}: {e}")),
    };
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if status == reqwest::StatusCode::CONFLICT {
        return ReparsePostOutcome::Conflict(if text.trim().is_empty() {
            "409 Conflict".to_string()
        } else {
            text
        });
    }
    if !status.is_success() {
        let detail = serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .and_then(|v| {
                v.get("error")
                    .or_else(|| v.get("message"))
                    .and_then(|s| s.as_str())
                    .map(str::to_owned)
            })
            .unwrap_or_else(|| text.chars().take(240).collect());
        return ReparsePostOutcome::Error(format!(
            "{url}: HTTP {} ({})",
            status.as_u16(),
            detail.trim()
        ));
    }
    match serde_json::from_str::<StorageReparseReport>(&text) {
        Ok(report) => ReparsePostOutcome::Ok(report),
        Err(e) => ReparsePostOutcome::Error(format!("{url}: invalid reparse report JSON: {e}")),
    }
}

async fn check_node_backpressured(client: &reqwest::Client, base_url: &str) -> bool {
    let url = format!("{}/health", base_url.trim_end_matches('/'));
    let Ok(resp) = client.get(&url).send().await else {
        // Best-effort health check: let the subsequent reparse call surface connectivity errors.
        return false;
    };
    if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return true;
    }
    if !resp.status().is_success() {
        return false;
    }
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return false;
    };
    let status_paused = body
        .get("status")
        .and_then(|v| v.as_str())
        .is_some_and(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "paused" | "degraded"));
    let flag = |key: &str| body.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
    status_paused
        || flag("paused")
        || flag("ingestion_paused")
        || flag("disk_pressure")
        || flag("disk_backpressured")
        || flag("disk_emergency_paused")
        || flag("wal_cap_exceeded")
}

// =============================================================================
// Fast Auto Back-Parse & Lightweight Unparsed Count Probe
// =============================================================================

/// Execute a bounded, fast post-promote back-parse across all `ingest_base_urls` for the last
/// `window_mins` minutes of `class_uid = 0` events.
///
/// Never fails or panics: any per-node error is captured in `summary.error` while still
/// returning `attempted: true` and summing all successful node counts.
pub async fn run_fast_recent_backparse(
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    tenant_id: &str,
    source_types: &[String],
    window_mins: u64,
    max_rows: u64,
) -> BackparseSummary {
    let nodes = dedupe_base_urls(ingest_base_urls);
    let deduped_sources = dedupe_source_types(source_types);
    if nodes.is_empty() || deduped_sources.is_empty() {
        return BackparseSummary {
            attempted: false,
            window_mins,
            ..Default::default()
        };
    }

    let started = Instant::now();
    let client = match build_http_client(FAST_BACKPARSE_HTTP_TIMEOUT) {
        Ok(c) => c,
        Err(err) => {
            return BackparseSummary {
                attempted: true,
                window_mins,
                duration_ms: started.elapsed().as_millis() as u64,
                error: Some(err),
                ..Default::default()
            };
        }
    };

    let now_ms = Utc::now().timestamp_millis();
    let window_ms = (window_mins as i64).saturating_mul(60_000);
    let since_ms = now_ms.saturating_sub(window_ms);

    // Fan out across distinct ingest nodes in parallel, but run distinct `source_types`
    // sequentially per node so two requests never self-collide on a node's single reparse permit.
    let node_futs = nodes.into_iter().map(|base| {
        let client = client.clone();
        let sources = deduped_sources.clone();
        let tenant = tenant_id.to_string();
        let token = internal_token.map(str::to_owned);
        async move {
            let mut node_rows_scanned = 0u64;
            let mut node_rows_reparsed = 0u64;
            let mut node_rows_reclassified = 0u64;
            let mut node_segments_replaced = 0usize;
            let mut node_older_segments = 0usize;
            let mut node_older_rows = 0u64;
            let mut node_reported_duration = 0u64;
            let mut node_errors: Vec<String> = Vec::new();

            for st in sources {
                let req = StorageReparseRequest {
                    tenant_id: tenant.clone(),
                    source_type: Some(st.clone()),
                    class_uid: Some(0),
                    since_ms: Some(since_ms),
                    until_ms: None,
                    max_rows: Some(max_rows),
                    max_segments: None,
                    newest_first: true,
                    flush_first: true,
                    dry_run: false,
                    gc_grace_secs: DEFAULT_GC_GRACE_SECS,
                };
                match post_storage_reparse(&client, &base, token.as_deref(), &req).await {
                    ReparsePostOutcome::Ok(report) => {
                        node_rows_scanned = node_rows_scanned.saturating_add(report.rows_scanned);
                        node_rows_reparsed =
                            node_rows_reparsed.saturating_add(report.rows_reparsed);
                        node_rows_reclassified =
                            node_rows_reclassified.saturating_add(report.rows_reclassified);
                        node_segments_replaced =
                            node_segments_replaced.saturating_add(report.segments_replaced);
                        node_older_segments =
                            node_older_segments.saturating_add(report.older_unparsed_segments);
                        node_older_rows =
                            node_older_rows.saturating_add(report.older_unparsed_rows);
                        node_reported_duration =
                            node_reported_duration.saturating_add(report.duration_ms);
                    }
                    ReparsePostOutcome::Conflict(msg) => {
                        node_errors.push(format!("{base} ({st}): 409 Conflict ({msg})"));
                    }
                    ReparsePostOutcome::Error(msg) => {
                        node_errors.push(format!("{base} ({st}): {msg}"));
                    }
                }
            }

            (
                node_rows_scanned,
                node_rows_reparsed,
                node_rows_reclassified,
                node_segments_replaced,
                node_older_segments,
                node_older_rows,
                node_reported_duration,
                node_errors,
            )
        }
    });

    let results = futures::future::join_all(node_futs).await;
    let mut summary = BackparseSummary {
        attempted: true,
        window_mins,
        ..Default::default()
    };
    let mut max_reported_duration = 0u64;
    let mut all_errors = Vec::new();
    for (scanned, reparsed, reclassified, replaced, older_segs, older_rows, reported_ms, errs) in
        results
    {
        summary.rows_scanned = summary.rows_scanned.saturating_add(scanned);
        summary.rows_reparsed = summary.rows_reparsed.saturating_add(reparsed);
        summary.rows_reclassified = summary.rows_reclassified.saturating_add(reclassified);
        summary.segments_replaced = summary.segments_replaced.saturating_add(replaced);
        summary.older_unparsed_segments =
            summary.older_unparsed_segments.saturating_add(older_segs);
        summary.older_unparsed_rows = summary.older_unparsed_rows.saturating_add(older_rows);
        max_reported_duration = max_reported_duration.max(reported_ms);
        all_errors.extend(errs);
    }

    summary.duration_ms = (started.elapsed().as_millis() as u64).max(max_reported_duration);
    if !all_errors.is_empty() {
        summary.error = Some(all_errors.join("; "));
    }
    summary
}

/// Probe live counts of unparsed (`class_uid = 0`) segments and rows for `(tenant_id, source_type)`
/// across all `ingest_base_urls` using a metadata-only dry run (`max_segments: 0`, `dry_run: true`).
pub async fn probe_unparsed_counts(
    ingest_base_urls: &[String],
    internal_token: Option<&str>,
    tenant_id: &str,
    source_type: &str,
) -> (usize, u64, Option<String>) {
    let nodes = dedupe_base_urls(ingest_base_urls);
    let source_type_trimmed = source_type.trim();
    if nodes.is_empty() || source_type_trimmed.is_empty() {
        return (0, 0, None);
    }

    let client = match build_http_client(PROBE_HTTP_TIMEOUT) {
        Ok(c) => c,
        Err(err) => return (0, 0, Some(err)),
    };

    let req = StorageReparseRequest {
        tenant_id: tenant_id.to_string(),
        source_type: Some(source_type_trimmed.to_string()),
        class_uid: Some(0),
        since_ms: None,
        until_ms: None,
        max_rows: None,
        max_segments: Some(0),
        newest_first: true,
        flush_first: false,
        dry_run: true,
        gc_grace_secs: DEFAULT_GC_GRACE_SECS,
    };

    let futs = nodes.into_iter().map(|base| {
        let client = client.clone();
        let req = req.clone();
        let token = internal_token.map(str::to_owned);
        async move {
            let outcome = post_storage_reparse(&client, &base, token.as_deref(), &req).await;
            (base, outcome)
        }
    });

    let results = futures::future::join_all(futs).await;
    let mut total_segments = 0usize;
    let mut total_rows = 0u64;
    let mut errors = Vec::new();
    for (base, outcome) in results {
        match outcome {
            ReparsePostOutcome::Ok(report) => {
                total_segments = total_segments.saturating_add(report.remaining_matching_segments);
                total_rows = total_rows.saturating_add(report.remaining_matching_rows);
            }
            ReparsePostOutcome::Conflict(msg) => {
                errors.push(format!("{base}: 409 Conflict ({msg})"));
            }
            ReparsePostOutcome::Error(msg) => {
                errors.push(msg);
            }
        }
    }

    let err = if errors.is_empty() {
        None
    } else {
        Some(errors.join("; "))
    };
    (total_segments, total_rows, err)
}

// =============================================================================
// Slow-Lane Historical Back-Parse Registry
// =============================================================================

fn is_active_status(status: &str) -> bool {
    matches!(status, "queued" | "running")
}

struct JobEntry {
    snapshot: BackparseJobSnapshot,
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
}

/// Process-wide slow-lane historical back-parse job coordinator.
///
/// Enforces a strict single-slot global concurrency limit (`Semaphore::new(1)`) so historical
/// segment re-parsing never competes with live ingestion or search queries, and caps retained
/// completed job entries at [`MAX_COMPLETED_JOBS`] via oldest-finished eviction.
pub struct BackparseJobRegistry {
    slow_lane_semaphore: Arc<Semaphore>,
    jobs: Arc<Mutex<HashMap<(String, String), JobEntry>>>,
}

impl Default for BackparseJobRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl BackparseJobRegistry {
    pub fn new() -> Self {
        Self {
            slow_lane_semaphore: Arc::new(Semaphore::new(1)),
            jobs: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Look up the latest job snapshot for `(tenant_id, log_source_id)` if one exists.
    pub fn get_job(&self, tenant_id: &str, log_source_id: &str) -> Option<BackparseJobSnapshot> {
        let map = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&(tenant_id.to_string(), log_source_id.to_string()))
            .map(|entry| entry.snapshot.clone())
    }

    /// Start (or return existing active) slow-lane historical back-parse job with the default
    /// `750ms` inter-tick sleep.
    pub fn start_slow_job(
        &self,
        tenant_id: String,
        log_source_id: String,
        source_type: String,
        ingest_base_urls: Vec<String>,
        internal_token: Option<String>,
    ) -> BackparseJobSnapshot {
        self.start_job(
            tenant_id,
            log_source_id,
            source_type,
            ingest_base_urls,
            internal_token,
            SLOW_LANE_TICK_SLEEP,
        )
    }

    /// Start (or return existing active) slow-lane historical back-parse job with an explicit
    /// inter-tick sleep duration.
    ///
    /// Idempotent: if a job for `(tenant_id, log_source_id)` is already `"queued"` or
    /// `"running"`, returns its existing snapshot without spawning a duplicate worker.
    pub fn start_job(
        &self,
        tenant_id: String,
        log_source_id: String,
        source_type: String,
        ingest_base_urls: Vec<String>,
        internal_token: Option<String>,
        tick_sleep: Duration,
    ) -> BackparseJobSnapshot {
        let key = (tenant_id.clone(), log_source_id.clone());
        let now = Utc::now();
        let job_id = format!("bparse_{}", Uuid::now_v7().simple());
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_notify = Arc::new(Notify::new());

        let snapshot = {
            let mut map = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&key) {
                if is_active_status(&existing.snapshot.status) {
                    return existing.snapshot.clone();
                }
            }
            let snap = BackparseJobSnapshot {
                job_id: job_id.clone(),
                log_source_id: log_source_id.clone(),
                tenant_id: tenant_id.clone(),
                source_type: source_type.clone(),
                status: "queued".to_string(),
                segments_replaced: 0,
                rows_scanned: 0,
                rows_reparsed: 0,
                rows_reclassified: 0,
                remaining_segments: 0,
                remaining_rows: 0,
                initial_unparsed_segments: 0,
                initial_unparsed_rows: 0,
                started_at: None,
                updated_at: now,
                finished_at: None,
                error: None,
            };
            map.insert(
                key.clone(),
                JobEntry {
                    snapshot: snap.clone(),
                    cancel_flag: Arc::clone(&cancel_flag),
                    cancel_notify: Arc::clone(&cancel_notify),
                },
            );
            evict_oldest_completed_locked(&mut map);
            snap
        };

        let jobs = Arc::clone(&self.jobs);
        let semaphore = Arc::clone(&self.slow_lane_semaphore);
        let nodes = dedupe_base_urls(&ingest_base_urls);
        tokio::spawn(async move {
            run_slow_lane_worker(
                jobs,
                semaphore,
                key,
                job_id,
                tenant_id,
                source_type,
                nodes,
                internal_token,
                tick_sleep,
                cancel_flag,
                cancel_notify,
            )
            .await;
        });

        snapshot
    }

    /// Cancel an active slow-lane job for `(tenant_id, log_source_id)` and return its updated
    /// snapshot, or `None` if no job exists for that key.
    pub fn cancel_job(&self, tenant_id: &str, log_source_id: &str) -> Option<BackparseJobSnapshot> {
        let mut map = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.get_mut(&(tenant_id.to_string(), log_source_id.to_string()))?;
        if is_active_status(&entry.snapshot.status) {
            entry.cancel_flag.store(true, Ordering::SeqCst);
            entry.cancel_notify.notify_waiters();
            let now = Utc::now();
            entry.snapshot.status = "cancelled".to_string();
            entry.snapshot.updated_at = now;
            if entry.snapshot.finished_at.is_none() {
                entry.snapshot.finished_at = Some(now);
            }
        }
        let snap = entry.snapshot.clone();
        evict_oldest_completed_locked(&mut map);
        Some(snap)
    }
}

fn evict_oldest_completed_locked(map: &mut HashMap<(String, String), JobEntry>) {
    let mut completed_count = map
        .values()
        .filter(|e| !is_active_status(&e.snapshot.status))
        .count();
    while completed_count > MAX_COMPLETED_JOBS {
        let oldest_key = map
            .iter()
            .filter(|(_, e)| !is_active_status(&e.snapshot.status))
            .min_by_key(|(_, e)| {
                (
                    e.snapshot.finished_at.unwrap_or(e.snapshot.updated_at),
                    e.snapshot.updated_at,
                )
            })
            .map(|(k, _)| k.clone());
        match oldest_key {
            Some(k) => {
                map.remove(&k);
                completed_count -= 1;
            }
            None => break,
        }
    }
}

fn update_job_locked<F>(
    jobs: &Arc<Mutex<HashMap<(String, String), JobEntry>>>,
    key: &(String, String),
    job_id: &str,
    mutate: F,
) where
    F: FnOnce(&mut BackparseJobSnapshot),
{
    let mut map = jobs.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(entry) = map.get_mut(key) {
        if entry.snapshot.job_id == job_id {
            mutate(&mut entry.snapshot);
        }
    }
    evict_oldest_completed_locked(&mut map);
}

fn mark_terminal(
    jobs: &Arc<Mutex<HashMap<(String, String), JobEntry>>>,
    key: &(String, String),
    job_id: &str,
    status: &str,
    error: Option<String>,
) {
    let now = Utc::now();
    update_job_locked(jobs, key, job_id, |snap| {
        // Never overwrite an explicit cancellation with "completed" or "failed".
        if snap.status == "cancelled" && status != "cancelled" {
            return;
        }
        snap.status = status.to_string();
        snap.updated_at = now;
        if snap.finished_at.is_none() {
            snap.finished_at = Some(now);
        }
        if error.is_some() {
            snap.error = error;
        }
    });
}

async fn wait_for_cancel(cancel_flag: &AtomicBool, cancel_notify: &Notify) {
    loop {
        let notified = cancel_notify.notified();
        if cancel_flag.load(Ordering::SeqCst) {
            return;
        }
        notified.await;
        if cancel_flag.load(Ordering::SeqCst) {
            return;
        }
    }
}

/// Sleep for `dur`, returning `true` immediately if cancelled while sleeping.
async fn sleep_or_cancel(dur: Duration, cancel_flag: &AtomicBool, cancel_notify: &Notify) -> bool {
    if cancel_flag.load(Ordering::SeqCst) {
        return true;
    }
    if dur.is_zero() {
        tokio::task::yield_now().await;
        return cancel_flag.load(Ordering::SeqCst);
    }
    tokio::select! {
        biased;
        _ = wait_for_cancel(cancel_flag, cancel_notify) => true,
        _ = tokio::time::sleep(dur) => cancel_flag.load(Ordering::SeqCst),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_slow_lane_worker(
    jobs: Arc<Mutex<HashMap<(String, String), JobEntry>>>,
    semaphore: Arc<Semaphore>,
    key: (String, String),
    job_id: String,
    tenant_id: String,
    source_type: String,
    ingest_base_urls: Vec<String>,
    internal_token: Option<String>,
    tick_sleep: Duration,
    cancel_flag: Arc<AtomicBool>,
    cancel_notify: Arc<Notify>,
) {
    if cancel_flag.load(Ordering::SeqCst) {
        mark_terminal(&jobs, &key, &job_id, "cancelled", None);
        return;
    }

    // 1. Acquire the global 1-permit slow-lane semaphore (still responsive to cancel while queued).
    let _permit = tokio::select! {
        biased;
        _ = wait_for_cancel(&cancel_flag, &cancel_notify) => {
            mark_terminal(&jobs, &key, &job_id, "cancelled", None);
            return;
        }
        permit = semaphore.acquire_owned() => {
            match permit {
                Ok(p) => p,
                Err(_) => {
                    mark_terminal(
                        &jobs,
                        &key,
                        &job_id,
                        "failed",
                        Some("slow-lane backparse semaphore closed".to_string()),
                    );
                    return;
                }
            }
        }
    };

    if cancel_flag.load(Ordering::SeqCst) {
        mark_terminal(&jobs, &key, &job_id, "cancelled", None);
        return;
    }

    // 2. Transition to "running".
    let started_at = Utc::now();
    update_job_locked(&jobs, &key, &job_id, |snap| {
        if snap.status != "cancelled" {
            snap.status = "running".to_string();
            snap.started_at = Some(started_at);
            snap.updated_at = started_at;
        }
    });

    let reparse_client = match build_http_client(SLOW_LANE_HTTP_TIMEOUT) {
        Ok(c) => c,
        Err(err) => {
            mark_terminal(&jobs, &key, &job_id, "failed", Some(err));
            return;
        }
    };
    let health_client = match build_http_client(SLOW_LANE_HEALTH_TIMEOUT) {
        Ok(c) => c,
        Err(err) => {
            mark_terminal(&jobs, &key, &job_id, "failed", Some(err));
            return;
        }
    };

    let mut leftover_segments_prev_nodes: usize = 0;
    let mut leftover_rows_prev_nodes: u64 = 0;
    // Carbon-07 P1-4: freeze an upper event-time bound at job start so continuous live
    // `class_uid = 0` ingest can never turn a bounded historical back-parse into an infinite loop.
    let job_started_ms = Utc::now().timestamp_millis();

    // 3. Process each ingest node in small bounded chunks with cooperative tick sleeps.
    for base_url in &ingest_base_urls {
        let mut consecutive_health_backoffs: usize = 0;
        let mut consecutive_conflict_retries: usize = 0;
        let mut node_first_tick = true;
        let mut last_node_remaining_segments: usize;
        let mut last_node_remaining_rows: u64;
        let mut prev_remaining_segments: Option<usize> = None;

        loop {
            if cancel_flag.load(Ordering::SeqCst) {
                mark_terminal(&jobs, &key, &job_id, "cancelled", None);
                return;
            }

            // Best-effort /health backpressure check.
            let backpressured = tokio::select! {
                biased;
                _ = wait_for_cancel(&cancel_flag, &cancel_notify) => {
                    mark_terminal(&jobs, &key, &job_id, "cancelled", None);
                    return;
                }
                bp = check_node_backpressured(&health_client, base_url) => bp,
            };
            if backpressured {
                consecutive_health_backoffs += 1;
                if consecutive_health_backoffs > SLOW_LANE_MAX_HEALTH_BACKOFFS {
                    mark_terminal(
                        &jobs,
                        &key,
                        &job_id,
                        "failed",
                        Some(format!(
                            "slow-lane backparse paused after {SLOW_LANE_MAX_HEALTH_BACKOFFS} consecutive health backpressure responses from {base_url}"
                        )),
                    );
                    return;
                }
                let backoff = Duration::from_secs(5).min(tick_sleep.saturating_mul(6));
                if sleep_or_cancel(backoff, &cancel_flag, &cancel_notify).await {
                    mark_terminal(&jobs, &key, &job_id, "cancelled", None);
                    return;
                }
                continue;
            }
            consecutive_health_backoffs = 0;

            let req = StorageReparseRequest {
                tenant_id: tenant_id.clone(),
                source_type: Some(source_type.clone()),
                class_uid: Some(0),
                since_ms: None,
                until_ms: Some(job_started_ms),
                max_rows: Some(SLOW_LANE_MAX_ROWS_PER_TICK),
                max_segments: Some(SLOW_LANE_MAX_SEGMENTS_PER_TICK),
                newest_first: true,
                flush_first: false,
                dry_run: false,
                gc_grace_secs: DEFAULT_GC_GRACE_SECS,
            };

            let outcome = tokio::select! {
                biased;
                _ = wait_for_cancel(&cancel_flag, &cancel_notify) => {
                    mark_terminal(&jobs, &key, &job_id, "cancelled", None);
                    return;
                }
                res = post_storage_reparse(
                    &reparse_client,
                    base_url,
                    internal_token.as_deref(),
                    &req,
                ) => res,
            };

            if cancel_flag.load(Ordering::SeqCst) {
                mark_terminal(&jobs, &key, &job_id, "cancelled", None);
                return;
            }

            match outcome {
                ReparsePostOutcome::Conflict(msg) => {
                    consecutive_conflict_retries += 1;
                    if consecutive_conflict_retries > SLOW_LANE_MAX_CONFLICT_RETRIES {
                        mark_terminal(
                            &jobs,
                            &key,
                            &job_id,
                            "failed",
                            Some(format!(
                                "slow-lane backparse exceeded {SLOW_LANE_MAX_CONFLICT_RETRIES} consecutive 409 Conflict retries on {base_url}: {msg}"
                            )),
                        );
                        return;
                    }
                    let conflict_sleep =
                        Duration::from_secs(1).max(tick_sleep.saturating_mul(2));
                    if sleep_or_cancel(conflict_sleep, &cancel_flag, &cancel_notify).await {
                        mark_terminal(&jobs, &key, &job_id, "cancelled", None);
                        return;
                    }
                    continue;
                }
                ReparsePostOutcome::Error(err) => {
                    mark_terminal(&jobs, &key, &job_id, "failed", Some(err));
                    return;
                }
                ReparsePostOutcome::Ok(report) => {
                    consecutive_conflict_retries = 0;
                    last_node_remaining_segments = report.remaining_matching_segments;
                    last_node_remaining_rows = report.remaining_matching_rows;
                    let is_first = node_first_tick;
                    node_first_tick = false;

                    update_job_locked(&jobs, &key, &job_id, |snap| {
                        if snap.status == "cancelled" {
                            return;
                        }
                        snap.segments_replaced =
                            snap.segments_replaced.saturating_add(report.segments_replaced);
                        snap.rows_scanned =
                            snap.rows_scanned.saturating_add(report.rows_scanned);
                        snap.rows_reparsed =
                            snap.rows_reparsed.saturating_add(report.rows_reparsed);
                        snap.rows_reclassified =
                            snap.rows_reclassified.saturating_add(report.rows_reclassified);
                        snap.remaining_segments = leftover_segments_prev_nodes
                            .saturating_add(report.remaining_matching_segments);
                        snap.remaining_rows = leftover_rows_prev_nodes
                            .saturating_add(report.remaining_matching_rows);
                        if is_first {
                            let node_init_segs = report
                                .segments_matched
                                .max(report.segments_replaced)
                                .saturating_add(report.remaining_matching_segments);
                            let node_init_rows = report
                                .rows_scanned
                                .max(report.rows_reparsed)
                                .saturating_add(report.remaining_matching_rows);
                            snap.initial_unparsed_segments =
                                snap.initial_unparsed_segments.saturating_add(node_init_segs);
                            snap.initial_unparsed_rows =
                                snap.initial_unparsed_rows.saturating_add(node_init_rows);
                        }
                        snap.updated_at = Utc::now();
                    });

                    // Stop looping on this node when no matching segments remain OR when a tick
                    // made zero progress (including when remaining count stopped shrinking with
                    // zero reclassified rows — prevents infinite loops on `now()`-drifting parsers).
                    let stalled = prev_remaining_segments
                        .is_some_and(|prev| report.remaining_matching_segments >= prev)
                        && report.rows_reclassified == 0;
                    prev_remaining_segments = Some(report.remaining_matching_segments);
                    if report.remaining_matching_segments == 0
                        || (report.segments_replaced == 0 && report.rows_reparsed == 0)
                        || stalled
                    {
                        break;
                    }

                    if sleep_or_cancel(tick_sleep, &cancel_flag, &cancel_notify).await {
                        mark_terminal(&jobs, &key, &job_id, "cancelled", None);
                        return;
                    }
                }
            }
        }

        leftover_segments_prev_nodes =
            leftover_segments_prev_nodes.saturating_add(last_node_remaining_segments);
        leftover_rows_prev_nodes =
            leftover_rows_prev_nodes.saturating_add(last_node_remaining_rows);
    }

    if cancel_flag.load(Ordering::SeqCst) {
        mark_terminal(&jobs, &key, &job_id, "cancelled", None);
    } else {
        mark_terminal(&jobs, &key, &job_id, "completed", None);
    }
}

// =============================================================================
// HTTP Route Handlers
// =============================================================================

fn ensure_backparse_control_permission(auth: &AuthContext) -> Result<(), ApiError> {
    if ensure_permission(auth, permissions::LOG_SOURCES_DEPLOY).is_ok()
        || ensure_permission(auth, permissions::PARSERS_EDIT).is_ok()
    {
        return Ok(());
    }
    Err(ApiError::Forbidden(format!(
        "Missing required permission: {} or {}",
        permissions::LOG_SOURCES_DEPLOY,
        permissions::PARSERS_EDIT
    )))
}

async fn resolve_scoped_log_source(
    state: &AppState,
    auth: &AuthContext,
    id: Uuid,
) -> Result<(LogSource, String, String, String), ApiError> {
    let source = state.log_source_service.get(id).await?;
    if !log_source_allowed_for_scope(&source, &auth.effective_viewer_scope()) {
        return Err(ApiError::Forbidden(format!(
            "Caller source scope does not permit access to log source {}",
            source.name
        )));
    }
    let tenant_id = try_derive_tenant_id(auth)?;
    let log_source_key = typeid::encode(typeid::log_source::PREFIX, &source.id);
    let source_type = resolve_canonical_source_type(&source);
    Ok((source, tenant_id, log_source_key, source_type))
}

/// Get current slow-lane historical back-parse job status (and live unparsed counts when idle/finished).
#[utoipa::path(
    get,
    path = "/api/log-sources/{id}/backparse",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "Current back-parse job snapshot or live idle unparsed counts", body = BackparseJobSnapshot),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing log_sources:view permission or denied source scope"),
        (status = 404, description = "Log source not found"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_log_source_backparse(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<(StatusCode, Json<BackparseJobSnapshot>), ApiError> {
    ensure_permission(&auth, permissions::LOG_SOURCES_VIEW)?;
    let (_source, tenant_id, log_source_key, source_type) =
        resolve_scoped_log_source(&state, &auth, *id).await?;
    let base_urls =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();

    if let Some(mut snap) = state.backparse_jobs.get_job(&tenant_id, &log_source_key) {
        if !is_active_status(&snap.status) {
            let (rem_segs, rem_rows, probe_err) =
                probe_unparsed_counts(&base_urls, token.as_deref(), &tenant_id, &source_type).await;
            if probe_err.is_none() {
                snap.remaining_segments = rem_segs;
                snap.remaining_rows = rem_rows;
                snap.updated_at = Utc::now();
            } else if snap.status == "idle" && snap.error.is_none() {
                snap.error = probe_err;
            }
        }
        return Ok((StatusCode::OK, Json(snap)));
    }

    let (rem_segs, rem_rows, probe_err) =
        probe_unparsed_counts(&base_urls, token.as_deref(), &tenant_id, &source_type).await;
    let now = Utc::now();
    Ok((
        StatusCode::OK,
        Json(BackparseJobSnapshot {
            job_id: String::new(),
            log_source_id: log_source_key,
            tenant_id,
            source_type,
            status: "idle".to_string(),
            segments_replaced: 0,
            rows_scanned: 0,
            rows_reparsed: 0,
            rows_reclassified: 0,
            remaining_segments: rem_segs,
            remaining_rows: rem_rows,
            initial_unparsed_segments: rem_segs,
            initial_unparsed_rows: rem_rows,
            started_at: None,
            updated_at: now,
            finished_at: None,
            error: probe_err,
        }),
    ))
}

/// Start (or attach to existing active) slow-lane historical back-parse job for a log source.
#[utoipa::path(
    post,
    path = "/api/log-sources/{id}/backparse",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 202, description = "Slow-lane historical back-parse job queued or already running", body = BackparseJobSnapshot),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing log_sources:deploy or parsers:edit permission"),
        (status = 404, description = "Log source not found"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn start_log_source_backparse(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<(StatusCode, Json<BackparseJobSnapshot>), ApiError> {
    ensure_backparse_control_permission(&auth)?;
    let (_source, tenant_id, log_source_key, source_type) =
        resolve_scoped_log_source(&state, &auth, *id).await?;
    let base_urls =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(&state.pool).await;
    let token = resolve_internal_control_token();

    let snap = state.backparse_jobs.start_slow_job(
        tenant_id,
        log_source_key,
        source_type,
        base_urls,
        token,
    );
    Ok((StatusCode::ACCEPTED, Json(snap)))
}

/// Cancel an active slow-lane historical back-parse job for a log source.
#[utoipa::path(
    delete,
    path = "/api/log-sources/{id}/backparse",
    tag = "log_sources",
    params(
        ("id" = String, Path, description = "Log source ID")
    ),
    responses(
        (status = 200, description = "Slow-lane back-parse job cancelled", body = BackparseJobSnapshot),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden — missing log_sources:deploy or parsers:edit permission"),
        (status = 404, description = "Log source or back-parse job not found"),
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn cancel_log_source_backparse(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<TypeIdParam>,
) -> Result<(StatusCode, Json<BackparseJobSnapshot>), ApiError> {
    ensure_backparse_control_permission(&auth)?;
    let (_source, tenant_id, log_source_key, _source_type) =
        resolve_scoped_log_source(&state, &auth, *id).await?;

    let Some(snap) = state.backparse_jobs.cancel_job(&tenant_id, &log_source_key) else {
        return Err(ApiError::NotFound(format!(
            "No backparse job found for log source {log_source_key}"
        )));
    };
    Ok((StatusCode::OK, Json(snap)))
}

/// OpenAPI sub-documentation for log-source back-parse endpoints.
#[derive(OpenApi)]
#[openapi(
    paths(
        get_log_source_backparse,
        start_log_source_backparse,
        cancel_log_source_backparse,
    ),
    components(schemas(BackparseSummary, BackparseJobSnapshot))
)]
pub struct BackparseJobsApiDoc;

// =============================================================================
// Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderMap;
    use axum::routing::{get, post};
    use axum::Router;
    use serde_json::{json, Value};
    use std::sync::atomic::AtomicUsize;

    async fn spawn_mock_server(router: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (format!("http://{addr}"), handle)
    }

    async fn wait_for_terminal_status(
        reg: &BackparseJobRegistry,
        tenant: &str,
        ls_id: &str,
        timeout: Duration,
    ) -> BackparseJobSnapshot {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(snap) = reg.get_job(tenant, ls_id) {
                if !is_active_status(&snap.status) {
                    return snap;
                }
            }
            if Instant::now() >= deadline {
                panic!(
                    "timed out waiting for backparse job ({tenant}, {ls_id}); last snapshot: {:?}",
                    reg.get_job(tenant, ls_id)
                );
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    #[tokio::test]
    async fn fast_recent_backparse_dedupes_sources_sums_nodes_and_sends_headers() {
        let seen_reqs = Arc::new(Mutex::new(Vec::<(Option<String>, Value)>::new()));
        let seen_a = Arc::clone(&seen_reqs);
        let app_a = Router::new().route(
            "/internal/storage/reparse",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let seen = Arc::clone(&seen_a);
                async move {
                    let tok = headers
                        .get(INTERNAL_CONTROL_TOKEN_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    seen.lock().unwrap().push((tok, body));
                    (
                        StatusCode::OK,
                        Json(json!({
                            "segments_scanned": 4,
                            "segments_matched": 1,
                            "segments_replaced": 1,
                            "segments_written": 1,
                            "rows_scanned": 120,
                            "rows_reparsed": 110,
                            "rows_reclassified": 100,
                            "rows_unchanged": 10,
                            "older_unparsed_segments": 3,
                            "older_unparsed_rows": 4500,
                            "duration_ms": 18
                        })),
                    )
                }
            }),
        );
        let app_b = Router::new().route(
            "/internal/storage/reparse",
            post(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "segments_scanned": 2,
                        "segments_matched": 1,
                        "segments_replaced": 1,
                        "segments_written": 1,
                        "rows_scanned": 80,
                        "rows_reparsed": 75,
                        "rows_reclassified": 70,
                        "rows_unchanged": 5,
                        "older_unparsed_segments": 2,
                        "older_unparsed_rows": 1500,
                        "duration_ms": 12
                    })),
                )
            }),
        );

        let (url_a, handle_a) = spawn_mock_server(app_a).await;
        let (url_b, handle_b) = spawn_mock_server(app_b).await;

        let summary = run_fast_recent_backparse(
            &[url_a.clone(), url_b.clone(), format!("{url_a}/")],
            Some("secret-tok"),
            "tenant-alpha",
            &[
                " vercel_edge ".to_string(),
                "VERCEL_EDGE".to_string(),
                "".to_string(),
            ],
            20,
            50_000,
        )
        .await;

        assert!(summary.attempted);
        assert_eq!(summary.window_mins, 20);
        assert_eq!(summary.rows_scanned, 200);
        assert_eq!(summary.rows_reparsed, 185);
        assert_eq!(summary.rows_reclassified, 170);
        assert_eq!(summary.segments_replaced, 2);
        assert_eq!(summary.older_unparsed_segments, 5);
        assert_eq!(summary.older_unparsed_rows, 6000);
        assert!(summary.error.is_none());

        let captured = seen_reqs.lock().unwrap();
        assert_eq!(
            captured.len(),
            1,
            "duplicate URLs and case-duplicate source_types must be deduped"
        );
        assert_eq!(captured[0].0.as_deref(), Some("secret-tok"));
        assert_eq!(captured[0].1["tenant_id"], "tenant-alpha");
        assert_eq!(captured[0].1["source_type"], "vercel_edge");
        assert_eq!(captured[0].1["class_uid"], 0);
        assert_eq!(captured[0].1["max_rows"], 50_000);
        assert_eq!(captured[0].1["newest_first"], true);
        assert_eq!(captured[0].1["flush_first"], true);
        assert_eq!(captured[0].1["dry_run"], false);
        assert!(captured[0].1["since_ms"].as_i64().is_some());

        // Empty inputs return attempted=false cleanly without hitting network.
        let noop = run_fast_recent_backparse(&[], None, "default", &["x".to_string()], 20, 50_000)
            .await;
        assert!(!noop.attempted);
        assert_eq!(noop.window_mins, 20);

        handle_a.abort();
        handle_b.abort();
    }

    #[tokio::test]
    async fn probe_unparsed_counts_uses_zero_segment_dry_run_and_sums_nodes() {
        let seen_req = Arc::new(Mutex::new(None::<Value>));
        let seen_cl = Arc::clone(&seen_req);
        let app = Router::new().route(
            "/internal/storage/reparse",
            post(move |Json(body): Json<Value>| {
                let seen = Arc::clone(&seen_cl);
                async move {
                    *seen.lock().unwrap() = Some(body);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "dry_run": true,
                            "remaining_matching_segments": 7,
                            "remaining_matching_rows": 14_250
                        })),
                    )
                }
            }),
        );
        let (url, handle) = spawn_mock_server(app).await;
        let (segs, rows, err) =
            probe_unparsed_counts(std::slice::from_ref(&url), Some("tok"), "t1", "vercel_edge")
                .await;
        assert_eq!(segs, 7);
        assert_eq!(rows, 14_250);
        assert!(err.is_none());

        let req = seen_req.lock().unwrap().clone().expect("captured probe");
        assert_eq!(req["class_uid"], 0);
        assert_eq!(req["max_segments"], 0);
        assert_eq!(req["dry_run"], true);
        assert_eq!(req["flush_first"], false);
        assert_eq!(req["source_type"], "vercel_edge");
        handle.abort();
    }

    #[tokio::test]
    async fn slow_lane_executes_chunked_ticks_to_completion_and_is_idempotent() {
        let tick = Arc::new(AtomicUsize::new(0));
        let tick_cl = Arc::clone(&tick);
        let app = Router::new()
            .route(
                "/health",
                get(|| async { (StatusCode::OK, Json(json!({ "status": "ok" }))) }),
            )
            .route(
                "/internal/storage/reparse",
                post(move |Json(body): Json<Value>| {
                    let t = Arc::clone(&tick_cl);
                    async move {
                        assert_eq!(body["max_segments"], 2);
                        assert_eq!(body["max_rows"], 25_000);
                        assert_eq!(body["flush_first"], false);
                        assert_eq!(body["newest_first"], true);
                        let n = t.fetch_add(1, Ordering::SeqCst);
                        let (replaced, scanned, reparsed, rem_segs, rem_rows) = match n {
                            0 => (2usize, 200u64, 190u64, 3usize, 300u64),
                            1 => (2, 200, 195, 1, 100),
                            _ => (1, 100, 100, 0, 0),
                        };
                        (
                            StatusCode::OK,
                            Json(json!({
                                "segments_matched": replaced,
                                "segments_replaced": replaced,
                                "rows_scanned": scanned,
                                "rows_reparsed": reparsed,
                                "rows_reclassified": reparsed,
                                "remaining_matching_segments": rem_segs,
                                "remaining_matching_rows": rem_rows,
                                "duration_ms": 15
                            })),
                        )
                    }
                }),
            );
        let (url, handle) = spawn_mock_server(app).await;
        let reg = BackparseJobRegistry::new();

        let snap1 = reg.start_job(
            "default".to_string(),
            "lsrc_chunked".to_string(),
            "vercel_edge".to_string(),
            vec![url.clone()],
            None,
            Duration::from_millis(15),
        );
        // Calling start_job again while active must return the exact same job_id.
        let snap2 = reg.start_job(
            "default".to_string(),
            "lsrc_chunked".to_string(),
            "vercel_edge".to_string(),
            vec![url],
            None,
            Duration::from_millis(15),
        );
        assert_eq!(snap1.job_id, snap2.job_id);

        let done = wait_for_terminal_status(
            &reg,
            "default",
            "lsrc_chunked",
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(done.status, "completed");
        assert_eq!(tick.load(Ordering::SeqCst), 3);
        assert_eq!(done.segments_replaced, 5);
        assert_eq!(done.rows_scanned, 500);
        assert_eq!(done.rows_reparsed, 485);
        assert_eq!(done.rows_reclassified, 485);
        assert_eq!(done.remaining_segments, 0);
        assert_eq!(done.remaining_rows, 0);
        assert_eq!(done.initial_unparsed_segments, 5);
        assert_eq!(done.initial_unparsed_rows, 500);
        assert!(done.started_at.is_some());
        assert!(done.finished_at.is_some());
        assert!(done.error.is_none());
        handle.abort();
    }

    #[tokio::test]
    async fn slow_lane_stops_cleanly_when_zero_progress_to_avoid_infinite_loop() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_cl = Arc::clone(&hits);
        let app = Router::new().route(
            "/internal/storage/reparse",
            post(move || {
                let h = Arc::clone(&hits_cl);
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "segments_matched": 2,
                            "segments_replaced": 0,
                            "rows_scanned": 50,
                            "rows_reparsed": 0,
                            "rows_reclassified": 0,
                            "remaining_matching_segments": 4,
                            "remaining_matching_rows": 400
                        })),
                    )
                }
            }),
        );
        let (url, handle) = spawn_mock_server(app).await;
        let reg = BackparseJobRegistry::new();
        reg.start_job(
            "default".to_string(),
            "lsrc_unparseable".to_string(),
            "mystery_feed".to_string(),
            vec![url],
            None,
            Duration::from_millis(5),
        );
        let done = wait_for_terminal_status(
            &reg,
            "default",
            "lsrc_unparseable",
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(done.status, "completed");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(done.remaining_segments, 4);
        assert_eq!(done.remaining_rows, 400);
        handle.abort();
    }

    #[tokio::test]
    async fn slow_lane_cancellation_stops_cleanly_with_cancelled_status() {
        let first_tick_done = Arc::new(Notify::new());
        let first_tick_cl = Arc::clone(&first_tick_done);
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_cl = Arc::clone(&hits);
        let app = Router::new().route(
            "/internal/storage/reparse",
            post(move || {
                let h = Arc::clone(&hits_cl);
                let n = Arc::clone(&first_tick_cl);
                async move {
                    let count = h.fetch_add(1, Ordering::SeqCst);
                    if count == 0 {
                        n.notify_waiters();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "segments_matched": 2,
                            "segments_replaced": 2,
                            "rows_scanned": 100,
                            "rows_reparsed": 100,
                            "rows_reclassified": 100,
                            "remaining_matching_segments": 50,
                            "remaining_matching_rows": 5000
                        })),
                    )
                }
            }),
        );
        let (url, handle) = spawn_mock_server(app).await;
        let reg = BackparseJobRegistry::new();

        reg.start_job(
            "default".to_string(),
            "lsrc_cancel".to_string(),
            "cancel_feed".to_string(),
            vec![url],
            None,
            Duration::from_secs(5), // long tick sleep so we cancel right between tick 1 and tick 2
        );

        tokio::time::timeout(Duration::from_secs(3), first_tick_done.notified())
            .await
            .expect("first tick should execute");
        tokio::time::sleep(Duration::from_millis(25)).await;

        let cancelled = reg
            .cancel_job("default", "lsrc_cancel")
            .expect("job must exist");
        assert_eq!(cancelled.status, "cancelled");
        assert!(cancelled.finished_at.is_some());

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "cancelled job must not run subsequent ticks"
        );
        let latest = reg.get_job("default", "lsrc_cancel").unwrap();
        assert_eq!(latest.status, "cancelled");
        handle.abort();
    }

    #[tokio::test]
    async fn slow_lane_handles_409_conflict_and_503_health_backpressure_without_failing() {
        let health_calls = Arc::new(AtomicUsize::new(0));
        let health_cl = Arc::clone(&health_calls);
        let reparse_calls = Arc::new(AtomicUsize::new(0));
        let reparse_cl = Arc::clone(&reparse_calls);

        let app = Router::new()
            .route(
                "/health",
                get(move || {
                    let hc = Arc::clone(&health_cl);
                    async move {
                        let n = hc.fetch_add(1, Ordering::SeqCst);
                        if n < 2 {
                            (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({ "status": "degraded", "disk_backpressured": true })),
                            )
                        } else {
                            (StatusCode::OK, Json(json!({ "status": "ok" })))
                        }
                    }
                }),
            )
            .route(
                "/internal/storage/reparse",
                post(move || {
                    let rc = Arc::clone(&reparse_cl);
                    async move {
                        let n = rc.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            (
                                StatusCode::CONFLICT,
                                Json(json!({ "error": "another reparse active" })),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "segments_matched": 2,
                                    "segments_replaced": 2,
                                    "rows_scanned": 250,
                                    "rows_reparsed": 250,
                                    "rows_reclassified": 240,
                                    "remaining_matching_segments": 0,
                                    "remaining_matching_rows": 0
                                })),
                            )
                        }
                    }
                }),
            );

        let (url, handle) = spawn_mock_server(app).await;
        let reg = BackparseJobRegistry::new();
        reg.start_job(
            "default".to_string(),
            "lsrc_retry".to_string(),
            "retry_feed".to_string(),
            vec![url],
            None,
            Duration::from_millis(10),
        );

        let done = wait_for_terminal_status(
            &reg,
            "default",
            "lsrc_retry",
            Duration::from_secs(10),
        )
        .await;
        assert_eq!(done.status, "completed");
        assert!(done.error.is_none());
        assert_eq!(done.segments_replaced, 2);
        assert_eq!(done.rows_reparsed, 250);
        assert!(
            health_calls.load(Ordering::SeqCst) >= 3,
            "must back off on 503 health responses and retry"
        );
        assert_eq!(
            reparse_calls.load(Ordering::SeqCst),
            2,
            "must retry after 409 Conflict and succeed"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn slow_lane_global_one_permit_serializes_concurrent_jobs() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_in_flight = Arc::new(AtomicUsize::new(0));
        let per_source_ticks = Arc::new(Mutex::new(HashMap::<String, usize>::new()));

        let inf_cl = Arc::clone(&in_flight);
        let max_cl = Arc::clone(&max_in_flight);
        let ticks_cl = Arc::clone(&per_source_ticks);
        let app = Router::new().route(
            "/internal/storage/reparse",
            post(move |Json(body): Json<Value>| {
                let inf = Arc::clone(&inf_cl);
                let max = Arc::clone(&max_cl);
                let ticks = Arc::clone(&ticks_cl);
                async move {
                    let cur = inf.fetch_add(1, Ordering::SeqCst) + 1;
                    max.fetch_max(cur, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(35)).await;
                    let src = body["source_type"]
                        .as_str()
                        .unwrap_or("unknown")
                        .to_string();
                    let n = {
                        let mut map = ticks.lock().unwrap();
                        let entry = map.entry(src).or_insert(0);
                        *entry += 1;
                        *entry
                    };
                    inf.fetch_sub(1, Ordering::SeqCst);
                    let rem = if n < 2 { 1 } else { 0 };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "segments_matched": 1,
                            "segments_replaced": 1,
                            "rows_scanned": 50,
                            "rows_reparsed": 50,
                            "rows_reclassified": 50,
                            "remaining_matching_segments": rem,
                            "remaining_matching_rows": rem * 50
                        })),
                    )
                }
            }),
        );
        let (url, handle) = spawn_mock_server(app).await;
        let reg = BackparseJobRegistry::new();

        reg.start_job(
            "default".to_string(),
            "lsrc_one".to_string(),
            "feed_one".to_string(),
            vec![url.clone()],
            None,
            Duration::from_millis(10),
        );
        reg.start_job(
            "default".to_string(),
            "lsrc_two".to_string(),
            "feed_two".to_string(),
            vec![url],
            None,
            Duration::from_millis(10),
        );

        let done1 =
            wait_for_terminal_status(&reg, "default", "lsrc_one", Duration::from_secs(5)).await;
        let done2 =
            wait_for_terminal_status(&reg, "default", "lsrc_two", Duration::from_secs(5)).await;

        assert_eq!(done1.status, "completed");
        assert_eq!(done2.status, "completed");
        assert_eq!(done1.segments_replaced, 2);
        assert_eq!(done2.segments_replaced, 2);
        assert_eq!(
            max_in_flight.load(Ordering::SeqCst),
            1,
            "global 1-permit slow-lane semaphore must strictly serialize concurrent jobs"
        );
        // Verify job start/finish intervals did not overlap (one finished at or before the next started).
        let (first, second) = if done1.started_at <= done2.started_at {
            (done1, done2)
        } else {
            (done2, done1)
        };
        assert!(
            second.started_at.unwrap() >= first.finished_at.unwrap() - chrono::Duration::milliseconds(5),
            "second slow-lane job must wait until first job releases the global permit"
        );
        handle.abort();
    }

    #[test]
    fn canonical_source_type_resolution_prefers_match_values_then_non_generic_then_slug() {
        let now = Utc::now();
        let make_ls = |name: &str, source_type: &str, match_values: Option<Vec<&str>>| LogSource {
            id: Uuid::now_v7(),
            name: name.to_string(),
            description: None,
            namespace: "default".to_string(),
            timezone: "UTC".to_string(),
            source_type: source_type.to_string(),
            dispatch_source_config_id: None,
            dispatch_source_config_type: None,
            parser_vrl: String::new(),
            output_fields: None,
            extension_vrl: None,
            extension_enabled: false,
            category: None,
            vendor: None,
            product: None,
            icon: None,
            color: None,
            match_field: None,
            match_pattern: None,
            match_values: match_values.map(|v| v.into_iter().map(str::to_string).collect()),
            validated: false,
            validation_error: None,
            deployed: false,
            deployed_at: None,
            first_deployed_at: None,
            enabled: false,
            auto_heal_enabled: true,
            lifecycle_status: "draft".to_string(),
            stale_alert_enabled: false,
            stale_threshold_minutes: 60,
            sampling_ratio: None,
            sampling_exclude_condition: None,
            kind: "log".to_string(),
            enrich_kind: None,
            enrich_source: None,
            target_table: None,
            normalize_vrl: None,
            source_parser_repository_id: None,
            source_parser_path: None,
            source_parser_linked: false,
            created_at: now,
            updated_at: now,
            pipeline_updated_at: None,
        };

        let s1 = make_ls("Vercel Edge Prod", "splunk_hec", Some(vec!["vercel_edge"]));
        assert_eq!(resolve_canonical_source_type(&s1), "vercel_edge");
        assert_eq!(collect_log_source_backparse_types(&s1), vec!["vercel_edge"]);

        let s2 = make_ls("Custom Appliance", "custom_appliance", None);
        assert_eq!(resolve_canonical_source_type(&s2), "custom_appliance");
        assert_eq!(
            collect_log_source_backparse_types(&s2),
            vec!["custom_appliance"]
        );

        let s3 = make_ls("Acme Proxy", "routed", None);
        assert_eq!(resolve_canonical_source_type(&s3), "acme_proxy");
        assert_eq!(collect_log_source_backparse_types(&s3), vec!["acme_proxy"]);
    }

    #[test]
    fn registry_bounds_completed_entries_by_oldest_finished_eviction() {
        let reg = BackparseJobRegistry::new();
        let base_time = Utc::now() - chrono::Duration::hours(2);
        {
            let mut map = reg.jobs.lock().unwrap();
            for i in 0..(MAX_COMPLETED_JOBS + 10) {
                let ts = base_time + chrono::Duration::seconds(i as i64);
                let ls_id = format!("lsrc_{i:04}");
                map.insert(
                    ("default".to_string(), ls_id.clone()),
                    JobEntry {
                        snapshot: BackparseJobSnapshot {
                            job_id: format!("job_{i}"),
                            log_source_id: ls_id,
                            tenant_id: "default".to_string(),
                            source_type: "feed".to_string(),
                            status: "completed".to_string(),
                            segments_replaced: 1,
                            rows_scanned: 10,
                            rows_reparsed: 10,
                            rows_reclassified: 10,
                            remaining_segments: 0,
                            remaining_rows: 0,
                            initial_unparsed_segments: 1,
                            initial_unparsed_rows: 10,
                            started_at: Some(ts),
                            updated_at: ts,
                            finished_at: Some(ts),
                            error: None,
                        },
                        cancel_flag: Arc::new(AtomicBool::new(false)),
                        cancel_notify: Arc::new(Notify::new()),
                    },
                );
            }
            evict_oldest_completed_locked(&mut map);
            assert_eq!(map.len(), MAX_COMPLETED_JOBS);
            // Oldest 10 (0000..0009) must have been evicted; newest must survive.
            assert!(!map.contains_key(&("default".to_string(), "lsrc_0000".to_string())));
            assert!(!map.contains_key(&("default".to_string(), "lsrc_0009".to_string())));
            assert!(map.contains_key(&("default".to_string(), "lsrc_0010".to_string())));
            assert!(map.contains_key(&(
                "default".to_string(),
                format!("lsrc_{:04}", MAX_COMPLETED_JOBS + 9)
            )));
        }
    }
}
