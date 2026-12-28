// SPDX-License-Identifier: AGPL-3.0-or-later

//! Shared RBAC-aware, rank-blind continuous baseline lookup client (`2.7.3`).
//!
//! Used uniformly by the REST API, Shadow Investigation, PIVT investigation
//! tools, Hunts, and SIEM Health checks so every surface enforces identical
//! fail-closed per-source RBAC, internal control auth, TLS trust, and rank-blind
//! projection invariants.
//!
//! # Security Invariants
//! - **Fail-Closed Per-Source RBAC:** Every episode query pushes `denied_sources`
//!   into PostgreSQL AND re-verifies in Rust that restricted callers NEVER see
//!   an episode whose `origin_source_types` is empty/unresolved or intersects
//!   `denied_sources`. Front-door reverse-attribution suffixes (`" <- ..."`) are
//!   also stripped from titles when attributed front-door sources are denied.
//! - **Defense-in-Depth Entity Filtering:** Entity baseline lookups forward
//!   `denied_sources` to `nano-spool` AND fail-closed post-filter returned edges
//!   and sources against `denied_sources`.
//! - **Strict Rank-Blindness:** [`ScopedBaselineEpisodeSummary`] intentionally
//!   omits `rank` and `priority_score` from both SQL projections and serialized
//!   output so AI agents and investigations only reason over statistical facts.
//! - **Honest Status Probing:** A `404 Not Found` from an older `nano-spool`
//!   instance on `/internal/baselines/status` maps to
//!   [`SpoolBaselineStatusState::Unknown`], NEVER `"healthy"`.

use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use thiserror::Error;
use uuid::Uuid;

use nanosiem_core::auth::deny_bind_values;
use crate::{
    normalize_coverage_label, FrontDoorAttribution, FrontDoorStatus, BEHAVIOR_BASELINE_VERSION,
};
use nanosiem_core::enrichment::nano_feeds::{
    parse_nano_ocsf_base_urls, resolve_nano_internal_control_token,
    DEFAULT_NANO_OCSF_INGEST_BASE_URL, INTERNAL_CONTROL_TOKEN_HEADER,
};
use nanosiem_core::internal_tls_client::nanostore_client_builder;
use nanosiem_core::nanostore_control_plane::{
    is_undefined_column_error, is_undefined_table_error, resolve_active_ingest_base_urls_with_fallback,
};
use nanosiem_core::search::external_executor::{current_gdpr_tenant, resolve_default_gdpr_tenant_id};

/// Default HTTP request timeout for `nano-spool` baseline lookups.
pub const DEFAULT_BASELINE_CLIENT_TIMEOUT_SECS: u64 = 10;

/// Maximum number of behavior edges returned for a single entity lookup.
pub const MAX_ENTITY_BASELINE_LIMIT: usize = 500;

/// Maximum number of episodes returned by a single scoped Postgres query.
pub const MAX_SCOPED_EPISODES_LIMIT: usize = 200;

/// Allowed `baseline_episodes.status` values for active/open lookups.
const ACTIVE_EPISODE_STATUSES: &[&str] = &["open", "triaging", "annotated", "escalated"];

/// Allowed explicit `status` filter values accepted by [`list_scoped_open_episodes`].
const VALID_EPISODE_STATUSES: &[&str] = &[
    "open",
    "triaging",
    "annotated",
    "escalated",
    "dismissed",
    "resolved",
];

/// Errors returned by [`SpoolBaselineClient`] and the scoped baseline Postgres helpers.
#[derive(Debug, Error)]
pub enum BaselineClientError {
    #[error("No nano/spool endpoints configured for continuous baselines")]
    NoEndpointsConfigured,

    #[error("Invalid nano/spool endpoint URL '{0}'")]
    InvalidEndpoint(String),

    #[error("Failed to build nano/spool HTTP client: {0}")]
    HttpBuild(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error("nano/spool baseline request failed across all endpoints (last: {endpoint}: {message})")]
    Upstream { endpoint: String, message: String },

    #[error("Failed to decode nano/spool baseline response from {endpoint}: {message}")]
    Decode { endpoint: String, message: String },

    #[error("Database error querying continuous baselines: {0}")]
    Database(#[from] sqlx::Error),
}

/// Wire mirror of `nano-spool`'s `MergedBehaviorEdge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BehaviorEdgeSummary {
    pub relation: String,
    pub subject: String,
    pub object: String,
    #[serde(default)]
    pub first_seen_day: i32,
    #[serde(default)]
    pub last_seen_day: i32,
    #[serde(default)]
    pub day_bitmap: u64,
    #[serde(default)]
    pub block_bitmap: u64,
    #[serde(default)]
    pub active_days: u32,
    #[serde(default)]
    pub active_blocks: u32,
    #[serde(default)]
    pub count: u64,
    #[serde(default)]
    pub unreviewed_days: u32,
    #[serde(default)]
    pub flags: u16,
    #[serde(default)]
    pub contributing_sources: Vec<String>,
}

fn default_baseline_version() -> u32 {
    BEHAVIOR_BASELINE_VERSION
}

/// Structured continuous baseline profile for an entity returned by `nano-spool`
/// (`GET /internal/baseline/entity`), normalized and RBAC-filtered fail-closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntityBaselineProfile {
    pub tenant: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_kind: Option<String>,
    pub coverage: String,
    pub active_days: u32,
    pub total_events: u64,
    #[serde(default)]
    pub first_seen_day: Option<i32>,
    #[serde(default)]
    pub last_seen_day: Option<i32>,
    #[serde(default = "default_baseline_version")]
    pub baseline_version: u32,
    #[serde(default)]
    pub erasure_generation: u64,
    #[serde(default)]
    pub privileged_budget_30d: u32,
    #[serde(default)]
    pub privileged_budget_saturated: bool,
    #[serde(default)]
    pub volume_median_log_q: f64,
    #[serde(default)]
    pub volume_mad_log_q: f64,
    #[serde(default)]
    pub novelty_rate_28d: f64,
    #[serde(default)]
    pub contributing_sources: Vec<String>,
    #[serde(default)]
    pub normal_behaviors: Vec<BehaviorEdgeSummary>,
}

impl EntityBaselineProfile {
    /// True when the ledger holds any visible historical activity or learned
    /// edges for this entity.
    pub fn has_history(&self) -> bool {
        self.active_days > 0 || self.total_events > 0 || !self.normal_behaviors.is_empty()
    }
}

/// Reachability/support classification for `GET /internal/baselines/status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpoolBaselineStatusState {
    /// `nano-spool` responded with `200 OK` and populated aggregate metrics.
    Ok,
    /// `nano-spool` returned `404 Not Found` (older binary without `/internal/baselines/status`).
    /// MUST NEVER be treated as `"healthy"`.
    Unknown,
}

impl SpoolBaselineStatusState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Unknown => "unknown",
        }
    }
}

fn default_status_state_ok() -> SpoolBaselineStatusState {
    SpoolBaselineStatusState::Ok
}

/// Tenant-safe aggregate status returned by `nano-spool`'s
/// `GET /internal/baselines/status` endpoint (zero customer entity names).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpoolBaselineStatus {
    #[serde(default = "default_status_state_ok")]
    pub state: SpoolBaselineStatusState,
    #[serde(default)]
    pub ledger_enabled: bool,
    #[serde(default)]
    pub checkpoint_age_secs: Option<u64>,
    #[serde(default)]
    pub bhr_run_count: usize,
    #[serde(default)]
    pub bhd_delta_count: usize,
    #[serde(default)]
    pub applied_definitions_revision: Option<u64>,
    #[serde(default)]
    pub quota_suppressed_total: Option<u64>,
    #[serde(default)]
    pub capacity_evictions_total: Option<u64>,
}

impl SpoolBaselineStatus {
    /// Construct an `"unknown"` status response when an older spool returns `404 Not Found`.
    pub fn unknown() -> Self {
        Self {
            state: SpoolBaselineStatusState::Unknown,
            ledger_enabled: false,
            checkpoint_age_secs: None,
            bhr_run_count: 0,
            bhd_delta_count: 0,
            applied_definitions_revision: None,
            quota_suppressed_total: None,
            capacity_evictions_total: None,
        }
    }

    pub fn is_unknown(&self) -> bool {
        self.state == SpoolBaselineStatusState::Unknown
    }
}

/// Rank-blind, per-source-RBAC-scoped continuous baseline episode summary.
///
/// **Architectural Invariant:** This struct intentionally omits `rank` and
/// `priority_score` so AI tools (PIVT, Shadow Investigation, Hunts) can NEVER
/// read or anchor on relative queue ranking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopedBaselineEpisodeSummary {
    pub id: Uuid,
    pub fingerprint: String,
    pub title: String,
    pub primary_subject: String,
    pub primary_subject_kind: String,
    pub families: Vec<String>,
    pub relations: Vec<String>,
    pub deviation_count: i32,
    pub max_surprise_bits: f64,
    pub coverage: String,
    pub active_days: i32,
    pub shadow: bool,
    pub privileged: bool,
    pub status: String,
    pub origin_source_types: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub triage_verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    pub baseline_version: i32,
    /// UI deep link to inspect this episode in context (`/baselines?episode=<id>`).
    pub deep_link: String,
}

/// Resolve the effective tenant ID for continuous baseline lookups (matching
/// `handlers/baselines.rs` and `baseline_correlator.rs`), ASCII-lowercased.
///
/// Precedence: explicit non-empty `explicit_tenant` > task-local
/// `current_gdpr_tenant()` > `resolve_default_gdpr_tenant_id()`.
pub fn resolve_effective_baseline_tenant(explicit_tenant: Option<&str>) -> String {
    explicit_tenant
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            current_gdpr_tenant()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| {
            resolve_default_gdpr_tenant_id()
                .trim()
                .to_ascii_lowercase()
        })
}

/// Normalize a `denied_sources` set to trimmed, non-empty Unicode-lowercase names.
pub fn normalize_denied_sources(denied_sources: &BTreeSet<String>) -> BTreeSet<String> {
    denied_sources
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Format a deterministic sorted CSV of `denied_sources` for N-1 `nano-spool`
/// internal baseline query compatibility.
pub fn format_denied_sources_csv(denied_sources: &BTreeSet<String>) -> String {
    normalize_denied_sources(denied_sources)
        .into_iter()
        .collect::<Vec<_>>()
        .join(",")
}

/// Response header set by `nano-spool` internal baseline endpoints when the
/// lossless `denied_sources_json` query parameter was parsed (`Fable P0-2`).
pub const DENIED_SOURCES_JSON_ACK_HEADER: &str = "x-nano-denied-sources-json";

/// True iff any normalized denied source contains a literal comma (legacy
/// pre-comma-rejection identifier), requiring lossless `denied_sources_json`
/// acknowledgement from `nano-spool` to prevent N-1 CSV splitting ambiguity.
pub fn denied_sources_contain_comma(denied_sources: &BTreeSet<String>) -> bool {
    denied_sources.iter().any(|s| s.contains(','))
}

/// True iff an upstream `nano-spool` response explicitly acknowledged parsing
/// `denied_sources_json` via `x-nano-denied-sources-json: 1`.
pub fn response_acked_denied_sources_json(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(DENIED_SOURCES_JSON_ACK_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        == Some("1")
}

/// Format a deterministic lossless JSON array of `denied_sources` for `nano-spool`
/// internal baseline queries (`Fable P0-2`: preserves legacy comma-containing
/// source names without splitting ambiguity).
pub fn format_denied_sources_json(denied_sources: &BTreeSet<String>) -> Option<String> {
    let items: Vec<String> = normalize_denied_sources(denied_sources)
        .into_iter()
        .collect();
    if items.is_empty() {
        return None;
    }
    serde_json::to_string(&items).ok()
}

/// Fail-closed RBAC visibility check for an episode's `origin_source_types`.
///
/// - Unrestricted callers (`denied_sources.is_empty()`) see every episode.
/// - Restricted callers CANNOT see an episode if:
///   - `origin_source_types` is empty or contains only blank values (unresolved
///     origin fails closed!), OR
///   - ANY origin source intersects `denied_sources` (Unicode case-insensitive).
pub fn episode_visible_to_denied_sources(
    origin_source_types: &[String],
    denied_sources: &BTreeSet<String>,
) -> bool {
    let denied = normalize_denied_sources(denied_sources);
    if denied.is_empty() {
        return true;
    }
    let mut saw_origin = false;
    for src in origin_source_types {
        let norm = src.trim().to_lowercase();
        if norm.is_empty() {
            continue;
        }
        saw_origin = true;
        if denied.contains(&norm) {
            return false;
        }
    }
    saw_origin
}

/// Strip the `" <- <vhost><route>"` reverse-attribution suffix from an episode
/// title whenever any attributed front-door source is denied to the caller (or
/// provenance is missing on an attributed front-door for a restricted caller).
pub fn sanitize_episode_title_for_scope(
    title: &str,
    raw_front_door: Option<&serde_json::Value>,
    denied_sources: &BTreeSet<String>,
) -> String {
    let denied = normalize_denied_sources(denied_sources);
    if denied.is_empty() {
        return title.to_string();
    }
    let Some(val) = raw_front_door else {
        return title.to_string();
    };
    if val.is_null() {
        return title.to_string();
    }
    let strip_suffix = || match title.split_once(" <- ") {
        Some((prefix, _)) => prefix.trim_end().to_string(),
        None => title.to_string(),
    };

    // Inspect typed FrontDoorAttribution when possible, falling back to direct
    // JSON field inspection and failing closed if front_door metadata is opaque.
    if let Ok(attr) = serde_json::from_value::<FrontDoorAttribution>(val.clone()) {
        let any_denied = attr.trigger_sources.iter().any(|s| {
            let norm = s.trim().to_ascii_lowercase();
            !norm.is_empty() && denied.contains(&norm)
        });
        let missing_provenance = attr.trigger_sources.is_empty()
            && matches!(
                attr.status,
                FrontDoorStatus::Attributed | FrontDoorStatus::Ambiguous
            );
        return if any_denied || missing_provenance {
            strip_suffix()
        } else {
            title.to_string()
        };
    }

    let Some(obj) = val.as_object() else {
        return strip_suffix();
    };
    let trigger_sources: Vec<String> = obj
        .get("trigger_sources")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let status = obj
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let any_denied = trigger_sources.iter().any(|s| denied.contains(s));
    let missing_provenance =
        trigger_sources.is_empty() && matches!(status.as_str(), "attributed" | "ambiguous");
    if any_denied || missing_provenance {
        strip_suffix()
    } else {
        title.to_string()
    }
}

/// Defense-in-depth fail-closed RBAC filter applied to an [`EntityBaselineProfile`]
/// returned by `nano-spool`:
/// - Drops any behavior edge whose `contributing_sources` is empty/unresolved
///   or intersects `denied_sources`.
/// - Drops denied entries from `contributing_sources`.
/// - If a restricted caller has zero visible edges AND zero visible contributing
///   sources after filtering (e.g. a denied-only or unresolved-origin entity),
///   clears scalar volume/presence metadata (`active_days = 0`, `total_events = 0`,
///   `coverage = "none"`) so denied-source presence cannot leak.
pub fn filter_entity_baseline_profile_for_scope(
    mut profile: EntityBaselineProfile,
    denied_sources: &BTreeSet<String>,
) -> EntityBaselineProfile {
    let denied = normalize_denied_sources(denied_sources);
    if !denied.is_empty() {
        let had_any_metadata = profile.active_days > 0
            || profile.total_events > 0
            || !profile.normal_behaviors.is_empty()
            || !profile.contributing_sources.is_empty();

        profile.normal_behaviors.retain(|edge| {
            episode_visible_to_denied_sources(&edge.contributing_sources, &denied)
        });
        profile.contributing_sources.retain(|src| {
            let norm = src.trim().to_ascii_lowercase();
            !norm.is_empty() && !denied.contains(&norm)
        });

        // Fail closed when restricted caller has zero visible provenance.
        if had_any_metadata
            && profile.normal_behaviors.is_empty()
            && profile.contributing_sources.is_empty()
        {
            profile.active_days = 0;
            profile.total_events = 0;
            profile.first_seen_day = None;
            profile.last_seen_day = None;
            profile.privileged_budget_30d = 0;
            profile.privileged_budget_saturated = false;
            profile.volume_median_log_q = 0.0;
            profile.volume_mad_log_q = 0.0;
            profile.novelty_rate_28d = 0.0;
            profile.coverage = "none".to_string();
        }
    }

    profile.coverage = normalize_coverage_label(&profile.coverage, profile.active_days).to_string();
    profile
}

/// Resolve static `nano-spool` ingest base origins from the environment
/// (matching `parsers_forge.rs` precedence, including `NANO_SPOOL_INGEST_URL`).
pub fn resolve_spool_baseline_base_urls_from_lookup<F>(lookup: F) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    for key in [
        "NANO_OCSF_INGEST_URLS",
        "NANO_OCSF_INGEST_URL",
        "NANO_SPOOL_INGEST_URL",
        "NANO_OCSF_URL",
    ] {
        if let Some(raw) = lookup(key) {
            let parsed = parse_nano_ocsf_base_urls(&raw);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    if lookup("NANO_OCSF_DATA_DIR").is_some_and(|d| !d.trim().is_empty()) {
        return vec![DEFAULT_NANO_OCSF_INGEST_BASE_URL.to_string()];
    }
    Vec::new()
}

/// Resolve static `nano-spool` ingest base origins from process environment variables.
pub fn resolve_spool_baseline_base_urls() -> Vec<String> {
    resolve_spool_baseline_base_urls_from_lookup(|k| std::env::var(k).ok())
}

/// Shared HTTP client for `nano-spool` internal continuous-baseline endpoints
/// (`/internal/baseline/entity`, `/internal/baselines/status`).
#[derive(Debug, Clone)]
pub struct SpoolBaselineClient {
    endpoints: Vec<String>,
    internal_token: Option<String>,
    http: reqwest::Client,
}

impl SpoolBaselineClient {
    /// Construct a client targeting explicit `endpoints` with optional internal
    /// control token (`X-Nano-Internal-Token`).
    pub fn new(
        endpoints: Vec<String>,
        internal_token: Option<String>,
    ) -> Result<Self, BaselineClientError> {
        Self::new_with_timeout(
            endpoints,
            internal_token,
            Duration::from_secs(DEFAULT_BASELINE_CLIENT_TIMEOUT_SECS),
        )
    }

    /// Construct a client with an explicit HTTP timeout.
    pub fn new_with_timeout(
        endpoints: Vec<String>,
        internal_token: Option<String>,
        timeout: Duration,
    ) -> Result<Self, BaselineClientError> {
        let cleaned: Vec<String> = endpoints
            .into_iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty())
            .collect();
        if cleaned.is_empty() {
            return Err(BaselineClientError::NoEndpointsConfigured);
        }
        let http = nanostore_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|e| BaselineClientError::HttpBuild(e.to_string()))?;
        let token = internal_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        Ok(Self {
            endpoints: cleaned,
            internal_token: token,
            http,
        })
    }

    /// Dynamically discover active `nano-spool` ingest nodes from PostgreSQL
    /// (`nanostore_ingest_nodes`, falling back to static environment URLs).
    ///
    /// Returns `Ok(None)` when no `nano-spool` endpoints are configured (for
    /// example on a ClickHouse-only deployment).
    pub async fn from_pool(pool: &PgPool) -> Result<Option<Self>, BaselineClientError> {
        Self::from_pool_with_timeout(
            pool,
            Duration::from_secs(DEFAULT_BASELINE_CLIENT_TIMEOUT_SECS),
        )
        .await
    }

    /// Same as [`Self::from_pool`] with an explicit per-request HTTP timeout.
    pub async fn from_pool_with_timeout(
        pool: &PgPool,
        timeout: Duration,
    ) -> Result<Option<Self>, BaselineClientError> {
        let fallback = resolve_spool_baseline_base_urls();
        let endpoints = resolve_active_ingest_base_urls_with_fallback(pool, &fallback).await;
        if endpoints.is_empty() {
            return Ok(None);
        }
        let token = resolve_nano_internal_control_token();
        Ok(Some(Self::new_with_timeout(endpoints, token, timeout)?))
    }

    /// Configured `nano-spool` base URLs.
    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }

    /// Fetch the continuous behavioral baseline profile for `subject`, enforcing
    /// fail-closed per-source RBAC both upstream (via `denied_sources` query param)
    /// and locally (defense-in-depth post-filter).
    pub async fn get_entity_baseline(
        &self,
        tenant_id: &str,
        subject_kind: Option<&str>,
        subject: &str,
        denied_sources: &BTreeSet<String>,
        limit: usize,
    ) -> Result<EntityBaselineProfile, BaselineClientError> {
        let subject_trimmed = subject.trim();
        if subject_trimmed.is_empty() {
            return Err(BaselineClientError::InvalidArgument(
                "subject must not be empty".to_string(),
            ));
        }
        let tenant = resolve_effective_baseline_tenant(Some(tenant_id));
        let denied_csv = format_denied_sources_csv(denied_sources);
        let denied_json = format_denied_sources_json(denied_sources);
        let requires_json_ack = denied_sources_contain_comma(denied_sources);
        let limit_clamped = limit.clamp(1, MAX_ENTITY_BASELINE_LIMIT);
        let normalized_kind = subject_kind
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        let mut last_endpoint = String::new();
        let mut last_err = String::from("no nano/spool endpoint answered");

        for base in &self.endpoints {
            last_endpoint = base.clone();
            let mut url = reqwest::Url::parse(&format!("{base}/internal/baseline/entity"))
                .map_err(|_| BaselineClientError::InvalidEndpoint(base.clone()))?;
            {
                let mut qp = url.query_pairs_mut();
                qp.append_pair("tenant", &tenant);
                qp.append_pair("subject", subject_trimmed);
                qp.append_pair("limit", &limit_clamped.to_string());
                if let Some(ref dj) = denied_json {
                    qp.append_pair("denied_sources_json", dj);
                }
                if !denied_csv.is_empty() {
                    qp.append_pair("denied_sources", &denied_csv);
                }
            }
            let mut req = self.http.get(url);
            if let Some(ref tok) = self.internal_token {
                req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    if requires_json_ack && !response_acked_denied_sources_json(resp.headers()) {
                        last_err = "upstream nano/spool did not acknowledge lossless denied_sources_json for comma-containing restriction".to_string();
                        continue;
                    }
                    let mut parsed: EntityBaselineProfile =
                        resp.json().await.map_err(|e| BaselineClientError::Decode {
                            endpoint: base.clone(),
                            message: e.to_string(),
                        })?;
                    if parsed.subject_kind.is_none() {
                        parsed.subject_kind = normalized_kind;
                    }
                    return Ok(filter_entity_baseline_profile_for_scope(
                        parsed,
                        denied_sources,
                    ));
                }
                Ok(resp) => {
                    last_err = format!("HTTP {}", resp.status());
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        Err(BaselineClientError::Upstream {
            endpoint: last_endpoint,
            message: last_err,
        })
    }

    /// Probe `GET /internal/baselines/status` across configured `nano-spool`
    /// endpoints and return tenant-safe aggregate ledger status.
    ///
    /// - When multiple endpoints answer `200 OK`, returns a conservative
    ///   worst-case aggregate (max `checkpoint_age_secs`, sum of `.bhr`/`.bhd`
    ///   counts and drop counters, minimum `applied_definitions_revision` so
    ///   any lagging replica surfaces revision drift!).
    /// - When reachable spool endpoints return `404 Not Found` (older spool
    ///   binary that does not implement `/internal/baselines/status`), returns
    ///   `Ok(SpoolBaselineStatus::unknown())` with
    ///   `state == SpoolBaselineStatusState::Unknown` — NEVER `"healthy"`.
    pub async fn get_ledger_status(&self) -> Result<SpoolBaselineStatus, BaselineClientError> {
        let mut ok_statuses: Vec<SpoolBaselineStatus> = Vec::new();
        let mut saw_not_found = false;
        let mut last_endpoint = String::new();
        let mut last_err = String::from("no nano/spool endpoint answered");

        for base in &self.endpoints {
            last_endpoint = base.clone();
            let url = reqwest::Url::parse(&format!("{base}/internal/baselines/status"))
                .map_err(|_| BaselineClientError::InvalidEndpoint(base.clone()))?;
            let mut req = self.http.get(url);
            if let Some(ref tok) = self.internal_token {
                req = req.header(INTERNAL_CONTROL_TOKEN_HEADER, tok);
            }
            match req.send().await {
                Ok(resp) if resp.status().is_success() => {
                    let mut parsed: SpoolBaselineStatus =
                        resp.json().await.map_err(|e| BaselineClientError::Decode {
                            endpoint: base.clone(),
                            message: e.to_string(),
                        })?;
                    parsed.state = SpoolBaselineStatusState::Ok;
                    ok_statuses.push(parsed);
                }
                Ok(resp) if resp.status() == StatusCode::NOT_FOUND => {
                    saw_not_found = true;
                }
                Ok(resp) => {
                    last_err = format!("HTTP {}", resp.status());
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }

        if !ok_statuses.is_empty() {
            let mut agg = aggregate_spool_statuses(&ok_statuses);
            // If ANY reachable node returned 404 (mixed-version rolling upgrade),
            // downgrade overall state to `Unknown` so SIEM Health NEVER falsely
            // reports `"healthy"` while a replica lacks status telemetry.
            if saw_not_found {
                agg.state = SpoolBaselineStatusState::Unknown;
            }
            return Ok(agg);
        }
        if saw_not_found {
            return Ok(SpoolBaselineStatus::unknown());
        }
        Err(BaselineClientError::Upstream {
            endpoint: last_endpoint,
            message: last_err,
        })
    }
}

fn aggregate_spool_statuses(statuses: &[SpoolBaselineStatus]) -> SpoolBaselineStatus {
    let ledger_enabled = statuses.iter().any(|s| s.ledger_enabled);
    let checkpoint_age_secs = statuses.iter().filter_map(|s| s.checkpoint_age_secs).max();
    let bhr_run_count = statuses
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.bhr_run_count));
    let bhd_delta_count = statuses
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.bhd_delta_count));
    // Track the lowest applied revision across active nodes (including 0 when a
    // node has not loaded definitions yet while another has) so drift on ANY
    // replica is caught.
    let any_rev = statuses
        .iter()
        .any(|s| s.applied_definitions_revision.is_some());
    let applied_definitions_revision = if any_rev {
        statuses
            .iter()
            .map(|s| s.applied_definitions_revision.unwrap_or(0))
            .min()
    } else {
        None
    };
    let sum_opt = |extract: fn(&SpoolBaselineStatus) -> Option<u64>| -> Option<u64> {
        let mut saw = false;
        let mut sum = 0u64;
        for s in statuses {
            if let Some(v) = extract(s) {
                saw = true;
                sum = sum.saturating_add(v);
            }
        }
        saw.then_some(sum)
    };
    let quota_suppressed_total = sum_opt(|s| s.quota_suppressed_total);
    let capacity_evictions_total = sum_opt(|s| s.capacity_evictions_total);

    SpoolBaselineStatus {
        state: SpoolBaselineStatusState::Ok,
        ledger_enabled,
        checkpoint_age_secs,
        bhr_run_count,
        bhd_delta_count,
        applied_definitions_revision,
        quota_suppressed_total,
        capacity_evictions_total,
    }
}

// =============================================================================
// Rank-Blind, Per-Source-RBAC-Scoped PostgreSQL Episode Helpers
// =============================================================================

/// Internal SQL projection row. Explicitly OMITS `priority_score` and `rank`.
#[derive(sqlx::FromRow)]
struct RankBlindEpisodeRow {
    id: Uuid,
    fingerprint: String,
    title: String,
    primary_subject: String,
    primary_subject_kind: String,
    families: Vec<String>,
    relations: Vec<String>,
    deviation_count: i32,
    max_surprise_bits: f64,
    coverage: String,
    active_days: i32,
    shadow: bool,
    privileged: bool,
    status: String,
    origin_source_types: Vec<String>,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    triage_summary: Option<String>,
    triage_verdict: Option<String>,
    case_id: Option<String>,
    baseline_version: i32,
    front_door_attribution_json: Option<serde_json::Value>,
}

impl RankBlindEpisodeRow {
    fn into_scoped_summary(self, denied_sources: &BTreeSet<String>) -> ScopedBaselineEpisodeSummary {
        let title = sanitize_episode_title_for_scope(
            &self.title,
            self.front_door_attribution_json.as_ref(),
            denied_sources,
        );
        let active_days_u32 = u32::try_from(self.active_days.max(0)).unwrap_or(0);
        let deep_link = format!("/baselines?episode={}", self.id);
        ScopedBaselineEpisodeSummary {
            id: self.id,
            fingerprint: self.fingerprint,
            title,
            primary_subject: self.primary_subject,
            primary_subject_kind: self.primary_subject_kind,
            families: self.families,
            relations: self.relations,
            deviation_count: self.deviation_count,
            max_surprise_bits: self.max_surprise_bits,
            coverage: normalize_coverage_label(&self.coverage, active_days_u32).to_string(),
            active_days: self.active_days,
            shadow: self.shadow,
            privileged: self.privileged,
            status: self.status,
            origin_source_types: self.origin_source_types,
            first_seen: self.first_seen,
            last_seen: self.last_seen,
            triage_summary: self.triage_summary,
            triage_verdict: self.triage_verdict,
            case_id: self.case_id,
            baseline_version: self.baseline_version,
            deep_link,
        }
    }
}

/// Rank-blind SQL for subject-scoped active episodes (exact case-insensitive
/// `primary_subject` match, fail-closed `origin_source_types` RBAC filter,
/// ZERO `priority_score`/`rank` columns selected or ordered by!).
const LIST_SCOPED_EPISODES_FOR_SUBJECT_SQL: &str = "\
    SELECT id, fingerprint, title, primary_subject, primary_subject_kind, \
           families, relations, deviation_count, max_surprise_bits, \
           coverage, active_days, shadow, privileged, status, origin_source_types, \
           first_seen, last_seen, triage_summary, triage_verdict, case_id, \
           baseline_version, front_door_attribution_json \
      FROM baseline_episodes \
     WHERE tenant_id = $1 \
       AND lower(primary_subject) = lower($2) \
       AND shadow = FALSE \
       AND status = ANY($3::text[]) \
       AND ( \
           cardinality($4::text[]) = 0 \
           OR ( \
               cardinality(origin_source_types) > 0 \
               AND EXISTS ( \
                   SELECT 1 FROM unnest(origin_source_types) AS s \
                    WHERE btrim(s) <> '' \
               ) \
               AND NOT EXISTS ( \
                   SELECT 1 FROM unnest(origin_source_types) AS s \
                    WHERE lower(btrim(s)) = ANY($4::text[]) \
               ) \
           ) \
       ) \
     ORDER BY last_seen DESC, id DESC \
     LIMIT $5";

/// N-1 rolling-upgrade fallback SQL when `front_door_attribution_json` column
/// is not yet present (`42703`).
const LIST_SCOPED_EPISODES_FOR_SUBJECT_LEGACY_SQL: &str = "\
    SELECT id, fingerprint, title, primary_subject, primary_subject_kind, \
           families, relations, deviation_count, max_surprise_bits, \
           coverage, active_days, shadow, privileged, status, origin_source_types, \
           first_seen, last_seen, triage_summary, triage_verdict, case_id, \
           baseline_version, NULL::jsonb AS front_door_attribution_json \
      FROM baseline_episodes \
     WHERE tenant_id = $1 \
       AND lower(primary_subject) = lower($2) \
       AND shadow = FALSE \
       AND status = ANY($3::text[]) \
       AND ( \
           cardinality($4::text[]) = 0 \
           OR ( \
               cardinality(origin_source_types) > 0 \
               AND EXISTS ( \
                   SELECT 1 FROM unnest(origin_source_types) AS s \
                    WHERE btrim(s) <> '' \
               ) \
               AND NOT EXISTS ( \
                   SELECT 1 FROM unnest(origin_source_types) AS s \
                    WHERE lower(btrim(s)) = ANY($4::text[]) \
               ) \
           ) \
       ) \
     ORDER BY last_seen DESC, id DESC \
     LIMIT $5";

/// Rank-blind SQL for open/status-filtered episodes (for PIVT `list_baseline_episodes`).
/// Explicitly omits `priority_score` and `rank` from SELECT and ORDER BY!
const LIST_SCOPED_OPEN_EPISODES_SQL: &str = "\
    SELECT id, fingerprint, title, primary_subject, primary_subject_kind, \
           families, relations, deviation_count, max_surprise_bits, \
           coverage, active_days, shadow, privileged, status, origin_source_types, \
           first_seen, last_seen, triage_summary, triage_verdict, case_id, \
           baseline_version, front_door_attribution_json \
      FROM baseline_episodes \
     WHERE tenant_id = $1 \
       AND shadow = FALSE \
       AND status = ANY($2::text[]) \
       AND ( \
           cardinality($3::text[]) = 0 \
           OR ( \
               cardinality(origin_source_types) > 0 \
               AND EXISTS ( \
                   SELECT 1 FROM unnest(origin_source_types) AS s \
                    WHERE btrim(s) <> '' \
               ) \
               AND NOT EXISTS ( \
                   SELECT 1 FROM unnest(origin_source_types) AS s \
                    WHERE lower(btrim(s)) = ANY($3::text[]) \
               ) \
           ) \
       ) \
     ORDER BY last_seen DESC, id DESC \
     LIMIT $4";

/// N-1 rolling-upgrade fallback SQL when `front_door_attribution_json` column
/// is not yet present (`42703`).
const LIST_SCOPED_OPEN_EPISODES_LEGACY_SQL: &str = "\
    SELECT id, fingerprint, title, primary_subject, primary_subject_kind, \
           families, relations, deviation_count, max_surprise_bits, \
           coverage, active_days, shadow, privileged, status, origin_source_types, \
           first_seen, last_seen, triage_summary, triage_verdict, case_id, \
           baseline_version, NULL::jsonb AS front_door_attribution_json \
      FROM baseline_episodes \
     WHERE tenant_id = $1 \
       AND shadow = FALSE \
       AND status = ANY($2::text[]) \
       AND ( \
           cardinality($3::text[]) = 0 \
           OR ( \
               cardinality(origin_source_types) > 0 \
               AND EXISTS ( \
                   SELECT 1 FROM unnest(origin_source_types) AS s \
                    WHERE btrim(s) <> '' \
               ) \
               AND NOT EXISTS ( \
                   SELECT 1 FROM unnest(origin_source_types) AS s \
                    WHERE lower(btrim(s)) = ANY($3::text[]) \
               ) \
           ) \
       ) \
     ORDER BY last_seen DESC, id DESC \
     LIMIT $4";

/// Query rank-blind active/open continuous baseline episodes for an exact
/// `subject` (case-insensitive), strictly filtered fail-closed against
/// `denied_sources` (unresolved origins are hidden from scoped readers!).
///
/// Tolerates `42P01` (`undefined_table`) during N-1 rolling upgrades by
/// returning an empty list.
pub async fn list_scoped_episodes_for_subject(
    pool: &PgPool,
    tenant_id: &str,
    subject: &str,
    denied_sources: &BTreeSet<String>,
    limit: usize,
) -> Result<Vec<ScopedBaselineEpisodeSummary>, BaselineClientError> {
    list_scoped_episodes_for_subject_with_status(pool, tenant_id, subject, None, denied_sources, limit)
        .await
}

/// Same as [`list_scoped_episodes_for_subject`] with an optional explicit
/// `status_filter` (e.g., `"open"`, `"escalated"`, `"active"`, `"dismissed"`).
pub async fn list_scoped_episodes_for_subject_with_status(
    pool: &PgPool,
    tenant_id: &str,
    subject: &str,
    status_filter: Option<&str>,
    denied_sources: &BTreeSet<String>,
    limit: usize,
) -> Result<Vec<ScopedBaselineEpisodeSummary>, BaselineClientError> {
    let statuses = resolve_episode_status_filter(status_filter)?;
    let subject_trimmed = subject.trim();
    if subject_trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let tenant = resolve_effective_baseline_tenant(Some(tenant_id));
    let denied = normalize_denied_sources(denied_sources);
    let denied_bind = deny_bind_values(&denied);
    let limit_i64 = limit.clamp(1, MAX_SCOPED_EPISODES_LIMIT) as i64;

    let rows: Vec<RankBlindEpisodeRow> = match sqlx::query_as(LIST_SCOPED_EPISODES_FOR_SUBJECT_SQL)
        .bind(&tenant)
        .bind(subject_trimmed)
        .bind(&statuses)
        .bind(&denied_bind)
        .bind(limit_i64)
        .fetch_all(pool)
        .await
    {
        Ok(r) => r,
        Err(e) if is_undefined_table_error(&e) => return Ok(Vec::new()),
        Err(e) if is_undefined_column_error(&e) => {
            match sqlx::query_as(LIST_SCOPED_EPISODES_FOR_SUBJECT_LEGACY_SQL)
                .bind(&tenant)
                .bind(subject_trimmed)
                .bind(&statuses)
                .bind(&denied_bind)
                .bind(limit_i64)
                .fetch_all(pool)
                .await
            {
                Ok(r) => r,
                Err(e2) if is_undefined_table_error(&e2) => return Ok(Vec::new()),
                Err(e2) => return Err(e2.into()),
            }
        }
        Err(e) => return Err(e.into()),
    };

    // Defense-in-depth Rust post-filter mirroring SQL fail-closed RBAC.
    Ok(rows
        .into_iter()
        .filter(|r| !r.shadow && episode_visible_to_denied_sources(&r.origin_source_types, &denied))
        .map(|r| r.into_scoped_summary(&denied))
        .collect())
}

/// Resolve an optional `status_filter` string into the allowed PostgreSQL
/// `status` array.
pub fn resolve_episode_status_filter(
    status_filter: Option<&str>,
) -> Result<Vec<String>, BaselineClientError> {
    let Some(raw) = status_filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(ACTIVE_EPISODE_STATUSES
            .iter()
            .map(|s| (*s).to_string())
            .collect());
    };
    let lower = raw.to_ascii_lowercase();
    if lower == "active" || lower == "needs_triage" {
        return Ok(ACTIVE_EPISODE_STATUSES
            .iter()
            .map(|s| (*s).to_string())
            .collect());
    }
    if VALID_EPISODE_STATUSES.contains(&lower.as_str()) {
        return Ok(vec![lower]);
    }
    Err(BaselineClientError::InvalidArgument(format!(
        "Invalid episode status '{raw}': expected one of open, triaging, annotated, escalated, dismissed, resolved, or active"
    )))
}

/// Query rank-blind open (or `status_filter`-matched) continuous baseline
/// episodes for a tenant, strictly filtered fail-closed against `denied_sources`
/// (unresolved origins are hidden from scoped readers!).
///
/// Used by PIVT's `list_baseline_episodes` tool and other rank-blind callers.
/// Tolerates `42P01` (`undefined_table`) during N-1 rolling upgrades by
/// returning an empty list.
pub async fn list_scoped_open_episodes(
    pool: &PgPool,
    tenant_id: &str,
    status_filter: Option<&str>,
    denied_sources: &BTreeSet<String>,
    limit: usize,
) -> Result<Vec<ScopedBaselineEpisodeSummary>, BaselineClientError> {
    let statuses = resolve_episode_status_filter(status_filter)?;
    let tenant = resolve_effective_baseline_tenant(Some(tenant_id));
    let denied = normalize_denied_sources(denied_sources);
    let denied_bind = deny_bind_values(&denied);
    let limit_i64 = limit.clamp(1, MAX_SCOPED_EPISODES_LIMIT) as i64;

    let rows: Vec<RankBlindEpisodeRow> = match sqlx::query_as(LIST_SCOPED_OPEN_EPISODES_SQL)
        .bind(&tenant)
        .bind(&statuses)
        .bind(&denied_bind)
        .bind(limit_i64)
        .fetch_all(pool)
        .await
    {
        Ok(r) => r,
        Err(e) if is_undefined_table_error(&e) => return Ok(Vec::new()),
        Err(e) if is_undefined_column_error(&e) => {
            match sqlx::query_as(LIST_SCOPED_OPEN_EPISODES_LEGACY_SQL)
                .bind(&tenant)
                .bind(&statuses)
                .bind(&denied_bind)
                .bind(limit_i64)
                .fetch_all(pool)
                .await
            {
                Ok(r) => r,
                Err(e2) if is_undefined_table_error(&e2) => return Ok(Vec::new()),
                Err(e2) => return Err(e2.into()),
            }
        }
        Err(e) => return Err(e.into()),
    };

    // Defense-in-depth Rust post-filter mirroring SQL fail-closed RBAC.
    Ok(rows
        .into_iter()
        .filter(|r| !r.shadow && episode_visible_to_denied_sources(&r.origin_source_types, &denied))
        .map(|r| r.into_scoped_summary(&denied))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn denied(items: &[&str]) -> BTreeSet<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn episode_rbac_filter_fails_closed_on_denied_and_unresolved_origins() {
        let empty_denied = BTreeSet::new();
        let hr_denied = denied(&["hr_workday", "secret_edr"]);

        // Unrestricted caller sees resolved and unresolved origins.
        assert!(episode_visible_to_denied_sources(&[], &empty_denied));
        assert!(episode_visible_to_denied_sources(
            &["hr_workday".into()],
            &empty_denied
        ));

        // Restricted caller sees visible resolved origins.
        assert!(episode_visible_to_denied_sources(
            &["windows_sysmon".into(), "aws_cloudtrail".into()],
            &hr_denied
        ));

        // Restricted caller is denied if ANY origin matches (case/whitespace insensitive).
        assert!(!episode_visible_to_denied_sources(
            &["windows_sysmon".into(), " HR_Workday ".into()],
            &hr_denied
        ));

        // Restricted caller FAILS CLOSED on empty or whitespace-only unresolved origins.
        assert!(!episode_visible_to_denied_sources(&[], &hr_denied));
        assert!(!episode_visible_to_denied_sources(
            &["".into(), "   ".into()],
            &hr_denied
        ));
    }

    #[test]
    fn scoped_episode_summary_serialization_is_strictly_rank_blind() {
        let id = Uuid::new_v4();
        let now = Utc::now();
        let ep = ScopedBaselineEpisodeSummary {
            id,
            fingerprint: "fp-1".into(),
            title: "Unusual IAM role assumption".into(),
            primary_subject: "deploy-bot".into(),
            primary_subject_kind: "principal".into(),
            families: vec!["cloud_iam".into()],
            relations: vec!["principal_op".into()],
            deviation_count: 3,
            max_surprise_bits: 11.2,
            coverage: "established".into(),
            active_days: 28,
            shadow: false,
            privileged: true,
            status: "escalated".into(),
            origin_source_types: vec!["aws_cloudtrail".into()],
            first_seen: now,
            last_seen: now,
            triage_summary: Some("First time assuming prod-admin".into()),
            triage_verdict: Some("escalated".into()),
            case_id: None,
            baseline_version: 1,
            deep_link: format!("/baselines?episode={id}"),
        };

        let serialized = serde_json::to_value(&ep).expect("serialize episode summary");
        let obj = serialized.as_object().expect("JSON object");
        assert!(obj.get("rank").is_none(), "must omit rank");
        assert!(
            obj.get("priority_score").is_none(),
            "must omit priority_score"
        );
        assert!(
            obj.get("priorityScore").is_none(),
            "must omit priorityScore"
        );
        let raw_json = serde_json::to_string(&ep).expect("json string");
        assert!(!raw_json.contains("priority_score"));
        assert!(!raw_json.contains("\"rank\""));
        assert_eq!(obj["deep_link"], format!("/baselines?episode={id}"));

        // Also assert SQL constants themselves never select or order by priority_score or rank.
        for sql in [
            LIST_SCOPED_EPISODES_FOR_SUBJECT_SQL,
            LIST_SCOPED_EPISODES_FOR_SUBJECT_LEGACY_SQL,
            LIST_SCOPED_OPEN_EPISODES_SQL,
            LIST_SCOPED_OPEN_EPISODES_LEGACY_SQL,
        ] {
            let lower = sql.to_ascii_lowercase();
            assert!(!lower.contains("priority_score"), "SQL leaked priority_score: {sql}");
            assert!(!lower.contains(" rank"), "SQL leaked rank: {sql}");
        }
    }

    #[test]
    fn entity_baseline_post_filter_fails_closed_against_denied_sources() {
        let profile = EntityBaselineProfile {
            tenant: "default".into(),
            subject: "alice".into(),
            subject_kind: Some("user".into()),
            coverage: "established".into(),
            active_days: 20,
            total_events: 1500,
            first_seen_day: Some(19900),
            last_seen_day: Some(19920),
            baseline_version: 1,
            erasure_generation: 0,
            privileged_budget_30d: 1,
            privileged_budget_saturated: false,
            volume_median_log_q: 3.1,
            volume_mad_log_q: 0.4,
            novelty_rate_28d: 0.05,
            contributing_sources: vec!["windows_sysmon".into(), "hr_secret".into()],
            normal_behaviors: vec![
                BehaviorEdgeSummary {
                    relation: "host_process".into(),
                    subject: "alice".into(),
                    object: "git.exe".into(),
                    first_seen_day: 19900,
                    last_seen_day: 19920,
                    day_bitmap: 1,
                    block_bitmap: 1,
                    active_days: 20,
                    active_blocks: 40,
                    count: 200,
                    unreviewed_days: 0,
                    flags: 0,
                    contributing_sources: vec!["windows_sysmon".into()],
                },
                BehaviorEdgeSummary {
                    relation: "principal_op".into(),
                    subject: "alice".into(),
                    object: "payroll:Export".into(),
                    first_seen_day: 19905,
                    last_seen_day: 19920,
                    day_bitmap: 1,
                    block_bitmap: 1,
                    active_days: 10,
                    active_blocks: 10,
                    count: 15,
                    unreviewed_days: 0,
                    flags: 0,
                    contributing_sources: vec!["hr_secret".into()],
                },
                BehaviorEdgeSummary {
                    relation: "unknown_edge".into(),
                    subject: "alice".into(),
                    object: "opaque".into(),
                    first_seen_day: 19905,
                    last_seen_day: 19920,
                    day_bitmap: 1,
                    block_bitmap: 1,
                    active_days: 5,
                    active_blocks: 5,
                    count: 5,
                    unreviewed_days: 0,
                    flags: 0,
                    contributing_sources: vec![], // unresolved origin!
                },
            ],
        };

        // Partial denial: keeps visible sysmon edge, drops hr_secret & unresolved edge.
        let filtered =
            filter_entity_baseline_profile_for_scope(profile.clone(), &denied(&["hr_secret"]));
        assert_eq!(filtered.normal_behaviors.len(), 1);
        assert_eq!(filtered.normal_behaviors[0].object, "git.exe");
        assert_eq!(filtered.contributing_sources, vec!["windows_sysmon"]);
        assert_eq!(filtered.active_days, 20);

        // Total denial: resets scalar presence metadata fail-closed!
        let fully_denied = filter_entity_baseline_profile_for_scope(
            profile,
            &denied(&["hr_secret", "windows_sysmon"]),
        );
        assert!(fully_denied.normal_behaviors.is_empty());
        assert!(fully_denied.contributing_sources.is_empty());
        assert_eq!(fully_denied.active_days, 0);
        assert_eq!(fully_denied.total_events, 0);
        assert_eq!(fully_denied.coverage, "none");
        assert!(!fully_denied.has_history());
    }

    #[tokio::test]
    async fn client_get_entity_baseline_forwards_auth_and_filters_denied_sources() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/internal/baseline/entity"))
            .and(header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok"))
            .and(query_param("tenant", "acme"))
            .and(query_param("subject", "ws-01"))
            .and(query_param("denied_sources", "hr_secret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "tenant": "acme",
                "subject": "ws-01",
                "coverage": "established",
                "active_days": 15,
                "total_events": 420,
                "baseline_version": 1,
                "erasure_generation": 0,
                "privileged_budget_30d": 0,
                "privileged_budget_saturated": false,
                "volume_median_log_q": 2.5,
                "volume_mad_log_q": 0.3,
                "novelty_rate_28d": 0.02,
                "contributing_sources": ["windows_sysmon", "hr_secret"],
                "normal_behaviors": [
                    {
                        "relation": "host_process",
                        "subject": "ws-01",
                        "object": "svchost.exe",
                        "active_days": 15,
                        "count": 300,
                        "contributing_sources": ["windows_sysmon"]
                    },
                    {
                        "relation": "host_process",
                        "subject": "ws-01",
                        "object": "secret_agent.exe",
                        "active_days": 12,
                        "count": 120,
                        "contributing_sources": ["hr_secret"]
                    }
                ]
            })))
            .mount(&server)
            .await;

        let client =
            SpoolBaselineClient::new(vec![server.uri()], Some("secret-tok".into())).unwrap();
        let profile = client
            .get_entity_baseline("acme", Some("host"), "ws-01", &denied(&["hr_secret"]), 25)
            .await
            .expect("entity baseline lookup succeeds");

        assert_eq!(profile.subject, "ws-01");
        assert_eq!(profile.subject_kind.as_deref(), Some("host"));
        assert_eq!(profile.coverage, "established");
        assert_eq!(profile.active_days, 15);
        assert_eq!(profile.normal_behaviors.len(), 1);
        assert_eq!(profile.normal_behaviors[0].object, "svchost.exe");
        assert_eq!(profile.contributing_sources, vec!["windows_sysmon"]);
    }

    #[tokio::test]
    async fn client_get_ledger_status_maps_404_to_unknown_never_healthy() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/internal/baselines/status"))
            .and(header(INTERNAL_CONTROL_TOKEN_HEADER, "secret-tok"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let client =
            SpoolBaselineClient::new(vec![server.uri()], Some("secret-tok".into())).unwrap();
        let status = client
            .get_ledger_status()
            .await
            .expect("404 maps cleanly to Unknown status");

        assert_eq!(status.state, SpoolBaselineStatusState::Unknown);
        assert_eq!(status.state.as_str(), "unknown");
        assert!(status.is_unknown());
        assert!(!status.ledger_enabled);
    }

    #[tokio::test]
    async fn client_get_ledger_status_parses_200_and_aggregates_multi_node() {
        let node1 = MockServer::start().await;
        let node2 = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/internal/baselines/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ledger_enabled": true,
                "checkpoint_age_secs": 120,
                "bhr_run_count": 3,
                "bhd_delta_count": 4,
                "applied_definitions_revision": 9,
                "quota_suppressed_total": 1,
                "capacity_evictions_total": 2
            })))
            .mount(&node1)
            .await;

        Mock::given(method("GET"))
            .and(path("/internal/baselines/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ledger_enabled": true,
                "checkpoint_age_secs": 900,
                "bhr_run_count": 5,
                "bhd_delta_count": 10,
                "applied_definitions_revision": 7,
                "quota_suppressed_total": 3,
                "capacity_evictions_total": null
            })))
            .mount(&node2)
            .await;

        let client = SpoolBaselineClient::new(vec![node1.uri(), node2.uri()], None).unwrap();
        let status = client
            .get_ledger_status()
            .await
            .expect("multi-node status succeeds");

        assert_eq!(status.state, SpoolBaselineStatusState::Ok);
        assert!(status.ledger_enabled);
        assert_eq!(status.checkpoint_age_secs, Some(900));
        assert_eq!(status.bhr_run_count, 8);
        assert_eq!(status.bhd_delta_count, 14);
        assert_eq!(status.applied_definitions_revision, Some(7));
        assert_eq!(status.quota_suppressed_total, Some(4));
        assert_eq!(status.capacity_evictions_total, Some(2));
    }

    #[test]
    fn sanitize_episode_title_strips_front_door_when_source_denied() {
        let fd = serde_json::json!({
            "status": "attributed",
            "confidence": 0.9,
            "trigger_sources": ["cloudflare_waf"],
            "trigger_event_uids": ["ev-1"],
            "candidates": []
        });
        let title = "Web shell on web-01 <- api.example.com/upload";
        assert_eq!(
            sanitize_episode_title_for_scope(title, Some(&fd), &denied(&["cloudflare_waf"])),
            "Web shell on web-01"
        );
        assert_eq!(
            sanitize_episode_title_for_scope(title, Some(&fd), &denied(&["other_source"])),
            title
        );
        assert_eq!(
            sanitize_episode_title_for_scope(title, Some(&fd), &BTreeSet::new()),
            title
        );
    }

    #[test]
    fn status_filter_validation_accepts_known_and_rejects_unknown() {
        assert_eq!(
            resolve_episode_status_filter(None).unwrap(),
            vec!["open", "triaging", "annotated", "escalated"]
        );
        assert_eq!(
            resolve_episode_status_filter(Some("escalated")).unwrap(),
            vec!["escalated"]
        );
        assert_eq!(
            resolve_episode_status_filter(Some("active")).unwrap(),
            vec!["open", "triaging", "annotated", "escalated"]
        );
        assert!(resolve_episode_status_filter(Some("bogus")).is_err());
    }

    #[test]
    fn explicit_tenant_takes_precedence_and_normalizes_case() {
        assert_eq!(resolve_effective_baseline_tenant(Some("  AcMe-Corp  ")), "acme-corp");
        assert!(!resolve_effective_baseline_tenant(Some("   ")).is_empty());
        assert!(!resolve_effective_baseline_tenant(None).is_empty());
    }

    #[tokio::test]
    async fn client_get_ledger_status_mixed_200_and_404_reports_unknown() {
        let new_node = MockServer::start().await;
        let old_node = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/internal/baselines/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ledger_enabled": true,
                "checkpoint_age_secs": 60,
                "bhr_run_count": 1,
                "bhd_delta_count": 2,
                "applied_definitions_revision": 5
            })))
            .mount(&new_node)
            .await;

        Mock::given(method("GET"))
            .and(path("/internal/baselines/status"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&old_node)
            .await;

        let client = SpoolBaselineClient::new(vec![new_node.uri(), old_node.uri()], None).unwrap();
        let status = client.get_ledger_status().await.expect("mixed status succeeds");
        assert_eq!(status.state, SpoolBaselineStatusState::Unknown);
        assert!(status.is_unknown());
    }

    #[tokio::test]
    async fn fable_r6_p0_2_mixed_version_comma_restriction_fails_closed_without_json_ack() {
        // Guardrail: canonical sentinel in `ocsf_outcome` MUST match `auth::scope` 1:1 (`P0-34`).
        assert_eq!(
            crate::ocsf_outcome::UNRESOLVED_SOURCE_SENTINEL,
            nanosiem_core::auth::UNRESOLVED_SOURCE_SENTINEL
        );

        let body = serde_json::json!({
            "tenant": "acme",
            "subject": "ws-01",
            "coverage": "established",
            "active_days": 10,
            "total_events": 100,
            "baseline_version": 1,
            "erasure_generation": 0,
            "privileged_budget_30d": 0,
            "privileged_budget_saturated": false,
            "volume_median_log_q": 2.0,
            "volume_mad_log_q": 0.2,
            "novelty_rate_28d": 0.01,
            "contributing_sources": ["windows_sysmon"],
            "normal_behaviors": []
        });

        // 1. N-1 spool (omits `x-nano-denied-sources-json: 1`) + legacy comma-containing
        //    denied source -> MUST FAIL CLOSED (`Err`), never returning unfiltered data!
        let n_minus_1 = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/internal/baseline/entity"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body.clone()))
            .mount(&n_minus_1)
            .await;

        let client_old = SpoolBaselineClient::new(vec![n_minus_1.uri()], None).unwrap();
        let comma_denied = denied(&["hr,payroll"]);
        let err = client_old
            .get_entity_baseline("acme", Some("host"), "ws-01", &comma_denied, 50)
            .await
            .expect_err("N-1 spool without JSON ack MUST fail closed for comma restrictions");
        assert!(
            err.to_string().contains("denied_sources_json"),
            "unexpected error: {err}"
        );

        // 2. Non-comma denied source against N-1 spool -> still succeeds seamlessly!
        let plain_denied = denied(&["hr_secret"]);
        assert!(client_old
            .get_entity_baseline("acme", Some("host"), "ws-01", &plain_denied, 50)
            .await
            .is_ok());

        // 3. Upgraded spool (sets `x-nano-denied-sources-json: 1`) + legacy comma-containing
        //    denied source -> succeeds cleanly!
        let upgraded = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/internal/baseline/entity"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(DENIED_SOURCES_JSON_ACK_HEADER, "1")
                    .set_body_json(body),
            )
            .mount(&upgraded)
            .await;

        let client_new = SpoolBaselineClient::new(vec![upgraded.uri()], None).unwrap();
        assert!(client_new
            .get_entity_baseline("acme", Some("host"), "ws-01", &comma_denied, 50)
            .await
            .is_ok());
    }
}
