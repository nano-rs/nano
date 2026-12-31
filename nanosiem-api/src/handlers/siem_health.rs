// SPDX-License-Identifier: AGPL-3.0-or-later

//! SIEM Health Check API handlers
//!
//! Provides endpoints for listing, retrieving, and triggering SIEM health check reports.
//! Reports are AI-driven analyses of ingestion, parsing, and detection quality.

use axum::{
    extract::{Path, Query, State},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::AuthContext;
use crate::state::AppState;
use nanosiem_core::auth::{ArtifactScope, ScopeSet};
use nanosiem_core::siem_health::{SiemHealthReport, SiemHealthReportSummary, SiemHealthRepository};

/// NAN-1801 / NAN-2153 / NAN-2222: typed defense-in-depth for a health report
/// leaving the API.
///
/// Scheduled health reports are generated with an unrestricted SYSTEM scope.
/// Their typed source partitions are therefore re-filtered against the reader's
/// current effective scope (per-source RBAC ∪ the `audit` gate) before the
/// report leaves the API. This also covers grant revocation after generation.
///
/// Filtered paths (every `source_type`-keyed vector in `CollectedMetrics`):
/// - `ingestion.source_volumes`      (`SourceVolumeMetric.source_type`)
/// - `ingestion.silent_sources`      (bare `Vec<String>` of source types)
/// - `parsing.field_coverage`        (`FieldCoverageMetric.source_type`)
/// - `parsing.high_ext_sources`      (`ExtUsageMetric.source_type`)
/// - `enrichment.per_source_coverage` (`EnrichmentCoverageMetric.source_type`)
///
/// Exact ingestion totals are recomputed from the retained source-volume rows.
/// The unattributable narrative (summary, recommendations, dimension details)
/// is withheld unless the stored provenance proves the report disjoint from the
/// deny set — NAN-2089's classifier, applied to the part of the artifact it
/// truthfully describes rather than to the row's existence.
///
/// The repository applies exactly this reduction already; running it again here
/// is idempotent and keeps the guarantee at the HTTP boundary where the DTO is
/// serialized, so a future repository path cannot ship an unreduced report.
///
/// An EMPTY deny set returns immediately — the report stays byte-identical for
/// unrestricted viewers. Comparison is lowercase-on-both-sides. A restricted
/// viewer gets no metrics if the stored JSON cannot be deserialized into the
/// typed partition contract.
///
/// NAN-2219: this takes the scope's ROW-FILTER half, explicitly — NOT
/// `ArtifactScope::from_scope`, which reads the derived-artifact half. Both
/// halves of what this reduction touches are per-source data: the pruned
/// partitions carry each source's exact event volume and coverage, and the
/// withheld narrative is free prose that can name any contributing source. A
/// reader without `audit:view` must get neither for `audit`, so the audit gate
/// has to be in the deny set here. See [`report_reduction_scope`].
fn filter_report_for_viewer(report: &mut SiemHealthReport, scope: &ScopeSet) {
    let guardrails = report.metrics.get("nanostore_guardrails").cloned();
    report.apply_artifact_scope(&report_reduction_scope(scope));
    if let Some(guardrails) = guardrails {
        if let Some(obj) = report.metrics.as_object_mut() {
            // NAN-6099: Preserve deployment-level nanostore guardrail scalars only when
            // the typed CollectedMetrics contract survived reduction (malformed payloads
            // still fail closed to `{}` for restricted viewers).
            if !obj.is_empty() && !obj.contains_key("nanostore_guardrails") {
                obj.insert("nanostore_guardrails".to_string(), guardrails);
            }
        }
    }
}

/// The scope that decides what a reader may see INSIDE a health report
/// (NAN-2222 reduction) — the caller's ROW-FILTER deny set (NAN-2219).
///
/// # Why the row half, when this builds an `ArtifactScope`
///
/// NAN-2219 split [`ScopeSet`] because NAN-2053/NAN-2137's fail-closed
/// whole-artifact gates were denying every non-Admin outright, on tenants with
/// no source scoping at all, over a `source_types_complete` column that ships
/// `DEFAULT FALSE` and was never backfilled. For SIEM health that symptom is
/// gone for a different and better reason: NAN-2222 deleted the row-existence
/// gate entirely, so no report is withheld from anyone. What survives is a
/// per-part REDUCTION of a report that is always delivered.
///
/// That reduction is per-source data end to end, so it belongs on the row half:
///
/// * the pruned partitions are keyed by `source_type` and carry that source's
///   exact 24h volume, field coverage and enrichment coverage — the shape
///   NAN-1801 closed on `/api/source-types`;
/// * the withheld narrative is unattributed free prose that can name a denied
///   source and quote its figures. NAN-2219's accepted disclosure covers
///   AGGREGATE audit-derived facts (a score computed over audit volume) and
///   explicitly does NOT extend to per-source audit counts — which is exactly
///   what a sentence like "audit ingestion fell 40%" would be.
///
/// So `audit` stays denied here for a caller without `audit:view`, and the
/// NAN-2219 split contributes nothing to this surface: it is
/// [`super::siem_health_suppressions`] — whose rows carry no source provenance
/// at all — where the split actually changes the answer.
fn report_reduction_scope(scope: &ScopeSet) -> ArtifactScope {
    ArtifactScope::from_denied(scope.deny_set())
}

/// List-view counterpart of [`filter_report_for_viewer`], for the same
/// defense-in-depth reason: the policy that decides whether a summary row keeps
/// its narrative is re-applied at the boundary that serializes it.
fn filter_summaries_for_viewer(summaries: &mut [SiemHealthReportSummary], scope: &ArtifactScope) {
    for summary in summaries.iter_mut() {
        summary.apply_artifact_scope(scope);
    }
}

/// One canonical conversion for JWT and API-key request paths.
///
/// Drives the LIST view, whose only scope-dependent decision is whether a
/// summary row keeps its narrative (NAN-2222 — rows are never dropped, so page
/// size and `total` cannot become an oracle). Same policy, same input, as the
/// detail path: [`report_reduction_scope`], i.e. the ROW-FILTER half. A summary
/// narrative can name a denied source exactly as the detail narrative can.
fn effective_artifact_scope(auth: &AuthContext) -> ArtifactScope {
    report_reduction_scope(&auth.effective_viewer_scope())
}

/// Query parameters for listing health reports
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ListReportsParams {
    /// Maximum number of reports to return (default: 20, max: 100)
    #[serde(default = "default_limit")]
    pub limit: i64,
    /// Offset for pagination (default: 0)
    #[serde(default)]
    pub offset: i64,
}

/// Query parameters for the latest-report endpoint (NAN-5683)
#[derive(Debug, Default, Deserialize, utoipa::IntoParams)]
pub struct LatestReportParams {
    /// When true, "no report generated yet" returns 200 with a `null` body
    /// instead of 404. Defaults to false for backward compatibility.
    #[serde(default)]
    pub allow_empty: bool,
}

fn default_limit() -> i64 {
    20
}

/// Paginated list of health report summaries
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ListReportsResponse {
    pub reports: Vec<SiemHealthReportSummary>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

/// Response from triggering a health check
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct TriggerResponse {
    /// The ID of the newly created report, if successful
    pub report_id: Option<Uuid>,
    /// Human-readable status message
    pub message: String,
}

/// List SIEM health report summaries (paginated)
///
/// Returns a paginated list of health report summaries, ordered by most recent
/// first. No row is hidden — a source-restricted reader receives the same page
/// and `total` as an unrestricted one, with the narrative column withheld on
/// every row whose provenance is not provably disjoint from their deny set.
///
/// Requires the `settings:system` permission (NAN-1801 — health reports carry
/// fleet-wide per-source telemetry).
///
/// GET /api/siem-health/reports
#[utoipa::path(
    get,
    path = "/api/siem-health/reports",
    tag = "siem_health",
    params(ListReportsParams),
    responses(
        (status = 200, description = "Paginated list of health report summaries", body = ListReportsResponse),
        (status = 403, description = "Insufficient permissions"),
    ),
    security(("api_key" = []))
)]
pub async fn list_reports(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<ListReportsParams>,
) -> Result<Json<ListReportsResponse>, ApiError> {
    crate::middleware::ensure_permission(&auth, nanosiem_core::auth::permissions::SETTINGS_SYSTEM)?;
    // The report names and counts every tenant's rules (NAN-6308).
    crate::handlers::settings::ensure_not_tenant_limited(&auth)?;

    let limit = params.limit.clamp(1, 100);
    let offset = params.offset.max(0);
    let artifact_scope = effective_artifact_scope(&auth);

    let repo = SiemHealthRepository::new(state.pool.clone());
    let (mut reports, total) = repo
        .list_summaries_for_scope(limit, offset, &artifact_scope)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    filter_summaries_for_viewer(&mut reports, &artifact_scope);

    Ok(Json(ListReportsResponse {
        reports,
        total,
        limit,
        offset,
    }))
}

/// Get the most recent SIEM health report
///
/// Returns the latest full health report including metrics, recommendations,
/// and dimension details. Returns 404 if no reports exist yet, unless the
/// caller passes `allow_empty=true` (NAN-5683): then "no report yet" is a
/// 200 with a JSON `null` body, so a fresh install's shell does not log a
/// failed request on every page. The default stays 404 for existing clients.
///
/// Requires the `settings:system` permission. Restricted viewers see the latest
/// report with their denied `source_type` partitions pruned; the AI narrative,
/// recommendations, and dimension details are withheld unless the stored
/// provenance proves the report disjoint from their deny set. A 404 therefore
/// means what it says: no report has ever been generated.
///
/// Source types of log sources deleted since the report was generated are
/// moved from the per-source lists to `metrics.ingestion.removed_sources`
/// (NAN-5760), so the latest report follows the live source registry.
///
/// GET /api/siem-health/reports/latest
#[utoipa::path(
    get,
    path = "/api/siem-health/reports/latest",
    tag = "siem_health",
    params(LatestReportParams),
    responses(
        (status = 200, description = "The most recent health report, or `null` when none exists yet and `allow_empty=true`", body = Option<SiemHealthReport>),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "No health reports exist yet (only without `allow_empty=true`)"),
    ),
    security(("api_key" = []))
)]
pub async fn get_latest_report(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<LatestReportParams>,
) -> Result<Json<Option<SiemHealthReport>>, ApiError> {
    crate::middleware::ensure_permission(&auth, nanosiem_core::auth::permissions::SETTINGS_SYSTEM)?;
    // The report names and counts every tenant's rules (NAN-6308).
    crate::handlers::settings::ensure_not_tenant_limited(&auth)?;

    let repo = SiemHealthRepository::new(state.pool.clone());
    let viewer_scope = auth.effective_viewer_scope();
    let artifact_scope = ArtifactScope::from_scope(&viewer_scope);
    let mut report = repo
        .get_latest_for_scope(&artifact_scope)
        .await
        .map_err(|e| ApiError::DatabaseError(e.to_string()))?;

    if let Some(report) = report.as_mut() {
        // NAN-5760: a source deleted since this report was generated leaves
        // its per-source lists now, not at the next scheduled run. Both
        // backends: on `nano/spool` the event evidence comes from nanostore
        // segment headers instead of ClickHouse.
        let removed = if let Some(nano) = state.nano_ocsf.as_ref() {
            let nano = std::sync::Arc::clone(nano);
            match tokio::task::spawn_blocking(move || {
                nano.source_event_bounds(&ScopeSet::unrestricted())
            })
            .await
            {
                Ok(bounds) => nano_removed_sources_from_bounds(&state.pool, &bounds).await,
                Err(error) => {
                    tracing::warn!(%error, "nanostore source event bounds failed; no deleted sources set aside");
                    Default::default()
                }
            }
        } else {
            let pool = state.dual_pool();
            let logs_table =
                pool.table_names().read(nanosiem_core::schema::active_logs_table());
            nanosiem_core::siem_health::removed_sources::RemovedSourceKeys::load_or_empty(
                &state.pool,
                pool.clickhouse(),
                &logs_table,
            )
            .await
        };
        report.set_aside_removed_sources(&removed);
        filter_report_for_viewer(report, &viewer_scope);
    }

    latest_report_response(report, params.allow_empty).map(Json)
}

/// NAN-5760 on `nano/spool`: route keys of deleted log sources, evidenced by
/// the nanostore per-source oldest/newest event times across hot + cold segments
/// (ClickHouse holds no events on this backend).
pub(crate) async fn nano_removed_sources_from_bounds(
    pool: &sqlx::PgPool,
    bounds: &std::collections::BTreeMap<String, (i64, i64)>,
) -> nanosiem_core::siem_health::removed_sources::RemovedSourceKeys {
    use nanosiem_core::siem_health::removed_sources::RemovedSourceKeys;
    let evidence = RemovedSourceKeys::evidence_from_millis(bounds.iter().map(|(src, (min_ms, max_ms))| {
        (src.as_str(), Some(*min_ms), Some(*max_ms))
    }));
    RemovedSourceKeys::load_with_evidence_or_empty(pool, &evidence).await
}

/// NAN-5683: map "no report yet" to the response the caller asked for —
/// 404 by default (unchanged contract), `None` (JSON `null`) with
/// `allow_empty=true`.
fn latest_report_response(
    report: Option<SiemHealthReport>,
    allow_empty: bool,
) -> Result<Option<SiemHealthReport>, ApiError> {
    match report {
        Some(report) => Ok(Some(report)),
        None if allow_empty => Ok(None),
        None => Err(ApiError::NotFound("No health reports exist yet".to_string())),
    }
}

/// Get a specific SIEM health report by ID
///
/// Returns the full health report including metrics, recommendations,
/// and dimension details.
///
/// Requires the `settings:system` permission. A restricted viewer receives the
/// report with denied `source_type` partitions pruned and the unattributable
/// narrative withheld; 404 means the report id does not exist.
///
/// GET /api/siem-health/reports/{id}
#[utoipa::path(
    get,
    path = "/api/siem-health/reports/{id}",
    tag = "siem_health",
    params(
        ("id" = Uuid, Path, description = "Report UUID"),
    ),
    responses(
        (status = 200, description = "The requested health report", body = SiemHealthReport),
        (status = 403, description = "Insufficient permissions"),
        (status = 404, description = "Report not found"),
    ),
    security(("api_key" = []))
)]
pub async fn get_report(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Path(id): Path<Uuid>,
) -> Result<Json<SiemHealthReport>, ApiError> {
    crate::middleware::ensure_permission(&auth, nanosiem_core::auth::permissions::SETTINGS_SYSTEM)?;
    // The report names and counts every tenant's rules (NAN-6308).
    crate::handlers::settings::ensure_not_tenant_limited(&auth)?;

    let repo = SiemHealthRepository::new(state.pool.clone());
    let viewer_scope = auth.effective_viewer_scope();
    let artifact_scope = ArtifactScope::from_scope(&viewer_scope);
    let mut report = repo
        .get_by_id_for_scope(id, &artifact_scope)
        .await
        .map_err(|e| match e {
            nanosiem_core::siem_health::SiemHealthRepositoryError::NotFound(msg) => {
                ApiError::NotFound(msg)
            }
            other => ApiError::DatabaseError(other.to_string()),
        })?;

    filter_report_for_viewer(&mut report, &viewer_scope);

    Ok(Json(report))
}

/// Manually trigger a SIEM health check (admin only)
///
/// Runs the full health check pipeline: collect metrics from ClickHouse and PostgreSQL,
/// analyze with AI (or fallback scoring), and store the report. This is the same pipeline
/// that runs automatically every 12 hours.
///
/// Requires the `settings:system` permission.
///
/// POST /api/siem-health/reports/trigger
#[utoipa::path(
    post,
    path = "/api/siem-health/reports/trigger",
    tag = "siem_health",
    responses(
        (status = 200, description = "Health check triggered successfully", body = TriggerResponse),
        (status = 403, description = "Insufficient permissions"),
    ),
    security(("api_key" = []))
)]
pub async fn trigger_health_check(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
) -> Result<Json<TriggerResponse>, ApiError> {
    // Require admin permission
    crate::middleware::ensure_permission(&auth, nanosiem_core::auth::permissions::SETTINGS_SYSTEM)?;
    // The report names and counts every tenant's rules (NAN-6308).
    crate::handlers::settings::ensure_not_tenant_limited(&auth)?;

    let repo = SiemHealthRepository::new(state.pool.clone());

    // Construct the SiemHealthAiAnalyzer for this trigger. Enterprise builds
    // wrap the live meloD AI client; open-core builds use the noop analyzer,
    // which returns `Unavailable` and lets the scheduler fall through to the
    // rules-based `analyzer::fallback_report`.
    #[cfg(not(feature = "enterprise"))]
    use nanosiem_core::extensions::NoopSiemHealthAiAnalyzer;
    use nanosiem_core::extensions::SiemHealthAiAnalyzer;
    use std::sync::Arc;

    #[cfg(feature = "enterprise")]
    let ai_analyzer: Arc<dyn SiemHealthAiAnalyzer> = {
        use nanosiem_core::extensions::{AiClient, NoopAiClient};
        let ai_client: Arc<dyn AiClient> = state
            .melod_service
            .read()
            .await
            .as_ref()
            .filter(|s| !s.is_hosted_included_only())
            .map(|s| s.ai_client_arc())
            .map(|shared| {
                Arc::new(nanosiem_enterprise::melod::MelodAiClientBridge::new(shared))
                    as Arc<dyn AiClient>
            })
            .unwrap_or_else(|| Arc::new(NoopAiClient));
        Arc::new(nanosiem_enterprise::siem_health::AiPoweredSiemHealthAnalyzer::new(ai_client))
    };
    #[cfg(not(feature = "enterprise"))]
    let ai_analyzer: Arc<dyn SiemHealthAiAnalyzer> = Arc::new(NoopSiemHealthAiAnalyzer);

    let collection_scope = auth.effective_viewer_scope();

    if let Some(ref nano) = state.nano_ocsf {
        let scoped_nano = nano.for_tenant(auth.explicit_tenant_id());
        let (saved, snap) = run_nano_siem_health_check(
            &state.pool,
            &scoped_nano,
            ai_analyzer.as_ref(),
            &collection_scope,
            Some(auth.user_id()),
            Some(state.detection_service.rule_circuit_breaker()),
        )
        .await
        .map_err(ApiError::InternalError)?;

        return Ok(Json(TriggerResponse {
            report_id: Some(saved.id),
            message: format!(
                "Health check completed successfully (nano-ocsf: {} segments, {} rows, {:.2} EPS)",
                snap.storage.segment_count, snap.storage.row_count, snap.ingest_eps_1h
            ),
        }));
    }

    let ch_client = state.dual_pool().clickhouse().clone();
    let system_probe_client = state.dual_pool().clickhouse_admin().clone();
    let is_clustered = state.dual_pool().table_names().is_clustered();

    let report_id = nanosiem_core::siem_health::scheduler::run_health_check_with_trigger(
        &state.pool,
        &ch_client,
        &system_probe_client,
        is_clustered,
        ai_analyzer.as_ref(),
        &repo,
        &collection_scope,
        Some(auth.user_id()),
    )
    .await;

    match report_id {
        Some(id) => Ok(Json(TriggerResponse {
            report_id: Some(id),
            message: "Health check completed successfully".to_string(),
        })),
        None => Err(ApiError::InternalError(
            "Health check failed to produce a report".to_string(),
        )),
    }
}

#[derive(utoipa::OpenApi)]
#[openapi(
    paths(list_reports, get_latest_report, get_report, trigger_health_check),
    components(schemas(
        ListReportsResponse,
        TriggerResponse,
        SiemHealthReport,
        SiemHealthReportSummary,
    ))
)]
pub struct SiemHealthApiDoc;

/// Aggregated Tier-0 ingest signal breaker telemetry probed from ingest `/health` (NAN-6099).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Tier0BreakerGuardrail {
    pub status: String,
    pub nodes_probed: usize,
    pub nodes_healthy: usize,
    pub active_throttled_rules: u64,
    pub signals_suppressed_total: u64,
    pub max_signals_per_rule_per_min: Option<u64>,
}

/// Nanostore search workload pressure telemetry probed from search `/health` (NAN-6099).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WorkloadPressureGuardrail {
    pub status: String,
    pub pressure: String,
    pub source: String,
    pub segments: Option<u64>,
    pub total_rows: Option<u64>,
}

/// Scheduled detection rule circuit-breaker telemetry (NAN-6099).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RuleCircuitBreakerGuardrail {
    pub soft_paused_rules: usize,
    pub half_open_probe_rules: usize,
    pub tracked_rules: usize,
    pub total_trips: u64,
    pub total_skipped_runs: u64,
    pub open_system_health_events: usize,
}

/// Active ClickHouse-to-nanostore storage migration telemetry (NAN-6099).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct StorageMigrationGuardrail {
    pub active: bool,
    pub status: String,
    pub source_table: Option<String>,
    pub percent_complete: f64,
    pub rows_migrated: i64,
    pub total_estimated_rows: Option<i64>,
    pub decommission_verified: bool,
    pub drainer_running: bool,
}

/// Deployment-level nanostore operational guardrails surfaced inside `metrics.nanostore_guardrails`
/// without breaking existing [`CollectedMetrics`] schemas (NAN-6099).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct NanostoreGuardrailTelemetry {
    pub tier0_breaker: Tier0BreakerGuardrail,
    pub workload_pressure: WorkloadPressureGuardrail,
    pub rule_circuit_breaker: RuleCircuitBreakerGuardrail,
    pub storage_migration: StorageMigrationGuardrail,
    /// Continuous baselines ledger & AI triage queue health (Opus P0-7, `nano/spool`-only).
    /// Tenant-safe operational scalars only (zero entity names).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baselines: Option<nanosiem_behavior::baseline_findings::BaselineHealthSnapshot>,
}

/// Probe Tier-0 ingest `/health` across all configured ingest nodes for `tier0_breaker` metrics.
pub(crate) async fn probe_tier0_breaker_from_urls(
    client: &reqwest::Client,
    base_urls: &[String],
) -> Tier0BreakerGuardrail {
    let mut nodes_probed = 0usize;
    let mut nodes_healthy = 0usize;
    let mut active_throttled_rules = 0u64;
    let mut signals_suppressed_total = 0u64;
    let mut max_signals_per_rule_per_min: Option<u64> = None;

    for raw in base_urls {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        nodes_probed += 1;
        let url = format!("{trimmed}/health");
        let resp = match client.get(&url).send().await {
            Ok(r) if r.status().is_success() => r,
            _ => continue,
        };
        let Ok(body) = resp.json::<serde_json::Value>().await else {
            continue;
        };
        nodes_healthy += 1;
        if let Some(breaker) = body.get("tier0_breaker") {
            if let Some(v) = breaker.get("active_throttled_rules").and_then(|v| v.as_u64()) {
                active_throttled_rules = active_throttled_rules.saturating_add(v);
            }
            if let Some(v) = breaker
                .get("signals_suppressed_total")
                .and_then(|v| v.as_u64())
            {
                signals_suppressed_total = signals_suppressed_total.saturating_add(v);
            }
            if let Some(v) = breaker
                .get("max_signals_per_rule_per_min")
                .and_then(|v| v.as_u64())
            {
                max_signals_per_rule_per_min = Some(
                    max_signals_per_rule_per_min
                        .map_or(v, |prev| prev.max(v)),
                );
            }
        }
    }

    let status = if nodes_probed == 0 || nodes_healthy == 0 {
        "unavailable"
    } else if active_throttled_rules > 0 || nodes_healthy < nodes_probed {
        "degraded"
    } else {
        "ok"
    };

    Tier0BreakerGuardrail {
        status: status.to_string(),
        nodes_probed,
        nodes_healthy,
        active_throttled_rules,
        signals_suppressed_total,
        max_signals_per_rule_per_min,
    }
}

fn resolve_search_health_probe_url_from(get: impl Fn(&str) -> Option<String>) -> String {
    for key in ["NANO_HEALTH_SEARCH_URL", "SEARCH_SERVICE_URL", "NANO_OCSF_SEARCH_URL"] {
        let Some(raw) = get(key) else { continue };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(mut parsed) = reqwest::Url::parse(trimmed) else { continue };
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            continue;
        }
        let path_trimmed = parsed.path().trim_end_matches('/').to_string();
        let lower = path_trimmed.to_ascii_lowercase();
        if lower.ends_with("/health") || lower.ends_with("/ready") {
            parsed.set_path(&path_trimmed);
            return parsed.as_str().trim_end_matches('/').to_string();
        }
        let base_path = if lower.ends_with("/livez") {
            path_trimmed[..path_trimmed.len() - "/livez".len()].trim_end_matches('/')
        } else {
            path_trimmed.as_str()
        };
        let probe_path = format!("{base_path}/health");
        parsed.set_path(&probe_path);
        return parsed.as_str().trim_end_matches('/').to_string();
    }
    "http://nano-search:3002/health".to_string()
}

fn resolve_search_health_probe_url() -> String {
    resolve_search_health_probe_url_from(|key| std::env::var(key).ok())
}

/// Probe search `/health` for `workload_pressure` (`nano_ocsf.pressure`), falling back to the
/// local in-process `NanoOcsfBackend::workload_monitor().pressure_state()` when unreachable.
pub(crate) async fn probe_search_workload_pressure(
    client: &reqwest::Client,
    health_url_override: Option<&str>,
    local_fallback_pressure: &str,
) -> WorkloadPressureGuardrail {
    let probe_url = health_url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(resolve_search_health_probe_url);

    let fallback = || {
        let pressure = if local_fallback_pressure.trim().is_empty() {
            "unknown"
        } else {
            local_fallback_pressure.trim()
        };
        let status = if pressure.eq_ignore_ascii_case("normal") {
            "ok"
        } else {
            "degraded"
        };
        WorkloadPressureGuardrail {
            status: status.to_string(),
            pressure: pressure.to_string(),
            source: "local_backend".to_string(),
            segments: None,
            total_rows: None,
        }
    };

    let Ok(resp) = client.get(&probe_url).send().await else {
        return fallback();
    };
    if !resp.status().is_success() {
        return fallback();
    }
    let Ok(body) = resp.json::<serde_json::Value>().await else {
        return fallback();
    };

    let pressure = body
        .pointer("/nano_ocsf/pressure")
        .or_else(|| body.get("workload_pressure"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(local_fallback_pressure);
    let segments = body.pointer("/nano_ocsf/segments").and_then(|v| v.as_u64());
    let total_rows = body
        .pointer("/nano_ocsf/total_rows")
        .and_then(|v| v.as_u64());
    let status = if pressure.eq_ignore_ascii_case("normal") {
        "ok"
    } else {
        "degraded"
    };

    WorkloadPressureGuardrail {
        status: status.to_string(),
        pressure: pressure.to_string(),
        source: "search_health".to_string(),
        segments,
        total_rows,
    }
}

/// Summarize scheduled detection rule circuit-breaker state by combining the local in-process
/// breaker snapshot with open PostgreSQL `SystemHealth` breaker alerts (covering split-process
/// `nanosiem-jobs` deployments).
pub(crate) fn summarize_rule_circuit_breaker(
    rule_breaker: Option<&nanosiem_rules::detection::service::circuit_breaker::RuleCircuitBreaker>,
    open_system_health_events: usize,
) -> RuleCircuitBreakerGuardrail {
    let entries = rule_breaker.map(|b| b.snapshot()).unwrap_or_default();
    let in_proc_soft_paused = entries.iter().filter(|e| e.is_soft_paused).count();
    let half_open_probe_rules = entries.iter().filter(|e| e.is_half_open_probe).count();
    let total_trips: u64 = entries.iter().map(|e| e.total_trips).sum();
    let total_skipped_runs: u64 = entries.iter().map(|e| e.skipped_runs).sum();
    RuleCircuitBreakerGuardrail {
        soft_paused_rules: in_proc_soft_paused.max(open_system_health_events),
        half_open_probe_rules,
        tracked_rules: entries.len().max(open_system_health_events),
        total_trips,
        total_skipped_runs,
        open_system_health_events,
    }
}

/// Summarize the latest deployment storage migration job for SIEM health guardrails.
pub(crate) fn summarize_storage_migration_job(
    job: Option<&crate::storage_migration::StorageMigrationJob>,
) -> StorageMigrationGuardrail {
    let Some(job) = job else {
        return StorageMigrationGuardrail {
            active: false,
            status: "idle".to_string(),
            source_table: None,
            percent_complete: 0.0,
            rows_migrated: 0,
            total_estimated_rows: None,
            decommission_verified: false,
            drainer_running: false,
        };
    };
    let active = job.status.is_active_backfill();
    let percent_complete = if job.status == crate::storage_migration::MigrationStatus::Completed {
        100.0
    } else if job.total_estimated_rows > 0 {
        ((job.rows_migrated.max(0) as f64 / job.total_estimated_rows as f64) * 100.0)
            .clamp(0.0, 100.0)
    } else {
        0.0
    };
    let drainer_running = crate::storage_migration::is_background_drainer_running(
        &job.tenant_id,
        job.source_table.as_str(),
    );
    StorageMigrationGuardrail {
        active,
        status: job.status.as_str().to_string(),
        source_table: Some(job.source_table.clone()),
        percent_complete,
        rows_migrated: job.rows_migrated,
        total_estimated_rows: (job.total_estimated_rows > 0).then_some(job.total_estimated_rows),
        decommission_verified: job.decommission_verified,
        drainer_running,
    }
}

async fn count_open_rule_breaker_health_events(pool: &sqlx::PgPool) -> usize {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM system_health_events WHERE status = 'open' AND dedup_key LIKE 'detection_rule:%:circuit_breaker'",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0);
    usize::try_from(count.max(0)).unwrap_or(0)
}

async fn load_latest_storage_migration_guardrail(pool: &sqlx::PgPool) -> StorageMigrationGuardrail {
    use crate::storage_migration::{PgStorageMigrationStore, StorageMigrationStore};

    let tenant_id = crate::handlers::parsers_forge::resolve_deployment_tenant_id();
    let store = PgStorageMigrationStore::new(pool.clone());
    let job = store
        .get_latest_job_for_tenant(&tenant_id)
        .await
        .ok()
        .flatten();
    let mut summary = summarize_storage_migration_job(job.as_ref());
    if !summary.drainer_running {
        if let Some(ref j) = job {
            summary.drainer_running = crate::storage_migration::is_background_drainer_lock_held(
                pool,
                &j.tenant_id,
                j.source_table.as_str(),
            )
            .await;
        }
    }
    summary
}

async fn collect_nanostore_guardrail_telemetry(
    pool: &sqlx::PgPool,
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    rule_breaker: Option<&nanosiem_rules::detection::service::circuit_breaker::RuleCircuitBreaker>,
) -> NanostoreGuardrailTelemetry {
    let client = nanosiem_core::internal_tls_client::nanostore_client_builder()
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let ingest_urls =
        crate::handlers::parsers_forge::resolve_forge_ingest_base_urls_dynamic(pool).await;
    let local_pressure = nano.workload_monitor().pressure_state().as_str();

    let (tier0_breaker, workload_pressure, open_breaker_events, storage_migration, baselines) = tokio::join!(
        probe_tier0_breaker_from_urls(&client, &ingest_urls),
        probe_search_workload_pressure(&client, None, local_pressure),
        count_open_rule_breaker_health_events(pool),
        load_latest_storage_migration_guardrail(pool),
        nanosiem_behavior::baseline_findings::collect(pool),
    );
    let rule_circuit_breaker = summarize_rule_circuit_breaker(rule_breaker, open_breaker_events);

    NanostoreGuardrailTelemetry {
        tier0_breaker,
        workload_pressure,
        rule_circuit_breaker,
        storage_migration,
        baselines: Some(baselines),
    }
}

/// Execute and persist one SIEM health report natively from `NanoOcsfBackend` + PostgreSQL
/// (including silent-source detection and nanostore guardrail telemetry) with zero ClickHouse queries.
/// Shared by both on-demand `trigger_health_check` and the periodic leader scheduler.
pub(crate) async fn run_nano_siem_health_check(
    pool: &sqlx::PgPool,
    nano: &std::sync::Arc<nanosiem_search::NanoOcsfBackend>,
    ai_analyzer: &dyn nanosiem_core::extensions::SiemHealthAiAnalyzer,
    scope: &ScopeSet,
    triggered_by: Option<Uuid>,
    rule_breaker: Option<&nanosiem_rules::detection::service::circuit_breaker::RuleCircuitBreaker>,
) -> Result<
    (
        SiemHealthReport,
        nanosiem_search::nano_ocsf::stragglers::NanoSiemHealthSnapshot,
    ),
    String,
> {
    let started = std::time::Instant::now();
    let now = chrono::Utc::now();
    let snap = nano
        .siem_health_nano_snapshot(scope, now)
        .await
        .map_err(|e| format!("nano-ocsf health snapshot failed: {e}"))?;

    let (
        detection,
        alerting,
        audit_durability,
        reserved_source_names,
        guardrails,
        providers,
        removed,
    ) = tokio::join!(
        collect_pg_detection_metrics(pool),
        collect_pg_alerting_metrics(pool),
        collect_pg_audit_durability(pool),
        collect_pg_reserved_source_names(pool),
        collect_nanostore_guardrail_telemetry(pool, nano, rule_breaker),
        nanosiem_core::siem_health::collector::collect_enrichment_providers(pool),
        nano_removed_sources_from_bounds(pool, &snap.source_event_bounds),
    );

    let mut metrics = build_nano_collected_metrics(
        &snap,
        detection,
        alerting,
        audit_durability,
        reserved_source_names,
        providers,
        now,
    );
    // NAN-5760: a deleted source's events stay in nanostore; set its route
    // keys aside BEFORE scoring so it is never reported as silent.
    if metrics.set_aside_removed_sources(&removed) {
        tracing::info!(
            removed_sources = ?removed.keys().collect::<Vec<_>>(),
            "Set aside source types of deleted log sources (nano-ocsf)"
        );
    }

    let provenance = metrics.source_provenance();
    let mut metrics_json = serde_json::to_value(&metrics).unwrap_or_default();
    if let Some(obj) = metrics_json.as_object_mut() {
        if let Ok(guardrails_val) = serde_json::to_value(&guardrails) {
            obj.insert("nanostore_guardrails".to_string(), guardrails_val);
        }
    }
    let mut analysis = match ai_analyzer.analyze_with_ai(&metrics, &[]).await {
        Ok(res) => res,
        Err(_) => nanosiem_core::siem_health::analyzer::fallback_report(&metrics),
    };
    // Opus P0-7: surface deterministic continuous-baseline ledger, definitions
    // sync, capacity/quota, and AI triage queue findings on every nano/spool
    // SIEM Health report (both AI and heuristic fallback paths).
    if let Some(ref baseline_health) = guardrails.baselines {
        nanosiem_behavior::baseline_findings::ensure_baseline_findings(
            &mut analysis,
            baseline_health,
        );
    }
    let recommendations_json =
        serde_json::to_value(&analysis.recommendations).unwrap_or_default();
    let details_json =
        serde_json::to_value(&analysis.dimension_details).unwrap_or_default();
    let overall_status =
        nanosiem_core::siem_health::types::HealthStatus::from_score(analysis.overall_score);
    let duration_ms = started.elapsed().as_millis().min(i32::MAX as u128) as i32;

    let repo = SiemHealthRepository::new(pool.clone());
    let saved = repo
        .insert(
            analysis.overall_score,
            overall_status.as_str(),
            analysis.ingestion_score,
            analysis.parsing_score,
            analysis.enrichment_score,
            analysis.detection_score,
            analysis.alerting_score,
            &analysis.summary,
            &metrics_json,
            &recommendations_json,
            &details_json,
            &provenance,
            triggered_by,
            Some(duration_ms),
        )
        .await
        .map_err(|e| format!("failed to persist nano-ocsf SIEM health report: {e}"))?;

    Ok((saved, snap))
}

/// Assemble a complete [`CollectedMetrics`] from nanostore + PostgreSQL inputs (zero ClickHouse).
pub(crate) fn build_nano_collected_metrics(
    snap: &nanosiem_search::nano_ocsf::stragglers::NanoSiemHealthSnapshot,
    detection: nanosiem_core::siem_health::types::DetectionMetrics,
    alerting: nanosiem_core::siem_health::types::AlertingMetrics,
    audit_durability: Option<nanosiem_core::audit::AuditOutboxStats>,
    reserved_source_names: nanosiem_core::siem_health::types::ReservedSourceNames,
    providers: Vec<nanosiem_core::siem_health::types::EnrichmentProviderStatus>,
    now: chrono::DateTime<chrono::Utc>,
) -> nanosiem_core::siem_health::types::CollectedMetrics {
    use nanosiem_core::siem_health::source_baseline::assemble_source_volumes;
    use nanosiem_core::siem_health::types::*;

    let (source_volumes, silent_sources) = assemble_source_volumes(
        snap.overview.sources.iter().map(|src| {
            (
                src.source_type.clone(),
                src.events_last_24h,
                src.events_prior_24h,
            )
        }),
        Some(&snap.source_baselines),
        true,
    );

    CollectedMetrics {
        ingestion: IngestionMetrics {
            source_volumes,
            total_events_24h: snap.overview.events_last_24h,
            total_events_prior_24h: snap.overview.events_prior_24h,
            silent_sources,
            removed_sources: Vec::new(),
            insert_integrity: InsertIntegrityMetrics::default(),
        },
        parsing: ParsingMetrics {
            field_coverage: snap.field_coverage.clone(),
            high_ext_sources: snap.high_ext_sources.clone(),
            lowercase_invariant_violations: Vec::new(),
        },
        enrichment: EnrichmentMetrics {
            total_events_24h: snap.overview.events_last_24h,
            geoip_fill_pct: snap.geoip_fill_pct,
            asn_fill_pct: snap.asn_fill_pct,
            ioc_hit_pct: snap.ioc_hit_pct,
            identity_fill_pct: snap.identity_fill_pct,
            identity_fill_prior_pct: snap.identity_fill_pct,
            per_source_coverage: snap.per_source_enrichment.clone(),
            providers,
        },
        detection,
        alerting,
        audit_durability,
        reserved_source_names,
        shard_skew: None,
        disk: Some(snap.disk.clone()),
        collected_at: now,
    }
}

/// Canonical PostgreSQL query for 24h detection matches in `detection_daily_stats`.
///
/// The table's date column is `date` (`migrations/postgres-open/000_open_init.sql`);
/// previously this queried a non-existent `stat_date` column, causing `.unwrap_or(0)`
/// to silently zero `detection.total_matches_24h` in every nanostore SIEM health report.
const DETECTION_DAILY_STATS_MATCHES_24H_SQL: &str =
    "SELECT COALESCE(SUM(match_count), 0)::bigint FROM detection_daily_stats WHERE date >= CURRENT_DATE - INTERVAL '1 day'";

/// Detection metrics for the `nano/spool` report. The rule-health lists
/// (stale, noisy, coverage gaps, failing, unscheduled) are PostgreSQL-only, so
/// they come from the same collector the ClickHouse path uses; the headline
/// counts keep their rolling-24h nano definitions below.
async fn collect_pg_detection_metrics(
    pool: &sqlx::PgPool,
) -> nanosiem_core::siem_health::types::DetectionMetrics {
    let (full, headline) = tokio::join!(
        nanosiem_core::siem_health::collector::collect_detection_metrics(pool),
        collect_pg_detection_headline(pool),
    );
    merge_detection_metrics(full, headline)
}

/// The rule-health lists from `full`, the headline counts from `headline`.
fn merge_detection_metrics(
    full: nanosiem_core::siem_health::types::DetectionMetrics,
    headline: nanosiem_core::siem_health::types::DetectionMetrics,
) -> nanosiem_core::siem_health::types::DetectionMetrics {
    nanosiem_core::siem_health::types::DetectionMetrics {
        total_enabled_rules: headline.total_enabled_rules,
        total_matches_24h: headline.total_matches_24h,
        rules_by_mode: headline.rules_by_mode,
        alerts_24h_by_severity: headline.alerts_24h_by_severity,
        ..full
    }
}

async fn collect_pg_detection_headline(
    pool: &sqlx::PgPool,
) -> nanosiem_core::siem_health::types::DetectionMetrics {
    use nanosiem_core::siem_health::types::{
        AlertsBySeverity, DetectionMetrics, RulesByMode,
    };

    let total_enabled_rules: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM detection_rules WHERE archived = FALSE AND mode IN ('live', 'alerting')",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    let rules_by_mode: Vec<RulesByMode> = sqlx::query_as::<_, (String, i64)>(
        "SELECT mode, COUNT(*) FROM detection_rules WHERE archived = FALSE GROUP BY mode",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|(mode, count)| RulesByMode { mode, count })
    .collect();

    let total_matches_24h: i64 = sqlx::query_scalar(DETECTION_DAILY_STATS_MATCHES_24H_SQL)
        .fetch_one(pool)
        .await
        .unwrap_or(0);

    let alerts_24h_by_severity: Vec<AlertsBySeverity> = sqlx::query_as::<_, (String, i64)>(
        "SELECT severity, COUNT(*) FROM alerts WHERE created_at >= NOW() - INTERVAL '24 hours' AND kind <> 'hunt_finding' GROUP BY severity",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|(severity, count)| AlertsBySeverity { severity, count })
    .collect();

    DetectionMetrics {
        total_enabled_rules,
        total_matches_24h,
        rules_by_mode,
        alerts_24h_by_severity,
        ..Default::default()
    }
}

async fn collect_pg_alerting_metrics(
    pool: &sqlx::PgPool,
) -> nanosiem_core::siem_health::types::AlertingMetrics {
    use nanosiem_core::siem_health::types::{AlertStatusCount, AlertingMetrics};

    let total_alerts_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alerts WHERE created_at >= NOW() - INTERVAL '24 hours' AND kind <> 'hunt_finding'",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    let total_alerts_prior_24h: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alerts WHERE created_at >= NOW() - INTERVAL '48 hours' AND created_at < NOW() - INTERVAL '24 hours' AND kind <> 'hunt_finding'",
    )
    .fetch_one(pool)
    .await
    .unwrap_or(0);

    let by_status: Vec<AlertStatusCount> = sqlx::query_as::<_, (String, i64)>(
        "SELECT status, COUNT(*) FROM alerts WHERE created_at >= NOW() - INTERVAL '24 hours' AND kind <> 'hunt_finding' GROUP BY status",
    )
    .fetch_all(pool)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|(status, count)| AlertStatusCount { status, count })
    .collect();

    let mean_mtta_minutes: Option<f64> = sqlx::query_scalar(
        "SELECT AVG(EXTRACT(EPOCH FROM (acknowledged_at - created_at)) / 60.0)::float8 FROM alerts WHERE created_at >= NOW() - INTERVAL '24 hours' AND kind <> 'hunt_finding' AND acknowledged_at IS NOT NULL",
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

    let (webhook_deliveries_24h, webhook_success_pct) = match sqlx::query_as::<_, (i64, i64)>(
        "SELECT COUNT(*)::bigint, COUNT(*) FILTER (WHERE success = true)::bigint FROM webhook_delivery_log WHERE delivered_at >= NOW() - INTERVAL '24 hours'",
    )
    .fetch_one(pool)
    .await
    {
        Ok((total, succeeded)) => (
            total,
            (total > 0).then(|| (succeeded as f64 / total as f64) * 100.0),
        ),
        Err(_) => (0, None),
    };

    #[cfg(feature = "enterprise")]
    let active_routing_rules: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM queue_routing_rules WHERE enabled = true")
            .fetch_one(pool)
            .await
            .unwrap_or(0);
    #[cfg(not(feature = "enterprise"))]
    let active_routing_rules: i64 = 0;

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

async fn collect_pg_audit_durability(
    pool: &sqlx::PgPool,
) -> Option<nanosiem_core::audit::AuditOutboxStats> {
    nanosiem_core::audit::SecurityAuditOutbox::new(pool.clone())
        .stats()
        .await
        .ok()
}

async fn collect_pg_reserved_source_names(
    pool: &sqlx::PgPool,
) -> nanosiem_core::siem_health::types::ReservedSourceNames {
    use nanosiem_core::auth::reserved_source_types::{classify, Reservation};

    let rows: Vec<(String, Option<Vec<String>>)> =
        sqlx::query_as("SELECT name, match_values FROM log_sources")
            .fetch_all(pool)
            .await
            .unwrap_or_default();

    let mut out = nanosiem_core::siem_health::types::ReservedSourceNames::default();
    for (name, values) in rows {
        let key = nanosiem_core::ingest_tokens::route_key(values.as_deref(), &name);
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use chrono::Utc;
    use nanosiem_core::auth::api_key::ApiKeyInfo;
    use nanosiem_core::auth::permissions;
    use nanosiem_core::auth::token::{DEFAULT_TOKEN_AUDIENCE, DEFAULT_TOKEN_ISSUER};
    use nanosiem_core::auth::TokenClaims;
    use nanosiem_core::siem_health::types::InsertIntegrityMetrics;
    use serde_json::{json, Value};

    use super::*;

    fn scope(denied: &[&str]) -> ScopeSet {
        ScopeSet::from_denied(
            denied
                .iter()
                .map(|source_type| source_type.to_string())
                .collect::<BTreeSet<_>>(),
        )
    }

    fn jwt_auth(denied: &[&str]) -> AuthContext {
        let mut auth = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: Vec::new(),
            permissions: vec![
                permissions::SETTINGS_SYSTEM.to_string(),
                permissions::AUDIT_VIEW.to_string(),
            ],
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        });
        auth.denied_sources = scope(denied);
        auth
    }

    fn api_key_auth(denied: &[&str]) -> AuthContext {
        let mut auth = AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "NAN-2089 parity".to_string(),
            permissions: vec![
                permissions::SETTINGS_SYSTEM.to_string(),
                permissions::AUDIT_VIEW.to_string(),
            ],
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        });
        auth.denied_sources = scope(denied);
        auth
    }

    fn metrics_fixture() -> Value {
        json!({
            "ingestion": {
                "source_volumes": [
                    {
                        "source_type": "apache",
                        "count_24h": 10,
                        "count_prior_24h": 7,
                        "change_pct": 42.8
                    },
                    {
                        "source_type": "Insider_Threat",
                        "count_24h": 3,
                        "count_prior_24h": 2,
                        "change_pct": 50.0
                    },
                    {
                        "source_type": "",
                        "count_24h": 99,
                        "count_prior_24h": 99,
                        "change_pct": 0.0
                    }
                ],
                "total_events_24h": 112,
                "total_events_prior_24h": 108,
                "silent_sources": ["apache", "INSIDER_THREAT", ""],
                "insert_integrity": serde_json::to_value(InsertIntegrityMetrics::default())
                    .expect("serialize default integrity metrics")
            },
            "parsing": {
                "field_coverage": [
                    {
                        "source_type": "apache",
                        "total_events": 10,
                        "src_ip_filled_pct": 90.0,
                        "user_filled_pct": 80.0,
                        "event_type_filled_pct": 100.0,
                        "message_filled_pct": 100.0
                    },
                    {
                        "source_type": "insider_threat",
                        "total_events": 3,
                        "src_ip_filled_pct": 1.0,
                        "user_filled_pct": 1.0,
                        "event_type_filled_pct": 1.0,
                        "message_filled_pct": 1.0
                    }
                ],
                "high_ext_sources": [
                    {
                        "source_type": "insider_threat",
                        "total_events": 3,
                        "ext_usage_pct": 99.0
                    }
                ],
                "lowercase_invariant_violations": []
            },
            "enrichment": {
                "total_events_24h": 13,
                "geoip_fill_pct": 50.0,
                "asn_fill_pct": 50.0,
                "ioc_hit_pct": 1.0,
                "identity_fill_pct": 10.0,
                "identity_fill_prior_pct": 9.0,
                "per_source_coverage": [
                    {
                        "source_type": "apache",
                        "total_events": 10,
                        "geoip_pct": 50.0,
                        "ioc_pct": 1.0,
                        "identity_pct": 10.0
                    },
                    {
                        "source_type": "insider_threat",
                        "total_events": 3,
                        "geoip_pct": 0.0,
                        "ioc_pct": 0.0,
                        "identity_pct": 0.0
                    }
                ],
                "providers": []
            },
            "detection": {
                "total_enabled_rules": 1,
                "total_matches_24h": 2,
                "rules_by_mode": [],
                "stale_rules": [],
                "noisy_rules": [],
                "alerts_24h_by_severity": []
            },
            "alerting": {
                "total_alerts_24h": 2,
                "total_alerts_prior_24h": 1,
                "by_status": [],
                "mean_mtta_minutes": null,
                "active_webhooks": 0,
                "webhook_deliveries_24h": 0,
                "webhook_success_pct": null,
                "active_routing_rules": 0
            },
            "collected_at": Utc::now()
        })
    }

    fn report(metrics: Value) -> SiemHealthReport {
        SiemHealthReport {
            id: Uuid::now_v7(),
            overall_score: 75,
            overall_status: "warning".to_string(),
            ingestion_score: 75,
            parsing_score: 75,
            detection_score: 75,
            enrichment_score: Some(75),
            alerting_score: Some(75),
            summary: "NAN-2089 owns scoped narrative".to_string(),
            metrics,
            recommendations: json!([]),
            dimension_details: json!({}),
            triggered_by: None,
            created_at: Utc::now(),
            duration_ms: Some(1),
            source_types: vec!["apache".to_string(), "insider_threat".to_string()],
            source_types_complete: false,
        }
    }

    /// The archetypal NAN-2222 victim: a monitoring credential holding
    /// `settings:system` and nothing else. Neither Editor nor ReadOnly holds
    /// `settings:system`, and no migration grants `audit:view` alongside it, so
    /// this is the shape of every custom role / API key built to poll /health.
    fn monitoring_auth() -> AuthContext {
        AuthContext::from_api_key(&ApiKeyInfo {
            id: Uuid::now_v7(),
            name: "health-check integration".to_string(),
            permissions: vec![permissions::SETTINGS_SYSTEM.to_string()],
            user_id: Some(Uuid::now_v7()),
            agent_lane: false,
        })
    }

    #[test]
    fn persisted_typed_partitions_are_filtered_and_ingestion_totals_recomputed() {
        let mut report = report(metrics_fixture());

        filter_report_for_viewer(&mut report, &scope(&["insider_threat"]));

        assert_eq!(
            report.metrics["ingestion"]["source_volumes"],
            json!([{
                "source_type": "apache",
                "count_24h": 10,
                "count_prior_24h": 7,
                "change_pct": 42.8
            }])
        );
        assert_eq!(report.metrics["ingestion"]["total_events_24h"], 10);
        assert_eq!(report.metrics["ingestion"]["total_events_prior_24h"], 7);
        assert_eq!(
            report.metrics["ingestion"]["silent_sources"],
            json!(["apache"])
        );
        assert_eq!(
            report.metrics["parsing"]["field_coverage"]
                .as_array()
                .expect("typed field coverage")
                .len(),
            1
        );
        assert!(report.metrics["parsing"]["high_ext_sources"]
            .as_array()
            .expect("typed ext usage")
            .is_empty());
        assert_eq!(
            report.metrics["enrichment"]["per_source_coverage"]
                .as_array()
                .expect("typed enrichment coverage")
                .len(),
            1
        );
        // NAN-2222: this used to assert the fleet rollup stayed at 13. It is
        // `count()` over the same logs/window/predicate the ingestion group-by
        // sums, so `13 - 10` published insider_threat's exact 24h volume — the
        // one datum the pruning above exists to hide. It is now re-denominated
        // over the partitions that survived.
        assert_eq!(report.metrics["enrichment"]["total_events_24h"], 10);
        assert_eq!(
            report.metrics["enrichment"]["total_events_24h"],
            report.metrics["ingestion"]["total_events_24h"],
            "the two totals must not differ by the denied sources' volume"
        );
        // Ratios over a population the reader cannot see are still NAN-2089's:
        // they carry no denominator, so they are not invertible on their own.
        assert_eq!(report.metrics["enrichment"]["geoip_fill_pct"], 50.0);
    }

    #[test]
    fn restricted_viewer_gets_no_metrics_when_stored_contract_is_malformed() {
        let mut report = report(json!({
            "ingestion": {
                "source_volumes": [{
                    "source_type": "insider_threat",
                    "count_24h": 1
                }]
            }
        }));

        filter_report_for_viewer(&mut report, &scope(&["insider_threat"]));

        assert_eq!(report.metrics, json!({}));
    }

    #[test]
    fn unrestricted_viewer_keeps_legacy_metrics_byte_identical() {
        let legacy = json!({
            "arbitrary_legacy_shape": {
                "source_type": "insider_threat",
                "count_24h": 1
            }
        });
        let mut report = report(legacy.clone());

        filter_report_for_viewer(&mut report, &ScopeSet::unrestricted());

        assert_eq!(report.metrics, legacy);
    }

    /// NAN-2222: a `settings:system` caller WITHOUT `audit:view` must receive a
    /// usable report.
    ///
    /// Its effective scope is `{audit}` (plus the unresolved sentinel), and
    /// every real deployment's health report lists `audit` among its source
    /// volumes — audit events are ordinary `source_type = 'audit'` rows in the
    /// logs table. Under the old gate that combination could never satisfy
    /// `source_types_complete AND NOT (source_types && deny)`, so this caller
    /// got `404 "No health reports exist yet"` forever and concluded the SIEM
    /// was healthy. It now gets the report: scores, status, and every partition
    /// it is entitled to.
    #[test]
    fn settings_system_without_audit_view_still_receives_the_report() {
        let auth = monitoring_auth();
        let viewer_scope = auth.effective_viewer_scope();

        // Precondition: this principal IS source-restricted. That is the state
        // the unsatisfiable gate keyed on.
        assert!(viewer_scope.deny_set().contains("audit"));
        assert!(!effective_artifact_scope(&auth).is_unrestricted());

        let mut report = report(json!({
            "ingestion": {
                "source_volumes": [
                    {"source_type": "apache", "count_24h": 10, "count_prior_24h": 7, "change_pct": 42.8},
                    {"source_type": "audit", "count_24h": 4, "count_prior_24h": 4, "change_pct": 0.0}
                ],
                "total_events_24h": 14,
                "total_events_prior_24h": 11,
                "silent_sources": [],
                "insert_integrity": serde_json::to_value(InsertIntegrityMetrics::default())
                    .expect("serialize default integrity metrics")
            },
            "parsing": {"field_coverage": [], "high_ext_sources": [], "lowercase_invariant_violations": []},
            "enrichment": {
                "total_events_24h": 14, "geoip_fill_pct": 0.0, "asn_fill_pct": 0.0,
                "ioc_hit_pct": 0.0, "identity_fill_pct": 0.0, "identity_fill_prior_pct": 0.0,
                "per_source_coverage": [], "providers": []
            },
            "detection": {
                "total_enabled_rules": 3, "total_matches_24h": 2, "rules_by_mode": [],
                "stale_rules": [], "noisy_rules": [], "alerts_24h_by_severity": []
            },
            "alerting": {
                "total_alerts_24h": 2, "total_alerts_prior_24h": 1, "by_status": [],
                "mean_mtta_minutes": null, "active_webhooks": 0, "webhook_deliveries_24h": 0,
                "webhook_success_pct": null, "active_routing_rules": 0
            },
            "collected_at": Utc::now()
        }));
        let report_id = report.id;

        filter_report_for_viewer(&mut report, &viewer_scope);

        // The report survives — this is the whole bug.
        assert_eq!(report.id, report_id);
        assert_eq!(report.overall_score, 75);
        assert_eq!(report.overall_status, "warning");
        assert_eq!(report.ingestion_score, 75);
        assert_eq!(report.alerting_score, Some(75));
        // …and stays useful: the partitions it may see are intact, with exact
        // totals recomputed over them.
        assert_eq!(
            report.metrics["ingestion"]["source_volumes"],
            json!([{
                "source_type": "apache",
                "count_24h": 10,
                "count_prior_24h": 7,
                "change_pct": 42.8
            }])
        );
        assert_eq!(report.metrics["ingestion"]["total_events_24h"], 10);
        assert_eq!(report.metrics["alerting"]["total_alerts_24h"], 2);
    }

    /// The other half of the contract: restoring availability must not restore
    /// the leak. Every mention of a denied source — partitioned metric, silent
    /// source, AI narrative, recommendation, or dimension detail — must be gone
    /// from the serialized DTO.
    #[test]
    fn denied_source_data_is_absent_from_the_serialized_report() {
        let mut report = report(metrics_fixture());
        report.summary = "insider_threat volume fell 40% overnight".to_string();
        report.recommendations = json!([{
            "title": "Investigate insider_threat ingestion",
            "description": "insider_threat stopped reporting",
            "priority": "high"
        }]);
        report.dimension_details = json!({
            "ingestion": "insider_threat is the second largest source",
            "parsing": "insider_threat field coverage is 1%",
            "enrichment": "n/a",
            "detection": "n/a",
            "alerting": "n/a"
        });

        filter_report_for_viewer(&mut report, &scope(&["insider_threat"]));

        let serialized = serde_json::to_string(&report)
            .expect("serialize filtered report")
            .to_lowercase();
        assert!(
            !serialized.contains("insider_threat"),
            "denied source leaked into the response: {serialized}"
        );
        // The narrative is withheld rather than silently blanked, so the caller
        // can tell "nothing to report" from "not yours to read".
        assert_eq!(
            report.summary,
            nanosiem_core::siem_health::types::WITHHELD_NARRATIVE_NOTICE
        );
        assert_eq!(report.recommendations, json!([]));
        assert_eq!(report.dimension_details, json!({}));
        // Non-source-derived scores survive: withholding them would leave the
        // monitoring caller with nothing to poll.
        assert_eq!(report.overall_score, 75);
    }

    /// The list view applies the same narrative policy as the detail view, and
    /// — unlike the old SQL gate — never drops a row, so page size and `total`
    /// stay identical to what a SYSTEM caller sees.
    #[test]
    fn list_summaries_withhold_narrative_without_dropping_rows() {
        fn summary(source_types: &[&str], complete: bool) -> SiemHealthReportSummary {
            SiemHealthReportSummary {
                id: Uuid::now_v7(),
                overall_score: 75,
                overall_status: "warning".to_string(),
                ingestion_score: 75,
                parsing_score: 75,
                detection_score: 75,
                enrichment_score: Some(75),
                alerting_score: Some(75),
                summary: "insider_threat ingestion stalled".to_string(),
                triggered_by: None,
                created_at: Utc::now(),
                duration_ms: Some(1),
                source_types: source_types.iter().map(|s| s.to_string()).collect(),
                source_types_complete: complete,
            }
        }

        let mut rows = vec![
            summary(&["apache", "insider_threat"], true), // overlapping
            summary(&["apache"], false),                  // incomplete stamp
            summary(&[], false),                          // legacy row
            summary(&["apache"], true),                   // provably disjoint
        ];
        let ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();

        filter_summaries_for_viewer(
            &mut rows,
            &ArtifactScope::from_scope(&scope(&["insider_threat"])),
        );

        assert_eq!(rows.len(), 4, "no row may be dropped");
        assert_eq!(rows.iter().map(|row| row.id).collect::<Vec<_>>(), ids);
        for row in &rows[..3] {
            assert_eq!(
                row.summary,
                nanosiem_core::siem_health::types::WITHHELD_NARRATIVE_NOTICE
            );
            assert_eq!(row.overall_score, 75, "scores survive on every row");
        }
        assert_eq!(rows[3].summary, "insider_threat ingestion stalled");

        // Unrestricted readers are untouched.
        let mut unrestricted = vec![summary(&[], false)];
        filter_summaries_for_viewer(&mut unrestricted, &ArtifactScope::system());
        assert_eq!(unrestricted[0].summary, "insider_threat ingestion stalled");
    }

    /// A report whose provenance IS provably complete and disjoint keeps its
    /// narrative. Without this, the completeness bit would be decorative and
    /// NAN-2089's eventual attribution work would change nothing.
    #[test]
    fn provably_disjoint_complete_report_keeps_its_narrative() {
        let mut report = report(metrics_fixture());
        report.source_types = vec!["apache".to_string()];
        report.source_types_complete = true;
        report.summary = "apache ingestion is healthy".to_string();

        filter_report_for_viewer(&mut report, &scope(&["insider_threat"]));

        assert_eq!(report.summary, "apache ingestion is healthy");
        // Partition pruning still runs — the two policies are independent.
        assert_eq!(
            report.metrics["ingestion"]["silent_sources"],
            json!(["apache"])
        );
    }

    #[test]
    fn jwt_and_api_key_principals_use_the_same_report_artifact_scope() {
        for auth in [
            jwt_auth(&["insider_threat"]),
            api_key_auth(&["insider_threat"]),
        ] {
            let artifact_scope = effective_artifact_scope(&auth);
            assert!(!artifact_scope.is_unrestricted());
            assert!(artifact_scope.allows(&["apache".to_string()], true));
            assert!(!artifact_scope.allows(&["insider_threat".to_string()], true));
            assert!(!artifact_scope.allows(&["apache".to_string()], false));
        }

        for auth in [jwt_auth(&[]), api_key_auth(&[])] {
            assert!(effective_artifact_scope(&auth).is_unrestricted());
        }
    }

    /// NAN-2219: a principal with `settings:system` but no `audit:view` and no
    /// per-source grants restricting them — the archetypal monitoring
    /// credential from NAN-2222, and the population NAN-2219 is about.
    fn jwt_auth_without_audit_view(denied: &[&str]) -> AuthContext {
        let mut auth = AuthContext::from_jwt(TokenClaims {
            sid: None,
            iss: DEFAULT_TOKEN_ISSUER.to_string(),
            aud: DEFAULT_TOKEN_AUDIENCE.to_string(),
            sub: Uuid::now_v7(),
            roles: Vec::new(),
            permissions: vec![permissions::SETTINGS_SYSTEM.to_string()],
            exp: i64::MAX,
            iat: 0,
            jti: Uuid::now_v7(),
            purpose: "access".to_string(),
        });
        auth.denied_sources = scope(denied);
        auth
    }

    /// NAN-2219 x NAN-2222: the report REDUCTION runs on the scope's
    /// ROW-FILTER half, so a reader without `audit:view` still loses every
    /// `audit` partition.
    ///
    /// NAN-2219 split `ScopeSet` so that `ArtifactScope::from_scope` reads the
    /// derived-artifact half (per-source RBAC only), which for this principal
    /// is EMPTY. `apply_artifact_scope` short-circuits on an unrestricted
    /// scope, so building this scope with `from_scope` would hand them the
    /// `audit` source's exact 24h volume and the unattributed narrative that
    /// can name it. `report_reduction_scope` therefore uses `from_denied(
    /// scope.deny_set())` — this test is what fails if someone "simplifies" it
    /// back to `from_scope`.
    ///
    /// The other half of NAN-2219's symptom on this surface — the report being
    /// withheld ENTIRELY from this caller — is fixed by NAN-2222 deleting the
    /// unsatisfiable row-existence gate, and is pinned by
    /// `settings_system_without_audit_view_still_receives_the_report` above.
    #[test]
    fn the_report_reduction_runs_on_the_row_filter_half_not_the_artifact_half() {
        let auth = jwt_auth_without_audit_view(&[]);
        let viewer_scope = auth.effective_viewer_scope();

        // The two halves genuinely disagree for this principal — otherwise
        // this test would pass for the wrong reason.
        assert!(viewer_scope.deny_set().contains("audit"));
        assert!(viewer_scope.artifact_deny_set().is_empty());
        assert!(
            ArtifactScope::from_scope(&viewer_scope).is_unrestricted(),
            "precondition: the artifact half alone would not restrict anything"
        );

        // The reduction scope — and the list-view scope built from it — must
        // still deny `audit`.
        assert!(!report_reduction_scope(&viewer_scope).is_unrestricted());
        assert!(!effective_artifact_scope(&auth).is_unrestricted());

        let mut metrics = metrics_fixture();
        metrics["ingestion"]["source_volumes"]
            .as_array_mut()
            .expect("source volumes")
            .push(json!({
                "source_type": "audit",
                "count_24h": 500,
                "count_prior_24h": 400,
                "change_pct": 25.0
            }));
        metrics["ingestion"]["total_events_24h"] = json!(612);
        let mut report = report(metrics);

        filter_report_for_viewer(&mut report, &viewer_scope);

        let volumes = report.metrics["ingestion"]["source_volumes"]
            .as_array()
            .expect("typed source volumes");
        assert!(
            !volumes
                .iter()
                .any(|entry| entry["source_type"] == json!("audit")),
            "a caller without audit:view must not see the audit source's event volume"
        );
        // apache survives; insider_threat is not denied for this principal;
        // the blank-source row fails closed.
        assert_eq!(volumes.len(), 2);
        assert_eq!(report.metrics["ingestion"]["total_events_24h"], 13);

        // The unattributed narrative can name a denied source, so it is
        // withheld for exactly the same reason.
        assert_eq!(
            report.summary,
            nanosiem_core::siem_health::types::WITHHELD_NARRATIVE_NOTICE
        );
    }

    /// A registry-configured `audit` restriction is a real per-source boundary
    /// and is denied in BOTH halves, so it survives regardless of which half a
    /// future edit picks here.
    #[test]
    fn registry_restricted_audit_is_denied_in_both_halves() {
        for auth in [
            jwt_auth(&["audit"]),
            jwt_auth_without_audit_view(&["audit"]),
        ] {
            let viewer_scope = auth.effective_viewer_scope();
            assert!(viewer_scope.deny_set().contains("audit"));
            assert!(viewer_scope.artifact_deny_set().contains("audit"));

            for artifact_scope in [
                effective_artifact_scope(&auth),
                ArtifactScope::from_scope(&viewer_scope),
            ] {
                assert!(!artifact_scope.is_unrestricted());
                assert!(!artifact_scope.allows(&["audit".to_string()], true));
            }
        }
    }

    /// NAN-5683: a fresh install has no report yet. Opt-in callers get a 200
    /// with a JSON `null` body; every other caller keeps the 404 contract.
    #[test]
    fn latest_report_empty_state_is_opt_in() {
        let empty = latest_report_response(None, true).expect("allow_empty=true is a 200");
        assert!(empty.is_none());
        assert_eq!(serde_json::to_string(&empty).unwrap(), "null");

        assert!(matches!(
            latest_report_response(None, false),
            Err(ApiError::NotFound(_))
        ));

        for allow_empty in [true, false] {
            let present = latest_report_response(Some(report(metrics_fixture())), allow_empty)
                .expect("an existing report is always a 200");
            assert!(present.is_some());
        }
    }

    #[test]
    fn latest_report_params_default_to_the_404_contract() {
        let parse = |uri: &str| {
            Query::<LatestReportParams>::try_from_uri(&uri.parse().unwrap())
                .unwrap()
                .0
        };
        assert!(!parse("/api/siem-health/reports/latest").allow_empty);
        assert!(parse("/api/siem-health/reports/latest?allow_empty=true").allow_empty);
    }

    #[tokio::test]
    async fn nano_ocsf_health_metrics_and_scoring_enforce_rbac() {
        use chrono::Duration;
        use nano_spool::ingest::deterministic_source_type_id;
        use nano_spool::storage::{
            write_segment_atomic_with_sidecar, ManifestCoordinator, ManifestSegmentEntry,
            WriterConfig,
        };
        use nano_spool::types::{mint_uuidv8, OcsfRecord, OcsfVersion};
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!("nano_siem_health_{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let now = Utc::now();
        let ts = (now - Duration::minutes(5)).timestamp_millis();

        let make = |st: &str, payload: Value, rand: u64| OcsfRecord {
            id: mint_uuidv8(ts, 4002, 1, rand),
            event_time_ms: ts,
            ingest_time_ms: ts + 5,
            class_uid: 4002,
            ocsf_version: OcsfVersion::V1_9,
            source_type_id: deterministic_source_type_id(st),
            source_type: st.to_string(),
            wire_bytes: serde_json::to_vec(&payload).unwrap().len(),
            payload,
            matched_rule_ids: Vec::new(),
        };

        let coord = ManifestCoordinator::open(&dir).unwrap();
        let (meta, _) = write_segment_atomic_with_sidecar(
            &dir.join("h.seg"),
            vec![
                make(
                    "nginx",
                    json!({
                        "class_uid": 4002,
                        "message": "200 OK",
                        "src_endpoint": { "ip": "8.8.8.8", "location": { "country": "US" }, "autonomous_system": { "number": 15169 } },
                        "actor": { "user": { "name": "alice" } }
                    }),
                    1,
                ),
                make(
                    "insider_threat",
                    json!({ "class_uid": 4002, "message": "secret", "src_endpoint": { "ip": "1.1.1.1" } }),
                    2,
                ),
            ],
            WriterConfig {
                segment_id: "h".to_string(),
                ..Default::default()
            },
        )
        .unwrap();
        coord
            .commit_segment(ManifestSegmentEntry::from_meta(&meta, "h.seg".into(), "l0"), None)
            .unwrap();

        let nano = Arc::new(nanosiem_search::NanoOcsfBackend::open(&dir).unwrap());
        let restricted = scope(&["insider_threat"]);
        let snap = nano
            .siem_health_nano_snapshot(&restricted, now)
            .await
            .unwrap();

        let metrics = build_nano_collected_metrics(
            &snap,
            nanosiem_core::siem_health::types::DetectionMetrics::default(),
            nanosiem_core::siem_health::types::AlertingMetrics {
                total_alerts_24h: 0,
                total_alerts_prior_24h: 0,
                by_status: Vec::new(),
                mean_mtta_minutes: None,
                active_webhooks: 0,
                webhook_deliveries_24h: 0,
                webhook_success_pct: None,
                active_routing_rules: 0,
            },
            None,
            nanosiem_core::siem_health::types::ReservedSourceNames::default(),
            vec![nanosiem_core::siem_health::types::EnrichmentProviderStatus {
                name: "IPinfo Lite".to_string(),
                enrichment_type: "geo".to_string(),
                enabled: true,
                last_run_status: Some("success".to_string()),
            }],
            now,
        );

        assert_eq!(metrics.enrichment.providers.len(), 1);
        assert_eq!(metrics.ingestion.total_events_24h, 1);
        assert_eq!(metrics.ingestion.source_volumes.len(), 1);
        assert_eq!(metrics.ingestion.source_volumes[0].source_type, "nginx");
        assert_eq!(metrics.parsing.field_coverage.len(), 1);
        assert!(metrics.disk.is_some());
        assert!(metrics.enrichment.geoip_fill_pct > 99.0);
        let analysis = nanosiem_core::siem_health::analyzer::fallback_report(&metrics);
        assert!(analysis.overall_score > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The nano report keeps the rule-health lists from the PostgreSQL
    /// collector and the rolling-24h headline counts.
    #[test]
    fn nano_detection_metrics_keep_rule_health_lists() {
        use nanosiem_core::siem_health::types::DetectionMetrics;
        let full = DetectionMetrics {
            total_enabled_rules: 99,
            noisy_rules: vec![nanosiem_core::siem_health::types::NoisyRule {
                rule_name: "noisy".to_string(),
                matches_24h: 5000,
                severity: "low".to_string(),
                mode: Some("alerting".to_string()),
            }],
            unscheduled_rules: vec!["legacy".to_string()],
            unscheduled_rules_total: 1,
            coverage_gaps_7d_total: 3,
            failing_rules_total: 2,
            ..Default::default()
        };
        let headline = DetectionMetrics {
            total_enabled_rules: 7,
            total_matches_24h: 42,
            ..Default::default()
        };
        let merged = merge_detection_metrics(full, headline);
        assert_eq!(merged.total_enabled_rules, 7);
        assert_eq!(merged.total_matches_24h, 42);
        assert_eq!(merged.noisy_rules.len(), 1);
        assert_eq!(merged.unscheduled_rules, vec!["legacy".to_string()]);
        assert_eq!(merged.coverage_gaps_7d_total, 3);
        assert_eq!(merged.failing_rules_total, 2);
    }

    #[test]
    fn detection_daily_stats_matches_24h_sql_uses_date_column() {
        assert!(
            DETECTION_DAILY_STATS_MATCHES_24H_SQL.contains("WHERE date >="),
            "detection_daily_stats must filter on column `date`, got: {DETECTION_DAILY_STATS_MATCHES_24H_SQL}"
        );
        assert!(
            !DETECTION_DAILY_STATS_MATCHES_24H_SQL.contains("stat_date"),
            "stat_date does not exist on detection_daily_stats and silently zeroes total_matches_24h"
        );
    }

    #[tokio::test]
    async fn nan_6099_guardrail_telemetry_probes_ingest_search_breaker_and_migration() {
        use axum::{routing::get, Router};
        use nanosiem_rules::detection::service::circuit_breaker::{
            RuleCircuitBreaker, RuleCircuitBreakerConfig,
        };

        // 1. Mock ingest `/health` with tier0_breaker payload and search `/health` with workload pressure.
        let ingest_app = Router::new().route(
            "/health",
            get(|| async {
                axum::Json(json!({
                    "status": "ok",
                    "tier0_breaker": {
                        "active_throttled_rules": 2,
                        "signals_suppressed_total": 47,
                        "max_signals_per_rule_per_min": 100
                    }
                }))
            }),
        );
        let search_app = Router::new().route(
            "/health",
            get(|| async {
                axum::Json(json!({
                    "status": "ok",
                    "nano_ocsf": {
                        "segments": 18,
                        "total_rows": 250_000,
                        "pressure": "warm"
                    }
                }))
            }),
        );

        let ingest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ingest_addr = ingest_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ingest_listener, ingest_app).await;
        });

        let search_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let search_addr = search_listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(search_listener, search_app).await;
        });

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();

        let tier0 = probe_tier0_breaker_from_urls(
            &client,
            &[format!("http://{ingest_addr}")],
        )
        .await;
        assert_eq!(tier0.status, "degraded");
        assert_eq!(tier0.nodes_probed, 1);
        assert_eq!(tier0.nodes_healthy, 1);
        assert_eq!(tier0.active_throttled_rules, 2);
        assert_eq!(tier0.signals_suppressed_total, 47);
        assert_eq!(tier0.max_signals_per_rule_per_min, Some(100));

        let pressure = probe_search_workload_pressure(
            &client,
            Some(&format!("http://{search_addr}/health")),
            "normal",
        )
        .await;
        assert_eq!(pressure.status, "degraded");
        assert_eq!(pressure.pressure, "warm");
        assert_eq!(pressure.source, "search_health");
        assert_eq!(pressure.segments, Some(18));
        assert_eq!(pressure.total_rows, Some(250_000));

        // Unreachable search URL falls back cleanly to local backend pressure.
        let fallback_pressure = probe_search_workload_pressure(
            &client,
            Some("http://127.0.0.1:1/health"),
            "normal",
        )
        .await;
        assert_eq!(fallback_pressure.status, "ok");
        assert_eq!(fallback_pressure.pressure, "normal");
        assert_eq!(fallback_pressure.source, "local_backend");

        // 2. Scheduled rule circuit breaker summary combines in-process + open PG health events.
        let breaker = RuleCircuitBreaker::new(
            RuleCircuitBreakerConfig::default()
                .with_max_consecutive_failures(2)
                .with_cooldown_secs(900),
        );
        let now = Utc::now();
        let r1 = Uuid::now_v7();
        breaker.record_failure_at(r1, now);
        breaker.record_failure_at(r1, now);
        let _ = breaker.check_admission_at(r1, now);
        let cb_summary = summarize_rule_circuit_breaker(Some(&breaker), 3);
        assert_eq!(cb_summary.soft_paused_rules, 3);
        assert_eq!(cb_summary.open_system_health_events, 3);
        assert_eq!(cb_summary.total_trips, 1);
        assert_eq!(cb_summary.total_skipped_runs, 1);

        // 3. Storage migration summary surfaces active job progress & idle default.
        let idle = summarize_storage_migration_job(None);
        assert!(!idle.active);
        assert_eq!(idle.status, "idle");

        let mut job = crate::storage_migration::StorageMigrationJob {
            id: Uuid::now_v7(),
            tenant_id: "default".to_string(),
            source_table: "ocsf_logs".to_string(),
            status: crate::storage_migration::MigrationStatus::Running,
            cutover_ts: now,
            retention_floor_ts: now - chrono::Duration::days(30),
            min_ts_migrated: now - chrono::Duration::days(15),
            priority_from_ts: None,
            priority_to_ts: None,
            rows_migrated: 500,
            bytes_migrated: 1024,
            total_estimated_rows: 1000,
            max_eps: 5000,
            max_mb_per_sec: 50,
            last_error: None,
            decommission_verified: false,
            decommission_reclaim_bytes: 0,
            decommission_dismissed_at: None,
            created_at: now,
            updated_at: now,
        };
        let active_mig = summarize_storage_migration_job(Some(&job));
        assert!(active_mig.active);
        assert_eq!(active_mig.status, "running");
        assert_eq!(active_mig.source_table.as_deref(), Some("ocsf_logs"));
        assert!((active_mig.percent_complete - 50.0).abs() < 0.01);

        job.status = crate::storage_migration::MigrationStatus::Completed;
        job.decommission_verified = true;
        let done_mig = summarize_storage_migration_job(Some(&job));
        assert!(!done_mig.active);
        assert!(done_mig.decommission_verified);

        // 4. filter_report_for_viewer preserves nanostore_guardrails on valid typed metrics
        //    without leaking denied source_types, and still fails closed on malformed payloads.
        let mut metrics = metrics_fixture();
        let baseline_snap = nanosiem_behavior::baseline_findings::build_snapshot(
            Some(Ok(nanosiem_behavior::SpoolBaselineStatus::unknown())),
            Some(2),
            nanosiem_behavior::baseline_findings::BaselineTriageQueueHealth::default(),
        );
        metrics["nanostore_guardrails"] = serde_json::to_value(&NanostoreGuardrailTelemetry {
            tier0_breaker: tier0,
            workload_pressure: pressure,
            rule_circuit_breaker: cb_summary,
            storage_migration: active_mig,
            baselines: Some(baseline_snap),
        })
        .unwrap();
        let mut valid_report = report(metrics);
        filter_report_for_viewer(&mut valid_report, &scope(&["insider_threat"]));
        assert!(valid_report.metrics.get("nanostore_guardrails").is_some());
        assert_eq!(
            valid_report.metrics["nanostore_guardrails"]["baselines"]["status"],
            "unknown"
        );
        assert_eq!(
            valid_report.metrics["nanostore_guardrails"]["tier0_breaker"]["active_throttled_rules"],
            2
        );
        assert_eq!(
            valid_report.metrics["nanostore_guardrails"]["rule_circuit_breaker"]["soft_paused_rules"],
            3
        );
        assert!(
            !serde_json::to_string(&valid_report)
                .unwrap()
                .to_lowercase()
                .contains("insider_threat"),
            "denied source must still not leak when nanostore_guardrails is preserved"
        );

        let mut malformed_report = report(json!({
            "ingestion": { "source_volumes": [{ "source_type": "insider_threat" }] },
            "nanostore_guardrails": { "tier0_breaker": { "status": "ok" } }
        }));
        filter_report_for_viewer(&mut malformed_report, &scope(&["insider_threat"]));
        assert_eq!(
            malformed_report.metrics,
            json!({}),
            "malformed metrics must still fail closed even when nanostore_guardrails is present"
        );
    }

    #[test]
    fn resolve_search_health_probe_url_avoids_double_health_and_rewrites_livez() {
        assert_eq!(
            resolve_search_health_probe_url_from(|k| match k {
                "SEARCH_SERVICE_URL" => Some("http://nano-search:3002/health".into()),
                _ => None,
            }),
            "http://nano-search:3002/health"
        );
        assert_eq!(
            resolve_search_health_probe_url_from(|k| match k {
                "SEARCH_SERVICE_URL" => Some("http://nano-search:3002/health/".into()),
                _ => None,
            }),
            "http://nano-search:3002/health"
        );
        assert_eq!(
            resolve_search_health_probe_url_from(|k| match k {
                "NANO_OCSF_SEARCH_URL" => Some("http://nano-search:3002".into()),
                _ => None,
            }),
            "http://nano-search:3002/health"
        );
        // /livez omits nano_ocsf telemetry; rewrite to /health so workload pressure resolves.
        assert_eq!(
            resolve_search_health_probe_url_from(|k| match k {
                "NANO_HEALTH_SEARCH_URL" => Some("http://nano-search:3002/livez".into()),
                _ => None,
            }),
            "http://nano-search:3002/health"
        );
        // Invalid/query-bearing higher-priority vars fall through cleanly.
        assert_eq!(
            resolve_search_health_probe_url_from(|k| match k {
                "NANO_HEALTH_SEARCH_URL" => Some("http://nano-search:3002/health?x=1".into()),
                "SEARCH_SERVICE_URL" => Some("http://nano-search:3002/ready".into()),
                _ => None,
            }),
            "http://nano-search:3002/ready"
        );
        assert_eq!(
            resolve_search_health_probe_url_from(|_| None),
            "http://nano-search:3002/health"
        );
    }
}
