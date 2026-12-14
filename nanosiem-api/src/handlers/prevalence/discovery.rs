// SPDX-License-Identifier: AGPL-3.0-or-later

//! Artifact exploration handlers — rare, new, scatter, and query-based discovery

use axum::http::StatusCode;
use axum::{
    Extension, Json,
    extract::{Query, State},
};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use tracing::error;

use crate::middleware::{AuthContext, check_permission};
use crate::state::AppState;
use nanosiem_core::Query as ParsedQuery;
use nanosiem_core::auth::permissions;
use nanosiem_core::prevalence::artifact_fields::{
    ArtifactColumns, distinct_domain_candidates_sql, distinct_hash_candidates_sql,
};
use nanosiem_core::prevalence::coverage::{ArtifactKind, CoverageSource};
use nanosiem_core::prevalence::{PrevalenceScatterData, PrevalenceSettings, TimeWindow};
use nanosiem_core::query::SearchExpr;

use super::settings::prevalence_settings_error_to_response;
use nanosiem_core::prevalence::{ArtifactDetailResponse, ArtifactExplorerResponse, ArtifactType};

use super::types::{
    ArtifactDetailQuery, ArtifactExplorerQuery, ArtifactListResponse, ArtifactPoint,
    NewArtifactsQuery, QueryArtifactsRequest, QueryArtifactsResponse, RareArtifactsQuery,
    ScatterPlotRequest,
};
use super::{
    MAX_BULK_ARTIFACTS, effective_artifact_scope, parse_artifact_type, parse_time_window,
    redact_detail_response_for_tenant, redact_explorer_response_for_tenant,
    redact_prevalence_data_list_for_tenant, redact_query_artifacts_response_for_tenant,
    redact_scatter_data_for_tenant,
};

/// GET /api/prevalence/rare
///
/// Get artifacts below the rarity threshold.
/// Requirements: 7.1, 7.2
#[utoipa::path(
    get,
    path = "/api/prevalence/rare",
    tag = "prevalence",
    params(RareArtifactsQuery),
    responses(
        (status = 200, description = "Rare artifacts below threshold", body = ArtifactListResponse),
        (status = 403, description = "Forbidden - Missing permission: prevalence:view"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_rare_artifacts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<RareArtifactsQuery>,
) -> Result<Json<ArtifactListResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;

    let time_window = parse_time_window(params.window.as_deref());
    let artifact_type = parse_artifact_type(params.artifact_type.as_deref());
    // Default 25, max 100
    let (limit, offset) = nanosiem_api_lib::Pagination::new(params.limit, params.offset)
        .resolved_capped_floored_offset(25, 100);

    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        let viewer_scope = auth.effective_viewer_scope();
        let (mut artifacts, has_more, product_state) = nano
            .prevalence_list_with_config(
                artifact_type,
                time_window,
                &config,
                true,
                None,
                limit as usize,
                offset as usize,
                &viewer_scope,
            )
            .await
            .map_err(|e| {
                error!("Failed to get rare artifacts (nano-ocsf): {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })?;
        redact_prevalence_data_list_for_tenant(&mut artifacts, caller_tenant.as_deref()).await;
        let total = artifacts.len();
        return Ok(Json(ArtifactListResponse {
            artifacts,
            total,
            limit,
            offset,
            has_more,
            product_state: Some(product_state),
        }));
    }

    let dual_pool = state.dual_pool();

    // Create service with database config for hot-reload support (Requirement 8.5)
    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    let scope = effective_artifact_scope(&auth);

    // Fetch one extra to determine if there are more results
    match prevalence_service
        .get_rare_artifacts(artifact_type, time_window, limit + 1 + offset, &scope)
        .await
    {
        Ok(all_artifacts) => {
            // Apply offset and limit
            let mut artifacts: Vec<_> = all_artifacts
                .into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .collect();
            redact_prevalence_data_list_for_tenant(&mut artifacts, caller_tenant.as_deref()).await;
            let total = artifacts.len();
            let has_more = total == limit as usize; // If we got exactly limit, there might be more
            let product_state = prevalence_service
                .coverage_report(time_window, CoverageSource::Refreshed, &scope)
                .await
                .combined(&list_kinds(artifact_type));
            Ok(Json(ArtifactListResponse {
                artifacts,
                total,
                limit,
                offset,
                has_more,
                product_state: Some(product_state),
            }))
        }
        Err(e) => {
            error!("Failed to get rare artifacts: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// GET /api/prevalence/new
///
/// Get artifacts with first_seen after specified time.
/// Requirements: 7.3
#[utoipa::path(
    get,
    path = "/api/prevalence/new",
    tag = "prevalence",
    params(NewArtifactsQuery),
    responses(
        (status = 200, description = "New artifacts after specified time", body = ArtifactListResponse),
        (status = 403, description = "Forbidden - Missing permission: prevalence:view"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_new_artifacts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<NewArtifactsQuery>,
) -> Result<Json<ArtifactListResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;

    // Parse since parameter (default to 24 hours ago)
    let since = params
        .since
        .as_ref()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|| Utc::now() - Duration::hours(24));

    let artifact_type = parse_artifact_type(params.artifact_type.as_deref());
    // Default 25, max 100
    let (limit, offset) = nanosiem_api_lib::Pagination::new(params.limit, params.offset)
        .resolved_capped_floored_offset(25, 100);

    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        let viewer_scope = auth.effective_viewer_scope();
        let (mut artifacts, has_more, product_state) = nano
            .prevalence_list_with_config(
                artifact_type,
                TimeWindow::ThirtyDays,
                &config,
                false,
                Some(since),
                limit as usize,
                offset as usize,
                &viewer_scope,
            )
            .await
            .map_err(|e| {
                error!("Failed to get new artifacts (nano-ocsf): {}", e);
                (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            })?;
        redact_prevalence_data_list_for_tenant(&mut artifacts, caller_tenant.as_deref()).await;
        let total = artifacts.len();
        return Ok(Json(ArtifactListResponse {
            artifacts,
            total,
            limit,
            offset,
            has_more,
            product_state: Some(product_state),
        }));
    }

    let dual_pool = state.dual_pool();

    // Create service with database config for hot-reload support (Requirement 8.5)
    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    let scope = effective_artifact_scope(&auth);

    // Fetch extra to determine if there are more results
    match prevalence_service
        .get_new_artifacts(artifact_type, since, limit + 1 + offset, &scope)
        .await
    {
        Ok(all_artifacts) => {
            // Apply offset and limit
            let mut artifacts: Vec<_> = all_artifacts
                .into_iter()
                .skip(offset as usize)
                .take(limit as usize)
                .collect();
            redact_prevalence_data_list_for_tenant(&mut artifacts, caller_tenant.as_deref()).await;
            let total = artifacts.len();
            let has_more = total == limit as usize;
            let product_state = prevalence_service
                .coverage_report_since(since, CoverageSource::Refreshed, &scope)
                .await
                .combined(&list_kinds(artifact_type));
            Ok(Json(ArtifactListResponse {
                artifacts,
                total,
                limit,
                offset,
                has_more,
                product_state: Some(product_state),
            }))
        }
        Err(e) => {
            error!("Failed to get new artifacts: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// GET /api/prevalence/explorer
///
/// Get artifact explorer data with daily breakdowns for heatmap visualization.
#[utoipa::path(
    get,
    path = "/api/prevalence/explorer",
    tag = "prevalence",
    params(ArtifactExplorerQuery),
    responses(
        (status = 200, description = "Artifact explorer data with daily breakdowns", body = ArtifactExplorerResponse),
        (status = 403, description = "Forbidden - Missing permission: prevalence:view"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_artifact_explorer(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<ArtifactExplorerQuery>,
) -> Result<Json<ArtifactExplorerResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;

    let time_window = parse_time_window(params.window.as_deref());
    let artifact_type = parse_artifact_type(params.artifact_type.as_deref());
    let risk_filter = params.risk_level.as_deref();
    let search = params.search.as_deref();
    let (limit, offset) = nanosiem_api_lib::Pagination::new(params.limit, params.offset)
        .resolved_capped_floored_offset(50, 200);
    let viewer_scope = auth.effective_viewer_scope();
    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        let internal = nanosiem_core::internal_domains::effective(&state.pool).await;
        return match nano
            .prevalence_explorer(
                artifact_type,
                time_window,
                risk_filter,
                search,
                limit as usize,
                offset as usize,
                &config,
                &internal,
                &viewer_scope,
            )
            .await
        {
            Ok(mut response) => {
                // Layer PG-side IP enrichment (country, ASN, AS org) onto IP items.
                enrich_ips_with_geo(&state, &mut response.artifacts).await;
                // Always apply read-time GDPR Art. 17 redaction AFTER `explorer_page_cache`
                // hits and enrichment so erased subjects never leak during the cache window.
                redact_explorer_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
                Ok(Json(response))
            }
            Err(e) => {
                error!("Failed to get artifact explorer data (nano-ocsf): {}", e);
                Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
            }
        };
    }

    let dual_pool = state.dual_pool();

    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    let logs_table = dual_pool
        .table_names()
        .read(nanosiem_core::schema::active_logs_table());
    let artifact_scope = effective_artifact_scope(&auth);

    match prevalence_service
        .get_artifact_explorer(
            artifact_type,
            time_window,
            risk_filter,
            search,
            limit,
            offset,
            &artifact_scope,
        )
        .await
    {
        Ok(mut response) => {
            // NAN-849: enrich each row with inline-subtitle context so the
            // list view is scannable without expanding every row. One CH
            // pass per artifact-type bucket, bounded by `limit`.
            //
            // NAN-1801 (P3 side-doors): the enrichment queries are raw-logs
            // drilldowns that bypass the nPL scope injector, so pass the
            // caller's effective source scope (per-source RBAC ∪ audit unless
            // `audit:view`). Unrestricted callers yield an empty scope —
            // byte-identical SQL.
            prevalence_service
                .enrich_explorer_items(
                    &mut response.artifacts,
                    &logs_table,
                    &viewer_scope,
                    time_window,
                )
                .await;

            // IP-only: layer geo/ASN onto the inline context from the PG
            // ipinfo_lite enrichment table. Falls back silently when the
            // tenant hasn't synced an enrichment.
            enrich_ips_with_geo(&state, &mut response.artifacts).await;

            redact_explorer_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
            Ok(Json(response))
        }
        Err(e) => {
            error!("Failed to get artifact explorer data: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// Layer PG-side IP enrichment (country, ASN, AS org) onto explorer items
/// whose `artifact_type` is any IP kind (destination, source, or web source).
/// Best-effort: missing enrichment data simply leaves the fields `None` and
/// the UI falls back gracefully.
async fn enrich_ips_with_geo(
    state: &AppState,
    items: &mut [nanosiem_core::prevalence::ArtifactExplorerItem],
) {
    use nanosiem_core::prevalence::ArtifactInlineContext;

    let mut ips: Vec<&str> = Vec::new();
    for item in items.iter() {
        if item.artifact_type.is_any_ip() {
            ips.push(item.artifact.as_str());
        }
    }
    if ips.is_empty() {
        return;
    }

    // EnrichmentService is held behind an RwLock; release the read guard as
    // soon as we have the lookup map.
    let enrichment = state.enrichment.read().await;
    let map = match enrichment.lookup_ips_bulk(&ips).await {
        Ok(m) => m,
        Err(e) => {
            tracing::debug!("IP enrichment lookup failed (best-effort): {}", e);
            return;
        }
    };
    drop(enrichment);

    for item in items.iter_mut() {
        if !item.artifact_type.is_any_ip() {
            continue;
        }
        if let Some(geo) = map.get(&item.artifact) {
            let ctx = item.context.get_or_insert_with(ArtifactInlineContext::default);
            if ctx.country.is_none() && geo.country.is_some() {
                ctx.country.clone_from(&geo.country);
            }
            if ctx.asn.is_none() && geo.asn.is_some() {
                ctx.asn.clone_from(&geo.asn);
            }
            if ctx.asn_org.is_none() && geo.as_name.is_some() {
                ctx.asn_org.clone_from(&geo.as_name);
            }
        }
    }
}

/// GET /api/prevalence/explorer/detail
///
/// Get detailed context for a single artifact (top hosts, users, processes, network).
#[utoipa::path(
    get,
    path = "/api/prevalence/explorer/detail",
    tag = "prevalence",
    params(ArtifactDetailQuery),
    responses(
        (status = 200, description = "Artifact detail context", body = ArtifactDetailResponse),
        (status = 403, description = "Forbidden"),
        (status = 503, description = "Service unavailable"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_artifact_detail(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Query(params): Query<ArtifactDetailQuery>,
) -> Result<Json<ArtifactDetailResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;

    let time_window = parse_time_window(params.window.as_deref());
    let detected = ArtifactType::detect(&params.artifact);
    let artifact_type = match parse_artifact_type(params.artifact_type.as_deref()) {
        Some(parsed) => {
            if parsed.is_hash()
                && matches!(detected, ArtifactType::HashMd5 | ArtifactType::HashSha256)
            {
                detected
            } else if parsed.is_domain()
                && matches!(detected, ArtifactType::Domain | ArtifactType::Subdomain)
            {
                detected
            } else if parsed.is_ip()
                && matches!(
                    detected,
                    ArtifactType::IpAddress | ArtifactType::IpAddressPrivate
                )
            {
                detected
            } else {
                parsed
            }
        }
        None => detected,
    };

    // NAN-1801 (P3 side-doors): the detail drilldown runs raw-logs
    // sub-queries (including a `source_type` GROUP BY — a direct existence
    // leak) that bypass the nPL scope injector. Pass the caller's effective
    // source scope (per-source RBAC ∪ audit unless `audit:view`) so denied
    // sources contribute nothing. Empty scope is byte-identical.
    let scope = auth.effective_viewer_scope();
    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        let disabled_category = if artifact_type.is_any_ip() && !config.enable_ip_tracking {
            Some("ip")
        } else if artifact_type.is_any_domain() && !config.enable_domain_tracking {
            Some("domain")
        } else if artifact_type.is_hash() && !config.enable_hash_tracking {
            Some("hash")
        } else {
            None
        };
        if let Some(cat) = disabled_category {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("Prevalence tracking is disabled for {cat}"),
            ));
        }
        let data_dir = nano.store().data_dir().to_path_buf();
        return match nano
            .prevalence_explorer_detail(&params.artifact, artifact_type, time_window, &scope)
            .await
        {
            Ok(mut response) => {
                // NAN-6140: layer in verdicts from the configured nanostore IOC feeds, as the
                // ClickHouse path does from `custom_enrichment_results` (zero ClickHouse).
                populate_threat_intel_nano(Some(data_dir), &mut response).await;
                // For IPs (dest, src, web_src), layer PG-side geo/ASN into `geo` (zero ClickHouse).
                if response.artifact_type.is_any_ip() {
                    populate_ip_geo_detail(&state, &mut response).await;
                }
                redact_detail_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
                Ok(Json(response))
            }
            Err(e) => {
                error!("Failed to get artifact detail (nano-ocsf): {}", e);
                Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
            }
        };
    }

    let dual_pool = state.dual_pool();

    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    let logs_table = dual_pool
        .table_names()
        .read(nanosiem_core::schema::active_logs_table());

    match prevalence_service
        .get_artifact_detail(
            &params.artifact,
            &artifact_type,
            &logs_table,
            &scope,
            time_window,
        )
        .await
    {
        Ok(mut response) => {
            // NAN-849: layer in threat-intel (IOC) verdicts from configured
            // enrichment sources. Best-effort — missing/empty when no feeds
            // are configured or the artifact isn't present.
            populate_threat_intel(&state, &mut response).await;

            // For IPs, also surface PG-side geo/ASN inside the existing
            // `geo` array so the expanded card has a clear country + ASN
            // line even when no CH log row contained `enriched_*` columns.
            if response.artifact_type.is_any_ip() {
                populate_ip_geo_detail(&state, &mut response).await;
            }

            redact_detail_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
            Ok(Json(response))
        }
        Err(e) => {
            error!("Failed to get artifact detail: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// Look the artifact up in every Deno IOC enrichment that currently has
/// rows in `nanosiem.custom_enrichment_results` (`is_ioc=1`, not expired)
/// and attach one verdict per (enrichment, key_type, threat_type,
/// malware, confidence) to `response.threat_intel`. Errors are logged at
/// debug level — the rest of the response still renders.
///
/// NAN-1112 swapped the source-of-truth from PG `ioc_enrichments`
/// (populated by the now-deleted `sync_threatfox` / `sync_tor_exit_nodes`
/// engine) to CH `custom_enrichment_results` (populated by every Deno
/// marketplace IOC enrichment). Same return shape; the helper lives in
/// `nanosiem_core::enrichment::ioc` and takes a `&clickhouse::Client`
/// directly so it doesn't need to thread CH through `EnrichmentService`.
async fn populate_threat_intel(
    state: &AppState,
    response: &mut nanosiem_core::prevalence::ArtifactDetailResponse,
) {
    use nanosiem_core::enrichment::ioc::lookup_ioc_all_sources;

    let ch = state.dual_pool.clickhouse_search();
    let hits = match lookup_ioc_all_sources(ch, &response.artifact).await {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("IOC lookup failed (best-effort): {}", e);
            return;
        }
    };

    append_threat_intel_hits(response, hits);
}

/// Append IOC lookup hits to `response.threat_intel` as compact verdict lines, skipping
/// any `(source, verdict)` pair already present (e.g. surfaced from the log rows).
fn append_threat_intel_hits(
    response: &mut nanosiem_core::prevalence::ArtifactDetailResponse,
    hits: Vec<nanosiem_core::enrichment::ioc::IocLookupResult>,
) {
    use nanosiem_core::prevalence::ArtifactThreatIntelEntry;

    for hit in hits.into_iter().filter(|h| h.found) {
        // Build a compact human-readable verdict line; the raw fields ride
        // along in `details` so the UI can break them out per-source.
        let verdict = match (&hit.threat_type, &hit.malware) {
            (Some(t), Some(m)) => format!("{t} — {m}"),
            (Some(t), None) => t.clone(),
            (None, Some(m)) => m.clone(),
            (None, None) => "Known indicator".to_string(),
        };
        let score = hit.confidence_level.map(|c| c as f32);
        let details = serde_json::to_value(&hit).ok();
        let source = hit
            .source_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "enrichment".to_string());
        if response
            .threat_intel
            .iter()
            .any(|e| e.source == source && e.verdict == verdict)
        {
            continue;
        }
        response.threat_intel.push(ArtifactThreatIntelEntry {
            source,
            verdict,
            score,
            details,
        });
    }
}

/// nano_ocsf counterpart of [`populate_threat_intel`]: look the artifact up in the
/// configured local IOC feed files (`ioc.json`, `platform_ioc.json`, `ioc_lists.json`,
/// `custom_*.json`), falling back to the live nanostore peer when the local feeds directory
/// is empty (Multi-VM `api` nodes). Best-effort; errors only log at debug level.
async fn populate_threat_intel_nano(
    data_dir: Option<std::path::PathBuf>,
    response: &mut nanosiem_core::prevalence::ArtifactDetailResponse,
) {
    use nanosiem_core::enrichment::nano_feeds;

    let artifact = response.artifact.trim().to_string();
    if artifact.is_empty() {
        return;
    }
    let mut hits = Vec::new();
    if let Some(dir) =
        nano_feeds::resolve_enrichment_feeds_dir(data_dir.as_deref()).filter(|d| d.is_dir())
    {
        let candidates = vec![artifact.clone()];
        let now = Utc::now();
        match tokio::task::spawn_blocking(move || {
            nano_feeds::lookup_indicators_in_feeds_dir(&dir, &candidates, now)
        })
        .await
        {
            Ok((_, local)) => hits.extend(local.into_iter().filter(|h| h.found)),
            Err(e) => tracing::debug!("nano IOC feed lookup failed (best-effort): {}", e),
        }
    }
    if hits.is_empty() {
        if let Some(base_url) = nano_feeds::resolve_nano_ocsf_base_urls().first() {
            let token = nano_feeds::resolve_nano_internal_control_token();
            let kind = response.artifact_type.is_any_ip().then_some("ip");
            hits.extend(
                nano_feeds::lookup_indicator_on_nanostore(
                    nano_feeds::shared_nanostore_http_client(),
                    base_url,
                    token.as_deref(),
                    &artifact,
                    kind,
                )
                .await
                .into_iter()
                .filter(|h| h.found),
            );
        }
    }
    append_threat_intel_hits(response, hits);
}

/// Populate the `geo` array for an IP artifact from the PG enrichment
/// table when no log row provided enriched_dest_country. Idempotent —
/// existing CH-sourced rows take precedence.
async fn populate_ip_geo_detail(
    state: &AppState,
    response: &mut nanosiem_core::prevalence::ArtifactDetailResponse,
) {
    use nanosiem_core::prevalence::ArtifactGeoEntry;

    if !response.geo.is_empty() {
        return;
    }

    let enrichment = state.enrichment.read().await;
    let lookup = match enrichment.lookup_ip(&response.artifact).await {
        Ok(opt) => opt,
        Err(e) => {
            tracing::debug!("IP geo lookup failed (best-effort): {}", e);
            return;
        }
    };
    drop(enrichment);

    if let Some(geo) = lookup {
        let country = geo.country.unwrap_or_default();
        let asn = match (geo.asn, geo.as_name) {
            (Some(a), Some(n)) if !a.is_empty() && !n.is_empty() => format!("{a} {n}"),
            (Some(a), _) => a,
            (_, Some(n)) => n,
            _ => String::new(),
        };
        if !country.is_empty() || !asn.is_empty() {
            response.geo.push(ArtifactGeoEntry {
                country,
                asn,
                count: 0,
            });
        }
    }
}

/// POST /api/prevalence/scatter
///
/// Get scatter plot data for visualization.
/// Requirements: 10.1, 10.2
#[utoipa::path(
    post,
    path = "/api/prevalence/scatter",
    tag = "prevalence",
    request_body = ScatterPlotRequest,
    responses(
        (status = 200, description = "Scatter plot data", body = PrevalenceScatterData),
        (status = 400, description = "Bad request - Too many artifacts"),
        (status = 403, description = "Forbidden - Missing permission: prevalence:view"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_scatter_data(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<ScatterPlotRequest>,
) -> Result<Json<PrevalenceScatterData>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;

    // Validate per-kind and total artifact counts across all 8 prevalence kinds.
    // Keeps each kind bounded by MAX_BULK_ARTIFACTS (preserving ClickHouse's
    // per-kind bulk limit) while allowing up to 8x across all 8 kinds on spool.
    let max_scatter_total = MAX_BULK_ARTIFACTS * 8;
    let kind_lens = [
        request.artifacts.hashes.len(),
        request.artifacts.domains.len(),
        request.artifacts.ips.len(),
        request.artifacts.registered_domains.len(),
        request.artifacts.src_ips.len(),
        request.artifacts.web_src_ips.len(),
        request.artifacts.processes.len(),
        request.artifacts.parent_child_processes.len(),
    ];
    let total_artifacts: usize = kind_lens.iter().sum();
    if kind_lens.iter().any(|&len| len > MAX_BULK_ARTIFACTS) || total_artifacts > max_scatter_total
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!(
                "Too many artifacts: {} (max: {} per kind, {} total)",
                total_artifacts, MAX_BULK_ARTIFACTS, max_scatter_total
            ),
        ));
    }

    let time_window = parse_time_window(request.window.as_deref());
    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let config = PrevalenceSettings::new(state.pool.clone())
            .get_config()
            .await
            .unwrap_or_default();
        let hashes = if config.enable_hash_tracking {
            request.artifacts.hashes
        } else {
            Vec::new()
        };
        let domains = if config.enable_domain_tracking {
            request.artifacts.domains
        } else {
            Vec::new()
        };
        let registered_domains = if config.enable_domain_tracking {
            request.artifacts.registered_domains
        } else {
            Vec::new()
        };
        let ips = if config.enable_ip_tracking {
            request.artifacts.ips
        } else {
            Vec::new()
        };
        let src_ips = if config.enable_ip_tracking {
            request.artifacts.src_ips
        } else {
            Vec::new()
        };
        let web_src_ips = if config.enable_ip_tracking {
            request.artifacts.web_src_ips
        } else {
            Vec::new()
        };
        let processes = request.artifacts.processes;
        let parent_child_processes = request.artifacts.parent_child_processes;
        let viewer_scope = auth.effective_viewer_scope();
        return match nano
            .prevalence_scatter_for_artifacts(
                hashes,
                domains,
                ips,
                registered_domains,
                src_ips,
                web_src_ips,
                processes,
                parent_child_processes,
                time_window,
                config.rarity_threshold,
                &viewer_scope,
            )
            .await
        {
            Ok(mut data) => {
                redact_scatter_data_for_tenant(&mut data, caller_tenant.as_deref()).await;
                Ok(Json(data))
            }
            Err(e) => {
                error!("Failed to get scatter plot data (nano-ocsf): {}", e);
                Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
            }
        };
    }

    let dual_pool = state.dual_pool();

    // Create service with database config for hot-reload support (Requirement 8.5)
    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    let scope = effective_artifact_scope(&auth);

    match prevalence_service
        .get_scatter_data(
            &request.artifacts.hashes,
            &request.artifacts.domains,
            &request.artifacts.ips,
            time_window,
            &scope,
        )
        .await
    {
        Ok(mut data) => {
            redact_scatter_data_for_tenant(&mut data, caller_tenant.as_deref()).await;
            Ok(Json(data))
        }
        Err(e) => {
            error!("Failed to get scatter plot data: {}", e);
            Err((StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
        }
    }
}

/// Row struct for fetching single string columns from ClickHouse
#[derive(Debug, clickhouse::Row, Deserialize)]
struct SingleStringRow {
    value: String,
}

/// Run one candidate-extraction read.
///
/// NAN-5285: a failed read is an error, never "no candidates". It used to
/// degrade to an empty list, so a filter the SQL generator got wrong (every
/// OCSF field filter, built with the UDM generator) answered `200` with no
/// artifacts, indistinguishable from a query that matched nothing. A query
/// problem ClickHouse reports (unknown field, type mismatch) is the caller's
/// 400; anything else is a 500. Neither echoes the SQL (NAN-5161: it carries
/// the caller's source-scope deny list).
async fn fetch_candidates(
    ch: &clickhouse::Client,
    sql: &str,
    deny: Option<&[String]>,
    class: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    // NAN-5722 review: the SQL is rendered from the caller's nPL and carries
    // its literals, so it is sent verbatim (`query_raw`: a `?` in a literal is
    // not a client-side bind). The source-scope deny list is a server-side
    // `Array(String)` parameter, never SQL text.
    let mut query = ch.query_raw(sql);
    if let Some(deny) = deny {
        query = query.param(nanosiem_core::search::service::SOURCE_SCOPE_DENY_PARAM, deny);
    }
    match query.fetch_all::<SingleStringRow>().await {
        Ok(rows) => Ok(rows.into_iter().map(|r| r.value).collect()),
        Err(e) => {
            let raw = e.to_string();
            error!("query-artifacts: {class} candidate read failed: {raw}");
            Err(candidate_read_error(class, &raw))
        }
    }
}

/// Map a failed candidate read to the status and message the caller sees.
pub(super) fn candidate_read_error(class: &str, raw: &str) -> (StatusCode, String) {
    use nanosiem_core::search::SearchError;
    match nanosiem_core::search::parse_clickhouse_error(raw) {
        // NAN-5634: the message no longer repeats the suggestions; the shared
        // renderer appends them.
        err @ SearchError::FieldNotFound { .. } => (
            StatusCode::BAD_REQUEST,
            format!("Invalid query: {}", nanosiem_core::search::client_error_message(&err)),
        ),
        SearchError::SqlValidationError(message) => (
            StatusCode::BAD_REQUEST,
            format!("Invalid query: {message}"),
        ),
        // NAN-5424 moved size refusals (memory limit, too many rows) out of
        // SqlValidationError; they are still narrowable by the caller.
        SearchError::ResourceLimit(message) => (StatusCode::BAD_REQUEST, message),
        SearchError::Timeout(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            format!("The {class} artifact read timed out; narrow the time range or the query"),
        ),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("The {class} artifact read failed in ClickHouse; see the nano-api log"),
        ),
    }
}

/// The WHERE fragment for the caller's nPL: its root search expression, built
/// by `sql_gen` (NAN-5285: the profile-aware generator search uses). `*` or
/// an empty query matches everything; anything that does not yield a filter
/// is a 400, never widened to all logs (NAN-2048).
pub(super) fn query_artifacts_filter(
    query: &str,
    sql_gen: &nanosiem_core::query::ClickHouseSqlGenerator,
) -> Result<String, (StatusCode, String)> {
    let query = query.trim();
    if query.is_empty() || query == "*" {
        return Ok("1=1".to_string());
    }
    // Piped queries filter on their root search expression only.
    let parsed = nanosiem_core::parse_query(query)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid query: {e}")))?;
    let search_expr = extract_search_expr(&parsed).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "Invalid query: no search expression to filter on".to_string(),
        )
    })?;
    let where_clause = sql_gen.generate_search_expr(search_expr).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid query: could not build filter: {e}"),
        )
    })?;
    tracing::debug!("Generated query filter: {}", where_clause);
    Ok(where_clause)
}

/// POST /api/prevalence/query-artifacts
///
/// Get prevalence data for artifacts extracted from search results.
/// Executes the query to find unique hashes and domains, then looks up their prevalence.
#[utoipa::path(
    post,
    path = "/api/prevalence/query-artifacts",
    tag = "prevalence",
    request_body = QueryArtifactsRequest,
    responses(
        (status = 200, description = "Artifacts extracted from query with prevalence data", body = QueryArtifactsResponse),
        (status = 400, description = "Invalid query (parse/extract/SQL-gen failure, or a field ClickHouse does not have — never widened to all logs or answered as an empty 200)"),
        (status = 403, description = "Forbidden - Missing permission: prevalence:view or search:execute"),
        (status = 503, description = "Service unavailable - Prevalence tracking requires ClickHouse"),
        (status = 500, description = "Internal server error: the artifact read or prevalence lookup failed"),
        (status = 504, description = "The artifact read timed out")
    ),
    security(("bearer_auth" = []), ("api_key" = []))
)]
pub async fn get_query_artifacts(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthContext>,
    Json(request): Json<QueryArtifactsRequest>,
) -> Result<Json<QueryArtifactsResponse>, (StatusCode, String)> {
    check_permission(&auth, permissions::PREVALENCE_VIEW).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: prevalence:view".to_string(),
        )
    })?;
    // NAN-2048: this endpoint parses a caller-supplied nPL query and executes it
    // over the logs table — it is a search EXECUTION, not just prevalence
    // metadata. Require search:execute too, matching POST /api/search. (The
    // NAN-1801 source-scope predicate below is a secondary row filter, not the
    // capability gate — it defaults open for an unscoped key.)
    check_permission(&auth, permissions::SEARCH_EXECUTE).map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "Missing permission: search:execute".to_string(),
        )
    })?;

    // Get rarity threshold from settings
    let settings = PrevalenceSettings::new(state.pool.clone());
    let config = settings
        .get_config()
        .await
        .map_err(prevalence_settings_error_to_response)?;
    let rarity_threshold = config.rarity_threshold;

    // Parse time range
    let time_range = parse_time_range_value(&request.time_range);
    let caller_tenant = auth.explicit_tenant_id();

    if let Some(nano) = state.nano_ocsf.as_ref().map(|n| n.for_tenant(caller_tenant.clone())) {
        let now = Utc::now();
        let (start, end) = time_range.unwrap_or_else(|| (now - Duration::hours(24), now));
        let viewer_scope = auth.effective_viewer_scope();
        let (scatter, artifacts_truncated) = nano
            .prevalence_query_artifacts_with_truncation(
                request.query.clone(),
                start,
                end,
                rarity_threshold,
                &viewer_scope,
            )
            .await
            .map_err(|e| match e {
                nanosiem_search::SearchError::ParseError(msg)
                | nanosiem_search::SearchError::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg),
                other => {
                    error!("query-artifacts (nano-ocsf) failed: {other}");
                    (StatusCode::INTERNAL_SERVER_ERROR, other.to_string())
                }
            })?;
        let internal = nanosiem_core::internal_domains::effective(&state.pool).await;
        let to_point = |p: nanosiem_core::prevalence::PrevalenceScatterPoint| ArtifactPoint {
            artifact: p.artifact,
            host_count: p.host_count,
            first_seen: p.first_seen.to_rfc3339(),
            last_seen: p.last_seen.to_rfc3339(),
            total_occurrences: p.total_occurrences,
            is_rare: p.is_rare,
            prevalence_score: p.prevalence_score,
        };
        let hash_points: Vec<ArtifactPoint> = if config.enable_hash_tracking {
            scatter.hash_points.into_iter().map(to_point).collect()
        } else {
            Vec::new()
        };
        let domain_points: Vec<ArtifactPoint> = if config.enable_domain_tracking {
            scatter
                .domain_points
                .into_iter()
                .filter(|p| !internal.is_internal(&p.artifact))
                .map(to_point)
                .collect()
        } else {
            Vec::new()
        };
        let ip_points: Vec<ArtifactPoint> = if config.enable_ip_tracking {
            scatter.ip_points.into_iter().map(to_point).collect()
        } else {
            Vec::new()
        };
        let registered_domain_points: Vec<ArtifactPoint> = if config.enable_domain_tracking {
            scatter
                .registered_domain_points
                .into_iter()
                .filter(|p| !internal.is_internal(&p.artifact))
                .map(to_point)
                .collect()
        } else {
            Vec::new()
        };
        let src_ip_points: Vec<ArtifactPoint> = if config.enable_ip_tracking {
            scatter.src_ip_points.into_iter().map(to_point).collect()
        } else {
            Vec::new()
        };
        let web_src_ip_points: Vec<ArtifactPoint> = if config.enable_ip_tracking {
            scatter.web_src_ip_points.into_iter().map(to_point).collect()
        } else {
            Vec::new()
        };
        let process_points: Vec<ArtifactPoint> =
            scatter.process_points.into_iter().map(to_point).collect();
        let parent_child_points: Vec<ArtifactPoint> = scatter
            .parent_child_points
            .into_iter()
            .map(to_point)
            .collect();
        let mut response = QueryArtifactsResponse {
            hash_points,
            domain_points,
            ip_points,
            registered_domain_points,
            src_ip_points,
            web_src_ip_points,
            process_points,
            parent_child_points,
            rarity_threshold,
            artifacts_truncated,
            product_state: scatter.product_state,
        };
        redact_query_artifacts_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
        return Ok(Json(response));
    }

    let dual_pool = state.dual_pool();

    // Create prevalence service with database config
    let prevalence_service = nanosiem_core::prevalence::PrevalenceService::with_database_config(
        dual_pool.clickhouse_search().clone(),
        dual_pool.table_names(),
        &state.pool,
    )
    .await;

    // Query for unique hashes and domains from the search results
    let ch = dual_pool.clickhouse_search();

    // Build time filter
    let time_filter = match &time_range {
        Some((start, end)) => format!(
            "timestamp >= '{}' AND timestamp <= '{}'",
            start.format("%Y-%m-%d %H:%M:%S"),
            end.format("%Y-%m-%d %H:%M:%S")
        ),
        None => "timestamp >= now() - INTERVAL 24 HOUR".to_string(),
    };

    // NAN-5285: build the filter with the generator search uses (active
    // schema profile + its logs table), so OCSF fields resolve to their columns
    // and a bare keyword also matches `raw_data`, as it does in search.
    // NAN-5793 review: built under the caller's deny-set.
    let deny_set = auth.effective_source_deny_set();
    let sql_gen = nanosiem_core::search::SearchService::ch_generator_for_pool(
        dual_pool,
        state.config.schema_profile(),
        nanosiem_core::query::GeneratorScope::deny_set(&deny_set),
    );
    let query_filter = query_artifacts_filter(&request.query, &sql_gen)?;

    // Combine time filter with query filter
    let combined_filter = format!("({}) AND ({})", time_filter, query_filter);

    // NAN-1801 (P3 side-doors): this handler parses the user's nPL and turns
    // it into a WHERE clause via `generate_search_expr` WITHOUT the search
    // service's deny-set injection — the clearest scope bypass in the
    // prevalence surface. A viewer could otherwise enumerate hashes/domains
    // that only a denied source (or audit rows, absent `audit:view`) observed
    // by probing with crafted queries. Fold the caller's effective deny set
    // into the combined filter before BOTH DISTINCT extraction reads below.
    // Empty deny set appends nothing — byte-identical SQL.
    let deny = nanosiem_core::search::service::source_scope_param_values(&deny_set);
    let combined_filter = match &deny {
        Some(_) => format!(
            "{combined_filter} AND ({})",
            nanosiem_core::search::service::source_scope_param_predicate("source_type")
        ),
        None => combined_filter,
    };
    tracing::debug!("Combined filter for prevalence query: {}", combined_filter);

    // Resolve the FROM table + the artifact columns through the active schema
    // profile (OCSF Phase 6, NAN-1241) so the extraction hits `ocsf_logs` under
    // OCSF and `logs` under UDM. NAN-5280: the columns come from the shared
    // artifact path lists (mirrored by the Rarity view's artifactFields.ts), so
    // OCSF Sysmon process hashes (`process.file.hashes.sha256`), DNS names
    // (`query.hostname`) and URL hosts are found, not only `file.hashes.sha256`
    // and `dst_endpoint.hostname`. Paths the schema has no column for are
    // skipped rather than emitted as an unknown-column 500.
    let profile = state.config.schema_profile();
    let logs_table = dual_pool
        .table_names()
        .read(profile.table_name().trim_start_matches("nanosiem."));
    let artifact_columns = ArtifactColumns::resolve(profile.as_ref());

    // Bound the DISTINCT extraction. `get_bulk_prevalence` refuses more than
    // MAX_BULK_ARTIFACTS in one pass, and the old unbounded DISTINCT let a
    // >MAX result flow straight into that refusal — whose error was then caught
    // by `if let Ok(..)` and swallowed into an empty 200 (audit P8). We instead
    // fetch one row past the cap so we can (a) score up to the cap and (b) tell
    // the caller, via `artifacts_truncated`, that more matched.
    let distinct_cap = MAX_BULK_ARTIFACTS + 1;

    // Query for unique file hashes (capped; over-cap is signalled, not silently dropped)
    let mut artifacts_truncated = false;
    let hash_results: Vec<String> = match distinct_hash_candidates_sql(
        &artifact_columns,
        &logs_table,
        &combined_filter,
        distinct_cap,
    ) {
        Some(hash_query) => fetch_candidates(ch, &hash_query, deny.as_deref(), "hash").await?,
        None => Vec::new(),
    };

    // Query for unique domains. NAN-3226: internal names (built-in or
    // Settings > Risk) are excluded in the WHERE, before DISTINCT ... LIMIT, so
    // they never consume the candidate budget; the Rust filter below is a belt
    // for any name the SQL form misses.
    let internal = nanosiem_core::internal_domains::effective(&state.pool).await;
    let domain_results: Vec<String> = match distinct_domain_candidates_sql(
        &artifact_columns,
        &logs_table,
        &combined_filter,
        &internal,
        distinct_cap,
    ) {
        Some(domain_query) => fetch_candidates(ch, &domain_query, deny.as_deref(), "domain").await?,
        None => Vec::new(),
    };
    let domain_results: Vec<String> = domain_results
        .into_iter()
        .filter(|domain| !internal.is_internal(domain))
        .collect();

    // Truncate each class down to the bulk cap before scoring; flag if either
    // class overflowed so the client knows the result is partial.
    let mut hash_results = hash_results;
    if hash_results.len() > MAX_BULK_ARTIFACTS {
        hash_results.truncate(MAX_BULK_ARTIFACTS);
        artifacts_truncated = true;
    }
    let mut domain_results = domain_results;
    if domain_results.len() > MAX_BULK_ARTIFACTS {
        domain_results.truncate(MAX_BULK_ARTIFACTS);
        artifacts_truncated = true;
    }

    tracing::info!(
        "Query artifacts: found {} hashes, {} domains (truncated={}) for query '{}' in time range",
        hash_results.len(),
        domain_results.len(),
        artifacts_truncated,
        request.query
    );
    let prevalence_scope = effective_artifact_scope(&auth);
    // A miss outside prevalence coverage is unknown, not zero hosts.
    let coverage = prevalence_service
        .coverage_report(TimeWindow::ThirtyDays, CoverageSource::Live, &prevalence_scope)
        .await;
    let product_state = coverage.combined(&[ArtifactKind::Hash, ArtifactKind::Domain]);

    // Look up prevalence for hashes
    let mut hash_points = Vec::new();
    if !hash_results.is_empty() {
        // NAN-5285: a failed prevalence lookup is a 500, not an empty 200.
        let hash_data = prevalence_service
            .get_bulk_prevalence(&hash_results, TimeWindow::ThirtyDays, &prevalence_scope)
            .await
            .map_err(|e| {
                error!("query-artifacts: hash prevalence lookup failed: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The hash prevalence lookup failed; see the nano-api log".to_string(),
                )
            })?;
        {
            for mut data in hash_data {
                coverage.apply(&mut data);
                hash_points.push(ArtifactPoint {
                    artifact: data.artifact.clone(),
                    host_count: data.host_count,
                    first_seen: data.first_seen.to_rfc3339(),
                    last_seen: data.last_seen.to_rfc3339(),
                    total_occurrences: data.total_occurrences,
                    is_rare: data.is_rare,
                    prevalence_score: data.prevalence_score,
                });
            }
        }
    }

    // Look up prevalence for domains
    let mut domain_points = Vec::new();
    if !domain_results.is_empty() {
        // NAN-5285: a failed prevalence lookup is a 500, not an empty 200.
        let domain_data = prevalence_service
            .get_bulk_prevalence(&domain_results, TimeWindow::ThirtyDays, &prevalence_scope)
            .await
            .map_err(|e| {
                error!("query-artifacts: domain prevalence lookup failed: {e}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The domain prevalence lookup failed; see the nano-api log".to_string(),
                )
            })?;
        {
            for mut data in domain_data {
                coverage.apply(&mut data);
                domain_points.push(ArtifactPoint {
                    artifact: data.artifact.clone(),
                    host_count: data.host_count,
                    first_seen: data.first_seen.to_rfc3339(),
                    last_seen: data.last_seen.to_rfc3339(),
                    total_occurrences: data.total_occurrences,
                    is_rare: data.is_rare,
                    prevalence_score: data.prevalence_score,
                });
            }
        }
    }

    let mut response = QueryArtifactsResponse {
        hash_points,
        domain_points,
        ip_points: Vec::new(),
        registered_domain_points: Vec::new(),
        src_ip_points: Vec::new(),
        web_src_ip_points: Vec::new(),
        process_points: Vec::new(),
        parent_child_points: Vec::new(),
        rarity_threshold,
        artifacts_truncated,
        product_state: Some(product_state),
    };
    redact_query_artifacts_response_for_tenant(&mut response, caller_tenant.as_deref()).await;
    Ok(Json(response))
}

/// Extract the root SearchExpr from a ParsedQuery, handling piped queries
/// For piped queries like `sourcetype=foo | sort _time`, this extracts just the search part
fn extract_search_expr(query: &ParsedQuery) -> Option<&SearchExpr> {
    match query {
        ParsedQuery::Search(expr) => Some(expr),
        ParsedQuery::Piped { source, .. } => extract_search_expr(source),
    }
}

/// Parse time_range value from JSON (can be string preset or object with start/end)
fn parse_time_range_value(value: &serde_json::Value) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    if let Some(preset) = value.as_str() {
        // Handle preset strings like "Last 24 hours", "Last 7 days"
        let now = Utc::now();
        let start = match preset {
            "Last 1 hour" => now - Duration::hours(1),
            "Last 4 hours" => now - Duration::hours(4),
            "Last 12 hours" => now - Duration::hours(12),
            "Last 24 hours" => now - Duration::hours(24),
            "Last 7 days" => now - Duration::days(7),
            "Last 30 days" => now - Duration::days(30),
            "Last 90 days" => now - Duration::days(90),
            _ => now - Duration::hours(24),
        };
        Some((start, now))
    } else if let Some(obj) = value.as_object() {
        // Handle object with start/end
        let start = obj
            .get("start")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))?;
        let end = obj
            .get("end")
            .and_then(|v| v.as_str())
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))?;
        Some((start, end))
    } else {
        None
    }
}

/// The kinds a rare / new list covers: one kind when the caller filtered by
/// type (empty for spool-only process types, which `CoverageReport::combined`
/// treats cleanly), every kind otherwise (coverage is reported over what is
/// listed).
fn list_kinds(artifact_type: Option<nanosiem_core::prevalence::ArtifactType>) -> Vec<ArtifactKind> {
    match artifact_type {
        Some(t) => ArtifactKind::try_of(t).into_iter().collect(),
        None => ArtifactKind::ALL.to_vec(),
    }
}

#[cfg(test)]
mod nan6140_threat_intel_tests {
    use super::append_threat_intel_hits;
    use nanosiem_core::enrichment::ioc::IocLookupResult;
    use nanosiem_core::prevalence::{ArtifactDetailResponse, ArtifactThreatIntelEntry, ArtifactType};

    fn hit(source: Option<&str>, threat: Option<&str>, found: bool) -> IocLookupResult {
        IocLookupResult {
            found,
            source_id: source.map(str::to_string),
            ioc_type: Some("ip".to_string()),
            threat_type: threat.map(str::to_string),
            malware: None,
            confidence_level: Some(90),
            first_seen_at: None,
            last_seen_at: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn feed_hits_become_verdicts_without_duplicating_row_intel() {
        let mut resp = ArtifactDetailResponse {
            artifact: "198.51.100.9".to_string(),
            artifact_type: ArtifactType::detect("198.51.100.9"),
            top_hosts: Vec::new(),
            top_users: Vec::new(),
            source_types: Vec::new(),
            processes: Vec::new(),
            top_file_names: Vec::new(),
            network: Vec::new(),
            geo: Vec::new(),
            threat_intel: vec![ArtifactThreatIntelEntry {
                source: "threatfox".to_string(),
                verdict: "botnet_cc".to_string(),
                score: None,
                details: None,
            }],
        };
        append_threat_intel_hits(
            &mut resp,
            vec![
                hit(Some("threatfox"), Some("botnet_cc"), true), // already surfaced from rows
                hit(Some("tor_exit_nodes"), None, true),
                hit(None, Some("scanner"), true),
                hit(Some("ignored"), Some("x"), false), // not found
            ],
        );
        let got: Vec<(&str, &str)> = resp
            .threat_intel
            .iter()
            .map(|e| (e.source.as_str(), e.verdict.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                ("threatfox", "botnet_cc"),
                ("tor_exit_nodes", "Known indicator"),
                ("enrichment", "scanner"),
            ]
        );
        assert_eq!(resp.threat_intel[1].score, Some(90.0));
    }
}
