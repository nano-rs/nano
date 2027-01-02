// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cloud principal dossier endpoint — single aggregate for `| cloud principal=X`
//! (NAN-395). Returns identity + risk + facets + assume-role chain + timeline
//! + regions + top actions + top resources + auth posture + error rate +
//! event stream in a single round-trip. Structurally analogous to
//! `/api/search/asset-dossier`.

use axum::{extract::State, Json};
use nanosiem_core::auth::permissions;
use nanosiem_core::search::CloudDossier;
use nanosiem_core::TimeRangeInput;
use serde::Deserialize;
use std::time::Instant;

use crate::error::ErrorResponse;
use crate::{error::SearchError, metrics::record_search_query, SearchState};

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CloudDossierRequest {
    /// IAM principal id (user / role / service account)
    pub principal: String,
    /// Optional account scope (AWS account id / GCP project id)
    #[serde(default)]
    pub account: Option<String>,
    /// Optional provider scope ("aws", "gcp", "azure")
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional base nPL search filter (before `| cloud`, e.g. `metadata.log_source="mizan_cloud"`)
    #[serde(default)]
    pub query: Option<String>,
    /// Optional facet filters — applied to every subquery so all sections
    /// narrow in lockstep when the user toggles a facet chip in the UI.
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub accounts: Vec<String>,
    #[serde(default)]
    pub resource_types: Vec<String>,
    #[serde(default)]
    pub change_types: Vec<String>,
    /// Time window the aggregates are evaluated against
    pub time_range: TimeRangeInput,
}

#[utoipa::path(
    post,
    path = "/api/search/cloud-dossier",
    tag = "search",
    request_body = CloudDossierRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Cloud principal dossier aggregates", body = CloudDossier),
        (status = 400, description = "Query error", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing search:execute permission"),
    )
)]
pub async fn get_cloud_dossier(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    Json(request): Json<CloudDossierRequest>,
) -> Result<(axum::http::HeaderMap, Json<CloudDossier>), SearchError> {
    // NAN-1801: this endpoint was bearer-only — it runs many hand-built
    // ClickHouse aggregates over logs, so gate it like every other search
    // surface (mirrors /api/search/retro).
    if !auth.claims.has_permission(permissions::SEARCH_EXECUTE) {
        return Err(SearchError::Forbidden(
            "Cloud dossier queries require the search:execute permission".to_string(),
        ));
    }

    // NAN-1801: compose the effective deny-set (per-user source scope ∪ audit
    // gate) ONCE, before the cache lookup — it changes the executed SQL, so it
    // is part of result identity and MUST be folded into the cache key.
    let scope = super::search::effective_scope(&auth);
    let caller_tenant = auth.explicit_tenant_id();

    let (stage_provider, stage_account) =
        nanosiem_core::search::service::cloud_overview::extract_cloud_stage_scope(
            request.query.as_deref(),
        );
    let effective_provider = request
        .provider
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(stage_provider);
    let effective_account = request
        .account
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(stage_account);
    let normalized_query =
        nanosiem_core::search::service::cloud_overview::normalize_cloud_base_query(
            request.query.as_deref(),
        );

    // NAN-1593 / NAN-6524: the cloud principal dossier fires on every load /
    // shared-link follow and runs many parallel aggregates — cache it through
    // the same Valkey layer. Every narrowing facet vec, normalized base query,
    // and tenant is folded into the key.
    let cache_key = crate::cache::SearchResultCache::companion_key(
        "cdossier",
        &[
            caller_tenant.as_deref().unwrap_or("").as_bytes(),
            request.principal.as_bytes(),
            effective_account.as_deref().unwrap_or("").as_bytes(),
            effective_provider.as_deref().unwrap_or("").as_bytes(),
            normalized_query.as_deref().unwrap_or("").as_bytes(),
            request.time_range.start.timestamp_micros().to_string().as_bytes(),
            request.time_range.end.timestamp_micros().to_string().as_bytes(),
            serde_json::to_string(&request.services)
                .unwrap_or_default()
                .as_bytes(),
            serde_json::to_string(&request.regions)
                .unwrap_or_default()
                .as_bytes(),
            serde_json::to_string(&request.accounts)
                .unwrap_or_default()
                .as_bytes(),
            serde_json::to_string(&request.resource_types)
                .unwrap_or_default()
                .as_bytes(),
            serde_json::to_string(&request.change_types)
                .unwrap_or_default()
                .as_bytes(),
        ],
        &scope,
    );
    if !bypass {
        if let Some(cache) = state.result_cache.as_ref() {
            if let Some(mut cached) = cache
                .get_cached::<CloudDossier>(&cache_key)
                .await
                .filter(should_cache_cloud_dossier)
            {
                crate::redact_gdpr_serde_for_tenant(&mut cached, caller_tenant.as_deref()).await;
                record_search_query("cloud_dossier_cached", 0.0, true);
                let age = cache.age_secs(&cache_key).await;
                return Ok((crate::cache::cache_status_headers(true, age), Json(cached)));
            }
        }
    }

    let start = Instant::now();

    if let Some(ref nano) = state.nano_ocsf {
        let facets = nanosiem_core::search::CloudDossierFacetFilters {
            services: request.services,
            regions: request.regions,
            accounts: request.accounts,
            resource_types: request.resource_types,
            change_types: request.change_types,
        };
        let result = nano
            .cloud_dossier_for_tenant(
                &request.principal,
                effective_account.as_deref(),
                effective_provider.as_deref(),
                normalized_query.as_deref(),
                &facets,
                &request.time_range,
                &scope,
                caller_tenant.as_deref(),
            )
            .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("cloud_dossier_nano_ocsf", duration_ms, result.is_ok());
        let mut response = result?;
        crate::redact_gdpr_serde_for_tenant(&mut response, caller_tenant.as_deref()).await;
        if should_cache_cloud_dossier(&response) {
            if let Some(cache) = state.result_cache.as_ref() {
                let cache = cache.clone();
                let resp = response.clone();
                let ttl_secs = super::search::nano_search_cache_ttl_secs(
                    request.time_range.end,
                    chrono::Utc::now(),
                );
                tokio::spawn(async move {
                    cache.set_cached_with_ttl(&cache_key, &resp, ttl_secs).await;
                });
            }
        }
        return Ok((crate::cache::cache_status_headers(false, None), Json(response)));
    }

    let time_range =
        nanosiem_core::query::TimeRange::new(request.time_range.start, request.time_range.end);

    let result = state
        .search
        .query_cloud_dossier(
            &request.principal,
            effective_account.as_deref(),
            effective_provider.as_deref(),
            normalized_query.as_deref(),
            &nanosiem_core::search::CloudDossierFacetFilters {
                services: request.services,
                regions: request.regions,
                accounts: request.accounts,
                resource_types: request.resource_types,
                change_types: request.change_types,
            },
            &time_range,
            &scope,
        )
        .await;

    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    record_search_query("cloud_dossier", duration_ms, result.is_ok());

    let mut response = result.map_err(|e| match e {
        // NAN-3282 / NAN-6524: preserve memory-bound (413/503), authz (403), and
        // query-validation (400) errors instead of collapsing them to generic QueryError.
        e @ (nanosiem_core::SearchError::ViewTooLarge { .. }
        | nanosiem_core::SearchError::ViewMemoryBusy { .. }
        | nanosiem_core::SearchError::Forbidden(_)
        | nanosiem_core::SearchError::ParseError(_)
        | nanosiem_core::SearchError::StructuredParseError { .. }
        | nanosiem_core::SearchError::FieldNotFound { .. }
        | nanosiem_core::SearchError::SqlValidationError(_)) => SearchError::from(e),
        e => {
            tracing::error!(error = ?e, "Cloud dossier query failed");
            SearchError::QueryError("Failed to fetch cloud dossier".to_string())
        }
    })?;
    crate::redact_gdpr_serde_for_tenant(&mut response, caller_tenant.as_deref()).await;

    if should_cache_cloud_dossier(&response) {
        if let Some(cache) = state.result_cache.as_ref() {
            let cache = cache.clone();
            let resp = response.clone();
            tokio::spawn(async move {
                cache.set_cached(&cache_key, &resp).await;
            });
        }
    }

    Ok((crate::cache::cache_status_headers(false, None), Json(response)))
}

/// Never cache an empty cloud principal dossier (zero observed activity).
pub(crate) fn should_cache_cloud_dossier(resp: &CloudDossier) -> bool {
    resp.identity.first_seen.is_some()
        || resp.identity.last_seen.is_some()
        || !resp.stream.is_empty()
        || !resp.top_actions.is_empty()
        || !resp.top_resources.is_empty()
        || !resp.regions.is_empty()
        || !resp.timeline.points.is_empty()
}

#[cfg(test)]
mod cloud_dossier_cache_guard_tests {
    use super::should_cache_cloud_dossier;
    use nanosiem_core::search::CloudDossier;

    #[test]
    fn skips_empty_cloud_dossier() {
        let empty = CloudDossier::default();
        assert!(!should_cache_cloud_dossier(&empty));

        let mut populated = CloudDossier::default();
        populated.identity.first_seen = Some("2026-12-20T00:00:00Z".to_string());
        assert!(should_cache_cloud_dossier(&populated));
    }
}
