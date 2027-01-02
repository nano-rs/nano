// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cloud overview endpoint — single aggregate for the redesigned `| cloud`
//! landing view (NAN-394).
//!
//! Returns org-wide header, accounts grid, risky principals, cross-account
//! timeline, anomaly feed (from `signals`), service health, and top sensitive
//! changes in a single round-trip. The frontend renders each section with a
//! loading / empty state, so partial failures degrade gracefully.

use axum::{extract::State, Json};
use nanosiem_core::auth::permissions;
use nanosiem_core::search::CloudOverview;
use nanosiem_core::TimeRangeInput;
use serde::Deserialize;
use std::time::Instant;

use crate::error::ErrorResponse;
use crate::{error::SearchError, metrics::record_search_query, SearchState};

/// Request for the cloud overview aggregate
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CloudOverviewRequest {
    /// Optional provider filter ("aws", "gcp", "azure") — omit for all
    #[serde(default)]
    pub provider: Option<String>,
    /// Optional account scope (AWS account id or GCP project id) — omit for all
    #[serde(default)]
    pub account: Option<String>,
    /// Optional base nPL search filter (before `| cloud`, e.g. `metadata.log_source="mizan_cloud"`)
    #[serde(default)]
    pub query: Option<String>,
    /// Time window the aggregates are evaluated against
    pub time_range: TimeRangeInput,
    /// NAN-3077: one card group, loaded independently after a fast first
    /// paint: `page` (header + provider mix), `identities`, `services`,
    /// `changes` or `denied`. Omitted (or `full`): the whole overview.
    #[serde(default)]
    pub fetch: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/search/cloud-overview",
    tag = "search",
    request_body = CloudOverviewRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Cloud overview aggregates", body = CloudOverview),
        (status = 400, description = "Query error", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Missing search:execute permission"),
    )
)]
pub async fn get_cloud_overview(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    Json(request): Json<CloudOverviewRequest>,
) -> Result<(axum::http::HeaderMap, Json<CloudOverview>), SearchError> {
    // NAN-1801: this endpoint was bearer-only — it runs many hand-built
    // ClickHouse aggregates over logs/signals, so gate it like every other
    // search surface (mirrors /api/search/retro).
    if !auth.claims.has_permission(permissions::SEARCH_EXECUTE) {
        return Err(SearchError::Forbidden(
            "Cloud overview queries require the search:execute permission".to_string(),
        ));
    }

    // NAN-1801: compose the effective deny-set (per-user source scope ∪ audit
    // gate) ONCE, before the cache lookup — it changes the executed SQL, so it
    // is part of result identity and MUST be folded into the cache key.
    let scope = super::search::effective_scope(&auth);
    let caller_tenant = auth.explicit_tenant_id();
    let fetch = request.fetch.as_deref().unwrap_or("full");
    if fetch != "full" && !nanosiem_core::search::service::cloud_overview::CLOUD_OVERVIEW_SECTIONS.contains(&fetch) {
        return Err(SearchError::BadRequest("Unknown Cloud overview fetch section".into()));
    }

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

    // NAN-1593 / NAN-6524: the cloud overview landing aggregate fires on every
    // load / shared-link follow and runs many parallel aggregates — cache it
    // through the same Valkey layer. Keyed on the tenant, provider / account
    // scope, normalized base query, time range, fetch section, and caller's
    // effective source scope.
    let cache_key = cloud_overview_cache_key(
        caller_tenant.as_deref(),
        effective_provider.as_deref(),
        effective_account.as_deref(),
        normalized_query.as_deref(),
        &request.time_range,
        fetch,
        &scope,
    );
    if !bypass {
        if let Some(cache) = state.result_cache.as_ref() {
            if let Some(mut cached) = cache
                .get_cached::<CloudOverview>(&cache_key)
                .await
                .filter(should_cache_cloud_overview)
            {
                crate::redact_gdpr_serde_for_tenant(&mut cached, caller_tenant.as_deref()).await;
                record_search_query("cloud_overview_cached", 0.0, true);
                let age = cache.age_secs(&cache_key).await;
                return Ok((crate::cache::cache_status_headers(true, age), Json(cached)));
            }
        }
    }

    let start = Instant::now();

    if let Some(ref nano) = state.nano_ocsf {
        let result = nano
            .cloud_overview_section_for_tenant(
                (fetch != "full").then_some(fetch),
                effective_provider.as_deref(),
                effective_account.as_deref(),
                normalized_query.as_deref(),
                &request.time_range,
                &scope,
                caller_tenant.as_deref(),
            )
            .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("cloud_overview_nano_ocsf", duration_ms, result.is_ok());
        let mut response = result?;
        crate::redact_gdpr_serde_for_tenant(&mut response, caller_tenant.as_deref()).await;
        if should_cache_cloud_overview(&response) {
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
        .query_cloud_overview_section(
            (fetch != "full").then_some(fetch),
            effective_provider.as_deref(),
            effective_account.as_deref(),
            normalized_query.as_deref(),
            &time_range,
            &scope,
        )
        .await;

    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
    record_search_query("cloud_overview", duration_ms, result.is_ok());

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
            tracing::error!(error = ?e, "Cloud overview query failed");
            SearchError::QueryError("Failed to fetch cloud overview".to_string())
        }
    })?;
    crate::redact_gdpr_serde_for_tenant(&mut response, caller_tenant.as_deref()).await;

    if should_cache_cloud_overview(&response) {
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

pub(crate) fn cloud_overview_cache_key(
    caller_tenant: Option<&str>,
    provider: Option<&str>,
    account: Option<&str>,
    normalized_query: Option<&str>,
    time_range: &TimeRangeInput,
    fetch: &str,
    scope: &nanosiem_core::auth::ScopeSet,
) -> String {
    crate::cache::SearchResultCache::companion_key(
        "coverview",
        &[
            caller_tenant.unwrap_or("").as_bytes(),
            provider.unwrap_or("").as_bytes(),
            account.unwrap_or("").as_bytes(),
            normalized_query.unwrap_or("").as_bytes(),
            time_range.start.timestamp_micros().to_string().as_bytes(),
            time_range.end.timestamp_micros().to_string().as_bytes(),
            fetch.as_bytes(),
        ],
        scope,
    )
}

/// Never cache an empty cloud overview (or section with zero observed activity).
pub(crate) fn should_cache_cloud_overview(resp: &CloudOverview) -> bool {
    resp.header.events_total > 0
        || !resp.header.providers.is_empty()
        || !resp.accounts.is_empty()
        || !resp.risky_principals.is_empty()
        || !resp.anomalies.is_empty()
        || !resp.service_health.is_empty()
        || !resp.changes.is_empty()
        || !resp.timeline.points.is_empty()
}

#[cfg(test)]
mod cloud_overview_cache_guard_tests {
    use super::{cloud_overview_cache_key, should_cache_cloud_overview};
    use chrono::{Duration, Utc};
    use nanosiem_core::auth::ScopeSet;
    use nanosiem_core::search::CloudOverview;
    use nanosiem_core::TimeRangeInput;

    #[test]
    fn skips_empty_cloud_overview() {
        let empty = CloudOverview::default();
        assert!(!should_cache_cloud_overview(&empty));

        let mut populated = CloudOverview::default();
        populated.header.events_total = 42;
        assert!(should_cache_cloud_overview(&populated));
    }

    #[test]
    fn cache_key_varies_with_normalized_base_query() {
        let now = Utc::now();
        let tr = TimeRangeInput::new(now - Duration::hours(24), now);
        let scope = ScopeSet::unrestricted();
        let k_all = cloud_overview_cache_key(None, None, None, None, &tr, "full", &scope);
        let k_mizan = cloud_overview_cache_key(
            None,
            None,
            None,
            Some(r#"metadata.log_source="mizan_cloud""#),
            &tr,
            "full",
            &scope,
        );
        let k_acct = cloud_overview_cache_key(
            None,
            None,
            Some("sub-1"),
            Some(r#"metadata.log_source="mizan_cloud""#),
            &tr,
            "full",
            &scope,
        );
        assert_ne!(k_all, k_mizan);
        assert_ne!(k_mizan, k_acct);
    }
}
