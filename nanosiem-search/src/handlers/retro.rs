// SPDX-License-Identifier: AGPL-3.0-or-later

//! IOC retro-hunt companion endpoint (NAN-1580).
//!
//! The initial `/api/search` response for a `ioc=… | retro` query returns a
//! lightweight marker (via the command-page short-circuit) carrying the parsed
//! retro request. The frontend then calls this endpoint to fetch the heavy
//! rollup — summary / list / pivot — shaped by [`RetroResponse`].

use axum::{Json, extract::State};
use nanosiem_core::{auth::permissions, search::RetroRequest};
use std::time::Instant;

use crate::error::ErrorResponse;
use crate::{SearchState, error::SearchError, metrics::record_search_query};

/// Run an IOC retro-hunt rollup
///
/// POST /api/search/retro
///
/// Companion to the `/api/search` retro marker: given the parsed nPL retro
/// query (`ioc=… | retro [by asset|user]`), computes the environment-wide
/// footprint rollup. The submode (summary / list / pivot) and axis are derived
/// from the query; pagination + sort apply to the list/pivot rollups.
#[utoipa::path(
    post,
    path = "/api/search/retro",
    tag = "search",
    request_body = RetroRequest,
    security(("bearer_auth" = []), ("api_key" = [])),
    responses(
        (status = 200, description = "Retro-hunt rollup (summary, list, or pivot)", body = nanosiem_core::search::RetroResponse),
        (status = 400, description = "Invalid retro query", body = ErrorResponse),
        (status = 401, description = "Unauthorized"),
    )
)]
pub async fn retro(
    State(state): State<SearchState>,
    axum::extract::Extension(auth): axum::extract::Extension<crate::AuthContext>,
    crate::cache::CacheBypass(bypass): crate::cache::CacheBypass,
    Json(request): Json<RetroRequest>,
) -> Result<(axum::http::HeaderMap, Json<nanosiem_core::search::RetroResponse>), SearchError> {
    use crate::cache::cache_status_headers;
    if !auth.claims.has_permission(permissions::SEARCH_EXECUTE) {
        return Err(SearchError::Forbidden(
            "Retro-hunt queries require the search:execute permission".to_string(),
        ));
    }

    super::search::enforce_ai_query_policy(&state, &request.query, "retro").await?;

    // NAN-1801: compose the caller's effective source scope (per-user deny-set
    // ∪ audit gate) ONCE. The retro rollup is hand-built SQL over the logs
    // table that bypasses the nPL search path — the P1 injector never sees
    // these queries — so the scope is threaded into the service (every logs
    // scan ANDs the deny predicate) AND folded into the cache key below (a
    // scoped viewer must never read an unrestricted viewer's cached rollup,
    // and vice versa).
    let scope = super::search::effective_scope(&auth);
    let caller_tenant = auth.explicit_tenant_id();

    // NAN-1593: dedupe page refreshes / shared-link follows through the same
    // Valkey cache regular search uses. Without this, every load re-ran the
    // full environment-wide rollup (multi-second UNION scans + host denominator).
    // NAN-1595: skip the read on an explicit refresh (CacheBypass), and stamp
    // x-nano-cache hit/age so the UI can show "cached Ns ago · refresh".
    let cache_key = retro_cache_key(&request, &scope, caller_tenant.as_deref());
    let nano_cache_ttl = state.nano_ocsf.is_some().then(|| {
        super::search::nano_companion_cache_ttl_secs(
            &request.query,
            request.time_range.end,
            chrono::Utc::now(),
        )
    });
    let read_cache = !bypass && nano_cache_ttl.map_or(true, |ttl| ttl.is_some());
    if read_cache {
        if let Some(cache) = state.result_cache.as_ref() {
            if let Some(mut cached) = cache
                .get_cached::<nanosiem_core::search::RetroResponse>(&cache_key)
                .await
                .filter(should_cache_retro_response)
            {
                crate::redact_gdpr_serde_for_tenant(&mut cached, caller_tenant.as_deref()).await;
                record_search_query("retro_cached", 0.0, true);
                let age = cache.age_secs(&cache_key).await;
                return Ok((cache_status_headers(true, age), Json(cached)));
            }
        }
    }

    let agent_permit =
        super::search::acquire_agent_companion_permit(&state, &auth, "agent-retro").await?;
    let start = Instant::now();
    if let Some(ref nano) = state.nano_ocsf {
        let result = if auth.agent_credential {
            // Same pool as `/api/search`: per-key rate limit, concurrency, timeout and row cap.
            let mut request = request.clone();
            let max_rows = state.agentlane.quota().max_rows;
            request.limit = Some(request.limit.unwrap_or(max_rows).clamp(1, max_rows));
            let (scope, tenant) = (scope.clone(), caller_tenant.clone());
            super::search::run_with_agent_class_if_needed(
                &auth,
                state.agentlane.run_within_limits(
                    &auth.credential_principal_id().to_string(),
                    agent_permit,
                    |cancel| {
                        let nano =
                            nano.for_search_lane_and_cancel(nano.default_search_lane(), Some(cancel));
                        async move {
                            nano.retro_view_for_tenant(&request, &scope, tenant.as_deref()).await
                        }
                    },
                ),
            )
            .await
        } else {
            nano.retro_view_for_tenant(&request, &scope, caller_tenant.as_deref()).await
        };
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("retro_nano_ocsf", duration_ms, result.is_ok());
        let mut response = result?;
        crate::redact_gdpr_serde_for_tenant(&mut response, caller_tenant.as_deref()).await;
        if should_cache_retro_response(&response) {
            if let (Some(cache), Some(Some(ttl_secs))) =
                (state.result_cache.as_ref(), nano_cache_ttl)
            {
                let cache = cache.clone();
                let resp = response.clone();
                tokio::spawn(async move {
                    cache.set_cached_with_ttl(&cache_key, &resp, ttl_secs).await;
                });
            }
        }
        return Ok((cache_status_headers(false, None), Json(response)));
    }
    let result = state.search.build_retro_view(request.clone(), &scope).await;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    record_search_query("retro", duration_ms, result.is_ok());

    let mut response = result?;
    crate::redact_gdpr_serde_for_tenant(&mut response, caller_tenant.as_deref()).await;
    if should_cache_retro_response(&response) {
        if let Some(cache) = state.result_cache.as_ref() {
            let cache = cache.clone();
            let resp = response.clone();
            tokio::spawn(async move {
                cache.set_cached(&cache_key, &resp).await;
            });
        }
    }

    Ok((cache_status_headers(false, None), Json(response)))
}

/// Deterministic cache key for a retro request. Excludes nothing that changes
/// the rollup; pagination (`offset`/`limit`) and `sort` shape list/pivot pages.
/// The viewer's effective `ScopeSet` and tenant are folded in (NAN-1801) —
/// the scope changes the executed scan, so it is part of result identity.
fn retro_cache_key(
    request: &RetroRequest,
    scope: &nanosiem_core::auth::ScopeSet,
    tenant_id: Option<&str>,
) -> String {
    crate::cache::SearchResultCache::companion_key(
        "retro",
        &[
            tenant_id.unwrap_or("").as_bytes(),
            request.query.as_bytes(),
            request.time_range.start.timestamp_micros().to_string().as_bytes(),
            request.time_range.end.timestamp_micros().to_string().as_bytes(),
            request.axis.as_bytes(),
            request.offset.unwrap_or(0).to_string().as_bytes(),
            request.limit.unwrap_or(0).to_string().as_bytes(),
            request.sort.as_deref().unwrap_or("").as_bytes(),
        ],
        scope,
    )
}

/// Never cache empty ("0 hits") or partial/degraded retro-hunt rollups in Valkey.
pub(crate) fn should_cache_retro_response(resp: &nanosiem_core::search::RetroResponse) -> bool {
    if resp.partial == Some(true)
        || resp.rows_truncated == Some(true)
        || resp.indicators_truncated == Some(true)
        || crate::cache::response_has_uncacheable_warnings(resp.warnings.as_deref())
    {
        return false;
    }
    match resp.submode.as_str() {
        "summary" => resp.indicator.as_ref().is_some_and(|i| i.hits > 0),
        // `total_indicators` counts indicators *searched*, not matched hits —
        // require at least one hit row so a 500-IOC hunt with 0 hits is never cached.
        "list" => resp
            .rows
            .as_ref()
            .is_some_and(|r| r.iter().any(|row| row.hits > 0)),
        "pivot" => resp.pivot_rows.as_ref().is_some_and(|r| !r.is_empty()),
        _ => {
            resp.indicator.as_ref().is_some_and(|i| i.hits > 0)
                || resp
                    .rows
                    .as_ref()
                    .is_some_and(|r| r.iter().any(|row| row.hits > 0))
                || resp.pivot_rows.as_ref().is_some_and(|r| !r.is_empty())
        }
    }
}

#[cfg(test)]
mod retro_cache_guard_tests {
    use super::should_cache_retro_response;
    use nanosiem_core::search::{
        QueryWarningOutput, RetroIndicatorSummary, RetroListRow, RetroPivotRow, RetroResponse,
    };

    fn base_summary(hits: u64) -> RetroResponse {
        RetroResponse {
            submode: "summary".to_string(),
            axis: "indicator".to_string(),
            total_hosts: 10,
            generated_sql: None,
            indicator: Some(RetroIndicatorSummary {
                value: "1.2.3.4".to_string(),
                indicator_type: "ip".to_string(),
                source: "query".to_string(),
                campaign: None,
                confidence: 0,
                hits,
                first_seen: None,
                last_seen: None,
                matched_fields: vec![],
                distinct_hosts: if hits > 0 { 1 } else { 0 },
                total_hosts: 10,
                verdict: "rare".to_string(),
                top_entities: vec![],
            }),
            total_indicators: None,
            rows: None,
            no_hits: None,
            no_hits_total: None,
            pivot_rows: None,
            offset: None,
            limit: None,
            has_more: None,
            indicators_truncated: None,
            rows_truncated: None,
            partial: None,
            warnings: None,
            deep_scan: None,
        }
    }

    #[test]
    fn skips_empty_and_degraded_retro_responses() {
        assert!(!should_cache_retro_response(&base_summary(0)));
        assert!(should_cache_retro_response(&base_summary(3)));

        let mut partial = base_summary(3);
        partial.partial = Some(true);
        assert!(!should_cache_retro_response(&partial));

        let mut truncated = base_summary(3);
        truncated.rows_truncated = Some(true);
        assert!(!should_cache_retro_response(&truncated));

        let mut ind_trunc = base_summary(3);
        ind_trunc.indicators_truncated = Some(true);
        assert!(!should_cache_retro_response(&ind_trunc));

        let mut degraded_warn = base_summary(3);
        degraded_warn.warnings = Some(vec![QueryWarningOutput {
            code: "RETRO_INDICATOR_SOURCE_UNAVAILABLE".to_string(),
            severity: "warning".to_string(),
            message: "feed unavailable".to_string(),
            suggestion: None,
            impact: None,
        }]);
        assert!(!should_cache_retro_response(&degraded_warn));

        let mut list_empty = base_summary(0);
        list_empty.submode = "list".to_string();
        list_empty.indicator = None;
        list_empty.rows = Some(vec![]);
        list_empty.total_indicators = Some(0);
        assert!(!should_cache_retro_response(&list_empty));

        // On ClickHouse, `total_indicators` is the number of IOCs searched, not hits.
        // A 500-indicator hunt with zero hits (`rows: []`) must NOT be cached.
        let mut list_500_searched_zero_hits = list_empty.clone();
        list_500_searched_zero_hits.total_indicators = Some(500);
        assert!(!should_cache_retro_response(&list_500_searched_zero_hits));

        let mut list_zero_hit_row = list_500_searched_zero_hits.clone();
        list_zero_hit_row.rows = Some(vec![RetroListRow {
            value: "benign.test".to_string(),
            indicator_type: "domain".to_string(),
            hits: 0,
            hosts: 0,
            total_hosts: 10,
            first_seen: None,
            last_seen: None,
            field: "query.hostname".to_string(),
            verdict: "rare".to_string(),
        }]);
        assert!(!should_cache_retro_response(&list_zero_hit_row));

        let mut list_hit = list_empty.clone();
        list_hit.rows = Some(vec![RetroListRow {
            value: "evil.test".to_string(),
            indicator_type: "domain".to_string(),
            hits: 1,
            hosts: 1,
            total_hosts: 10,
            first_seen: None,
            last_seen: None,
            field: "query.hostname".to_string(),
            verdict: "rare".to_string(),
        }]);
        list_hit.total_indicators = Some(500);
        assert!(should_cache_retro_response(&list_hit));

        let mut pivot_empty = base_summary(0);
        pivot_empty.submode = "pivot".to_string();
        pivot_empty.indicator = None;
        pivot_empty.pivot_rows = Some(vec![]);
        assert!(!should_cache_retro_response(&pivot_empty));

        let mut pivot_hit = pivot_empty.clone();
        pivot_hit.pivot_rows = Some(vec![RetroPivotRow {
            id: "host-1".to_string(),
            name: "host-1".to_string(),
            sub: None,
            iocs: 1,
            indicators: vec!["1.2.3.4".to_string()],
            first_seen: None,
            last_seen: None,
            worst_verdict: "rare".to_string(),
        }]);
        assert!(should_cache_retro_response(&pivot_hit));
    }
}
