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
            {
                crate::redact_gdpr_serde_for_tenant(&mut cached, caller_tenant.as_deref()).await;
                record_search_query("retro_cached", 0.0, true);
                let age = cache.age_secs(&cache_key).await;
                return Ok((cache_status_headers(true, age), Json(cached)));
            }
        }
    }

    let start = Instant::now();
    if let Some(ref nano) = state.nano_ocsf {
        let result = nano
            .retro_view_for_tenant(&request, &scope, caller_tenant.as_deref())
            .await;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        record_search_query("retro_nano_ocsf", duration_ms, result.is_ok());
        let mut response = result?;
        crate::redact_gdpr_serde_for_tenant(&mut response, caller_tenant.as_deref()).await;
        if let (Some(cache), Some(Some(ttl_secs))) = (state.result_cache.as_ref(), nano_cache_ttl) {
            let cache = cache.clone();
            let resp = response.clone();
            tokio::spawn(async move {
                cache.set_cached_with_ttl(&cache_key, &resp, ttl_secs).await;
            });
        }
        return Ok((cache_status_headers(false, None), Json(response)));
    }
    let result = state.search.build_retro_view(request.clone(), &scope).await;
    let duration_ms = start.elapsed().as_secs_f64() * 1000.0;

    record_search_query("retro", duration_ms, result.is_ok());

    let mut response = result?;
    crate::redact_gdpr_serde_for_tenant(&mut response, caller_tenant.as_deref()).await;
    if let Some(cache) = state.result_cache.as_ref() {
        let cache = cache.clone();
        let resp = response.clone();
        tokio::spawn(async move {
            cache.set_cached(&cache_key, &resp).await;
        });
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
