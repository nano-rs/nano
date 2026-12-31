// SPDX-License-Identifier: AGPL-3.0-or-later

//! What each route of the search service does for a caller limited to one tenant
//! (NAN-6308). See [`nanosiem_api_lib::tenant_routes`]. A new route goes here
//! in the same change that registers it.

use std::sync::LazyLock;

use axum::{
    extract::Request,
    middleware::Next,
    response::{IntoResponse, Response},
};
use nanosiem_api_lib::tenant_routes::{TenantAccess::*, TenantRoutePolicy, TenantRoutes};

static POLICY: LazyLock<TenantRoutePolicy> =
    LazyLock::new(|| TenantRoutePolicy::new(&[TENANT_ROUTES]));

/// Refuse a caller limited to one tenant on a route that is refused to it or
/// not classified.
pub async fn tenant_route_middleware(request: Request, next: Next) -> Response {
    let limited = request
        .extensions()
        .get::<crate::AuthContext>()
        .is_some_and(crate::AuthContext::is_limited_to_one_tenant);
    if limited {
        if let Err(refused) = POLICY.admit_request(&request) {
            return refused.into_response();
        }
    }
    next.run(request).await
}

pub const TENANT_ROUTES: &[TenantRoutes] = &[
    TenantRoutes {
        access: Scoped,
        reason: "Reads events, or what is derived from them, through the caller's tenant.",
        routes: &[
            "POST /api/agentlane/npl",
            "GET /api/agentlane/schema",
            "POST /api/agentlane/sql",
            "GET /api/identity/resolve",
            "POST /api/search",
            "POST /api/search/asset-artifacts",
            "POST /api/search/asset-dossier",
            "POST /api/search/asset-events",
            "POST /api/search/asset-true-time-range",
            "POST /api/search/cloud-dossier",
            "POST /api/search/cloud-entity-pivot",
            "POST /api/search/cloud-events",
            "POST /api/search/cloud-overview",
            "POST /api/search/cloud-user-timeline",
            "POST /api/search/explain",
            "POST /api/search/field-inventory",
            "POST /api/search/field-stats",
            "POST /api/search/field-values",
            "GET /api/search/infra/hosts",
            "GET|POST /api/search/jobs",
            "GET|DELETE /api/search/jobs/{job_id}",
            "GET /api/search/jobs/{job_id}/results",
            "POST /api/search/log",
            "GET /api/search/metrics/names",
            "GET /api/search/metrics/tags",
            "POST /api/search/metrics/timeseries",
            "POST /api/search/prevalence-artifacts",
            "POST /api/search/retro",
            "GET /api/search/rum",
            "GET /api/search/services",
            "GET /api/search/services/{service}",
            "POST /api/search/sql",
            "POST /api/search/stream",
            "GET /api/search/trace/{trace_id}",
            "GET /api/search/traces",
            "POST /api/search/tree-page",
            "DELETE /api/search/{request_id}",
        ],
    },
    TenantRoutes {
        access: Scoped,
        reason: "Shared objects are shown only when their owner is in the caller's tenant.",
        routes: &[
            "GET|POST /api/search/saved",
            "GET /api/search/saved/mine",
            "GET /api/search/saved/shared",
            "GET|PUT|DELETE /api/search/saved/{id}",
            "POST /api/search/saved/{id}/share",
        ],
    },
    TenantRoutes {
        access: NotTenantData,
        reason: "Answers before sign-in or authenticates itself, and returns no tenant's data.",
        routes: &[
            "GET /health",
            "GET /livez",
            "GET /ready",
        ],
    },
    TenantRoutes {
        access: NotTenantData,
        reason: "A product catalog or reference list, the same on every deployment.",
        routes: &[
            "GET /api-docs/openapi.json",
            "GET /swagger-ui",
            "GET /swagger-ui/",
            "GET /swagger-ui/{*rest}",
        ],
    },
    TenantRoutes {
        access: NotTenantData,
        reason: "Works only on what the caller sends.",
        routes: &[
            "POST /api/search/sql-to-npl",
            "POST /api/search/sql-to-npl/batch",
        ],
    },
    TenantRoutes {
        access: Refused,
        reason: "Operates the whole deployment or reports on it.",
        routes: &[
            "GET /api/search/admin/jobs",
            "DELETE /api/search/admin/jobs/{job_id}",
            "GET /api/search/admin/stats",
        ],
    },
];
