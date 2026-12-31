// SPDX-License-Identifier: AGPL-3.0-or-later

//! Tenant classification of every route this service serves (NAN-6308).

mod table;

use std::sync::LazyLock;

use axum::{
    extract::Request,
    middleware::Next,
    response::{IntoResponse, Response},
};
use nanosiem_api_lib::tenant_routes::{TenantRoutePolicy, TenantRoutes};

use crate::middleware::AuthContext;

const TABLES: &[&[TenantRoutes]] = &[
    table::TENANT_ROUTES,
    // Enclaves embed the search routes in this service.
    nanosiem_search::tenant_routes::TENANT_ROUTES,
    #[cfg(feature = "enterprise")]
    nanosiem_enterprise::handlers::tenant_routes::TENANT_ROUTES,
];

static POLICY: LazyLock<TenantRoutePolicy> = LazyLock::new(|| TenantRoutePolicy::new(TABLES));

/// Refuse a caller limited to one tenant on a route that is refused to it or
/// not classified.
pub async fn tenant_route_middleware(request: Request, next: Next) -> Response {
    let limited = request
        .extensions()
        .get::<AuthContext>()
        .is_some_and(AuthContext::is_limited_to_one_tenant);
    if limited {
        if let Err(refused) = POLICY.admit_request(&request) {
            return refused.into_response();
        }
    }
    next.run(request).await
}

#[cfg(test)]
mod tests;
