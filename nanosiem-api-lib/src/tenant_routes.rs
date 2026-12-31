// SPDX-License-Identifier: AGPL-3.0-or-later

//! What each route does for a caller limited to one tenant (NAN-6308).
//!
//! Every route a service registers is listed in a table with one
//! [`TenantAccess`] and the reason. The service's middleware answers 403 for a
//! refused route, and for one that is not listed, before the handler runs. A
//! test enumerates the registered routes and fails on any that is missing, so a
//! new route cannot reach tenant callers without a decision.

use std::collections::HashMap;

use axum::extract::{MatchedPath, Request};

use crate::ApiError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantAccess {
    /// The handler limits what it reads and changes to the caller's tenant.
    Scoped,
    /// Always 403.
    Refused,
    /// Holds nothing that belongs to a tenant.
    NotTenantData,
    /// NOT isolated yet. Allowed only until the follow-up ticket filed from the
    /// NAN-6308 review gives these records a tenant. Add nothing here.
    KnownGap,
}

/// Routes that share a decision, as `"GET /api/x"` or `"GET|POST /api/x"`.
#[derive(Debug)]
pub struct TenantRoutes {
    pub access: TenantAccess,
    pub reason: &'static str,
    pub routes: &'static [&'static str],
}

impl TenantRoutes {
    /// `(method, path)` of every route in the group.
    pub fn entries(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        self.routes.iter().flat_map(|route| {
            let (methods, path) = route.split_once(' ').unwrap_or(("", route));
            methods.split('|').map(move |method| (method, path))
        })
    }
}

/// The lookup a service builds once from its tables.
#[derive(Debug, Default)]
pub struct TenantRoutePolicy(HashMap<&'static str, Vec<(&'static str, TenantAccess)>>);

impl TenantRoutePolicy {
    pub fn new(tables: &[&'static [TenantRoutes]]) -> Self {
        let mut by_path: HashMap<_, Vec<_>> = HashMap::new();
        for group in tables.iter().flat_map(|table| table.iter()) {
            for (method, path) in group.entries() {
                by_path.entry(path).or_default().push((method, group.access));
            }
        }
        Self(by_path)
    }

    /// The decision for a route, by its registered path. HEAD is served by the
    /// GET handler.
    pub fn access(&self, method: &str, path: &str) -> Option<TenantAccess> {
        let method = if method == "HEAD" { "GET" } else { method };
        self.0
            .get(path)?
            .iter()
            .find(|(listed, _)| *listed == method || *listed == "ANY")
            .map(|(_, access)| *access)
    }

    /// [`Self::admit`] for a routed request. A path that matched no route holds
    /// nothing, and stays a 404.
    pub fn admit_request(&self, request: &Request) -> Result<(), ApiError> {
        match request.extensions().get::<MatchedPath>() {
            Some(path) => self.admit(request.method().as_str(), path.as_str()),
            None => Ok(()),
        }
    }

    /// 403 when a caller limited to one tenant may not use the route.
    pub fn admit(&self, method: &str, path: &str) -> Result<(), ApiError> {
        match self.access(method, path) {
            Some(TenantAccess::Scoped | TenantAccess::NotTenantData | TenantAccess::KnownGap) => {
                Ok(())
            }
            Some(TenantAccess::Refused) | None => Err(ApiError::Forbidden(
                nanosiem_core::auth::ONE_TENANT_REFUSAL.to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &[TenantRoutes] = &[
        TenantRoutes {
            access: TenantAccess::Scoped,
            reason: "test",
            routes: &["GET|POST /api/rules"],
        },
        TenantRoutes {
            access: TenantAccess::Refused,
            reason: "test",
            routes: &["PUT /api/rules", "ANY /api/raw/{*rest}"],
        },
    ];

    #[test]
    fn refused_and_unlisted_routes_are_denied() {
        let policy = TenantRoutePolicy::new(&[TABLE]);
        for method in ["GET", "HEAD", "POST"] {
            assert!(policy.admit(method, "/api/rules").is_ok(), "{method}");
        }
        assert!(policy.admit("PUT", "/api/rules").is_err());
        assert!(policy.admit("DELETE", "/api/raw/{*rest}").is_err());
        assert!(policy.admit("GET", "/api/new").is_err(), "an unlisted route fails closed");
    }
}
