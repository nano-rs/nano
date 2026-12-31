// SPDX-License-Identifier: AGPL-3.0-or-later

//! Signed-in callers for handler tests (NAN-6308).

use nanosiem_core::auth::{ScopeSet, TokenClaims};
use uuid::Uuid;

use crate::middleware::AuthContext;

/// A session with these role names and permissions, denied these log sources.
pub(crate) fn caller(roles: &[&str], permissions: &[&str], denied: &[&str]) -> AuthContext {
    let owned = |items: &[&str]| items.iter().map(|s| s.to_string()).collect();
    let mut auth = AuthContext::from_jwt(TokenClaims {
        sid: None,
        iss: "test".into(),
        aud: "test".into(),
        sub: Uuid::now_v7(),
        roles: owned(roles),
        permissions: owned(permissions),
        exp: i64::MAX,
        iat: 0,
        jti: Uuid::now_v7(),
        purpose: "access".into(),
    });
    auth.denied_sources = ScopeSet::from_denied(denied.iter().map(|s| s.to_string()).collect());
    auth
}
