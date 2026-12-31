//! nanosiem-api-lib
//!
//! Shared library code used by both `nanosiem-api` (the open-core HTTP server
//! crate) and `nanosiem-enterprise` (the proprietary handler/service crate).
//!
//! ## Why this crate exists
//!
//! `nanosiem-api` already takes an optional cfg-gated dependency on
//! `nanosiem-enterprise`. To physically relocate enterprise-tier handler
//! modules out of the open-core source tree (NAN-751), `nanosiem-enterprise`
//! needs to import a small set of API-tier types (auth context, request
//! helpers, cookie builders). Adding a direct dependency
//! `nanosiem-enterprise -> nanosiem-api` would create a cycle, so the
//! shared types live here instead.
//!
//! Keep this crate intentionally thin — only the bits that genuinely cross
//! the open/enterprise boundary belong here. Anything that's only used by
//! nanosiem-api stays in nanosiem-api.

pub mod ai_request;
pub mod api_cache_control;
pub mod api_error;
pub mod audit_ext;
pub mod auth_context;
#[cfg(feature = "enterprise")]
mod case_error_impls;
#[cfg(feature = "enterprise")]
mod hunt_error_impls;
#[cfg(feature = "enterprise")]
mod soar_error_impls;
pub mod cookies;
pub mod grant_authz;
pub mod headers;
pub mod pagination;
pub mod panic_isolation;
pub mod request_id;
pub mod source_inventory;
pub mod sse;
pub mod tenant_routes;

pub use api_error::{
    error_chain, ApiError, ErrorDetail, ErrorResponse, ExpectedServerError, AI_NOT_CONFIGURED,
    BYO_AI_REQUIRED, BYO_AI_REQUIRED_MESSAGE,
};
pub use audit_ext::AuditExt;
pub use auth_context::{
    check_all_permissions, check_any_permission, check_permission, ensure_any_permission,
    ensure_interactive_session, ensure_not_demo_user, ensure_permission, require_session_auth,
    require_session_or_self, AuthContext, AuthErrorResponse,
};
// NAN-5483: the refresh cookie is only exported as a pair with its
// `nano_session` presence cookie; the bare builders stay crate-private.
pub use cookies::{
    append_clear_refresh_token_cookies, append_refresh_token_cookies, build_access_token_cookie,
    clear_access_token_cookie, extract_refresh_token_cookie, public_base_path,
    SESSION_PRESENCE_COOKIE,
};
pub use headers::{
    extract_client_ip, extract_client_ip_origin, extract_user_agent, ClientIp, ClientIpHeader,
};
pub use pagination::Pagination;
pub use source_inventory::{
    ensure_source_inventory_access, permits_source_inventory, SOURCE_INVENTORY_CAPS,
};
