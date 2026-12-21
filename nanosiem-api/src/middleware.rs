// SPDX-License-Identifier: AGPL-3.0-or-later

//! API middleware
//!
//! Provides middleware for:
//! - Request logging
//! - Authentication and authorization
//! - Error handling
//! - Request ID propagation for distributed tracing
//! - Rate limiting for auth endpoints

pub mod audit_authz;
pub mod auth;
pub mod backup_mutation_fence;
pub mod demo_guard;
pub mod denied_source_audit;
pub mod ip_allowlist;
#[cfg(feature = "enterprise")]
pub mod license_guard;
pub mod logging;
#[cfg(feature = "enterprise")]
pub mod mssp_enclave_isolation;
pub mod query_class;
pub mod rate_limit;
pub mod sanitize_errors;
pub mod tier_guard;

pub use audit_authz::audit_authz_failures;
pub use auth::{
    auth_middleware, check_all_permissions, check_any_permission, check_permission,
    ensure_any_permission, ensure_interactive_session, ensure_permission, optional_auth_middleware,
    require_session_auth, require_session_or_self, AuthContext, AuthErrorResponse, AuthState,
};
pub use backup_mutation_fence::{backup_mutation_fence, BackupMutationFence};
pub use demo_guard::demo_guard;
pub use ip_allowlist::{ip_allowlist_middleware, IpAllowlistState};
#[cfg(feature = "enterprise")]
pub use license_guard::{license_guard, license_state_extension, licensed_surface_guard};
pub use logging::request_logging_layer;
#[cfg(feature = "enterprise")]
pub use mssp_enclave_isolation::mssp_enclave_isolation_middleware;
pub use nanosiem_api_lib::api_cache_control::api_default_cache_control;
pub use rate_limit::{
    dry_resolve_rate_limit_middleware, kafka_probe_rate_limit_middleware,
    login_rate_limit_middleware, marketplace_preview_rate_limit_middleware,
    password_reset_rate_limit_middleware, upload_rate_limit_middleware, RateLimitConfig,
    RateLimitState,
};
// NAN-5102: shared with nanosiem-search (one implementation, one fix).
pub use nanosiem_api_lib::request_id::{request_id_middleware, RequestId, REQUEST_ID_HEADER};
pub use sanitize_errors::sanitize_error_responses;
pub use tier_guard::api_write_guard;
