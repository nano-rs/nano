// SPDX-License-Identifier: AGPL-3.0-or-later

//! NanoSIEM REST API Library
//!
//! This crate provides the REST API server for NanoSIEM including:
//! - Search endpoints (piped query, raw SQL, explain)
//! - Detection rule management endpoints
//! - Alert management endpoints
//! - Field metadata endpoints
//! - Saved search endpoints

pub mod config;
pub mod error;
pub mod git_sync;
pub mod handlers;
#[cfg(feature = "enterprise")]
pub mod license_admission;
pub mod metrics;
pub mod middleware;
pub mod openapi;
pub mod pipe_tap_relay;
pub mod routes;
// NAN-5798: debug-only Sentry test trigger (absent from release builds).
#[cfg(debug_assertions)]
pub mod sentry_test_trigger;
pub mod state;
pub mod storage_migration;
pub mod tenant_routes;
pub mod utils;

pub use config::ApiConfig;
pub use error::ApiError;
pub use metrics::AppMetrics;
pub use routes::create_router;
pub use state::AppState;

#[cfg(test)]
#[path = "../../nanosiem-search/src/findings_sql_fixture.rs"]
pub(crate) mod findings_sql_fixture;
