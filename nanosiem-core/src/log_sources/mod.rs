// SPDX-License-Identifier: AGPL-3.0-or-later

//! Log Sources module (core contracts, repositories, and helpers).
//!
//! `LogSourceService`, activation, and feed-lane setup live in
//! `nanosiem-parsers::log_sources` (NAN-6171).

pub mod add_feed_sessions;
pub mod cadence;
pub mod change_batch;
#[cfg(test)]
#[path = "cadence_tests.rs"]
mod cadence_tests;
pub mod connect;
pub mod deploy_jobs;
#[cfg(test)]
#[path = "connect_tests.rs"]
mod connect_tests;
#[cfg(test)]
#[path = "connect_removed_tests.rs"]
mod connect_removed_tests;
pub mod health_alerts;
pub mod health_series;
pub mod ingest_transport;
pub mod source_binding;
#[cfg(test)]
#[path = "health_series_tests.rs"]
mod health_series_tests;
pub mod repository;
mod tier_guard;
pub mod types;
pub mod version_repository;

pub use repository::{
    ForgedOcsfAttestation, LogSourceRepository, LogSourceRepositoryError,
    FORGED_VERSION_CHANGE_REASON,
};
pub use tier_guard::{data_source_cap, enforce_data_source_limit, DataSourceCap};
pub use types::*;
pub use version_repository::{DiscardOutcome, LogSourceVersionError, LogSourceVersionRepository};
