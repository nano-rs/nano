// SPDX-License-Identifier: AGPL-3.0-or-later

//! Log Sources service, activation, and feed-lane setup (NAN-6171).
//!
//! Core DTOs, repositories, cadence, connect, health series, ingest transport,
//! source binding, and tier guard stay in [`nanosiem_core::log_sources`] and
//! are re-exported here for callers.

pub mod activation;
pub mod connect;
pub mod feed_lane_setup;
pub mod service;

pub use nanosiem_core::log_sources::{
    add_feed_sessions, cadence, change_batch, data_source_cap, deploy_jobs,
    enforce_data_source_limit, health_alerts, health_series, ingest_transport, repository,
    source_binding, types, version_repository, DataSourceCap, DiscardOutcome,
    ForgedOcsfAttestation, LogSourceRepository, LogSourceRepositoryError, LogSourceVersionError,
    LogSourceVersionRepository, FORGED_VERSION_CHANGE_REASON,
};
pub use nanosiem_core::log_sources::types::*;
pub use service::ocsf_attestation::run_ocsf_samples;
pub use service::pipe::{pipe_route_key, pipe_route_keys, pipe_tap_component, MAX_PIPE_SAMPLES};
pub use service::{
    DeletedLogSource, LogSourceService, LogSourceServiceError, NanostorePipelineBatchLockGuard,
    NanostorePipelineLockGuard, OcsfGateInput, OcsfGateOutcome, OcsfPrecheck,
};
