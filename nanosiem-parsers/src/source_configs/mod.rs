// SPDX-License-Identifier: AGPL-3.0-or-later

//! Source Configurations service and Vector source generators (NAN-6171).
//!
//! Core DTOs and repository stay in [`nanosiem_core::source_configs`] and are
//! re-exported here.

pub(crate) mod azure_event_hubs;
pub(crate) mod creds_backend;
pub(crate) mod crowdstrike_fdr;
pub(crate) mod isolation;
pub(crate) mod k8s_secret;
pub(crate) mod point_forward;
pub mod service;

pub use nanosiem_core::source_configs::{
    repository, types, DeploymentResult, ListParams, MatchFieldPreset, MatchType, NewRoutingRule,
    NewSourceConfiguration, RoutingRule, SourceConfigDeployment, SourceConfigRepository,
    SourceConfigRepositoryError, SourceConfigType, SourceConfigTypeInfo, SourceConfiguration,
    SourceConfigurationWithRules, SourceDeployStatus, UpdateRoutingRule, UpdateSourceConfiguration,
};
pub use service::{
    CredentialRefresh, CredentialRefreshOutcome, SourceConfigService, SourceConfigServiceError,
};
