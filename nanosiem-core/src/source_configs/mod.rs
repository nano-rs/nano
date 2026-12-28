// SPDX-License-Identifier: AGPL-3.0-or-later

//! Source Configurations module (core DTOs and repository).
//!
//! `SourceConfigService` and Vector source generators live in
//! `nanosiem-parsers::source_configs` (NAN-6171).

pub mod repository;
pub mod types;

pub use repository::{SourceConfigRepository, SourceConfigRepositoryError};
pub use types::{
    // Deployment types
    DeploymentResult,
    ListParams,
    MatchFieldPreset,
    MatchType,
    NewRoutingRule,
    // Request types
    NewSourceConfiguration,
    RoutingRule,
    SourceConfigDeployment,
    SourceConfigType,
    SourceConfigTypeInfo,
    // Core types
    SourceConfiguration,
    SourceConfigurationWithRules,
    SourceDeployStatus,
    UpdateRoutingRule,
    UpdateSourceConfiguration,
};
