// SPDX-License-Identifier: AGPL-3.0-or-later

//! AI Detection Auto-Tuning Module
//!
//! Provides intelligent, automated optimization of detection rules through:
//! - Continuous baseline monitoring and anomaly detection
//! - AI-powered rule analysis and tuning proposals
//! - Validation testing against historical data
//! - Safe deployment with full audit trails and revert capabilities
//! - Rule versioning and change tracking
//!
//! # Open-core surface
//!
//! Per the open-core split (NAN-744), only the rule-version history
//! (`versions.rs`), tuning data types, and the base-rate scheduler /
//! threshold detector / metrics-collection runtime live in core. Phase 3.5
//! lifted the AI-driven runtime — `agent`, `orchestrator`, `hint_agent`,
//! `safety`, `ai_error` — to `nanosiem-enterprise::tuning`; the open-core
//! scheduler now consumes a `dyn TuningProposalGenerator` (defined in
//! `nanosiem-core::extensions::tuning_proposal_generator`) so it stays
//! decoupled from the enterprise concrete types.

#[cfg(feature = "enterprise")]
pub mod baseline;
#[cfg(feature = "enterprise")]
pub mod cache;

#[cfg(feature = "enterprise")]
mod field_patterns;
#[cfg(feature = "enterprise")]
pub mod metrics;
pub mod mode;
#[cfg(feature = "enterprise")]
pub mod notifications;
#[cfg(feature = "enterprise")]
pub mod rate_limiter;
#[cfg(feature = "enterprise")]
pub mod repository;
pub mod rollup;
#[cfg(feature = "enterprise")]
pub mod scheduler;
pub mod scope;
#[cfg(feature = "enterprise")]
pub mod silent_actions;
#[cfg(feature = "enterprise")]
pub mod test_engine;
#[cfg(feature = "enterprise")]
pub mod threshold;
pub mod types;
pub mod versions;

// Open-core surface: data types + version history + base-rate scheduler.
#[cfg(feature = "enterprise")]
pub use baseline::*;
#[cfg(feature = "enterprise")]
pub use cache::*;
#[cfg(feature = "enterprise")]
pub use metrics::*;
pub use mode::*;
#[cfg(feature = "enterprise")]
pub use notifications::*;
#[cfg(feature = "enterprise")]
pub use rate_limiter::*;
#[cfg(feature = "enterprise")]
pub use repository::*;
pub use rollup::*;
#[cfg(feature = "enterprise")]
pub use scheduler::*;
pub use scope::*;
#[cfg(feature = "enterprise")]
pub use silent_actions::*;
#[cfg(feature = "enterprise")]
pub use test_engine::*;
#[cfg(feature = "enterprise")]
pub use threshold::*;
pub use types::*;
pub use versions::*;
