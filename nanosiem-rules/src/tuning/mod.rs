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
//! Per the open-core split (NAN-744), only the rule-version history and tuning
//! data types are in the open edition; the rest of this module needs the
//! `enterprise` feature. The AI runtime (`agent`, `orchestrator`, `hint_agent`,
//! `safety`, `ai_error`) lives in `nanosiem-enterprise::tuning`; the scheduler
//! here reaches it through a `dyn TuningProposalGenerator` (defined in
//! `nanosiem_core::extensions`), so it stays decoupled from the enterprise
//! concrete types.

#[cfg(feature = "enterprise")]
pub mod baseline;
#[cfg(feature = "enterprise")]
pub mod cache;
#[cfg(feature = "enterprise")]
mod field_patterns;
#[cfg(feature = "enterprise")]
pub mod metrics;
#[cfg(feature = "enterprise")]
pub mod notifications;
#[cfg(feature = "enterprise")]
pub mod rate_limiter;
#[cfg(feature = "enterprise")]
pub mod repository;
#[cfg(feature = "enterprise")]
pub mod scheduler;
#[cfg(feature = "enterprise")]
pub mod silent_actions;
#[cfg(feature = "enterprise")]
pub mod test_engine;
#[cfg(feature = "enterprise")]
pub mod threshold;

pub mod exception_leases;
pub mod rollup;
pub mod scope;
pub mod types;
pub mod versions;

// The deployment AI-tuning mode, which core settings read.
pub use nanosiem_core::tuning::*;
pub use exception_leases::*;
pub use rollup::*;
pub use scope::*;
pub use types::*;
pub use versions::*;

#[cfg(feature = "enterprise")]
pub use baseline::*;
#[cfg(feature = "enterprise")]
pub use cache::*;
#[cfg(feature = "enterprise")]
pub use metrics::*;
#[cfg(feature = "enterprise")]
pub use notifications::*;
#[cfg(feature = "enterprise")]
pub use rate_limiter::*;
#[cfg(feature = "enterprise")]
pub use repository::*;
#[cfg(feature = "enterprise")]
pub use scheduler::*;
#[cfg(feature = "enterprise")]
pub use silent_actions::*;
#[cfg(feature = "enterprise")]
pub use test_engine::*;
#[cfg(feature = "enterprise")]
pub use threshold::*;
