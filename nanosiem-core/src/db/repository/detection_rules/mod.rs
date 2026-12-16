// SPDX-License-Identifier: AGPL-3.0-or-later

//! Detection rule repository for CRUD operations
//!
//! Submodules organized by concern:
//! - `types`: Error types, helper structs, and repository definition
//! - `crud`: Create, read, update, delete operations
//! - `listing`: Query methods for listing/filtering rules
//! - `lifecycle`: Mode transition methods (promote, demote, pause, resume)
//! - `stats`: Execution stats and daily statistics
//! - `auto_tuning`: Auto-tuning configuration and eligibility
//! - `scheduling`: Distributed scheduler claim/release operations
//! - `case_permissions`: Case visibility and group association management

mod auto_tuning;
mod case_permissions;
mod crud;
mod lifecycle;
mod listing;
mod scheduling;
mod stats;
mod types;

#[cfg(test)]
pub(crate) mod delete_archive_live_tests;

pub use scheduling::{
    rule_error_text, BatchClaimReleaseItem, ClaimRelease, CrashRelease, DetectionCoverageGap,
    RuleFailureCounters, MAX_RULE_ERROR_CHARS,
};
pub use types::{DailyStat, DetectionRuleRepository, DetectionRuleRepositoryError};
