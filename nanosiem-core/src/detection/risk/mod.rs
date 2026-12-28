// SPDX-License-Identifier: AGPL-3.0-or-later

//! Risk types stored on a detection rule. Scoring is in
//! `nanosiem_rules::detection::risk`.

mod types;

pub use types::{RiskError, RiskModifier};
