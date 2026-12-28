// SPDX-License-Identifier: AGPL-3.0-or-later

//! The deployment's AI-tuning mode, read by settings. Rule versions, tuning
//! types and the tuning engine are in `nanosiem_rules::tuning`.

pub mod mode;

pub use mode::*;
