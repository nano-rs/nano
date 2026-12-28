// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cross-domain risk signal emission backed by [`crate::detection::findings`].

pub mod signal_emit;
#[cfg(feature = "enterprise")]
mod signal_emit_enterprise;
