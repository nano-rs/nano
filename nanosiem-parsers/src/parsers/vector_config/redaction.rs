// SPDX-License-Identifier: AGPL-3.0-or-later

//! Snapshot redaction for persisted Vector configs (NAN-690).
//!
//! Canonical implementation lives in [`nanosiem_core::config_secrets`] so core
//! tests and parser/source-config deployment paths share a single scrubber.

pub use nanosiem_core::config_secrets::redact_config_snapshot;
#[allow(unused_imports)]
pub use nanosiem_core::config_secrets::REDACTED_PLACEHOLDER;
