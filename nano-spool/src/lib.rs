// SPDX-License-Identifier: AGPL-3.0-or-later

//! `nano-spool` — Native OCSF 1.10.0 storage and query engine (`nano/spool`):
//! nested-OCSF security data lake with an Auto-OCSF VRL front door and
//! Two-Gear Native-nPL execution (Pure Rust + Embedded MIT DuckDB).

pub use duckdb::arrow;

pub mod detection;
pub mod ingest;
pub mod internal_tls;
pub mod query;
// NAN-6097: zero-new-crate opt-in Sentry Envelope v7 telemetry (inert without SENTRY_DSN).
pub mod sentry_telemetry;
pub mod sizing;
pub mod storage;
pub mod types;
