// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure open-core risk value types, read-time score weights, and shared
//! ClickHouse SQL builders for `dataset=risk` and `RiskRepository`.

pub mod clickhouse_sql;
pub mod score_weights;
pub mod types;

pub use types::*;
