// SPDX-License-Identifier: AGPL-3.0-or-later

//! Core internals the domain engine crates (`nanosiem-rules`, `nanosiem-hunts`)
//! need, in one place.
//!
//! These are not a public API. They were `pub(crate)` while the engines lived in
//! this crate, and stay hidden from the docs. Handlers and other services should
//! not use them: several run without a viewer's source scope. Add an item only
//! when an engine crate needs it, and check first that it cannot be used to read
//! events around source scoping.

pub use crate::config_safety::{
    is_unsafe_scalar_char, validate_config_name, validate_safe_config_strings, MAX_CONFIG_DEPTH,
};
pub use crate::detection::error::{sqlx_error_is_data, sqlx_error_is_transient};
pub use crate::mitre::mapping::database_mapping_violation;
pub use crate::query::clickhouse_sql_gen::{escape_identifier, extract_named_groups};
pub use crate::query::extract_time_modifier_tokens;
#[cfg(feature = "enterprise")]
pub use crate::query::pretty_print::npl_quoted_literal;
pub use crate::search::post_processing::helpers::resolve_nested_value;
pub use crate::search::service::{apply_query_time_bounds_at, query_selects_dataset};
pub use crate::search::{strip_empty_values, SearchExecutionLimits};
pub use crate::sql_hygiene::{format_ch_bound, format_ch_bound_micros};
pub use nano_budget::{is_auto_or_empty, RuntimeResourceBudget};

pub fn json_tail_access_sql(col: &str, path: &[String], json_type: &str) -> String {
    crate::query::json_tail_access_sql(col, path, json_type)
}
