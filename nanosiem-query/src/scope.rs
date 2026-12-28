// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pure source-scope primitives shared by SQL generation (`nanosiem-query`)
//! and per-source RBAC enforcement (`nanosiem-core::auth::scope`).

use std::collections::BTreeSet;

/// Minimal viewer-scope contract consumed by [`crate::query::GeneratorScope::viewer`]
/// and [`crate::risk_sql::clickhouse_sql::RiskFindingsSource::with_source_scope`].
///
/// Implemented by `nanosiem_core::auth::ScopeSet` (and directly by `BTreeSet<String>`
/// for standalone query tests).
pub trait SourceDenyScope {
    fn deny_set(&self) -> &BTreeSet<String>;
}

impl SourceDenyScope for BTreeSet<String> {
    fn deny_set(&self) -> &BTreeSet<String> {
        self
    }
}

/// Reserved `source_type` marker meaning "this row's source provenance could
/// NOT be determined" (NAN-2155).
///
/// See `nanosiem_core::auth::scope` for the full provenance contract.
pub const UNRESOLVED_SOURCE_SENTINEL: &str = "__nano:unresolved_source__";

/// Normalize a caller's effective deny set into the values to BIND as the
/// `text[]` parameter of a `source_types` overlap predicate.
///
/// Trims + lowercases, drops empties, and — for a RESTRICTED caller only —
/// appends [`UNRESOLVED_SOURCE_SENTINEL`] so rows whose provenance could not
/// be determined are hidden.
pub fn deny_bind_values(denied: &BTreeSet<String>) -> Vec<String> {
    let mut values: Vec<String> = denied
        .iter()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if !values.is_empty() {
        values.push(UNRESOLVED_SOURCE_SENTINEL.to_string());
        values.sort();
        values.dedup();
    }
    values
}

/// True iff `field` is the exact source-scope gate column name (`source_type`)
/// emitted by `enforce_source_scope` (NAN-5226).
pub fn is_gate_field(field: &str) -> bool {
    field == "source_type"
}

/// Render a literal SQL exclusion predicate over `column_expr` for `deny_set`.
///
/// **Restricted use (NAN-5793):** only for PostgreSQL and nPL-generated SQL
/// whose executors double `?` inside literals (never for hand-built ClickHouse
/// `clickhouse-rs` templates where `?` is a client bind). Callers are pinned by
/// `source_scope_inline_guard_tests`.
///
/// - Empty deny set → `None`.
/// - Single member → `lower(col) != 'x'`.
/// - Multiple members → `lower(col) NOT IN ('a', 'b', …)` in BTreeSet order.
pub fn source_scope_literal_predicate(
    column_expr: &str,
    deny_set: &BTreeSet<String>,
) -> Option<String> {
    use crate::sql_hygiene::escape_sql_string;

    let mut values = deny_set
        .iter()
        .map(|v| escape_sql_string(&v.to_lowercase()));
    let first = values.next()?;
    if deny_set.len() == 1 {
        return Some(format!("lower({column_expr}) != '{first}'"));
    }
    let mut list = format!("'{first}'");
    for v in values {
        list.push_str(", '");
        list.push_str(&v);
        list.push('\'');
    }
    Some(format!("lower({column_expr}) NOT IN ({list})"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_predicate_formats_and_escapes() {
        let deny = |items: &[&str]| -> BTreeSet<String> {
            items.iter().map(|s| (*s).to_string()).collect()
        };
        assert_eq!(source_scope_literal_predicate("source_type", &deny(&[])), None);
        assert_eq!(
            source_scope_literal_predicate("source_type", &deny(&["audit"])).as_deref(),
            Some("lower(source_type) != 'audit'")
        );
        assert_eq!(
            source_scope_literal_predicate("source_type", &deny(&["Weird'Name", "OTEL_TRACES"])).as_deref(),
            Some("lower(source_type) NOT IN ('otel_traces', 'weird''name')")
        );
    }
}
