// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5043: shown SQL never names a source the caller is denied.

use std::collections::BTreeSet;

use super::*;
use crate::auth::{compose_viewer_scope, ScopeSet};

fn analyst() -> ScopeSet {
    compose_viewer_scope(
        &ScopeSet::from_denied(BTreeSet::from(["hr_payroll".to_string(), "legal_hold".to_string()])),
        false,
    )
}

#[test]
fn the_injected_deny_list_is_rendered_opaquely() {
    let sql = "SELECT * FROM logs WHERE (x) AND lower(source_type) NOT IN ('audit', 'hr_payroll', 'legal_hold')";
    let shown = DisplaySql::for_scope(sql, &analyst());
    assert!(!shown.as_str().contains("hr_payroll"));
    assert!(!shown.as_str().contains("legal_hold"));
    assert!(shown.as_str().contains("NOT IN (/* source scope */)"), "{shown}");
}

#[test]
fn single_value_and_mixed_forms_are_redacted_too() {
    let deny = BTreeSet::from(["hr_payroll".to_string()]);
    let scope = ScopeSet::from_denied(deny);
    let shown = DisplaySql::for_scope("WHERE lower(source_type) != 'hr_payroll'", &scope);
    assert_eq!(shown.as_str(), "WHERE lower(source_type) != '<restricted source>'");
    // A user's own IN list that happens to include a denied name keeps its
    // other values; only the secret literal is masked.
    let shown = DisplaySql::for_scope("WHERE host NOT IN ('web1', 'hr_payroll')", &scope);
    assert_eq!(shown.as_str(), "WHERE host NOT IN ('web1', '<restricted source>')");
}

#[test]
fn audit_only_and_unrestricted_scopes_are_verbatim() {
    let sql = "WHERE source_type != 'audit' AND user = 'bob'";
    let audit_only = compose_viewer_scope(&ScopeSet::unrestricted(), false);
    assert_eq!(DisplaySql::for_scope(sql, &audit_only).as_str(), sql);
    assert_eq!(DisplaySql::for_scope(sql, &ScopeSet::unrestricted()).as_str(), sql);
}

#[test]
fn ordinary_literals_are_untouched() {
    let sql = "WHERE lower(source_type) NOT IN ('audit', 'hr_payroll') AND message ILIKE '%payroll%'";
    let shown = DisplaySql::for_scope(sql, &analyst());
    assert!(shown.as_str().ends_with("AND message ILIKE '%payroll%'"), "{shown}");
}

#[test]
fn serializes_as_a_plain_string() {
    let shown = DisplaySql::user_authored("SELECT 1");
    assert_eq!(serde_json::to_string(&shown).unwrap(), "\"SELECT 1\"");
}

/// NAN-6312: a name the user chose can hold an apostrophe or end in a backslash.
#[test]
fn an_apostrophe_or_backslash_elsewhere_does_not_hide_a_denied_name() {
    let gate = "lower(source_type) NOT IN ('audit', 'hr_payroll', 'legal_hold')";
    for before in [
        "SELECT count() AS \"it's\" FROM t WHERE ",
        "SELECT count() AS `it's` FROM t WHERE ",
        "SELECT count() AS \"it''s 'two\" FROM t WHERE ",
        "SELECT * FROM t WHERE path = 'C:\\' AND ",
        "SELECT * FROM t WHERE path = 'C:\\\\' AND ",
        "SELECT * FROM t WHERE name = 'O\\'Brien' AND ",
        "SELECT * FROM t WHERE name = 'O''Brien' AND ",
        "-- the user's note\n",
    ] {
        for query in [
            format!("{before}{gate}"),
            format!("{before}source_type != 'HR_Payroll' AND x NOT IN ('web1', 'legal_hold')"),
        ] {
            let shown = DisplaySql::for_scope(query.clone(), &analyst());
            let lower = shown.as_str().to_lowercase();
            assert!(!lower.contains("hr_payroll") && !lower.contains("legal_hold"), "{shown}");
            assert!(shown.as_str().starts_with(before), "{shown}");
        }
        let shown = DisplaySql::for_scope(format!("{before}{gate} AND a = 'b'"), &analyst());
        assert_eq!(
            shown.as_str(),
            format!("{before}lower(source_type) NOT IN (/* source scope */) AND a = 'b'")
        );
    }
}

#[test]
fn denied_names_with_special_characters_and_long_deny_sets_are_redacted() {
    let deny = BTreeSet::from(["o'neil (hr).*".to_string(), "back\\slash".to_string()]);
    let scope = ScopeSet::from_denied(deny);
    for sql in [
        "a != 'o''neil (hr).*'",
        "a != 'o\\'neil (hr).*'",
        "a != 'back\\slash'",
        "a != 'back\\\\slash'",
    ] {
        assert_eq!(DisplaySql::for_scope(sql, &scope).as_str(), "a != '<restricted source>'");
    }
    assert_eq!(DisplaySql::for_scope("a != 'oneil hr'", &scope).as_str(), "a != 'oneil hr'");

    let names: BTreeSet<String> = (0..1_000).map(|i| format!("restricted_source_{i}")).collect();
    let list = names.iter().map(|n| format!("'{n}'")).collect::<Vec<_>>().join(", ");
    let shown = DisplaySql::for_scope(
        format!("WHERE a = 1 AND source_type NOT IN ({list}) AND b = 2"),
        &ScopeSet::from_denied(names),
    );
    assert_eq!(shown.as_str(), "WHERE a = 1 AND source_type NOT IN (/* source scope */) AND b = 2");
}
