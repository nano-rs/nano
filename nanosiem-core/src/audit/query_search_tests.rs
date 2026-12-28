// SPDX-License-Identifier: AGPL-3.0-or-later

//! NAN-5308: audit search is a server-side filter over every matching row.

use super::*;

/// NAN-5308: the search box filters server-side; blank input is no filter
/// and the needle is a bound parameter, never spliced into SQL.
#[test]
fn search_adds_one_bound_condition() {
    let q = ClickHouseAuditQuery {
        search: Some("  pa-probe-key ".into()),
        ..Default::default()
    };
    let f = resolve_filters(&q);
    assert_eq!(f.search.as_deref(), Some("pa-probe-key"));
    assert_eq!(f.conditions, vec![AUDIT_SEARCH_CONDITION]);

    let blank = ClickHouseAuditQuery {
        search: Some("   ".into()),
        ..Default::default()
    };
    assert!(resolve_filters(&blank).conditions.is_empty());
}

#[test]
fn search_combines_with_other_filters() {
    let q = ClickHouseAuditQuery {
        action: Some("apikey_created".into()),
        search: Some("probe".into()),
        ..Default::default()
    };
    let f = resolve_filters(&q);
    assert_eq!(f.conditions, vec!["action = ?", AUDIT_SEARCH_CONDITION]);
}

/// NAN-6182: the routine filter names every routine action, keeps their
/// failures, and binds nothing.
#[test]
fn routine_rows_are_left_out_only_on_request() {
    assert!(resolve_filters(&ClickHouseAuditQuery::default()).conditions.is_empty());
    let q = ClickHouseAuditQuery { exclude_routine: true, ..Default::default() };
    assert_eq!(resolve_filters(&q).conditions, vec![NOT_ROUTINE_CONDITION]);
    assert!(!NOT_ROUTINE_CONDITION.contains('?'));
    assert!(NOT_ROUTINE_CONDITION.contains("status = 'success'"));
    let named: Vec<&str> = NOT_ROUTINE_CONDITION.split('\'').skip(3).step_by(2).collect();
    assert_eq!(named, ROUTINE_AUDIT_ACTIONS);
}

#[test]
fn search_needle_is_capped() {
    let long = "x".repeat(1000);
    assert_eq!(
        normalize_audit_search(Some(&long)).map(|s| s.chars().count()),
        Some(AUDIT_SEARCH_MAX_CHARS)
    );
}


/// The clickhouse client treats every `?` in the template as a placeholder;
/// the search condition must carry exactly the one for the needle.
#[test]
fn search_condition_has_exactly_one_placeholder() {
    assert_eq!(AUDIT_SEARCH_CONDITION.matches('?').count(), 1);
}

#[test]
fn search_strips_nul() {
    assert_eq!(normalize_audit_search(Some("a\0b")).as_deref(), Some("ab"));
    assert_eq!(normalize_audit_search(Some("\0")), None);
}

/// NAN-5683: the audit API shows `lsrc_` / `user_` / `key_` TypeIDs while the
/// ClickHouse and PostgreSQL stores keep raw UUIDs. Both paths take their
/// needle from `normalize_audit_search`, so a pasted TypeID must become the
/// UUID it encodes or the search finds nothing.
#[test]
fn search_maps_a_pasted_typeid_to_its_stored_uuid() {
    let id = uuid::Uuid::now_v7();
    for prefix in [crate::typeid::log_source::PREFIX, crate::typeid::user::PREFIX, crate::typeid::api_key::PREFIX] {
        let public = crate::typeid::encode(prefix, &id);
        assert_eq!(normalize_audit_search(Some(&format!("  {public} "))), Some(id.to_string()), "{public}");
    }
    let q = ClickHouseAuditQuery {
        search: Some(crate::typeid::encode(crate::typeid::log_source::PREFIX, &id)),
        ..Default::default()
    };
    assert_eq!(resolve_filters(&q).search, Some(id.to_string()));
}

#[test]
fn search_leaves_non_typeid_needles_alone() {
    for needle in ["log_source_deleted", "fw_edge", "pa-probe-key", "lsrc_", "LSRC_01h455vb4pex5vsknk084sn02q"] {
        assert_eq!(normalize_audit_search(Some(needle)).as_deref(), Some(needle), "{needle}");
    }
    let raw = uuid::Uuid::now_v7().to_string();
    assert_eq!(normalize_audit_search(Some(&raw)), Some(raw.clone()));
}
