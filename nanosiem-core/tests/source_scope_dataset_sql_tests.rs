// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cross-layer integration tests coupling `nanosiem_core::search::query_processing::enforce_source_scope`
//! and `touches_signals_dataset` with `nanosiem_query::ClickHouseSqlGenerator` across datasets
//! (moved verbatim from `clickhouse_sql_gen` when `nanosiem-query` was extracted in NAN-6170).

use std::collections::BTreeSet;

use chrono::{TimeZone, Utc};
use nanosiem_core::query::{parse_query, ClickHouseSqlGenerator, Dataset, QueryOptions, TimeRange};
use nanosiem_core::schema::{profile_for_id, SchemaId};
use nanosiem_core::search::query_processing::enforce_source_scope;
use nanosiem_core::search::touches_signals_dataset;

/// The fixed part of the placeholder; the rest is random per process (NAN-6307).
const SIGNALS_SOURCE_SENTINEL: &str = "__nano_signals_source_";
const UNRESOLVED: &str = "'__nano:unresolved_source__'";

fn time_range() -> TimeRange {
    TimeRange {
        start: Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap(),
        end: Utc.with_ymd_and_hms(2024, 1, 2, 0, 0, 0).unwrap(),
    }
}

fn scoped_sql(q: &str, deny: &[&str], dataset: Dataset) -> String {
    let deny_set: BTreeSet<String> = deny.iter().map(|s| s.to_string()).collect();
    let enforced =
        enforce_source_scope(q, &deny_set).unwrap_or_else(|e| panic!("enforce {q}: {e}"));
    ClickHouseSqlGenerator::new()
        .with_dataset(dataset)
        .generate(
            &parse_query(&enforced).unwrap_or_else(|e| panic!("parse {enforced}: {e}")),
            &time_range(),
        )
        .unwrap_or_else(|e| panic!("generate {enforced}: {e}"))
}

fn multi_gate_count(sql: &str) -> usize {
    sql.matches("NOT IN ('audit', 'insider')").count()
}

fn signals_sql(q: &str, deny: &[&str]) -> String {
    scoped_sql(q, deny, Dataset::Signals)
}

#[test]
fn spans_strip_the_multi_member_deny_gate() {
    for q in ["error", "* | stats count by span_kind"] {
        let sql = scoped_sql(q, &["audit", "insider"], Dataset::Spans);
        assert!(
            !sql.contains("source_type"),
            "spans must not carry the deny-set gate for `{q}`: {sql}"
        );
        assert!(
            !sql.contains("'insider'"),
            "spans must not reference denied source_type values for `{q}`: {sql}"
        );
    }
}

#[test]
fn spans_strip_the_single_member_non_audit_gate() {
    // The last two: a computed predicate has no `Group` of its own (NAN-6307).
    for q in ["error", "(a - b) > 5", "total > a + b"] {
        let sql = scoped_sql(q, &["insider"], Dataset::Spans);
        assert!(
            !sql.contains("source_type") && !sql.contains("'insider'"),
            "spans must strip the single-member NOT-IN gate for `{q}`: {sql}"
        );
    }
}

#[test]
fn logs_keep_the_multi_member_deny_gate() {
    for q in ["error", "* | stats count by src_ip"] {
        let sql = scoped_sql(q, &["audit", "insider"], Dataset::Logs);
        assert_eq!(
            multi_gate_count(&sql),
            1,
            "logs must keep the deny-set gate for `{q}`: {sql}"
        );
        assert!(
            sql.contains("lower(source_type) NOT IN ('audit', 'insider')"),
            "logs gate must render as the lower() NOT-IN membership: {sql}"
        );
    }
}

#[test]
fn spans_subsearch_drops_the_multi_member_gate() {
    let sql = scoped_sql(
        r#"service_name="checkout" | append [search span_kind="server"]"#,
        &["audit", "insider"],
        Dataset::Spans,
    );
    assert!(
        !sql.contains("source_type"),
        "inherited spans subsearch must not carry the deny-set gate: {sql}"
    );
}

#[test]
fn risk_dataset_strips_the_deny_gate() {
    for q in ["*", "entity_type=\"user\" | sort -decayed_score_24h"] {
        let sql = scoped_sql(q, &["audit", "insider"], Dataset::Risk);
        assert_eq!(
            multi_gate_count(&sql),
            0,
            "risk dataset must strip the deny-set gate for `{q}`: {sql}"
        );
        assert!(
            !sql.contains("'insider'"),
            "risk dataset must not reference denied source_type values for `{q}`: {sql}"
        );
        assert!(
            sql.contains("source_type = 'findings'"),
            "the risk derived source must survive the strip intact for `{q}`: {sql}"
        );
    }
}

#[test]
fn cross_dataset_logs_subsearch_from_spans_keeps_the_multi_member_gate() {
    let sql = scoped_sql(
        r#"service_name="checkout" | join trace_id [dataset=logs search status=500]"#,
        &["audit", "insider"],
        Dataset::Spans,
    );
    assert_eq!(
        multi_gate_count(&sql),
        1,
        "the logs subsearch of a spans query must keep exactly its own \
         deny-set gate (outer spans scan keeps none): {sql}"
    );
}

#[test]
fn cross_dataset_logs_subsearch_from_risk_keeps_the_multi_member_gate() {
    let sql = scoped_sql(
        r#"entity_type="user" | join entity [dataset=logs search status=500 | eval entity=user]"#,
        &["audit", "insider"],
        Dataset::Risk,
    );
    assert_eq!(
        multi_gate_count(&sql),
        1,
        "the logs subsearch of a risk query must keep exactly its own \
         deny-set gate (outer risk scan keeps none): {sql}"
    );
}

#[test]
fn signals_dataset_keeps_the_gate_and_scopes_both_legs() {
    for q in ["*", "severity=\"high\" | stats count by rule_name"] {
        let sql = signals_sql(q, &["audit", "insider"]);
        assert!(
            !sql.contains(SIGNALS_SOURCE_SENTINEL),
            "placeholder must be replaced: {sql}"
        );
        assert_eq!(
            multi_gate_count(&sql),
            1,
            "outer gate kept for `{q}`: {sql}"
        );
        assert!(
            sql.contains(&format!(
                "lower(trimBoth(s.source_type)) NOT IN ({UNRESOLVED}, 'audit', 'insider')"
            )),
            "real-time leg scoped for `{q}`: {sql}"
        );
        assert!(
            sql.contains(&format!("{UNRESOLVED}, 'audit', 'insider'])"))
                && sql.contains("NOT hasAny("),
            "scheduled leg scoped over origin_source_types for `{q}`: {sql}"
        );
        assert!(
            sql.contains("NOT IN ('', 'unknown')") && sql.contains("notEmpty(arrayFilter("),
            "source-scoped reader must not see provenance-less detections for `{q}`: {sql}"
        );
        assert_eq!(sql.matches("NOT IN ('', 'unknown')").count(), 2, "{sql}");
        assert!(
            sql.contains("FROM signals AS s") && sql.contains("UNION ALL"),
            "{sql}"
        );
        assert!(
            sql.contains("s.timestamp >= '2024-01-01 00:00:00.000000'")
                && sql.contains("f.timestamp <= '2024-01-02 00:00:00.000000'"),
            "both legs are bounded to the search window: {sql}"
        );
    }
}

#[test]
fn signals_dataset_audit_only_gate_hides_audit_keeps_unknown() {
    let sql = signals_sql("*", &["audit"]);
    assert!(
        sql.contains("source_type) != 'audit'"),
        "legacy audit gate kept: {sql}"
    );
    assert!(
        sql.contains(&format!("NOT IN ({UNRESOLVED}, 'audit')")),
        "{sql}"
    );
    assert!(!sql.contains("'unknown'") && !sql.contains("notEmpty("), "{sql}");
}

#[test]
fn signals_dataset_unrestricted_has_no_scope_predicates() {
    let sql = signals_sql("*", &[]);
    assert!(!sql.contains("NOT IN") && !sql.contains("hasAny"), "{sql}");
    assert!(
        sql.contains("FROM signals AS s") && !sql.contains(SIGNALS_SOURCE_SENTINEL),
        "{sql}"
    );
}

#[test]
fn a_signals_subsearch_from_a_logs_query_is_scoped() {
    let sql = scoped_sql(
        r#"* | join risk_entity [dataset=signals severity="high" | stats count as fires by risk_entity]"#,
        &["audit", "insider"],
        Dataset::Logs,
    );
    assert!(!sql.contains(SIGNALS_SOURCE_SENTINEL), "{sql}");
    assert!(
        sql.contains(&format!("NOT IN ({UNRESOLVED}, 'audit', 'insider')")),
        "{sql}"
    );
    assert!(
        multi_gate_count(&sql) >= 2,
        "outer logs scan and signals subsearch both gated: {sql}"
    );
}

fn in_subquery(sql: &str) -> &str {
    let at = sql
        .find("IN (SELECT DISTINCT")
        .unwrap_or_else(|| panic!("no IN subquery in:\n{sql}"));
    &sql[at..]
}

fn gen_in(g: &ClickHouseSqlGenerator, npl: &str) -> Result<String, String> {
    let start = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();
    let range = TimeRange::new(start, start + chrono::Duration::hours(24));
    let q = parse_query(npl).map_err(|e| format!("parse: {e}"))?;
    let opts = QueryOptions {
        omit_settings: true,
        ..QueryOptions::default()
    };
    g.generate_with_options(&q, &range, &opts)
        .map_err(|e| e.to_string())
}

#[test]
fn source_scoping_holds_inside_the_subquery_pipeline() {
    let deny: BTreeSet<String> = ["hr_payroll".to_string(), "audit".to_string()]
        .into_iter()
        .collect();
    let npl = "src_ip IN [action=login | stats dc(user) as u by src_ip | where u >= 10 | head 3 | return src_ip]";
    let scoped = enforce_source_scope(npl, &deny).expect("scoped");
    let sql = gen_in(&ClickHouseSqlGenerator::with_table("logs"), &scoped).unwrap();
    let sub = in_subquery(&sql);
    assert!(
        sub.contains("hr_payroll") && sub.contains("audit"),
        "the gate is missing inside the subquery:\n{sql}"
    );
    assert_eq!(
        sql.matches("NOT IN ('audit', 'hr_payroll')").count(),
        2,
        "{sql}"
    );
}

#[test]
fn a_signals_subsearch_with_stages_keeps_its_permission_gate_and_scoping() {
    let npl = "class_uid=1007 id IN [dataset=signals risk_entity!=\"\" | stats count() as n by matched_log_id | where n >= 2 | return matched_log_id]";
    assert!(
        touches_signals_dataset(None, npl),
        "detections:view must be required"
    );
    let deny: BTreeSet<String> = ["hr_payroll".to_string()].into_iter().collect();
    let scoped = enforce_source_scope(npl, &deny).expect("scoped");
    let ocsf = ClickHouseSqlGenerator::with_table("ocsf_logs")
        .with_profile(profile_for_id(SchemaId::Ocsf));
    let sql = gen_in(&ocsf, &scoped).unwrap();
    let sub = in_subquery(&sql);
    assert!(
        sub.contains("GROUP BY matched_log_id") && sub.contains(">= 2"),
        "{sql}"
    );
    assert!(sub.contains("FROM signals AS s"), "{sql}");
    assert!(
        sub.contains("lower(trimBoth(s.source_type)) NOT IN (") && sub.contains("'hr_payroll')"),
        "real-time leg unscoped:\n{sql}"
    );
    assert!(sub.contains("hasAny("), "scheduled leg unscoped:\n{sql}");
}
