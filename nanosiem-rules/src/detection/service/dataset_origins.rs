// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which log sources is a non-log dataset rule's row built from, on nano/spool?
//! (NAN-6320 f057)
//!
//! An alert is filtered per source by its `_nano_source_types` stamp, and an alert
//! with no stamp is visible to everyone. The ClickHouse path stamps every dataset
//! row (`annotate_source_types_for_scoping`); the nano/spool evaluator needs the
//! same decision, so the rules live here once and only the reads differ.

use serde_json::Value;

use super::execution::{
    classify_deviations_companion_rows, dataset_provenance_for_rule, extract_deviation_row_origins,
    CompanionProvenance, DatasetProvenance,
};
use super::provenance::{query_reads_other_data, RowProvenance};

/// How to find the origin sources of a dataset rule's rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatasetOriginPlan {
    /// `spans` / `metrics` without a subsearch: there is no log source behind the
    /// rows, so they carry an empty list (visible to everyone).
    NotSourceDerived,
    /// The origin cannot be proven: hide the row from source-restricted users.
    /// This includes every rule with a subsearch or a command that reads other data.
    FailClosed,
    /// Ordinary log rows. The log evaluator stamps those itself.
    SourceRows,
    /// `deviations` rows. With `trust_rows`, each row names its own origin.
    /// Otherwise `companion` lists the origins behind the whole window.
    Deviations {
        trust_rows: bool,
        companion: Option<String>,
    },
    /// `risk` rows are built from findings. With `per_entity`, a row is built only
    /// from the findings of the entity it names; otherwise from any finding.
    RiskFindings { per_entity: bool },
}

/// Classify a dataset rule. Text that does not parse fails closed.
pub fn dataset_origin_plan(dataset: Option<&str>, rule_query: &str) -> DatasetOriginPlan {
    let (query, kind) = dataset_provenance_for_rule(dataset, rule_query);
    if kind == DatasetProvenance::SourceDerived {
        return DatasetOriginPlan::SourceRows;
    }
    let rows = RowProvenance::for_rule_query(&query);
    // NAN-6320 f058: `lateral`, `tree`, `asset`, … read all log sources, whatever the dataset is.
    let reads_other_data = nanosiem_core::query::parse_query(&query)
        .map_or(true, |parsed| query_reads_other_data(&parsed));
    if rows.has_subsearch || reads_other_data {
        return DatasetOriginPlan::FailClosed;
    }
    match kind {
        DatasetProvenance::SourceDerived => DatasetOriginPlan::SourceRows,
        DatasetProvenance::NotSourceDerived => DatasetOriginPlan::NotSourceDerived,
        DatasetProvenance::Unknowable => DatasetOriginPlan::FailClosed,
        DatasetProvenance::RiskFindings => DatasetOriginPlan::RiskFindings {
            per_entity: rows.risk_rows_entity_local,
        },
        DatasetProvenance::Deviations => DatasetOriginPlan::Deviations {
            trust_rows: rows.deviation_rows_origin_trusted,
            companion: super::DetectionService::deviations_origin_companion_query(&query),
        },
    }
}

/// The origins one `deviations` row names. Empty when it names none.
pub fn deviation_row_origins(row: &Value) -> Vec<String> {
    extract_deviation_row_origins(row)
}

/// The origins the `deviations` companion query proved, or `None` when any part of
/// the window has no known origin.
pub fn deviation_companion_origins(rows: &[Value]) -> Option<Vec<String>> {
    match classify_deviations_companion_rows(rows) {
        CompanionProvenance::Attributed(types) => Some(types),
        CompanionProvenance::Unresolved { .. } | CompanionProvenance::ReservedOnly => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f058_a_command_that_reads_other_data_makes_any_dataset_fail_closed() {
        for dataset in ["spans", "metrics", "risk", "deviations"] {
            for command in [
                "lateral",
                "tree parent=process.parent_process.pid child=process.pid label=process.name",
                "asset",
                "cloud",
                "baseline",
                "retro",
                "resolve_identity",
                "prevalence hash_prevalence < 5",
                "lookup assets host",
                "risk score=10",
                "services",
                "stats count | lateral | head 5",
            ] {
                let query = format!("* | {command}");
                assert!(nanosiem_core::query::parse_query(&query).is_ok(), "{query}");
                assert_eq!(
                    dataset_origin_plan(Some(dataset), &query),
                    DatasetOriginPlan::FailClosed,
                    "{dataset}: {query}"
                );
            }
        }
        // A logs rule is stamped by the log evaluator, and plain commands change nothing.
        assert_eq!(dataset_origin_plan(None, "* | lateral"), DatasetOriginPlan::SourceRows);
        assert_eq!(
            dataset_origin_plan(Some("spans"), "* | eval a=1 | where a > 0 | sort -a | head 5"),
            DatasetOriginPlan::NotSourceDerived
        );
    }

    #[test]
    fn a_subsearch_makes_any_dataset_fail_closed() {
        for dataset in ["spans", "metrics", "risk", "deviations"] {
            assert_eq!(
                dataset_origin_plan(
                    Some(dataset),
                    r#"* | append [ search source_type="hr_payroll" ] | stats count"#
                ),
                DatasetOriginPlan::FailClosed,
                "{dataset}"
            );
        }
        assert_eq!(
            dataset_origin_plan(Some("spans"), "* | stats count by service.name"),
            DatasetOriginPlan::NotSourceDerived
        );
        assert_eq!(
            dataset_origin_plan(Some("spans"), "this does ( not parse |"),
            DatasetOriginPlan::FailClosed
        );
        assert_eq!(
            dataset_origin_plan(Some("risk"), "score_24h > 50"),
            DatasetOriginPlan::RiskFindings { per_entity: true }
        );
        assert_eq!(
            dataset_origin_plan(Some("risk"), "* | stats sum(score_24h) as s"),
            DatasetOriginPlan::RiskFindings { per_entity: false }
        );
        assert!(matches!(
            dataset_origin_plan(Some("deviations"), "* | stats count by deviation.subject"),
            DatasetOriginPlan::Deviations { trust_rows: false, companion: Some(_) }
        ));
        assert_eq!(dataset_origin_plan(None, "class_uid=1007"), DatasetOriginPlan::SourceRows);
    }
}
