// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which risk fields on a matched row did the RULE write? (NAN-6320 f108)
//!
//! A `| risk` stage leaves its result on the row as `raw_risk_score`,
//! `risk_entity`, `risk_weight` and friends, and the scorer reads them back from
//! there. The row also holds whatever the event's sender put in it, so without a
//! check a sender could add `"raw_risk_score": 0` or `"risk_entity": "someone
//! else"` to an event and override the rule's own score and entity.
//!
//! A field is trusted only when the rule's query writes it, or groups by it.
//! Everything else is hidden from the scorer. The stored event is not changed.

use std::borrow::Cow;

use nanosiem_core::models::DetectionRule;
use nanosiem_core::query::{parse_query, strip_comments, Aggregation, Command, Query, RexMode};
use serde_json::Value;

/// Every row field the scorer and the finding builder read as a rule result.
const RISK_RESULT_FIELDS: [&str; 6] = [
    "raw_risk_score",
    "risk_weight",
    "risk_entity",
    "risk_entity_field",
    "risk_entity_type",
    "risk_factors",
];

/// Lists the fields that the `| risk` stages of a query write, or `None` when it cannot read the
/// query. The engine that runs the rules supplies it, so that both always agree on a stage.
pub type RiskStageReader = fn(&str) -> Option<Vec<String>>;

/// `events` without the risk fields their sender supplied. Borrows when there is
/// nothing to hide, which is the normal case, so the query is parsed only for rows
/// that carry one of these fields.
pub(crate) fn without_event_supplied_risk_fields<'a>(
    rule: &DetectionRule,
    events: &'a [Value],
    risk_stages: Option<RiskStageReader>,
) -> Cow<'a, [Value]> {
    let present = |field: &str| events.iter().any(|ev| ev.get(field).is_some());
    if !RISK_RESULT_FIELDS.into_iter().any(present) {
        return Cow::Borrowed(events);
    }
    let untrusted = untrusted_risk_fields(rule, risk_stages);
    if !untrusted.iter().any(|f| present(f)) {
        return Cow::Borrowed(events);
    }
    let mut rows = events.to_vec();
    for obj in rows.iter_mut().filter_map(Value::as_object_mut) {
        for field in &untrusted {
            obj.remove(*field);
        }
    }
    Cow::Owned(rows)
}

fn untrusted_risk_fields(
    rule: &DetectionRule,
    risk_stages: Option<RiskStageReader>,
) -> Vec<&'static str> {
    let (query, dataset) = nanosiem_core::search::query_processing::resolve_dataset_selector(
        &rule.query,
        rule.dataset.as_deref(),
    )
    .unwrap_or_else(|_| (rule.query.clone(), rule.dataset.clone()));
    // `dataset=risk` rows are computed by nano, one per entity. No sender writes them.
    if dataset.is_some_and(|d| d.trim().eq_ignore_ascii_case("risk")) {
        return Vec::new();
    }
    let query = if query.trim_start().starts_with('|') {
        format!("* {query}")
    } else {
        query
    };
    let query = strip_comments(&query);
    let written = risk_stages.and_then(|read| read(&query));
    let parsed = parse_query(&query).ok();
    RISK_RESULT_FIELDS
        .into_iter()
        .filter(|field| {
            let by_risk = written.as_ref().is_some_and(|w| w.iter().any(|f| f == field));
            let by_other = match &parsed {
                Some(q) => query_writes(q, field, written.is_none()),
                // Only a rule that did not come through the API can hold text that this parser
                // cannot read. A field it names is believed, as in v2.7.6.
                None => written.is_some() && query.to_ascii_lowercase().contains(field),
            };
            !(by_risk || by_other)
        })
        .collect()
}

fn same_field(name: &str, field: &str) -> bool {
    name.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .trim()
        .eq_ignore_ascii_case(field)
}

/// `with_risk`: also look at `| risk`. Off when the engine already said what those stages write.
fn query_writes(query: &Query, field: &str, with_risk: bool) -> bool {
    match query {
        Query::Search(_) => false,
        Query::Piped { source, command } => {
            command_writes(command, field, with_risk) || query_writes(source, field, with_risk)
        }
    }
}

/// True when `command` names `field` as one of its outputs. Commands that only pass
/// values through, or that may write fields they do not name, count as NOT writing:
/// here the safe answer is "not the rule's value".
fn command_writes(command: &Command, field: &str, with_risk: bool) -> bool {
    let is = |name: &str| same_field(name, field);
    let any = |names: &[String]| names.iter().any(|n| is(n));
    let aliased = |aggs: &[Aggregation]| {
        aggs.iter().any(|a| a.alias.as_deref().is_some_and(is))
    };
    match command {
        Command::Risk { .. } if !with_risk => false,
        Command::Risk {
            entity_field,
            weight,
            ..
        } => match field {
            "raw_risk_score" | "risk_entity" | "risk_factors" => true,
            "risk_entity_field" => entity_field.is_some(),
            "risk_weight" => weight.is_some(),
            _ => false,
        },
        Command::Eval { assignments } => assignments.iter().any(|a| is(&a.field)),
        Command::Rename { mappings } => mappings.iter().any(|m| is(&m.to)),
        Command::Table { fields } => fields.iter().any(|f| f.alias.as_deref().is_some_and(is)),
        Command::Bin { alias, .. } => alias.as_deref().is_some_and(is),
        Command::Stats { aggregations, group_by }
        | Command::Chart { aggregations, group_by } => {
            aliased(aggregations) || group_by.as_deref().is_some_and(any)
        }
        Command::StreamStats { aggregations, .. } | Command::EventStats { aggregations, .. } => {
            aliased(aggregations)
        }
        Command::Timechart { aggregations, split_by, .. } => aliased(aggregations) || any(split_by),
        Command::Top { field: f, by_fields, .. } | Command::Rare { field: f, by_fields, .. } => {
            is(f) || any(by_fields)
        }
        Command::Lookup { output_fields, output_renames, .. } => {
            output_fields.as_deref().is_some_and(any) || output_renames.iter().any(|r| is(&r.to))
        }
        Command::Rex { field: f, pattern, mode } => match mode {
            RexMode::Extract => nanosiem_core::engine_support::extract_named_groups(pattern)
                .iter()
                .any(|g| is(g)),
            RexMode::Sed { .. } => f.as_deref().is_some_and(is),
        },
        Command::Spath { output, .. } => output.as_deref().is_some_and(is),
        Command::Append { subsearch, .. } | Command::Join { subsearch, .. } => {
            query_writes(subsearch, field, with_risk)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn untrusted(query: &str, dataset: Option<&str>) -> Vec<&'static str> {
        let mut rule = crate::detection::nano_signals::tests::sample_rule(
            nanosiem_core::models::RuleMode::Alerting,
            nanosiem_core::models::AlertMode::Grouped,
            nanosiem_core::models::DetectionMode::Scheduled,
        );
        rule.query = query.to_string();
        rule.dataset = dataset.map(str::to_string);
        untrusted_risk_fields(&rule, None)
    }

    #[test]
    fn only_fields_the_query_writes_are_trusted() {
        assert_eq!(untrusted("class_uid=1007", None), RISK_RESULT_FIELDS.to_vec());
        // `| risk` does not write a weight or a type unless asked to.
        assert_eq!(
            untrusted("class_uid=1007 | risk score=70 entity=user.name", None),
            vec!["risk_weight", "risk_entity_type"]
        );
        assert_eq!(
            untrusted("class_uid=1007 | eval raw_risk_score=20", None),
            vec!["risk_weight", "risk_entity", "risk_entity_field", "risk_entity_type", "risk_factors"]
        );
        assert!(!untrusted("* | stats count as raw_risk_score by risk_entity", None)
            .iter()
            .any(|f| ["raw_risk_score", "risk_entity"].contains(f)));
        // Passing a field through is not writing it.
        assert!(untrusted("* | table raw_risk_score | sort -raw_risk_score", None)
            .contains(&"raw_risk_score"));
        assert!(untrusted("score_24h>50", Some("risk")).is_empty());
        // A commented-out stage writes nothing, and a text nobody can read runs nowhere.
        assert_eq!(untrusted("class_uid=1007 // | risk score=70", None), RISK_RESULT_FIELDS.to_vec());
        assert_eq!(untrusted("class_uid=1007 | risk score=\"", None), RISK_RESULT_FIELDS.to_vec());
    }
}
